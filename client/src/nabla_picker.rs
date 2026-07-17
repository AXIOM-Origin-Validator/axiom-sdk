//! NablaPicker — single source of address selection for Nabla calls.
//!
//! # Why
//!
//! Pre-picker, every Nabla-touching function in the SDK rolled its own
//! "iterate the address list" loop. Different sites used different
//! strategies — some iterated in order, some hand-shuffled with
//! Fisher-Yates, some did `.iter().take(3)`. Different sites also
//! handled failure differently. Three classes of bug fell out:
//!
//! 1. **Load imbalance.** Sites that iterated in-order always hit
//!    `nabla_tcp[0]` first.
//! 2. **No shared knowledge of which addresses exist.** Each call site
//!    had its own copy of the address list; discovery never grew it.
//! 3. **No discovery.** Responses from Nabla carry peer hints
//!    (`validator_hints`, redirect targets) that the SDK threw away;
//!    the address list never grew past whatever `nabla-nodes.list`
//!    started with.
//!
//! The picker centralises all three. Call sites become one-liners:
//! `picker.pick()` or `picker.pick_n(3)`. The picker keeps a single
//! `known` list, randomises selection so load spreads, ingests hints
//! from responses, and writes the merged set back to disk periodically.
//!
//! # Wire-agnostic
//!
//! The picker only deals in addresses (strings). It does NOT know
//! TCP from HTTP — the caller decides which wire it's about to use
//! (typically TCP per CLAUDE.md §8 for the native SDK; the address
//! format is `host:tcp_port` and HTTP-port-derivation lives in
//! `derive_http_addr`).
//!
//! # Selection policy: random-from-known (task #62, 2026-05-28)
//!
//! Selection is **uniformly random over the entire `known` set**.
//! `pick` / `pick_n` never exclude an address based on prior failures.
//!
//! ## Honest framing — what this change is and isn't
//!
//! This is a **simplification + latent-edge-case insurance**, not a
//! bug fix. The pre-task-#62 picker kept an `alive` / `dead` split
//! gated by `DEAD_GRACE_SECS = 60`; in production the dead bucket
//! was almost never populated, because the only call site
//! (`fan_out_nabla`) maps `Recovery::Retry` / `Recovery::RetryAfter`
//! to `mark_dead`, and the most common Nabla rejection
//! (`RegisterRejected{detail:"reader_redirect"}`) carries a different
//! recovery class — readers stayed in `alive`, got re-picked, and
//! redirected the SDK to the correct writer. Per-Nabla server-side
//! `reg_count` over the v3.0.0-beta5 soak showed all 10 nodes
//! receiving register traffic. The picker was not starving anything.
//!
//! What the old design did carry was a **latent edge case**: if any
//! future SdkError class against a healthy node ever got classified
//! `Recovery::Retry`, that node would get evicted into `dead` and
//! sit there for `DEAD_GRACE_SECS` while the surviving `alive` set
//! shrank. The new design removes that gate structurally — there is
//! no eviction path that can shrink the selection set.
//!
//! ## Diagnostic surface preserved
//!
//! `mark_alive` and `mark_dead` still update `last_ok` and `last_fail`
//! so the 4-state UI classification (`connected` / `stale` / `failed`
//! / `untested`) keeps working; those maps are read-only inputs to
//! `liveness_snapshot` and never consulted by `pick_n`. The Mac
//! wallet's `sdk_probe_all_nabla_nodes` FFI path is unchanged.
//!
//! ## Why this still ships
//!
//! - **Fewer concepts.** One `known` list vs. two buckets + a
//!   time-grace constant; fewer interactions to reason about during
//!   the next protocol change.
//! - **Eliminates the latent eviction edge case** without needing a
//!   precise audit of every `SdkError::recovery` classification.
//! - **Recovery is by picks themselves** — every `fan_out_nabla`
//!   round exercises 3 random nodes, so a transiently-flapping node
//!   naturally re-enters the success column without an explicit
//!   promotion ceremony.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Width of "the most recent connection round" for `liveness_snapshot`.
/// A node counts as freshly-connected ("green") if its last success is
/// within this window of the newest success anywhere in the mesh — a
/// single `fan_out_nabla` round connects ~3 nodes near-simultaneously,
/// so they land as one green group; an earlier round goes "stale"
/// (yellow). The window is measured relative to the newest success,
/// not wall-clock, so the previous round stays green no matter how
/// long the wallet has since sat idle.
const ROUND_WINDOW_SECS: u64 = 120;

/// Throttle for `persist()` — write the merged address set to disk
/// at most this often. Stops the picker from thrashing the hint file
/// when liveness state is changing every TX.
const PERSIST_THROTTLE_SECS: u64 = 300;

/// Process-global picker for one Nabla mesh. Owned by `runtime()`;
/// every Nabla call site reads `runtime().nabla_picker`.
pub struct NablaPicker {
    /// The full set of addresses the picker knows about. `pick` /
    /// `pick_n` draw uniformly at random from this. Ordered by
    /// insertion (for stable iteration in tests).
    ///
    /// Pre-task-#62 there were separate `alive` and `dead` buckets;
    /// `pick_n` filtered to alive only, with a `DEAD_GRACE_SECS`
    /// re-admit gate. That coupled liveness state to selection;
    /// see module-level comment for why we collapsed to one set.
    /// `known` is the union of what `alive` + `dead` used to be.
    known: Mutex<Vec<String>>,
    /// Last *successful* connect epoch per address — written by
    /// `mark_alive`. Diagnostic only: read by `liveness_snapshot`,
    /// never consulted by `pick_n`. An address absent from this map
    /// has never been successfully reached.
    last_ok: Mutex<HashMap<String, u64>>,
    /// Last *failed* attempt epoch per address — written by
    /// `mark_dead`. Diagnostic only, same contract as `last_ok`.
    /// A node with `last_fail > last_ok` is classified `"failed"` by
    /// `liveness_snapshot`; that classification informs the UI but
    /// does NOT exclude the node from future picks.
    last_fail: Mutex<HashMap<String, u64>>,
    /// Name lookup: `address → operator-chosen name` (e.g.
    /// "127.0.0.1:7300" → "alpha"). Populated from the seed file at
    /// construction; addresses discovered via gossip get the sentinel
    /// `DISCOVERED_NAME` because their name isn't known until we see
    /// it in a VSP response (Phase 2c, deferred).
    ///
    /// **Why this field exists**: `append_discovered_hints` needs the
    /// name column to emit a well-formed `"name", "pubkey", "carriers"`
    /// record for each newly-discovered node.
    names: Mutex<HashMap<String, String>>,
    /// Where to persist the merged set (`<app_dir>/nabla-nodes.list`).
    hint_file: PathBuf,
    /// Last persist time (epoch seconds). Guarded by its own Mutex
    /// so a writer doesn't block a reader on the path.
    last_persist: Mutex<u64>,
    /// Addresses already on disk in `hint_file` — the seed entries at
    /// construction plus everything appended since. Append-only
    /// write-back consults this so it adds only genuinely-new
    /// discovered nodes, never rewriting (clobbering) hand-edited lines.
    in_file: Mutex<HashSet<String>>,
    /// KI#34 WI6 — the CONSTRUCTION-TIME seed set (genesis anchors): the
    /// addresses parsed from `nabla-nodes.list` when this picker was built,
    /// captured BEFORE any gossip-discovered node is merged in. Immutable for
    /// the process lifetime. `verify_cheque` guarantees ≥1 of these in every
    /// §4.6 consultation so a fully-poisoned hint cache (all-attacker discovered
    /// nodes) cannot eclipse the receiver — at least one operator-trusted node
    /// is always queried.
    ///
    /// KNOWN GAP (Mac/picker design): `append_discovered_hints` writes
    /// discovered nodes BACK into `nabla-nodes.list`, so on a *restart* this
    /// set (re-read from the now-polluted file) includes previously-discovered
    /// nodes — it is the operator's curated seeds only on first run. A durable,
    /// write-back-immune anchor source (separate pinned list, or
    /// genesis-anchor flag in `seeds/validators.list`) is the proper fix and is
    /// Mac's picker/discovery territory. This in-memory capture is strictly
    /// better than today (today: zero anchor guarantee) but not the end state.
    anchors: Vec<String>,
}

/// Sentinel name for addresses discovered via gossip — kept short so
/// `parse_nabla_nodes_list` (whitespace-or-TAB-separated) accepts it.
/// Operator-rename via the seed file is the canonical fix.
const DISCOVERED_NAME: &str = "nabla";

/// One node's liveness, as classified by `liveness_snapshot`. The
/// diagnostic UI renders `state` as a colour and the timestamps as a
/// relative "Ns ago" label.
pub struct NablaNodeLiveness {
    pub address: String,
    /// `"connected"` | `"stale"` | `"failed"` | `"untested"` — see
    /// `liveness_snapshot` for the precise definition of each.
    pub state: &'static str,
    /// Epoch secs of the last successful connect; `0` if the picker
    /// has never reached this node.
    pub last_ok_secs: u64,
    /// Epoch secs the node was marked dead; `0` unless `state` is
    /// `"failed"`.
    pub dead_since_secs: u64,
}

impl NablaPicker {
    /// Construct with the seed list loaded from `nabla-nodes.list`.
    /// `seed_hints` carries the operator-chosen `(name, address)`
    /// pairs from the parsed seed file; names are preserved through
    /// the picker's write-back cycle so the on-disk format stays
    /// 2-col across `setup()` calls.
    /// `hint_file` is the path we'll persist the merged set back to.
    pub fn new(
        seed_hints: Vec<axiom_sdk_core::app::NablaNodeHint>,
        hint_file: PathBuf,
    ) -> Self {
        let mut name_map: HashMap<String, String> = HashMap::new();
        let mut addrs: Vec<String> = Vec::with_capacity(seed_hints.len());
        for h in seed_hints {
            let Some(addr) = h.tcp_address().map(|a| a.to_string()) else {
                continue;
            };
            name_map.insert(addr.clone(), h.name);
            addrs.push(addr);
        }
        // Seed addresses are already on disk — append-only write-back
        // must not re-append them.
        let in_file: HashSet<String> = addrs.iter().cloned().collect();
        // WI6: capture the construction-time seeds as the genesis-anchor set
        // BEFORE `known` can be mutated by gossip discovery.
        let anchors: Vec<String> = addrs.clone();
        NablaPicker {
            known: Mutex::new(addrs),
            last_ok: Mutex::new(HashMap::new()),
            last_fail: Mutex::new(HashMap::new()),
            names: Mutex::new(name_map),
            hint_file,
            last_persist: Mutex::new(0),
            in_file: Mutex::new(in_file),
            anchors,
        }
    }

    /// Test constructor that accepts bare addresses — assigns the
    /// sentinel `DISCOVERED_NAME` to each. Production sites must use
    /// `new` with the parsed `NablaNodeHint` list so operator names
    /// round-trip through the hint file.
    #[cfg(test)]
    pub fn new_from_addrs(seed_addrs: Vec<String>, hint_file: PathBuf) -> Self {
        let hints = seed_addrs
            .into_iter()
            .map(|a| axiom_sdk_core::app::NablaNodeHint {
                name: DISCOVERED_NAME.to_string(),
                ed25519_pk: None,
                carriers: vec![format!("TCP:{}", a)],
            })
            .collect();
        Self::new(hints, hint_file)
    }

    /// Classify every known address into the 4-state liveness model
    /// the System Status diagnostic sheet renders:
    ///
    /// - `"connected"` — succeeded in the most recent connection round
    ///   (last success within `ROUND_WINDOW_SECS` of the newest
    ///   success anywhere in the mesh).
    /// - `"stale"` — succeeded before, but in an earlier round.
    /// - `"failed"` — last attempt failed AFTER the last success (or
    ///   has never succeeded but did fail). Diagnostic only; does
    ///   NOT affect selection.
    /// - `"untested"` — the picker has never successfully connected
    ///   AND has never failed; it's in `known` purely as the
    ///   optimistic-default seed entry.
    ///
    /// Stable read — each map is cloned under its own lock and
    /// released before the next, so no two picker locks are ever held
    /// at once.
    pub fn liveness_snapshot(&self) -> Vec<NablaNodeLiveness> {
        let last_ok: HashMap<String, u64> = self.last_ok.lock().unwrap().clone();
        let last_fail: HashMap<String, u64> = self.last_fail.lock().unwrap().clone();
        let known: Vec<String> = self.known.lock().unwrap().clone();

        let newest_ok = last_ok.values().copied().max().unwrap_or(0);
        let green_floor = newest_ok.saturating_sub(ROUND_WINDOW_SECS);

        let mut out: Vec<NablaNodeLiveness> = Vec::with_capacity(known.len());
        for addr in known {
            let ok = last_ok.get(&addr).copied().unwrap_or(0);
            let fail = last_fail.get(&addr).copied().unwrap_or(0);
            let (state, last_ok_secs, dead_since_secs) = match (ok, fail) {
                (0, 0) => ("untested", 0, 0),
                (_, f) if f > ok => ("failed", ok, f),
                (o, _) if o >= green_floor => ("connected", o, 0),
                (o, _) => ("stale", o, 0),
            };
            out.push(NablaNodeLiveness {
                address: addr,
                state,
                last_ok_secs,
                dead_since_secs,
            });
        }
        out
    }

    /// Random pick from the full known set. `None` only if `known`
    /// is empty.
    pub fn pick(&self) -> Option<String> {
        self.pick_n(1).into_iter().next()
    }

    /// KI#34 WI6 — the genesis-anchor addresses (construction-time seeds). A
    /// §4.6 consultation MUST include ≥1 of these so a poisoned hint cache
    /// cannot fully eclipse the receiver. See the `anchors` field for the
    /// restart-pollution gap. Empty only if the picker was built from an empty
    /// seed list (which `setup()` already rejects).
    pub fn anchor_addrs(&self) -> Vec<String> {
        self.anchors.clone()
    }

    /// KI#34 WI6 — a uniformly-random genesis anchor (or `None` if the seed set
    /// is empty). Random so a forced-anchor consultation spreads load across the
    /// operator's seeds instead of always hammering the first one; security is
    /// identical for any anchor (all are equally operator-trusted).
    pub fn pick_anchor(&self) -> Option<String> {
        shuffled(self.anchors.clone()).into_iter().next()
    }

    /// Up to `n` distinct random addresses drawn uniformly from the
    /// full `known` set. Returns fewer than `n` if `known` has fewer
    /// entries.
    ///
    /// Selection does NOT consult `last_ok` / `last_fail` — every
    /// known address is equally eligible on every pick. A flaky or
    /// recently-failed node is picked with the same probability as
    /// a healthy one; this is intentional (task #62: remove the
    /// `DEAD_GRACE_SECS` re-admit gate that could shrink the
    /// selection set if a future `SdkError` ever classified
    /// `Recovery::Retry` against a healthy node). Failure handling
    /// lives in the caller (`fan_out_nabla`) and the diagnostic UI.
    pub fn pick_n(&self, n: usize) -> Vec<String> {
        if n == 0 {
            return Vec::new();
        }
        let mut pool: Vec<String> = shuffled(self.known.lock().unwrap().clone());
        pool.truncate(n);
        pool
    }

    /// Record that `addr` responded successfully. Stamps `last_ok`
    /// for diagnostic UI; does NOT affect selection (see `pick_n`).
    /// Ensures the address is present in `known` (idempotent).
    pub fn mark_alive(&self, addr: &str) {
        self.last_ok
            .lock()
            .unwrap()
            .insert(addr.to_string(), now_secs());

        let mut known = self.known.lock().unwrap();
        if !known.iter().any(|a| a == addr) {
            known.push(addr.to_string());
            // Don't persist on every mark_alive — too noisy. The
            // throttled `maybe_persist` at the end of a batch picks
            // up newly-promoted entries.
        }
    }

    /// Record that `addr` failed (connect / send / read / decode).
    /// Stamps `last_fail` for diagnostic UI; does NOT remove from
    /// selection (see `pick_n`). The address stays in `known` so
    /// future picks may try it again — recovery happens by picks
    /// themselves, not by a separate promotion ceremony.
    pub fn mark_dead(&self, addr: &str) {
        self.last_fail
            .lock()
            .unwrap()
            .insert(addr.to_string(), now_secs());
    }

    /// Add a peer address discovered in a Nabla response (e.g. from
    /// `validator_hints`, redirect target, or `referrals` field).
    /// Idempotent — duplicates are dropped silently.
    pub fn add_hint(&self, addr: &str) {
        if addr.is_empty() {
            return;
        }
        let mut known = self.known.lock().unwrap();
        if known.iter().any(|a| a == addr) {
            return;
        }
        known.push(addr.to_string());
    }

    /// Snapshot of the full known set. For tests + diagnostics.
    /// (Pre-task-#62 this returned only the "alive" bucket; the new
    /// stateless picker has no alive/dead distinction so this returns
    /// every address the picker knows about. Callers iterating to
    /// probe individual nodes — `sdk_probe_all_nabla_nodes` — get
    /// the expanded behaviour they want: even formerly-failed nodes
    /// are re-probed each pass.)
    pub fn alive_snapshot(&self) -> Vec<String> {
        self.known.lock().unwrap().clone()
    }

    /// Append any newly-discovered Nabla nodes to `hint_file`.
    /// Throttled — at most once per `PERSIST_THROTTLE_SECS`; safe to
    /// call on every successful op. Append-only: hand-edited lines
    /// (names, pinned pubkeys, extra carriers, `#` comments) are never
    /// rewritten — discovery only ever grows the file.
    pub fn maybe_persist(&self) {
        let now = now_secs();
        let mut last = self.last_persist.lock().unwrap();
        if now.saturating_sub(*last) < PERSIST_THROTTLE_SECS {
            return;
        }
        *last = now;
        drop(last);
        let _ = self.append_discovered_hints();
    }

    /// Append a `"name", "pubkey", "carriers"` record for every known
    /// address not yet in `hint_file`. The file is never truncated or
    /// rewritten, so hand-edited content is preserved verbatim. A
    /// discovered node has no pinned pubkey (empty field); its only
    /// known carrier is the TCP address.
    fn append_discovered_hints(&self) -> std::io::Result<()> {
        use std::io::Write;
        let known = self.known.lock().unwrap().clone();
        let mut to_append = String::new();
        let mut newly: Vec<String> = Vec::new();
        {
            let names = self.names.lock().unwrap();
            let in_file = self.in_file.lock().unwrap();
            for addr in &known {
                if in_file.contains(addr) {
                    continue;
                }
                let name = names.get(addr).map(String::as_str).unwrap_or(DISCOVERED_NAME);
                to_append.push('"');
                to_append.push_str(name);
                to_append.push_str("\", \"\", \"TCP:");
                to_append.push_str(addr);
                to_append.push_str("\"\n");
                newly.push(addr.clone());
            }
        }
        if to_append.is_empty() {
            return Ok(());
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.hint_file)?;
        f.write_all(to_append.as_bytes())?;
        // Mark as on-disk only after a successful append.
        let mut in_file = self.in_file.lock().unwrap();
        for addr in newly {
            in_file.insert(addr);
        }
        Ok(())
    }
}

// ── Fan-out helper ────────────────────────────────────────────────

/// Pick up to `n` Nabla nodes from `picker` and invoke `op` against
/// each in sequence. Returns one `Result` per attempt, in pick order.
/// Side-effects on the picker:
///   - On `Ok(_)`: `mark_alive(addr)`.
///   - On `Err(_)`: `mark_dead(addr)`.
///
/// After all attempts, calls `picker.maybe_persist()` to flush any
/// alive-set changes to disk (throttled internally).
///
/// The caller decides what counts as success — typically `≥ 1 Ok`
/// for register-style writes (per the "push to 3, lose 1-2 OK" rule
/// from CLAUDE.md / YPX-002 §3 redundancy story), or `≥ 2 Ok` for
/// §4 verify (majority of the queried set).
///
/// Sequential, not parallel. For witness-bound flows where one Nabla
/// op is preceded by a 60-second witness round, 3 × ~100 ms sequential
/// TCP calls don't matter. Going parallel adds thread-spawn, cancel,
/// and collation complexity that's not worth it until soak data shows
/// it's the bottleneck.
pub fn fan_out_nabla<F, R, N>(
    picker: &NablaPicker,
    nabla: &N,
    n: usize,
    op: F,
) -> Vec<crate::SdkResult<R>>
where
    F: Fn(&N, &str) -> crate::SdkResult<R>,
    N: crate::NablaTransport,
{
    let addrs = picker.pick_n(n);
    let mut results: Vec<crate::SdkResult<R>> = Vec::with_capacity(addrs.len());
    for addr in &addrs {
        match op(nabla, addr) {
            Ok(r) => {
                picker.mark_alive(addr);
                results.push(Ok(r));
            }
            Err(e) => {
                // Distinguish "node is dead" from "node responded but
                // rejected our request". Only the former should mark
                // the node dead — a CONFLICT or DUPLICATE response is
                // protocol-valid and tells us nothing about node
                // health. We use the SdkError's recovery hint as the
                // proxy: retryable errors (NetworkTimeout, etc.) →
                // mark dead; fatal/business errors → leave node alive.
                // Retry-recovery errors (NetworkTimeout, transient
                // socket failures, RetryAfter) mean "the node didn't
                // do its job" → mark dead. Fatal-recovery errors
                // (CONFLICT, DUPLICATE, business-rule rejections)
                // mean "the node did its job, the answer is no" →
                // leave it alive.
                use axiom_sdk_core::Recovery;
                if matches!(e.recovery, Recovery::Retry | Recovery::RetryAfter(_)) {
                    picker.mark_dead(addr);
                }
                results.push(Err(e));
            }
        }
    }
    picker.maybe_persist();
    results
}

// ── helpers ───────────────────────────────────────────────────────

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Fisher-Yates shuffle seeded from `getrandom`. Same algorithm the
/// pre-picker call sites used inline.
fn shuffled<T>(mut v: Vec<T>) -> Vec<T> {
    if v.len() <= 1 {
        return v;
    }
    let mut rng_bytes = [0u8; 8];
    let _ = getrandom::getrandom(&mut rng_bytes);
    let mut seed = u64::from_le_bytes(rng_bytes);
    for i in (1..v.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = (seed as usize) % (i + 1);
        v.swap(i, j);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picker_with(addrs: &[&str]) -> NablaPicker {
        NablaPicker::new_from_addrs(
            addrs.iter().map(|s| s.to_string()).collect(),
            PathBuf::from("/tmp/nabla_picker_test_unused"),
        )
    }

    #[test]
    fn pick_returns_member_of_seed() {
        let p = picker_with(&["a:1", "b:2", "c:3"]);
        let got = p.pick().unwrap();
        assert!(["a:1", "b:2", "c:3"].contains(&got.as_str()));
    }

    #[test]
    fn pick_n_returns_distinct() {
        let p = picker_with(&["a:1", "b:2", "c:3", "d:4"]);
        let got = p.pick_n(3);
        assert_eq!(got.len(), 3);
        // distinct
        let mut sorted = got.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 3);
    }

    #[test]
    fn anchors_are_construction_seeds_and_survive_discovery() {
        // WI6: the anchor set is the construction-time seed list, captured
        // before any gossip-discovered node is merged into `known`.
        let p = picker_with(&["seed-a:1", "seed-b:2"]);
        let mut anchors = p.anchor_addrs();
        anchors.sort();
        assert_eq!(anchors, vec!["seed-a:1".to_string(), "seed-b:2".to_string()]);

        // A discovered node joins `known` (mark_alive adds it) but must NOT
        // become an anchor — otherwise a flooded hint cache would dilute the
        // trust root it's meant to guarantee.
        p.mark_alive("attacker-discovered:9");
        let mut after = p.anchor_addrs();
        after.sort();
        assert_eq!(after, vec!["seed-a:1".to_string(), "seed-b:2".to_string()],
            "discovery must not expand the anchor set");
        assert!(p.known.lock().unwrap().iter().any(|a| a == "attacker-discovered:9"),
            "but it IS pickable as a normal node");

        // pick_anchor always returns one of the seeds.
        let a = p.pick_anchor().unwrap();
        assert!(["seed-a:1", "seed-b:2"].contains(&a.as_str()));
    }

    #[test]
    fn pick_n_more_than_available_returns_what_we_have() {
        let p = picker_with(&["a:1", "b:2"]);
        let got = p.pick_n(5);
        assert_eq!(got.len(), 2);
    }

    /// Task #62: `mark_dead` no longer removes from the selection pool.
    /// It only records `last_fail` for the diagnostic UI. The previous
    /// `mark_dead_removes_from_pick_immediately` test asserted the old
    /// selection-coupled behaviour and was invalidated by the design
    /// change — see module-level comment for rationale.
    #[test]
    fn mark_dead_records_diagnostic_fail_without_excluding_from_picks() {
        let p = picker_with(&["a:1", "b:2"]);
        p.mark_dead("a:1");
        // pick_n must still see BOTH addresses — selection is stateless.
        let mut got: Vec<String> = (0..20).filter_map(|_| p.pick()).collect();
        got.sort();
        got.dedup();
        assert!(got.contains(&"a:1".to_string()),
            "a:1 must remain eligible after mark_dead (task #62 invariant)");
        assert!(got.contains(&"b:2".to_string()));
        // But last_fail must be stamped for the UI.
        assert!(p.last_fail.lock().unwrap().contains_key("a:1"));
    }

    /// `mark_alive` stamps `last_ok` (for UI) and ensures the address
    /// is in `known` (idempotent). It does not "promote" anything
    /// because there's no demotion in the new model.
    #[test]
    fn mark_alive_stamps_last_ok_and_inserts_if_missing() {
        let p = picker_with(&["a:1"]);
        p.mark_alive("z:9"); // not in seed — gets added
        let snap = p.alive_snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().any(|a| a == "z:9"));
        assert!(p.last_ok.lock().unwrap().contains_key("z:9"));
    }

    #[test]
    fn add_hint_appends_new_addr() {
        let p = picker_with(&["a:1"]);
        p.add_hint("z:9");
        let snap = p.alive_snapshot();
        assert!(snap.iter().any(|a| a == "z:9"));
        assert_eq!(snap.len(), 2);
    }

    #[test]
    fn add_hint_dedups() {
        let p = picker_with(&["a:1"]);
        p.add_hint("a:1");
        p.add_hint("a:1");
        assert_eq!(p.alive_snapshot().len(), 1);
    }

    /// Task #62: a hint for an address that previously failed STILL
    /// joins `known`. Pre-task-#62 the `dead` bucket gated this; the
    /// rationale was "don't auto-promote until it answers". The new
    /// model picks the failed node naturally — selection is the probe.
    /// The previous `add_hint_skips_dead` test asserted the gated
    /// behaviour and is replaced here.
    #[test]
    fn add_hint_after_mark_dead_still_inserts() {
        let p = picker_with(&["a:1"]);
        p.mark_dead("z:9");           // diagnostic-only fail record
        p.add_hint("z:9");            // hint arrives later
        let snap = p.alive_snapshot();
        assert!(snap.iter().any(|a| a == "z:9"),
            "an address previously marked dead must still be eligible \
             after add_hint (task #62 invariant)");
    }

    #[test]
    fn pick_n_zero_returns_empty() {
        let p = picker_with(&["a:1"]);
        assert!(p.pick_n(0).is_empty());
    }

    /// Task #62: with selection decoupled from liveness, a node that
    /// has only been failed (never succeeded) is still picked. The
    /// previous `dead_past_grace_falls_through_as_last_resort` test
    /// asserted that pre-task-#62 the failed bucket was tried only
    /// after grace — that gate is gone.
    #[test]
    fn failed_node_remains_pickable_immediately() {
        let p = picker_with(&["only:1"]);
        p.mark_dead("only:1"); // dead-stamped right now
        // No grace window any more — pool of 1, pick must return it.
        assert_eq!(p.pick().as_deref(), Some("only:1"));
    }

    #[test]
    fn liveness_snapshot_classifies_four_states() {
        let p = picker_with(&["a:1", "b:2", "c:3", "d:4"]);
        let state_of = |snap: &[NablaNodeLiveness], addr: &str| -> Option<&'static str> {
            snap.iter().find(|l| l.address == addr).map(|l| l.state)
        };

        // c:3 is never touched — sits in `known` as the optimistic
        // default but has never been reached.
        let snap = p.liveness_snapshot();
        assert_eq!(state_of(&snap, "c:3"), Some("untested"));

        // a:1 succeeds now → most recent round.
        p.mark_alive("a:1");
        // b:2 succeeded a round ago — inject an older success stamp.
        let now = now_secs();
        p.last_ok
            .lock()
            .unwrap()
            .insert("b:2".to_string(), now.saturating_sub(ROUND_WINDOW_SECS + 60));
        // d:4 fails.
        p.mark_dead("d:4");

        let snap = p.liveness_snapshot();
        assert_eq!(state_of(&snap, "a:1"), Some("connected"));
        assert_eq!(state_of(&snap, "b:2"), Some("stale"));
        assert_eq!(state_of(&snap, "c:3"), Some("untested"));
        assert_eq!(state_of(&snap, "d:4"), Some("failed"));
    }

    /// `last_fail > last_ok` → "failed", `last_ok > last_fail` →
    /// "connected"/"stale" depending on round window. Verifies the
    /// classifier flips correctly when a flaky node oscillates.
    #[test]
    fn liveness_snapshot_failed_state_flips_back_to_connected_on_recovery() {
        let p = picker_with(&["a:1"]);
        p.mark_alive("a:1"); // ok at t=now
        std::thread::sleep(std::time::Duration::from_millis(1100));
        p.mark_dead("a:1");  // fail at t=now+1s → state = "failed"
        let snap = p.liveness_snapshot();
        let l = snap.iter().find(|l| l.address == "a:1").unwrap();
        assert_eq!(l.state, "failed");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        p.mark_alive("a:1"); // ok at t=now+2s → state = "connected"
        let snap = p.liveness_snapshot();
        let l = snap.iter().find(|l| l.address == "a:1").unwrap();
        assert_eq!(l.state, "connected");
    }

    #[test]
    fn append_only_write_back_preserves_hand_edited_lines() {
        use std::io::Write;
        // A hand-edited seed file: a comment plus an alpha line with a
        // pinned pubkey and an extra carrier.
        let path = std::env::temp_dir()
            .join(format!("axiom-picker-test-{}.list", now_secs()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(
                b"# hand-edited\n\
                  \"alpha\", \"aa11\", \"TCP:127.0.0.1:7300, email:x@y\"\n",
            ).unwrap();
        }
        // Picker seeded with alpha; it then discovers a new node.
        let seed = vec![axiom_sdk_core::app::NablaNodeHint {
            name: "alpha".to_string(),
            ed25519_pk: None,
            carriers: vec!["TCP:127.0.0.1:7300".to_string()],
        }];
        let picker = NablaPicker::new(seed, path.clone());
        picker.add_hint("127.0.0.1:7399");
        picker.append_discovered_hints().unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        // The hand-edited line + comment are untouched (pubkey, carrier).
        assert!(body.contains("# hand-edited"));
        assert!(body.contains("\"alpha\", \"aa11\", \"TCP:127.0.0.1:7300, email:x@y\""));
        // The discovered node was appended.
        assert!(body.contains("TCP:127.0.0.1:7399"));
        // The seed node was NOT re-appended — exactly one alpha line.
        assert_eq!(body.matches("127.0.0.1:7300").count(), 1);

        let _ = std::fs::remove_file(&path);
    }
}
