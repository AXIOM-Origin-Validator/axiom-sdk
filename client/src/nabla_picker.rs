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
//! # Selection policy: decaying-penalty avoid over `known`
//!
//! Selection is **random over the `known` set, deprioritising addresses
//! that recently failed to connect** and fading that avoidance back over
//! a window. `pick` / `pick_n` prefer addresses whose decayed penalty is
//! below the block threshold; a blocked address is only ever a
//! **last-resort** candidate (never hard-excluded), so the selection set
//! can never shrink to empty.
//!
//! ## This is a faithful PORT of Nabla's peer-avoid (§6.3.7)
//!
//! The client dials Nabla nodes just as Nabla nodes dial each other, so
//! it must likewise avoid a dead address for a window — otherwise a moved
//! node's stale address stays equally pickable and half of every fan-out
//! wastes a round on a connection-refused. Nabla already solved this in
//! `nabla/src/mesh.rs` / `constants.rs` §6.3.7 (decaying latency penalty,
//! "replaces a binary cooldown"); this module **mirrors that mechanism**
//! rather than inventing a second one — same four constants, same
//! bump-on-failure / decay-per-tick / block-threshold / cap shape. The
//! only adaptation is unit: the client has no tick loop, so the decay is
//! applied lazily against elapsed wall-seconds, treating one Nabla tick
//! as `PENALTY_TICK_SECS` so the avoid **window matches Nabla exactly**
//! (~32 min after a single failure, ~51 min for a chronic offender).
//! Keep the four values in sync with Nabla §6.3.7. This is a best-effort
//! liveness heuristic, not a security boundary (RULE 5) — a drift only
//! changes the avoid window, never a consensus/fund outcome, which is why
//! a documented mirror is acceptable where a shared crate would force a
//! cross-layer dependency for four `f32`s.
//!
//! ## History: task #62 removed this, and why it's back (2026-08-12)
//!
//! Task #62 (2026-05-28) *removed* the earlier `alive`/`dead` split
//! (gated by `DEAD_GRACE_SECS = 60`) on the reasoning that the dead
//! bucket "was almost never populated" and carried a **latent edge
//! case**: if a future `SdkError` against a *healthy* node were ever
//! classified `Recovery::Retry`, that node would be evicted and the
//! surviving set would shrink. Both premises are now addressed:
//! - **The dead bucket IS populated for a moved node** — its old address
//!   is genuinely connection-refused (the zeta Taiwan cutover, 2026-08).
//!   "Almost never" was never "never," and the case that matters most —
//!   a validator/citizen changing IP — is exactly the one that populates
//!   it.
//! - **The latent edge case is closed at the caller.** `fan_out_nabla`
//!   already maps ONLY `Recovery::Retry` / `RetryAfter` to `mark_dead`;
//!   a business rejection (CONFLICT / DUPLICATE / reader-redirect) does
//!   NOT mark dead. So the avoid keys only on genuine connectivity
//!   failure, and — because a blocked address stays a last-resort pick —
//!   the selection set structurally cannot shrink to empty even if every
//!   address were penalised at once.
//!
//! ## Diagnostic surface preserved
//!
//! `mark_alive` and `mark_dead` still update `last_ok` and `last_fail`
//! so the 4-state UI classification (`connected` / `stale` / `failed`
//! / `untested`) keeps working; those maps feed `liveness_snapshot`. The
//! new avoid keys on a *separate* `penalty` map, so the diagnostic
//! classification is unchanged and the Mac wallet's
//! `sdk_probe_all_nabla_nodes` FFI path (which iterates
//! `alive_snapshot`, the full `known` set) still probes every node.
//! ⚠ WHY DEAD-NODE AVOIDANCE LIVES HERE, AND MUST NOT BE COPIED TO VALIDATORS.
//!
//! This picker deliberately learns which Nabla nodes are dead and routes around
//! them (KI#96 durable rotation: chronic death persists across forks, the node is
//! dropped, then returns after a cooldown). That is correct HERE because a Nabla
//! node is the ONE network destination the SDK reaches directly — txid
//! registration and §4.6 verification are protocol-mandatory, so the SDK owns
//! dead-Nabla handling by necessity.
//!
//! It is NOT a precedent for validators. Validators are reached THROUGH carriers
//! (TOT/email/…), so which ones are usable is the CLIENT's policy, not the SDK's
//! — see YP-SDK §5.1/§6.5 and the marker on
//! `axiom_sdk_core::send::select_validators`. Mirroring this file for validators
//! was KI#98's first draft and is the wrong layer (design decision 2026-08-19).
//!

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

// ── §6.3.7 decaying avoid penalty — MIRROR of nabla/src/constants.rs ──
// A deliberate copy of Nabla's peer-avoid mechanism (§6.3.7), ported to
// the client picker because the SDK also dials Nabla nodes and must
// likewise avoid a dead address for a window. Keep these four values in
// sync with Nabla's `LATENCY_PENALTY_*`. See the module-level comment for
// why a documented mirror (not a shared crate) is the right call here.
/// Penalty added each time an address fails to connect (Nabla
/// `LATENCY_PENALTY_ON_PRUNE`).
const PENALTY_ON_FAIL: f32 = 1.0;
/// Per-tick multiplicative decay (Nabla `LATENCY_PENALTY_DECAY`). Applied
/// lazily against elapsed wall-seconds / `PENALTY_TICK_SECS`.
const PENALTY_DECAY_PER_TICK: f32 = 0.994;
/// Seconds per Nabla tick (`TICK_INTERVAL_SECS`) — the unit the decay is
/// denominated in, so the client's avoid window matches Nabla's (~32 min
/// after one failure, ~51 min maxed). A tick is a whole unit: elapsed
/// wall-time is floored to an integer tick count (you cannot have a tick
/// under 1), so the decay applies exactly one `PENALTY_DECAY_PER_TICK`
/// multiply per elapsed tick — identical to Nabla's once-per-tick loop.
const PENALTY_TICK_SECS: u64 = 5;
/// `pick_n` deprioritises an address whose decayed penalty exceeds this
/// (Nabla `LATENCY_PENALTY_GRAFT_BLOCK`) — still a LAST-resort candidate
/// if nothing clearer exists.
const PENALTY_BLOCK: f32 = 0.1;
/// Cap on accumulated penalty (Nabla `LATENCY_PENALTY_MAX`) — even a
/// chronic offender is re-evaluated within a bounded time; a preference,
/// never a permanent ban.
const PENALTY_MAX: f32 = 4.0;

/// Chronic-death removal (design ruling, 2026-08-17: "if it still dies, remove it from
/// the list"). A node marked dead this many times WITHOUT a recovery in between
/// is REMOVED from the candidate `known` set — not merely deprioritised — so the
/// register stops re-dialling it every time the penalty decays back. Counts the
/// avoid→bring-back→die cycles, so ≈ `REMOVE_AFTER_DEATHS` wasted retries max.
const REMOVE_AFTER_DEATHS: u32 = 4;
/// A removed node is held out this long; after it, its death count is forgotten
/// and it is given a fresh chance (one retry). Much longer than the
/// penalty-decay window (which handles transient blips) — this is for nodes that
/// are genuinely down, which in a real network may still come back later.
const REMOVAL_COOLDOWN_SECS: u64 = 3600;

/// Process-global picker for one Nabla mesh. Owned by `runtime()`;
/// every Nabla call site reads `runtime().nabla_picker`.
pub struct NablaPicker {
    /// The full set of addresses the picker knows about. `pick` /
    /// `pick_n` draw from this at random, deprioritising addresses whose
    /// decayed `penalty` is above the block threshold (see `penalty`).
    /// Ordered by insertion (for stable iteration in tests).
    ///
    /// Pre-task-#62 there were separate `alive` and `dead` buckets;
    /// `pick_n` filtered to alive only, with a `DEAD_GRACE_SECS`
    /// re-admit gate. Task #62 collapsed those into this one set; the
    /// avoid is now a soft, decaying deprioritisation on top of `known`
    /// (a faithful port of Nabla §6.3.7) rather than a hard bucket split
    /// — see the module-level comment for the full history.
    known: Mutex<Vec<String>>,
    /// Last *successful* connect epoch per address — written by
    /// `mark_alive`. Diagnostic only: read by `liveness_snapshot`,
    /// never consulted by `pick_n`. An address absent from this map
    /// has never been successfully reached.
    last_ok: Mutex<HashMap<String, u64>>,
    /// §6.3.7 avoid penalty per address (MIRROR of Nabla `mesh.rs`):
    /// `mark_dead` bumps it by `PENALTY_ON_FAIL` (capped `PENALTY_MAX`),
    /// `mark_alive` clears it, and it decays continuously toward zero.
    /// Stored as `(penalty, last_update_secs)`; the decay is applied
    /// lazily from `last_update_secs` on every read/write (there is no
    /// tick loop client-side). `pick_n` consults the *decayed* value to
    /// deprioritise — but never to hard-exclude — an address. In-memory
    /// only, like Nabla's: a restart re-probes from a clean slate.
    penalty: Mutex<HashMap<String, (f32, u64)>>,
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
    /// Consecutive-death counter per address `(deaths, last_death_secs)`,
    /// persisted in the avoid sidecar. Distinct from `penalty` (which decays
    /// fast to handle transient blips): this is monotonic across the
    /// avoid→bring-back→die cycle, so a CHRONICALLY dead node — one that keeps
    /// failing every time the decay brings it back — is REMOVED from `known`
    /// after REMOVE_AFTER_DEATHS rather than re-dialled forever. Reset on a
    /// success (mark_alive) and forgotten after REMOVAL_COOLDOWN_SECS, so a
    /// node that truly recovers is given a fresh chance (real network: a node
    /// that went offline may come back).
    deaths: Mutex<HashMap<String, (u32, u64)>>,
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
        let picker = NablaPicker {
            known: Mutex::new(addrs),
            last_ok: Mutex::new(HashMap::new()),
            last_fail: Mutex::new(HashMap::new()),
            penalty: Mutex::new(HashMap::new()),
            names: Mutex::new(name_map),
            hint_file,
            last_persist: Mutex::new(0),
            in_file: Mutex::new(in_file),
            deaths: Mutex::new(HashMap::new()),
            anchors,
        };
        // Load the DURABLE removal state so a node that kept dying in a
        // previous process (a soak fork / a wallet restart) stays REMOVED until
        // its cooldown elapses, rather than being re-dialled cold every time.
        // Only the chronic death-count/removal is durable — the fast-decaying
        // penalty is in-memory, so a merely-busy recorder is never persistently
        // deprioritised (that shrank the register quorum and stranded wallets).
        picker.load_avoid_state();
        picker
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
        // Clone each map under its own lock and release before the next —
        // never hold two picker locks at once (same discipline as
        // `liveness_snapshot`).
        let known: Vec<String> = self.known.lock().unwrap().clone();
        let penalties: HashMap<String, (f32, u64)> = self.penalty.lock().unwrap().clone();
        let now = now_secs();

        // Partition `known` by decayed penalty: `blocked` = above the
        // §6.3.7 block threshold, `clear` = everything else. A moved
        // node's stale (connection-refused) address accumulates penalty
        // and lands in `blocked`; its live address stays `clear`.
        let (blocked, clear): (Vec<String>, Vec<String>) =
            known.into_iter().partition(|addr| {
                penalties
                    .get(addr)
                    .map(|&(v, last)| decayed_penalty(v, last, now) > PENALTY_BLOCK)
                    .unwrap_or(false)
            });

        // Prefer clear addresses; append blocked ones only as a
        // LAST-resort if we still need more (this is the task #62
        // invariant preserved — the selection set can never shrink to
        // empty, even if every address is penalised at once). Both tiers
        // shuffled so load spreads within a tier.
        let mut pool = shuffled(clear);
        if pool.len() < n {
            pool.extend(shuffled(blocked));
        }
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

        // A successful connect clears any accumulated avoid penalty — the
        // address demonstrably works, so stop deprioritising it. (Nabla
        // has no explicit success signal and relies on decay alone; the
        // client gets a definite Ok, so it can clear immediately. This
        // also means a moved node's NEW address is never penalised for
        // its OLD address's failures — they are distinct map keys.)
        self.penalty.lock().unwrap().remove(addr);
        // Recovery clears the chronic-death history too — a node that answers
        // again gets a clean slate (it is no longer a removal candidate).
        let had_deaths = self.deaths.lock().unwrap().remove(addr).is_some();

        let mut known = self.known.lock().unwrap();
        if !known.iter().any(|a| a == addr) {
            // A previously-REMOVED node that answered again (re-discovered +
            // retried after its cooldown) is welcomed straight back.
            known.push(addr.to_string());
        }
        drop(known);
        // Persist only when a real state change happened (a node that had a
        // death record just recovered) — avoids a write on every routine ok.
        if had_deaths {
            self.save_avoid_state();
        }
    }

    /// Record that `addr` failed (connect / send / read / decode).
    /// Stamps `last_fail` for diagnostic UI; does NOT remove from
    /// selection (see `pick_n`). The address stays in `known` so
    /// future picks may try it again — recovery happens by picks
    /// themselves, not by a separate promotion ceremony.
    pub fn mark_dead(&self, addr: &str) {
        let now = now_secs();
        self.last_fail
            .lock()
            .unwrap()
            .insert(addr.to_string(), now);

        // §6.3.7: bump the decaying avoid penalty (capped) so `pick_n`
        // deprioritises this address for a window. Decay any prior value
        // to `now` first, then add — a chronic offender accumulates and
        // stays avoided longer, a one-off blip fades fast. Callers gate
        // this to genuine connectivity failures (`fan_out_nabla` only
        // marks dead on `Recovery::Retry`/`RetryAfter`, never on a
        // business rejection), so the penalty keys on dead-address, not
        // on "the node said no".
        self.bump_penalty(addr, now);

        // Chronic-death tracking: bump the monotonic death counter. Once a node
        // has died REMOVE_AFTER_DEATHS times without a recovery clearing it,
        // REMOVE it from `known` so the register stops re-dialling it every time
        // the penalty decays back. It returns after REMOVAL_COOLDOWN_SECS
        // (enforced in load_avoid_state) — a node that went offline may recover.
        let deaths = {
            let mut d = self.deaths.lock().unwrap();
            let e = d.entry(addr.to_string()).or_insert((0, now));
            e.0 = e.0.saturating_add(1);
            e.1 = now;
            e.0
        };
        if deaths >= REMOVE_AFTER_DEATHS {
            let mut known = self.known.lock().unwrap();
            if let Some(pos) = known.iter().position(|a| a == addr) {
                known.remove(pos);
                eprintln!(
                    "[picker] removing chronically-dead nabla {} after {} deaths \
                     — returns in <={}s if it recovers",
                    addr, deaths, REMOVAL_COOLDOWN_SECS
                );
            }
        }
        // Persist the death-count/removal state (NOT the penalty) so the NEXT
        // process starts knowing which nodes are chronically dead, without
        // durably deprioritising a merely-busy one.
        self.save_avoid_state();
    }

    /// F-4 (Fable review 2026-10-01) — `addr` answered, but ALONE signed `Held`
    /// for an origin other nodes vouch (`inherited_sweep::select_with_avoid`).
    /// Bump the SAME decaying avoid penalty `mark_dead` uses so the next sweep's
    /// `pick_n` asks OTHER nodes ("re-ask others next round"). Unlike
    /// `mark_dead` it does NOT count a death (the node is alive — it may be
    /// lying, or alone in holding a fork) and persists nothing: a preference,
    /// never a ban. A later successful contact clears it (`mark_alive`), which
    /// only happens if no clear node was left to pick. Convenience (RULE 5) —
    /// Core never settles on fewer than 2 agreeing spliced attestations anyway.
    pub fn mark_disagreeing(&self, addr: &str) {
        self.bump_penalty(addr, now_secs());
    }

    /// The ONE §6.3.7 penalty bump (decay any prior value to `now`, add, cap) —
    /// `mark_dead` and `mark_disagreeing` share it.
    fn bump_penalty(&self, addr: &str, now: u64) {
        let mut pen = self.penalty.lock().unwrap();
        let entry = pen.entry(addr.to_string()).or_insert((0.0, now));
        let decayed = decayed_penalty(entry.0, entry.1, now);
        *entry = ((decayed + PENALTY_ON_FAIL).min(PENALTY_MAX), now);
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
    /// Path of the durable avoid-state sidecar (next to the hint file).
    fn avoid_file(&self) -> PathBuf {
        let name = self
            .hint_file
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "nabla-nodes.list".to_string());
        self.hint_file.with_file_name(format!("{}.avoid", name))
    }

    /// Write the current avoid-penalty map to the sidecar, atomically
    /// (pid-suffixed temp + rename so concurrent forks never clobber a
    /// half-written file). Best effort: a failed write just means the next
    /// process re-learns the bad node the first time it dials it. Format is
    /// one line per address: `<addr> <penalty> <last_fail_secs>`.
    fn save_avoid_state(&self) {
        // Persist ONLY the chronic death-count/removal state — NOT the
        // fast-decaying penalty (which stays in-memory, per-process). This is
        // the whole point of the simplification: a transiently-slow RECORDER
        // that took one mark_dead must NOT be persistently deprioritised across
        // forks/restarts (that shrank the register quorum and stranded wallets).
        // Only a node that keeps dying (REMOVE_AFTER_DEATHS without recovering)
        // is durably removed. One line per address: `<addr> <deaths> <last_death>`.
        let deaths = self.deaths.lock().unwrap().clone();
        let mut s = String::with_capacity(deaths.len().saturating_mul(48));
        for (addr, (dc, ld)) in &deaths {
            s.push_str(addr);
            s.push(' ');
            s.push_str(&dc.to_string());
            s.push(' ');
            s.push_str(&ld.to_string());
            s.push('\n');
        }
        let path = self.avoid_file();
        // Temp derived from the TARGET file (not hint_file) + pid, so two
        // pickers writing different sidecars — or two forks writing the same
        // one — never share a temp and clobber each other's write.
        let tmp = {
            let fname = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "nabla-nodes.list.avoid".to_string());
            path.with_file_name(format!("{}.{}.tmp", fname, std::process::id()))
        };
        if std::fs::write(&tmp, s.as_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }

    /// Load ONLY the chronic death-count/removal state. The penalty is never
    /// persisted, so a fresh process always starts with every node un-penalised
    /// (recorders always available — no stale deprioritisation). A node still
    /// within its removal cooldown is dropped from `known`; past the cooldown
    /// its deaths are forgotten (fresh chance). Format: `<addr> <deaths>
    /// <last_death>`. Silently ignores a missing / garbled file.
    fn load_avoid_state(&self) {
        let path = self.avoid_file();
        let Ok(content) = std::fs::read_to_string(&path) else {
            return;
        };
        let now = now_secs();
        let mut deaths = self.deaths.lock().unwrap();
        // Addresses whose removal cooldown is still active — dropped from
        // `known` below so a chronically-dead node stays out until it may recover.
        let mut still_removed: Vec<String> = Vec::new();
        for line in content.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 3 {
                continue;
            }
            let addr = f[0].to_string();
            let dc = f[1].parse::<u32>().unwrap_or(0);
            let ld = f[2].parse::<u64>().unwrap_or(0);
            if dc >= REMOVE_AFTER_DEATHS {
                if now.saturating_sub(ld) < REMOVAL_COOLDOWN_SECS {
                    // Still chronically dead — keep it removed from `known`.
                    deaths.insert(addr.clone(), (dc, ld));
                    still_removed.push(addr);
                }
                // else: cooldown elapsed → forget the deaths (fresh chance);
                // the address stays in `known` and is retried once.
            } else if dc > 0 {
                deaths.insert(addr, (dc, ld));
            }
        }
        drop(deaths);
        if !still_removed.is_empty() {
            let mut known = self.known.lock().unwrap();
            known.retain(|a| !still_removed.contains(a));
        }
    }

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

/// Decay an avoid penalty from its last-update time to `now`. Elapsed
/// wall-time is floored to a WHOLE number of Nabla ticks (a tick is a
/// unit — never a fraction under 1), and one `PENALTY_DECAY_PER_TICK`
/// multiply is applied per elapsed tick — byte-for-byte the same curve
/// as Nabla's once-per-tick `*= LATENCY_PENALTY_DECAY` loop (§6.3.7).
/// Pure + `now`-parameterised so the decay window is unit-testable
/// without a wall-clock.
fn decayed_penalty(value: f32, last: u64, now: u64) -> f32 {
    if value <= 0.0 {
        return 0.0;
    }
    let ticks = now.saturating_sub(last) / PENALTY_TICK_SECS;
    // powi on a u32 tick count; saturate the exponent so a very old
    // stamp can't overflow i32 (the result is ~0 long before then).
    let exp = ticks.min(i32::MAX as u64) as i32;
    value * PENALTY_DECAY_PER_TICK.powi(exp)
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
        // Unique hint path per call so the durable-avoid sidecar
        // (`<hint>.avoid`, written by mark_dead/mark_alive) never bleeds
        // between concurrently-running tests.
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let uniq = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("nabla_picker_test_{}_{}.list", std::process::id(), uniq));
        let _ = std::fs::remove_file(&path);
        let mut avoid = path.clone();
        let fname = avoid.file_name().unwrap().to_string_lossy().to_string();
        avoid.set_file_name(format!("{}.avoid", fname));
        let _ = std::fs::remove_file(&avoid);
        NablaPicker::new_from_addrs(addrs.iter().map(|s| s.to_string()).collect(), path)
    }

    // Anti-regression: a SINGLE death must NOT persist across pickers. The
    // fast-decaying penalty is in-memory only — persisting it deprioritised a
    // briefly-busy RECORDER across forks and stranded wallets. A fresh picker
    // after one death still has the node in `known` with no penalty. Durable
    // avoidance happens ONLY at the chronic-removal threshold — see
    // chronically_dead_node_removed_then_returns_after_cooldown.
    #[test]
    fn single_death_does_not_persist_across_pickers() {
        let dir = std::env::temp_dir();
        let hint = dir.join(format!("nabla_1death_{}.list", std::process::id()));
        let sidecar = dir.join(format!("nabla_1death_{}.list.avoid", std::process::id()));
        let _ = std::fs::remove_file(&hint);
        let _ = std::fs::remove_file(&sidecar);

        let seed: Vec<String> = ["a:1", "b:2", "c:3"].iter().map(|s| s.to_string()).collect();
        let p1 = NablaPicker::new_from_addrs(seed.clone(), hint.clone());
        p1.mark_dead("a:1"); // one death, below REMOVE_AFTER_DEATHS

        // A fresh picker must still know a:1 and NOT carry any penalty for it.
        let p2 = NablaPicker::new_from_addrs(seed.clone(), hint.clone());
        assert!(
            p2.known.lock().unwrap().iter().any(|a| a == "a:1"),
            "a single death must not drop a node from a fresh picker's known set"
        );
        assert!(
            p2.penalty.lock().unwrap().is_empty(),
            "the fast-decaying penalty must NOT persist across pickers (in-memory only)"
        );

        let _ = std::fs::remove_file(&hint);
        let _ = std::fs::remove_file(&sidecar);
    }

    // Stage 3 (design decision): a node that keeps dying is REMOVED from the list, and
    // RETURNS after the cooldown (a node that went offline may come back).
    #[test]
    fn chronically_dead_node_removed_then_returns_after_cooldown() {
        let dir = std::env::temp_dir();
        let hint = dir.join(format!("nabla_rm_test_{}.list", std::process::id()));
        let sidecar = dir.join(format!("nabla_rm_test_{}.list.avoid", std::process::id()));
        let _ = std::fs::remove_file(&hint);
        let _ = std::fs::remove_file(&sidecar);
        let seed: Vec<String> = ["a:1", "b:2", "c:3"].iter().map(|s| s.to_string()).collect();

        // Kill a:1 REMOVE_AFTER_DEATHS times → removed from `known`.
        let p1 = NablaPicker::new_from_addrs(seed.clone(), hint.clone());
        for _ in 0..REMOVE_AFTER_DEATHS {
            p1.mark_dead("a:1");
        }
        assert!(
            !p1.known.lock().unwrap().iter().any(|a| a == "a:1"),
            "chronically-dead node must be removed from known"
        );

        // A fresh picker within the cooldown must keep it removed (persisted).
        let p2 = NablaPicker::new_from_addrs(seed.clone(), hint.clone());
        assert!(
            !p2.known.lock().unwrap().iter().any(|a| a == "a:1"),
            "removal must persist across a restart while within cooldown"
        );

        // Hand-write a removal whose last_death is beyond the cooldown → a
        // fresh picker must bring a:1 BACK (give it another chance).
        let old = now_secs().saturating_sub(REMOVAL_COOLDOWN_SECS + 60);
        std::fs::write(&sidecar, format!("a:1 0 0 {} {}\n", REMOVE_AFTER_DEATHS, old)).unwrap();
        let p3 = NablaPicker::new_from_addrs(seed.clone(), hint.clone());
        assert!(
            p3.known.lock().unwrap().iter().any(|a| a == "a:1"),
            "a node whose removal cooldown elapsed must return to known"
        );

        let _ = std::fs::remove_file(&hint);
        let _ = std::fs::remove_file(&sidecar);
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

    /// §6.3.7 port: `mark_dead` bumps a decaying avoid penalty, so a
    /// failed address is DEPRIORITISED while a clearer alternative
    /// exists — the behaviour restored on 2026-08-12 (this replaces the
    /// task #62 `..._without_excluding_from_picks` test, which asserted
    /// the removed stateless selection; see module-level comment).
    #[test]
    fn mark_dead_deprioritises_while_a_clear_alternative_exists() {
        let p = picker_with(&["a:1", "b:2"]);
        p.mark_dead("a:1");
        // With b:2 clear, every single-pick must avoid the penalised a:1.
        let got: Vec<String> = (0..50).filter_map(|_| p.pick()).collect();
        assert!(
            got.iter().all(|a| a == "b:2"),
            "a:1 is penalised and b:2 is clear — pick() must avoid a:1; got {got:?}"
        );
        // Diagnostic surface is unchanged — last_fail still stamped.
        assert!(p.last_fail.lock().unwrap().contains_key("a:1"));
    }

    /// The task #62 invariant is PRESERVED: a penalised address is only
    /// deprioritised, never hard-excluded, so if EVERY address is blocked
    /// the selection set does not shrink to empty — the last-resort tier
    /// still returns them.
    #[test]
    fn all_blocked_still_returns_last_resort_picks() {
        let p = picker_with(&["a:1", "b:2", "c:3"]);
        p.mark_dead("a:1");
        p.mark_dead("b:2");
        p.mark_dead("c:3");
        let got = p.pick_n(2);
        assert_eq!(got.len(), 2, "all-blocked must still yield picks (last-resort)");
        // And a pool of exactly one blocked address is still returned.
        let p1 = picker_with(&["only:1"]);
        p1.mark_dead("only:1");
        assert_eq!(p1.pick().as_deref(), Some("only:1"));
    }

    /// A successful connect clears the penalty immediately, so a
    /// transiently-flapping node is re-eligible the moment it answers.
    #[test]
    fn success_clears_penalty() {
        let p = picker_with(&["a:1", "b:2"]);
        p.mark_dead("a:1"); // a:1 now avoided
        p.mark_alive("a:1"); // …but it just answered → penalty cleared
        assert!(
            !p.penalty.lock().unwrap().contains_key("a:1"),
            "mark_alive must clear the avoid penalty"
        );
        // Both are clear again → both appear across many picks.
        let mut got: Vec<String> = (0..50).filter_map(|_| p.pick()).collect();
        got.sort();
        got.dedup();
        assert!(got.contains(&"a:1".to_string()) && got.contains(&"b:2".to_string()));
    }

    /// A moved node: its OLD address keeps failing (penalised), its NEW
    /// address answers (clear). `pick` must converge on the new one —
    /// the whole point of the port (the zeta Taiwan cutover).
    #[test]
    fn moved_node_new_address_preferred_over_stale() {
        let p = picker_with(&["zeta-old:7409"]);
        p.add_hint("zeta-new:7409"); // discovered via a witness response
        p.mark_dead("zeta-old:7409"); // old IP is connection-refused
        p.mark_alive("zeta-new:7409"); // new IP works
        let got: Vec<String> = (0..50).filter_map(|_| p.pick()).collect();
        assert!(
            got.iter().all(|a| a == "zeta-new:7409"),
            "must dial the live new address, not the dead old one; got {got:?}"
        );
    }

    /// The decay curve MATCHES Nabla §6.3.7 exactly: one failure
    /// (penalty 1.0) stays above the block threshold for the window and
    /// falls below it after ~380 whole ticks (~32 min at 5s/tick), and a
    /// maxed offender (4.0) clears in ~51 min. Pure-function test of the
    /// decay — no wall-clock needed.
    #[test]
    fn decay_window_matches_nabla() {
        let t0 = 1_000_000u64;
        let tick = PENALTY_TICK_SECS;
        // One failure = 1.0. Still blocked well inside the window.
        assert!(decayed_penalty(1.0, t0, t0 + 300 * tick) > PENALTY_BLOCK);
        // Falls below the block threshold by ~384 ticks (ln .1 / ln .994).
        assert!(decayed_penalty(1.0, t0, t0 + 384 * tick) < PENALTY_BLOCK);
        // Whole-tick granularity: under one tick of elapsed time, no
        // decay has been applied yet (a tick is never a fraction < 1).
        assert_eq!(decayed_penalty(1.0, t0, t0 + tick - 1), 1.0);
        // Maxed offender (4.0) clears (~51 min ≈ 615 ticks); still
        // blocked at 384 ticks where a single failure has already faded.
        assert!(decayed_penalty(PENALTY_MAX, t0, t0 + 384 * tick) > PENALTY_BLOCK);
        assert!(decayed_penalty(PENALTY_MAX, t0, t0 + 620 * tick) < PENALTY_BLOCK);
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
