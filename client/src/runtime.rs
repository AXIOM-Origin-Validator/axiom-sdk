//! SDK runtime — process-global state that needs to exist before any
//! broadcast operation runs.
//!
//! # Why explicit setup
//!
//! Two pieces of process-global state must be cached before the first
//! broadcast op:
//!
//! 1. **The Core ELF.** Lambda is mandatory-CL1 since beta33: every TX
//!    must come with a Core-signed DMAP execution proof. The SDK runs
//!    Core (the RISC-V ELF) locally via the embedded AVM to produce it.
//!    Without the ELF, the SDK would ship empty proofs and Lambda would
//!    reject every TX with the misleading "CL1: missing execution proof".
//!
//! 2. **Validator + Nabla hint files.** The wallet's network identity
//!    lives in `<app.dir()>/validators.list` (UMP `To:` addresses for
//!    witness rounds) and `<app.dir()>/nabla-nodes.list` (TCP `host:port`
//!    for Nabla register / query). These are plain text files the user
//!    edits to point at their env (loopback vs. linux-box vs. mainnet
//!    bootstrap). Per `docs/AXIOM_DESIGN_MacOSReferenceApps.md:297-313`,
//!    these are authoritative — there is no other place addresses live.
//!
//! Caching both at setup time means every broadcast op can read from a
//! `OnceLock` instead of taking address lists in its `*Config`. Missing
//! ELF or empty hint files surface as a setup-time `SdkNotInitialized`
//! error, not a network-round-trip-later mystery.
//!
//! # Usage
//!
//! ```ignore
//! // At application startup (e.g. macOS AppDelegate):
//! axiom_sdk::setup("/Users/x/Library/Application Support/Axiom")?;
//! // ... open wallets, do broadcasts, etc.
//! ```
//!
//! Inside the SDK, broadcast operations call `ensure_setup()` at entry;
//! if not initialised they return `SdkNotInitialized`.

use std::sync::{Arc, Mutex, OnceLock};

use axiom_dmap_vm::AvmInterpreter;
use axiom_sdk_core::app::{App, ProofCap, TransportDefaults, ValidatorHint};
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::hints::{CachedHint, ValidatorHintsCache};

use crate::FsStorage;

/// Process-global state established by `setup()`.
pub struct Runtime {
    /// Raw bytes of the Core ELF. Held in memory so each CL1 invocation
    /// doesn't re-read the file.
    pub elf_bytes: Vec<u8>,
    /// Path the ELF was loaded from. Surfaced in errors / diagnostics.
    pub elf_path: String,
    /// BLAKE3 of `elf_bytes`. Stamped onto every TX/Receipt this SDK
    /// builds (`tx.core_id` / `receipt.core_id`) so validators can
    /// fast-reject mismatches in CL2 Step −1.5 without running DMAP
    /// verify. ~1 ms one-time compute at setup() for a 1 MB ELF.
    /// Conceptually the SDK's equivalent of the validator's
    /// compile-time `CANONICAL_CORE_ID` constant.
    pub local_core_id: [u8; 32],
    /// App directory passed to `setup()`. Wallets live under
    /// `{app_dir}/wallets/`, hint files at `{app_dir}/{validators,nabla-nodes}.list`.
    pub app_dir: String,
    /// Parsed `<app_dir>/validators.list`. Used by every UMP send as the
    /// `To:` set for witness rounds. Never empty after a successful
    /// `setup()` — empty is a setup-time error.
    pub validators: Vec<ValidatorHint>,
    /// Parsed `<app_dir>/nabla-nodes.list`. Operator-named TCP-CBOR
    /// endpoints for Nabla register / query / cheque-claim. Never
    /// empty after `setup()`. Names come from the seed file; the
    /// UI surfaces them so users can refer to nodes as "alpha"
    /// instead of "axiom-dev.mooo.com:7300".
    pub nabla_nodes: Vec<axiom_sdk_core::app::NablaNodeHint>,
    /// TCP `host:port` list — derived from `nabla_nodes`. Kept as a
    /// `Vec<String>` shape because every Nabla-touching call site
    /// (picker, send_recv, fan_out_nabla) treats the address as the
    /// stable key. Refreshed once at `setup()`; never mutated after.
    pub nabla_tcp: Vec<String>,
    /// HTTP endpoints derived from `nabla_tcp` by `derive_http_addr`
    /// (TCP port - 1074 = HTTP port; see `sdk/src/nabla.rs`). Used by
    /// the grandfathered HTTP paths in redeem / heal until they migrate
    /// to TCP CBOR.
    pub nabla_http: Vec<String>,
    /// Transport-relay defaults from `<app_dir>/axiom.conf`. The SDK
    /// itself doesn't open SMTP/POP3 sockets (CLAUDE.md §8) — these are
    /// exposed for AxiomKiddo / similar relay daemons to read.
    pub transport_defaults: TransportDefaults,
    /// Address-selection service for all Nabla calls. Seeded from
    /// `nabla_tcp`; tracks alive/dead, randomises picks, ingests
    /// discovery hints, persists merged set back to `nabla-nodes.list`.
    /// Every Nabla-touching SDK function picks via this — no
    /// hand-rolled iteration loops anywhere.
    pub nabla_picker: crate::nabla_picker::NablaPicker,
    /// Runtime cache of validator hints learned from response
    /// payloads' `validator_hints` field (Lambda VSP + every other
    /// response per YP §27.5). Persisted to `<app_dir>/cache/
    /// validator_hints.v2.vsp` so the UI can render the live carrier
    /// set per validator without re-polling on every launch.
    pub validator_hints: Mutex<ValidatorHintsCache>,
    /// Absolute path of the on-disk hints cache. Computed once at
    /// setup time so save paths don't repeatedly stringify it.
    pub hints_cache_path: String,
    /// Process-shared AVM interpreter with a pre-compiled Cranelift JIT
    /// cache. Populated by `warm_jit()` (typically on a background
    /// thread shortly after `setup()`), reused by every `cl1::run_cl1`
    /// call thereafter. The JIT compile is the 8s lag the Mac wallet's
    /// first Send used to eat; caching the instance lets that cost
    /// amortise across the process lifetime instead of being paid per
    /// CL1 invocation.
    ///
    /// `None` until `warm_jit()` completes — `cl1::run_cl1` falls back
    /// to constructing a fresh interpreter in that window, so behaviour
    /// is never worse than pre-pre-warm.
    pub avm: OnceLock<Arc<AvmInterpreter>>,
    /// YPX-007 §9.5 / YP-SDK §5.1 (KI#125) — validators whose Core-signed ZKP
    /// qualification record this process saw in a VSP reply AND verified
    /// (`discovery::verified_zkp_qualification`). In memory; no expiry.
    pub zkp_qualified: Mutex<std::collections::BTreeSet<[u8; 32]>>,
}

impl Runtime {
    /// YP-SDK §5.1 (KI#125) — the `proof_caps` input of `select_validators`:
    /// `Zkvm` ONLY for a validator with a verified qualification record; the
    /// advertised seed/hint `proof_cap` string is informational. A fresh-slot
    /// PREFERENCE (the selector partitions, never filters).
    pub fn preferred_proof_cap(&self, id: &[u8; 32]) -> axiom_sdk_core::ProofCap {
        if self.zkp_qualified.lock().unwrap_or_else(|p| p.into_inner()).contains(id) {
            axiom_sdk_core::ProofCap::Zkvm
        } else {
            axiom_sdk_core::ProofCap::Dmap
        }
    }

    /// Validator UMP emails as a `Vec<String>`.
    pub fn validator_emails(&self) -> Vec<String> {
        self.validators
            .iter()
            .filter_map(|v| v.email().map(|e| e.to_string()))
            .collect()
    }

    /// Validator entries as `(validator_id, email, fee_rate_bps)` triples
    /// — the shape the broadcast `*Config` structs (SendConfig,
    /// RedeemConfig, HealConfig, FundConfig) consume.
    ///
    /// `validator_id` is `blake3(sphincs_pk)` — the cryptographic identity
    /// that flows through `select_validators` for S-ABR overlap matching.
    /// `email` is the UMP `To:` for transport. `fee_rate_bps` lets the
    /// caller compute the per-validator `offered_fee` at witness payload
    /// build time.
    pub fn validator_triples(&self) -> Vec<([u8; 32], String, u32)> {
        self.validators
            .iter()
            .filter_map(|v| v.email().map(|e| (v.validator_id, e.to_string(), v.fee_rate_bps)))
            .collect()
    }

    /// Filtered variant: drops validators whose `proof_cap` doesn't match
    /// the requested capability. `None` ⇒ no filter (all validators pass).
    pub fn validator_triples_filtered(
        &self,
        proof_cap_pref: Option<axiom_sdk_core::ProofCap>,
    ) -> Vec<([u8; 32], String, u32)> {
        self.validators
            .iter()
            .filter(|v| proof_cap_pref.is_none_or(|p| v.proof_cap == p))
            .filter_map(|v| v.email().map(|e| (v.validator_id, e.to_string(), v.fee_rate_bps)))
            .collect()
    }

    /// Look up a validator by its `validator_id` (`blake3(sphincs_pk)`).
    /// O(n) over the seed list; the list is single-digit short for any
    /// realistic deployment so a BTreeMap isn't worth its load-time cost.
    pub fn validator_by_id(&self, id: &[u8; 32]) -> Option<&ValidatorHint> {
        self.validators.iter().find(|v| &v.validator_id == id)
    }

    /// THE validator table — seed ∪ hints as ONE read-time view
    /// (`AXIOM_DESIGN_CarrierBoundary.md` §4.1). What the SDK KNOWS about
    /// every validator's carriers, so the application can decide which it
    /// supports. Not a third file: `validators.list` stays what axiom-dist
    /// published, the hint cache stays `cache/validator_hints.v2.vsp`.
    ///
    /// Precedence, AS BUILT:
    /// * **P1 — seed wins on identity.** A seed-listed validator's id, key,
    ///   proof cap, fee and carriers all come from the seed. A hint never
    ///   changes them (an envelope is sealed to `ed25519_pk`; a hint that could
    ///   re-key a seed validator would redirect every request meant for it).
    /// * **P2 — hints only ADD validators the seed lacks.** The design asked
    ///   for hint-added CARRIERS on seed validators "when signed by the
    ///   validator they describe". Today's hint shape (`hints.rs::CachedHint`,
    ///   YP §27.5 wire form) carries NO signature — a hint rides inside the
    ///   RESPONDING validator's signed reply, which says nothing about the
    ///   validator it describes. So, as built, hints add nothing to a seed
    ///   validator at all; the seed refreshes every launch and carries every
    ///   carrier the operator advertises. A signed self-hint is a protocol
    ///   change and is recorded as such in the design's §8.
    /// * **P3** — removal is the seed's job (wholesale replace on refresh);
    ///   hints age out on the cache's own `observed_at` eviction.
    ///
    /// Hint-only rows carry `fee_rate_bps = 0` (the hint shape has no fee) and
    /// an `ed25519_pk` that is unverified until `cross_check_vbc_keys` adopts
    /// it from a Core-verified VBC — which is why `validator_triples()` (the
    /// default CANDIDATE set) is still seed-only: a candidate needs a fee to
    /// offer. `ValidatorSource` tells the reader which row is which.
    pub fn validator_table(&self) -> Vec<(ValidatorHint, ValidatorSource)> {
        let mut out: Vec<(ValidatorHint, ValidatorSource)> =
            self.validators.iter().cloned().map(|v| (v, ValidatorSource::Seed)).collect();
        let hints = self.validator_hints.lock().unwrap_or_else(|p| p.into_inner()).snapshot();
        for c in hints {
            let h = c.hint;
            if self.validator_by_id(&h.validator_id).is_some() {
                continue; // P1/P2: the seed already describes it
            }
            out.push((ValidatorHint {
                name: h.name,
                validator_id: h.validator_id,
                ed25519_pk: h.ed25519_pk,
                proof_cap: h.proof_cap.as_deref().and_then(|s| ProofCap::parse(s).ok()).unwrap_or(ProofCap::Dmap),
                fee_rate_bps: 0,
                carriers: h.carriers,
            }, ValidatorSource::Hint));
        }
        out
    }

    /// Carrier URIs the table holds for `id` (`<scheme>:<addr>`, file order).
    /// Empty when the validator is unknown to both seed and hints.
    pub fn validator_carriers(&self, id: &[u8; 32]) -> Vec<String> {
        self.validator_table()
            .into_iter()
            .find(|(v, _)| &v.validator_id == id)
            .map(|(v, _)| v.carriers)
            .unwrap_or_default()
    }

    /// Look up a validator's Ed25519 pubkey by its UMP email address.
    /// Used by `build_email` to decide between `UmpEnvelope::Plain` and
    /// `Encrypted`: present ⇒ seal to that key, absent ⇒ Plain.  See
    /// `docs/AXIOM_DESIGN_PublicMailCarriers.md` §3.
    pub fn lookup_validator_pubkey(&self, email: &str) -> Option<[u8; 32]> {
        self.validators.iter()
            .find(|v| v.email() == Some(email))
            .and_then(|v| v.ed25519_pk)
    }
}

/// Where a `validator_table()` row came from — the trust distinction the
/// application must be able to see (§4.1 P1/P2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatorSource {
    /// `validators.list` — published by axiom-dist, authoritative on identity.
    Seed,
    /// `cache/validator_hints.v2.vsp` — relayed inside another validator's reply;
    /// identity unverified until a Core-verified VBC confirms the key.
    Hint,
}

/// Process-global `Runtime::validator_table()`. Empty before `setup()`.
pub fn validator_table() -> Vec<(ValidatorHint, ValidatorSource)> {
    RUNTIME.get().map(|r| r.validator_table()).unwrap_or_default()
}

/// Record a validator whose VSP qualification record verified (YPX-007 §9.5).
/// No-op before `setup()`.
pub fn note_zkp_qualified(validator_id: [u8; 32]) {
    if let Some(r) = RUNTIME.get() {
        r.zkp_qualified.lock().unwrap_or_else(|p| p.into_inner()).insert(validator_id);
    }
}

/// Process-global `Runtime::validator_carriers()`. Empty before `setup()` —
/// which `write_outbox_eml_for` reads as "write no sidecar".
pub fn validator_carriers(id: &[u8; 32]) -> Vec<String> {
    RUNTIME.get().map(|r| r.validator_carriers(id)).unwrap_or_default()
}

/// Free-function helper: process-global validator pubkey lookup.
/// Returns `None` if `setup()` wasn't called (unreachable from broadcast
/// paths — `ensure_setup` would have already errored) or if the email
/// has no published Ed25519 pubkey (Plain envelope path).
pub fn lookup_validator_pubkey(email: &str) -> Option<[u8; 32]> {
    RUNTIME.get()?.lookup_validator_pubkey(email)
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// Initialise the SDK against `app_dir`. Must be called once at process
/// start before opening any wallet or running any broadcast operation.
///
/// What it does:
/// 1. Load the Core ELF (env `AXIOM_CORE_ELF` → fixed search paths).
/// 2. `App::init(app_dir)` (idempotent — creates `axiom.conf` /
///    `validators.list` / `nabla-nodes.list` if absent).
/// 3. Read `validators.list` + `nabla-nodes.list`. Both MUST be
///    non-empty — empty files mean the user just got first-launch
///    defaults and hasn't filled them in yet. We refuse to proceed
///    rather than ship a TX with no `To:` addresses.
/// 4. Cache everything in the process-global `Runtime`.
///
/// Idempotent: calling twice returns `Ok(())` (the second call is a
/// no-op; we don't re-read or overwrite cached state).
pub fn setup(app_dir: &str) -> SdkResult<()> {
    if RUNTIME.get().is_some() {
        return Ok(());
    }

    // (1) ELF + hash
    let (elf_bytes, elf_path) = crate::cl1::load_elf_with_path(None)?;
    let local_core_id: [u8; 32] = *blake3::hash(&elf_bytes).as_bytes();

    // (1b) Canonical-CoreID gate. The wallet binary may have been
    // built with `AXIOM_CANONICAL_CORE_ID=<hex>` baked in via
    // `option_env!` in `axiom_core_logic::version::CANONICAL_CORE_ID`.
    // When that constant is non-empty, the loaded ELF's BLAKE3 MUST
    // match — otherwise either the ELF inside the .app was swapped
    // post-ship, or the user pointed `AXIOM_CORE_ELF` at the wrong
    // build. Refusing here, before any storage or network work,
    // mirrors Lambda's startup check (lambda/src/server.rs) and keeps
    // a tampered wallet from producing CoreId-mismatched TXs that
    // validators would later reject with the less-clear
    // `CoreIdMismatch` reason.
    let canonical = axiom_core_logic::version::CANONICAL_CORE_ID;
    if !canonical.is_empty() {
        let loaded_hex = hex::encode(local_core_id);
        if loaded_hex != canonical {
            return Err(SdkError::fatal(
                ErrorCode::SdkNotInitialized,
                format!(
                    "Core ELF mismatch. \
                     Loaded {} (from {}); this binary was built for {}. \
                     Either the bundled axiom-core.elf was modified \
                     after the release, or AXIOM_CORE_ELF is pointing at \
                     a stale build. Reinstall the original .app or unset \
                     AXIOM_CORE_ELF.",
                    loaded_hex, elf_path, canonical,
                ),
            ));
        }
    }

    // (2) App init — creates hint files if absent
    let storage = FsStorage;
    let app = App::init(app_dir, &storage)?;

    // (3) Read hints
    let validators = app.read_validators(&storage)?;
    if validators.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            format!(
                "{}/validators.list is empty. Add one line per validator \
                 in the format `name  address  email` (e.g. \
                 `alpha  axiom-dev.mooo.com  alpha@axiom`) and restart.",
                app_dir,
            ),
        ));
    }
    let nabla_nodes = app.read_nabla_nodes(&storage)?;
    if nabla_nodes.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            format!(
                "{}/nabla-nodes.list is empty. Add one line per Nabla node \
                 in the format `\"<name>\", \"<pubkey>\", \"TCP:<host:port>\"` \
                 (e.g. `\"alpha\", \"\", \"TCP:127.0.0.1:7300\"`) and restart.",
                app_dir,
            ),
        ));
    }
    let nabla_tcp: Vec<String> = nabla_nodes
        .iter()
        .filter_map(|h| h.tcp_address().map(|a| a.to_string()))
        .collect();
    let nabla_http: Vec<String> = nabla_tcp
        .iter()
        .map(|addr| crate::nabla::derive_http_addr(addr))
        .collect();
    let transport_defaults = app.read_transport_defaults(&storage)?;

    // Pass the parsed seed hints (with operator-chosen names) so the
    // picker's write-back cycle preserves the 2-col format
    // `parse_nabla_nodes_list` now requires. Pre-fix the picker took
    // bare Vec<String> addresses and re-wrote the seed file as 1-col,
    // corrupting it for the next `setup()` call (Phase 1 oversight
    // from 54e509a3).
    let nabla_picker = crate::nabla_picker::NablaPicker::new(
        nabla_nodes.clone(),
        std::path::PathBuf::from(format!("{}/nabla-nodes.list", app_dir)),
    );

    // KI#173: v2 = CachedHint wraps Core's ValidatorHint; an old-layout file is never decoded.
    let hints_cache_path = format!("{}/cache/validator_hints.v2.vsp", app_dir);
    let validator_hints = Mutex::new(ValidatorHintsCache::load(&storage, &hints_cache_path));

    let _ = RUNTIME.set(Runtime {
        elf_bytes,
        elf_path,
        local_core_id,
        app_dir: app_dir.to_string(),
        validators,
        nabla_nodes,
        nabla_tcp,
        nabla_http,
        transport_defaults,
        nabla_picker,
        validator_hints,
        hints_cache_path,
        avm: OnceLock::new(),
        zkp_qualified: Mutex::new(std::collections::BTreeSet::new()),
    });
    Ok(())
}

/// Pre-compile the Cranelift JIT cache so the user's first protocol op
/// doesn't eat the ~8s `AvmInterpreter::new()` lag. Safe to call from a
/// background thread any time after `setup()`.
///
/// Constructs an [`AvmInterpreter`] from the runtime's cached ELF bytes
/// (which drives `JitEngine::translate_text_section` inline — the
/// expensive part) and stows it in `runtime().avm`. Subsequent calls
/// to `cl1::run_cl1` reuse this instance instead of paying the JIT
/// compile per CL1 invocation.
///
/// Idempotent: a second call returns `Ok(())` immediately. Returns
/// `SdkNotInitialized` if `setup()` hasn't run.
pub fn warm_jit() -> SdkResult<()> {
    ensure_setup()?;
    let rt = runtime();
    if rt.avm.get().is_some() {
        return Ok(());
    }
    // `AvmInterpreter::new` runs the Cranelift `translate_text_section`
    // pass inline. After it returns, every block in the ELF text
    // section is compiled to native code — no further synthetic
    // `validate_transaction` is needed to "exercise hot paths"; the
    // hot path IS the compile, and it's done.
    let avm = AvmInterpreter::new(rt.elf_bytes.clone(), [0u8; 32]);
    let _ = rt.avm.set(Arc::new(avm));
    Ok(())
}

/// `true` once the AVM JIT cache has been pre-compiled and stowed in
/// the runtime. Surfaced for the UI's "Preparing wallet…" indicator
/// so the loading screen can disappear once warm_jit() finishes.
pub fn is_jit_warm() -> bool {
    RUNTIME.get().map(|r| r.avm.get().is_some()).unwrap_or(false)
}

/// Ingest the `validator_hints` field of a CBOR response into the
/// process-global cache and persist. Best-effort — failures to parse
/// or save are swallowed (cache is enrichment, not protocol). Called
/// from every place the SDK observes a validator response.
pub fn ingest_validator_hints(response: &ciborium::Value) {
    let Some(rt) = RUNTIME.get() else { return };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut guard = match rt.validator_hints.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(), // poisoned lock — recover and proceed
    };
    let merged = guard.ingest_from_response(response, now);
    if merged > 0 {
        let storage = FsStorage;
        let _ = guard.save(&storage, &rt.hints_cache_path, now);
    }
}

/// Cross-check discovery validator keys against the Core-verified VBCs
/// carried by `prev_receipts`. Call ONLY after a transaction Core
/// accepted — the receipts it shipped as `prev_receipts` have passed
/// RULE FACT-1b, so their witness VBCs are verified. Best-effort
/// hardening: never fails the caller. A discovery `ed25519_pk` that
/// disagrees with its VBC is replaced with the VBC key and logged.
pub fn cross_check_vbc_keys(prev_receipts: &[Vec<u8>]) {
    let Some(rt) = RUNTIME.get() else { return };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut guard = match rt.validator_hints.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(), // poisoned lock — recover and proceed
    };
    let result = guard.cross_check_vbc_keys(prev_receipts);
    for vid in &result.replaced {
        eprintln!(
            "[VBC-XCHECK] validator {} — discovery ed25519_pk disagreed \
             with its Core-verified VBC; replaced with the VBC key",
            vid,
        );
    }
    if !result.adopted.is_empty() || !result.replaced.is_empty() {
        let storage = FsStorage;
        let _ = guard.save(&storage, &rt.hints_cache_path, now);
    }
}

/// Snapshot the validator-hints cache for UI display, sorted by name.
/// Returns an empty vec if `setup()` hasn't run.
pub fn validator_hints_snapshot() -> Vec<CachedHint> {
    let Some(rt) = RUNTIME.get() else { return Vec::new() };
    let guard = match rt.validator_hints.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.snapshot()
}

/// Mark validators as successfully witnessed — stamps `last_witnessed_at`
/// in the hints cache for each named validator that has a cache entry,
/// then persists. Called by the broadcast paths after a witness round
/// so the UI's "last seen" reflects real transaction contact, not mere
/// gossip discovery (a validator listed in a peer's `validator_hints`
/// array has been *discovered*, not *seen*).
///
/// Best-effort: a validator with no hints-cache entry (seed-only,
/// never discovered) is silently skipped — there's nothing to stamp.
/// Cache save failures are swallowed; the cache is enrichment.
pub fn note_validators_witnessed(validator_ids: &[[u8; 32]]) {
    let Some(rt) = RUNTIME.get() else { return };
    if validator_ids.is_empty() {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut guard = match rt.validator_hints.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let mut changed = false;
    for id in validator_ids {
        if guard.note_witnessed(id, now) {
            changed = true;
        }
    }
    if changed {
        let storage = FsStorage;
        let _ = guard.save(&storage, &rt.hints_cache_path, now);
    }
}

/// Verify the SDK was initialised. Returns `SdkNotInitialized` if
/// `setup()` wasn't called. Every broadcast op calls this at entry.
pub fn ensure_setup() -> SdkResult<()> {
    if RUNTIME.get().is_some() {
        return Ok(());
    }
    Err(SdkError::fatal(
        ErrorCode::SdkNotInitialized,
        "axiom_sdk::setup(app_dir) was not called. The SDK requires \
         setup() at process start to (1) verify the Core ELF is available, \
         and (2) load validator + Nabla hint files from <app_dir>. Without \
         setup, broadcast operations have no addresses and no execution \
         proof.",
    ))
}

/// Access the runtime state. Panics if `setup()` wasn't called — the
/// caller is expected to have called `ensure_setup()` first.
pub fn runtime() -> &'static Runtime {
    RUNTIME.get()
        .expect("axiom_sdk runtime accessed before setup(); call ensure_setup() first")
}

/// Read-only check (no error). Useful for UI "are we ready?" without
/// raising. Use `ensure_setup()` instead in code paths that should fail.
pub fn is_initialized() -> bool {
    RUNTIME.get().is_some()
}

/// `runtime().local_core_id` if setup() has run, otherwise `[0u8; 32]`.
/// Unit tests that construct `Transaction` / `Receipt` literals without
/// going through `setup()` get the zero sentinel, which CL2 Step −1.5
/// treats as "backward-compat / skip the check" — same as a legacy TX
/// from before this field existed. Production paths run after
/// `setup()` and get the real hash.
pub fn local_core_id_or_zero() -> [u8; 32] {
    RUNTIME.get().map(|r| r.local_core_id).unwrap_or([0u8; 32])
}

// ── Carrier preference ───────────────────────────────────────────────
//
// Process-global ordered list of carrier scheme names ("tot",
// "fatmama", "email") the wallet can use to reach validators. Drives
// both per-validator dispatch AND witness-round validator selection:
/// ── Declared carriers (2026-09-13, AXIOM_DESIGN_CarrierBoundary.md §4.2) ───
//
// ⚠ THIS REPLACED `set_carrier_preference`. That was a PREFERENCE — an ordered
// wish, defaulting to email, mirrored per wallet by the Mac app onto this one
// process-global slot (so a wallet PAIR fought over it — KI#154). The owner's
// ruling: the wallet has no carrier preference; the SDK provides no connection
// method; the application decides what it can deliver.
//
// What lives here now is a CAPABILITY: the carriers the application runs a
// transport for, on this host. A SET, unordered. Not per wallet (a keypair has
// no network position). NO DEFAULT — an application that has not declared
// gets an error from the send path, not email. Email is mandatory for the
// VALIDATOR (YP §27.5.2a), never for the client.

static DECLARED_CARRIERS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn declared_carriers_slot() -> &'static Mutex<Vec<String>> {
    DECLARED_CARRIERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Declare the carriers this application can DELIVER over — a per-host fact,
/// set once by the application (the Mac wallet after its claim-time question;
/// a harness at subprocess start). Scheme names are case-folded and
/// de-duplicated; order carries no meaning. An empty declaration is accepted
/// (it means "nothing yet") and makes every send fail with a clear error.
///
/// Open-scheme: names are not gate-kept. A validator may advertise any
/// scheme a developer invents; the seed/hints are the source of truth for
/// what exists, and this declaration is the truth for what THIS app can move.
pub fn declare_carriers(carriers: Vec<String>) -> SdkResult<()> {
    let mut out: Vec<String> = Vec::new();
    for c in carriers {
        let c = c.trim().to_lowercase();
        if !c.is_empty() && !out.contains(&c) {
            out.push(c);
        }
    }
    *declared_carriers_slot().lock().unwrap_or_else(|p| p.into_inner()) = out;
    Ok(())
}

/// The declared set (owned snapshot). Empty = nothing declared.
pub fn declared_carriers() -> Vec<String> {
    declared_carriers_slot().lock().unwrap_or_else(|p| p.into_inner()).clone()
}

// ── Nabla selection mode (KI#34 — receiver-side double-spend caution) ────
//
// Which Nablas a receiver checks an INCOMING payment with is a RECEIVER CHOICE,
// not a protocol gate and not a special node (AXIOM is flat). A double-spend is
// always eventually caught with zero economic damage; only a receiver can take a
// temporary hit, so we let the receiver pick speed-vs-caution. See
// `feedback_doublespend_caught_receiver_choice` + `AXIOM_DESIGN_KI34_Closure.md`
// (WI2/WI5 RESOLVED). Process-global, settable any time (mirrors
// `carrier_preference`). The "previous Nabla" memory lives in the SDK picker,
// NEVER the wallet file.

/// How `verify_cheque` picks the Nablas it consults for an incoming payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NablaSelectionMode {
    /// 1 from the sender's `nabla_hint` (if present) + 2 random. Fast; fine when
    /// the adversary is not the majority. The default.
    Default,
    /// 1 of the receiver's OWN previous/seed Nablas + 2 random, sender hint
    /// IGNORED — so a malicious sender cannot steer the check at its own node.
    /// Slower if your own nodes haven't seen the sender's state yet (→ retry).
    Secure,
    /// 3 fully random — trust nothing pre-supplied.
    Random,
}

// ── Client poll window (YP-SDK §4.6b) ────────────────────────────────────
//
// The per-hop wait is the ONLY clock in AXIOM that a client controls, and its
// correct value depends entirely on the carrier: loopback FATMAMA answers in
// milliseconds, a real mail provider takes tens of seconds on the RETURN leg
// alone. Before this existed the value was a per-call parameter with a 60s
// default and NOTHING ELSE — twenty call sites in the Python binding, each of
// which had to remember.
//
// ⚠ MEASURED COST OF THAT, 2026-08-25: the soak passed a window at ONE call
// site and silently took the default at fourteen others. Over real email it
// produced 86 failures in 7 hours, every one its own give-up, while the mesh
// answered in 24s. The inconsistency was invisible because a default is
// invisible AT THE CALL SITE — nobody can see that the value is wrong when the
// value isn't written down.
//
// Resolution order: explicit per-call argument > this client default > 60s.
// The built-in stays 60 so a caller who sets nothing still gets a sane value.
//
// This is CLIENT POLICY, not protocol (CLAUDE.md §14). The protocol has no
// timeout and tolerates arbitrary delay; nothing here decides validity. A
// round abandoned by this clock stays resumable and a late reply still counts
// (YP-SDK §4.6).

/// The SDK's built-in per-hop wait when neither the caller nor the client
/// sets one. Loopback-sized on purpose — see the note above.
pub const DEFAULT_POLL_TIMEOUT_SECS: u64 = 60;

static POLL_TIMEOUT_SECS: OnceLock<Mutex<Option<u64>>> = OnceLock::new();

fn poll_timeout_slot() -> &'static Mutex<Option<u64>> {
    POLL_TIMEOUT_SECS.get_or_init(|| Mutex::new(None))
}

/// Set this client's per-hop wait for every subsequent witness round.
///
/// Set it ONCE at startup for the network you are on — a browser or desktop
/// wallet on a real mail provider wants tens of seconds to minutes; a test
/// harness on loopback wants the default. `None` restores the built-in.
///
/// Takes effect on the next round; a round already in flight keeps the value
/// it captured.
///
/// ⚠ A LONGER window costs throughput, not correctness: a genuinely dead
/// validator stalls the hop for the full window instead of failing fast. That
/// is the right trade — a premature give-up costs a resume round AND makes a
/// healthy mesh look broken.
pub fn set_poll_timeout_secs(secs: Option<u64>) {
    if let Ok(mut g) = poll_timeout_slot().lock() {
        *g = secs;
    }
}

/// This client's configured per-hop wait, or `None` if unset.
pub fn client_poll_timeout_secs() -> Option<u64> {
    poll_timeout_slot().lock().ok().and_then(|g| *g)
}

/// Resolve the window for one call: explicit argument wins, then the client
/// default, then the built-in. THE one place this decision is made.
pub fn resolve_poll_timeout_secs(explicit: Option<u64>) -> u64 {
    explicit
        .or_else(client_poll_timeout_secs)
        .unwrap_or(DEFAULT_POLL_TIMEOUT_SECS)
}

static NABLA_SELECTION_MODE: OnceLock<Mutex<NablaSelectionMode>> = OnceLock::new();

fn nabla_selection_mode_slot() -> &'static Mutex<NablaSelectionMode> {
    NABLA_SELECTION_MODE.get_or_init(|| Mutex::new(NablaSelectionMode::Default))
}

/// Set the receiver's Nabla-selection mode for future `verify_cheque` calls.
/// Takes effect on the next verification; in-flight checks keep their mode.
pub fn set_nabla_selection_mode(mode: NablaSelectionMode) {
    let mut guard = nabla_selection_mode_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    *guard = mode;
}

/// Current Nabla-selection mode (default `Default`).
pub fn get_nabla_selection_mode() -> NablaSelectionMode {
    *nabla_selection_mode_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

// ── Server version tracking (for SDK skew detection) ────────────────────

/// Wire-protocol version this SDK was built for. Compared against
/// `min_client_protocol_version` reported by the Nabla in every
/// RegistrationAck — if the server's floor exceeds this, the wallet
/// UI should surface an "Update required" prompt and refuse to keep
/// transacting on a wire format it can't speak.
///
/// Bumped 2026-05-26 (Phase A pool-cap hard-reject): this SDK
/// understands the `E_POOL_CAP_PER_NABLA / _MESH / _EXHAUSTED`
/// rejection codes and the new PendingReason variants. Pre-bump
/// SDKs surfaced these as generic errors.
pub const CLIENT_PROTOCOL_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Default)]
pub struct ServerVersionInfo {
    /// `server_protocol_version` from the most recent RegistrationAck
    /// we received, or 0 if no ACK has landed yet.
    pub server_protocol_version: u32,
    /// `min_client_protocol_version` from the most recent ACK, or 0.
    pub min_client_protocol_version: u32,
    /// True iff `min_client_protocol_version > CLIENT_PROTOCOL_VERSION`
    /// — the SDK is below the server's tolerated floor. Wallet UI
    /// should prompt the user to update before any further ops.
    pub is_too_old: bool,
}

static SERVER_VERSION_SLOT: OnceLock<Mutex<ServerVersionInfo>> = OnceLock::new();

fn server_version_slot() -> &'static Mutex<ServerVersionInfo> {
    SERVER_VERSION_SLOT.get_or_init(|| Mutex::new(ServerVersionInfo::default()))
}

/// Stamp the server-reported protocol versions from a successful ACK.
/// Called from `register_with_nabla_inner` on Confirmed.
pub fn record_server_version(server_ver: u32, min_client_ver: u32) {
    let mut guard = server_version_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    guard.server_protocol_version = server_ver;
    guard.min_client_protocol_version = min_client_ver;
    guard.is_too_old = min_client_ver > CLIENT_PROTOCOL_VERSION;
}

/// Read the most recent server-version observation. Mac wallets call
/// this on app launch + after every send/redeem and prompt the user
/// to update when `is_too_old == true`.
pub fn get_server_version() -> ServerVersionInfo {
    server_version_slot()
        .lock()
        .map(|g| *g)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises the two tests that touch the process-global slot.
    static DECLARE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn declared_carriers_are_a_case_folded_deduplicated_set_with_no_default() {
        let _g = DECLARE_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let original = declared_carriers();
        declare_carriers(vec![]).unwrap();
        assert!(declared_carriers().is_empty(), "no default: nothing declared means nothing");
        declare_carriers(vec!["Email".into(), " TOT ".into(), "email".into(), "".into()]).unwrap();
        assert_eq!(declared_carriers(), vec!["email".to_string(), "tot".to_string()]);
        let _ = declare_carriers(original);
    }

    #[test]
    fn declare_carriers_accepts_any_scheme_string() {
        let _g = DECLARE_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let original = declared_carriers();
        assert!(declare_carriers(vec!["uncle".into(), "raven".into(), "experimental-new-scheme".into()]).is_ok());
        assert_eq!(declared_carriers().len(), 3);
        let _ = declare_carriers(original);
    }

    #[test]
    fn warm_jit_fails_when_setup_not_called() {
        // `warm_jit` MUST require `setup()` first — without the runtime
        // there's no cached ELF to JIT and no place to stow the result.
        // We can't actually verify the "happy path" populates `runtime().avm`
        // in this unit test because setup() needs a full app_dir with
        // hint files (covered by integration tests / soak); the contract
        // we pin here is that the gate fails closed.
        //
        // Note: process-global state means this test only proves the
        // contract on a fresh process. If another test in this module
        // ever calls `setup()` first, this assertion would flip — at
        // which point this test should be moved to its own integration
        // test binary.
        if is_initialized() {
            // Some other test or harness initialised the runtime — skip
            // rather than produce a misleading pass/fail. warm_jit's
            // success path requires real hint files and is covered
            // end-to-end by the wallet's startup soak.
            return;
        }
        let r = warm_jit();
        assert!(r.is_err(), "warm_jit must fail with SdkNotInitialized when setup() hasn't run");
        assert!(!is_jit_warm(), "is_jit_warm must be false before warm_jit succeeds");
    }
}
