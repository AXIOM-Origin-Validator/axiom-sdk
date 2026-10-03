//! Full `wallet.send()` orchestration for desktop platforms.
//!
//! Ties together all send primitives (from axiom-sdk-core) with KIDDO
//! (SMTP delivery) and maildir polling (inbox response collection).
//!
//! The developer calls `send(wallet, to, amount, config)` and
//! gets back a `SendResult`. Everything else is internal.

use std::time::{SystemTime, UNIX_EPOCH};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use uuid::Uuid;

use axiom_core_logic::types::ValidatorHint;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::send_proof::{
    RetainedSend,
    SEND_PROOF_FORMAT_VERSION, AXIOM_VERIFICATION_ANCHOR_REF,
};
use axiom_sdk_core::send::signing_message;
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::types::SendResult;
use axiom_sdk_core::Wallet;
use axiom_sdk_core::constants::{DUST_THRESHOLD, K_DEFAULT};

use crate::outbox::{write_outbox_eml, write_outbox_eml_for};

// ── Genesis-claim phase telemetry ───────────────────────────────────
//
// Coarse "which of the 5 stages is running" indicator for the host
// UI's claim-progress screen. A genesis claim (`claim_genesis_full`)
// is one long blocking call; without this the UI can only observe the
// witness round (via `send_progress`) and stages 1/3/4/5 are dark.
//
// Process-global rather than per-wallet: `claim_genesis_full` holds
// the wallet lock for its whole duration, so at most one claim runs
// per process. A plain `AtomicU8` needs no plumbing through the
// wallet struct or the FFI handle list.
//
// The witness round (phase WITNESSING) still has the finer-grained
// `send_progress` N-of-k counter — the two are complementary: phase
// says which stage, send_progress says how far through the witness
// stage specifically.

/// Genesis-claim phase codes. Surfaced to the host UI via the FFI
/// `sdk_claim_phase()`.
pub mod claim_phase {
    pub const IDLE: u8 = 0;
    pub const SIGNING: u8 = 1;       // building + CL1-validating the TX
    pub const WITNESSING: u8 = 2;    // k-validator witness round
    pub const REGISTERING: u8 = 3;   // Nabla txid registration
    pub const RECEIVING: u8 = 4;     // waiting for validator cheques
    pub const REDEEMING: u8 = 5;     // redeeming the cheque bundle(s)
    pub const COMPLETE: u8 = 6;      // balance credited
}

static CLAIM_PHASE: AtomicU8 = AtomicU8::new(claim_phase::IDLE);

/// Current genesis-claim phase. See `claim_phase` for the code values.
/// `IDLE` when no claim is in flight.
pub fn current_claim_phase() -> u8 {
    CLAIM_PHASE.load(Ordering::Acquire)
}

fn set_claim_phase(p: u8) {
    CLAIM_PHASE.store(p, Ordering::Release);
}

/// Configuration for a send operation.
#[derive(Clone)]
pub struct SendConfig {
    /// Wallet's email address (e.g. "alice@axiom").
    pub from_email: String,
    /// Maildir root path (from axiom.conf).
    pub maildir_path: String,
    /// Validator entries: (validator_id, UMP email, fee_rate_bps).
    /// `validator_id = blake3(sphincs_pk)` — the cryptographic identity
    /// used as the comparison key for S-ABR overlap selection.
    pub validators: Vec<([u8; 32], String, u32)>,
    /// Previous TX's validator IDs (from last_receipt's
    /// `witness_sigs[].validator_id`). Empty for genesis.
    pub prev_validator_ids: Vec<[u8; 32]>,
    /// Validator IDs to exclude (reactive blacklist + poisoned committers).
    pub blacklist: Vec<[u8; 32]>,
    /// Overlapped signatures from previous receipt (S-ABR prev-receipt sigs).
    pub overlapped_signatures: Vec<Vec<u8>>,
    /// Declared balance (pre-TX).
    pub declared_balance: u64,
    /// Previous receipts for the payload.
    pub prev_receipts: Vec<Vec<u8>>,
    /// Sender fact chain (JSON bytes, or None).
    pub fact_chain: Option<Vec<u8>>,
    /// Nabla hint (JSON bytes, or None).
    pub nabla_hint: Option<Vec<u8>>,
    /// CLARA attestation (JSON bytes, or None).
    pub clara_attestation: Option<Vec<u8>>,
    /// Reference string.
    pub reference: String,
    /// k = number of required witnesses (default 3).
    pub k: usize,
    /// Inbox poll interval in ms (default 200).
    pub poll_interval_ms: u64,
    /// Inbox poll timeout in secs (default 60).
    pub poll_timeout_secs: u64,
    /// Nabla node addresses for post-send registration (e.g. "127.0.0.1:7300").
    /// If empty, registration is skipped (FACT chain will be scarred).
    pub nabla_addresses: Vec<String>,
    /// Per YP §16.14.11: optional cheque delivery email override.
    /// If `Some`, cheque envelopes route to this address instead of the
    /// recipient's wallet_id local-part email. The signature still
    /// binds to `receiver_wallet_id` (not `receiver_address`), so this
    /// is non-binding metadata — only routing differs, the protocol
    /// state goes to the wallet_id as always. Use case: wallet owner
    /// published a new email out-of-band after their wallet_id's
    /// local-part became stale; sender saves the new email in their
    /// contact and passes it here.
    pub receiver_address: Option<String>,
    /// CHAOS-FIX-C: when true, the SDK proceeds with fewer than `k`
    /// validators (instead of returning NetworkTimeout) and treats the
    /// undersized result as a PartialCommit at the end of the witness
    /// loop. The validators that DID respond have advanced their ledger,
    /// so the wallet IS legitimately poisoned and the heal pipeline
    /// should fire. Default false preserves the conservative pre-fix
    /// behavior. Soak's chaos path opts in via `allow_undersized=True`.
    pub allow_undersized: bool,
}

impl Default for SendConfig {
    fn default() -> Self {
        Self {
            from_email: String::new(),
            maildir_path: String::new(),
            validators: Vec::new(),
            prev_validator_ids: Vec::new(),
            blacklist: Vec::new(),
            overlapped_signatures: Vec::new(),
            declared_balance: 0,
            prev_receipts: Vec::new(),
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: "sdk".to_string(),
            k: K_DEFAULT as usize,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            nabla_addresses: Vec::new(),
            receiver_address: None,
            allow_undersized: false,
        }
    }
}

/// Clone `cfg` and fill in empty `validators` / `nabla_addresses` from
/// the SDK runtime. Caller-supplied values win — this is purely a
/// fallback for callers that pass an empty config and expect the
/// hint-file-loaded defaults from `axiom_sdk::setup()`.
fn fill_send_config_defaults(cfg: &SendConfig) -> SendConfig {
    let mut out = cfg.clone();
    let rt = crate::runtime::runtime();
    if out.validators.is_empty() {
        out.validators = rt.validator_triples();
    }
    if out.nabla_addresses.is_empty() {
        out.nabla_addresses = rt.nabla_tcp.clone();
    }
    out
}

fn fill_fund_config_defaults(cfg: &FundConfig) -> FundConfig {
    let mut out = cfg.clone();
    let rt = crate::runtime::runtime();
    if out.validators.is_empty() {
        out.validators = rt.validator_triples();
    }
    if out.nabla_tcp_addresses.is_empty() {
        out.nabla_tcp_addresses = rt.nabla_tcp.clone();
    }
    out
}

fn fill_fund_full_config_defaults(cfg: &FundFullConfig) -> FundFullConfig {
    let mut out = cfg.clone();
    let rt = crate::runtime::runtime();
    if out.validators.is_empty() {
        out.validators = rt.validator_triples();
    }
    if out.nabla_addresses.is_empty() {
        out.nabla_addresses = rt.nabla_tcp.clone();
    }
    out
}

/// Narrow the candidate set to validators that advertise at least one carrier
/// the APPLICATION has declared it can deliver over
/// (`runtime::declared_carriers()`, `AXIOM_DESIGN_CarrierBoundary.md` §4.2–4.3).
///
/// ⚠ This replaced `carrier_reachable_validators`, which filtered on a
/// PREFERENCE that defaulted to `["email"]` in the SDK and to `[.fatmama]` in
/// the Mac app — and whose `fatmama` entry filtered selection but was routed
/// nowhere (KI#154). There is no default now: an undeclared application gets
/// the error below on its first send, which is the honest answer. The one
/// carve-out kept from before is an uninitialised runtime (tests / tooling
/// that bypass `setup()` have no carrier table to consult).
fn declared_carrier_validators(
    validators: &[([u8; 32], String, u32)],
) -> SdkResult<Vec<([u8; 32], String, u32)>> {
    let declared = crate::runtime::declared_carriers();
    if declared.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            "no carriers declared. Call axiom_sdk::declare_carriers([...]) with the \
             carriers this application can deliver over (for example [\"email\"] \
             when AxiomKiddo or another SMTP transport drains the outbox). The SDK \
             has no default carrier: it knows what validators accept, it does not \
             move bytes (AXIOM_DESIGN_CarrierBoundary.md §2)."
                .to_string(),
        ));
    }
    if !crate::runtime::is_initialized() {
        return Ok(validators.to_vec());
    }
    let rt = crate::runtime::runtime();
    Ok(validators
        .iter()
        .filter(|(vid, _, _)| {
            rt.validator_carriers(vid).iter().any(|uri| {
                uri.split_once(':')
                    .is_some_and(|(scheme, _)| declared.iter().any(|d| scheme.eq_ignore_ascii_case(d)))
            })
        })
        .cloned()
        .collect())
}

/// Execute a full send transaction. Imperative orchestration: builds
/// and signs the TX, runs CL1 locally, drives the k=3 witness round,
/// finalizes wallet state, and registers with Nabla. The SendMachine
/// 2c-cutover route was reverted post-12ffb09f after 11 sibling-class
/// drift bugs in a single session; see [[feedback_machine_drift_risk]]
/// and [[feedback_send_machine_value_map_not_ump]].
///
/// `Clone` bounds on `S` and `P` are vestigial from the cutover era
/// (kept for FFI signature back-compat); the imperative body doesn't
/// use them.
pub fn send<S, P, N>(
    wallet: &mut Wallet<S, P>,
    to: &str,
    amount: u64,
    nabla: &N,
    config: &SendConfig,
) -> SdkResult<SendResult>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    // 2c cutover REVERTED. SendMachine deleted post-12ffb09f because
    // it had accumulated 11 sibling-class drift bugs in a single session
    // (every fix lifted code from the imperative path back into the
    // Machine). The imperative path has months of production validation;
    // we keep that as the single send pipeline. Live send-progress
    // (Mac's Phase 3b Arc<Atomic*> counters) is lifted into
    // send_imperative directly so the wallet UI's TimelineView is
    // unaffected.
    // KI#112 guard: lives in `send_imperative` (ForkSettlement wave 5, design
    // §7 pass-2 LOW-3) so EVERY fresh entry honours it — see
    // `ki112_fresh_entry_guard`.
    send_imperative(wallet, to, amount, nabla, config, None, None, None, None, None, None)
}

/// KI#112 — refuse to build NEW state on top of an unresolved round. ONE guard
/// for every FRESH entry into `send_imperative` (plain `send`, `send_retained`
/// / `_pq`, `validator_join::request_vbc`, `heal::claim_emission`) — RULE 1.
/// ~~Checked only in `send()`~~ — until ForkSettlement wave 5 (2026-09-28) the
/// other three fresh callers skipped it, and `send_imperative`'s latest-wins
/// block then ABANDONED a possibly-COMMITTED round and signed a NEW tx from the
/// same parent: an honest-harm path (its receiver holds an origin no sender
/// ever registers → scarred forever, ForkSettlement §5 "no fork registered";
/// and under the widened fork detector a second leg from one parent reads as a
/// fork — design §7 SDK retry discipline). Resume and scar-retry entries skip
/// it: they ARE the continuation of that round / a consented re-initiation.
///
/// The saved round may have COMMITTED at the validators (their YPX-016 witness
/// cache replays the signed response on resume), in which case this wallet's
/// current state is already SPENT on the mesh — a fresh transaction from it is
/// guaranteed E_SABR_HASH_MISMATCH, and each attempt drifts wallet_seq further
/// from reality. Measured stranding all 10 wallets in the 2026-08-22/23 soak.
///
/// This is a GUARD, not automation: per §14 the SDK never fires recovery on its
/// own — it refuses the unsafe op and names the way out. A STALE round (wallet
/// moved; nothing committed locally) is discarded here so a dead file can never
/// wedge the wallet.
fn ki112_fresh_entry_guard<S: Storage, P: Platform>(wallet: &mut Wallet<S, P>) -> SdkResult<()> {
    if let Some(pr) = load_pending_round(wallet) {
        if pending_round_is_current(wallet, &pr) {
            return Err(SdkError::retryable(
                ErrorCode::PendingRoundOutstanding,
                "A resumable witness round is outstanding — it may already have \
                 COMMITTED at the validators. Call resume_send() to complete or \
                 adopt it before sending again (KI#112).",
            ));
        }
        discard_pending_round(wallet);
    }
    // Redeem-side twin (KI#112): an interrupted redeem persists a
    // pending_redeem.cheque marker (redeem.rs, the no-chain fail-closed
    // branch). While it exists the wallet's state is contested exactly as
    // with a pending send round — the redeem may have committed at the
    // validators. The recovery is retrying THAT redeem, not sending.
    // Self-healing: if the cheque file is gone (settled by another fork or
    // completed), the marker is stale — clear it and proceed.
    // The rule lives in `redeem_marker_guard` so a test can drive it (KI#113).
    if let Some(cid) = redeem_marker_guard(
        wallet.storage_ref(), &wallet.dir(),
        &wallet.pending_redeem_marker_path(), &wallet.pending_redeem_evidence_path(),
    )? {
        return Err(SdkError::retryable(
            ErrorCode::PendingRoundOutstanding,
            format!("An interrupted REDEEM ({cid}) is outstanding — it may \
                     already have COMMITTED at the validators. Retry that \
                     redeem before sending (KI#112)."),
        ));
    }
    Ok(())
}

/// ForkSettlement §4 / R3, Q4 (KI#221, SDK wave 5) — the send pre-flight
/// inherited-scar step: sweep (splice every origin the 3 nodes asked AGREE
/// SETTLED — ≥ 2 answers, all settled, R21 §9k), then, on a FRESH entry, REFUSE with `ScarSettling`
/// (`RetryAfter(N)`) while any inherited origin is registered but not yet
/// settled — the wallet never walks into Lambda's consent gate on its own
/// transient scar. Runs before `verify_state_matches_disk` and before any
/// witness IO: nothing is witnessed, nothing moves.
///
/// `fresh = false` (resume / scar-retry) never refuses: a resume may already
/// have COMMITTED (KI#112), a scar-retry already holds the receiver's consent.
/// An origin `Unvouched` everywhere asked is WAITED on too (one tick) while the
/// inheriting link is younger than 2 × settle floor and the wallet's
/// `provenance_held` does not name it; past the bound it is an ordinary scar
/// (consent gate, burn offered). A BURN never waits (§9m,
/// `inherited_sweep::wait_unless_held` / `decide`; ~~plan A2: unvouched = the
/// scar is real, proceed~~).
///
/// ⚠ RULE 5: a refusal, never an autonomous recovery — the caller (app) decides
/// when to retry. The load-bearing rule is Core's `origin_settled_link` /
/// `origin_settled_cl5`; skipping this step only costs a consent round.
pub(crate) fn inherited_scar_gate<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    picker: &crate::nabla_picker::NablaPicker,
    fresh: bool,
    verified: fn(&axiom_core_logic::types::NablaTxidAttestation) -> bool,
    // §9m — receiver is `BURN_ADDRESS`: the scar exit never waits.
    is_burn: bool,
) -> SdkResult<()> {
    let outcome = crate::nabla::resolve_inherited_scars_via(wallet, nabla, picker, verified, is_burn);
    if outcome.applied > 0 {
        eprintln!("[send] inherited-scar sweep: {} settled resolution(s) applied", outcome.applied);
    }
    if let axiom_sdk_core::inherited_sweep::SweepDecision::Settling { retry_after_secs, pending } = outcome.decision {
        if fresh {
            return Err(axiom_sdk_core::inherited_sweep::scar_settling_error(retry_after_secs, pending));
        }
        eprintln!(
            "[send] {pending} inherited origin(s) still settling (~{retry_after_secs} s) — NOT refusing: \
             this entry is a resume / scar-consent retry (KI#112 / consent already held)"
        );
    }
    Ok(())
}

/// §23.15 TVL (KI#227) — make the reading a fresh witness round carries able to
/// CLEAR Core's velocity floor, or refuse before any witness IO. See the call site
/// in `send_imperative` for the defect this closes.
///
/// `carried` is the reading the round will carry (the register-ack cache).
/// `Ok` + unchanged when it already clears (or Core would not measure — no prior
/// tick / no reading): ZERO Nabla IO. Otherwise ONE `fetch_oods_attestation`
/// (the stake-lock path's helper, RULE 1): a reading that clears replaces
/// `carried` and primes the wallet cache; one that does not — or no answer —
/// is `Err(TxVelocityWait)` (retryable, nothing witnessed). `already_fresh` =
/// `carried` was itself just fetched (stake lock): never fetch twice.
/// `extra_prev` = the caller-provided `SendConfig::prev_receipts`, appended after
/// the wallet's last receipt exactly as the payload build does, so "prev" is the
/// receipt Core reads as `prev_receipts.last()`.
pub(crate) fn tvl_oods_gate<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    extra_prev: &[Vec<u8>],
    carried: &mut Option<axiom_core_logic::types::NablaOodsAttestation>,
    already_fresh: bool,
) -> SdkResult<()> {
    let prev: Option<axiom_core_logic::types::Receipt> = extra_prev.last()
        .map(|v| v.as_slice())
        .or(wallet.last_receipt())
        .and_then(|b| ciborium::from_reader(b).ok());
    let floor = match axiom_sdk_core::send::tvl_reading_short(prev.as_ref(), carried.as_ref()) {
        None => return Ok(()),
        Some(f) => f,
    };
    if already_fresh {
        return Err(axiom_sdk_core::send::tvl_wait_error(floor, carried.as_ref().map(|a| a.tick)));
    }
    match crate::nabla::fetch_oods_attestation(nabla, nabla_addresses) {
        Some(f) if f.tick >= floor => {
            eprintln!("[TVL] cached OODS tick {} cannot clear the §23.15 floor {floor}; \
                       carrying a fresh reading (tick {}) — KI#227",
                carried.as_ref().map(|a| a.tick).unwrap_or(0), f.tick);
            let mut buf = Vec::new();
            ciborium::into_writer(&f, &mut buf).map_err(|e| SdkError::fatal(
                ErrorCode::InternalError, format!("OODS encode failed: {e}")))?;
            wallet.set_last_oods_attestation(Some(buf));
            *carried = Some(f);
            Ok(())
        }
        other => Err(axiom_sdk_core::send::tvl_wait_error(floor, other.map(|a| a.tick))),
    }
}

/// KI#239 — the Nabla OODS reading a claim's witness round (`fund_genesis`:
/// the §17.11 airdrop AND the §5.2.3 subsidy stake claims) must carry.
///
/// `None` when Core does not judge this round on an attested tick
/// (`round_needs_attested_tick` — Core's own `verify_vbc_expiry`, asked): a
/// wallet's FIRST transaction, i.e. the genesis airdrop, has no prev receipts.
/// It keeps carrying no reading — unchanged behaviour, zero Nabla IO.
///
/// Otherwise — a subsidy claimant that ran its certificate round, whose prev
/// receipt's witnesses carry their VBCs — Core REFUSES the round without a
/// reading (`E_VBC_NO_ATTESTED_TICK`, KI#130). So: the cached reading (the one
/// `request_vbc` fetched fresh and primed, `validator_join.rs`), or ONE fresh
/// fetch when nothing is cached (fails closed, retryable — nothing witnessed),
/// then the §23.15 TVL step (`tvl_oods_gate`, RULE 1): a subsidy claim is NOT a
/// TVL-exempt kind, and once it carries a reading Core measures velocity against
/// the certificate round's `oods_flag.tick` — which IS the cached reading's tick,
/// so the gate fetches fresh (or answers `TxVelocityWait`) before any witness IO.
///
/// ⚠ WRONG READING, corrected 2026-10-01 (RULE 0 §4): the claim's payload passed
/// `None // oods_attestation — genesis claim exempt (YPX-021 Phase 1)`. The
/// exemption premise holds only for a claim with NO prev receipts. Since the
/// 2026-09-04 ruling ("claim carries prev_receipts like an ordinary tx") a
/// subsidy claim carries its certificate round's receipt, and since KI#130 went
/// live Core judges that receipt's witness VBCs on the attested tick — every
/// tier-2/3 subsidised join (provisional cert → claim) was refused at hop 1.
///
/// ⚠ RULE 5: convenience. Core is the rule; this only stops the SDK spending a
/// witness round Core is certain to refuse.
pub(crate) fn claim_round_reading<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    claimant_address: &str,
) -> SdkResult<Option<axiom_core_logic::types::NablaOodsAttestation>> {
    let prev: Vec<axiom_core_logic::types::Receipt> = wallet.last_receipt()
        .and_then(|b| ciborium::from_reader(b).ok())
        .into_iter()
        .collect();
    // A claim is a self-send: both endpoints are the claimant.
    if !axiom_sdk_core::send::round_needs_attested_tick(claimant_address, claimant_address, &prev) {
        return Ok(None);
    }
    let mut carried: Option<axiom_core_logic::types::NablaOodsAttestation> =
        wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok());
    let fetched_fresh = ensure_required_reading(
        wallet, nabla, nabla_addresses, claimant_address, claimant_address, &prev, &mut carried)?;
    tvl_oods_gate(wallet, nabla, nabla_addresses, &[], &mut carried, fetched_fresh)?;
    Ok(carried)
}

/// KI#239 (residual, 2026-10-02) — make a witness round that Core judges on an
/// ATTESTED tick carry one, when nothing is cached.
///
/// `Ok(false)`, ZERO Nabla IO, when `carried` is already `Some` (the cache, the
/// stake-lock fetch, a resumed round's own reading, or an injected adversary
/// reading — NEVER overwritten), or when Core does not judge this round on an
/// attested tick (`round_needs_attested_tick` — Core's `verify_vbc_expiry`,
/// asked; a first move, prior witnesses without certificates, an Ark endpoint).
///
/// Otherwise ONE `fetch_oods_attestation`: the reading becomes `carried` and
/// primes the wallet cache ⇒ `Ok(true)` (so the §23.15 step after it knows the
/// reading is fresh and never fetches twice). No node answers ⇒ retryable
/// `NetworkTimeout`, nothing witnessed, cache untouched.
///
/// Why: the cache is filled only by a register ack. A RESTORED wallet
/// (`Wallet::restore` sets it `None`) or one whose every register ack lacked a
/// reading would otherwise carry `None` into a round whose prior witnesses
/// carry VBCs — refused at hop 1 with `E_VBC_NO_ATTESTED_TICK` every time.
///
/// ⚠ RULE 5: convenience. Core is the rule (it fails closed); this only stops
/// the SDK spending a witness round Core is certain to refuse.
pub(crate) fn ensure_required_reading<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    prev: &[axiom_core_logic::types::Receipt],
    carried: &mut Option<axiom_core_logic::types::NablaOodsAttestation>,
) -> SdkResult<bool> {
    if carried.is_some()
        || !axiom_sdk_core::send::round_needs_attested_tick(sender_wallet_id, receiver_wallet_id, prev)
    {
        return Ok(false);
    }
    let fresh = crate::nabla::fetch_oods_attestation(nabla, nabla_addresses)
        .ok_or_else(axiom_sdk_core::send::required_reading_unavailable_error)?;
    let mut buf = Vec::new();
    ciborium::into_writer(&fresh, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError, format!("OODS encode failed: {e}")))?;
    wallet.set_last_oods_attestation(Some(buf));
    *carried = Some(fresh);
    Ok(true)
}

/// KI#239 (residual) — which `send_imperative` entries may fetch the reading
/// `ensure_required_reading` supplies. NOT a resume (it must carry the reading
/// its collected sigs were made with) and NOT a certificate request (`request_vbc`
/// primes the cache with the reading its OODS baseline is stamped from, and the
/// issuers refuse a request whose attestation disagrees with that stamp by one
/// tick — a swapped reading is refused either way). NOT an injected adversary
/// reading (chaos: the tampered reading must reach Core). Every other entry —
/// a plain send, a scar re-initiation, an emission claim — may.
pub(crate) fn send_may_fetch_required_reading(resumed: bool, vbc_request: bool, oods_injected: bool) -> bool {
    !resumed && !vbc_request && !oods_injected
}

/// KI#112 / KI#113 — does an outstanding REDEEM block this wallet from sending?
///
/// Returns `Some(cheque_id)` when `<dir>/pending_redeem.cheque` names a cheque
/// whose file is still present: the round may have COMMITTED at the validators
/// (or its finalizer's chain has not arrived yet — `ChainNotYetReceived`), so
/// the wallet's current state is contested and a fresh transaction from it is
/// guaranteed `E_SABR_HASH_MISMATCH`. Returns `None` — after CLEARING a STALE
/// marker and its evidence — when the cheque file is gone (settled by another
/// fork or completed), so a dead file can never wedge the wallet.
///
/// Cheque files are stored under a SANITIZED id (':' and '/' become '_' — the
/// same replace `wallet.discard_cheque` uses). The first version of this guard
/// checked the RAW id, found no file, judged its own marker stale and DELETED
/// it — then let the send proceed straight into `E_SABR_HASH_MISMATCH`. The
/// self-heal became the leak (run 6, 2026-08-24, wallet002).
///
/// `marker_path` / `evidence_path` come from their ONE owner
/// (`Wallet::pending_redeem_marker_path` / `pending_redeem_evidence_path`,
/// sdk-core) — never re-derived here (RULE 1).
pub(crate) fn redeem_marker_guard<S: Storage>(
    st: &S, dir: &str, marker_path: &str, evidence_path: &str,
) -> SdkResult<Option<String>> {
    let Some(cid) = st.read(marker_path)? else { return Ok(None) };
    let cid = String::from_utf8_lossy(&cid).to_string();
    let safe_cid = cid.replace([':', '/'], "_");
    let cheque_path = format!("{}/cheques/{}.cbor", dir, safe_cid);
    if st.read(&cheque_path)?.is_some() {
        return Ok(Some(cid));
    }
    let _ = st.remove(marker_path);
    let _ = st.remove(evidence_path);
    Ok(None)
}

// ════════════════════════════════════════════════════════════════════════
// Resumable witness round — late-response salvage (2026-07-07).
//
// The protocol has NO witness expiry: a signed tx and any collected witness
// sigs stay valid until the wallet's state moves (no epoch-freshness gate in
// Core; the quorum gate counts assembled sigs whenever the receipt anchors).
// The only timeout in the system is the CLIENT's per-hop patience — so when
// a hop times out (busy env, slow carrier) the round isn't dead, the client
// just gave up early. Live case 2026-07-07: a validator's success response
// landed ~65s after a 60s window; the sig sat orphaned in the inbox while
// the app reported "failed with first validator".
//
// So: on a per-hop TIMEOUT (never a rejection — those keep their existing
// partial-commit / heal semantics), the round state persists to
// `{wallet_dir}/pending_round/current.cbor` and `resume_send()` re-enters
// the SAME `send_imperative` pipeline with it: sweep the inbox for late
// responses to the issued request_ids, then continue the remaining hops
// with the SAME tx. No forked send logic (the SendMachine lesson) — resume
// is a different ENTRY into the one pipeline, not a second pipeline.
//
// Resuming the same tx is the safe retry: a NEW tx from the same state
// while a validator committed the old one is a same-seq/different-state
// divergence the wallet then has to heal out of. Semantics are LATEST-WINS
// (AXIOM Origin, 2026-07-07): a fresh `send()` ABANDONS any pending round before
// building its tx — matching the manual timeout→retry behavior this
// replaces. Resume is an explicit, user-driven entry (`resume_send`).
// ════════════════════════════════════════════════════════════════════════

/// A witness round interrupted by a per-hop timeout, resumable while the
/// wallet hasn't moved. serde-CBOR at `{wallet_dir}/pending_round/current.cbor`
/// (ONE per wallet — single-flight, YP §32).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct PendingRound {
    pub format_version: u16,
    /// serde-CBOR of the typed `Transaction` — decoding + `to_canonical_cbor_value()`
    /// reproduces the round's canonical tx byte-identically (same txid).
    pub tx_cbor: Vec<u8>,
    /// Resume guards: the round is valid only while these still match the
    /// wallet (any committed TX in between invalidates the round).
    pub consumed_state_id: Vec<u8>,
    pub wallet_seq: u64,
    /// Original call context (resume re-enters with these).
    pub to: String,
    pub amount: u64,
    pub reference: String,
    /// The selected validator set, in round order (ids are stable across
    /// hint-file refreshes; indices are not).
    pub validator_ids: Vec<[u8; 32]>,
    /// Sigs accepted before the timeout — ciborium CBOR of the raw
    /// `Vec<ciborium::Value>` sig values exactly as the loop accumulated
    /// them (finalize consumes the raw values; no typed round-trip).
    pub accumulated_sigs_cbor: Vec<u8>,
    /// The matching response maps (`Vec<HashMap<String, Value>>`) —
    /// finalize extracts produced_state_id / fact chain from these.
    pub responses_cbor: Vec<u8>,
    /// request_ids issued so far (hop order) — the late-response sweep keys.
    /// Includes the timed-out hop's id: its response arriving late is
    /// exactly the case this mechanism salvages.
    pub request_ids: Vec<String>,
    pub created_at_secs: u64,
    /// Retention intent (send_retained rounds): resume completes the eager
    /// Send Proof write the timeout preempted. `None` = plain send().
    #[serde(default)]
    pub proof_keep_vbc: Option<bool>,
    #[serde(default)]
    pub proof_message: Option<Vec<u8>>,

    /// ⚠ §5.2.2d — a certificate request must SURVIVE ITS OWN RESUME.
    ///
    /// The round is re-entered from this file, so anything the remaining hops
    /// need must be here. A resumed VBC round without the unsigned certificate
    /// cannot ask the outstanding issuers to sign anything, and a resumed round
    /// without the signatures already gathered silently discards them.
    ///
    /// This matters more than it looks, and the owner named why: *"axiom [is] an
    /// async protocol. it should just 'deal with it' when arrive.. not using
    /// timeout."* CL8 SPHINCS+ signing measures ~70s in-guest — routinely
    /// longer than a hop window — so for this operation resuming is the NORMAL
    /// path, not an error path. Raising the timer would be the wrong fix.
    ///
    /// CBOR of the unsigned `VBCProofBundle`. `None` on every ordinary send.
    #[serde(default)]
    pub vbc_request_cbor: Option<Vec<u8>>,
    /// CBOR of the `Vec<VbcIssuerSignature>` collected before the interruption.
    #[serde(default)]
    pub vbc_sigs_cbor: Option<Vec<u8>>,
    /// CBOR of the `NablaOodsAttestation` the round was STARTED with. A resume
    /// carries this one, never the wallet's cache: every hop must see the same
    /// reading, and a certificate's baseline stamp was taken from it. Measured
    /// 2026-09-14: `request_vbc` refreshed the cache in memory, the hop timed out
    /// before any wallet save, and a resume in a new process carried the older
    /// on-disk reading — the issuer refused "OODS stamp … disagrees with the
    /// attestation carried by the request".
    #[serde(default)]
    pub oods_attestation_cbor: Option<Vec<u8>>,
}

/// Where a completed certificate round leaves its signatures for the operator
/// surface to pick up.
///
/// Separate from `PendingRound` on purpose: the pending round is DELETED when
/// the witness round completes, and the signatures are exactly what the caller
/// needs at that moment. Keeping them in the round file would destroy them at
/// the instant they became useful.
pub(crate) fn vbc_sigs_path<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/pending_round/vbc_sigs.cbor", wallet.dir())
}

pub(crate) fn stash_vbc_sigs<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    sigs: &[axiom_core_logic::types::VbcIssuerSignature],
) {
    // Best-effort, same posture as `persist_pending_round`: losing the stash
    // costs the operator a re-request, never a wrong certificate.
    let dir = format!("{}/pending_round", wallet.dir());
    if wallet.storage_ref().mkdir_p(&dir).is_err() {
        return;
    }
    let mut buf = Vec::new();
    let owned: Vec<axiom_core_logic::types::VbcIssuerSignature> = sigs.to_vec();
    if ciborium::into_writer(&owned, &mut buf).is_ok() {
        let _ = wallet.storage_ref().write_atomic(&vbc_sigs_path(wallet), &buf);
    }
}

pub(crate) fn take_vbc_sigs<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Vec<axiom_core_logic::types::VbcIssuerSignature> {
    let path = vbc_sigs_path(wallet);
    let out = match wallet.storage_ref().read(&path) {
        Ok(Some(bytes)) => ciborium::from_reader(bytes.as_slice()).unwrap_or_default(),
        _ => Vec::new(),
    };
    let _ = wallet.storage_ref().remove(&path);
    out
}

const PENDING_ROUND_FORMAT_VERSION: u16 = 1;

fn pending_round_path<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/pending_round/current.cbor", wallet.dir())
}

fn persist_pending_round<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    pr: &PendingRound,
) {
    // Best-effort: a persist failure must never mask the timeout error the
    // caller is about to surface — the user just loses resumability.
    let dir = format!("{}/pending_round", wallet.dir());
    if wallet.storage_ref().mkdir_p(&dir).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if ciborium::into_writer(pr, &mut buf).is_ok() {
        if let Err(e) = wallet.storage_ref().write_atomic(&pending_round_path(wallet), &buf) {
            eprintln!("[send] pending-round persist failed (round not resumable): {}", e.message);
        }
    }
}

/// Persist a caller-built round for the Ark settlement replay (§12.2) —
/// the third entry into the ONE pipeline: `ark_settle` reverts the wallet
/// to the pre-trade snapshot, records the settlement tx (replayed as-is;
/// true`, same txid) as a zero-progress round, and re-enters via
/// [`resume_send`]. Nothing here forks the send logic.
pub(crate) fn persist_pending_round_for_settlement<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    pr: PendingRound,
) {
    persist_pending_round(wallet, &pr);
}

/// The wallet's persisted pending round, if any. Does NOT validate it
/// against the wallet's current state — see [`pending_round_is_current`].
pub fn load_pending_round<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Option<PendingRound> {
    let bytes = wallet.storage_ref().read(&pending_round_path(wallet)).ok()??;
    let pr: PendingRound = ciborium::from_reader(bytes.as_slice()).ok()?;
    if pr.format_version != PENDING_ROUND_FORMAT_VERSION {
        // Pre-mainnet: format drift = discard, never migrate (CLAUDE.md §13).
        let _ = wallet.storage_ref().remove(&pending_round_path(wallet));
        return None;
    }
    Some(pr)
}

/// True while the pending round still anchors to the wallet's current state
/// — i.e. no other TX committed since the interrupted send.
pub fn pending_round_is_current<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    pr: &PendingRound,
) -> bool {
    pr.consumed_state_id.as_slice() == wallet.state_id()
        && pr.wallet_seq == wallet.wallet_seq() + 1
}

/// Discard the pending round (explicit user action, or stale cleanup).
pub fn discard_pending_round<S: Storage, P: Platform>(wallet: &Wallet<S, P>) {
    let _ = wallet.storage_ref().remove(&pending_round_path(wallet));
}

/// YP-SDK §4.6e (KI#100) — which of a resumed round's ORIGINAL validators
/// stay pinned. The rule, as a pure function so a test drives it directly
/// (RULE 6 §3a): an original validator is pinned iff it has SIGNED (its
/// signature may be committed at that node — YPX-016 replay) or it is a
/// PREVIOUS WITNESS of the wallet's anchored receipt (the S-ABR overlap is
/// the security property; a previous witness is never un-pinned by
/// reachability — CarrierBoundary §4.6). Original order is kept: the pinned
/// stay first in the resumed round.
///
/// Everything else — a validator that neither signed nor is a previous
/// witness, i.e. the silent node — is un-pinned; `top_up_pinned` re-fills
/// its slot.
pub(crate) fn resume_pin_set(
    original: &[[u8; 32]],
    signed: &[[u8; 32]],
    prev_witnesses: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    original.iter().copied()
        .filter(|v| signed.contains(v) || prev_witnesses.contains(v))
        .collect()
}

/// Fill a pinned validator set up to `k` — ONE fill for both resume callers
/// (RULE 1): the KI#153 short-round top-up (missing slots) and the §4.6e
/// KI#100 substitution (un-pinned slots). `fill_order` is the caller's
/// candidate order — the ordinary selector's result (overlap-first, avoided
/// last) followed by the raw available set — and this function applies the
/// skips: an id already pinned (never duplicates), on the reactive
/// `blacklist`, or on the reachability `avoid` list. The pinned stay FIRST;
/// appended validators run the remaining hops, the last being the FACT
/// finalizer (YP-SDK §6).
///
/// `avoid` is a FILTER here, deliberately, where `select_validators` treats
/// it as an ORDERING: the silent node a resume replaces is on this list
/// (recorded at its hop timeout), and a fill that could re-seat it from the
/// raw set would undo the substitution. A previous witness on the list is
/// still seated — by the PIN (`resume_pin_set`), not by the fill; that is
/// where §4.6's immunity lives on the resume path.
pub(crate) fn top_up_pinned(
    mut pinned: Vec<[u8; 32]>,
    k: usize,
    fill_order: &[[u8; 32]],
    blacklist: &[[u8; 32]],
    avoid: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    for v in fill_order {
        if pinned.len() >= k { break; }
        if pinned.contains(v) { continue; }
        if blacklist.contains(v) { continue; }
        if avoid.contains(v) { continue; }
        pinned.push(*v);
    }
    pinned
}

// ════════════════════════════════════════════════════════════════════════
// Scar-consent pending send (YPX-001 §1.5.1) — 2026-07-11.
//
// When the overlapped validator pauses a scarred send
// (E_LAMBDA_SCAR_CONSENT_REQUIRED), the receiver gets the passcode and the
// sender must RE-INITIATE THE SAME TX (same consumed_state_id / nonce /
// epoch ⇒ same txid — `compute_txid` excludes `scar_passcode`) with the
// passcode set. The paused send's parameters persist here so the
// re-initiation can be minutes or days later, across process restarts.
// Same single-flight + staleness model as PendingRound: valid only while
// the wallet hasn't moved (any committed TX changes consumed_state_id ⇒
// the stored txid can never match again — the record self-invalidates).
// ════════════════════════════════════════════════════════════════════════

/// A send paused by the scar-consent gate, awaiting the receiver's passcode —
/// the ONE definition lives in `axiom_sdk_core::machines::pending_scar` (KI#159);
/// native and browser persist exactly these bytes at
/// `{wallet_dir}/scar_pending/current.cbor`.
pub use axiom_sdk_core::machines::pending_scar::{PendingScarSend, PENDING_SCAR_SEND_FORMAT_VERSION};

fn pending_scar_send_path<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/scar_pending/current.cbor", wallet.dir())
}

fn persist_pending_scar_send<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    ps: &PendingScarSend,
) {
    // Best-effort like persist_pending_round: a persist failure must not
    // mask the ScarConsentRequired error the caller is about to surface —
    // the user just loses the stored re-initiation context (they can
    // retry the send from scratch; the validator will re-gate it).
    let dir = format!("{}/scar_pending", wallet.dir());
    if wallet.storage_ref().mkdir_p(&dir).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if ciborium::into_writer(ps, &mut buf).is_ok() {
        if let Err(e) = wallet.storage_ref().write_atomic(&pending_scar_send_path(wallet), &buf) {
            eprintln!("[send] scar-pending persist failed (re-initiate by re-sending): {}", e.message);
        }
    }
}

/// The wallet's persisted scar-consent pending send, if any. Does NOT
/// validate freshness — see [`pending_scar_send_is_current`].
pub fn load_pending_scar_send<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Option<PendingScarSend> {
    let bytes = wallet.storage_ref().read(&pending_scar_send_path(wallet)).ok()??;
    let ps: PendingScarSend = ciborium::from_reader(bytes.as_slice()).ok()?;
    if ps.format_version != PENDING_SCAR_SEND_FORMAT_VERSION {
        // Pre-mainnet: format drift = discard, never migrate (CLAUDE.md §13).
        let _ = wallet.storage_ref().remove(&pending_scar_send_path(wallet));
        return None;
    }
    Some(ps)
}

/// True while the paused send still anchors to the wallet's current state.
pub fn pending_scar_send_is_current<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    ps: &PendingScarSend,
) -> bool {
    ps.consumed_state_id.as_slice() == wallet.state_id()
        && ps.wallet_seq == wallet.wallet_seq() + 1
}

/// Discard the scar-consent pending send (receiver declined / stale cleanup).
pub fn discard_pending_scar_send<S: Storage, P: Platform>(wallet: &Wallet<S, P>) {
    let _ = wallet.storage_ref().remove(&pending_scar_send_path(wallet));
}

/// KI#234 — may this round PRE-DISPATCH its non-final hops in parallel? Only a
/// wallet with NO scar by CORE's rule (`fact::link_is_scarred`, via
/// `heal::count_scars`) — own OR inherited. A scarred wallet's round must stay
/// sequential: the consent gate fires at hop 1, and only that hop may issue the
/// receiver a passcode. This used `Wallet::count_fact_scars()`, a hand-rolled CBOR
/// walk that ignores INHERITED scars; a wallet whose only scar was inherited was
/// pre-dispatched, TWO overlapped validators each gated and each mailed the
/// receiver a DIFFERENT passcode, and the retry pinned one of them — live
/// 2026-09-30 (fork gate, adversary mode: alpha 504018 vs delta 349215, "Wrong
/// passcode", the colluder leg could not run).
pub(crate) fn predispatch_allowed_by_scars<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> bool {
    crate::heal::count_scars(wallet) == 0
}

/// Internal: pinned re-initiation context threaded into `send_imperative`.
pub(crate) struct ScarRetry {
    nonce: u64,
    epoch: u64,
    passcode: u32,
    /// The validator that generated + stored the passcode (and notified the
    /// receiver). It MUST be the retry round's FIRST hop: only it can verify
    /// the passcode; its response voucher then unlocks the remaining
    /// overlapped hops.
    pinned_validator: [u8; 32],
}

/// Re-initiate a scar-consent-paused send with the receiver's passcode
/// (YPX-001 §1.5.1 step 6). Client-initiated only — the SDK never fires
/// this autonomously; the passcode arrives from the receiver out-of-band
/// and entering it IS the documented consent hand-off.
///
/// Rebuilds the SAME tx (pinned consumed_state_id / nonce / epoch ⇒ same
/// txid) with `scar_passcode` set, so the overlapped validator matches its
/// stored passcode, deletes it (single-use), and the round proceeds
/// normally. Refuses (and discards the record) if the wallet moved since
/// the pause.
pub fn send_with_scar_passcode<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &SendConfig,
    passcode: u32,
) -> SdkResult<SendResult>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    let ps = load_pending_scar_send(wallet).ok_or_else(|| SdkError::fatal(
        ErrorCode::ScarConsentRequired,
        "No scar-consent pending send on this wallet — nothing to re-initiate. \
         (The original send must first be paused with ScarConsentRequired.)"
            .to_string(),
    ))?;
    if !pending_scar_send_is_current(wallet, &ps) {
        discard_pending_scar_send(wallet);
        return Err(SdkError::fatal(
            ErrorCode::WalletStateStale,
            "The wallet moved since the scar-consent pause — the paused txid can \
             no longer match the validator's stored passcode. Start a fresh send \
             (it will re-gate and issue the receiver a new passcode)."
                .to_string(),
        ));
    }

    let mut cfg = config.clone();
    cfg.reference = ps.reference.clone();
    cfg.receiver_address = ps.receiver_address.clone();
    let result = send_imperative(
        wallet, &ps.to, ps.amount, nabla, &cfg, None, None,
        Some(ScarRetry {
            nonce: ps.nonce,
            epoch: ps.epoch,
            passcode,
            pinned_validator: ps.gate_validator_id,
        }),
        None, // vbc_request — a scar retry re-sends the ORIGINAL tx
        None, // vbc_sigs_out — and therefore collects no certificate
        None, // emission_claim — a scar retry is never a claim
    )?;
    // Consent round-trip complete — the validator consumed the stored
    // passcode (single-use). Clear the local record.
    discard_pending_scar_send(wallet);
    Ok(result)
}

/// Resume an interrupted witness round: sweep the inbox for responses that
/// arrived after the client gave up, then continue the remaining hops with
/// the SAME tx through the SAME pipeline. Client-initiated only (the SDK
/// never fires it autonomously — CLAUDE.md §14). Refuses (and discards the
/// round) if the wallet moved since the interruption.
pub fn resume_send<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &SendConfig,
) -> SdkResult<SendResult>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    let pr = load_pending_round(wallet).ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError,
        "resume_send: no interrupted send round is on record for this wallet",
    ))?;
    if !pending_round_is_current(wallet, &pr) {
        discard_pending_round(wallet);
        return Err(SdkError::fatal(
            ErrorCode::WalletStateStale,
            "The wallet moved since the interrupted send — that round can no \
             longer be resumed (nothing from it was committed). Send again.",
        ));
    }
    let to = pr.to.clone();
    let amount = pr.amount;
    let mut cfg = config.clone();
    cfg.reference = pr.reference.clone();
    // Captured before the move — resume completes the eager Send Proof
    // write a timed-out send_retained never got to (retention parity).
    let proof_keep_vbc = pr.proof_keep_vbc;
    let proof_message = pr.proof_message.clone();
    let proof_tx_cbor = pr.tx_cbor.clone();

    // §5.2.2d — restore the certificate request and everything already
    // gathered for it. Without this a resumed VBC round asks the outstanding
    // issuers to sign nothing and discards the signatures it had, which for an
    // operation whose in-guest signing runs ~70s would mean it could
    // essentially never complete: resuming is the NORMAL path here, not an
    // error path.
    let vbc_request: Option<axiom_core_logic::types::VBCProofBundle> =
        pr.vbc_request_cbor.as_ref()
            .and_then(|b| ciborium::from_reader(b.as_slice()).ok());
    let mut vbc_sigs: Vec<axiom_core_logic::types::VbcIssuerSignature> =
        pr.vbc_sigs_cbor.as_ref()
            .and_then(|b| ciborium::from_reader(b.as_slice()).ok())
            .unwrap_or_default();

    let result = send_imperative(
        wallet, &to, amount, nabla, &cfg, None, Some(pr), None,
        vbc_request.as_ref(),
        // Only collect when this round IS a certificate request — an ordinary
        // resumed send must not grow a certificate sink it will never fill.
        if vbc_request.is_some() { Some(&mut vbc_sigs) } else { None },
        None, // emission_claim — a resumed round is never a claim (claims are not resumable)
    )?;
    // Hand the accumulated certificate signatures back to the caller through
    // the round file, so a `resume` that still falls short can be resumed
    // AGAIN without losing ground. `validator_join::resume_vbc_request` reads
    // them from here.
    if vbc_request.is_some() {
        stash_vbc_sigs(wallet, &vbc_sigs);
    }
    if let Some(keep_vbc) = proof_keep_vbc {
        // Best-effort: the round is COMMITTED — a proof-write failure must
        // not surface as a failed send. Logged; export_send_proof will
        // report the missing artifact if it's ever asked for.
        if let Err(e) = persist_send_proof_from_parts(
            wallet, &result.txid, proof_tx_cbor, proof_message.as_deref(), keep_vbc,
        ) {
            eprintln!("[send] resume: Send Proof retention failed (send itself committed): {}", e.message);
        }
    }
    Ok(result)
}

// ════════════════════════════════════════════════════════════════════════
// Send Proof — bank-grade retention + export (SDK-only; Tier 2 of
// docs/AXIOM_DESIGN_SendProof.md). `send_retained()` DELEGATES to the same
// `send_imperative()` that `send()` uses — no forked logic, no drift. It binds
// an optional payment `message` via `reference = BLAKE3(message)` and EAGERLY
// persists the proof material to a compaction-immune per-txid store
// `{wallet_dir}/send_proofs/{txid}.cbor`. Plain `send()` is byte-identical and
// untouched. Touches NO core/protocol: the captured Transaction already carries
// the sender's `client_sig` (binds `reference`); `wallet.last_receipt` already
// carries the k witness sigs + CoreID + SDID.
// ════════════════════════════════════════════════════════════════════════


/// Bank-grade send: the same payment as [`send`], plus durable proof retention.
///
/// Delegates to the shared `send_imperative` (identical send behavior + bytes),
/// binds an optional `message` into the signed Transaction via
/// `reference = BLAKE3(message)`, and eagerly persists the proof material so it
/// survives FACT compaction. Returns the same [`SendResult`] as [`send`].
pub fn send_retained<S, P, N>(
    wallet: &mut Wallet<S, P>,
    to: &str,
    amount: u64,
    message: Option<&[u8]>,
    nabla: &N,
    config: &SendConfig,
) -> SdkResult<SendResult>
where
    S: Storage,
    P: Platform,
    N: axiom_sdk_core::traits::NablaTransport,
{
    send_retained_impl(wallet, to, amount, message, nabla, config, false)
}

/// PQ-durable bank-grade send: identical payment + retention to [`send_retained`],
/// but the retained proof KEEPS each witness's VBC bundle so it can later be
/// verified with `verify_send_proof_pq` — a post-quantum walk that proves every
/// witness is a real network validator chained to the genesis roots, not just a
/// set of distinct Ed25519 keys. Larger on disk (the SPHINCS+/Dilithium VBC chain
/// is retained) but durable for decades and forgery-proof. Same [`SendResult`],
/// same byte-identical send path. The classical [`send_retained`] is unchanged.
pub fn send_retained_pq<S, P, N>(
    wallet: &mut Wallet<S, P>,
    to: &str,
    amount: u64,
    message: Option<&[u8]>,
    nabla: &N,
    config: &SendConfig,
) -> SdkResult<SendResult>
where
    S: Storage,
    P: Platform,
    N: axiom_sdk_core::traits::NablaTransport,
{
    send_retained_impl(wallet, to, amount, message, nabla, config, true)
}

/// Shared body for [`send_retained`] (`keep_vbc = false`, classical) and
/// [`send_retained_pq`] (`keep_vbc = true`, PQ-durable). One send pipeline, one
/// retention path — the only difference is which receipt strip is applied.
fn send_retained_impl<S, P, N>(
    wallet: &mut Wallet<S, P>,
    to: &str,
    amount: u64,
    message: Option<&[u8]>,
    nabla: &N,
    config: &SendConfig,
    keep_vbc: bool,
) -> SdkResult<SendResult>
where
    S: Storage,
    P: Platform,
    N: axiom_sdk_core::traits::NablaTransport,
{
    // Bind the message through the already-signed `reference` field (hash always).
    let mut cfg = config.clone();
    if let Some(m) = message {
        cfg.reference = blake3::hash(m).to_hex().to_string();
    }

    // Same send path as send(); capture the exact canonical Transaction CBOR.
    let mut tx_cbor: Vec<u8> = Vec::new();
    let result = match send_imperative(wallet, to, amount, nabla, &cfg, Some(&mut tx_cbor), None, None, None, None, None) {
        Ok(r) => r,
        Err(e) => {
            // Retention parity for RESUMABLE rounds (2026-07-07 review
            // follow-up): if the timeout just persisted a pending round,
            // record the retention intent on it — resume_send() then writes
            // the same eager proof at completion that this call would have.
            if e.code == ErrorCode::NetworkTimeout {
                if let Some(mut pr) = load_pending_round(wallet) {
                    if pending_round_is_current(wallet, &pr) && pr.proof_keep_vbc.is_none() {
                        pr.proof_keep_vbc = Some(keep_vbc);
                        pr.proof_message = message.map(|m| m.to_vec());
                        persist_pending_round(wallet, &pr);
                    }
                }
            }
            return Err(e);
        }
    };
    persist_send_proof_from_parts(wallet, &result.txid, tx_cbor, message, keep_vbc)?;
    Ok(result)
}

/// ONE retention writer (CLAUDE.md §12 — the RetainedSend bytes are digest-
/// sealed, so exactly one builder): strip the freshly-stored receipt and
/// persist the Send Proof for `txid_hex`. Called by `send_retained_impl`
/// (the eager write) and by `resume_send` completing a retained round.
fn persist_send_proof_from_parts<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    txid_hex: &str,
    transaction_cbor: Vec<u8>,
    message: Option<&[u8]>,
    keep_vbc: bool,
) -> SdkResult<()> {
    // Strip the captured receipt: classical drops the large UNAUTHENTICATED
    // aux data (per-witness execution_proof / VBC bundles / hints + the zkVM
    // fact_proof) — ~79x smaller; PQ-durable keeps the VBC chain so the proof
    // can prove validator legitimacy to the genesis roots forever. Every
    // attested fact unchanged either way.
    let receipt_cbor = match wallet.last_receipt() {
        Some(raw) => match ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(raw) {
            Ok(full) => {
                let minimal = if keep_vbc {
                    axiom_sdk_core::send_proof::minimal_receipt_for_proof_keep_vbc(&full)
                } else {
                    axiom_sdk_core::send_proof::minimal_receipt_for_proof(&full)
                };
                let mut b = Vec::new();
                ciborium::into_writer(&minimal, &mut b).map_err(|e| {
                    SdkError::fatal(ErrorCode::InternalError, format!("strip receipt: {}", e))
                })?;
                b
            }
            // Unparseable stored receipt (shouldn't happen) — keep raw so the
            // proof is still produced; it just stays large.
            Err(_) => raw.to_vec(),
        },
        None => Vec::new(),
    };
    let record = RetainedSend {
        format_version: SEND_PROOF_FORMAT_VERSION,
        kind: "send".to_string(),
        txid_hex: txid_hex.to_string(),
        transaction_cbor,
        receipt_cbor,
        message: message.map(|m| m.to_vec()),
        anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
        bundle_digest: [0u8; 32],
    }
    .sealed();
    persist_retained_send(wallet, &record)
}

/// Read the raw retained Send Proof record for a txid (the eager artifact
/// written at send time). `verify_send_proof` consumes this.
pub fn export_send_proof<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    txid_hex: &str,
) -> SdkResult<Vec<u8>> {
    let path = format!("{}/send_proofs/{}.cbor", wallet.dir(), txid_hex);
    wallet.storage_ref().read(&path)?.ok_or_else(|| {
        SdkError::fatal(
            ErrorCode::StorageError,
            format!("no Send Proof retained for txid {}", txid_hex),
        )
    })
}

fn persist_retained_send<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    record: &RetainedSend,
) -> SdkResult<()> {
    let dir = format!("{}/send_proofs", wallet.dir());
    wallet.storage_ref().mkdir_p(&dir)?;
    let mut buf = Vec::new();
    ciborium::into_writer(record, &mut buf).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("serialize Send Proof: {}", e))
    })?;
    wallet
        .storage_ref()
        .write_atomic(&format!("{}/{}.cbor", dir, record.txid_hex), &buf)
}

pub(crate) fn send_imperative<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
    wallet: &mut Wallet<S, P>,
    to: &str,
    amount: u64,
    nabla: &N,
    config: &SendConfig,
    proof_tx_out: Option<&mut Vec<u8>>,
    // Resumable-round entry (late-response salvage): `Some` re-enters this
    // SAME pipeline with an interrupted round's persisted state — same tx,
    // already-collected sigs, remaining hops — instead of building a new tx.
    // NOT a second pipeline (the SendMachine lesson): every branch below is
    // a data-source switch, never forked logic.
    resume: Option<PendingRound>,
    // Scar-consent re-initiation (YPX-001 §1.5.1): `Some` pins nonce/epoch
    // to the paused send's values (⇒ same txid) and sets `scar_passcode`
    // on the rebuilt tx. Same data-source-switch rule as `resume`.
    scar_retry: Option<ScarRetry>,
    // ⚠ VALIDATOR OPERATORS ONLY (§5.2.2d). `Some` turns this round into a
    // CERTIFICATE REQUEST: the tx is stamped `TxKind::VbcRequest` and each
    // witness returns a CL8 signature instead of a payment cheque.
    //
    // The kind is DERIVED from this field rather than passed alongside it, so
    // "kind says VbcRequest but no cert is attached" — and its mirror — are
    // both unrepresentable. A separate kind parameter would be a second
    // source of the same truth (RULE 1).
    //
    // General users must never reach this. See `request_vbc`.
    vbc_request: Option<&axiom_core_logic::types::VBCProofBundle>,
    // Collected CL8 signatures, one per responding witness. An out-param
    // rather than a `SendResult` field deliberately: a certificate is a
    // validator-only artifact and must not appear on the type that every
    // ordinary send returns (§5.2.2d).
    mut vbc_sigs_out: Option<&mut Vec<axiom_core_logic::types::VbcIssuerSignature>>,
    // YP §25.2.4 / design §4.2a — `Some` turns this round into a CONTRIBUTION
    // EMISSION CLAIM: the tx is stamped `TxKind::EmissionClaim`, `amount` is the
    // attested share, no value leaves the sender (the pool pays the receiver's
    // cheque), and the attestation rides the witness payload for Core's pins.
    // Kind derived from the field, as for `vbc_request` (RULE 1).
    emission_claim: Option<&axiom_core_logic::types::FobClaimAttestation>,
) -> SdkResult<SendResult> {
    // A FRESH entry: not a resume, not a scar-consent re-initiation.
    let fresh_entry = resume.is_none() && scar_retry.is_none();
    // ── Gate: KI#112 — every fresh entry, ONE guard (see the fn) ──
    if fresh_entry {
        ki112_fresh_entry_guard(wallet)?;
    }
    // ── Gate: do NOT widen an existing Nabla divergence (KI#52) ──
    // `send` saves the wallet's CANONICAL state BEFORE registering with Nabla
    // (correct — a crash after a successful register must not lose the state,
    // see `feedback_save_before_network`). So a register that FAILS leaves the
    // wallet exactly ONE link ahead of Nabla, which `heal()` repairs by
    // re-registering the tip.
    //
    // Advance again before repairing and the wallet is TWO links ahead — and
    // heal only ever re-registers the TIP, so it can no longer re-align:
    // `needs_resync` blocks the burn (burning cannot fix a divergence), §14
    // forbids adopting network state, and the wallet is WEDGED with no
    // recovery path. Measured across 20 soak runs / 3,540 subprocess logs
    // before this guard existed (KnownIssues KI#52).
    //
    // A true multi-link repair is not currently possible: the wallet retains
    // only `last_receipt`, so it does not hold the k=3 receipts the earlier
    // links would need to re-register. Prevention is therefore the load-
    // bearing fix — keep the divergence at ONE link, where heal already works.
    //
    // This refuses only NEW value movement. `heal()` re-registers through
    // `register_with_nabla` directly and is unaffected, so the repair path
    // stays open. Recovery action is explicit so a UI can act on it.
    if wallet.needs_resync() {
        return Err(SdkError::needs_heal(
            ErrorCode::PartialCommit,
            "wallet state is ahead of Nabla (a previous register did not land).              Sending again would put it MORE than one link ahead, which heal              cannot re-align. Run wallet.heal() to re-register the missing              transition first."
                .to_string(),
        ));
    }

    // ── Gate: SDK must be set up ────────────────────────────────
    // `axiom_sdk::setup()` validates the Core ELF is reachable AND
    // loads validator + Nabla hint files into the runtime. Without
    // it CL1 would ship empty proofs and broadcast would have no
    // addresses; both produce misleading errors downstream.
    crate::runtime::ensure_setup()?;

    // ── Fill in defaults from runtime ───────────────────────────
    // Empty `validators` / `nabla_addresses` in `config` mean "use the
    // hint-file defaults". Callers that pre-fill these (notably the
    // pre-migration Python soak harness) still work — their explicit
    // values win over runtime.
    let mut config = fill_send_config_defaults(config);
    // Keep only validators the application can deliver to (declared
    // carriers — see `declared_carrier_validators`). Selecting one it
    // cannot reach strands the witness round in a timeout.
    config.validators = declared_carrier_validators(&config.validators)?;
    let config = &config;

    // ── YPX-021 §8.2: the OODS reading rides the register RESPONSE ─────
    // The client does NOT separately query Nabla for it (AXIOM Origin 2026-07-03)
    // — except the three fresh-fetch cases below (stake lock; a round Core judges
    // on an attested tick with nothing cached, KI#239; TVL, KI#227):
    // the previous register cached the writer's signed reading on the wallet;
    // carry that cached reading into THIS send's Core inputs so all k
    // validators bind the same flag into receipt_commitment. `None` until the
    // first register completes — legal only for a round Core does not judge on an
    // attested tick (KI#239: otherwise one is fetched below).
    // `mut` is consumed only by the `chaos`-gated OODS-inject block below;
    // without that feature the binding is read-only.
    #[cfg_attr(not(feature = "chaos"), allow(unused_mut))]
    // A RESUMED round carries the reading it started with (PendingRound), never the cache.
    let resumed_reading: Option<Vec<u8>> = resume.as_ref().and_then(|pr| pr.oods_attestation_cbor.clone());
    let mut oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation> =
        resumed_reading.as_deref().or(wallet.last_oods_attestation()).and_then(|b| ciborium::from_reader(b).ok());
    // TEST-ONLY adversary hook (YPX-021 OODS-inject soak). Corrupts the
    // carried attestation so Core CL3's verify_oods_attestation MUST
    // hard-reject the witness round — the sustained live adversary the
    // one-shot harnesses don't provide. Compiled ONLY under the `chaos`
    // cargo feature (off in the release build; see sdk/client Cargo.toml),
    // and AXIOM_OODS_INJECT is never set in production regardless.
    // Synthesizes a placeholder when the cache is empty so the inject is
    // deterministic (always a tampered attestation is carried → always
    // rejected → no false "leak" on a pre-register send).
    #[cfg(feature = "chaos")]
    if let Ok(mode) = std::env::var("AXIOM_OODS_INJECT") {
        let att = oods_attestation.get_or_insert_with(|| {
            axiom_core_logic::types::NablaOodsAttestation {
                oods_size: 1, tick: 1, baseline_size: 0, baseline_tick: 0,
                nabla_node_pk: [0u8; 32], nabla_signature: vec![0u8; 64],
                nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(),
                nbc_commitment: Vec::new(),
            }
        });
        if att.nabla_signature.is_empty() { att.nabla_signature = vec![0u8; 64]; }
        match mode.as_str() {
            "tamper_sig" => att.nabla_signature[0] ^= 0x01,   // Ed25519 reading-sig gate
            "strip_anchor" => att.nbc_issuer_pk.clear(),       // root-authority gate
            "foreign_pk" => att.nabla_node_pk = [0xAB; 32],    // sig + anchor window
            _ => att.nabla_signature[0] ^= 0x01,
        }
        eprintln!("[YPX-021-INJECT] corrupted OODS attestation (mode={mode}) — \
                   Core MUST reject this send");
    }
    // ── §5.2.2c — A STAKE-LOCKED WALLET NEEDS A *FRESH* READING ──────────
    //
    // Core judges stake RELEASE on the attested tick the round carries
    // (`validation.rs`: `flag.tick < st.hibernation_until` ⇒ StakeLocked). The
    // cached reading above is refreshed ONLY by a Nabla register, and a
    // register only happens inside a send or redeem round — so for a locked
    // wallet the cached tick is the one taken during the claim redeem that
    // STAMPED the deadline. It is therefore ALWAYS older than the deadline it
    // is compared against, and the lock could never release: measured
    // 2026-09-06, refused `E_STAKE_LOCKED` 345s past both deadlines, with the
    // mesh tick tracking unix time to within 2s the whole while.
    //
    // So fetch the reading fresh, exactly as `validator_join.rs` does for the
    // certificate's tick, and prime the cache so the witness round carries THIS
    // one — the same field every hop already reads, no second pathway.
    //
    // ⚠ Scoped to a locked wallet on purpose. ~~Everywhere else the cached
    // reading is correct (YPX-021 Phase 1 economy: the client does not
    // separately query Nabla), and this is the ONE place the tick decides
    // whether the transaction is allowed at all.~~ WRONG since §23.15 TVL
    // shipped (2026-09-27): the tick ALSO decides TVL, and a cached reading a
    // failed register left stale can never clear it — the SECOND fresh-fetch
    // exception is the TVL step below (KI#227, corrected 2026-09-29).
    //
    // ⚠ FAILS CLOSED, LOUDLY. Carrying the stale reading instead would ask
    // Core a question about time using evidence from before the deadline, and
    // get "still locked" — a wrong answer that looks like a protocol verdict on
    // release. Better to say we could not establish the time.
    // §4.2a / KI#167 — a NO-VALUE kind passes the lock without proving release,
    // so it must NOT swap in a fresh reading: a certificate request carries the
    // reading its OODS baseline was stamped from, and the issuers refuse a
    // request whose attestation disagrees with that stamp by even one tick
    // (live gate 2026-09-14: "(9, tick …312) disagrees with … (9, tick …313)").
    // KI#227: set when the stake-lock branch already fetched fresh, so the TVL
    // step below never asks Nabla twice in one send.
    let mut oods_fetched_fresh = false;
    if wallet.wall_clock_lock() != 0 && vbc_request.is_none() && emission_claim.is_none() && resumed_reading.is_none() {
        oods_fetched_fresh = true;
        let fresh = crate::nabla::fetch_oods_attestation(nabla, &config.nabla_addresses)
            .ok_or_else(|| SdkError::fatal(
                ErrorCode::NetworkTimeout,
                "this wallet holds a validator stake lock, and no Nabla node \
                 answered with a fresh OODS reading. Core judges the lock's \
                 release on the ATTESTED TICK a round carries, so without a \
                 current reading the send cannot demonstrate the deadline has \
                 passed — and a stale one would be refused as still-locked. \
                 Retry when a Nabla node is reachable.".to_string(),
            ))?;
        let mut buf = Vec::new();
        ciborium::into_writer(&fresh, &mut buf).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("OODS encode failed: {e}")))?;
        wallet.set_last_oods_attestation(Some(buf));
        oods_attestation = Some(fresh);
    }
    // ── KI#239 (residual) — a round Core judges on an ATTESTED tick must carry one ──
    //
    // The cache above is filled only by a register ack, so a RESTORED wallet
    // (`Wallet::restore` ⇒ `None`) or one whose register acks carried no reading
    // reaches here with nothing — and when its last receipt's witnesses carry
    // VBCs, Core's `verify_vbc_expiry` refuses the round at hop 1
    // (`E_VBC_NO_ATTESTED_TICK`, KI#130). `ensure_required_reading` asks Core
    // that question and, only when the answer is "required" and nothing is
    // carried, fetches ONE fresh reading (fails closed, retryable). It never
    // replaces a carried reading — cached, stake-lock fresh, resumed or injected.
    // `prev` = the wallet's last receipt then `config.prev_receipts`: the SAME
    // order the witness payload ships (`prev_receipts_cbor` below).
    // The third exception to "the client never separately queries Nabla for
    // OODS" (YP-SDK §YPX-021), beside the stake lock and the TVL step.
    #[cfg(feature = "chaos")]
    let oods_injected = std::env::var("AXIOM_OODS_INJECT").is_ok(); // the tampered reading must reach Core
    #[cfg(not(feature = "chaos"))]
    let oods_injected = false;
    let mut required_fetched_fresh = false;
    if send_may_fetch_required_reading(resumed_reading.is_some(), vbc_request.is_some(), oods_injected) {
        let prev: Vec<axiom_core_logic::types::Receipt> = wallet.last_receipt()
            .into_iter()
            .chain(config.prev_receipts.iter().map(|v| v.as_slice()))
            .filter_map(|b| ciborium::from_reader(b).ok())
            .collect();
        let sender_wallet_id = wallet.address().unwrap_or_default();
        required_fetched_fresh = ensure_required_reading(wallet, nabla, &config.nabla_addresses,
            &sender_wallet_id, to, &prev, &mut oods_attestation)?;
    }
    // ── §23.15 TVL (KI#227) — the carried reading must be able to CLEAR the floor ──
    //
    // Core's `verify_tx_velocity` refuses a round whose attested tick is fewer
    // than `TX_VELOCITY_MIN_TICKS` (dev twin for a dev-class account) after the
    // previous receipt's `oods_flag.tick`. The reading carried above is the one
    // CACHED from the last register ACK — so when that register FAILED (Nabla
    // down, chaos, a scar path) the cache still holds the reading the previous
    // send itself carried, i.e. the very tick stamped into `prev.oods_flag`, and
    // every later send was `E_TX_VELOCITY_TOO_FAST` however long the wallet
    // waited (found live on trustmesh 2026-09-29; the deployed 928f19c6 fleet
    // had it since TVL shipped 09-27).
    //
    // So: when the cached reading cannot clear the floor, fetch ONE fresh reading
    // (the stake-lock path's helper, RULE 1) and prime the cache with it. If the
    // fresh reading STILL cannot clear it — or no node answers — refuse with the
    // retryable `TxVelocityWait` BEFORE any witness request (nothing witnessed,
    // nothing moved); never loop. A cache that clears costs no extra query.
    //
    // ⚠ The 07-03 rule "the client never separately queries Nabla for OODS" now
    // has THREE exceptions — the stake lock, the KI#239 required reading (both
    // above) and this one (YP-SDK §YPX-021).
    // ⚠ Scope: a RESUME carries the reading its collected sigs were made with;
    // the no-value kinds (VBC request, emission claim) are TVL-exempt in Core
    // and a VBC request must keep the reading its baseline was stamped from.
    // HAL / RECALL / heal-burns do not come through here (heal.rs; Core exempts
    // them / skips TVL for `TxKind::Heal`). A user send TO `BURN_ADDRESS` is an
    // ordinary kind and IS covered.
    // ⚠ RULE 5: convenience. Core is the rule; this only stops the SDK spending a
    // witness round on a reading it knows Core refuses.
    if vbc_request.is_none() && emission_claim.is_none() && resumed_reading.is_none() && !oods_injected {
        tvl_oods_gate(wallet, nabla, &config.nabla_addresses, &config.prev_receipts,
            &mut oods_attestation, oods_fetched_fresh || required_fetched_fresh)?;
    }
    // (OODS flag is stamped by Core CL3 from the carried attestation; the SDK no longer
    // needs a local copy now that partial-receipt synthesis is gone.)
    if oods_attestation.is_none() {
        // Reached only when Core does NOT judge this round on an attested tick
        // (`ensure_required_reading` above fetched otherwise, or failed closed),
        // or for a resume / certificate request, which carry their own reading.
        eprintln!("[YPX-021] no OODS reading carried — Core does not require one for \
                   this round; its receipt will carry no health flag");
    }

    // ── Validate ────────────────────────────────────────────────
    // A VBC request carries amount 0 and moves no value (§5.2.2b — the
    // binding precedes the funding; Core exempts it from the dust and
    // overdraft rules the same way). This mirror check refused every empty
    // wallet's request locally, before anything reached the wire (2026-09-08).
    // The emission claim is the other NO-VALUE kind: the sender's balance never
    // moves, so neither the dust floor nor the overdraft mirror applies.
    let is_vbc_request = vbc_request.is_some() || emission_claim.is_some();
    if let Some(att) = emission_claim {
        // The register message carries the attestation (`take_fob_claim_pending`
        // in `nabla::register_with_nabla`) — the writer's verify #1 reads it.
        wallet.set_fob_claim_pending(Some(att.clone()));
    }
    if !is_vbc_request && amount < DUST_THRESHOLD {
        return Err(SdkError::fatal(
            ErrorCode::DustAmount,
            format!("Amount {} below dust threshold {}", amount, DUST_THRESHOLD),
        ));
    }
    if !is_vbc_request && wallet.balance() < amount {
        return Err(SdkError::fatal(
            ErrorCode::InsufficientBalance,
            format!("Insufficient balance: have {}, need {}", wallet.balance(), amount),
        ));
    }
    if !to.contains('/') || !to.contains('@') {
        return Err(SdkError::fatal(
            ErrorCode::InvalidRecipient,
            format!("Invalid recipient address: {}", to),
        ));
    }

    // ── Supplemental-registration auto-sweep (YP §17.9.4.3) ─────
    //
    // Drain any pending Nabla registers from prior failed sends/redeems/heals
    // before starting the new send. Each successful supplemental register
    // populates the corresponding FACT chain link's nabla_confirmation,
    // clearing the scar in-place without requiring wallet.heal().
    //
    // Best-effort: doesn't fail the new send if some pending entries stay
    // Pending. The sweep stops on first transient failure (Nabla's SMT
    // advances monotonically — later entries can't drain before earlier
    // ones). Throttled entries (within their per-entry backoff window)
    // are skipped and retried on a later sweep.
    //
    // Runs BEFORE the witness round so any unscarred links land in the
    // prev_receipts shipped on this TX.
    if !wallet.pending_registrations().is_empty() {
        let summary = crate::registration::drain_before_state_advance( // KI#204: never leapfrog a queued registration
            
            wallet, nabla, &config.nabla_addresses,
        );
        if summary.succeeded > 0 || summary.still_pending > 0 {
            eprintln!(
                "[send] supplemental-sweep: attempted={} succeeded={} still_pending={} skipped_throttled={} skipped_no_nabla={}",
                summary.attempted, summary.succeeded, summary.still_pending,
                summary.skipped_throttled, summary.skipped_no_nabla,
            );
        }
    }

    // YPX-001 §1.5.1a/§1.5.1b + ForkSettlement §4 (wave 5) — resolve INHERITED
    // scars and refuse a fresh send while an origin is still SETTLING
    // (`ScarSettling`). ~~"fetch the origin txids' attestations (re-registered
    // or BURNED)"~~ — only a SETTLED registration clears (KI#221). Runs before
    // the disk re-check and every witness request.
    inherited_scar_gate(
        wallet, nabla, &crate::runtime::runtime().nabla_picker, fresh_entry,
        axiom_sdk_core::inherited_sweep::attestation_preverify,
        to == axiom_core_logic::types::BURN_ADDRESS, // §9m: a burn never waits
    )?;

    // Concurrent-fork race guard. The wallet's flock has been held
    // continuously since load(), but a sibling subprocess (forked from
    // the same parent before our load) can have committed a redeem
    // and rewritten wallet.axiom between our load() and now. Re-read
    // disk and compare to in-memory; if state_id or wallet_seq
    // diverge, our in-memory copy is pre-redeem and any witness
    // payload built off it would hit S-ABR LOOKUP MISS at every
    // already-caught-up validator. Fail fast with a retryable
    // WalletStateStale so the next fork load()s fresh state.
    wallet.verify_state_matches_disk()?;

    // KnownIssue #3 guard: refuse to send when wallet_seq > 1 but
    // last_receipt is missing. Core's CL2 requires non-empty
    // prev_receipts for any non-genesis TX (wallet_seq > 1) and
    // rejects with E_MISSING_PREV_RECEIPTS otherwise. Without this
    // guard the SDK silently builds a witness payload with
    // prev_receipts=[]; Lambda's CL2 then rejects every validator's
    // sig request, soak-time validator_reject counter ticks up,
    // wallet retries on the next fork. Surface here instead so the
    // caller knows the wallet state is incomplete and can recover
    // (reload from disk, check for partial-commit residue, etc.).
    //
    // The eprintln captures the wallet_seq value so soak diagnostics
    // can pin down which code path produced a wallet without
    // last_receipt — see docs/AXIOM_REPORT_KnownIssues.md #3.
    if wallet.wallet_seq() >= 1 && wallet.last_receipt().is_none() {
        eprintln!(
            "[KI#3-DIAG] wallet.send refused: wallet_seq={} but last_receipt=None — \
             this is the impossible-by-protocol case that produces E_MISSING_PREV_RECEIPTS \
             on the validator side. Caller MUST reload wallet state before retry.",
            wallet.wallet_seq(),
        );
        return Err(SdkError::retryable(
            ErrorCode::WalletStateStale,
            format!(
                "wallet_seq={} but last_receipt missing — non-genesis send needs prior \
                 receipt; reload wallet state and retry",
                wallet.wallet_seq()
            ),
        ));
    }

    // Auto-derive k from receiver's address tier (YPX-007).
    // Overrides config.k — the receiver's address is authoritative.
    //
    // EXCEPTION — CHARGE (§10.3): sending TO a k=0 Ark address is an ONLINE load of
    // your own Ark wallet, witnessed at the SENDER's tier — the k=0 receiver tier does
    // NOT reduce the witness count (Core mirrors this at validation.rs Step 3). Deriving
    // k=0 here asks for zero witnesses → the online round has no quorum and hangs (the
    // charge/unload DISCOVERY smoke, 2026-07-19). So a k=0 receiver uses the sender's
    // tier (floor 3). An offline ⟠→⟠ trade never comes through `send()` — it uses the
    // ark_session ArkSendFinalize path.
    // YP §17.3.1.4 v2.19.0 (KI#150): ONE builder, shared with the wasm client.
    let sender_wallet_id = wallet.address().unwrap_or_default();
    let k = axiom_sdk_core::send_round_k(to, &sender_wallet_id)
        .unwrap_or(config.k); // fallback for special addresses (BURN, DEED, etc.)

    // ── Latest-wins: a fresh send abandons any earlier pending round ──
    // (AXIOM Origin 2026-07-07). Two interrupted rounds from the same state would
    // be ambiguous to resume; the rule is simple: starting a NEW send
    // discards the old round — only the latest interruption is resumable.
    // Funds-safe: an abandoned round can never finalize (the client drives
    // every hop; nobody continues it), so balance is untouched; the only
    // residue is a possible dangling single-validator commit, which the
    // existing route-around/heal machinery already absorbs (identical to
    // the manual timeout→retry flow this replaces). Resume entries skip
    // this — they ARE the continuation of the pending round.
    // ⚠ Since ForkSettlement wave 5 a FRESH entry never reaches this with a
    // CURRENT round — `ki112_fresh_entry_guard` refused it at the top (the
    // "funds-safe" argument above ignored that the abandoned round may have
    // COMMITTED, KI#112). What remains here: a scar-consent re-initiation
    // (its paused send never witnessed, so a round on disk is the one being
    // replaced by the consented retry).
    if resume.is_none() {
        if let Some(pr) = load_pending_round(wallet) {
            eprintln!(
                "[send] abandoning earlier pending round (send of {} to {}) — latest send wins",
                pr.amount, pr.to,
            );
            discard_pending_round(wallet);
        }
    }

    // ── Build transaction (fresh) / decode it (resume) ─────────
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let (tx_struct, wallet_seq, nonce, epoch) = match &resume {
        Some(pr) => {
            // Resume: the SAME signed tx, byte-identical canonical form ⇒
            // same txid the already-collected sigs witnessed. Guarded by
            // resume_send(); re-checked here (cheap, load-bearing).
            let t: axiom_core_logic::types::Transaction =
                ciborium::from_reader(pr.tx_cbor.as_slice()).map_err(|e| SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("resume_send: pending tx decode: {e}"),
                ))?;
            if pr.consumed_state_id.as_slice() != wallet.state_id()
                || t.wallet_seq != wallet.wallet_seq() + 1
            {
                discard_pending_round(wallet);
                return Err(SdkError::fatal(
                    ErrorCode::WalletStateStale,
                    "resume_send: the wallet moved since the interrupted round".to_string(),
                ));
            }
            let (seq, nonce, epoch) = (t.wallet_seq, t.nonce, t.epoch);
            (t, seq, nonce, epoch)
        }
        None => {
            let wallet_seq = wallet.wallet_seq() + 1;
            // Scar-consent re-initiation pins nonce/epoch to the paused
            // send's values: consumed_state_id is unchanged (staleness
            // guard upstream), so the rebuilt tx reproduces the SAME txid
            // and the overlapped validator can match its stored passcode
            // (`compute_txid` excludes `scar_passcode` by design).
            let (nonce, epoch) = match &scar_retry {
                Some(sr) => (sr.nonce, sr.epoch),
                None => (now.as_micros() as u64, now.as_secs()),
            };
            let sender_addr = wallet.address()?;

            // §5.2.2d — Core appends a per-kind domain tag, so the client must
            // sign the SAME bytes or its own signature will not verify. This
            // pipeline carries Normal, the certificate request and the emission
            // claim; the kind is derived ONCE here and both the signing message
            // and the tx use it.
            //
            // The bytes are CORE'S OWN builder (KI#55, `signing_message` →
            // `compute_signing_message_public`), never a local literal (RULE 1 /
            // Pattern 1): a second spelling of a tag is invisible at compile time
            // and surfaces only as E_INVALID_CLIENT_SIG on the mesh — which is
            // exactly how this was found, on the first live certificate request.
            let send_kind = if vbc_request.is_some() {
                axiom_core_logic::types::TxKind::VbcRequest
            } else if emission_claim.is_some() {
                axiom_core_logic::types::TxKind::EmissionClaim
            } else {
                axiom_core_logic::types::TxKind::Normal
            };
            let consumed32: [u8; 32] = wallet.state_id().try_into().map_err(|_| SdkError::fatal(
                ErrorCode::InternalError, "send: wallet state_id is not 32 bytes".to_string()))?;
            let sig_msg = signing_message(
                &consumed32, wallet_seq, &sender_addr, to,
                amount, &config.reference, nonce, epoch, None, send_kind.clone(),
            );
            let client_sig = wallet.sign(&sig_msg)?;

            // Build the tx dict as CBOR map. `receiver_address` (YP §16.14.11)
            // is the optional cheque-delivery email override; signature already
            // binds to receiver_wallet_id, not receiver_address, so threading
            // this in after sig construction is correct. `scar_passcode` is
            // likewise outside the signing message (consent token, verified
            // against Lambda storage — not client-authenticated data).
            (build_tx(
                wallet.state_id(), wallet.public_key(), wallet_seq,
                &sender_addr, to, amount, &config.reference, nonce, epoch,
                &client_sig,
                config.receiver_address.as_deref(),
                scar_retry.as_ref().map(|sr| sr.passcode),
                send_kind,
            ), wallet_seq, nonce, epoch)
        }
    };

    // ── Send Proof retention hook (SDK-only) ────────────────────
    // Capture the typed Transaction (serde) for send_retained() so the
    // offline verifier decodes it directly via core-logic's compute_txid /
    // verify_client_signature_public. No-op for plain send() (None) — the
    // canonical `tx` value below is byte-identical to before.
    if let Some(slot) = proof_tx_out {
        let mut tx_bytes = Vec::new();
        if ciborium::into_writer(&tx_struct, &mut tx_bytes).is_ok() {
            *slot = tx_bytes;
        }
    }

    retain_recallable_tx(wallet, &tx_struct);

    // ForkSettlement wave 2a — the leg this send's Nabla register carries.
    // Derived BEFORE any witness round so a wallet whose key cannot form a leg
    // (non-32-byte client_pk) fails here, with no funds moved, instead of
    // after the k validators witnessed a transition it could never register.
    let send_leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(&tx_struct)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("send: no register leg for this transaction ({e:?}) — refusing before witnessing"),
        ))?;

    let tx = tx_struct.to_canonical_cbor_value();

    // ── Select validators (YPX-007 §8.2 tier-aware) ────────────
    let available_ids: Vec<[u8; 32]> = config.validators.iter()
        .map(|(id, _, _)| *id).collect();
    // Parallel proof_caps slice: `Zkvm` only for a validator whose Core-signed
    // ZKP qualification record was verified (YP-SDK §5.1, KI#125); everyone
    // else — including an unknown id — is Dmap. A preference, never a filter.
    let proof_caps: Vec<axiom_sdk_core::ProofCap> = available_ids.iter()
        .map(|id| crate::runtime::runtime().preferred_proof_cap(id))
        .collect();
    // Hard filter for ZKP-tier sends, soft preference otherwise.
    let requires_zkp = axiom_sdk_core::wallet_id_decode_tier(to)
        .map(|(_, proof_type, _)| proof_type == axiom_sdk_core::PROOF_TYPE_ZKP)
        .unwrap_or(false);
    let mut seed = [0u8; 32];
    // Use nonce as randomness source
    seed[..8].copy_from_slice(&nonce.to_le_bytes());
    seed[8..16].copy_from_slice(&epoch.to_le_bytes());

    // Auto-extract prev_validator_ids from last_receipt if caller didn't
    // provide. S-ABR requires overlap with the previous TX's validators;
    // the receipt's `witness_sigs[].validator_id` is the comparison key.
    let effective_prev_ids = if config.prev_validator_ids.is_empty() {
        if let Some(lr) = wallet.last_receipt() {
            axiom_sdk_core::extract_witness_validator_ids(lr)
        } else {
            Vec::new()
        }
    } else {
        config.prev_validator_ids.clone()
    };

    // YPX-018 active-recovery (k=1 partial): when the wallet has
    // poisoned_committers but NO garbage_state_ids, the wallet's local
    // state is still consistent at X_prev. The lone committer's stored
    // X_pending is dangling — selecting them again would just trigger
    // E_STATE_ID_CONSUMED on every retry. Auto-include them in the
    // blacklist so SDK's validator-selection routes around. For
    // k>=2 partials (garbage_state_ids non-empty), the caller MUST
    // run wallet.heal() first — sending while in heal-needed state
    // would fail anyway because the only validators with X_pending
    // are exactly the ones we'd be blacklisting.
    // §4.6 reachability penalty — an ORDERING input to selection, never a
    // filter, and never merged into the blacklist below (YP-SDK §5.1: the
    // two are different kinds of fact and must not share a list).
    let reachability_avoid: Vec<[u8; 32]> =
        crate::validator_avoid::deprioritized(wallet.dir(), crate::validator_avoid::now_secs());
    let mut effective_blacklist = config.blacklist.clone();
    if wallet.garbage_state_ids().is_empty() {
        for vid in wallet.poisoned_committers() {
            if !effective_blacklist.iter().any(|b| b == vid) {
                effective_blacklist.push(*vid);
            }
        }
        if !wallet.poisoned_committers().is_empty() {
            eprintln!(
                "[send] active-recovery: auto-blacklisting poisoned_committers={:?}",
                wallet.poisoned_committers().iter()
                    .map(|id| hex::encode(&id[..8])).collect::<Vec<_>>(),
            );
        }
    }

    // ── Witness-round state: held sigs, responses, issued request_ids ──
    // Declared BEFORE selection because the resume arm below pins on the
    // SIGNED set (§4.6e) and the late-response sweep is what makes a
    // validator signed. For a fresh send all three start empty.
    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<HashMap<String, ciborium::Value>> = Vec::new();
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    // Every witness request_id this round has issued, HOP-ALIGNED (index =
    // hop) — the late-response sweep keys, persisted on a timeout. On a
    // resume it is re-aligned to the substituted hop order after selection.
    let mut issued_request_ids: Vec<String> = Vec::new();
    if let Some(pr) = &resume {
        accumulated_sigs = ciborium::from_reader(pr.accumulated_sigs_cbor.as_slice())
            .map_err(|e| SdkError::fatal(
                ErrorCode::InternalError, format!("resume_send: sigs decode: {e}")))?;
        responses = ciborium::from_reader(pr.responses_cbor.as_slice())
            .map_err(|e| SdkError::fatal(
                ErrorCode::InternalError, format!("resume_send: responses decode: {e}")))?;
        issued_request_ids = pr.request_ids.clone();
        // ── Late-response sweep ─────────────────────────────────
        // Responses that arrived AFTER the client gave up sit in the inbox
        // keyed by the old request_ids. Accept them exactly like in-round
        // responses (dedup by the sig's own validator_id) before spending
        // any network round-trips on remaining hops — the interrupted
        // round may already be complete. Runs BEFORE the pin decision: a
        // silent validator whose reply is here has SIGNED and is kept.
        loop {
            let response = match poll_inbox_for_response(
                wallet, &inbox_new, &inbox_cur, &issued_request_ids,
                config.poll_interval_ms, 2, None,
            ) {
                Ok(r) => r,
                Err(_) => break, // no more late responses waiting
            };
            if let Some(ws) = extract_witness_sig(&response) {
                let vid = sig_value_validator_id(ws);
                let dup = vid.is_some() && accumulated_sigs.iter()
                    .any(|s| sig_value_validator_id(s) == vid);
                if dup { continue; }
                accumulated_sigs.push(ws.clone());
                let mut resp_map = HashMap::new();
                if let ciborium::Value::Map(pairs) = &response {
                    for (kk, vv) in pairs {
                        if let Some(key_str) = kk.as_text() {
                            resp_map.insert(key_str.to_string(), vv.clone());
                        }
                    }
                }
                collect_vbc_signature(&mut vbc_sigs_out, &resp_map);
                responses.push(resp_map);
                wallet.bump_send_progress_responded();
                if let Some(v) = vid {
                    crate::runtime::note_validators_witnessed(&[v]);
                }
                eprintln!(
                    "[send] RESUME: recovered a late witness reply — {} of {} sigs now \
                     held (the earlier NetworkTimeout on this round is now closed; \
                     nothing was lost)",
                    accumulated_sigs.len(), k,
                );
            }
        }
    }
    // Resume: the validators whose sig we already HOLD — matched by the
    // sig's own validator_id, NOT by prefix position (the late-response
    // sweep can fill hops out of order: hop 2's response may arrive while
    // hop 1's never does). Their hops are skipped below; a fully-swept
    // round no-ops into finalize. This is ALSO the "signed" input to the
    // §4.6e pin rule — one source.
    let signed_validator_ids: Vec<[u8; 32]> = accumulated_sigs.iter()
        .filter_map(sig_value_validator_id)
        .collect();

    let mut selected_indices = match &resume {
        // Resume (YP-SDK §4.6e, KI#100, RULED 2026-09-25): pin exactly
        // (a) every validator of the original round that has SIGNED — its
        //     signature may already be COMMITTED at that node (YPX-016
        //     replay), so the round must complete with it; and
        // (b) every PREVIOUS WITNESS of the wallet's anchored receipt that
        //     the round selected — the S-ABR overlap is the security
        //     property, so a previous witness is NEVER un-pinned by
        //     reachability (CarrierBoundary §4.6: avoid orders, never
        //     removes).
        // Every OTHER original slot — neither signed nor a previous witness,
        // i.e. the silent node KI#100 measured — is UN-pinned and re-filled
        // through the ordinary selector (`top_up_pinned`, shared with the
        // KI#153 short-round fill: one selector, two callers). The silent
        // node sits on the wallet's reachability list (recorded at its hop
        // timeout), which the fill skips — that is how it is replaced.
        //
        // ⚠ WRONG READING this replaces (the text this arm carried until
        // 2026-09-25): "pin the ORIGINAL round's validator set … keeps the
        // round's S-ABR overlap exactly as the collected sigs witnessed it".
        // The pin was justified for the SIGNED validators and applied to
        // every id in `pr.validator_ids`, so a resume re-sent to the same
        // silent node forever (KI#100: a validator down for a day stalled
        // the round for a day). Ids → current indices (ids are stable
        // across hint refreshes, indices are not); an id no longer offered
        // by the client is dropped and its slot re-filled.
        Some(pr) => {
            let pinned_ids = resume_pin_set(
                &pr.validator_ids, &signed_validator_ids, &effective_prev_ids,
            );
            let pinned_ids: Vec<[u8; 32]> = pinned_ids.into_iter()
                .filter(|v| available_ids.contains(v))
                .collect();
            // The fill order a fresh selection would use — the selector's
            // order first (overlap-first, avoided last), then the raw
            // available set; `top_up_pinned` applies the skips. A selector
            // shortfall here is not final: the pinned set may already seat
            // the overlap, and the FINAL set is judged below.
            let mut fill_order: Vec<[u8; 32]> = axiom_sdk_core::send::select_validators(
                &available_ids, Some(&proof_caps), requires_zkp, k,
                &effective_prev_ids, &effective_blacklist, &reachability_avoid,
                &seed,
            ).unwrap_or_default().into_iter().map(|i| available_ids[i]).collect();
            fill_order.extend(available_ids.iter().copied());
            let final_ids = top_up_pinned(
                pinned_ids.clone(), k, &fill_order, &effective_blacklist, &reachability_avoid,
            );
            // §4.6e: the S-ABR overlap requirement re-checked over the FINAL
            // set exactly as a fresh selection judges its pool (KI#101 shape).
            // On a shortfall the pending round is NOT discarded — resume_send
            // propagates this Err and the round stays on disk for the
            // application to retry once the silent witness is back.
            axiom_sdk_core::send::check_sabr_overlap(&final_ids, &effective_prev_ids, k)
                .map_err(|sf| SdkError::fatal(ErrorCode::InsufficientOverlap, format!(
                    "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101) \
                     — resume substitution (§4.6e) found no eligible stand-in; the round \
                     stays RESUMABLE",
                    sf.reachable, sf.required)))?;
            let replaced: Vec<[u8; 32]> = pr.validator_ids.iter().copied()
                .filter(|v| !final_ids.contains(v))
                .collect();
            if !replaced.is_empty() {
                let kept_signed = pinned_ids.iter()
                    .filter(|v| signed_validator_ids.contains(v)).count();
                let kept_prev = pinned_ids.len() - kept_signed;
                let hex8 = |ids: &[[u8; 32]]| ids.iter()
                    .map(|v| hex::encode(&v[..8])).collect::<Vec<_>>();
                eprintln!(
                    "[send] resume: KI#100 substitution — kept {} signed, {} prev-witness, \
                     replaced {} silent: {:?} → stand-ins {:?}",
                    kept_signed, kept_prev, replaced.len(), hex8(&replaced),
                    hex8(&final_ids.iter().copied()
                        .filter(|v| !pr.validator_ids.contains(v)).collect::<Vec<_>>()),
                );
            }
            if pr.validator_ids.len() < k {
                // KI#153 (2026-09-13): a round persisted SHORT of k (an
                // undersized or cancelled round — chaos truncation, a user
                // cancel after some validators witnessed) is completed here,
                // not abandoned: the missing slots were filled by the same
                // `top_up_pinned` call above.
                eprintln!(
                    "[send] resume: pinned set was {} of {} — topped up to {} (KI#153)",
                    pr.validator_ids.len(), k, final_ids.len(),
                );
            }
            // Re-align the persisted request_ids to the NEW hop order, keyed
            // by validator id: a pinned validator keeps the id it was
            // dispatched under (idempotent redelivery, §4.6 item 3); a
            // stand-in's slot is empty and mints fresh in the hop loop. The
            // sweep above already ran over the ORIGINAL set, so a late reply
            // from a replaced node was its last chance to count.
            issued_request_ids = final_ids.iter().map(|v| {
                pr.validator_ids.iter().position(|o| o == v)
                    .and_then(|j| pr.request_ids.get(j).cloned())
                    .unwrap_or_default()
            }).collect();
            // The pinned stay FIRST (their signed hops are skipped); the
            // stand-ins run the remaining hops, the last being the FACT
            // finalizer (YP-SDK §6).
            final_ids.iter()
                .filter_map(|v| available_ids.iter().position(|a| a == v))
                .collect()
        }
        None => axiom_sdk_core::send::select_validators(
            &available_ids, Some(&proof_caps), requires_zkp, k,
            &effective_prev_ids, &effective_blacklist, &reachability_avoid,
            &seed,
        ).map_err(|sf| SdkError::fatal(ErrorCode::InsufficientOverlap, format!(
            "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101)", sf.reachable, sf.required)))?,
    };
    // YPX-001 §1.5.1 scar-consent retry: the passcode-storing validator MUST
    // be hop 1 — only it can verify the code; its voucher then clears the
    // round's other overlapped hops. If selection didn't include it, the
    // stored passcode is unreachable this round: fail with guidance instead
    // of burning a round that ends in "No pending scar passcode".
    if let Some(sr) = &scar_retry {
        match selected_indices.iter()
            .position(|&i| available_ids[i] == sr.pinned_validator)
        {
            Some(pos) => selected_indices.swap(0, pos),
            None => {
                return Err(SdkError::fatal(
                    ErrorCode::ScarConsentRequired,
                    format!(
                        "The validator that notified the receiver ({}) was not \
                         selectable for this round — the stored passcode can only \
                         be verified there. Retry send_with_scar_passcode shortly; \
                         if it stays unreachable, start a fresh send (the gate \
                         will re-pause it and issue the receiver a new passcode).",
                        hex::encode(&sr.pinned_validator[..8]),
                    ),
                ));
            }
        }
    }

    if selected_indices.len() < k {
        if config.allow_undersized && !selected_indices.is_empty() {
            // CHAOS-FIX-C: caller opted into undersized send (typically
            // a chaos test that deliberately starved the validator
            // list). Proceed — the witnesses we DO get will advance
            // their ledger, and the post-loop check will classify the
            // result as PartialCommit so the wallet's heal pipeline
            // can recover. Without this branch the SDK aborts before
            // sending and the test wallet looks "fine on disk" while
            // its peers see no advance, which exercises nothing.
            eprintln!(
                "[CHAOS-FIX-C] proceeding with undersized validator set: have={}, need={}",
                selected_indices.len(), k,
            );
        } else {
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("Not enough validators: need {}, have {}", k, selected_indices.len()),
            ));
        }
    }

    // ── Build prev_receipts from wallet state ─────────────────
    // The wallet's last_receipt contains the previous TX's witness sigs,
    // needed by validators for S-ABR overlap verification.
    // Receipts are stored as raw CBOR bytes (preserves byte string types).
    let mut prev_receipts_cbor: Vec<ciborium::Value> = Vec::new();
    if let Some(lr_bytes) = wallet.last_receipt() {
        if let Some(mut lr_val) = receipt_bytes_to_cbor_value(lr_bytes) {
            sanitize_receipt_duplicate_witnesses(&mut lr_val);
            prev_receipts_cbor.push(lr_val);
        }
    }
    // Also include any caller-provided prev_receipts
    for pr_bytes in &config.prev_receipts {
        if let Some(mut pr_val) = receipt_bytes_to_cbor_value(pr_bytes) {
            sanitize_receipt_duplicate_witnesses(&mut pr_val);
            prev_receipts_cbor.push(pr_val);
        }
    }

    // Snapshot the prev_receipt CBOR for the post-accept VBC cross-check
    // — captured here, before `finalize_send_post_witness` overwrites
    // `last_receipt` with the freshly-minted (not-yet-Core-verified)
    // receipt. These are exactly the receipts Core runs RULE FACT-1b
    // over when it accepts this round.
    let mut verified_prev_receipts: Vec<Vec<u8>> = Vec::new();
    if let Some(lr) = wallet.last_receipt() {
        verified_prev_receipts.push(lr.to_vec());
    }
    verified_prev_receipts.extend(config.prev_receipts.iter().cloned());

    // [SDK-CHAIN-DIAG] One-line diagnostic: was the wallet's stored chain
    // available at this point? Lambda's existing_chain_links=0 in the
    // build_fact_link diag should correlate with wallet_chain_len=None
    // here. If wallet_chain_len=Some(N) but Lambda still sees 0, the
    // bug is in the witness-payload encoding path
    // (build_witness_payload_cbor_v3 → ciborium::from_reader).
    eprintln!(
        "[SDK-CHAIN-DIAG] config_chain_len={:?} wallet_chain_len={:?} state_id[..8]={} wallet_seq={}",
        config.fact_chain.as_ref().map(|c| c.len()),
        wallet.fact_chain().map(|c| c.len()),
        hex::encode(&wallet.state_id()[..8.min(wallet.state_id().len())]),
        wallet.wallet_seq(),
    );

    // CL1: Client-side Core validation via embedded AVM.
    // Produces a proper DMAP attestation that Lambda can verify.
    let cl1_proof = {
        // KI#242 — the typed `Transaction` the round signs and the ONE declared
        // state builder (was a `cbor_value_to_json(&tx)` hop + a `json!` map).
        let declared = crate::cl1::wallet_declared_state(wallet)?;
        // Pass prev_receipts + fact_chain to CL1 as raw CBOR bytes.
        // CL1 requires prev_receipts whenever wallet_seq > 1 (S-ABR
        // overlap proof); without them Core rejects with
        // MissingPrevReceipts → empty execution_proof → Lambda rejects on
        // every post-genesis send. CBOR is canonical end-to-end — no
        // JSON intermediate (rule #13: JSON corrupts byte strings into
        // integer arrays and the cost shows up two days later).
        let prev_receipt_bytes: Vec<&[u8]> = wallet.last_receipt()
            .into_iter()
            .chain(config.prev_receipts.iter().map(|v| v.as_slice()))
            .collect();
        match crate::cl1::run_cl1(
            None, &tx_struct, Some(&declared),
            &prev_receipt_bytes,
            wallet.fact_chain(),
            &wallet.certificates_for_current_chain(), // YP §26.17.6.5 B4
            Some(wallet.private_key()), None,
        ) {
            Ok(result) if result.accepted => result.execution_proof,
            Ok(rejected) => {
                // CL1 rejected — Core refused to sanction this transaction.
                // Don't ship an empty execution_proof to validators; that wastes a
                // network round-trip and produces "missing execution proof" log
                // noise. Surface Core's ACTUAL rejection_reason (e.g.
                // ArkChargeNotOwner for a send to someone else's Ark address)
                // instead of a blanket "may need heal" — the heal hint is only
                // appended for StateNotAnchored, the one reason heal fixes.
                //
                // YPX-020 defense-in-depth (Layer 3): a StateNotAnchored reject
                // means the wallet's local tip diverged from its last witnessed
                // receipt with NO scar and NO garbage — invisible to heal()'s
                // other gates, which is why such a wallet bricks permanently.
                // ARM needs_resync so the NEXT heal() runs Step 1.5
                // (reregister_diverged_tip) instead of no-op'ing. With the
                // source fixes (Layers 1-2) this should never trigger for new
                // divergences; it recovers any wallet already stuck pre-fix.
                if matches!(
                    rejected.rejection_reason,
                    Some(axiom_core_logic::types::ValidationError::StateNotAnchored)
                ) {
                    // The wallet's local state drifted from its OWN last receipt —
                    // the 007/041 diverged-stuck class (no scar / garbage / CLARA,
                    // so heal() no-ops). TRUSTLESS recovery: revert to the last
                    // fully-anchored k-witnessed checkpoint (§14-legal, reverting to
                    // the wallet's own k-signed receipt is NOT adopting network
                    // state; NO Nabla query — a self-run adversary Nabla can't be
                    // trusted for a self-state funds decision). Retry the send from
                    // there; the honest validators (consume-once + S-ABR) are the
                    // forward-progress backstop, so a stale revert only self-harms,
                    // never mints. Fall back to needs_resync only with no checkpoint.
                    if wallet.revert_to_last_anchored() {
                        let _ = wallet.save();
                        eprintln!(
                            "[send] CL1 StateNotAnchored — reverted to last anchored \
                             k-witnessed checkpoint (trustless, no Nabla); retry the send."
                        );
                        return Err(SdkError::retryable(
                            ErrorCode::WalletStateStale,
                            "Local state had drifted from the last witnessed receipt; \
                             reverted to the last anchored checkpoint — retry the send."
                                .to_string(),
                        ));
                    }
                    wallet.set_needs_resync(true);
                    let _ = wallet.save();
                    eprintln!(
                        "[send] CL1 StateNotAnchored, no anchored checkpoint yet — \
                         armed needs_resync (heal Step 1.5)."
                    );
                }
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    crate::cl_common::cl_rejection_message("send", &rejected.rejection_reason),
                ));
            }
            Err(e) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "Local CL1 failed to run (Core ELF unavailable or AVM error: {}). \
                         Refusing to send without a Core-signed execution proof.",
                        e.message,
                    ),
                ));
            }
        }
    };


    // ── Serial witness accumulation — protocol-mandatory, NOT a perf gap ──
    //
    // The k-witness round is SEQUENTIAL by protocol. DO NOT parallelize.
    //
    // Each hop's payload carries the *prior* hops' witness sigs in
    // `accumulated_sigs` (passed into `build_witness_payload_cbor_v3` below
    // as the second arg). Validator k receives + verifies validators
    // 1..k-1 as part of its CL2 — that's how the k-of-n S-ABR chain is
    // built. Parallel fan-out would dispatch every hop with
    // `accumulated_sigs = []` simultaneously; the cumulative chain would
    // never form, every receipt would be 1-sig, and Lambda's CL2 overlap
    // check would reject the next round.
    //
    // The 60-120s lock-hold this loop produces (~20s carrier round-trip ×
    // k hops) is the system's actual cryptographic-consensus latency
    // floor, not slack. Reduce it by picking a faster carrier (TOT before
    // FATMAMA), not by parallelizing. See
    // [[feedback_no_proof_mode_shortcuts]] for the broader "no shortcut"
    // principle — same family of bug class.
    //
    // `accumulated_sigs` / `responses` / `issued_request_ids` and the resume
    // late-response sweep are declared ABOVE the validator selection (§4.6e,
    // KI#100): the resume pin decision needs the signed set, and a late reply
    // already in the inbox makes its validator SIGNED, not silent.
    let mut cancelled = false;

    // Live send-progress: publish round-start state to the wallet's
    // atomic counters so the host UI (Mac wallet TimelineView) can
    // poll `responded / expected_k / started_at` while the broadcast
    // runs. Lifted from SendMachine post-deletion. end_send_progress
    // is fired at the FFI boundary (`sdk/ffi/src/lib.rs:540`)
    // regardless of success/failure, so we only need begin + bump
    // here.
    wallet.begin_send_progress(selected_indices.len() as u32, epoch);

    // YPX-001 §1.5.1: consent voucher issued by the passcode-verifying hop
    // (scar-consent retry rounds only) — carried on every SUBSEQUENT hop's
    // request so the round's other overlapped validators verify consent
    // instead of re-gating.
    let mut scar_voucher: Option<axiom_core_logic::types::ScarConsentVoucher> = None;
    // Drop any stale cancel request from a prior round before this
    // one starts — only a cancel raised during THIS send should count.
    wallet.clear_send_cancel();

    let last_hop = selected_indices.len().saturating_sub(1);

    // ── Parallel pre-dispatch of the NON-FINAL hops (2026-08-28) ────────
    //
    // Measured over real email (Purelymail, 2026-08-28 smoke): each hop's
    // request took ~36s to REACH its validator and the sequential loop made
    // the k=3 arrivals land ~92s apart — the witness round was ~2m44s of
    // which ~2m was hops waiting on each other's mail transit. The hops are
    // independent up to the FINALIZER: a non-final validator neither needs
    // nor uses the carried `accumulated_sigs` (hop 0 always ships an empty
    // set — a shape every validator accepts — and Lambda explicitly
    // tolerates early validators holding only their own FACT sig; see
    // consensus.rs "V1 has only 1 valid FACT sig… V3 will have accumulated
    // enough"). ONLY the final hop must carry the collected sigs, because
    // its validator is the FACT finalizer (YP-SDK §6). So: put every
    // non-final request on the wire NOW, then run the unchanged per-hop
    // poll loop — the mail transits overlap instead of queueing.
    //
    // The pre-minted request_ids are recorded in `issued_request_ids`
    // IMMEDIATELY, so a hop-0 timeout persists them and a resume re-uses
    // them — the idempotent-redelivery invariant (a validator replays its
    // cached response for a known request_id instead of rejecting the
    // re-consume) holds exactly as in the sequential path.
    //
    // NOT engaged when: resuming (resume has its own redelivery flow), a
    // scar-consent voucher may be involved (that flow is inherently
    // sequential — the gate hop's voucher must ride the LATER hops'
    // requests; YPX-001 §1.5.1), or k < 2. The sequential loop below is
    // byte-identical for those cases.
    let mut predispatched: Vec<Option<String>> = vec![None; selected_indices.len()];
    #[allow(unused_mut)]
    let mut parallel_ok = resume.is_none()
        && selected_indices.len() >= 2
        && scar_voucher.is_none()
        && predispatch_allowed_by_scars(wallet);
    // The die-at-hop chaos hook's `before` mode means "validator N never
    // RECEIVES the request" — pre-dispatch would falsify that. Chaos runs
    // take the sequential path.
    #[cfg(feature = "chaos")]
    {
        if std::env::var("AXIOM_CHAOS_SEND_DIE_AT_HOP").is_ok() {
            parallel_ok = false;
        }
    }
    if parallel_ok {
        for (hop_i, &idx) in selected_indices.iter().enumerate() {
            if hop_i == last_hop {
                break; // the finalizer hop stays sequential-last
            }
            let (vid, validator_email, fee_rate_bps) = &config.validators[idx];
            // KI#148 (2026-09-12): the premise above — "a non-final validator
            // neither needs nor uses the carried sigs" — holds ONLY for an
            // OVERLAPPED validator (one that witnessed the previous tx: Core
            // CL2 strips and Lambda refills). A FRESH validator's Core CL2
            // requires `sabr_overlap(prev_k)` valid signatures from the
            // previous witness set in `overlapped_signatures`, or it refuses
            // with E_SABR_INSUFFICIENT_OVERLAP. At k=3 the only fresh hop is
            // the finalizer, so pre-dispatching every non-final hop was
            // correct by coincidence; at k=4/5 the third (and fourth) hop is
            // fresh and non-final, and an empty set killed every such send
            // (soak 2026-09-12, "2 of 4 / 2 of 5 witnesses"). `selected_indices`
            // is ordered overlap-first, so: pre-dispatch up to the first fresh
            // hop; from there the sequential loop below carries the
            // accumulated sigs. A genesis round (no previous witnesses) has no
            // fresh/overlap split and pre-dispatches as before.
            let hop_is_fresh = !effective_prev_ids.is_empty()
                && !effective_prev_ids.iter().any(|p| p == vid);
            if hop_is_fresh {
                break; // this hop and everything after it need the sigs
            }
            if wallet.send_cancel_requested() {
                break; // remaining hops fall through to the loop's cancel path
            }
            const MIN_OFFERED_FEE: u64 = 100;
            let offered_fee: u64 = core::cmp::max(
                MIN_OFFERED_FEE,
                (amount as u128 * *fee_rate_bps as u128 / 10_000u128) as u64,
            );
            // Same builder, same inputs as hop 0 of the sequential loop:
            // `accumulated_sigs` is empty here by construction (fresh round).
            let payload_cbor = build_witness_payload_cbor_v3(
                &tx,
                &accumulated_sigs,
                &prev_receipts_cbor,
                wallet.balance(),
                wallet.hibernation_until(),
                wallet.wall_clock_lock(), // §5.2.2c — the anchor binds the PAIR
                wallet.emission_claimed_epoch(),
                wallet.stake_floor_until(), // §6b.13
                wallet.wallet_format(), // §6b.13
                offered_fee,
                config.fact_chain.as_deref().or_else(|| wallet.fact_chain()),
                config.nabla_hint.as_deref().or_else(|| wallet.nabla_hint()),
                // KI#256 — same override-then-wallet rule as the two above.
                config.clara_attestation.as_deref().or_else(|| wallet.clara_attestation()),
                Some(&cl1_proof),
                oods_attestation.as_ref(),
                scar_voucher.as_ref(),
                vbc_request, // §5.2.2d — Some ONLY on a validator's certificate request
                emission_claim, // §4.2a — Some ONLY on a contribution emission claim
                None, // claimant_vbc — a send is never a subsidy claim
                // YP §26.17.6.5 B4 — the certificates for the chain this payload carries
                config.fact_chain.as_deref().or_else(|| wallet.fact_chain())
                    .and_then(|b| ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(b).ok())
                    .map(|c| wallet.certificates_for(&c))
                    .unwrap_or_default(),
            )?;
            let request_id = Uuid::new_v4().to_string();
            let email = build_email(
                &config.from_email, validator_email,
                "witness", &request_id, &payload_cbor,
            );
            write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;
            if issued_request_ids.len() <= hop_i {
                issued_request_ids.resize(hop_i + 1, String::new());
            }
            issued_request_ids[hop_i] = request_id.clone();
            predispatched[hop_i] = Some(request_id);
        }
    }

    for (hop_i, &idx) in selected_indices.iter().enumerate() {
        let (vid, validator_email, fee_rate_bps) = &config.validators[idx];
        if resume.is_some() && signed_validator_ids.contains(vid) {
            continue;
        }
        let vid_hex = hex::encode(&vid[..8]); // for logs
        // Per-validator offered_fee = max(MIN_OFFERED_FEE,
        // amount * fee_rate_bps / 10_000). MIN_OFFERED_FEE guards
        // against a 0-bps validator on a tiny TX collapsing the fee to
        // zero (Lambda's fee check would reject E_INSUFFICIENT_FEE).
        const MIN_OFFERED_FEE: u64 = 100;
        let _offered_fee: u64 = core::cmp::max(
            MIN_OFFERED_FEE,
            (amount as u128 * *fee_rate_bps as u128 / 10_000u128) as u64,
        );

        // User cancel — honored before each hop's witness request is
        // dispatched. A cancel that arrives DURING a hop's poll is handled
        // by poll_inbox_for_response: immediately on non-final hops, after
        // a short grace on the final hop (so a near-complete round can
        // still finalize rather than stranding the user for the full
        // witness timeout).
        if wallet.send_cancel_requested() {
            cancelled = true;
            break;
        }
        let is_final_hop = hop_i == last_hop;

        // Build payload with accumulated sigs + CL1 proof.
        // Always include the wallet's stored fact_chain so Lambda can
        // append the new link to the existing chain. Without it Lambda
        // builds a fresh 1-link chain on every send, which leaves the
        // wallet's state_id ahead of its chain tip and the next send
        // fails CL1 with FactChainBreak.
        let fact_chain_for_payload = config.fact_chain.as_deref().or_else(|| wallet.fact_chain());
        // Mirror fact_chain pattern: config override first, wallet's
        // stored hint as fallback. Without this, every caller (Python
        // harness, Mac app, future clients) has to manually plumb the
        // wallet's hint back through send() or the cheque ships with
        // nabla_hint: null and the receiver loses the §4.6 fast-path.
        let nabla_hint_for_payload = config.nabla_hint.as_deref().or_else(|| wallet.nabla_hint());
        let payload_cbor = build_witness_payload_cbor_v3(
            &tx,
            &accumulated_sigs,
            &prev_receipts_cbor,
            wallet.balance(),
            wallet.hibernation_until(),
            wallet.wall_clock_lock(), // §5.2.2c — the anchor binds the PAIR
            wallet.emission_claimed_epoch(),
            wallet.stake_floor_until(), // §6b.13
            wallet.wallet_format(), // §6b.13
            _offered_fee,
            fact_chain_for_payload,
            nabla_hint_for_payload,
            // KI#256 — same override-then-wallet rule as fact_chain / nabla_hint:
            // without the fallback a caller that does not thread the wallet's
            // stored attestation (the Python `send()`) never carries it.
            config.clara_attestation.as_deref().or_else(|| wallet.clara_attestation()),
            Some(&cl1_proof),
            oods_attestation.as_ref(),
            scar_voucher.as_ref(),
            vbc_request, // §5.2.2d — Some ONLY on a validator's certificate request
            emission_claim, // §4.2a — Some ONLY on a contribution emission claim
            None, // claimant_vbc — a send is never a subsidy claim
            // YP §26.17.6.5 B4 — the certificates for the chain this payload carries
            fact_chain_for_payload
                .and_then(|b| ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(b).ok())
                .map(|c| wallet.certificates_for(&c))
                .unwrap_or_default(),
        )?;

        // Wrap in email and deliver via KIDDO
        // Idempotent redelivery (the dup-redeem lesson — carriers are legally
        // at-least-once, handlers replay by request_id): a resumed hop that
        // was ALREADY delivered re-uses its original request_id, so a
        // validator that committed but whose response was lost REPLAYS its
        // cached witness response instead of rejecting the re-consume.
        // Fresh hops mint fresh ids. `issued_request_ids` stays hop-aligned
        // (index = hop) so a second resume keeps the same mapping.
        // Pre-dispatched hop (parallel fast path): the request is ALREADY on
        // the wire under its pre-minted id — consume it and skip the dispatch
        // below. Mutually exclusive with resume (parallel_ok requires
        // resume.is_none()).
        let hop_predispatched = predispatched
            .get_mut(hop_i)
            .and_then(|slot| slot.take());
        // On a resume `issued_request_ids` is the round's request_ids
        // RE-ALIGNED to the (possibly substituted, §4.6e) hop order — keyed
        // by validator id at selection time, so a pinned validator keeps
        // the id it was dispatched under and a substitute's slot is empty
        // (mints fresh). Reading `pr.request_ids[hop_i]` here would hand a
        // substitute the SILENT validator's id and let a late reply from the
        // silent node be polled as the substitute's response.
        let request_id = hop_predispatched.clone()
            .or_else(|| issued_request_ids.get(hop_i)
                .filter(|s| !s.is_empty())
                .cloned())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        if issued_request_ids.len() <= hop_i {
            issued_request_ids.resize(hop_i + 1, String::new());
        }
        issued_request_ids[hop_i] = request_id.clone();

        // ── Tester chaos hook: die at a chosen witness hop ──────────
        //
        // AXIOM_CHAOS_SEND_DIE_AT_HOP=N (1-indexed round) with
        // AXIOM_CHAOS_SEND_DIE_MODE=before|after aborts the round at
        // hop N, producing a PARTIAL commit the tester fully controls
        // (the two ways a partial arises in the wild):
        //   before → validator N never RECEIVES the request (this hop +
        //            every later hop skipped; N-1 validators witnessed).
        //   after  → validator N WITNESSES (request dispatched → its
        //            ledger advances + it writes a cheque) but the client
        //            ABANDONS before collecting it ("client failed to
        //            receive" — the more dangerous divergence: a validator
        //            is ahead of the client's collected set).
        // Deterministic (an exact hop, no rate). Compiled ONLY under the
        // `chaos` cargo feature (off in the release build; see sdk/client
        // Cargo.toml). See sdk/client/src/nabla.rs for the sibling
        // register-fail hook.
        #[cfg(feature = "chaos")]
        if let Some(die_at) = std::env::var("AXIOM_CHAOS_SEND_DIE_AT_HOP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n >= 1)
        {
            if hop_i + 1 == die_at {
                let mode = std::env::var("AXIOM_CHAOS_SEND_DIE_MODE")
                    .unwrap_or_else(|_| "after".to_string());
                // Route the death through the existing controlled-abort path
                // (`cancelled`): the post-loop quorum gate then blacklists the
                // responders and reports "no funds moved" — a clean partial the
                // wallet can heal from — instead of falling into finalize with
                // an under-k sig set.
                cancelled = true;
                if mode == "before" {
                    eprintln!(
                        "[CHAOS] send die-at-hop {die_at} mode=before — validator idx {idx} \
                         NOT contacted; {hop_i} witness(es) collected (partial/sub-quorum).",
                    );
                    break;
                }
                // mode "after": dispatch so the validator witnesses, then abandon.
                let email = build_email(
                    &config.from_email, validator_email,
                    "witness", &request_id, &payload_cbor,
                );
                write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;
                eprintln!(
                    "[CHAOS] send die-at-hop {die_at} mode=after — validator idx {idx} WITNESSED \
                     (request dispatched) but client ABANDONING before receive; {hop_i} \
                     witness(es) collected client-side (validator ledger ahead of client).",
                );
                break;
            }
        }

        if hop_predispatched.is_none() {
            let email = build_email(
                &config.from_email, validator_email,
                "witness", &request_id, &payload_cbor,
            );
            write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;
        }

        // Poll inbox for response matching this request_id. On a
        // non-final hop a user cancel surfaces as SendCancelled and
        // breaks the round; on the final hop the flag is ignored.
        let response = match poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, std::slice::from_ref(&request_id),
            config.poll_interval_ms, config.poll_timeout_secs,
            Some(if is_final_hop { FINAL_HOP_CANCEL_GRACE_SECS } else { 0 }),
        ) {
            Ok(r) => r,
            Err(e) if e.code == ErrorCode::SendCancelled => {
                cancelled = true;
                break;
            }
            Err(e) if e.code == ErrorCode::NetworkTimeout => {
                // §4.5/§4.6 (CarrierBoundary): the SDK is the only party that
                // sees a hop timeout, so it records the non-responder on the
                // wallet's REACHABILITY list itself — not on the reactive
                // blacklist, which means "diverged ledger", not "silent".
                if let Some((tvid, _, _)) = selected_indices.get(hop_i).and_then(|&i| config.validators.get(i)) {
                    crate::validator_avoid::record_failure(wallet.dir(), tvid, crate::validator_avoid::now_secs());
                }
                // ── Persist the round as RESUMABLE ──────────────────
                // A hop timeout is the client's patience expiring, not a
                // protocol verdict: the tx + collected sigs stay valid, and
                // the unanswered request's response may still arrive (the
                // 2026-07-07 live case: a success landed ~65s into a 60s
                // window). Persist everything resume_send() needs — incl.
                // THIS hop's request_id, whose late response is the prime
                // salvage target. Wallet state untouched (nothing poisoned
                // on a pure timeout), so the round stays current until some
                // other TX commits.
                let mut sigs_cbor = Vec::new();
                let mut resp_cbor = Vec::new();
                let mut tx_bytes = Vec::new();
                if ciborium::into_writer(&accumulated_sigs, &mut sigs_cbor).is_ok()
                    && ciborium::into_writer(&responses, &mut resp_cbor).is_ok()
                    && ciborium::into_writer(&tx_struct, &mut tx_bytes).is_ok()
                {
                    persist_pending_round(wallet, &PendingRound {
                        format_version: PENDING_ROUND_FORMAT_VERSION,
                        tx_cbor: tx_bytes,
                        consumed_state_id: wallet.state_id().to_vec(),
                        wallet_seq,
                        to: to.to_string(),
                        amount,
                        reference: config.reference.clone(),
                        validator_ids: selected_indices.iter()
                            .map(|&i| config.validators[i].0).collect(),
                        accumulated_sigs_cbor: sigs_cbor,
                        responses_cbor: resp_cbor,
                        request_ids: issued_request_ids.clone(),
                        created_at_secs: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs()).unwrap_or(0),
                        // Filled by send_retained_impl post-hoc (it wraps this
                        // call and enriches the just-persisted round).
                        proof_keep_vbc: resume.as_ref().and_then(|pr| pr.proof_keep_vbc),
                        proof_message: resume.as_ref().and_then(|pr| pr.proof_message.clone()),
                        // Carry the certificate request and everything gathered
                        // for it, so a resume continues rather than restarts.
                        vbc_request_cbor: vbc_request.and_then(|b| {
                            let mut v = Vec::new();
                            ciborium::into_writer(b, &mut v).ok().map(|_| v)
                        }).or_else(|| resume.as_ref().and_then(|pr| pr.vbc_request_cbor.clone())),
                        vbc_sigs_cbor: vbc_sigs_out.as_ref().and_then(|sink| {
                            let mut v = Vec::new();
                            ciborium::into_writer(&**sink, &mut v).ok().map(|_| v)
                        }),
                        oods_attestation_cbor: oods_attestation.as_ref().and_then(|a| { let mut v = Vec::new(); ciborium::into_writer(a, &mut v).ok().map(|_| v) }),
                    });
                    eprintln!(
                        "[send] hop {} timed out — round persisted as RESUMABLE                          ({} of {} sigs held; resume_send() sweeps late responses)",
                        hop_i, accumulated_sigs.len(), k,
                    );
                }
                // Say WHICH hop, HOW MANY signatures are already held, and WHO
                // we were waiting on. "[NetworkTimeout]" alone reads as "the
                // network is broken" when the truth is usually "2 of 3 sigs are
                // in hand and the last reply is still in flight" — a materially
                // different situation, and the one an operator must be able to
                // tell apart at a glance (design decision 2026-08-22).
                let awaiting = config.validators.get(
                        *selected_indices.get(hop_i).unwrap_or(&usize::MAX))
                    .map(|v| v.1.as_str())
                    .unwrap_or("<unknown validator>");
                return Err(SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!(
                        // ⚠ request_id is here so a timeout can be ATTRIBUTED.
                        // Without it a harness that deliberately delays replies
                        // (the KI#111 injector) logs "I held one for wallet X"
                        // and this logs "wallet X timed out", and with several
                        // of each per wallet NOTHING links them — the question
                        // "how many timeouts were injected?" then has no answer
                        // but "between none and all" (measured 2026-08-25).
                        // Both sides now print the same key, so attribution is
                        // a join rather than a guess.
                        "no reply from {awaiting} on hop {hop} of {k} after {waited}s \
                         [request_id={rid}] — {held} of {k} signatures already held. \
                         ROUND SAVED (RESUMABLE): a witness has no expiry, so a reply \
                         arriving after this timeout still counts and the next \
                         send/heal resumes it. Underlying: {inner}",
                        awaiting = awaiting,
                        rid = request_id,
                        hop = hop_i + 1,
                        k = k,
                        waited = config.poll_timeout_secs,
                        held = accumulated_sigs.len(),
                        inner = e.message,
                    ),
                ));
            }
            Err(e) => return Err(e),
        };

        // Extract witness_signature from response
        if let Some(ws) = extract_witness_sig(&response) {
            // No SDK-side tagging needed — every WitnessSig carries
            // `validator_id = blake3(sphincs_pk)` set by the validator
            // itself, and that's the comparison key used by S-ABR.
            accumulated_sigs.push(ws.clone());
            let mut resp_map = HashMap::new();
            if let ciborium::Value::Map(pairs) = &response {
                for (k, v) in pairs {
                    if let Some(key_str) = k.as_text() {
                        resp_map.insert(key_str.to_string(), v.clone());
                    }
                }
            }
            // YPX-001 §1.5.1: the passcode-verifying hop returns a consent
            // voucher — carry it on every remaining hop's request.
            if scar_voucher.is_none() {
                if let Some(v) = resp_map.get("scar_consent_voucher") {
                    if !v.is_null() {
                        match v.deserialized::<axiom_core_logic::types::ScarConsentVoucher>() {
                            Ok(voucher) => scar_voucher = Some(voucher),
                            Err(e) => eprintln!(
                                "[send] scar-consent voucher decode failed (round will \
                                 re-gate at later hops): {e}",
                            ),
                        }
                    }
                }
            }
            collect_vbc_signature(&mut vbc_sigs_out, &resp_map);
            responses.push(resp_map);
            // Live send-progress: increment responded counter so the
            // host UI's TimelineView sees N → N+1 before the next
            // witness round-trip starts. Lifted from SendMachine.
            wallet.bump_send_progress_responded();
            // "Last seen" = real transaction contact. This validator
            // just returned a witness signature — stamp its hints-
            // cache entry so the UI shows it as seen-now, not at its
            // (possibly old) gossip-discovery time.
            crate::runtime::note_validators_witnessed(&[*vid]);
        } else {
            // Witness failed. Detect the partial-commit pattern: a prior
            // send attempt's earlier validators accepted (advanced their
            // ledger to seq+1) but the run aborted before finalize. The
            // wallet on disk still says seq=N, so on this retry the
            // already-advanced validator rejects with
            // E_STATE_ID_CONSUMED / S-ABR LOOKUP MISS.
            //
            // Mark THAT validator as poisoned so the next CLARA TX_HEAL
            // pass knows which ledgers to reconcile, save the wallet so
            // a fresh subprocess sees the marker, and surface
            // ErrorCode::PartialCommit (Recovery::Heal) instead of
            // NetworkTimeout — callers schedule a heal instead of
            // retrying blindly.
            let (rejection_code, error_msg) = extract_rejection(&response);
            eprintln!(
                "[SDK-WITNESS-FAIL-DIAG] validator={} rejection_code={:?} error_msg={:?}",
                vid_hex, rejection_code, error_msg,
            );

            // ── YPX-001 §1.5.1: scar-consent gate fired ─────────────
            // The overlapped validator PAUSED the send: nothing was
            // witnessed, no funds moved, and the RECEIVER has been
            // notified with a passcode. Persist the paused send's
            // parameters so send_with_scar_passcode can re-initiate the
            // SAME tx (same txid) once the receiver shares the passcode.
            // A verdict ends the round (same rule as other rejections).
            if rejection_code.as_deref() == Some("E_LAMBDA_SCAR_CONSENT_REQUIRED") {
                let txid = axiom_core_logic::compute::compute_txid(&tx_struct);
                persist_pending_scar_send(wallet, &PendingScarSend {
                    format_version: PENDING_SCAR_SEND_FORMAT_VERSION,
                    txid,
                    consumed_state_id: wallet.state_id().to_vec(),
                    wallet_seq: tx_struct.wallet_seq,
                    to: to.to_string(),
                    receiver_address: config.receiver_address.clone(),
                    amount,
                    reference: config.reference.clone(),
                    nonce,
                    epoch,
                    gate_validator_id: *vid,
                    created_at_secs: now.as_secs(),
                });
                discard_pending_round(wallet);
                return Err(SdkError::fatal(
                    ErrorCode::ScarConsentRequired,
                    format!(
                        "Send paused by the scar-consent gate (txid={}): this wallet's \
                         money carries unverified provenance link(s), and the receiver \
                         must consent before inheriting them. The receiver has been \
                         notified with a 6-digit passcode. Ask the receiver for it, \
                         then re-initiate with send_with_scar_passcode(). No funds \
                         moved; the wallet is untouched.",
                        hex::encode(txid),
                    ),
                ));
            }

            // Wrong / unknown scar passcode (YPX-001 §1.5.1). This verdict
            // rides ANTIE's generic error envelope (the witness error path
            // forwards only the message), so dispatch on both code and
            // message. The stored passcode survives at the validator
            // (deleted only on a MATCH) and the local pending record is
            // kept — the user re-enters the correct passcode and calls
            // send_with_scar_passcode again.
            let is_wrong_scar_passcode = rejection_code.as_deref()
                == Some("E_LAMBDA_INVALID_SCAR_PASSCODE")
                || error_msg.as_deref()
                    .map(|m| m.contains("Invalid scar passcode"))
                    .unwrap_or(false);
            if is_wrong_scar_passcode {
                discard_pending_round(wallet);
                return Err(SdkError::fatal(
                    ErrorCode::ScarConsentRequired,
                    format!(
                        "Scar passcode rejected by validator {} — wrong or expired \
                         passcode. Confirm the 6-digit code with the receiver and \
                         call send_with_scar_passcode again. No funds moved.",
                        vid_hex,
                    ),
                ));
            }

            let is_partial_commit = rejection_code.as_deref()
                .map(|c| c == "E_STATE_ID_CONSUMED"
                    || c.starts_with("E_SABR_")
                    || c == "E_FACT_CHAIN_BREAK")
                .unwrap_or(false)
                || error_msg.as_deref()
                    .map(|m| m.contains("LOOKUP MISS")
                        || m.contains("state already consumed")
                        || m.contains("state chain mismatch")
                        || m.contains("FACT chain state_id discontinuity"))
                    .unwrap_or(false);

            // S-ABR insufficient overlap — the validator rejected because
            // the witness REQUEST didn't carry enough overlapping
            // prior-witness signatures. It committed nothing, so it must
            // NOT be poisoned: poisoning a rejecter shrinks the overlap
            // pool and spirals every retry into a worse state — that is
            // how a wallet becomes permanently un-sendable. The wallet's
            // receipt chain is stale and it cannot assemble a valid send;
            // the sanctioned recovery is heal(). Record the wallet's
            // current state as garbage so heal()'s TX_HEAL gate engages
            // and re-anchors it (declaring the abandoned state to Nabla's
            // garbage chain). Any validators that DID witness this round
            // before the rejection are real committers and are recorded
            // as such; the rejecting validator is left untouched.
            let is_insufficient_overlap = error_msg.as_deref()
                .map(|m| m.contains("insufficient overlap"))
                .unwrap_or(false);
            if is_insufficient_overlap {
                let rejected = wallet.state_id().to_vec();
                let committers: Vec<[u8; 32]> = selected_indices.iter()
                    .take(accumulated_sigs.len())
                    .map(|&i| config.validators[i].0)
                    .collect();
                let committers = if committers.is_empty() {
                    None
                } else {
                    Some(committers)
                };
                wallet.add_garbage_state(&rejected, committers, None, None);
                if let Err(e) = wallet.save() {
                    eprintln!(
                        "[send] insufficient-overlap: wallet.save() failed: {}",
                        e.message,
                    );
                }
                eprintln!(
                    "[send] S-ABR insufficient overlap from {} — recorded \
                     rejected state {}.. as garbage (rejecter NOT poisoned); \
                     next heal() re-anchors via TX_HEAL",
                    vid_hex,
                    hex::encode(&rejected[..rejected.len().min(8)]),
                );
                // Issue 3 (2026-07-07 review): a validator VERDICT ends the
                // round — a resume would replay the cached rejection
                // deterministically. Timeout-persistence stays; verdicts discard.
                discard_pending_round(wallet);
                return Err(SdkError::needs_heal(
                    ErrorCode::PartialCommit,
                    format!(
                        "Witness round could not establish S-ABR overlap with \
                         the wallet's prior transaction (validator {}). The \
                         wallet's receipt chain is stale — run heal() to \
                         re-anchor.",
                        vid_hex,
                    ),
                ));
            }

            if is_partial_commit {
                // ⚠ POISONED IS NOT "UNREACHABLE". Only reached when the
                // validator ANSWERED and its ledger is provably AHEAD of this
                // wallet (E_STATE_ID_CONSUMED / S-ABR lookup miss). This list is
                // an INPUT TO CLARA TX_HEAL — it names the ledgers a heal must
                // reconcile — not merely a "don't pick this one" set.
                //
                // Never add a validator here because a connection failed. That
                // would tell the recovery pipeline to reconcile a ledger that
                // never diverged, firing heals against a healthy validator over
                // a transient network blip. Reachability is a LOCAL, transient
                // state and belongs to the client, in its own structure
                // (design decision 2026-08-19; YP-SDK §5.1/§6.5; KI#98).
                wallet.add_poisoned_committer(vid);
                // Same k=1 vs k>=2 distinction as CHAOS-FIX-C below.
                // accumulated_sigs.len() is the number of validators that
                // signed THIS TX successfully BEFORE the rejecting one.
                //   == 0  → no committers for this TX yet; the rejecting
                //           validator is just stale from a PRIOR partial
                //           (which the next send will blacklist around).
                //           Active-recovery, no heal.
                //   == 1  → one validator committed this TX, rejecter is
                //           a separate stale; still active-recovery.
                //           wallet.state_id remains X_prev. Mark
                //           rejecter + that one committer as poisoned;
                //           next send's blacklist routes around both.
                //   >= 2  → quorum-overlap reached on this TX; wallet
                //           is semantically at X_pending. Heal-forward
                //           needed (set garbage_state_ids).
                if accumulated_sigs.len() >= 2 {
                    // QUORUM GATE (YP §17.1.2): a sub-quorum send (>=2 but <k sigs) moves
                    // NOTHING — the wallet stays at B, no partial-commit recorded. Partial
                    // commits no longer exist (Core rejects any anchor below 3 witnesses),
                    // so there is nothing to heal-forward. The poisoned-committer blacklist
                    // above routes the retry around the partial witnesses. Fail clean.
                    let _ = wallet.save();
                    eprintln!(
                        "[send] sub-quorum ({} sigs < k={}) — quorum gate: no partial recorded, wallet stays at B; retry",
                        accumulated_sigs.len(), k,
                    );
                    return Err(SdkError::retryable(
                        ErrorCode::NetworkTimeout,
                        format!(
                            "Send did not reach quorum ({} of {} witnesses) — no funds moved; retry.",
                            accumulated_sigs.len(), k,
                        ),
                    ));
                } else {
                    // <2 committers. Historically treated as "rejecter is
                    // stale from a prior partial — active-recovery, no
                    // heal". But an S-ABR chain/hash mismatch here is the
                    // wallet's OWN divergence: an earlier in-flight round
                    // was interrupted and (post WAL-durability fix
                    // 46d17109) the validators kept their advance. With no
                    // garbage state recorded, heal()'s Step-1 gate never
                    // passes — the wallet is permanently bricked. Record
                    // the rejected local state as garbage so the next
                    // heal() runs TX_HEAL and re-anchors.
                    let is_sabr_chain_mismatch = rejection_code.as_deref()
                        == Some("E_SABR_HASH_MISMATCH")
                        || error_msg.as_deref()
                            .map(|m| m.contains("state chain mismatch"))
                            .unwrap_or(false);
                    if is_sabr_chain_mismatch {
                        let rejected = wallet.state_id().to_vec();
                        wallet.add_garbage_state(
                            &rejected, Some(vec![*vid]), None, None,
                        );
                        eprintln!(
                            "[send] S-ABR chain mismatch (k={}): {} — recorded rejected state {}.. as garbage; next heal() re-anchors via TX_HEAL",
                            accumulated_sigs.len(), vid_hex,
                            hex::encode(&rejected[..rejected.len().min(8)]),
                        );
                    } else {
                        eprintln!(
                            "[send] partial-commit (active-recovery, k={}): {} marked poisoned for next-send blacklist; wallet stays at X_prev",
                            accumulated_sigs.len(), vid_hex,
                        );
                    }
                }
                if let Err(e) = wallet.save() {
                    eprintln!(
                        "[send] partial-commit detected for {} ({}), but wallet.save() failed: {}",
                        vid_hex, validator_email, e.message,
                    );
                }
                // Issue 3 (2026-07-07 review): a validator VERDICT ends the
                // round — a resume would replay the cached rejection
                // deterministically. Timeout-persistence stays; verdicts discard.
                discard_pending_round(wallet);
                return Err(SdkError::needs_heal(
                    ErrorCode::PartialCommit,
                    format!(
                        "Validator {} rejected with {} — recovery type: {}. \
                         CLARA TX_HEAL required. Acc sigs before reject: {}.",
                        vid_hex,
                        rejection_code.unwrap_or_else(|| "no rejection_code".into()),
                        if accumulated_sigs.len() >= 2 { "HEAL-FORWARD" } else { "ACTIVE-RECOVERY (no heal)" },
                        accumulated_sigs.len(),
                    ),
                ));
            }

            // Issue 3: a rejection-shaped response (no sig) is a verdict too —
            // the idempotency cache would replay it on resume. Discard.
            discard_pending_round(wallet);
            // KI#103: the validator ANSWERED. Reporting its verdict as
            // NetworkTimeout sent every diagnosis chasing the network when the
            // validator had already said exactly what was wrong. A timeout
            // code is only truthful when there was NO response.
            if rejection_code.is_some() || error_msg.is_some() {
                return Err(SdkError::retryable(
                    ErrorCode::ValidatorRejected,
                    format!(
                        "Validator {} rejected: code={:?} error={:?}",
                        validator_email, rejection_code, error_msg,
                    ),
                ));
            }
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!(
                    "Validator {} did not return witness_signature (no response)",
                    validator_email,
                ),
            ));
        }
    }

    // User cancelled before the final witness request went out. If no
    // validator had witnessed, nothing moved — a clean cancel, wallet
    // untouched. If one or more witnessed, fall through to the
    // partial-commit accounting below (the gate now also fires on
    // `cancelled`), so the wallet lands in a heal-recoverable state.
    if cancelled && accumulated_sigs.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::SendCancelled,
            "Send cancelled — no validator had witnessed yet, no funds moved.",
        ));
    }

    // QUORUM GATE (YP §17.1.2): an undersized/cancelled send that gathered fewer
    // than k sigs moves NOTHING — the wallet stays at B, no partial recorded.
    //
    // KI#153 (ruled + built 2026-09-13, YP-SDK §4.6 "Undersized rounds are
    // INCOMPLETE, not failed"): the responders' ledgers DID advance to this
    // round's produced state, and under the quorum gate that state can never
    // be an anchor (E_STATE_NOT_QUORUM_WITNESSED) — so the SDK never heals
    // forward from it, and a heal from B is refused by exactly those responders
    // (E_SABR_HASH_MISMATCH: they hold X_pending). Measured live 2026-09-12:
    // poisoning them stranded the wallet forever once they were the S-ABR
    // overlap set (11× InsufficientOverlap); declaring garbage made the heal
    // worse in both variants. The only move consistent with §17.1.2 AND
    // S-ABR is to COMPLETE the round: the signed tx and the sigs it holds
    // stay valid until the wallet moves (§4.6), so persist the round exactly
    // like a hop timeout and let resume_send() collect the missing witnesses
    // (a truncated set is topped up at resume — see the selection above).
    // The responders are NOT poisoned: poisoning records ledger DIVERGENCE
    // (YP-SDK §5.1/§6.5), and there is none — they hold this round's state,
    // which the resume adopts.
    //
    // ⚠ KI#257 (2026-10-02) — this read "a heal-forward from it is impossible".
    // WRONG as a statement about Core: a heal is EXEMPT from the state-id chain
    // check and the §15 anchor (`validation.rs` Step 1c/1d), so Core does not
    // refuse a heal that consumes this sub-quorum state. What holds is narrower
    // and SDK-side: no production path records it (this gate records nothing;
    // every `add_garbage_state` writer records the wallet's own tip with no
    // poisoned balance), so `heal.rs::clara_heal_pre_state` never consumes it.
    if (config.allow_undersized || cancelled)
        && accumulated_sigs.len() < k
        && !accumulated_sigs.is_empty()
    {
        let mut sigs_cbor = Vec::new();
        let mut resp_cbor = Vec::new();
        let mut tx_bytes = Vec::new();
        if ciborium::into_writer(&accumulated_sigs, &mut sigs_cbor).is_ok()
            && ciborium::into_writer(&responses, &mut resp_cbor).is_ok()
            && ciborium::into_writer(&tx_struct, &mut tx_bytes).is_ok()
        {
            persist_pending_round(wallet, &PendingRound {
                format_version: PENDING_ROUND_FORMAT_VERSION,
                tx_cbor: tx_bytes,
                consumed_state_id: wallet.state_id().to_vec(),
                wallet_seq,
                to: to.to_string(),
                amount,
                reference: config.reference.clone(),
                validator_ids: selected_indices.iter()
                    .map(|&i| config.validators[i].0).collect(),
                accumulated_sigs_cbor: sigs_cbor,
                responses_cbor: resp_cbor,
                request_ids: issued_request_ids.clone(),
                created_at_secs: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0),
                proof_keep_vbc: resume.as_ref().and_then(|pr| pr.proof_keep_vbc),
                proof_message: resume.as_ref().and_then(|pr| pr.proof_message.clone()),
                vbc_request_cbor: vbc_request.and_then(|b| {
                    let mut v = Vec::new();
                    ciborium::into_writer(b, &mut v).ok().map(|_| v)
                }).or_else(|| resume.as_ref().and_then(|pr| pr.vbc_request_cbor.clone())),
                vbc_sigs_cbor: vbc_sigs_out.as_ref().and_then(|sink| {
                    let mut v = Vec::new();
                    ciborium::into_writer(&**sink, &mut v).ok().map(|_| v)
                }),
                oods_attestation_cbor: oods_attestation.as_ref().and_then(|a| { let mut v = Vec::new(); ciborium::into_writer(a, &mut v).ok().map(|_| v) }),
            });
        }
        let _ = wallet.save();
        eprintln!(
            "[send] undersized/cancelled ({}/{} sigs) — quorum gate: no funds moved; round persisted as RESUMABLE (KI#153: resume_send() completes it with the missing witnesses; responders NOT poisoned — they hold this round)",
            accumulated_sigs.len(), k,
        );
        return Err(SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!(
                "Send did not reach quorum ({} of {} validators) — no funds moved; the round timed out short of k and is RESUMABLE: call resume_send() to collect the remaining witnesses.",
                accumulated_sigs.len(), k,
            ),
        ));
    }
    // Every selected validator answered: clear their reachability penalty
    // (§4.6 — "did not answer recently" is no longer true of any of them).
    for &idx in &selected_indices {
        if let Some((ovid, _, _)) = config.validators.get(idx) {
            crate::validator_avoid::record_success(wallet.dir(), ovid);
        }
    }

    // ── Finalize ────────────────────────────────────────────────
    let send_result = finalize_send_post_witness(
        wallet,
        &responses,
        &accumulated_sigs,
        amount,
        wallet_seq,
        epoch,
        k as u8,
        to,
        &config.reference,
        nabla,
        &config.nabla_addresses,
        &effective_prev_ids,
        tx_struct.burn_target_tx_id,
        (vbc_request.is_some() || emission_claim.is_some()) && wallet.wall_clock_lock() != 0,
        emission_claim.map(|a| a.epoch),
        // §6b.13 — Core's rule, never a re-derivation (RULE 1). The post-send
        // balance is Core's too (`compute_post_tx_balance`); a request that
        // Core would refuse never reaches here.
        axiom_core_logic::validation::produced_stake_floor_until(
            &tx_struct,
            wallet.stake_floor_until(),
            axiom_core_logic::validation::compute_post_tx_balance(&tx_struct, wallet.balance())
                .unwrap_or(0),
        ),
        &send_leg,
    )?;

    // Round complete — a persisted pending round (this one resumed, or any
    // stale one) is now moot; the wallet advanced past its consumed state.
    discard_pending_round(wallet);

    // ── VBC cross-check (post-accept hardening) ─────────────────
    // The round was accepted, so Core ran RULE FACT-1b over the
    // prev_receipts it shipped — their witness VBCs are now verified.
    // Reconcile the discovery hint cache against those authoritative
    // keys. Best-effort; it never fails the send.
    crate::runtime::cross_check_vbc_keys(&verified_prev_receipts);

    Ok(send_result)
}

/// Finalize a successful send-shaped witness round — extract Cores
/// produced_state_id and FACT chain from the responses, build the
/// receipt, atomically advance wallet state, save, and best-effort
/// register with Nabla.
///
/// Extracted from `send()` (Phase 1.2 / Site 1 of the chain.tip !=
/// state_id desync cleanup) so the chaos harness can drive its own
/// witness round but route the post-witness state advance through
/// the canonical path. Behaviour MUST stay byte-equivalent to what
/// `send()` did inline, since wallet.send is the most-called SDK
/// surface and any divergence introduced here blasts the soak.
///
/// Caller contract:
/// - `responses` and `accumulated_sigs` are the k-of-k witness round
///   output (k validators each contributed a witness_signature plus
///   a sender_fact_chain). At least one response MUST carry a
///   non-null `sender_fact_chain` — that's the Core-witnessed FACT
///   link this state transition is anchored to.
/// - `wallet_seq` is the post-TX seq (caller already incremented).
/// - `epoch` is the TX epoch (used in receipt + history).
/// - `k` is the validator count actually witnessed (used in receipt
///   metadata; YPX-018 heal-forward uses 2 here, normal sends use 3).
/// - `amount` is debited from `wallet.balance()`. Caller is
///   responsible for ensuring the balance is sufficient — this fn
///   does not re-check (the witness round already passed).
///
/// Errors:
/// - `produced_state_id` missing → `Err(InternalError)`.
/// - `sender_fact_chain` missing/null in every response → `Err(InternalError)`.
///   This is the CLAUDE.md §1 invariant: never advance state without
///   a Core-witnessed FACT link.
// `prev_validator_ids`: prior round's witness set, threaded down
// from the caller. Used to tag history's witness_breakdown entries
// with `is_overlapped` (S-ABR overlap visibility). Empty for the
// wallet's first TX.
fn finalize_send_post_witness<S, P, N>(
    wallet: &mut Wallet<S, P>,
    responses: &[std::collections::HashMap<String, ciborium::Value>],
    accumulated_sigs: &[ciborium::Value],
    amount: u64,
    wallet_seq: u64,
    epoch: u64,
    k: u8,
    to: &str,
    reference: &str,
    nabla: &N,
    nabla_addresses: &[String],
    prev_validator_ids: &[[u8; 32]],
    // YPX-001 §1.5.1a: Some(target) when this send is a BURN — forwarded
    // onto the Nabla register so the target txid gets the BURNED marker.
    burn_target_tx_id: Option<[u8; 32]>,
    // §4.2a / KI#167 — true when a NO-VALUE kind was sent from a stake-locked
    // wallet: Core carried the lock pair, so the commit must too.
    carries_lock: bool,
    // §4.2a — `Some(epoch)` on an emission claim: the produced state's mark.
    claimed_epoch: Option<u64>,
    // ValidatorJoin §6b.13 — the produced state's stake floor, computed by
    // Core's ONE rule (`validation::produced_stake_floor_until`) at the call
    // site: raised by a floor-bearing `VbcRequest`, the prior value otherwise.
    produced_stake_floor_until: u64,
    // ForkSettlement wave 2a — `LegPreimage::send_of(&tx)`, the leg the Nabla
    // register (and any queued retry of it) carries.
    send_leg: &axiom_core_logic::nabla_wire::LegPreimage,
) -> SdkResult<SendResult>
where
    S: Storage,
    P: Platform,
    N: axiom_sdk_core::traits::NablaTransport,
{
    // [PRODUCED-PER-RESP DIAG] — emit produced_state_id from EVERY
    // response so we can see which validators agree and which diverge.
    // Pairs with Lambda's [PRODUCED-INPUTS DIAG] via the validator_id
    // each response's witness_signature carries. If a single k-round
    // has multiple distinct produced_state_id values across responses,
    // the finalizer's build_fact_link will FactInsufficientWitnesses
    // because witnesses signed mismatched commitments. See
    // docs/AXIOM_HANDOFF_FactConfRace.md "UPDATE 2026-06-04" + task
    // #143.
    {
        for (i, r) in responses.iter().enumerate() {
            let psid = r.get("produced_state_id")
                .and_then(cbor_to_bytes)
                .map(|b| hex::encode(&b[..b.len().min(8)]))
                .unwrap_or_else(|| "NONE".to_string());
            let vid_from_ws = r.get("witness_signature")
                .and_then(|v| v.as_map())
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("validator_id")))
                .and_then(|(_, v)| match v {
                    ciborium::Value::Bytes(b) => Some(hex::encode(&b[..b.len().min(4)])),
                    ciborium::Value::Array(arr) => {
                        let bytes: Vec<u8> = arr.iter()
                            .filter_map(|x| x.as_integer()
                                .and_then(|i| u8::try_from(i128::from(i)).ok()))
                            .collect();
                        Some(hex::encode(&bytes[..bytes.len().min(4)]))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| "?".to_string());
            eprintln!(
                "[PRODUCED-PER-RESP DIAG send] resp[{}] vid={} produced_state_id[..8]={}",
                i, vid_from_ws, psid,
            );
        }
    }

    // Extract produced_state_id from first response
    let produced_state_id = responses.first()
        .and_then(|r| r.get("produced_state_id"))
        .and_then(cbor_to_bytes)
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "No produced_state_id in witness response",
        ))?;

    // §4.2a — a pool claim (emission) debits NOTHING from the sender: Core's
    // `compute_post_tx_balance` keeps the balance and the pool pays the
    // receiver's cheque. Mirror it or the anchor guard below refuses the
    // receipt (live gate 2026-09-14: 0.997 − 1.07 wrapped to 2⁶⁴).
    let new_balance = if claimed_epoch.is_some() { wallet.balance() } else { wallet.balance() - amount };

    // 2026-05-10 — UMP consolidation (Diff 2 of N): take the full
    // Receipt struct directly from Lambda's k=3 finalize response. The
    // response carries `receipt: Some(Receipt)` (the validator's stored
    // Receipt with all the right fields and the matching
    // receipt_commitment). Pre-fix the SDK extracted individual fields
    // from the top-level WitnessResponse (which doesn't even have a
    // top-level `txid` field — txid lives inside the receipt struct),
    // then rebuilt a *partial* receipt CBOR by hand. Field set drift
    // and value drift were both possible.
    //
    // Now: deserialize the typed Receipt straight from the response,
    // CBOR-serialize it back. Byte-equivalent to what Lambda stored,
    // by construction. Caller verifies fail-fast if Lambda failed to
    // produce a finalized Receipt (k<3 or partial-commit scenario —
    // both of those have their own write-back paths via the
    // partial-commit branches earlier in send().).
    let finalize_resp = responses.iter().find(|r| {
        r.get("sender_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
            && r.get("receipt").map(|v| !v.is_null()).unwrap_or(false)
    }).or_else(|| responses.first());

    let response_receipt: axiom_core_logic::types::Receipt = finalize_resp
        .and_then(|r| r.get("receipt"))
        .and_then(|v| {
            if v.is_null() {
                return None;
            }
            let mut buf = Vec::new();
            ciborium::into_writer(v, &mut buf).ok()?;
            ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(&buf[..]).ok()
        })
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "Witness response missing the typed `receipt` field; cannot store \
             a finalized Receipt without the validator-built version (the \
             pre-finalize partial-commit paths above are responsible for k<3 \
             scenarios).",
        ))?;

    // Sanity-check the receipt_commitment is consistent with the field
    // values. Catches any wire-level corruption between Lambda and SDK
    // immediately, before the wallet stores a bad receipt that would
    // fail every subsequent send. Uses the canonical
    // `axiom_core_logic::receipt::verify_receipt_commitment` — same
    // function Core CL2 uses, so a pass here means the next send's CL2
    // verify will also pass (modulo bytewise corruption between save
    // and reload).
    if !axiom_core_logic::receipt::verify_receipt_commitment(&response_receipt) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Validator returned a receipt whose stored receipt_commitment does \
             NOT match what compute_receipt_commitment recomputes from its \
             field values. Either Lambda's commitment is computed under \
             different rules than core/logic/src/receipt.rs encodes, or the \
             wire serializer mangled bytes between Lambda and SDK. Refusing \
             to store this receipt — would fail on the next send.",
        ));
    }

    // No SDK-side tagging needed: every WitnessSig already carries
    // `validator_id = blake3(sphincs_pk)` from the validator, and that's
    // the comparison key S-ABR uses on the next send (see
    // extract_witness_validator_ids + select_validators).
    let mut receipt_cbor = Vec::new();
    ciborium::into_writer(&response_receipt, &mut receipt_cbor).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("serialize receipt: {}", e),
    ))?;

    // Pull these out for backward-compat with the rest of the function
    // (history record, post-witness logging). They're now derived from
    // the typed Receipt rather than the response's top-level Map.
    let txid = response_receipt.txid.to_vec();
    let _ = (epoch, accumulated_sigs, wallet_seq, k); // marked used elsewhere

    // INVARIANT (CLAUDE.md #1 rule): wallet state mutation is allowed ONLY
    // with a k=3 witnessed FACT link in the response. The link IS Core's
    // approval of this state transition; without it, advancing state_id is
    // a claim with no cryptographic backing. So validate the chain came
    // back BEFORE touching any wallet field — receipt, state_id, balance,
    // seq must all rise or fall together with the FACT link.
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    let mut chain_source_response_idx: Option<usize> = None;
    let total_responses = responses.len();
    for (rev_i, r) in responses.iter().rev().enumerate() {
        if let Some(fc) = r.get("sender_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    new_chain_bytes = Some(fc_buf);
                    chain_source_response_idx = Some(total_responses - 1 - rev_i);
                }
                break;
            }
        }
    }
    let new_chain_bytes = new_chain_bytes.ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError,
        "Witness response did not carry sender_fact_chain — refusing to advance \
         wallet state without Core's k=3 witnessed FACT link.",
    ))?;

    // [CHAIN-RECV DIAG] paired with Lambda's [CHAIN-EXTEND DIAG AFTER]
    // — join by `txid[..8]`. If Lambda logged `chain_out=N+1` but SDK
    // logs `chain_recv=N`, the wire round-trip dropped the new link.
    // If both log the same N when N matches the wallet's pre-send
    // chain length, build_fact_link wasn't appending. The
    // `tip_*` fields reveal whether the chain ends on the NEW
    // transition (= state_id we're about to set) or on the OLD tip.
    // See docs/AXIOM_HANDOFF_FactConfRace.md.
    {
        let txid_hex = hex::encode(&txid[..txid.len().min(8)]);
        let decoded = ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(
            new_chain_bytes.as_slice(),
        );
        match decoded {
            Ok(ref fc) => {
                let tip_prev = fc.links.last().map(|l| hex::encode(&l.previous_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let tip_new = fc.links.last().map(|l| hex::encode(&l.new_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let produced_hex = hex::encode(&produced_state_id[..produced_state_id.len().min(8)]);
                let matches_produced = fc.links.last().map(|l| l.new_state_id.as_slice() == produced_state_id.as_slice()).unwrap_or(false);
                eprintln!(
                    "[CHAIN-RECV DIAG send] txid={} responses={} chain_src_idx={:?} chain_recv={} tip_prev[..8]={} tip_new[..8]={} produced[..8]={} tip_matches_produced={}",
                    txid_hex, total_responses, chain_source_response_idx, fc.links.len(),
                    tip_prev, tip_new, produced_hex, matches_produced,
                );
            }
            Err(e) => {
                eprintln!(
                    "[CHAIN-RECV DIAG send] txid={} responses={} chain_src_idx={:?} chain_recv_DECODE_ERR={:?} bytes_len={}",
                    txid_hex, total_responses, chain_source_response_idx, e, new_chain_bytes.len(),
                );
            }
        }
    }

    // All-or-nothing wallet mutation now that the FACT link is in hand.
    // Store raw CBOR bytes so Dilithium witness sigs (raw bytes inside
    // FactWitness) survive wallet storage. JSON would convert byte
    // strings to integer arrays and fail E_FACT_INVALID_SIGNATURE on
    // reload.
    //
    // `commit_protocol_transition` enforces continuity + tip-vs-state_id
    // alignment before mutating any field; a broken chain returned by
    // the witness round (or a Lambda bug that misaligned tip from
    // produced_state_id) is REJECTED here, preserving prior state.
    // Closes the uj-class Tier 1 fund-loss hole (2026-06-08).
    let old_state_id = wallet.state_id().to_vec();
    // §4.2a / KI#167 — a NO-VALUE kind (certificate request, emission claim)
    // from a stake-LOCKED wallet carries the lock pair forward in Core
    // (`compute_new_state_hash`), so the SDK must carry it too or the anchor
    // guard below refuses its own receipt. Every other send clears it (release).
    if let Some(e) = claimed_epoch {
        // The claim's post-state carries the attested epoch (Core sets it too).
        wallet.set_emission_claimed_epoch(e);
    }
    // YPX-020: a normal send produces a non-hibernating state (Core binds
    // hibernation_until=0). Clear any prior lock BEFORE commit so the anchor
    // guard (commit_protocol_transition Gate 3) sees the final hibernation
    // atomically with state_id/balance/seq/receipt.
    if !carries_lock { wallet.set_hibernation_until(0); }
    // §5.2.2c — CLEAR THE STAKE LOCK WITH IT. Core's send path binds
    // `wall_clock_lock: 0` at every output site, so a successful send produces a
    // state with BOTH deadlines gone; Lambda stores Core's outputs and agrees.
    // Only the wallet was left behind, and the resulting half-present pair
    // (`hibernation_until == 0` with `wall_clock_lock != 0`) is exactly the
    // INCONSISTENT state Core's fail-closed guard rejects — so a released stake
    // wallet could send ONCE and was then permanently refused `E_STAKE_LOCKED`
    // by its own CL1. Measured 2026-09-06: seq 3→4 succeeded, the next send
    // died locally. A claim gate that sends once cannot see this; only a SECOND
    // send can.
    //
    // Clearing it here is the release, stated where the release happens: a
    // wallet that has walked out of hibernation carries no lock.
    if !carries_lock { wallet.set_wall_clock_lock(0); }
    // ValidatorJoin §6b.13 — the floor Core bound into this receipt: raised by
    // the wallet's own floor-bearing certificate request, carried otherwise.
    wallet.set_stake_floor_until(produced_stake_floor_until);
    // YPX-020 anchor guard (defense-in-depth): the send receipt's state_hash MUST
    // anchor the (new_balance, seq, hibernation=0, wall_clock_lock=0) we're about
    // to commit, or the next CL1 send bricks StateNotAnchored. Refuse rather than
    // persist an un-anchorable state. Runs after both clears above.
    wallet.assert_receipt_anchors_state(&receipt_cbor, new_balance, wallet_seq)?;
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        new_balance,
        wallet_seq,
        Some(receipt_cbor),
        Some(new_chain_bytes),
    )?;
    // ForkSettlement wave 2a — durable in the SAME save as the state, so a
    // divergence re-align can re-register this tip even if the register below
    // never runs (heal.rs::reregister_diverged_tip).
    wallet.set_tip_leg(&produced_state_id, send_leg.clone());
    // KI#256 — the stored CLARA attestation was dropped by
    // `commit_protocol_transition` above (the tip left `healed_to`); this save
    // persists that with the commit.
    wallet.save()?;

    // Record in local history
    let txid_hex = hex::encode(&txid);
    // Bug I (2026-06-06): populate fee_breakdown with the witnessing
    // validators (amount=0) so the Mac wallet's Activity row can show
    // who witnessed the send, mirroring the redeem row's surface. The
    // "fee" label is wrong for sends — the cashier's-cheque model
    // means the sender pays nothing — but the field's transport shape
    // is the right place for (validator_id, is_overlapped) tuples,
    // and the UI special-cases all-amounts-zero rows to render as a
    // "Witnesses" disclosure with no fee column.
    //
    // is_overlapped: true when this validator appeared in the prior
    // round's witness set (effective_prev_ids). Renders as a green
    // border on the witness pill.
    let witness_breakdown: Vec<axiom_sdk_core::types::TxFeeShare> = accumulated_sigs
        .iter()
        .filter_map(|ws_val| {
            let m = ws_val.as_map()?;
            let vid_bytes = m.iter()
                .find(|(k, _)| k.as_text() == Some("validator_id"))
                .and_then(|(_, v)| v.as_bytes()
                    .map(|b| b.to_vec())
                    .or_else(|| v.as_array().map(|a| a.iter()
                        .filter_map(|x| x.as_integer()
                            .and_then(|i| u8::try_from(i128::from(i)).ok()))
                        .collect())))?;
            if vid_bytes.len() != 32 { return None; }
            let mut vid_arr = [0u8; 32];
            vid_arr.copy_from_slice(&vid_bytes);
            let is_overlapped = prev_validator_ids.iter().any(|p| p == &vid_arr);
            Some(axiom_sdk_core::types::TxFeeShare {
                validator_id_hex: hex::encode(vid_arr),
                amount: 0,
                is_overlapped,
            })
        })
        .collect();
    let _ = wallet.append_history(axiom_sdk_core::types::TxRecord {
        txid: txid_hex.clone(),
        tx_type: axiom_sdk_core::types::TxType::Send,
        amount,
        counterparty: to.to_string(),
        timestamp: epoch,
        reference: Some(reference.to_string()),
        fee_breakdown: witness_breakdown,
    });

    // Auto-register with Nabla (best-effort — send already succeeded).
    // §12.2/§12.3: an Ark settlement replays the offline send through this
    // ordinary register path (oldest-first, single-step); a fork-loser whose
    // `old_state` the winner already consumed is refused here (first-wins),
    // surfacing as `RegistrationStatus::Refused` → `registration: "refused"`.
    let reg_status = crate::nabla::register_with_nabla(
        wallet, nabla, nabla_addresses,
        &txid, &old_state_id, &produced_state_id, accumulated_sigs,
        amount, &response_receipt, send_leg,
        // YPX-001 §1.5.1a: a BURN send names its target so Nabla can attest
        // "BURNED" — the downstream inherited-scar resolution for the case
        // where the origin chose burn over heal.
        burn_target_tx_id,
    );

    // Persist the post-confirmation FACT chain. update_fact_chain_confirmation
    // (called inside register_with_nabla on success) mutates the in-memory
    // chain to attach nabla_confirmation to the freshly-added link, but
    // wallet.save() above ran BEFORE register_with_nabla, so without this
    // second save the next subprocess fork reads the pre-confirmation chain
    // from disk. That left every link permanently scarred — chains piled
    // up past Lambda's max_fact_links operator cap and Core blocked
    // compression (CLAUDE.md §9: scarred → no compression).
    //
    // Only re-save on Confirmed (in-memory chain genuinely changed). Pending
    // / Skipped paths leave the chain untouched, so a redundant save would
    // be a no-op disk write per send.
    //
    // On Pending, persist a PendingRegistration entry so the next
    // send/redeem/heal's auto-sweep (or an explicit
    // `wallet.complete_registration(txid)`) can retry the Nabla register.
    // Captures (txid, old_state, new_state, witness_sigs) — the inputs
    // `register_with_nabla` needs on retry. No re-witnessing required;
    // the sigs we collected here are timeless and Nabla's idempotent
    // retry path (YP §17.9.4.3) handles same-wallet same-txid retries.
    match reg_status {
        crate::nabla::RegistrationStatus::Confirmed => {
            let _ = wallet.save();
        }
        crate::nabla::RegistrationStatus::Pending(_) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // Serialize the accumulated sigs (Vec<ciborium::Value>) into a
            // single CBOR Array byte blob; the supplemental retry decodes
            // them back via decode_witness_sigs in registration.rs.
            let mut sigs_buf = Vec::new();
            if ciborium::into_writer(
                &ciborium::Value::Array(accumulated_sigs.to_vec()),
                &mut sigs_buf,
            ).is_ok() {
                wallet.add_pending_registration(
                    axiom_sdk_core::wallet::PendingRegistration {
                        txid: txid.clone(),
                        old_state_id: old_state_id.clone(),
                        new_state_id: produced_state_id.clone(),
                        witness_sigs_cbor: sigs_buf,
                        // KI#185 — the retry must ship the SAME receipt the k sigs signed.
                        receipt_cbor: { let mut b = Vec::new();
                            ciborium::into_writer(&response_receipt, &mut b).ok().map(|_| b) },
                        // KI#185 follow-on — the retry must also declare the SAME amount.
                        // Nabla validates the receipt's fee_breakdown against the register's
                        // amount, so a retry sending the real fee slots with amount 0 is
                        // refused (as "signature verification failed", KI#122's generic text).
                        tx_amount: Some(amount),
                        is_genesis_claim: false,
                        created_at: now,
                        attempts: 1,
                        last_attempt_at: now,
                        // ForkSettlement wave 2a — the retry re-ships the SAME leg.
                        preimage: send_leg.clone(),
                        declared: wallet.declared_anchor(), // KI#232 — the state this register declares
                    },
                );
                let _ = wallet.save();
            }
        }
        crate::nabla::RegistrationStatus::Skipped => {}
        // The register path no longer emits `Refused` (a state-conflict marks
        // `needs_resync` + Pending for every caller; the Ark settle layer keys
        // the fork-loser on `needs_resync`). Arm kept for exhaustiveness — no
        // pending-registration retry entry if it ever fires.
        crate::nabla::RegistrationStatus::Refused(_) => {}
    }

    Ok(SendResult {
        txid: txid_hex,
        cheques_written: 0,
        new_balance,
        registration: match reg_status {
            crate::nabla::RegistrationStatus::Confirmed => "confirmed".to_string(),
            crate::nabla::RegistrationStatus::Pending(_) => "pending".to_string(),
            crate::nabla::RegistrationStatus::Skipped => "skipped".to_string(),
            crate::nabla::RegistrationStatus::Refused(_) => "refused".to_string(),
        },
    })
}

// `send_via_machine` deleted. SendMachine accumulated 11 sibling-class
// drift bugs in a single session (every drift fix lifted code from the
// imperative path back into the Machine). `pub fn send` now routes
// directly to `send_imperative`. (A file at `sdk/core/src/machines/send.rs`
// EXISTS AGAIN today — it is the fresh, WASM-only rebuild driven solely by
// sdk/wasm's run_async_full, NOT a resurrection of the deleted desktop
// machine; desktop send remains imperative.)

/// Genesis claim configuration.
///
/// ╔═ BOOTSTRAP SUBSIDY — REMOVE WHEN POOLS DRAIN ═══════════════╗
/// `stake_claim_tier` and its branches below are the subsidy path.
/// Design: AXIOM_DESIGN_ValidatorJoin.md §5.2.3
/// ╚═════════════════════════════════════════════════════════════╝
#[derive(Clone)]
pub struct FundConfig {
    /// Which claim this is: `0` = the §17.11 genesis airdrop (every existing
    /// caller), `2` = Foundation stake claim, `3` = Community stake claim.
    ///
    /// A PARAMETER rather than a parallel `fund_stake_claim` copy (RULE 1):
    /// the orchestration — resume detection, backfill, witness round, register,
    /// pending-cheque bookkeeping — is identical, and only three things differ
    /// (the signing bind, the tx discriminant field, and the amount, which the
    /// caller already supplies). A copy would have drifted the moment one of
    /// those changed.
    pub stake_claim_tier: u8,

    /// ⚠ VALIDATOR OPERATORS ONLY (§5.2.2b). The claimant's PROVISIONAL
    /// certificate — the binding that must exist BEFORE the funding.
    ///
    /// It sits beside `stake_claim_tier` deliberately: the tier is what makes
    /// it REQUIRED, and Core refuses a tier-2/3 claim without one
    /// (`E_VALIDATOR_JOIN_NO_PROVISIONAL_VBC`). Separating the two fields
    /// would let a caller set the tier and forget the credential — which is
    /// the shape the 2026-09-02 mis-grant took: nothing carried the claimant's
    /// certificate at all, and three ordinary wallets drew 498.5 AXC each.
    ///
    /// `None` on an ordinary §17.11 genesis claim, which needs no certificate.
    pub claimant_vbc: Option<axiom_core_logic::types::VBCProofBundle>,
    /// Wallet's email address.
    pub from_email: String,
    /// Maildir root path.
    pub maildir_path: String,
    /// Validator entries: (validator_id, UMP email, fee_rate_bps).
    /// `validator_id = blake3(sphincs_pk)`.
    pub validators: Vec<([u8; 32], String, u32)>,
    /// Amount to claim (default: 10B atoms = 1 AXC).
    pub amount: u64,
    /// Reference string.
    pub reference: String,
    /// Nabla TCP addresses (CBOR-over-TCP) for post-witness
    /// registration via send_recv. Without this, the genesis txid
    /// never enters Nabla's index, and the wallet's subsequent
    /// self-redeem fails at CL5's E_TXID_ATTESTATION_MISSING check.
    /// Note: TCP addresses, NOT HTTP — Nabla listens on different
    /// ports for the two protocols.
    pub nabla_tcp_addresses: Vec<String>,
    /// YP §16.14.11 delivery override for the genesis cheque.
    ///
    /// Genesis is a SELF-send, so this is the wallet's OWN published delivery
    /// address — the dual-@ form when the wallet is homed at another site
    /// (AXIOM_YPX-019 §5.2.1). It is what makes funding exercise cross-site
    /// delivery: funding runs through a redeem, so the cheque exists here
    /// FIRST and for every such wallet, rather than waiting on a random pairing
    /// in the send loop (design ruling, 2026-08-20: *"genesis funding run through the
    /// redeem"*).
    ///
    /// `None` = unchanged behaviour: no override, delivery falls back to the
    /// email inside the wallet_id.
    pub receiver_address: Option<String>,
}

/// Execute a genesis claim — fund a wallet with AXC from the genesis pool.
///
/// §17.11 Genesis Claim: self-send TX with `is_genesis_claim=true`.
/// Returns `SendResult` with the genesis TX's state. The wallet still
/// needs to redeem the cheques and set auth_hash (done by the caller
/// or by a future `wallet.fund()` that wraps the full flow).
/// The genesis / stake CLAIM's SEND commit: balance 0 — UNCHANGED, credited at
/// the redeem (YP §17.11.2 step 3) — at `wallet_seq`, the k-signed receipt and
/// the chain carrying the claim link. All-or-nothing: `commit_protocol_transition`
/// enforces continuity + tip-vs-state_id alignment before mutating any field
/// (the uj-class Tier 1 hole, 2026-06-08).
///
/// KI#251 — the YPX-020 anchor guard runs FIRST, as on every send/redeem path:
/// the receipt's `state_hash` must anchor the (0, `wallet_seq`, hibernation…)
/// being committed, i.e. the state the claim's redeem will declare and CL5 Step
/// 3.6 will anchor. ~~"NOT for the genesis-fund path … a false positive"~~ —
/// that carve-out existed only because Core credited the claim at the SEND; it
/// hid the defect from the first claim until the redeem died live with
/// E_STATE_NOT_ANCHORED. With the guard, a credited receipt is refused HERE
/// (`FactChainCorrupted`, nothing mutated). Hibernation must already be set.
fn commit_claim_send<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    produced_state_id: Vec<u8>,
    wallet_seq: u64,
    receipt_cbor: Vec<u8>,
    new_chain_bytes: Vec<u8>,
) -> SdkResult<()> {
    wallet.assert_receipt_anchors_state(&receipt_cbor, 0, wallet_seq)?;
    wallet.commit_protocol_transition(
        produced_state_id,
        0, // UNCHANGED by the send; credited at the redeem (§17.11.2 step 3)
        wallet_seq,
        Some(receipt_cbor),
        Some(new_chain_bytes),
    )
}

pub fn fund_genesis<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &FundConfig,
) -> SdkResult<SendResult> {
    // Gate: SDK must be set up. See sdk::runtime::ensure_setup for why.
    crate::runtime::ensure_setup()?;

    // Fill in defaults from runtime; see send() for the rationale.
    let mut config = fill_fund_config_defaults(config);
    // Keep only validators the application can deliver to (declared
    // carriers). A genesis claim is a k=3 witness round; a validator the
    // app cannot reach strands it.
    config.validators = declared_carrier_validators(&config.validators)?;
    if config.validators.len() < 3 {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            format!(
                "Genesis claim needs k=3 witnesses, but only {} validator(s) \
                 are deliverable over the carriers this application declared \
                 ({:?}). A validator must advertise one of them in \
                 validators.list to receive a witness request. Declare the \
                 carriers you actually run a transport for \
                 (axiom_sdk::declare_carriers), or fix the seed list — the SDK \
                 does not move bytes (AXIOM_DESIGN_CarrierBoundary.md §2).",
                config.validators.len(),
                crate::runtime::declared_carriers(),
            ),
        ));
    }
    let config = &config;

    // Pre-flight: refuse to start a genesis claim if no Nabla node is
    // reachable on TCP. A claim that commits at validators but can't
    // be registered at Nabla leaves the wallet in a permanent stuck
    // state — validator-side state advances to wallet_seq=1 with a
    // committed state_id, but Nabla has no index entry for the txid,
    // so subsequent §4.6 verifies and cheque redeems fail. The wallet
    // can be neither used nor cleanly retried (Core rejects a second
    // genesis claim for the same public key — see CL5).
    //
    // Catching this here means: on Nabla-unreachable, fund_genesis
    // returns Err with no wallet state mutated. The wallet remains at
    // wallet_seq=0 and the user retries once their environment is
    // healthy. No recovery path needed because there is no broken
    // state.
    if !crate::nabla::verify_nabla_reachable(
        nabla,
        &config.nabla_tcp_addresses,
        wallet.public_key(),
    ) {
        return Err(SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!(
                "Nabla pre-flight failed — no node reachable via TCP CBOR at {}. \
                 Refusing to start genesis claim because a partial commit \
                 (validators advance, Nabla doesn't) would brick the wallet. \
                 Verify Nabla is running on the configured addresses and retry.",
                config.nabla_tcp_addresses.join(", "),
            ),
        ));
    }

    // Claim stage 1/5 — building + CL1-validating the genesis TX.
    set_claim_phase(claim_phase::SIGNING);

    let sender_addr = wallet.address()?;
    // KI#239 — the reading this claim's witness round carries: `None` for a
    // first-move genesis airdrop (unchanged), the attested tick Core REQUIRES for
    // a subsidy claim that follows its certificate round. Decided BEFORE signing
    // so a missing reading / a §23.15 wait refuses with nothing built or sent.
    let claim_oods = claim_round_reading(wallet, nabla, &config.nabla_tcp_addresses, &sender_addr)?;
    // ⚠ The per-tier genesis state_id derivation (§10.5) USED to be recomputed
    // here from the address. It is gone because it was a second derivation of
    // a value the wallet already holds: `Wallet::create` stamps exactly this
    // state_id, tier and all. Recomputing it was the older, more fragile half
    // of the pair (RULE 1) — and it is what forced the claim into a shape only
    // a first move could satisfy.
    // ╔═ RULED 2026-09-04 (the owner): "claim carries prev_receipts like an ═╗
    // ║  ordinary tx."  And: "do not make it complicate."               ║
    // ╚═════════════════════════════════════════════════════════════════╝
    //
    // §17.11's GENESIS airdrop is a wallet's FIRST move. A §5.2.3 SUBSIDY claim
    // is not: its claimant was FUNDED and then ran a certificate round (§5.2.2b
    // requires the binding BEFORE the funding), so by the time it claims it has
    // a real state, a real seq and a real receipt. Building it in the genesis
    // shape asked Core to accept a second "first transaction" from a wallet
    // that had already moved, and Core refused with `MissingPrevReceipts`.
    //
    // ⚠ AND THERE IS NO BRANCH HERE, DELIBERATELY. The first draft special-cased
    // the subsidy tiers; it did not need to. A fresh wallet is CREATED with the
    // genesis state_id already in `state.state_id` (`Wallet::create`) and at
    // seq 0, so reading the wallet uniformly yields exactly the genesis values
    // for a genesis claim and the real ones for a claimant that has moved. Same
    // for the receipt, the chain and the S-ABR prior set: empty on a fresh
    // wallet, which is how the protocol already skips overlap for a first move.
    // One path, no claim-kind switch — do not reintroduce one.
    let consumed_state_id = wallet.state_id().to_vec();
    let wallet_seq: u64 = wallet.wallet_seq() + 1;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // ╔═ BOOTSTRAP SUBSIDY — REMOVE WHEN POOLS DRAIN ═══════════════╗
    // The `claim_kind` branch below is the subsidy path; tier 0 is the
    // §17.11 genesis airdrop and is what every pre-existing caller passes.
    // Design: AXIOM_DESIGN_ValidatorJoin.md §5.2.3
    // ╚═════════════════════════════════════════════════════════════╝
    use axiom_core_logic::types::TxKind;
    // ONE owner (2026-09-07). This `match` used to live here AND be absent from
    // the browser's builder in `sdk/core/src/ump.rs`, which is how a browser
    // claim shipped a tier-3 amount as a plain GenesisClaim. Both drivers now
    // call the same function.
    let claim_kind = axiom_sdk_core::send::claim_kind_for_tier(config.stake_claim_tier);
    let is_genesis_claim = claim_kind == TxKind::GenesisClaim;

    // Claim signing message — the discriminant is BOUND so an intermediary
    // cannot re-label the claim after signing (`AXIOM_GENESIS_CLAIM_BIND` /
    // the per-tier stake-claim tag). Core's OWN builder (KI#55), so these bytes
    // ARE `compute_signing_message`'s.
    let consumed32: [u8; 32] = consumed_state_id.as_slice().try_into().map_err(|_| SdkError::fatal(
        ErrorCode::InternalError, "fund_genesis: wallet state_id is not 32 bytes".to_string()))?;
    let sig_msg = signing_message(
        &consumed32, wallet_seq, &sender_addr, &sender_addr,
        config.amount, &config.reference, nonce, epoch, None, claim_kind.clone(),
    );
    let client_sig = wallet.sign(&sig_msg)?;

    // Build genesis TX. Genesis is a self-send, so any delivery override is
    // the wallet's OWN published address — set when the wallet is homed at
    // another site, otherwise None (unchanged).
    // Keep the TYPED transaction: a claim is a self-transaction, so it writes
    // two FACT links under one txid and IS recallable (the owner 2026-09-17,
    // "recall should work for self-transaction"). `build_tx_cbor` discards the
    // struct, so this calls `build_tx` and converts after retaining — same
    // builder, nothing duplicated (RULE 1 / Pattern 1: one builder per bound
    // value; `build_tx_cbor` is that call plus `.to_canonical_cbor_value()`).
    let claim_tx_struct = build_tx(
        &consumed_state_id, wallet.public_key(), wallet_seq,
        &sender_addr, &sender_addr, // self-send
        config.amount, &config.reference, nonce, epoch,
        &client_sig,
        config.receiver_address.as_deref(),
        None, // scar_passcode: genesis/heal callers never gate (self-sends)
        claim_kind.clone(),
    );
    retain_recallable_tx(wallet, &claim_tx_struct);
    // ForkSettlement wave 2a — the claim register's leg, derived before any
    // witness round (see the same step in `send_imperative`).
    let claim_leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(&claim_tx_struct)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("fund_genesis: no register leg for the claim transaction ({e:?})"),
        ))?;
    let tx = claim_tx_struct.to_canonical_cbor_value();
    // ⚠ NOTHING IS STAMPED ONTO THE ENCODED MAP. `kind` was passed to
    // `build_tx_cbor` above and the canonical encoder carries it whole.
    //
    // This site used to patch `is_genesis_claim` into the map after encoding,
    // because that was the one discriminant the encoder deliberately did not
    // emit. Before THAT it pushed the key for all three claim kinds — and since
    // the encoder already emitted the other two (as `false`), the push appended
    // a DUPLICATE key, `deny_unknown_fields` rejected the whole typed decode,
    // and every tier-2/3 claim died inside the SDK before a validator saw it.
    // Post-hoc stamping of a discriminant is gone along with the bools that
    // needed it (2026-09-07); the kind is a parameter, start to finish.

    // Arm the one-shot tier so the FACT-CONFIRM register carries it to Nabla,
    // which is where the pool grant fires (`fact_confirm_core`). Genesis
    // leaves it unset — its grant rides `is_genesis_claim` instead.
    wallet.set_stake_claim_pending(
        if is_genesis_claim { None } else { Some(config.stake_claim_tier) },
    );

    // The claim's prior evidence, read straight off the wallet: empty on a
    // first move (genesis), the real receipt and chain once the wallet has
    // transacted (a subsidy claimant always has). No branch — see above.
    let mut claim_prev_receipts: Vec<ciborium::Value> = Vec::new();
    if let Some(lr_bytes) = wallet.last_receipt() {
        if let Some(mut lr_val) = receipt_bytes_to_cbor_value(lr_bytes) {
            sanitize_receipt_duplicate_witnesses(&mut lr_val);
            claim_prev_receipts.push(lr_val);
        }
    }
    let claim_fact_chain: Option<Vec<u8>> = wallet.fact_chain().map(|b| b.to_vec());

    // CL1: client-side Core validation via embedded AVM. Lambda is
    // mandatory-CL1 since beta33 — without an execution proof here
    // the validator rejects with `CL1: missing execution proof`.
    // Genesis claims have no prev_receipts and no fact_chain, but the
    // proof is still required.
    let cl1_proof = {
        // KI#242 — typed (see the send site above).
        let declared = crate::cl1::wallet_declared_state(wallet)?;
        let prev_cbor: Vec<Vec<u8>> = claim_prev_receipts.iter()
            .filter_map(|v| {
                let mut b = Vec::new();
                ciborium::into_writer(v, &mut b).ok().map(|_| b)
            })
            .collect();
        let prev_slices: Vec<&[u8]> = prev_cbor.iter().map(|b| b.as_slice()).collect();
        match crate::cl1::run_cl1(
            None, &claim_tx_struct, Some(&declared),
            // Genesis: empty, it has no prior round. Subsidy: the wallet's own
            // receipt and chain — the claim is an ordinary tx (RULED).
            &prev_slices, claim_fact_chain.as_deref(),
            &wallet.certificates_for_current_chain(), // YP §26.17.6.5 B4
            Some(wallet.private_key()),
            // §5.2.2b — the same certificate the witness payload carries. CL1
            // is Core, so it applies the same admission gate the validators
            // will; passing None here made the client refuse its own claim.
            config.claimant_vbc.as_ref(),
        ) {
            Ok(result) if result.accepted => result.execution_proof,
            Ok(rejected) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    crate::cl_common::cl_rejection_message("genesis claim", &rejected.rejection_reason),
                ));
            }
            Err(e) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "Local CL1 failed to run (Core ELF unavailable or AVM error: {}). \
                         Refusing to send genesis claim without a Core-signed execution \
                         proof. Set AXIOM_CORE_ELF env var or place the ELF at \
                         `~/axiom/src/core/avm-guest/target/axiom-core.elf`.",
                        e.message,
                    ),
                ));
            }
        }
    };

    // Select k validators (genesis: k=3 standard tier, random, no overlap needed)
    let available_ids: Vec<[u8; 32]> = config.validators.iter()
        .map(|(id, _, _)| *id).collect();
    // Genesis fund is a self-send — receiver is the wallet itself,
    // which is at the Standard tier (DMAP). Soft ZKP preference
    // applies (YPX-007 §8.2): pick ZKP-capable validators first so
    // the wallet's first prior set is ZKP-rich for future tier
    // upgrades.
    let proof_caps: Vec<axiom_sdk_core::ProofCap> = available_ids.iter()
        .map(|id| crate::runtime::runtime().preferred_proof_cap(id))
        .collect();
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&nonce.to_le_bytes());

    // S-ABR overlap. An ordinary transaction must re-use enough of the
    // PREVIOUS round's witnesses (`sabr_overlap(prev_k)`), and a subsidy claim
    // is an ordinary transaction (RULED 2026-09-04) — so its prior set is the
    // wallet's last receipt, exactly as a normal send's is. The genesis
    // airdrop passes an empty set because it HAS no prior round; that is the
    // only reason the empty slice was ever correct here.
    // Same extractor the ordinary send uses (RULE 1). Empty on a fresh wallet,
    // which is exactly how the protocol already skips overlap for a first move
    // — no claim-kind branch needed.
    let claim_prev_ids: Vec<[u8; 32]> = wallet.last_receipt()
        .map(axiom_sdk_core::extract_witness_validator_ids)
        .unwrap_or_default();
    let claim_avoid: Vec<[u8; 32]> =
        crate::validator_avoid::deprioritized(wallet.dir(), crate::validator_avoid::now_secs());
    let selected = axiom_sdk_core::send::select_validators(
        &available_ids, Some(&proof_caps), false, 3, &claim_prev_ids, &[], &claim_avoid, &seed,
    ).map_err(|sf| SdkError::fatal(ErrorCode::InsufficientOverlap, format!(
        "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101)", sf.reachable, sf.required)))?;

    // Serial witness
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<HashMap<String, ciborium::Value>> = Vec::new();

    // Live send-progress telemetry — the same atomic counters the
    // regular `send` path drives (see ~line 511). Without this the
    // genesis claim's witness round is invisible to the host UI and
    // the Mac wallet's claim screen shows an opaque spinner. With it,
    // the claim screen can render "N of k witnessed" + a per-validator
    // chip strip live. Pure UI telemetry — zero protocol effect.
    // `end_send_progress` is fired at the FFI boundary regardless of
    // outcome, so begin + bump is all we need here.
    wallet.begin_send_progress(selected.len() as u32, epoch);

    // Claim stage 2/5 — k-validator witness round.
    set_claim_phase(claim_phase::WITNESSING);

    let last_hop = selected.len().saturating_sub(1);
    for (hop_i, &idx) in selected.iter().enumerate() {
        let is_final_hop = hop_i == last_hop;
        // Honor a user cancel between hops — instant, before dispatching
        // the next witness request. Mirrors the regular `send` loop.
        // (A cancel DURING a hop's poll is handled by the grace logic in
        // poll_inbox_for_response below.) Pre-fix this loop passed `false`
        // on every hop, so a genesis-claim cancel was ignored entirely
        // and the user sat on "Cancelling…" until the 180s witness timeout.
        if wallet.send_cancel_requested() {
            return Err(SdkError::fatal(
                ErrorCode::SendCancelled,
                "Genesis claim cancelled by user during the witness round.",
            ));
        }
        let (vid, validator_email, fee_rate_bps) = &config.validators[idx];
        // Genesis fund has no `amount` — flat MIN_OFFERED_FEE per witness.
        const MIN_OFFERED_FEE: u64 = 100;
        let _offered_fee = core::cmp::max(MIN_OFFERED_FEE, *fee_rate_bps as u64);

        // Rebuild payload with accumulated sigs for each round.
        // v3 (vs the v2 wrapper used pre-fix) embeds the CL1
        // execution proof so Lambda's mandatory-CL1 check passes.
        let payload = build_witness_payload_cbor_v3(
            &tx, &accumulated_sigs, &claim_prev_receipts,
            wallet.balance(), wallet.hibernation_until(),
            // §5.2.2c — 0 before the claim's redeem stamps the lock, but read
            // from the wallet, never assumed: a re-claim attempt by an already
            // staked wallet must declare the lock it actually holds.
            wallet.wall_clock_lock(),
            wallet.emission_claimed_epoch(),
            wallet.stake_floor_until(), // §6b.13
            wallet.wallet_format(), // §6b.13
            _offered_fee, claim_fact_chain.as_deref(), None, None,
            Some(&cl1_proof),
            // KI#239 — NOT "genesis claim exempt": that held only for a claim with
            // no prev receipts. See `claim_round_reading`.
            claim_oods.as_ref(),
            None, // scar_consent_voucher — genesis has no provenance to gate
            None, // vbc_request — genesis is not a certificate request
            None, // fob_claim_attestation — a genesis / subsidy claim is not a pool claim
            config.claimant_vbc.as_ref(), // §5.2.2b — REQUIRED on a subsidy claim
            wallet.certificates_for_current_chain(), // YP §26.17.6.5 B4
        )?;

        let request_id = Uuid::new_v4().to_string();
        let email = build_email(
            &config.from_email, validator_email,
            "witness", &request_id, &payload,
        );
        write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;

        // 180s per validator. The witness round is strictly sequential
        // (S-ABR chains each signature into the next request's payload),
        // and a loaded env or a slow carrier can take well over a
        // minute per hop. 60s was too tight — a single slow validator
        // timed out and aborted the whole round after one mail.
        let response = match poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, std::slice::from_ref(&request_id), 200, 180,
            Some(if is_final_hop { FINAL_HOP_CANCEL_GRACE_SECS } else { 0 }),
        ) {
            Ok(r) => r,
            Err(e) => {
                // §4.5/§4.6: a hop timeout is the one failure only the SDK
                // sees — record the non-responder on the wallet's
                // reachability list (never the reactive blacklist).
                if e.code == ErrorCode::NetworkTimeout {
                    crate::validator_avoid::record_failure(wallet.dir(), vid, crate::validator_avoid::now_secs());
                }
                return Err(e);
            }
        };

        if let Some(ws) = extract_witness_sig(&response) {
            // validator_id is already in the response's WitnessSig.
            accumulated_sigs.push(ws.clone());
            let mut resp_map = HashMap::new();
            if let ciborium::Value::Map(pairs) = &response {
                for (k, v) in pairs {
                    if let Some(key_str) = k.as_text() {
                        resp_map.insert(key_str.to_string(), v.clone());
                    }
                }
            }
            responses.push(resp_map);
            // Live send-progress: one validator just witnessed.
            wallet.bump_send_progress_responded();
            // "Last seen" = real transaction contact — stamp this
            // validator's hints-cache entry (see send_imperative).
            crate::runtime::note_validators_witnessed(&[*vid]);
        } else {
            let err_msg = if let ciborium::Value::Map(pairs) = &response {
                pairs.iter()
                    .find(|(k, _)| k.as_text() == Some("error"))
                    .and_then(|(_, v)| v.as_text())
                    .unwrap_or("unknown")
                    .to_string()
            } else {
                "no witness_signature".to_string()
            };
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("Genesis witness failed at {}: {}", validator_email, err_msg),
            ));
        }
    }

    // Update wallet state
    let produced_state_id = responses.first()
        .and_then(|r| r.get("produced_state_id"))
        .and_then(cbor_to_bytes)
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "No produced_state_id in genesis response",
        ))?;

    // 2026-05-10 — UMP consolidation (Diff 3 of N): take the typed
    // Receipt straight from Lambda's k=3 finalize response and verify
    // its commitment via the canonical
    // `axiom_core_logic::receipt::verify_receipt_commitment` before
    // storing. Same approach as `finalize_send_post_witness`. Eliminates
    // four classes of drift in one move:
    //   1. txid extraction (pre-fix top-level `r.get("txid")` returned
    //      None because WitnessResponse has no top-level txid; SDK
    //      stored zeros)
    //   2. state_hash / commitment_hash / receipt_commitment per-field
    //      drift (pre-fix V1 partial vs V3 finalize selection bug)
    //   3. epoch drift (Lambda CL3 used inputs.transaction.epoch; SDK
    //      uses its own SystemTime — by taking Receipt straight, we
    //      use Lambda's epoch)
    //   4. field-set drift (build_receipt_cbor wrote a 10-field map
    //      while Receipt has 13+ fields; missing fields default-loaded
    //      to zeros on Core CL2's deserialize)
    let finalize_resp = responses.iter().find(|r| {
        r.get("sender_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
            && r.get("receipt").map(|v| !v.is_null()).unwrap_or(false)
    }).or_else(|| responses.first());

    let response_receipt: axiom_core_logic::types::Receipt = finalize_resp
        .and_then(|r| r.get("receipt"))
        .and_then(|v| {
            if v.is_null() {
                return None;
            }
            let mut buf = Vec::new();
            ciborium::into_writer(v, &mut buf).ok()?;
            ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(&buf[..]).ok()
        })
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "Genesis witness response missing the typed `receipt` field — \
             genesis claim was not finalized at k=3 (this should never \
             happen on a happy-path genesis claim).",
        ))?;

    if !axiom_core_logic::receipt::verify_receipt_commitment(&response_receipt) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Genesis: validator's stored receipt_commitment doesn't match \
             a recompute from its field values. Refusing to advance wallet \
             state — would fail on the first post-genesis send.",
        ));
    }

    // No SDK-side tagging: receipt's WitnessSig.validator_id already
    // carries the consensus identity. See extract_witness_validator_ids.
    let mut receipt_cbor = Vec::new();
    ciborium::into_writer(&response_receipt, &mut receipt_cbor).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("serialize genesis receipt: {}", e),
    ))?;

    let txid = response_receipt.txid.to_vec();
    let _ = (epoch, accumulated_sigs.len(), wallet_seq);

    // CLAUDE.md #1 rule: even genesis must produce a Core-witnessed FACT
    // link before wallet state can advance. Lambda V3's finalize returns
    // the chain it built via Core's build_fact_link (the SDK never
    // constructs links locally — Core is the sole cryptographic
    // authority for Dilithium fact_signatures). If the chain is missing
    // from the response, the genesis claim is unproven — refuse to
    // mutate wallet state. Earlier commit 84d74ac tried a local fallback
    // chain; that was wrong and is reverted.
    //
    // Store raw CBOR bytes — Dilithium signatures inside FactWitness
    // are byte strings, JSON round-trip flattens them to integer
    // arrays, Core then rejects E_FACT_INVALID_SIGNATURE.
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    for (idx, r) in responses.iter().rev().enumerate() {
        let has_key = r.get("sender_fact_chain").is_some();
        let is_null = r.get("sender_fact_chain").map(|v| v.is_null()).unwrap_or(true);
        eprintln!(
            "[fund_genesis fact_chain scan] resp[{}]: has_key={} is_null={} all_keys={:?}",
            idx, has_key, is_null,
            r.keys().collect::<Vec<_>>(),
        );
        if let Some(fc) = r.get("sender_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    eprintln!(
                        "[fund_genesis fact_chain scan] STORING {} CBOR bytes from resp[{}]",
                        fc_buf.len(), idx,
                    );
                    new_chain_bytes = Some(fc_buf);
                }
                break;
            }
        }
    }
    let new_chain_bytes = new_chain_bytes.ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError,
        "Genesis witness response did not carry sender_fact_chain — refusing to \
         advance wallet state without Core's k=3 witnessed FACT link.",
    ))?;

    // [CHAIN-RECV DIAG genesis] — same wire-arrival check as the send
    // path. Pairs with Lambda's [CHAIN-EXTEND DIAG AFTER] via txid[..8].
    {
        let txid_hex = hex::encode(&txid[..txid.len().min(8)]);
        match ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(
            new_chain_bytes.as_slice(),
        ) {
            Ok(ref fc) => {
                let tip_prev = fc.links.last().map(|l| hex::encode(&l.previous_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let tip_new = fc.links.last().map(|l| hex::encode(&l.new_state_id[..8])).unwrap_or_else(|| "NONE".into());
                let produced_hex = hex::encode(&produced_state_id[..produced_state_id.len().min(8)]);
                let matches_produced = fc.links.last().map(|l| l.new_state_id.as_slice() == produced_state_id.as_slice()).unwrap_or(false);
                eprintln!(
                    "[CHAIN-RECV DIAG genesis] txid={} chain_recv={} tip_prev[..8]={} tip_new[..8]={} produced[..8]={} tip_matches_produced={}",
                    txid_hex, fc.links.len(), tip_prev, tip_new, produced_hex, matches_produced,
                );
            }
            Err(e) => {
                eprintln!(
                    "[CHAIN-RECV DIAG genesis] txid={} chain_recv_DECODE_ERR={:?} bytes_len={}",
                    txid_hex, e, new_chain_bytes.len(),
                );
            }
        }
    }

    // §5.2.2c — A STAKE CLAIM'S SEND PRODUCES A HIBERNATING STATE. Core binds
    // `tx.produced_hibernation_until()` into `new_state_hash`, so the wallet must
    // persist the SAME value or its own state disagrees with what k validators
    // signed. This path previously committed whatever the wallet already held
    // (0 for a fresh claimant), and the consequence was measured on the live mesh
    // 2026-09-06: at the redeem, `receiver_current_hibernation` read 0, so the
    // §5.2.2c time cross-check recovered a claimant time of 0 against issuer
    // clocks near 1.79e9 and refused every claim with
    // E_STAKE_LOCK_TIME_DISAGREEMENT. An ordinary genesis airdrop is unaffected
    // (its kind hibernates for 0).
    //
    // Routed through the ONE shared projection — the same function Core and
    // Nabla call — so the three layers cannot drift (§15 lock-step).
    wallet.set_hibernation_until(axiom_core_logic::types::hibernation_until_for(
        epoch,
        false, // not a HAL re-anchor
        false, // not a RECALL
        wallet.is_dev_class(),
        claim_kind == TxKind::ValidatorFoundationStakeClaim,
        claim_kind == TxKind::ValidatorCommunityStakeClaim,
    ));

    // All-or-nothing wallet mutation now that the FACT link is in hand —
    // guarded by the YPX-020 anchor (KI#251), see `commit_claim_send`.
    commit_claim_send(wallet, produced_state_id.clone(), wallet_seq, receipt_cbor, new_chain_bytes)?;
    wallet.set_tip_leg(&produced_state_id, claim_leg.clone()); // ForkSettlement wave 2a
    wallet.save()?;

    // KnownIssue #1 fix: synchronous Nabla register on genesis fund.
    //
    // Pre-fix: this was a best-effort single attempt. If chaos hit
    // during the airdrop claim (the *only* TX where Nabla has no
    // prior state for the wallet), the register failed Pending and
    // the wallet was stranded — every subsequent TX produced a
    // valid local FACT chain but no register could ever succeed
    // (SDK old_state didn't match Nabla's empty state), and CLARA
    // TX_HEAL is gated on `garbage_state_ids` which Nabla never
    // populated because it never knew the wallet existed. See
    // KnownIssue #1.
    //
    // Fix: retry the register synchronously up to MAX_ATTEMPTS with
    // backoff. Genesis is a once-in-a-wallet-lifetime operation —
    // a few extra seconds of latency is fine. If still Pending after
    // all attempts, surface a hard `retryable` error so the caller
    // knows the wallet is in the locally-advanced-but-Nabla-unaware
    // state and can decide what to do (the soak treats this as a
    // dead wallet rather than transacting on it).
    //
    // For Skipped (no Nabla addresses configured), we don't retry —
    // the test/dev caller intentionally has no Nabla and the
    // genesis-fund-without-register flow is acceptable in that mode.
    const FUND_GENESIS_REGISTER_MAX_ATTEMPTS: u32 = 5;
    const FUND_GENESIS_REGISTER_BASE_BACKOFF_MS: u64 = 1000;

    // Claim stage 3/5 — Nabla txid registration.
    // Every claim witness answered: clear their reachability penalty (§4.6).
    for &idx in &selected {
        if let Some((ovid, _, _)) = config.validators.get(idx) {
            crate::validator_avoid::record_success(wallet.dir(), ovid);
        }
    }
    set_claim_phase(claim_phase::REGISTERING);

    use crate::nabla::{PendingReason, RegistrationStatus};
    let mut reg_status = RegistrationStatus::Pending(PendingReason::NetworkTimeout);
    for attempt in 0..FUND_GENESIS_REGISTER_MAX_ATTEMPTS {
        if attempt > 0 {
            // Exponential backoff: 1s, 2s, 4s, 8s. Total worst case
            // (4 retries) ~= 15s before final failure.
            let backoff_ms =
                FUND_GENESIS_REGISTER_BASE_BACKOFF_MS << (attempt - 1).min(3);
            std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
            eprintln!(
                "[fund_genesis] register retry {}/{} after {}ms backoff",
                attempt + 1, FUND_GENESIS_REGISTER_MAX_ATTEMPTS, backoff_ms,
            );
        }
        reg_status = crate::nabla::register_with_nabla_genesis(
            wallet, nabla, &config.nabla_tcp_addresses,
            &txid, &consumed_state_id, &produced_state_id, &accumulated_sigs,
            // THE REGISTER MUST DECLARE THIS CLAIM'S AMOUNT, not the airdrop's.
            // It hardcoded GENESIS_CLAIM_AMOUNT (1 AXC) — right for the only
            // kind that existed when it was written, wrong for both subsidy
            // kinds. Nabla routes the pool off this figure (§5.2.3a), so a
            // 500 AXC tier-3 claim declared as 1 AXC drew the AIRDROP while
            // Core minted the tier floor. Observed live 2026-09-03:
            // "[POOL-GRANT] AIRDROP granted ... 10000000000 atoms" on a tier-3
            // claim.
            //
            // `config.amount` is the right source and needs no Core change:
            // Core has ALREADY pinned it to the kind's floor by the time this
            // register runs (validation.rs pins tx.amount == GENESIS_CLAIM_AMOUNT
            // for genesis and == validator_stake_claim_amount() for the two
            // stake kinds), so the declared figure and the minted figure are the
            // same number by construction.
            config.amount, &response_receipt, &claim_leg,
        );
        match &reg_status {
            RegistrationStatus::Confirmed | RegistrationStatus::Skipped => break,
            // Pool-cap refusals are deterministic this cycle — no point
            // retrying locally. Break out and surface a precise error
            // with reset_tick so the UI can prompt "try again at T".
            RegistrationStatus::Pending(PendingReason::MeshCapReached { .. })
            | RegistrationStatus::Pending(PendingReason::AllPerNablaCapsHit { .. })
            | RegistrationStatus::Pending(PendingReason::PoolExhausted) => break,
            RegistrationStatus::Pending(PendingReason::NetworkTimeout) => continue,
            // Genesis registers keep needs_resync + Pending on a state-conflict
            // (not a fork-loser path), so this does not fire here — treat as
            // terminal (don't loop) if it ever does.
            RegistrationStatus::Refused(_) => break,
        }
    }

    // SEC-02 / scarred-genesis fix: persist the post-register FACT chain.
    // register_with_nabla_genesis → register_with_nabla_inner Step 5
    // (update_fact_chain_confirmation) attached the Nabla confirmation
    // (the pool-admission blessing) to the genesis send link IN MEMORY, but
    // the wallet.save() earlier in this fn ran BEFORE the register. Without
    // this re-save the blessing never reaches disk, so the redeem (a separate
    // op / reloaded wallet) reads the SCARRED on-disk send link — which Core
    // CL5's genesis-mint gate now rejects (GenesisNablaBlessingMissing).
    // Exact mirror of the normal send path (finalize_send_post_witness,
    // ~send.rs:1600): re-save only on Confirmed (the in-memory chain actually
    // changed); Pending/Skipped leave it untouched.
    if matches!(reg_status, RegistrationStatus::Confirmed) {
        wallet.save()?;
    }

    // YP §17.11.7 — recoverable cap-rejection paths persist the
    // witness round so `claim_genesis_full` can resume on retry
    // without re-running the witness round (validators already
    // advanced their per-wallet state on the original attempt;
    // their cheques are still valid). Saved entry is picked up by
    // `complete_registration` / the auto-sweep at the start of
    // every outbound op, and by `claim_genesis_full`'s entry-time
    // resume probe.
    //
    // PoolExhausted gets no pending entry — the pool can never
    // refill, so there's nothing to retry against. That case stays
    // genuinely terminal (see §17.11.7.2).
    if matches!(
        &reg_status,
        RegistrationStatus::Pending(PendingReason::MeshCapReached { .. })
        | RegistrationStatus::Pending(PendingReason::AllPerNablaCapsHit { .. })
        | RegistrationStatus::Pending(PendingReason::NetworkTimeout)
    ) {
        let mut sigs_buf = Vec::new();
        if ciborium::into_writer(
            &ciborium::Value::Array(accumulated_sigs.to_vec()),
            &mut sigs_buf,
        ).is_ok() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            wallet.add_pending_registration(
                axiom_sdk_core::wallet::PendingRegistration {
                    txid: txid.clone(),
                    old_state_id: consumed_state_id.clone(),
                    new_state_id: produced_state_id.clone(),
                    witness_sigs_cbor: sigs_buf,
                    // KI#185 — the retry must ship the SAME receipt the k sigs signed.
                    receipt_cbor: { let mut b = Vec::new();
                        ciborium::into_writer(&response_receipt, &mut b).ok().map(|_| b) },
                    // KI#185 follow-on — same source as the first-attempt register above:
                    // `config.amount`, which Core has already pinned to the kind's floor.
                    tx_amount: Some(config.amount),
                    is_genesis_claim: true,
                    created_at: now,
                    attempts: 1,
                    last_attempt_at: now,
                    preimage: claim_leg.clone(), // ForkSettlement wave 2a
                    declared: wallet.declared_anchor(), // KI#232 — the state this register declares
                },
            );
            let _ = wallet.save();
        }
    }

    // Map pool-cap pendings to specific SdkError codes BEFORE the
    // generic NetworkTimeout fallback. The wallet UI matches on
    // these codes to choose the right user-facing prompt.
    match &reg_status {
        RegistrationStatus::Pending(PendingReason::MeshCapReached { reset_tick }) => {
            return Err(SdkError::retry_after(
                ErrorCode::AirdropMeshCapReached,
                *reset_tick,
                format!(
                    "Genesis claim refused — mesh-wide cycle cap reached. \
                     Retry after tick {} (reset_tick). txid={}",
                    reset_tick, hex::encode(&txid),
                ),
            ));
        }
        RegistrationStatus::Pending(PendingReason::AllPerNablaCapsHit { reset_tick }) => {
            return Err(SdkError::retry_after(
                ErrorCode::AirdropPerNablaCapsExhausted,
                *reset_tick,
                format!(
                    "Genesis claim refused — every Nabla this SDK tried hit its \
                     per-Nabla cycle cap (most recent reset_tick={}). Retry once a \
                     Nabla rolls cycle. txid={}",
                    reset_tick, hex::encode(&txid),
                ),
            ));
        }
        RegistrationStatus::Pending(PendingReason::PoolExhausted) => {
            return Err(SdkError::fatal(
                ErrorCode::AirdropPoolExhausted,
                format!(
                    "Genesis claim refused — the Airdrop pool is fully drained. \
                     No future cycle will refill (no refill mechanism). txid={}",
                    hex::encode(&txid),
                ),
            ));
        }
        RegistrationStatus::Pending(PendingReason::NetworkTimeout) => {
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!(
                    "fund_genesis: validators committed (txid={}, state_id advanced), \
                     but Nabla register did not Confirm after {} attempts. A pending \
                     registration has been saved for this txid — once Nabla is \
                     reachable again, calling claim_genesis_full() will detect the \
                     pending entry, re-submit the cached witness round to Nabla via \
                     complete_registration(), and proceed to wait-for-cheques + \
                     redeem. No fresh witness round is needed; validators retain the \
                     committed state. YP §17.11.7.",
                    hex::encode(&txid),
                    FUND_GENESIS_REGISTER_MAX_ATTEMPTS,
                ),
            ));
        }
        _ => {} // Confirmed / Skipped — fall through to Ok
    }

    Ok(SendResult {
        txid: hex::encode(&txid),
        cheques_written: 0,
        new_balance: 0, // balance comes from redeem
        registration: match reg_status {
            RegistrationStatus::Confirmed => "confirmed".to_string(),
            RegistrationStatus::Pending(_) => "pending".to_string(),
            RegistrationStatus::Skipped => "skipped".to_string(),
            RegistrationStatus::Refused(_) => "refused".to_string(),
        },
    })
}

/// Outcome of `claim_genesis_full`: one-shot genesis-claim flow.
#[derive(Clone, Debug)]
pub struct ClaimGenesisResult {
    /// Genesis self-send txid (hex).
    pub txid: String,
    /// The k-signed genesis cheque now sitting in the wallet's PENDING
    /// store, ready to redeem. `id = "{txid}:{sender_wallet_id}"`.
    ///
    /// The SDK does **not** auto-redeem it. The claim leg leaves the
    /// genesis cheque pending exactly like any inbound payment, and the
    /// caller/app credits the balance with a normal `redeem()` call when
    /// it chooses to (2-step). Composing claim+redeem into a one-shot
    /// "claimed and funded" UX is an application-layer decision — the SDK
    /// stays a single-special-case-free atomic-transaction provider, and
    /// AxiomWallet demonstrates BOTH the 2-step and the auto-1-step flow.
    ///
    /// `None` only on the (Step-2-guarded) race where the bundle was
    /// redeemed/removed out from under the wait loop.
    pub pending_cheque_id: Option<String>,
    /// Whether the genesis send registered with Nabla cleanly
    /// (`"confirmed"`) or scarred (`"pending"`). The chain is healable
    /// either way; surface this so the UI can prompt for a heal if
    /// scarred.
    pub registration: String,
}

/// Genesis-claim REQUEST leg: `fund_genesis` (witness round + Nabla
/// register, resume-aware) → wait for the k validator cheques to arrive
/// in `inbox/new/` → `wallet.recv()` to extract them → return with the
/// k-signed genesis cheque sitting in the PENDING store.
///
/// **This does NOT redeem.** It leaves the genesis cheque pending exactly
/// like any inbound payment; the caller/app credits the balance with a
/// normal `redeem()` of the returned `pending_cheque_id`. De-orchestrating
/// the auto-redeem keeps the SDK free of a genesis special case — claim is
/// just send-then-(separately)-redeem, the same flow as everything else.
/// An app that wants the convenience auto-redeems on its own (AxiomWallet
/// demonstrates both the 2-step and the auto-1-step UX). See
/// `docs/AXIOM_DESIGN_SelfTransactions.md`.
///
/// The "wait for cheques" step is what makes the request leg awkward to do
/// from a raw UI button: Kiddo (the external SMTP/POP3 carrier) drops
/// cheque emails into `inbox/new/` after validators send them, but the
/// timing depends on Kiddo's poll interval. This function polls
/// `wallet.recv()` until a complete k-signed bundle materialises, then
/// hands back its id.
///
/// **No timeout** — like `send` and `redeem`, the wait for cheques is
/// unbounded so a slow network/carrier cannot turn into a (potentially
/// terminal, YP §17.11.7) claim failure. The loop instead honours
/// `wallet.send_cancel_requested()` on every poll, so the UI can cancel
/// it via `request_send_cancel()` (the same handle Send/Redeem use) and
/// the call returns `ErrorCode::SendCancelled`.
///
/// The pending cheque is identified by the genesis txid, never by arrival
/// timing. A cheque's id is `format!("{txid}:{sender_wallet_id}")`, so a
/// genesis cheque's id always starts with `"{genesis_txid}:"`. Matching on
/// that prefix is resume-safe: it identifies the genesis bundle whether the
/// cheque arrived during THIS call or was already received by an earlier
/// interrupted attempt. An inbound payment from any other sender carries a
/// different txid prefix, so it is naturally excluded and never confused
/// with the claim.
pub fn claim_genesis_full<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    fund_cfg: &FundConfig,
) -> SdkResult<ClaimGenesisResult> {
    use std::thread;
    use std::time::Duration;

    // Backfill validators + Nabla addresses from the runtime hint files,
    // exactly as fund_genesis / redeem do internally. The FFI hands us a
    // FundConfig with EMPTY nabla_tcp_addresses and relies on the SDK
    // filling them. fund_genesis (fresh-start path) and redeem (Step 3)
    // each backfill their own copy — but the RESUME path below passes
    // `fund_cfg.nabla_tcp_addresses` straight to complete_registration().
    // Without this backfill that list is empty → the Nabla register is
    // Skipped → the genesis send link never gets its Nabla confirmation and
    // the chain scars; Nabla's SMT never advances past the un-registered
    // send, so the Step-3 redeem register then mismatches and scars its
    // link too. That is the "additional wallet claims with 2 scarred
    // links" bug: any wallet whose first attempt saved a PendingRegistration
    // resumes here, and only a fresh wallet (no pending entry) ever hit the
    // self-backfilling fund_genesis path. Backfill once, up front, so every
    // sub-path — resume, fresh, and redeem — sees the real addresses.
    let fund_cfg = fill_fund_config_defaults(fund_cfg);
    let fund_cfg = &fund_cfg;

    // Drop any stale cancel request from a prior round before this claim
    // starts — only a cancel raised during THIS claim should count. The
    // fresh-start path clears it again inside the witness round (the
    // generic send loop at the `clear_send_cancel()` call), but the
    // resume path skips that, so clear here to cover both. Mirrors the
    // send/redeem entry pattern.
    wallet.clear_send_cancel();

    // ── Step 1: resume detection ────────────────────────────────
    // If a previous claim attempt by this wallet hit a recoverable
    // Nabla rejection (MeshCap / PerNablaCap / NetworkTimeout),
    // fund_genesis saved a `PendingRegistration { is_genesis_claim:
    // true }` carrying the witnessed sigs. Resume the claim from
    // the register step instead of re-running the witness round —
    // validators already advanced their per-wallet state on the
    // original attempt, so a fresh witness request would just hit
    // StateMismatch. The cached sigs go straight to Nabla via
    // complete_registration(). YP §17.11.7.
    let pending_genesis_txid_hex: Option<String> = wallet
        .pending_registrations()
        .iter()
        .find(|e| e.is_genesis_claim)
        .map(|e| hex::encode(&e.txid));

    let (txid, registration_str) = if let Some(txid_hex) = pending_genesis_txid_hex {
        // Resume path — re-submit the cached register to Nabla.
        set_claim_phase(claim_phase::REGISTERING);
        use crate::nabla::{PendingReason, RegistrationStatus};
        let status = crate::registration::complete_registration(
            wallet, nabla, &fund_cfg.nabla_tcp_addresses, &txid_hex,
        )?;
        match status {
            RegistrationStatus::Confirmed => {
                // Fall through to Step 2 — wait for cheques + redeem.
                // The cheques from the original witness round are
                // either already in maildir or still arriving via the
                // configured carrier.
                (txid_hex, "confirmed".to_string())
            }
            RegistrationStatus::Pending(PendingReason::MeshCapReached { reset_tick }) => {
                return Err(SdkError::retry_after(
                    ErrorCode::AirdropMeshCapReached,
                    reset_tick,
                    format!(
                        "Genesis claim still mesh-cap-limited on retry. \
                         Retry after tick {} (reset_tick). txid={}",
                        reset_tick, txid_hex,
                    ),
                ));
            }
            RegistrationStatus::Pending(PendingReason::AllPerNablaCapsHit { reset_tick }) => {
                return Err(SdkError::retry_after(
                    ErrorCode::AirdropPerNablaCapsExhausted,
                    reset_tick,
                    format!(
                        "Genesis claim still per-Nabla-cap-limited on retry \
                         (most recent reset_tick={}). txid={}",
                        reset_tick, txid_hex,
                    ),
                ));
            }
            RegistrationStatus::Pending(PendingReason::PoolExhausted) => {
                return Err(SdkError::fatal(
                    ErrorCode::AirdropPoolExhausted,
                    format!(
                        "Genesis claim refused on retry — the Airdrop pool \
                         is fully drained. No future cycle will refill. txid={}",
                        txid_hex,
                    ),
                ));
            }
            RegistrationStatus::Pending(PendingReason::NetworkTimeout) => {
                return Err(SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!(
                        "Genesis claim register retry failed (Nabla still \
                         unreachable). Pending registration remains saved \
                         — retry again once Nabla is reachable. txid={}",
                        txid_hex,
                    ),
                ));
            }
            RegistrationStatus::Skipped => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "complete_registration skipped (no Nabla TCP \
                         addresses configured). txid={}",
                        txid_hex,
                    ),
                ));
            }
            // A genesis resume keeps needs_resync + Pending on a state-conflict
            // (not a fork-loser path), so this does not fire here. Surface as a
            // fatal if it ever does.
            RegistrationStatus::Refused(reason) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "Genesis claim register hard-refused by Nabla \
                         ({reason}). txid={txid_hex}",
                    ),
                ));
            }
        }
    } else {
        // Fresh-start path — full witness round + Nabla register.
        // fund_genesis runs the k-witness round and registers the
        // txid with Nabla. After it returns, validators have already
        // emailed cheques to this wallet's tier address — those mails
        // are in flight through FATMAMA + Kiddo and will land in
        // inbox/new/ momentarily.
        let send_result = fund_genesis(wallet, nabla, fund_cfg)?;
        (send_result.txid.clone(), send_result.registration.clone())
    };

    // Identify this claim's cheque(s) by the genesis txid, NOT by which
    // cheques were already pending when the call started. A cheque's id is
    // `format!("{txid}:{sender_wallet_id}")`, so the genesis bundle's id
    // always starts with `"{txid}:"`. Both the cheque-wait gate (Step 2)
    // and the redeem loop (Step 3) key off this prefix. This is the
    // resume-safe fix for the "claim succeeds but balance stays 0" bug: an
    // earlier interrupted attempt could have already received the genesis
    // cheque into the pending store, so a start-of-claim "pre-existing"
    // snapshot wrongly classified it as an unrelated inbound payment and
    // skipped redeeming it. Matching by txid identity instead of arrival
    // timing redeems the genesis cheque whenever it landed, while still
    // excluding any real inbound payment (different txid prefix).
    let genesis_cheque_prefix = format!("{}:", txid);

    // ── Step 2: wait for the k validator cheques to arrive ──────
    // Validators write one cheque per witness. For genesis those
    // aggregate into a single bundle (same txid). Poll wallet.recv()
    // every 500 ms until at least one bundle is fully assembled
    // (`signature_count >= required_k`).
    //
    // Quorum gate, not `!pending.is_empty()`: the prior gate shipped
    // ANY pending bundle into Step 3, including a 1-of-k partial that
    // arrived first while the remaining cheques were still in transit.
    // On a localhost dev env all k cheques land inside the 500 ms poll
    // interval and the bug stayed latent; on a real-internet SMTP
    // carrier (or any flaky upstream), cheque arrival is spread across
    // seconds, the loop broke early on the first cheque, and Step 3's
    // redeem hit `ChequeNotReady — Need k cheques, have 1`.
    //
    // No timeout: like send/redeem this waits indefinitely so a slow
    // network/carrier never turns into a (potentially terminal, YP
    // §17.11.7) claim failure. The only exit other than "cheques
    // arrived" is a user cancel — checked every poll via
    // `send_cancel_requested()`, the same flag the witness round above
    // honours — which surfaces as `SendCancelled`.
    //
    // Claim stage 4/5 — waiting for the validator cheques to arrive.
    set_claim_phase(claim_phase::RECEIVING);

    // Poll the CALLER-CONFIGURED maildir — the one the FATMAMA route
    // actually delivers to. The old `{wallet.dir()}/maildir` derivation
    // silently ignored `fund_cfg.maildir_path`, so any harness routing a
    // shared/per-email maildir (the charge/unload + ark smokes: one email,
    // one route, two tier wallets) waited here FOREVER while the cheques
    // sat unread in the routed inbox — a no-timeout wait by design, so the
    // wrong path never surfaced as an error. Fall back to the wallet-own
    // maildir when the config leaves it empty (the FFI path).
    let maildir_path = if fund_cfg.maildir_path.is_empty() {
        format!("{}/maildir", wallet.dir())
    } else {
        fund_cfg.maildir_path.clone()
    };
    let pending_cheque_id: Option<String> = loop {
        if wallet.send_cancel_requested() {
            return Err(SdkError::fatal(
                ErrorCode::SendCancelled,
                format!(
                    "Genesis claim cancelled by user while waiting for validator \
                     cheques (txid {}). The genesis send is committed and registered; \
                     calling claim_genesis_full again resumes from the cheque-wait \
                     step without re-witnessing.",
                    txid,
                ),
            ));
        }
        let _ = wallet.recv(&maildir_path)?;
        let pending = wallet.list_cheques(
            axiom_sdk_core::types::ChequeStatus::Pending,
        )?;
        // Only THIS claim's genesis bundle counts toward the gate — matched
        // by the genesis txid prefix, never an inbound payment from another
        // sender (different txid) that may already be k-signed and would
        // otherwise break the wait before the genesis cheque even arrives.
        // A genesis cheque already redeemed by an earlier attempt is no
        // longer Pending, so it cannot wedge this gate.
        if let Some(c) = pending.iter().find(|c| {
            c.cheque_id.starts_with(&genesis_cheque_prefix)
                && c.signature_count >= c.required_k
        }) {
            break Some(c.cheque_id.clone());
        }
        thread::sleep(Duration::from_millis(500));
    };

    // ── Done: the genesis cheque is PENDING, ready to redeem ────
    // No auto-redeem. The k-signed genesis cheque is now in the wallet's
    // pending store exactly like any inbound payment; the caller credits
    // the balance with a normal `redeem(pending_cheque_id)` when it
    // chooses to. This keeps genesis claim free of an SDK special case —
    // it is send-then-(separately)-redeem like everything else. An app
    // that wants the one-shot convenience composes the redeem itself
    // (AxiomWallet demonstrates both). See the function doc +
    // `docs/AXIOM_DESIGN_SelfTransactions.md`.
    set_claim_phase(claim_phase::COMPLETE);

    Ok(ClaimGenesisResult {
        txid,
        pending_cheque_id,
        registration: registration_str,
    })
}

/// Configuration for the full fund flow (genesis + redeem + auth_hash).
#[derive(Clone)]
pub struct FundFullConfig {
    /// Wallet's email address.
    pub from_email: String,
    /// Maildir root path.
    pub maildir_path: String,
    /// Validator entries: (validator_id, UMP email, fee_rate_bps).
    /// `validator_id = blake3(sphincs_pk)`.
    pub validators: Vec<([u8; 32], String, u32)>,
    /// Amount to claim (default: 10B atoms = 1 AXC).
    pub amount: u64,
    /// Nabla node addresses for txid query.
    pub nabla_addresses: Vec<String>,
}

/// Full fund flow (dev mode): init_genesis_dev on all validators + set_auth_hash.
///
/// One function call: developer gets a funded wallet with balance > 0,
/// a valid state_id, and auth_hash set on all validators.
///
/// In production, wallets receive funds via someone else's `send()` →
/// receiver's `recv()` → receiver's `redeem()`. The `fund()` function
/// is a dev-mode shortcut that sets initial balance directly.
pub fn fund_full<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    _nabla: &crate::TcpNablaTransport,
    config: &FundFullConfig,
) -> SdkResult<axiom_sdk_core::types::RedeemResult> {
    use axiom_sdk_core::send::derive_owner_auth_hash;

    crate::runtime::ensure_setup()?;
    let config = fill_fund_full_config_defaults(config);
    let config = &config;

    let _sender_addr = wallet.address()?;
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);

    // ── Step 1: init_genesis_dev on all validators ────────────
    // Send to all validators (not just k=3) so the wallet is known everywhere.
    let mut state_id: Option<Vec<u8>> = None;

    for (vid, validator_email, _) in &config.validators {
        let genesis_payload = build_genesis_dev_payload(
            wallet.public_key(), config.amount,
        );

        let request_id = uuid::Uuid::new_v4().to_string();
        let email = build_email(
            &config.from_email, validator_email,
            "init_genesis_dev", &request_id, &genesis_payload,
        );
        write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;

        // Poll for response
        let response = poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, std::slice::from_ref(&request_id), 200, 30, None,
        )?;

        if let ciborium::Value::Map(pairs) = &response {
            let success = pairs.iter()
                .find(|(k, _)| k.as_text() == Some("success"))
                .and_then(|(_, v)| v.as_bool())
                .unwrap_or(false);

            if success && state_id.is_none() {
                state_id = pairs.iter()
                    .find(|(k, _)| k.as_text() == Some("state_id"))
                    .and_then(|(_, v)| cbor_to_bytes(v));
            }
        }
    }

    let sid = state_id.ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError, "No validator accepted genesis init",
    ))?;

    // ── Step 2: set_auth_hash on all validators ───────────────
    let auth_hash = derive_owner_auth_hash(wallet.private_key())?;

    for (vid, validator_email, _) in &config.validators {
        let auth_payload = build_auth_hash_payload(
            wallet.public_key(), &auth_hash,
        );

        let request_id = uuid::Uuid::new_v4().to_string();
        let email = build_email(
            &config.from_email, validator_email,
            "set_auth_hash", &request_id, &auth_payload,
        );
        write_outbox_eml_for(wallet.storage_ref(), wallet.dir(), vid, &crate::runtime::validator_carriers(vid), &email)?;

        // Poll for response (don't fail on individual validator errors)
        let _ = poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, std::slice::from_ref(&request_id), 200, 15, None,
        );
    }

    // ── Step 3: Update wallet state ───────────────────────────
    wallet.set_state_id(sid.clone());
    wallet.set_balance(config.amount);
    wallet.set_wallet_seq(0); // genesis is seq=0
    wallet.save()?;

    Ok(axiom_sdk_core::types::RedeemResult {
        txid: hex::encode(&sid),
        new_balance: config.amount,
        registration: "skipped".to_string(), // init_genesis_dev doesn't register
        fact_state: axiom_sdk_core::types::FactState::Confirmed,
        // Dev genesis: no cheque, no txid attestation fetched.
        origin_settlement: axiom_sdk_core::types::OriginSettlement::NotQueried,
        provenance: None,
    })
}

fn build_genesis_dev_payload(public_key: &[u8], balance: u64) -> Vec<u8> {
    use ciborium::Value;
    // Dev-only init_genesis_dev payload — 2-field ad-hoc Map, no typed
    // struct in axiom_core_logic::types (ANTIE handles this dev-bypass
    // shape directly). NOT a typed wire payload; if/when init_genesis_dev
    // gets typed, replace with a proper struct + ump.rs helper.
    // drift-check-ok: dev-only ad-hoc payload, no typed equivalent
    let payload = Value::Map(vec![
        (Value::Text("public_key".into()), Value::Bytes(public_key.to_vec())),
        (Value::Text("balance".into()), Value::Integer(balance.into())),
    ]);
    let mut buf = Vec::new();
    ciborium::into_writer(&payload, &mut buf).expect("CBOR encode genesis");
    buf
}

fn build_auth_hash_payload(public_key: &[u8], auth_hash: &[u8]) -> Vec<u8> {
    use ciborium::Value;
    // Dev-only auth_hash setup payload — 2-field ad-hoc Map, no
    // typed-struct equivalent. ANTIE handles this setup-call shape
    // directly; not a witness/redeem wire path.
    // drift-check-ok: dev-only ad-hoc payload, no typed equivalent
    let payload = Value::Map(vec![
        (Value::Text("public_key".into()), Value::Bytes(public_key.to_vec())),
        (Value::Text("auth_hash".into()), Value::Bytes(auth_hash.to_vec())),
    ]);
    let mut buf = Vec::new();
    ciborium::into_writer(&payload, &mut buf).expect("CBOR encode auth_hash");
    buf
}

/// Build a heal TX (self-send with is_heal=true). Legacy path —
/// wraps `axiom_core_logic::types::Transaction::to_canonical_cbor_value`.
/// Build the typed heal Transaction. Callers that need the CBOR
/// shape (witness payload builder, outbox writer) just call
/// `.to_canonical_cbor_value()` on the returned value; the TCP CLARA
/// register path serialises it directly. One builder, no shadow copy
/// for the wire serialiser to drift away from.
pub(crate) fn build_heal_transaction(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, amount: u64, nonce: u64, epoch: u64,
    client_sig: &[u8],
    // YPX-020: the same witnessed self-send shape serves both heal
    // (TxKind::Heal, reference="heal") and HAL dead-overlap re-anchor
    // (TxKind::HalReanchor, reference="hal-reanchor"). `reference` is
    // bound into the client signing message, so the caller MUST sign
    // over the same value it passes here.
    kind: axiom_core_logic::types::TxKind,
    reference: &str,
) -> axiom_core_logic::types::Transaction {
    use axiom_core_logic::types::Transaction;

    let consumed_state_arr: [u8; 32] = consumed_state_id
        .try_into()
        .expect("consumed_state_id must be exactly 32 bytes");

    // Wire-label proof_type from the receiver-tier. Heal is a self-send, so
    // the receiver IS the sender; the tier is encoded in the wallet_id per
    // YPX-007. Validators read this as the request mode for arrival
    // counters (witness_dmap_count / witness_zkvm_count). Default to DMAP
    // for unknown/legacy wallet_id shapes — DMAP is the safe baseline.
    let proof_type = axiom_sdk_core::wallet_id_decode_tier(sender_wallet_id)
        .map(|(_, pt, _)| pt)
        .unwrap_or(axiom_sdk_core::PROOF_TYPE_DMAP);

    Transaction {
        consumed_state_id: consumed_state_arr,
        client_pk: client_pk.to_vec(),
        sender_wallet_id: sender_wallet_id.to_string(),
        wallet_seq,
        receiver_wallet_id: sender_wallet_id.to_string(), // self-send
        receiver_address: None,
        amount,
        reference: reference.to_string(),
        nonce,
        epoch,
        client_sig: client_sig.to_vec(),
        scar_passcode: None,
        burn_target_tx_id: None,
        recall_target_tx_id: None,
        oracle_claim: None,
        required_k: 0,
        proof_type,
        core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
        // SDK's local core_id (BLAKE3 of the loaded ELF). Validators
        // fast-reject on mismatch in CL2 Step −1.5, before any DMAP
        // verify work — closes the "Core upgraded but old wallet state
        // is stale" trap.
        core_id: crate::runtime::local_core_id_or_zero(),
        kind,
    }
}

// (was: `build_tx_cbor_heal` — thin CBOR wrapper around
// `build_heal_transaction`. Removed after the heal flow inlined the
// `.to_canonical_cbor_value()` call to keep one builder per shape.)

/// Returned by [`check_zkp_tier_overlap`] when a send to a ZKP-tier
/// receiver would be forced through validators that have no verified ZKP
/// qualification record (YPX-007 §9.5). See YPX-007 §10 for the design and §10.3 for the
/// suggested UI copy. The host application is the sole authority on
/// whether to proceed — the SDK never auto-decides.
#[derive(Debug, Clone)]
pub struct TierWarning {
    /// The receiver address that triggered the warning. Echoed for UI
    /// labelling.
    pub receiver_address: String,
    /// `"zkvm"` — at present the only proof type that triggers a
    /// warning. Kept as a String so future tiers (e.g. an Ark variant)
    /// can reuse the same struct without an enum migration.
    pub required_proof: String,
    /// How many of the prior TX's witness validators have a VERIFIED ZKP
    /// qualification record (YPX-007 §9.5). When < `required_overlap`, the
    /// force-through case applies — some of the witness round's signers have
    /// no record: each still SERVES the ZKP request (never a refusal, §9.6),
    /// slowly on CPU, or fails it hard if it has no prover at all. YPX-007 §10.4.
    pub zkp_capable_in_prev: usize,
    /// `sabr_overlap(prev_k)` — the protocol's required overlap from
    /// the prior witness set.
    pub required_overlap: usize,
    /// Size of the prior witness set (`prev_receipts.first().
    /// witness_sigs.len()`).
    pub prev_k: usize,
}

/// Pre-flight: should the host show the YPX-007 §10.3 warning before
/// invoking `send()`?
///
/// Returns:
/// - `None` for any send that doesn't trigger the warning (non-ZKP
///   receiver tier, or genesis wallet with no `last_receipt`, or
///   prior overlap pool with enough ZKP-capable validators).
/// - `Some(TierWarning)` when the receiver tier requires ZKP AND the
///   prior overlap pool has fewer than `sabr_overlap(prev_k)`
///   ZKP-capable validators. The host should surface the warning and
///   only invoke the actual `send()` after explicit user consent.
///
/// Does no network I/O and does not mutate wallet state.
pub fn check_zkp_tier_overlap<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    receiver_id: &str,
) -> Option<TierWarning> {
    // Receiver tier must require ZKP, else no warning.
    let requires_zkp = axiom_sdk_core::wallet_id_decode_tier(receiver_id)
        .map(|(_, proof_type, _)| proof_type == axiom_sdk_core::PROOF_TYPE_ZKP)
        .unwrap_or(false);
    if !requires_zkp {
        return None;
    }

    // Genesis wallet (no prior receipt) → no overlap requirement,
    // the §8.6 bootstrap branch covers selection without overlap.
    let prev_ids = wallet.extract_last_validator_ids();
    if prev_ids.is_empty() {
        return None;
    }

    // Runtime must be initialised — without it we can't look up
    // proof_cap. Best-effort: if runtime isn't up, skip the warning
    // (the send itself will error if setup() wasn't called).
    if !crate::runtime::is_initialized() {
        return None;
    }
    let rt = crate::runtime::runtime();
    let zkp_capable = prev_ids.iter()
        .filter(|id| rt.preferred_proof_cap(id) == axiom_sdk_core::ProofCap::Zkvm)
        .count();
    let prev_k = prev_ids.len();
    // sabr_overlap(prev_k) is the protocol's required overlap from
    // the previous TX's witness set.
    let required = axiom_core_logic::wallet_id::sabr_overlap(prev_k as u8) as usize;

    if zkp_capable < required {
        Some(TierWarning {
            receiver_address: receiver_id.to_string(),
            required_proof: "zkvm".to_string(),
            zkp_capable_in_prev: zkp_capable,
            required_overlap: required,
            prev_k,
        })
    } else {
        None
    }
}

/// Build witness payload for heal TX.
pub(crate) fn build_witness_payload_for_heal(
    tx: &ciborium::Value,
    accumulated_sigs: &[ciborium::Value],
    declared_balance: u64,
    declared_hibernation_until: u64,
    // §5.2.2c — the stake lock travels WITH the hibernation deadline: the §15
    // anchor re-derives `compute_state_hash` over both, so one without the
    // other matches no k-signed receipt.
    declared_wall_clock_lock: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    offered_fee: u64,
    fact_chain: Option<&[u8]>,
    clara_attestation: Option<&[u8]>,
    prev_receipts: &[ciborium::Value],
    cl1_execution_proof: Option<&[u8]>,
    recall_attestation: Option<axiom_core_logic::types::RecallAttestation>,
    fob_claim_attestation: Option<axiom_core_logic::types::FobClaimAttestation>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    // YP §26.17.6.5 B4 — the wallet's certificates for `fact_chain`'s witnesses.
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> Vec<u8> {
    // Typed-UMP wire build — mirrors `build_witness_payload_cbor_v3`.
    // Heal payloads ride the same `WitnessRequest` wire as plain send,
    // so the same typed-struct-direct pattern applies. No Map, no
    // drift-guard round-trip — typed struct → ciborium::into_writer.
    let transaction = value_to_typed::<axiom_core_logic::types::Transaction>(tx, "Transaction")
        .expect("heal builder: tx Value did not decode into typed Transaction");

    let overlapped_signatures: Vec<axiom_core_logic::types::WitnessSig> = accumulated_sigs
        .iter()
        .filter_map(|v| value_to_typed::<axiom_core_logic::types::WitnessSig>(v, "WitnessSig").ok())
        .collect();

    let prev_receipts_typed: Vec<axiom_core_logic::types::Receipt> = prev_receipts
        .iter()
        .filter_map(|v| value_to_typed::<axiom_core_logic::types::Receipt>(v, "Receipt").ok())
        .collect();

    let sender_fact_chain: Option<axiom_core_logic::types::FactChain> = fact_chain
        .and_then(|b| ciborium::from_reader(b).ok());

    // KI#256 (FIXED 2026-10-02) — the wallet's stored attestation (typed CBOR,
    // `encode_stored_clara_attestation`) rides ONLY a tx that consumes its
    // `healed_to_state_id`; see `clara_attestation_for_tx` for why.
    let clara_attestation_typed: Option<axiom_core_logic::types::ClaraAttestation> =
        clara_attestation_for_tx(clara_attestation, &transaction);

    let validator_hints: Vec<axiom_core_logic::types::ValidatorHint> = relay_validator_hints_cbor()
        .iter()
        .filter_map(|v| value_to_typed::<axiom_core_logic::types::ValidatorHint>(v, "ValidatorHint").ok())
        .collect();

    // Canonical typed-UMP construction — single site in sdk-core::ump.
    let request = axiom_sdk_core::ump::build_witness_request(
        transaction,
        overlapped_signatures,
        prev_receipts_typed,
        declared_balance,
        declared_hibernation_until,
        declared_wall_clock_lock,
        declared_emission_claimed_epoch,
        declared_stake_floor_until, // §6b.13
        declared_wallet_format, // §6b.13
        offered_fee,
        validator_hints,
        sender_fact_chain,
        cl1_execution_proof.map(|p| p.to_vec()).unwrap_or_default(),
        None,                  // nabla_hint — heal doesn't relay sticky-nabla
        clara_attestation_typed,
        oods_attestation,      // YPX-022 Q2: recovery re-anchors now carry a fresh Nabla
                               // OODS reading — Core CL3 requires healthy for a recovery.
        // YPX-022 RECALL: the Nabla-stamped attestation so Core CL2 verifies
        // the reclaim (txid bind + amount pin). None for heal / HAL.
        recall_attestation,
        fob_claim_attestation,
        None, // claimant_vbc — §5.2.2b applies to the two subsidy claim kinds only
        None, // vbc_request — the heal-payload builder never requests a cert,
        fact_certificates,
    );

    let mut canonical = Vec::new();
    ciborium::into_writer(&request, &mut canonical).expect("CBOR encode typed heal WitnessRequest");
    canonical
}

// (run_cl1_subprocess — removed 2026-05-21. Dead since the axiom-cl1
// binary path was dropped; CL1 now runs in-process via the embedded
// AvmInterpreter — see `runtime::warm_jit` and `cl1::run_cl1` for the
// live path.)

/// The ONE writer of a wallet-stored CLARA attestation: CBOR of the typed
/// `ClaraAttestation` (YPX-018 §2.2) — the `attestation` field of Nabla's
/// `RegisterClaraResponse`, never the response body around it.
///
/// KI#256 (FIXED 2026-10-02): `heal.rs::register_clara` stored the WHOLE
/// response body (`status`, `attestation`, `confirmation_*`, …), which this
/// module's reader cannot decode, so the attestation never reached a witness
/// request and Core's CL2 CLARA gate never ran for an SDK wallet.
pub(crate) fn encode_stored_clara_attestation(
    att: &axiom_core_logic::types::ClaraAttestation,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(att, &mut bytes)
        .expect("CBOR encode of a typed ClaraAttestation into a Vec cannot fail");
    bytes
}

/// The ONE reader of a wallet-stored / config-supplied CLARA attestation:
/// CBOR of `ClaraAttestation` (written by `encode_stored_clara_attestation`).
/// A byte string that is not one reads as `None` — including the pre-KI#256
/// response-wrapper bytes a wallet may still hold (they lack `wallet_pk` & co.,
/// so the typed decode fails; no migration shim — "no backward compat", and the
/// trustmesh wallet set is wipe-era).
pub(crate) fn decode_stored_clara_attestation(
    bytes: &[u8],
) -> Option<axiom_core_logic::types::ClaraAttestation> {
    ciborium::from_reader(bytes).ok()
}

/// KI#256 — WHEN a stored CLARA attestation rides a witness request
/// (YPX-018 §2.1 step 6 "the next outgoing TX"): exactly when this
/// transaction consumes the attested healed state (`consumed_state_id ==
/// healed_to_state_id`) of the same wallet (`client_pk == wallet_pk`).
///
/// Why this and nothing looser (Core CL2, `modes.rs` CLARA eligibility): Core
/// sees `state_id` = the validator's stored state when it is an overlapped
/// witness, else the tx's `consumed_state_id`, and REJECTS
/// (`E_CLARA_STATE_NOT_GARBAGE`) unless that is `healed_to` (KI#260 — the only
/// rule; nothing is rewritten). Once the wallet has moved past `healed_to` (its
/// first send or a redeem after the heal), a fresh validator sees the NEW
/// consumed state and would refuse the honest send.
pub(crate) fn clara_attestation_for_tx(
    stored: Option<&[u8]>,
    tx: &axiom_core_logic::types::Transaction,
) -> Option<axiom_core_logic::types::ClaraAttestation> {
    stored
        .and_then(decode_stored_clara_attestation)
        .filter(|att| {
            att.healed_to_state_id == tx.consumed_state_id
                && att.wallet_pk.as_slice() == tx.client_pk.as_slice()
        })
}

// (cbor_value_to_json — DELETED 2026-10-02, KI#242. It converted the canonical
// tx `Value` to JSON for CL1, DROPPING any map entry with a non-text key and any
// element that failed to convert (`filter_map(.ok())`) — a silent-loss codec in
// the CL1 input. CL1 now takes the typed `Transaction` the round signs.)

// ── Receipt serialization ──────────────────────────────────────

/// Build a receipt as a CBOR value and serialize to bytes.
///
/// Stores byte arrays as CBOR `Bytes` (major type 2) — not integer arrays.
/// This is critical: validators expect `prev_receipts` entries to contain
/// CBOR byte strings, and JSON round-tripping loses that type information.
///
/// Currently the only caller is the round-trip test below — the live
/// receipt-build path moved to `axiom_core_logic::receipt::build_*_receipt`
/// (canonicalised between Lambda and SDK to close the receipt-commitment
/// drift class). Kept here as a regression anchor; remove with the test.
#[allow(dead_code)]
pub(crate) fn build_receipt_cbor(
    witness_sigs: &[ciborium::Value],
    produced_state_id: &[u8],
    wallet_seq: u64,
    epoch: u64,
    txid: &[u8],
    commitment_hash: &[u8],
    required_k: u8,
    state_hash: &[u8],
    receipt_commitment: &[u8],
) -> Vec<u8> {
    use ciborium::Value;

    // Dead-code regression-anchor test helper — #[allow(dead_code)]
    // above; only used by the byte-type round-trip test below. Real
    // receipt-build path moved to
    // `axiom_core_logic::receipt::build_*_receipt` (CLAUDE.md §12 #5).
    // Kept for the test; remove with the test when convenient.
    // drift-check-ok: dead-code test helper, replaced by core/logic builder
    let receipt = Value::Map(vec![
        (Value::Text("witness_sigs".into()), Value::Array(witness_sigs.to_vec())),
        (Value::Text("produced_state_id".into()), Value::Bytes(produced_state_id.to_vec())),
        (Value::Text("new_wallet_seq".into()), Value::Integer(wallet_seq.into())),
        (Value::Text("epoch".into()), Value::Integer(epoch.into())),
        (Value::Text("txid".into()), Value::Bytes(txid.to_vec())),
        (Value::Text("commitment_hash".into()), Value::Bytes(commitment_hash.to_vec())),
        (Value::Text("state_hash".into()), Value::Bytes(state_hash.to_vec())),
        // receipt_commitment: BLAKE3 over the six receipt fields. Each
        // witness signs it via WitnessSig.receipt_commitment_sig. Must
        // reach Core CL2 non-zero or the receipt is rejected as
        // malformed once the validation.rs skip-when-zero shim is
        // removed (Diff 6 in this series).
        (Value::Text("receipt_commitment".into()), Value::Bytes(receipt_commitment.to_vec())),
        // fact_proof: Option<FactProof> in core_logic::types::Receipt has
        // NO #[serde(default)]. ANTIE's per-element filter_map at
        // gateway.rs:964-975 silently drops Receipt elements whose serde
        // parse fails — leaves prev_receipts empty → CL2_PREFILTER
        // rejects with E_MISSING_PREV_RECEIPTS. Emit Null explicitly so
        // the field is present (Option<T> deserializes Null → None).
        (Value::Text("fact_proof".into()), Value::Null),
        (Value::Text("required_k".into()), Value::Integer((required_k as u64).into())),
    ]);

    let mut buf = Vec::new();
    ciborium::into_writer(&receipt, &mut buf).expect("CBOR encode receipt");
    buf
}

/// Parse receipt bytes → CBOR value. CBOR-only; receipts are always
/// stored as CBOR (bf33b07 / rule #13). Decode failure returns None
/// rather than silently falling back to JSON, which previously hid
/// byte-string corruption when integer-array-encoded receipts crossed
/// version boundaries.
pub(crate) fn receipt_bytes_to_cbor_value(data: &[u8]) -> Option<ciborium::Value> {
    ciborium::from_reader::<ciborium::Value, _>(data).ok()
}

// ── Internal helpers ────────────────────────────────────────────

/// Build the SDK ↔ validator wire CBOR for a send TX (legacy path
/// — wraps `axiom_core_logic::types::Transaction::to_canonical_cbor_value`).
///
/// This variant supports YP §16.14.11 `receiver_address` override
/// (cheque delivery to an email distinct from `receiver_wallet_id`'s
/// email). The Machine builder in `axiom_sdk_core::machines::send`
/// hardcodes `None` for this field; promoting parity is tracked.
fn build_tx_cbor(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, receiver_wallet_id: &str,
    amount: u64, reference: &str, nonce: u64, epoch: u64,
    client_sig: &[u8],
    receiver_address: Option<&str>,
    kind: axiom_core_logic::types::TxKind,
) -> ciborium::Value {
    build_tx(
        consumed_state_id, client_pk, wallet_seq, sender_wallet_id,
        receiver_wallet_id, amount, reference, nonce, epoch,
        client_sig, receiver_address,
        None, // scar_passcode: genesis/heal callers never gate (self-sends)
        kind,
    )
    .to_canonical_cbor_value()
}

/// Retain a transaction that RECALL may later need to name, as serde-CBOR.
///
/// YPX-022 `recall(failed_send_tx)` takes the failed transaction's bytes, and
/// the wallet is the only thing that still has them after the round — so every
/// path that can produce a RECALLABLE transaction must call this. One function,
/// one format, called from each site where the typed `Transaction` exists
/// (RULE 1: a second copy of this is a bug with a delay fuse).
///
/// ⚠ WHY THIS IS A FUNCTION AND NOT THREE INLINE BLOCKS (2026-09-17, the owner's
/// ruling "recall should work for self-transaction"). The cache was added on
/// 2026-07-04 for exactly one job — *"the `--recall-race-rate` soak needs the
/// serde-CBOR of the sender's own failed sub-quorum send"* — so it lived inline
/// in `send_imperative` and nothing else set it. That was invisible for ten
/// weeks because the only consumer was a soak flag that was itself DEAD for
/// three of them (KI#194).
///
/// The gap it left: a SELF-TRANSACTION (genesis/pool/stake claim, heal, HAL
/// re-anchor) is precisely what writes TWO FACT links under one txid
/// (YPX-001 §1.2.1), which is the only input on which KI#189's
/// `unresolved_target_index` differs from a plain first-match — and NONE of
/// those paths retained their transaction, so that case could not be recalled
/// at all, let alone tested. Measured: `tests/recall_gate.py --ki189` built the
/// two-link pair live and then had nothing to hand `recall()`.
pub(crate) fn retain_recallable_tx<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    tx: &axiom_core_logic::types::Transaction,
) {
    let mut tx_cbor = Vec::new();
    if ciborium::into_writer(tx, &mut tx_cbor).is_ok() {
        wallet.set_last_send_tx_cbor(Some(tx_cbor));
    }
}

/// Build the typed `Transaction` (pre-canonical-CBOR). Single source for both
/// the wire value (`build_tx_cbor`) and the Send Proof capture, so the two can
/// never drift.
fn build_tx(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, receiver_wallet_id: &str,
    amount: u64, reference: &str, nonce: u64, epoch: u64,
    client_sig: &[u8],
    receiver_address: Option<&str>,
    scar_passcode: Option<u32>,
    // The kind is a PARAMETER, never stamped onto the encoded map afterwards.
    // `to_canonical_cbor_value` derives every discriminant bool from this field,
    // so stamping the map after the fact cannot work for any kind the encoder
    // already emits: it leaves the encoder's `false` in place and APPENDS a
    // duplicate key, which `deny_unknown_fields` then rejects — killing the
    // whole typed decode, not just that kind.
    kind: axiom_core_logic::types::TxKind,
) -> axiom_core_logic::types::Transaction {
    use axiom_core_logic::types::Transaction;

    let consumed_state_arr: [u8; 32] = consumed_state_id
        .try_into()
        .expect("consumed_state_id must be exactly 32 bytes");

    // Wire-label proof_type from the receiver wallet_id's tier (YPX-007).
    // Validators read this as the request mode for arrival counters
    // (witness_dmap_count / witness_zkvm_count). Default to DMAP for
    // unknown/legacy wallet_id shapes — DMAP is the safe baseline.
    let proof_type = axiom_sdk_core::wallet_id_decode_tier(receiver_wallet_id)
        .map(|(_, pt, _)| pt)
        .unwrap_or(axiom_sdk_core::PROOF_TYPE_DMAP);

    Transaction {
        consumed_state_id: consumed_state_arr,
        client_pk: client_pk.to_vec(),
        sender_wallet_id: sender_wallet_id.to_string(),
        wallet_seq,
        receiver_wallet_id: receiver_wallet_id.to_string(),
        receiver_address: receiver_address
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        amount,
        reference: reference.to_string(),
        nonce,
        epoch,
        client_sig: client_sig.to_vec(),
        scar_passcode,
        burn_target_tx_id: None,
        recall_target_tx_id: None,
        oracle_claim: None,
        required_k: 0,
        proof_type,
        core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
        core_id: crate::runtime::local_core_id_or_zero(),
        kind,
    }
}

// ── Validator-hint relay (YP §27) ──────────────────────────────────
//
// A wallet is a hint *courier*: every witness request carries up to 3
// validator hints. The receiving validator's Lambda UPSERTs them into
// its peer table (`consensus.rs::process_incoming_hints`), so
// multi-carrier reachability spreads across the mesh on ordinary
// witness traffic — no dedicated gossip channel. The wallet only
// *consumed* hints (from witness / VSP responses) before this;
// emitting them on requests closes the propagation loop.

/// Max hints carried per witness request (YP §27: "1-3").
const MAX_RELAY_HINTS: usize = 3;


/// Randomly truncate `v` to at most `n` entries. Random (not
/// first-`n`) so that across many witness rounds a wallet relays its
/// whole known hint set — a deterministic slice would propagate only
/// the same few validator_ids forever.
fn sample_n<T>(v: &mut Vec<T>, n: usize) {
    if v.len() <= n {
        return;
    }
    // Partial random shuffle: shuffle the first `n` slots, drop the rest.
    // Draw each swap index straight from the OS RNG (no hand-rolled PRNG) so
    // there's no shuffle-PRNG pattern for the layer-boundary check to flag and
    // no need for a special-case exemption.
    for i in 0..n {
        let mut b = [0u8; 8];
        let _ = getrandom::getrandom(&mut b);
        let j = i + (u64::from_le_bytes(b) as usize) % (v.len() - i);
        v.swap(i, j);
    }
    v.truncate(n);
}

/// Build the `validator_hints` array for an outbound witness payload.
///
/// Sourced from the runtime `ValidatorHintsCache` — hints the wallet
/// has observed in prior witness / VSP responses (and persisted to
/// `validator_hints.vsp` across runs). Up to `MAX_RELAY_HINTS` are
/// sampled at random so a wallet eventually relays its whole known
/// set rather than the same few each round.
///
/// Returns empty when the cache is cold (a brand-new wallet's
/// first-ever send, before any response has seeded the cache); the
/// caller then omits the `validator_hints` key. The seed
/// `validators.list` is deliberately NOT used as a fallback — its
/// rows carry no `validator_id` (only name / ed25519_pk / carriers),
/// and a fabricated id would UPSERT a junk-keyed row into every
/// receiving validator's hint table.
///
/// Wallets are couriers, never validators, so there is no "self"
/// hint to exclude.
fn relay_validator_hints_cbor() -> Vec<ciborium::Value> {
    // KI#173 — the cached hint IS Core's `ValidatorHint`; it relays as serde CBOR of that type
    // (no hand encoder). Validators decode it with the same derive.
    let mut hints: Vec<ValidatorHint> = crate::runtime::validator_hints_snapshot()
        .into_iter()
        .map(|c| c.hint)
        .collect();
    sample_n(&mut hints, MAX_RELAY_HINTS);
    hints.iter().filter_map(|h| ciborium::Value::serialized(h).ok()).collect()
}

/// Harvest a `TxKind::VbcRequest` round's product from one witness response.
///
/// ⚠ A certificate signature is NOT a cheque. It is deliberately collected
/// here — into a caller-owned sink — and never written to the cheque store:
/// it carries no value, and a holder that filed it as a pending cheque would
/// display a certificate as money and could try to redeem it
/// (`AXIOM_DESIGN_ValidatorJoin.md` §5.2.2d).
///
/// A decode failure is logged and skipped rather than failing the round: the
/// certificate needs THREE issuers (`VBC_REQUIRED_ISSUERS`, an exact count),
/// so one unreadable reply simply does not count toward them. The shortfall
/// surfaces at assembly, where it can be reported precisely.
fn collect_vbc_signature(
    sink: &mut Option<&mut Vec<axiom_core_logic::types::VbcIssuerSignature>>,
    resp_map: &HashMap<String, ciborium::Value>,
) {
    let Some(sink) = sink.as_mut() else { return };
    let Some(v) = resp_map.get("vbc_signature") else { return };
    if v.is_null() { return }
    match v.deserialized::<axiom_core_logic::types::VbcIssuerSignature>() {
        Ok(sig) => sink.push(sig),
        Err(e) => eprintln!(
            "[vbc-request] issuer signature decode failed — this issuer will \
             NOT count toward the required three: {e}",
        ),
    }
}

fn build_witness_payload_cbor_v3(
    tx: &ciborium::Value,
    accumulated_sigs: &[ciborium::Value],
    prev_receipts: &[ciborium::Value],
    declared_balance: u64,
    declared_hibernation_until: u64,
    // §5.2.2c — see `build_witness_payload_for_heal`: the anchor binds the pair.
    declared_wall_clock_lock: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    offered_fee: u64,
    fact_chain_cbor: Option<&[u8]>,
    nabla_hint_cbor: Option<&[u8]>,
    clara_attestation_cbor: Option<&[u8]>,
    cl1_execution_proof: Option<&[u8]>,
    // YPX-021 §8.2 — the Nabla OODS reading fetched once per send; every
    // hop's request carries the SAME reading so all k validators derive
    // the same flag into receipt_commitment.
    oods_attestation: Option<&axiom_core_logic::types::NablaOodsAttestation>,
    // YPX-001 §1.5.1 — consent voucher from the passcode-verifying hop
    // (scar-consent retry rounds, hop 2+). None everywhere else.
    scar_consent_voucher: Option<&axiom_core_logic::types::ScarConsentVoucher>,
    // §5.2.2d — the candidate's UNSIGNED certificate. `Some` ONLY on a
    // validator's certificate request; `None` on every user-facing send.
    vbc_request: Option<&axiom_core_logic::types::VBCProofBundle>,
    // §4.2a — the emission attestation (CL2 pins amount / claimant / pool / epoch).
    fob_claim_attestation: Option<&axiom_core_logic::types::FobClaimAttestation>,
    // §5.2.2b — the claimant's PROVISIONAL certificate, REQUIRED by Core on
    // the two subsidy claim kinds. Distinct from `vbc_request`: this one is
    // PRESENTED as admission, that one is REQUESTED and not yet valid.
    claimant_vbc: Option<&axiom_core_logic::types::VBCProofBundle>,
    // YP §26.17.6.5 B4 — the wallet's certificates for `fact_chain_cbor`'s witnesses.
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> Result<Vec<u8>, SdkError> {
    // Typed-UMP wire build. Mirrors `sdk-core::ump::build_genesis_witness_request`
    // for the imperative send path: construct the typed
    // `axiom_core_logic::types::WitnessRequest` directly, then serialise
    // once. No Map intermediate, no round-trip-as-drift-guard, no
    // `decode_witness_request_from_cbor` post-pass — the typed struct IS
    // the schema, and a wrong field type is a compile error.
    //
    // Value-shaped args (`tx`, `accumulated_sigs`, `prev_receipts`,
    // `fact_chain_cbor`) are deserialised through their typed equivalents
    // here at the function boundary. Each conversion is a fail-loud point
    // per CLAUDE.md §13 — silent drop of a wallet's stored chain (the
    // 2026-04 build_witness_payload bug) and silent hex-text-for-bytes
    // (the 2026-06-09 heal-burn bug) are now structurally impossible.

    // Transaction: round-trip Value → bytes → typed Transaction, through the
    // same `value_to_typed` boundary as every other field here. The tx Value
    // came from `Transaction::to_canonical_cbor_value()`, which carries `kind`
    // whole — there is nothing to strip and nothing to reconstruct.
    let transaction = value_to_typed::<axiom_core_logic::types::Transaction>(tx, "Transaction")?;

    // Overlapped signatures: typed `WitnessSig` each.
    let overlapped_signatures: Vec<axiom_core_logic::types::WitnessSig> = accumulated_sigs
        .iter()
        .map(|v| value_to_typed::<axiom_core_logic::types::WitnessSig>(v, "WitnessSig"))
        .collect::<Result<_, _>>()?;

    // Prev receipts: typed `Receipt` each.
    let prev_receipts_typed: Vec<axiom_core_logic::types::Receipt> = prev_receipts
        .iter()
        .map(|v| value_to_typed::<axiom_core_logic::types::Receipt>(v, "Receipt"))
        .collect::<Result<_, _>>()?;

    // sender_fact_chain — fail loudly on decode error (rule #13).
    // The bytes are the CBOR-encoded FactChain (as Lambda returns it and
    // wallet.set_fact_chain stores it). Pre-typed-UMP code here used
    // `json_bytes_to_cbor_value` which silently dropped the field when
    // bytes weren't JSON — so wallet.fact_chain() (CBOR) bypassed the
    // payload entirely, Lambda saw existing_chain_links=0, and built a
    // fresh 1-link chain on every send.
    let sender_fact_chain: Option<axiom_core_logic::types::FactChain> = match fact_chain_cbor {
        Some(b) if !b.is_empty() => Some(
            ciborium::from_reader(b).map_err(|e| SdkError::fatal(
                ErrorCode::InternalError,
                format!(
                    "Failed to CBOR-decode fact_chain ({} bytes) into typed FactChain: {}. \
                     Lambda would silently see existing_chain_links=0 if this dropped — \
                     refusing to build payload without the chain.",
                    b.len(), e,
                ),
            ))?,
        ),
        _ => None,
    };

    // Optional NablaHint / ClaraAttestation: CBOR of the Core types — the
    // wallet's stored format (and what the Python / FFI config layer now
    // encodes). KI#242: these were `serde_json::from_slice(..).ok()` while the
    // wallet stored the CLARA attestation as CBOR, so a stored one silently
    // decoded to `None` (KI#256, FIXED 2026-10-02: the wallet now stores the typed
    // attestation; it rides only the tx consuming its healed state —
    // `clara_attestation_for_tx`).
    let nabla_hint: Option<axiom_core_logic::types::NablaHint> = nabla_hint_cbor
        .and_then(|b| ciborium::from_reader(b).ok());
    let clara_attestation: Option<axiom_core_logic::types::ClaraAttestation> =
        clara_attestation_for_tx(clara_attestation_cbor, &transaction);

    // validator_hints — YP §27 hint relay. Lambda UPSERTs these into
    // its peer table (consensus.rs::process_incoming_hints). The
    // relay-helper returns Value-form; convert each to typed.
    let validator_hints: Vec<axiom_core_logic::types::ValidatorHint> = relay_validator_hints_cbor()
        .iter()
        .filter_map(|v| value_to_typed::<axiom_core_logic::types::ValidatorHint>(v, "ValidatorHint").ok())
        .collect();

    // Canonical typed-UMP construction — single site in sdk-core::ump.
    // See [[feedback_typed_ump_consolidation_no_drift]] + drift gate.
    let mut request = axiom_sdk_core::ump::build_witness_request(
        transaction,
        overlapped_signatures,
        prev_receipts_typed,
        declared_balance,
        declared_hibernation_until,
        declared_wall_clock_lock,
        declared_emission_claimed_epoch,
        declared_stake_floor_until, // §6b.13
        declared_wallet_format, // §6b.13
        offered_fee,
        validator_hints,
        sender_fact_chain,
        cl1_execution_proof.map(|p| p.to_vec()).unwrap_or_default(),
        nabla_hint,
        clara_attestation,
        oods_attestation.cloned(),
        None, // recall_attestation — a normal send is never a recall (YPX-022)
        fob_claim_attestation.cloned(), // §10.0 fee claim: None; §25.2.4 emission claim: the share
        claimant_vbc.cloned(),
        vbc_request.cloned(),
            fact_certificates,
);
    request.scar_consent_voucher = scar_consent_voucher.cloned();
    request.vbc_request = vbc_request.cloned();

    let mut canonical = Vec::new();
    ciborium::into_writer(&request, &mut canonical).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("CBOR encode of typed WitnessRequest failed: {}", e),
    ))?;

    Ok(canonical)
}

/// ⚠ **DELETED 2026-09-07 — `fn decode_transaction_from_canonical_value`.**
///
/// It cloned the canonical `Value`, REMOVED seven `is_*` discriminator bools,
/// re-encoded, typed-decoded, and rebuilt `Transaction.kind` from the bools.
/// One of FOUR such decoders (this one, `sdk/client/src/cl1.rs`,
/// `sdk/wasm/src/cl1_inputs.rs`, `antie/src/gateway.rs`), and consolidating them
/// showed all three hand-written priority chains DISAGREED:
///
///   cl1.rs   vbc, mint, foundation, community, genesis, hal, recall, heal
///   wasm     vbc, mint, foundation, community, genesis, RECALL, HAL, heal
///   here     vbc, FOUNDATION, COMMUNITY, MINT, genesis, hal, recall, heal
///
/// The order was the TIE-BREAK RULE, so that was three protocols for one set of
/// bytes. Nothing set two bools, so it was latent — found by consolidating, not
/// by failing.
///
/// The canonical encoder carries `kind` itself now (see the note on `TxKind` in
/// core/logic), so this is just a Value→typed decode and callers use
/// `value_to_typed::<Transaction>` — the ONE owner of that boundary in this file.

/// Round-trip a `ciborium::Value` through bytes into a typed struct.
/// Used at the Value→typed boundaries in the witness-payload builder.
pub(crate) fn value_to_typed<T: serde::de::DeserializeOwned>(
    v: &ciborium::Value,
    label: &str,
) -> Result<T, SdkError> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("value_to_typed[{}] encode: {}", label, e),
    ))?;
    ciborium::from_reader(buf.as_slice()).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!(
            "value_to_typed[{}] decode: {} — SDK builder shipped a Value shape \
             that doesn't match the typed `{}` schema.",
            label, e, label,
        ),
    ))
}


// ⚠ `dispatch_envelope_to_validator` LIVED HERE until 2026-09-13 — the SDK's
// in-process carrier picker: TOT over a raw socket when the preference said
// so, the outbox otherwise. Deleted under AXIOM_DESIGN_CarrierBoundary.md
// (KI#154): the SDK writes the envelope to `outbox/` and stops. Which carrier
// moves it is the application's transport's decision, made from the SDK's
// validator table. The TOT sender it called is now
// `axiom_sdk_transports::tot::submit_via_tot`, where a transport belongs.

pub(crate) fn build_email(from: &str, to: &str, msg_type: &str, request_id: &str, payload_cbor: &[u8]) -> Vec<u8> {
    use base64::Engine;
    // Wrap the inner UMP-CBOR body in a transport envelope before the
    // wire encode.  Forward-direction encryption per
    // AXIOM_DESIGN_PublicMailCarriers.md §3: if the recipient validator
    // publishes its Ed25519 pubkey (4th column of validators.list), seal
    // to that key; otherwise (shadow-mode / legacy) ship Plain.
    let env = match crate::runtime::lookup_validator_pubkey(to) {
        Some(pk) => match axiom_core_logic::transport_crypto::seal_to_validator(&pk, payload_cbor) {
            Ok(sealed) => sealed,
            Err(_) => axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes: payload_cbor.to_vec() },
        },
        None => axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes: payload_cbor.to_vec() },
    };
    let wire_bytes = env.to_cbor().expect("UmpEnvelope CBOR encode");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&wire_bytes);
    // Wrap at 76 chars per RFC 2045
    let wrapped: String = b64.as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let msg_id = Uuid::new_v4();
    let epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    let email = format!(
        "From: {}\r\nTo: {}\r\nSubject: AXIOM/{}/{}\r\nMessage-ID: <{}.{}@sdk>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        from, to, msg_type, request_id, msg_id, epoch, wrapped
    );
    email.into_bytes()
}

/// Grace period before a user cancel is honored on the FINAL witness hop.
///
/// Non-final hops honor cancel immediately. The final hop waits this long
/// first so a round that's about to succeed still finalizes (no needless
/// partial commit) — but a cancel is never stuck longer than this even if
/// the final validator never replies. Pre-fix the final hop ignored cancel
/// entirely, stranding the user until the full witness timeout (180s).
pub(crate) const FINAL_HOP_CANCEL_GRACE_SECS: u64 = 10;

/// Decide whether a pending user cancel should be honored on this poll
/// tick. Pure (no I/O) so it's unit-testable without a wallet/env.
///
/// - `Some(0)`   → honor as soon as a cancel is requested (non-final hops)
/// - `Some(g>0)` → honor only after `g` seconds have elapsed in this hop's
///                 poll (final hop grace)
/// - `None`      → never honor (dev-mode init paths that must finalize)
pub(crate) fn should_honor_cancel(
    cancel_grace_secs: Option<u64>,
    elapsed_secs: u64,
    cancel_requested: bool,
) -> bool {
    match cancel_grace_secs {
        Some(grace) => cancel_requested && elapsed_secs >= grace,
        None => false,
    }
}

/// Shared inbox poll for a witness/redeem response — the SINGLE
/// definition, used by the send loop, fund_genesis, the redeem round, and
/// heal. Matches a response against ANY of `acceptable_request_ids`:
/// single-ID callers pass a 1-element slice; redeem passes its historical
/// IDs for orphan scavenge (KI#26), guarded by the upstream state filter.
/// Consolidated 2026-06-08 from two byte-identical copies (the other was
/// in redeem.rs, and they had already drifted on cancel handling) per
/// CLAUDE.md §12 — exactly one builder for protocol-mechanical helpers.
pub(crate) fn poll_inbox_for_response<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    inbox_new: &str,
    inbox_cur: &str,
    acceptable_request_ids: &[String],
    poll_interval_ms: u64,
    timeout_secs: u64,
    cancel_grace_secs: Option<u64>,
) -> SdkResult<ciborium::Value> {
    let start = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let deadline = start + timeout_secs;
    let current_request_id = acceptable_request_ids.first().map(|s| s.as_str()).unwrap_or("");

    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        // User cancel — checked every poll tick. `cancel_grace_secs`
        // controls WHEN a pending cancel is honored for THIS hop:
        //   Some(0)   → immediately (non-final hops)
        //   Some(g>0) → once g seconds have elapsed in this hop's poll —
        //               a short grace so a near-complete round can still
        //               finalize, but the user is never stuck waiting the
        //               full witness timeout (the final hop)
        //   None      → never honored (dev-mode init_genesis_dev / auth)
        // Pre-fix the final hop passed `false` (never honored), so a
        // cancel sat stuck on "Cancelling…" until the 180s witness
        // timeout. See the cancel-responsiveness fix.
        if should_honor_cancel(
            cancel_grace_secs,
            now.saturating_sub(start),
            wallet.send_cancel_requested(),
        ) {
            return Err(SdkError::fatal(
                ErrorCode::SendCancelled,
                "Cancelled by user during the witness round.",
            ));
        }

        if now > deadline {
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!(
                    "No validator response within {}s — possible network \
                     slowness, or a slow / unreachable validator. \
                     (request {})",
                    timeout_secs, current_request_id,
                ),
            ));
        }

        let files = wallet.storage_ref().list_dir(inbox_new)?;
        for filename in &files {
            let filepath = format!("{}/{}", inbox_new, filename);
            let data = match wallet.storage_ref().read(&filepath)? {
                Some(d) => d,
                None => continue,
            };

            let text = match std::str::from_utf8(&data) {
                Ok(t) => t,
                Err(_) => continue,
            };

            // Match against ANY acceptable id (single-ID callers pass a
            // 1-element slice; redeem passes historical IDs for the KI#26
            // orphan scavenge — the upstream state filter guards safety).
            if !acceptable_request_ids.iter().any(|id| text.contains(id.as_str())) {
                continue;
            }

            // Skip cheque deliveries
            if text.contains("AXIOM/cheque/") {
                continue;
            }

            // Parse email: headers + blank line + base64 body
            let normalized = text.replace("\r\n", "\n");
            let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
            if parts.len() < 2 {
                continue;
            }

            let mut body = parts[1].trim().to_string();

            // Handle quoted-printable
            if parts[0].to_lowercase().contains("quoted-printable") {
                body = decode_quoted_printable(&body);
            }

            // Handle SMTP double-wrap
            if body.starts_with("From:") || body.starts_with("Subject: AXIOM/") {
                let inner_parts: Vec<&str> = body.splitn(2, "\n\n").collect();
                if inner_parts.len() >= 2 {
                    let inner_headers = inner_parts[0].to_string();
                    body = inner_parts[1].trim().to_string();
                    if inner_headers.to_lowercase().contains("quoted-printable") {
                        body = decode_quoted_printable(&body);
                    }
                }
            }

            // Decode base64 → CBOR
            use base64::Engine;
            let payload_bytes = match base64::engine::general_purpose::STANDARD.decode(body.trim()) {
                Ok(b) => b,
                Err(_) => continue,
            };

            let value: ciborium::Value = match ciborium::from_reader(payload_bytes.as_slice()) {
                Ok(v) => v,
                Err(_) => continue,
            };

            // Consume: response was extracted above (ciborium::from_reader);
            // nothing in AXIOM reads inbox/cur after this point — Lambda's DB
            // is the audit trail, request_id matching scans new/ only.
            // Maildir-spec retention (rename to cur/:2,S) accumulated unbounded
            // under load (~280 MB/hr at 50-wallet soak); just remove the file.
            // The delete + the `consumed` status line are ONE step
            // (`carrier_status::consume_inbound`): whatever agent delivered this
            // file is now told it may drop its server-side copy. Splitting them
            // would let a future caller delete without telling anyone, which is
            // the state this module exists to end — see
            // docs/AXIOM_DESIGN_CarrierHandoff.md §4.
            let _ = inbox_cur;
            crate::carrier_status::consume_inbound(
                wallet.storage_ref(),
                wallet.dir(),
                &filepath,
                filename,
            )?;

            // Enrichment: feed any validator_hints into the runtime cache
            // for Settings -> Network UI display. Best-effort, swallows
            // failures.
            crate::runtime::ingest_validator_hints(&value);

            return Ok(value);
        }

        wallet.platform_ref().sleep_ms(poll_interval_ms);
    }
}

fn decode_quoted_printable(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '=' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                continue;
            }
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(a), Some(b)) = (h1, h2) {
                if let Ok(byte) = u8::from_str_radix(&format!("{}{}", a, b), 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push(c);
        } else {
            result.push(c);
        }
    }
    result
}

/// The `validator_id` bytes inside a raw WitnessSig CBOR value — the
/// dedupe key for the resume sweep (every WitnessSig carries
/// `validator_id = blake3(sphincs_pk)` set by the validator itself).
/// E_DUPLICATE_VALIDATOR anchor repair (2026-08-28). A collection-side bug
/// (redeem CHAIN-FIRST double-banking, fixed at the push sites) could store a
/// receipt whose witness_sigs carries the SAME validator twice. Core's anchor
/// check rejects such a receipt on EVERY subsequent op — the wallet wedges on
/// its own stored artifact. Dropping the redundant copy is honest bookkeeping:
/// each retained entry is unchanged, individually signed material; the
/// receipt commitment does not fold the sig LIST (sigs sign the commitment),
/// so the survivors verify exactly as before. Keeps first occurrence per
/// validator_pk; a receipt without duplicates is untouched.
pub(crate) fn sanitize_receipt_duplicate_witnesses(receipt: &mut ciborium::Value) {
    let Some(pairs) = receipt.as_map_mut() else { return };
    for (k, v) in pairs.iter_mut() {
        if k.as_text() != Some("witness_sigs") {
            continue;
        }
        let Some(arr) = v.as_array_mut() else { return };
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let before = arr.len();
        arr.retain(|ws| {
            let pk = ws.as_map().and_then(|m| {
                m.iter().find(|(kk, _)| kk.as_text() == Some("validator_pk"))
                    .map(|(_, vv)| match vv {
                        ciborium::Value::Bytes(b) => b.clone(),
                        ciborium::Value::Array(a) => a.iter()
                            .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i).ok()))
                            .collect(),
                        _ => Vec::new(),
                    })
            }).unwrap_or_default();
            if pk.is_empty() {
                return true; // unknown shape — never drop what we can't identify
            }
            if seen.contains(&pk) {
                false
            } else {
                seen.push(pk);
                true
            }
        });
        if arr.len() != before {
            eprintln!(
                "[send] anchor repair: dropped {} REDUNDANT duplicate witness                  entr{} from stored receipt (E_DUPLICATE_VALIDATOR guard)",
                before - arr.len(),
                if before - arr.len() == 1 { "y" } else { "ies" },
            );
        }
        return;
    }
}

pub(crate) fn sig_value_validator_id(sig: &ciborium::Value) -> Option<[u8; 32]> {
    let pairs = sig.as_map()?;
    let v = pairs.iter().find(|(k, _)| k.as_text() == Some("validator_id"))?.1.clone();
    match v {
        ciborium::Value::Bytes(b) => b.as_slice().try_into().ok(),
        ciborium::Value::Array(a) => {
            let bytes: Option<Vec<u8>> = a.iter()
                .map(|x| x.as_integer().and_then(|i| u8::try_from(i).ok()))
                .collect();
            bytes.and_then(|b| b.as_slice().try_into().ok())
        }
        _ => None,
    }
}

fn extract_witness_sig(response: &ciborium::Value) -> Option<&ciborium::Value> {
    let map = response.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some("witness_signature"))
        .map(|(_, v)| v)
}

/// Pull `rejection_code` (string) and `error` (string) off a witness
/// response. Used to classify validator rejections — partial-commit
/// recovery routing depends on the code/message text. Returns
/// (code, message) with either field None if absent or wrong type.
fn extract_rejection(response: &ciborium::Value) -> (Option<String>, Option<String>) {
    let map = match response.as_map() {
        Some(m) => m,
        None => return (None, None),
    };
    let code = map.iter()
        .find(|(k, _)| k.as_text() == Some("rejection_code"))
        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()));
    let msg = map.iter()
        .find(|(k, _)| k.as_text() == Some("error"))
        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()));
    (code, msg)
}

fn cbor_to_bytes(v: &ciborium::Value) -> Option<Vec<u8>> {
    if let Some(bytes) = v.as_bytes() {
        return Some(bytes.to_vec());
    }
    if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    // ── YP-SDK §4.6e (KI#100): resume substitution, driven as a pure rule ──
    //
    // `resume_pin_set` decides WHO stays pinned; `top_up_pinned` fills the
    // rest (shared with KI#153); `check_sabr_overlap` (sdk-core, the
    // selector's own rule) judges the FINAL set. No network: ids only.
    //
    // Mutations (run 2026-09-25, each reverted):
    //   (i)  `resume_pin_set` keeps every original id (the pre-§4.6e pin)
    //        → `ki100_a_silent_non_witness_is_dropped_and_replaced` RED.
    //   (ii) drop the `|| prev_witnesses.contains(v)` clause
    //        → `ki100_b_silent_previous_witness_is_kept` RED.
    fn v(b: u8) -> [u8; 32] { [b; 32] }
    const K: usize = 3;

    /// (a) The KI#100 shape: two signed, one silent non-witness. The silent
    /// node is un-pinned and — being on the reachability list — is not
    /// re-seated by the fill; a stand-in takes its slot, after the pinned.
    #[test]
    fn ki100_a_silent_non_witness_is_dropped_and_replaced() {
        let (a, b, s, x) = (v(0xa), v(0xb), v(0x5), v(0x1));
        let original = [a, b, s];
        let signed = [a, b];
        let prev = [a, b, v(0xd)];
        let pinned = super::resume_pin_set(&original, &signed, &prev);
        assert!(!pinned.contains(&s), "the silent non-witness must be un-pinned (§4.6e)");
        assert_eq!(pinned, vec![a, b], "the signed stay, in original order");
        // Fill order as the selector + raw set would hand it; s is avoided.
        let fill = [a, b, x, s];
        let fin = super::top_up_pinned(pinned, K, &fill, &[], &[s]);
        assert_eq!(fin, vec![a, b, x], "stand-in appended AFTER the pinned; silent node not re-seated");
        assert_eq!(axiom_sdk_core::send::check_sabr_overlap(&fin, &prev, K), Ok(2),
                   "the final set still seats the overlap the fresh selector requires");
    }

    /// (b) A silent PREVIOUS WITNESS is kept — never excluded by reachability
    /// (CarrierBoundary §4.6). It is on the avoid list and has not signed.
    #[test]
    fn ki100_b_silent_previous_witness_is_kept() {
        let (a, w, c) = (v(0xa), v(0x7), v(0xc));
        let original = [a, w, c];
        let signed = [a];
        let prev = [w, v(0xe), a];
        let pinned = super::resume_pin_set(&original, &signed, &prev);
        assert!(pinned.contains(&w), "a previous witness stays pinned even while silent");
        assert!(!pinned.contains(&c), "c neither signed nor witnessed the previous round");
        let fin = super::top_up_pinned(pinned, K, &[v(0x2), c, w], &[], &[w]);
        assert!(fin.contains(&w), "the fill must not undo the pin — avoid filters the FILL, not the pinned");
        assert_eq!(fin.len(), K);
    }

    /// (c) A SIGNED validator is kept even if it is on the reachability-avoid
    /// list now (its signature may be committed there; YPX-016 replay).
    #[test]
    fn ki100_c_signed_validator_kept_even_when_avoided() {
        let (a, b, s) = (v(0xa), v(0xb), v(0x5));
        let pinned = super::resume_pin_set(&[a, b, s], &[a, b], &[]);
        assert_eq!(pinned, vec![a, b]);
        let fin = super::top_up_pinned(pinned, K, &[v(0x1)], &[], &[b, s]);
        assert!(fin.contains(&b), "signed b must survive being on the avoid list");
        assert!(!fin.contains(&s), "silent s must not");
    }

    /// (d) A round with all k signed is untouched: same ids, same order, no
    /// stand-in, nothing to replace.
    #[test]
    fn ki100_d_round_with_all_k_signed_is_untouched() {
        let original = [v(0xa), v(0xb), v(0xc)];
        let pinned = super::resume_pin_set(&original, &original, &[]);
        assert_eq!(pinned, original.to_vec());
        let fin = super::top_up_pinned(pinned, K, &[v(0x1), v(0x2)], &[], &[]);
        assert_eq!(fin, original.to_vec(), "k pinned ⇒ the fill adds nothing");
        let replaced: Vec<_> = original.iter().filter(|o| !fin.contains(o)).collect();
        assert!(replaced.is_empty());
    }

    /// (e) The fill skips blacklisted and avoided ids and never duplicates —
    /// not an already-pinned id, not a repeat in the fill order.
    #[test]
    fn ki100_e_top_up_skips_blacklisted_avoided_and_never_duplicates() {
        let (a, b, x, y, z) = (v(0xa), v(0xb), v(0x8), v(0x9), v(0x3));
        let fin = super::top_up_pinned(vec![a], K, &[a, b, x, y, b, a, z], &[x], &[y]);
        assert_eq!(fin, vec![a, b, z]);
        let short = super::top_up_pinned(vec![a], K, &[x, y], &[x], &[y]);
        assert_eq!(short, vec![a], "nothing eligible ⇒ the set stays short (the caller's k-check reports it)");
    }

    /// The §4.6e shortfall path: the pinned set seats ONE previous witness and
    /// every other previous witness is avoided, so the fill cannot seat the
    /// second — the selector's own rule reports the KI#101 shortfall over the
    /// FINAL set (the caller maps it to `InsufficientOverlap`, round kept).
    #[test]
    fn ki100_final_set_short_of_overlap_is_reported_as_the_selector_would() {
        let (p1, p2, p3, s, f, x) = (v(0xa), v(0xb), v(0xc), v(0x5), v(0x6), v(0x1));
        let prev = [p1, p2, p3];
        let pinned = super::resume_pin_set(&[p1, s, f], &[p1], &prev);
        assert_eq!(pinned, vec![p1]);
        let fin = super::top_up_pinned(pinned, K, &[p2, p3, f, x, s], &[], &[p2, p3, s]);
        assert_eq!(fin, vec![p1, f, x]);
        assert_eq!(axiom_sdk_core::send::check_sabr_overlap(&fin, &prev, K),
                   Err(axiom_sdk_core::send::OverlapShortfall { required: 2, reachable: 1 }));
    }

    // ── KI#112 / KI#113: the redeem-marker guard, driven directly ──────────
    //
    // The rule: while `pending_redeem.cheque` names a cheque whose file is
    // still present, `send()` REFUSES (the round may have committed, or its
    // chain has not arrived yet); a marker whose cheque is gone is STALE and is
    // cleared together with its evidence. Mutations: drop the sanitised-id
    // replace → case 3 red (the run-6 leak); drop the evidence remove → case 2
    // red; return Some unconditionally → case 2 red.
    /// (dir, marker path, evidence path) — the paths as the one owner formats
    /// them (`Wallet::pending_redeem_*_path`, pinned by redeem.rs's
    /// `evidence_path_matches_the_one_owner`).
    fn guard_dir(tag: &str) -> (String, String, String) {
        let d = std::env::temp_dir().join(format!("axiom_redeem_guard_{}_{}", tag, std::process::id()));
        let _ = std::fs::create_dir_all(d.join("cheques"));
        let dir = d.to_string_lossy().to_string();
        (dir.clone(), format!("{dir}/pending_redeem.cheque"), format!("{dir}/pending_redeem.evidence.json"))
    }

    #[test]
    fn redeem_marker_guard_blocks_while_the_marked_cheque_exists() {
        use crate::fs_storage::FsStorage;
        let (dir, mk, ev) = guard_dir("blocks");
        let st = FsStorage;
        let cid = "aabbccdd:bob@example.com/5a";
        let _ = st.write_atomic(&mk, cid.as_bytes());
        // the cheque file lives under the SANITISED id
        let _ = st.write_atomic(&format!("{dir}/cheques/aabbccdd_bob@example.com_5a.cbor"), b"cheque");
        assert_eq!(redeem_marker_guard(&st, &dir, &mk, &ev).unwrap().as_deref(), Some(cid),
                   "1. an outstanding redeem must block the send (KI#113: the wallet stays put while it waits)");
        assert!(st.read(&mk).unwrap().is_some(),
                "1b. blocking must not consume the marker — the retry needs it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redeem_marker_guard_clears_a_stale_marker_and_its_evidence() {
        use crate::fs_storage::FsStorage;
        let (dir, mk, ev) = guard_dir("stale");
        let st = FsStorage;
        let cid = "aabbccdd:bob@example.com/5a";
        let _ = st.write_atomic(&mk, cid.as_bytes());
        let _ = st.write_atomic(&ev, b"{}");
        // no cheque file → the round is settled elsewhere; the marker is stale
        assert_eq!(redeem_marker_guard(&st, &dir, &mk, &ev).unwrap(), None,
                   "2. a marker whose cheque is gone must not wedge the wallet");
        assert!(st.read(&mk).unwrap().is_none(), "2b. stale marker cleared");
        assert!(st.read(&ev).unwrap().is_none(), "2c. its evidence cleared with it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redeem_marker_guard_looks_up_the_cheque_under_the_sanitised_id() {
        use crate::fs_storage::FsStorage;
        let (dir, mk, ev) = guard_dir("sanitised");
        let st = FsStorage;
        let cid = "aabbccdd:bob@example.com/5a";
        let _ = st.write_atomic(&mk, cid.as_bytes());
        // a file under the RAW id is NOT how cheques are stored — must read as stale
        let _ = std::fs::create_dir_all(format!("{dir}/cheques/aabbccdd:bob@example.com"));
        let _ = st.write_atomic(&format!("{dir}/cheques/{cid}.cbor"), b"wrong-name");
        assert_eq!(redeem_marker_guard(&st, &dir, &mk, &ev).unwrap(), None,
                   "3. only the sanitised path counts (run 6, 2026-08-24: the raw-id lookup was the leak)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ⚠ `every_tx_kind_survives_canonical_round_trip` lived here and is GONE
    // (2026-09-07). It drove `decode_transaction_from_canonical_value`, one of
    // the four hand-maintained decoders, and its own comment recorded that it
    // covered "the local decoder … the other three decoders remain uncovered".
    // It also had to EXCLUDE `GenesisClaim`, because the encoder deliberately
    // did not emit that bool — so the one kind most likely to break was the one
    // kind the guard could not check.
    //
    // The encoder carries `kind` whole now and there are no decoders to keep in
    // sync, so the guard belongs beside the encoder and covers all NINE kinds:
    // `axiom_core_logic::types::canonical_cbor_tests`. Re-adding a copy here
    // would be a second owner of the same rule (RULE 1) — and a copy that, as
    // this one did, can quietly cover less than it claims.

    #[test]
    fn sanitize_drops_only_redundant_duplicate_witnesses() {
        use ciborium::Value as V;
        let ws = |pk: u8| V::Map(vec![
            (V::Text("validator_pk".into()), V::Bytes(vec![pk; 32])),
            (V::Text("signature".into()), V::Bytes(vec![pk; 64])),
        ]);
        // duplicate of validator 1 present
        let mut receipt = V::Map(vec![
            (V::Text("state_hash".into()), V::Bytes(vec![9; 32])),
            (V::Text("witness_sigs".into()), V::Array(vec![ws(1), ws(2), ws(1), ws(3)])),
        ]);
        super::sanitize_receipt_duplicate_witnesses(&mut receipt);
        let arr = receipt.as_map().unwrap().iter()
            .find(|(k, _)| k.as_text() == Some("witness_sigs")).unwrap()
            .1.as_array().unwrap();
        assert_eq!(arr.len(), 3, "exactly the redundant copy dropped");
        // clean receipt untouched
        let mut clean = V::Map(vec![
            (V::Text("witness_sigs".into()), V::Array(vec![ws(1), ws(2), ws(3)])),
        ]);
        super::sanitize_receipt_duplicate_witnesses(&mut clean);
        assert_eq!(clean.as_map().unwrap()[0].1.as_array().unwrap().len(), 3);
    }
    use super::*;
    // Test-only: send-proof verifier types exercised below (kept out of the
    // lib-level `use` so they don't read as unused outside tests).
    use axiom_sdk_core::send_proof::{
        SendProofVerdict, verify_send_proof, render_send_certificate,
    };

    /// Cancel-responsiveness fix: the final witness hop must honor a user
    /// cancel after a short grace (not ignore it until the full timeout),
    /// non-final hops honor it immediately, and dev-mode init paths never
    /// honor it. Pre-fix the final hop passed `cancel_aware=false` and a
    /// cancel sat stuck until the 180s witness timeout — this test fails
    /// against that old behaviour.
    #[test]
    fn should_honor_cancel_grace_semantics() {
        // No cancel requested → never honor, regardless of grace.
        assert!(!should_honor_cancel(Some(0), 999, false));
        assert!(!should_honor_cancel(Some(10), 999, false));
        assert!(!should_honor_cancel(None, 999, false));

        // Non-final hop (grace 0) → honor the instant a cancel lands.
        assert!(should_honor_cancel(Some(0), 0, true));
        assert!(should_honor_cancel(Some(0), 5, true));

        // Final hop (grace g) → ignored within the grace window, honored
        // once elapsed >= g. This is the line that bounds the user's
        // stuck-time to the grace instead of the full witness timeout.
        assert!(!should_honor_cancel(Some(10), 0, true));
        assert!(!should_honor_cancel(Some(10), 9, true));
        assert!(should_honor_cancel(Some(10), 10, true));
        assert!(should_honor_cancel(Some(10), 11, true));

        // Dev-mode init paths (None) → never honor, even with cancel set.
        assert!(!should_honor_cancel(None, 0, true));
        assert!(!should_honor_cancel(None, 999, true));

        // The real constant must be a sane, bounded grace (not the old
        // "never", and well under the witness timeout).
        assert!(FINAL_HOP_CANCEL_GRACE_SECS > 0);
        assert!(FINAL_HOP_CANCEL_GRACE_SECS < 60);
    }

    #[test]
    fn relayed_hint_is_the_core_type_on_the_wire() {
        // KI#173 — what a wallet relays decodes straight back into Core's ValidatorHint.
        let full = ValidatorHint {
            validator_id: [0xAAu8; 32],
            name: "alpha".into(),
            carriers: vec!["email:alpha@axiom".into(), "tot:host:7410".into()],
            proof_cap: Some("dmap".into()),
            last_seen: Some(1_716_200_000),
            ed25519_pk: Some([7u8; 32]),
            encryption_public_key: "-----BEGIN PGP PUBLIC KEY-----".into(),
            supported_encryption: "PGP".into(),
        };
        let v = ciborium::Value::serialized(&full).unwrap();
        let mut b = Vec::new();
        ciborium::into_writer(&v, &mut b).unwrap();
        let back: ValidatorHint = ciborium::from_reader(b.as_slice()).unwrap();
        assert_eq!((back.validator_id, back.name.as_str(), back.carriers.len()), ([0xAAu8; 32], "alpha", 2));
        assert_eq!((back.last_seen, back.ed25519_pk, back.supported_encryption.as_str()), (Some(1_716_200_000), Some([7u8; 32]), "PGP"));
    }

    #[test]
    fn sample_n_caps_to_n_and_keeps_small_lists() {
        let mut big = vec![1, 2, 3, 4, 5];
        sample_n(&mut big, MAX_RELAY_HINTS);
        assert_eq!(big.len(), 3);
        let mut small = vec![1, 2];
        sample_n(&mut small, MAX_RELAY_HINTS);
        assert_eq!(small.len(), 2);
    }

    /// Proves the fix: CBOR Bytes survive the receipt round-trip.
    ///
    /// Before the fix, build_receipt stored JSON which converted Bytes to
    /// integer arrays. When rebuilt as CBOR for prev_receipts, validators
    /// saw integer arrays instead of byte strings → E_MISSING_PREV_RECEIPTS.
    #[test]
    fn test_receipt_cbor_preserves_byte_strings() {
        // Simulate a witness_sig containing byte strings (as validators return)
        let witness_sig = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("validator_id".into()),
                ciborium::Value::Bytes(vec![0xAA; 32]),
            ),
            (
                ciborium::Value::Text("signature".into()),
                ciborium::Value::Bytes(vec![0xBB; 64]),
            ),
        ]);

        let produced_sid = [0xCC; 32];
        let txid = [0xDD; 32];

        // Build receipt as CBOR
        let receipt_bytes = build_receipt_cbor(
            &[witness_sig], &produced_sid, 1, 1700000000, &txid, &[0u8; 32], 3,
            &[0u8; 32], &[0u8; 32],
        );

        // Parse back
        let parsed = receipt_bytes_to_cbor_value(&receipt_bytes).unwrap();
        let map = parsed.as_map().unwrap();

        // Verify produced_state_id is CBOR Bytes (not integer array)
        let psid = &map.iter().find(|(k, _)| k.as_text() == Some("produced_state_id")).unwrap().1;
        assert!(psid.as_bytes().is_some(), "produced_state_id must be CBOR Bytes, got: {:?}", psid);
        assert_eq!(psid.as_bytes().unwrap(), &[0xCC; 32]);

        // Verify txid is CBOR Bytes
        let tid = &map.iter().find(|(k, _)| k.as_text() == Some("txid")).unwrap().1;
        assert!(tid.as_bytes().is_some(), "txid must be CBOR Bytes");

        // Verify witness_sigs[0].validator_id is CBOR Bytes
        let wsigs = &map.iter().find(|(k, _)| k.as_text() == Some("witness_sigs")).unwrap().1;
        let ws0 = &wsigs.as_array().unwrap()[0];
        let vid = &ws0.as_map().unwrap().iter()
            .find(|(k, _)| k.as_text() == Some("validator_id")).unwrap().1;
        assert!(vid.as_bytes().is_some(), "validator_id must be CBOR Bytes after round-trip");
    }

    // ── Shadow-mode comparison vs SendMachine helpers ───────────
    //
    // These tests prove byte-equivalence between the existing
    // sdk/src/send.rs helpers and the SendMachine helpers in
    // axiom_sdk_core::machines::send. Both should produce identical
    // CBOR / SMTP output for the same inputs.
    //
    // This is "shadow-mode" at the helper level — narrower than a
    // full end-to-end shadow run, but catches the highest-risk
    // class of translation bugs: CBOR field ordering, byte vs
    // integer-array encoding, missing fields. Full end-to-end
    // shadow-mode (running both code paths against mock IO and
    // comparing trace outputs) lands as part of the 2c soak gate.

    // Three "shadow byte-equivalence" tests against
    // axiom_sdk_core::machines::send::* were deleted alongside
    // SendMachine. They existed to pin the contract during the 2c
    // cutover; with SendMachine gone they only test the desktop
    // builder against itself.

    /// CBOR-only — JSON receipts are no longer accepted (rule #13). The
    /// previous fallback masked byte-string corruption from JSON's
    /// integer-array encoding of byte fields.
    #[test]
    fn test_receipt_json_bytes_rejected() {
        let json = serde_json::json!({
            "witness_sigs": [],
            "produced_state_id": vec![0xCCu64; 32],
            "new_wallet_seq": 1,
            "txid": vec![0xDDu64; 32],
        });
        let json_bytes = serde_json::to_vec(&json).unwrap();

        // JSON bytes happen to deserialize as a CBOR Text value (since
        // JSON starts with `{` = 0x7b which is a valid CBOR initial byte
        // for a 27-byte text string), so this isn't a strict
        // None-on-error assertion. The point is just that JSON is no
        // longer the wire format we accept.
        let parsed = receipt_bytes_to_cbor_value(&json_bytes);
        // Either decode fails (None) or decodes to garbage (not a Map
        // with the receipt fields). Either way, no caller would treat
        // the result as a valid receipt.
        if let Some(val) = parsed {
            assert!(
                val.as_map()
                    .map(|m| !m.iter().any(|(k, _)| k.as_text() == Some("witness_sigs")))
                    .unwrap_or(true),
                "JSON receipt must NOT decode as a valid CBOR receipt with witness_sigs"
            );
        }
    }

    #[test]
    fn retained_send_round_trips_through_ciborium() {
        let rec = RetainedSend {
            format_version: SEND_PROOF_FORMAT_VERSION,
            kind: "send".to_string(),
            txid_hex: "da37a17d7249579b".to_string(),
            transaction_cbor: vec![1, 2, 3, 4],
            receipt_cbor: vec![5, 6, 7, 8],
            message: Some(b"Invoice INV-2026-0815".to_vec()),
            anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
            bundle_digest: [0u8; 32],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&rec, &mut buf).unwrap();
        let back: RetainedSend = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back.format_version, SEND_PROOF_FORMAT_VERSION);
        assert_eq!(back.txid_hex, rec.txid_hex);
        assert_eq!(back.transaction_cbor, rec.transaction_cbor);
        assert_eq!(back.receipt_cbor, rec.receipt_cbor);
        assert_eq!(back.message, rec.message);
        assert_eq!(back.anchor_ref, AXIOM_VERIFICATION_ANCHOR_REF);
    }

    #[test]
    fn verify_send_proof_rejects_unknown_format_version() {
        // Unknown format is rejected before the inner artifacts are decoded.
        let rec = RetainedSend {
            format_version: 999,
            kind: "send".to_string(),
            txid_hex: "00".to_string(),
            transaction_cbor: vec![],
            receipt_cbor: vec![],
            message: None,
            anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
            bundle_digest: [0u8; 32],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&rec, &mut buf).unwrap();
        let v = verify_send_proof(&buf, None, None).unwrap();
        assert!(!v.valid);
        assert!(v.reason.unwrap().contains("format_version"));
    }

    fn zeroed_receipt() -> axiom_core_logic::types::Receipt {
        axiom_core_logic::types::Receipt {
            oods_flag: None,
            confidence_index: None,
            sender_state: None,
            txid: [7u8; 32], // deliberately != compute_txid(default tx)
            state_hash: [0u8; 32],
            produced_state_id: [0u8; 32],
            new_wallet_seq: 0,
            commitment_hash: [0u8; 32],
            sdid: [0u8; 32],
            lineage_hash: [0u8; 32],
            core_version: String::new(),
            core_id: [0u8; 32],
            witness_sigs: Vec::new(),
            epoch: 0,
            fact_proof: None,
            required_k: 3,
            receipt_commitment: [0u8; 32],
            fee_breakdown: Vec::new(),
            is_dev_class: false,
        }
    }

    #[test]
    fn verify_send_proof_rejects_tampered_transaction() {
        // A default (unsigned) transaction + default receipt: txid won't match
        // and the client signature is absent — must be INVALID, never a panic.
        let rec = RetainedSend {
            format_version: SEND_PROOF_FORMAT_VERSION,
            kind: "send".to_string(),
            txid_hex: "deadbeef".to_string(),
            transaction_cbor: {
                let mut tx = axiom_core_logic::types::Transaction::default();
                tx.amount = 999; // not what any receipt witnessed
                let mut b = Vec::new();
                ciborium::into_writer(&tx, &mut b).unwrap();
                b
            },
            receipt_cbor: {
                let r = zeroed_receipt();
                let mut b = Vec::new();
                ciborium::into_writer(&r, &mut b).unwrap();
                b
            },
            message: None,
            anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
            bundle_digest: [0u8; 32],
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&rec, &mut buf).unwrap();
        let v = verify_send_proof(&buf, None, None).unwrap();
        assert!(!v.valid, "tampered/unsigned proof must be invalid");
        assert!(v.reason.is_some());
    }

    #[test]
    fn send_certificate_renders_facts_and_refuses_invalid() {
        let valid = SendProofVerdict {
            valid: true,
            reason: None,
            txid_hex: "da37a17d7249579b".to_string(),
            sender_wallet_id: "treasury@acme-bank.com/a3f7b2c1".to_string(),
            receiver_wallet_id: "payments@vendor-co.com/9e4d1f08".to_string(),
            amount: 250_000_000_000,
            reference: "b5e2".to_string(),
            message: Some(b"Invoice INV-2026-0815".to_vec()),
            core_id_hex: "1c4c748a".to_string(),
            sdid_hex: "5a9b".to_string(),
            witness_count: 3,
        };
        let cert = render_send_certificate(&valid, b"bundle-bytes");
        assert!(cert.contains("CERTIFICATE OF IRREVOCABLE DISPATCH"));
        assert!(cert.contains("treasury@acme-bank.com/a3f7b2c1"));
        assert!(cert.contains("payments@vendor-co.com/9e4d1f08"));
        // Mac's 56658e6b dual-denomination render groups atoms with thousands
        // separators (and also shows the AXC equivalent the payer entered).
        assert!(cert.contains("250,000,000,000 atoms"));
        assert!(cert.contains("Invoice INV-2026-0815"));
        assert!(cert.contains("3 distinct"));
        assert!(cert.contains("does NOT assert that the payee"), "honest-limits language present");

        let invalid = SendProofVerdict { valid: false, reason: Some("txid mismatch".into()), ..valid };
        let stamp = render_send_certificate(&invalid, b"bundle-bytes");
        assert!(stamp.contains("VERIFICATION FAILED"));
        assert!(stamp.contains("txid mismatch"));
        assert!(!stamp.contains("CERTIFICATE OF IRREVOCABLE DISPATCH"), "no certificate for an invalid proof");
    }

    #[test]
    fn send_proof_reference_is_blake3_of_message() {
        // send_retained() sets reference = hex(BLAKE3(message)) so the sender's
        // existing client_sig binds the message. Verifiers recompute this.
        let message = b"Invoice INV-2026-0815 - net 30 - PO #44821";
        let reference = blake3::hash(message).to_hex().to_string();
        assert_eq!(reference.len(), 64, "BLAKE3 hex is 64 chars, well under the 256 reference cap");
        // Deterministic + binds the content: any change flips the reference.
        let tampered = b"Invoice INV-2026-0815 - net 30 - PO #44822";
        assert_ne!(reference, blake3::hash(tampered).to_hex().to_string());
    }

    // ── ForkSettlement wave 5 ──

    fn wave5_send_wallet(tag: &str, inherited: Vec<[u8; 32]>) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let base = std::env::temp_dir().join(format!("axm-wave5s-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create(
            "w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap();
        if !inherited.is_empty() {
            let link = axiom_core_logic::types::FactLink {
                tx_id: [7; 32], previous_state_id: [0; 32], new_state_id: [2; 32], amount: 100, required_k: 3,
                tick: 0, witnesses: Vec::new(), nabla_confirmation: None, burn_proof: None,
                burn_target_tx_id: None, sender_anchor: None, is_dev_class: false, recall_proof: None,
                out_of_order_confirmation: None, inherited_scar_txids: inherited,
                inherited_scar_resolutions: Vec::new(), receiver_witness: None,
            };
            let mut b = Vec::new();
            ciborium::into_writer(&axiom_core_logic::types::FactChain { checkpoint: None, links: vec![link] }, &mut b).unwrap();
            w.set_fact_chain(Some(b)).unwrap();
        }
        w
    }

    /// Test 21 — a FRESH send is refused with `ScarSettling` (RetryAfter = the
    /// min remaining at the best node) while an inherited origin is registered
    /// but unsettled; a resume / scar-retry entry is not. Nothing reaches the
    /// outbox. Mutation: delete the refusal in `inherited_scar_gate` → red.
    #[test]
    fn send_imperative_refuses_scar_settling_before_witness() {
        use crate::redeem::txid_mock::*;
        let (p, e, t) = origin(5);
        let mock = AttMock::new(vec![
            ("n1:1", Some(att(t, &p, e, 1_000, 1_100))),
            ("n2:2", Some(att(t, &p, e, 1_000, 1_158))),
        ]);
        let mut w = wave5_send_wallet("gate", vec![t]);
        let err = super::inherited_scar_gate(&mut w, &mock, &picker(&["n1:1", "n2:2"]), true, accept_all, false)
            .expect_err("a fresh send must be refused while the origin settles");
        assert_eq!(err.code, ErrorCode::ScarSettling);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::RetryAfter(42));
        for sub in ["new", "tmp"] {
            let n = std::fs::read_dir(format!("{}/outbox/{sub}", w.dir())).map(|d| d.count()).unwrap_or(0);
            assert_eq!(n, 0, "no envelope may be written before the refusal (outbox/{sub})");
        }
        // Resume / scar-retry entries proceed (KI#112 / consent held).
        assert!(super::inherited_scar_gate(&mut w, &mock, &picker(&["n1:1", "n2:2"]), false, accept_all, false).is_ok());
    }

    /// §9m (live finding 2026-09-29, bounded) — native gate: an inherited origin
    /// NO node vouches refuses a FRESH send with `ScarSettling` (one tick) while
    /// the inheriting link's Nabla-signed `committed_at_tick` is younger than
    /// 2 × settle floor (measured on the answering node's signed `nabla_tick`)
    /// and the wallet's `provenance_held` does not name it; past the bound it
    /// proceeds (consent path); KNOWN held proceeds; a BURN never waits.
    /// MUTATIONS (run 2026-09-29): `resolve_inherited_scars_via` passes no
    /// Nabla-signed now (`None`) ⇒ red at "within the bound"; drop the bound
    /// ⇒ red at "past the bound"; `decide` ignores `is_burn` ⇒ red at "burn".
    /// ForkSettlement §9p (2026-09-30): ONE node SIGNING `Held` (the other
    /// `Unknown`) ends the wait within the bound with NO Held list — the
    /// transitive-origin case of KI#221 residual 1. MUTATION (run 2026-09-30):
    /// `select` ignores `Held` answers ⇒ red at "signed Held".
    #[test]
    fn inherited_gate_waits_on_unvouched_origin_within_bound_unless_held_or_burn() {
        use crate::redeem::txid_mock::*;
        use axiom_core_logic::types::OriginVouchStatus as S;
        let (p, e, t) = origin(5);
        let committed = 1_000u64;
        let bound = 2 * axiom_core_logic::fact::settle_floor_secs(false);
        let signed = |tick: u64, status: S| {
            let mut a = att(t, &p, e, 1_000, tick);
            a.origin = None;
            a.sender_registered_at_tick = 0;
            a.origin_status = status;
            a
        };
        let unvouched = |tick: u64| signed(tick, S::Unknown);
        let mock_at = |tick: u64| AttMock::new(vec![("n1:1", Some(unvouched(tick))), ("n2:2", Some(unvouched(tick)))]);
        let mock_held_at = |tick: u64| AttMock::new(vec![("n1:1", Some(unvouched(tick))), ("n2:2", Some(signed(tick, S::Held)))]);
        let mut w = wave5_send_wallet("unvouched", vec![t]);
        // The inheriting link carries its Nabla confirmation's committed tick.
        let mut chain: axiom_core_logic::types::FactChain =
            ciborium::from_reader(w.fact_chain().unwrap()).unwrap();
        chain.links[0].nabla_confirmation = Some(axiom_core_logic::types::NablaConfirmation {
            committed_at_tick: committed, ..Default::default()
        });
        let mut b = Vec::new();
        ciborium::into_writer(&chain, &mut b).unwrap();
        w.set_fact_chain(Some(b)).unwrap();
        let gate = |w: &mut crate::Wallet<crate::FsStorage, crate::DesktopPlatform>, tick: u64, burn: bool| {
            super::inherited_scar_gate(w, &mock_at(tick), &picker(&["n1:1", "n2:2"]), true, accept_all, burn)
        };
        let err = gate(&mut w, committed + bound - 1, false)
            .expect_err("within the bound: an unvouched, un-held origin must WAIT, not walk into the consent gate");
        assert_eq!(err.code, ErrorCode::ScarSettling);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::RetryAfter(axiom_sdk_core::inherited_sweep::UNVOUCHED_RETRY_SECS));
        assert!(gate(&mut w, committed + bound, false).is_ok(),
            "past the bound: an ordinary scar — proceed to the consent gate (burn offered)");
        assert!(gate(&mut w, committed + bound - 1, true).is_ok(), "burn: never waits");
        assert!(super::inherited_scar_gate(&mut w, &mock_held_at(committed + bound - 1), &picker(&["n1:1", "n2:2"]),
                true, accept_all, false).is_ok(),
            "signed Held (§9p) by ONE node, no Held list: no wait — proceed to the consent gate");
        w.record_nabla_provenance(Some(axiom_sdk_core::types::NablaProvenance::Held(vec![t])));
        assert!(gate(&mut w, committed + bound - 1, false).is_ok(),
            "KNOWN held: proceed (the consent gate is the protocol's answer)");
    }

    /// F-4 (Fable review 2026-10-01) — native gate: ONE node signing `Held`
    /// for an origin two other nodes vouch (settling) no longer walks the wallet
    /// to the consent/burn prompt: the fresh send WAITS (`ScarSettling`, the
    /// vouching nodes' time) and the lone `Held` node is deprioritised so the
    /// next sweep asks OTHER nodes (`NablaPicker::mark_disagreeing`). Two
    /// `Held` answers still end the wait (corroborated).
    /// MUTATIONS (run 2026-10-01): `select_with_avoid` restores "any Held ⇒
    /// Held" ⇒ red at "lone Held set aside"; the sweep drops the
    /// `mark_disagreeing` call ⇒ red at "avoided next round".
    #[test]
    fn inherited_gate_sets_aside_a_lone_contradicted_held_and_avoids_its_node_f4() {
        use crate::redeem::txid_mock::*;
        use axiom_core_logic::types::OriginVouchStatus as S;
        let (p, e, t) = origin(5);
        let held = |tick: u64| {
            let mut a = att(t, &p, e, 0, tick);
            a.origin = None;
            a.origin_status = S::Held;
            a
        };
        let mut w = wave5_send_wallet("f4", vec![t]);
        let mock = AttMock::new(vec![
            ("liar:1", Some(held(1_100))),
            ("n2:2", Some(att(t, &p, e, 1_000, 1_100))),
            ("n3:3", Some(att(t, &p, e, 1_000, 1_100))),
        ]);
        let pk = picker(&["liar:1", "n2:2", "n3:3"]);
        let err = super::inherited_scar_gate(&mut w, &mock, &pk, true, accept_all, false)
            .expect_err("lone Held set aside: the vouching nodes say settling ⇒ the fresh send WAITS");
        assert_eq!(err.code, ErrorCode::ScarSettling);
        let next = pk.pick_n(2);
        assert!(!next.contains(&"liar:1".to_string()),
            "avoided next round: the lone Held node is deprioritised, got {next:?}");
        // Corroborated: two nodes sign Held ⇒ the wait ends (consent gate).
        let mut w2 = wave5_send_wallet("f4b", vec![t]);
        let mock2 = AttMock::new(vec![
            ("h1:1", Some(held(1_100))),
            ("h2:2", Some(held(1_100))),
            ("n3:3", Some(att(t, &p, e, 1_000, 1_100))),
        ]);
        assert!(super::inherited_scar_gate(&mut w2, &mock2, &picker(&["h1:1", "h2:2", "n3:3"]), true, accept_all, false).is_ok(),
            "two Held answers (corroborated) ⇒ no wait — proceed to the consent gate");
    }

    fn current_round_for(w: &crate::Wallet<crate::FsStorage, crate::DesktopPlatform>) -> super::PendingRound {
        super::PendingRound {
            format_version: super::PENDING_ROUND_FORMAT_VERSION,
            tx_cbor: Vec::new(),
            consumed_state_id: w.state_id().to_vec(),
            wallet_seq: w.wallet_seq() + 1,
            to: "bob@axiom.internal/x".into(), amount: 1, reference: String::new(),
            validator_ids: Vec::new(), accumulated_sigs_cbor: Vec::new(), responses_cbor: Vec::new(),
            request_ids: Vec::new(), created_at_secs: 0, proof_keep_vbc: None, proof_message: None,
            vbc_request_cbor: None, vbc_sigs_cbor: None, oods_attestation_cbor: None,
        }
    }

    /// Test 24 — design §7 pass-2 LOW-3 (SDK retry discipline): EVERY fresh
    /// entry into `send_imperative` meets the KI#112 guard, not only `send()`.
    /// A CURRENT pending round on disk → `PendingRoundOutstanding`, never the
    /// latest-wins abandonment. Shapes: plain (send / send_retained / request_vbc
    /// reach it with resume=None, scar_retry=None), `send_retained` itself, and
    /// the emission-claim shape. Mutations: guard back in `send()` only → red;
    /// guard skipped when `emission_claim.is_some()` → red.
    #[test]
    fn every_fresh_send_entry_honours_the_ki112_guard() {
        struct NoNabla;
        impl crate::NablaTransport for NoNabla {
            fn send_recv(&self, _: &str, _: &[u8]) -> crate::SdkResult<Vec<u8>> { panic!("guard must fire before any Nabla IO") }
            fn http_request(&self, _: &str, _: &str, _: &str, _: &[u8]) -> crate::SdkResult<Vec<u8>> { panic!("no HTTP") }
        }
        let mut w = wave5_send_wallet("ki112", vec![]);
        let pr = current_round_for(&w);
        super::persist_pending_round(&w, &pr);
        assert!(super::load_pending_round(&w).is_some_and(|r| super::pending_round_is_current(&w, &r)));
        let cfg = super::SendConfig::default();
        let expect = |r: crate::SdkResult<axiom_sdk_core::types::SendResult>, what: &str| match r {
            Err(e) => assert_eq!(e.code, ErrorCode::PendingRoundOutstanding, "{what}: {}", e.message),
            Ok(_) => panic!("{what}: must be refused"),
        };
        expect(super::send_imperative(&mut w, "bob@axiom.internal/x", 1_000, &NoNabla, &cfg,
            None, None, None, None, None, None), "plain fresh entry");
        expect(super::send_retained(&mut w, "bob@axiom.internal/x", 1_000, None, &NoNabla, &cfg), "send_retained");
        let att = axiom_core_logic::types::FobClaimAttestation {
            pool: 0, validator_id: [0; 32], is_dev: true, amount: 1, linked_wallet_id: String::new(),
            claim_tick: 0, nabla_node_pk: [0; 32], nabla_signature: Vec::new(), nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(), nbc_commitment: Vec::new(), epoch: 1,
        };
        expect(super::send_imperative(&mut w, "bob@axiom.internal/x", 1, &NoNabla, &cfg,
            None, None, None, None, None, Some(&att)), "emission-claim entry");
        assert!(super::load_pending_round(&w).is_some(), "the round must SURVIVE (never abandoned)");
    }

    // ── §23.15 TVL refresh (KI#227) ──

    /// A Nabla that answers `OodsReadingRequest` with a reading at `tick`
    /// (`None` = the node fails), counting every call. Any other request panics.
    struct OodsMock {
        tick: Option<u64>,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl OodsMock {
        fn new(tick: Option<u64>) -> Self { Self { tick, calls: std::sync::atomic::AtomicUsize::new(0) } }
        fn calls(&self) -> usize { self.calls.load(std::sync::atomic::Ordering::SeqCst) }
    }
    fn oods_reading(tick: u64) -> axiom_core_logic::types::NablaOodsAttestation {
        axiom_core_logic::types::NablaOodsAttestation {
            oods_size: 10, tick, baseline_size: 10, baseline_tick: 1,
            nabla_node_pk: [3u8; 32], nabla_signature: vec![0u8; 64],
            nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
        }
    }
    impl crate::NablaTransport for OodsMock {
        fn send_recv(&self, _: &str, payload: &[u8]) -> crate::SdkResult<Vec<u8>> {
            use axiom_core_logic::nabla_wire::WireMessage;
            use ciborium::Value;
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match ciborium::from_reader::<WireMessage, _>(payload).expect("decode request") {
                WireMessage::OodsReadingRequest(_) => {}
                other => panic!("the TVL gate may only ask for an OODS reading, got {other:?}"),
            }
            let tick = self.tick.ok_or_else(|| axiom_sdk_core::errors::SdkError::fatal(
                ErrorCode::NetworkTimeout, "node down"))?;
            let resp = axiom_core_logic::wire_client::OodsReadingResponse { attestation: Some(oods_reading(tick)) };
            let mut body = Vec::new();
            ciborium::into_writer(&resp, &mut body).unwrap();
            let body_v: Value = ciborium::from_reader(body.as_slice()).unwrap();
            let mut out = Vec::new();
            ciborium::into_writer(&Value::Map(vec![(Value::Text("OodsReadingResponse".into()), body_v)]), &mut out).unwrap();
            Ok(out)
        }
        fn http_request(&self, _: &str, _: &str, _: &str, _: &[u8]) -> crate::SdkResult<Vec<u8>> { panic!("no HTTP") }
    }

    const PREV_TICK: u64 = 1_700_000_000;

    /// A wallet whose last receipt carries `oods_flag.tick = PREV_TICK` (real
    /// class) and whose CACHED reading is at `cached_tick` — the register after
    /// send #1 failed when `cached_tick == PREV_TICK` (the cache still holds the
    /// reading send #1 itself carried).
    fn tvl_wallet(tag: &str, cached_tick: u64) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let mut w = wave5_send_wallet(tag, vec![]);
        let mut r = zeroed_receipt();
        r.oods_flag = Some(axiom_core_logic::types::OodsFlag { tick: PREV_TICK, oods_size: 10, healthy: true });
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        w.set_last_receipt(Some(b));
        let mut c = Vec::new();
        ciborium::into_writer(&oods_reading(cached_tick), &mut c).unwrap();
        w.set_last_oods_attestation(Some(c));
        w
    }
    /// Core's own real-class floor (the prev receipt is real class).
    fn real_floor() -> u64 {
        PREV_TICK + axiom_core_logic::validation::TX_VELOCITY_MIN_TICKS.to_secs()
    }
    fn cached(w: &crate::Wallet<crate::FsStorage, crate::DesktopPlatform>) -> Option<axiom_core_logic::types::NablaOodsAttestation> {
        w.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok())
    }

    /// KI#227 — the register after send #1 FAILED, so the cache still holds send
    /// #1's own tick. Send #2, past the floor, must carry a FRESH reading (one
    /// Nabla query) and not be refused by TVL; the cache is primed with it.
    /// MUTATION (run 2026-09-29): return `Ok(())` before the fetch (skip the
    /// refresh) ⇒ red at "carries the fresh reading".
    #[test]
    fn tvl_gate_fetches_fresh_reading_when_failed_register_left_cache_stale() {
        let mut w = tvl_wallet("tvl-stale", PREV_TICK);
        let fresh_tick = real_floor() + 40; // the wallet waited past the floor
        let mock = OodsMock::new(Some(fresh_tick));
        let mut carried = cached(&w);
        super::tvl_oods_gate(&mut w, &mock, &["n1:1".to_string()], &[], &mut carried, false)
            .expect("past the floor, a fresh reading clears TVL");
        assert_eq!(carried.as_ref().map(|a| a.tick), Some(fresh_tick), "carries the fresh reading");
        assert_eq!(mock.calls(), 1, "exactly one Nabla query");
        assert_eq!(cached(&w).map(|a| a.tick), Some(fresh_tick), "the cache is primed with it");
        assert_eq!(axiom_sdk_core::send::tvl_reading_short(
            ciborium::from_reader(w.last_receipt().unwrap()).ok().as_ref(), carried.as_ref()), None,
            "Core's floor is cleared by what the round will carry");
    }

    /// The common path is unchanged: a cached reading that already clears the
    /// floor (exactly AT it — Core's boundary is `cur >= prev + floor`) costs NO
    /// Nabla query. A receipt without an `oods_flag`, a `tick == 0` scar flag,
    /// and no cached reading are Core's own skips ⇒ no query either.
    /// MUTATION (run 2026-09-29): always fetch (drop the `tvl_reading_short`
    /// early return) ⇒ red at "no extra fetch".
    #[test]
    fn tvl_gate_no_extra_fetch_when_cached_reading_clears() {
        let addrs = ["n1:1".to_string()];
        let mut w = tvl_wallet("tvl-fresh", real_floor());
        let mock = OodsMock::new(Some(real_floor() + 999));
        let mut carried = cached(&w);
        super::tvl_oods_gate(&mut w, &mock, &addrs, &[], &mut carried, false).unwrap();
        assert_eq!(mock.calls(), 0, "no extra fetch when the cache clears");
        assert_eq!(carried.as_ref().map(|a| a.tick), Some(real_floor()), "the cached reading is carried");
        // No cached reading at all: Core defers TVL ⇒ nothing to do.
        let mut none = None;
        super::tvl_oods_gate(&mut w, &mock, &addrs, &[], &mut none, false).unwrap();
        assert!(none.is_none());
        // A tick-0 recovery-scar prev flag: Core skips ⇒ no query.
        let mut r = zeroed_receipt();
        r.oods_flag = Some(axiom_core_logic::types::OodsFlag { tick: 0, oods_size: 0, healthy: false });
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        w.set_last_receipt(Some(b));
        let mut stale = Some(oods_reading(1));
        super::tvl_oods_gate(&mut w, &mock, &addrs, &[], &mut stale, false).unwrap();
        assert_eq!(mock.calls(), 0, "Core's skips cost no query");
    }

    /// The fresh reading is STILL inside the floor (the wallet retried too soon):
    /// a retryable `TxVelocityWait` (RetryAfter = floor − fresh tick) BEFORE any
    /// witness request — nothing reaches the outbox — after exactly ONE query
    /// (never loops). No node answering is the same wait with `Retry`. A reading
    /// the stake-lock branch already fetched is never fetched twice.
    /// MUTATION (run 2026-09-29): carry the short fresh reading instead of
    /// refusing (`Some(f) =>` arm for any tick) ⇒ red at "still inside".
    #[test]
    fn tvl_gate_refuses_retryable_without_witness_round_when_fresh_still_inside_floor() {
        let addrs = ["n1:1".to_string(), "n2:2".to_string()];
        let mut w = tvl_wallet("tvl-inside", PREV_TICK);
        let mock = OodsMock::new(Some(real_floor() - 15));
        let mut carried = cached(&w);
        let err = super::tvl_oods_gate(&mut w, &mock, &addrs, &[], &mut carried, false)
            .expect_err("still inside the floor: refuse");
        assert_eq!(err.code, ErrorCode::TxVelocityWait);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::RetryAfter(15));
        assert!(err.message.contains("retry_after=15"), "Python sees only the message: {}", err.message);
        assert_eq!(mock.calls(), 1, "one reading decides — never loops over nodes");
        assert_eq!(carried.as_ref().map(|a| a.tick), Some(PREV_TICK), "the stale reading is not replaced");
        for sub in ["new", "tmp"] {
            let n = std::fs::read_dir(format!("{}/outbox/{sub}", w.dir())).map(|d| d.count()).unwrap_or(0);
            assert_eq!(n, 0, "no witness request may be written (outbox/{sub})");
        }
        // No node answers: the same wait, plain Retry, every address tried once.
        let down = OodsMock::new(None);
        let err = super::tvl_oods_gate(&mut w, &down, &addrs, &[], &mut carried, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::TxVelocityWait);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::Retry);
        assert_eq!(down.calls(), 2);
        // Stake-lock branch already fetched fresh: no second fetch.
        let never = OodsMock::new(Some(real_floor() + 99));
        let err = super::tvl_oods_gate(&mut w, &never, &addrs, &[], &mut carried, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::TxVelocityWait);
        assert_eq!(never.calls(), 0);
    }

    // ── KI#239 — the claim round carries the attested tick Core requires ──

    /// A prior witness sig carrying its validator certificate (`with_vbc`) — what
    /// every witness of a certificate round (`request_vbc`) puts on the receipt.
    fn witness_sig(with_vbc: bool) -> axiom_core_logic::types::WitnessSig {
        use axiom_core_logic::types::{VBCProofBundle, WitnessSig, VBC};
        let vbc = VBC {
            genesis_lineage: [0u8; 32], network_size_baseline: 0, baseline_tick: 0, version: 9,
            validator_id: [7u8; 32], subject_pubkey_sphincs: vec![7u8; 32],
            subject_pubkey_dilithium: vec![], subject_pubkey_ed25519: vec![7u8; 32],
            pgp_fingerprint: vec![], node_name: String::new(), proof_cap: String::new(),
            issued_at: 1, expires_at: u64::MAX, chain_depth: 0, issuer_set: vec![], signatures: vec![],
            max_tx: 0, founding_vbc_hash: [0u8; 32], nabla_registration: None,
        };
        WitnessSig {
            validator_id: [7u8; 32], validator_pk: vec![7u8; 32],
            vbc_bundle: with_vbc.then(|| VBCProofBundle {
                target_vbc: vbc, supporting_vbcs: vec![], candidacy_pulse: None, renewal_work_receipt: None,
            }),
            carrier_type: "tot".into(), carrier_address: "v".into(), signature: vec![7u8; 64],
            execution_proof: Vec::new(), proof_type: 1, availability_attestation: None,
            validator_hints: Vec::new(), fact_signature: None, checkpoint_sig: None,
            receipt_signature: None, receipt_commitment_sig: None, rate_bps: 0, slot_amount: 0,
        }
    }

    /// The live KI#239 shape: a subsidy claimant straight after `request_vbc` —
    /// its last receipt is the certificate round's (witnesses carry VBCs,
    /// `oods_flag.tick = PREV_TICK`) and its cache holds THAT round's reading
    /// (`validator_join.rs` primes it), i.e. `cached_tick == PREV_TICK`.
    fn claimant_after_cert_round(tag: &str, cached: Option<u64>) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let mut w = wave5_send_wallet(tag, vec![]);
        let mut r = zeroed_receipt();
        r.oods_flag = Some(axiom_core_logic::types::OodsFlag { tick: PREV_TICK, oods_size: 10, healthy: true });
        r.witness_sigs = vec![witness_sig(true), witness_sig(true), witness_sig(true)];
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        w.set_last_receipt(Some(b));
        if let Some(t) = cached {
            let mut c = Vec::new();
            ciborium::into_writer(&oods_reading(t), &mut c).unwrap();
            w.set_last_oods_attestation(Some(c));
        }
        w
    }

    /// KI#239 — measured live 2026-10-01 (trustmesh 9ec3e5aa, stake_floor_gate):
    /// the tier-3 claim after the certificate round was refused at hop 1 with
    /// `E_VBC_NO_ATTESTED_TICK`, because `fund_genesis` hardcoded `None`. The
    /// claim must carry a reading — and, being a TVL-measured kind whose cached
    /// reading IS the certificate round's tick, a FRESH one past the floor (one
    /// Nabla query), which is also primed into the cache.
    /// MUTATION (run 2026-10-01): `claim_round_reading` → `return Ok(None)` (the
    /// old "genesis claim exempt" premise) ⇒ red at "must carry a reading".
    #[test]
    fn ki239_subsidy_claim_after_certificate_round_carries_an_attested_tick() {
        let mut w = claimant_after_cert_round("ki239-claim", Some(PREV_TICK));
        let addr = w.address().unwrap();
        assert!(axiom_sdk_core::send::round_needs_attested_tick(&addr, &addr,
            &[ciborium::from_reader(w.last_receipt().unwrap()).unwrap()]),
            "precondition: Core refuses this round without a reading");
        let fresh_tick = real_floor() + 3;
        let mock = OodsMock::new(Some(fresh_tick));
        let carried = super::claim_round_reading(&mut w, &mock, &["n1:1".to_string()], &addr)
            .expect("past the floor: the claim proceeds");
        assert_eq!(carried.as_ref().map(|a| a.tick), Some(fresh_tick),
            "must carry a reading — the fresh one that clears §23.15");
        assert_eq!(mock.calls(), 1, "exactly one Nabla query");
        assert_eq!(cached(&w).map(|a| a.tick), Some(fresh_tick), "the cache is primed with it");
    }

    /// The genesis airdrop (a wallet's FIRST move, no prev receipts) is unchanged:
    /// no reading, no Nabla IO — even with a reading cached. Prior witnesses
    /// without certificates are likewise not judged by Core ⇒ no reading.
    /// MUTATION (run 2026-10-01): skip the `round_needs_attested_tick` early
    /// return (always carry) ⇒ red at "first move carries none".
    #[test]
    fn ki239_first_move_genesis_claim_carries_no_reading() {
        let mut w = wave5_send_wallet("ki239-genesis", vec![]);
        let mut c = Vec::new();
        ciborium::into_writer(&oods_reading(PREV_TICK), &mut c).unwrap();
        w.set_last_oods_attestation(Some(c));
        let addr = w.address().unwrap();
        let mock = OodsMock::new(Some(real_floor() + 99));
        assert!(super::claim_round_reading(&mut w, &mock, &["n1:1".to_string()], &addr).unwrap().is_none(),
            "first move carries none");
        assert_eq!(mock.calls(), 0, "no Nabla IO for a genesis airdrop");
        let mut r = zeroed_receipt();
        r.witness_sigs = vec![witness_sig(false); 3];
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        w.set_last_receipt(Some(b));
        assert!(super::claim_round_reading(&mut w, &mock, &["n1:1".to_string()], &addr).unwrap().is_none());
        assert_eq!(mock.calls(), 0);
    }

    /// Refusals happen BEFORE any witness IO and are retryable: nothing cached and
    /// no Nabla answers ⇒ `NetworkTimeout` (Retry); the fresh reading still inside
    /// the §23.15 floor (claim sent seconds after the certificate round) ⇒
    /// `TxVelocityWait` with the exact wait, after ONE query (never a loop).
    #[test]
    fn ki239_claim_refuses_retryable_without_a_usable_reading() {
        let addrs = ["n1:1".to_string(), "n2:2".to_string()];
        let mut w = claimant_after_cert_round("ki239-down", None);
        let addr = w.address().unwrap();
        let down = OodsMock::new(None);
        let err = super::claim_round_reading(&mut w, &down, &addrs, &addr).unwrap_err();
        assert_eq!(err.code, ErrorCode::NetworkTimeout);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::Retry);
        assert_eq!(down.calls(), 2, "every address tried once");
        assert!(cached(&w).is_none(), "nothing cached on failure");

        let mut w = claimant_after_cert_round("ki239-soon", Some(PREV_TICK));
        let addr = w.address().unwrap();
        let soon = OodsMock::new(Some(real_floor() - 9));
        let err = super::claim_round_reading(&mut w, &soon, &addrs, &addr).unwrap_err();
        assert_eq!(err.code, ErrorCode::TxVelocityWait);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::RetryAfter(9));
        assert_eq!(soon.calls(), 1);
        for sub in ["new", "tmp"] {
            let n = std::fs::read_dir(format!("{}/outbox/{sub}", w.dir())).map(|d| d.count()).unwrap_or(0);
            assert_eq!(n, 0, "no witness request may be written (outbox/{sub})");
        }
    }

    // ── KI#239 residual — an ordinary send with NO cached reading ──

    fn last_prev(w: &crate::Wallet<crate::FsStorage, crate::DesktopPlatform>) -> Vec<axiom_core_logic::types::Receipt> {
        w.last_receipt().and_then(|b| ciborium::from_reader(b).ok()).into_iter().collect()
    }
    const BOB: &str = "bob@axiom.internal/x";

    /// KI#239 residual — a RESTORED wallet (cache `None`) whose last receipt's
    /// witnesses carry VBCs: Core refuses the round without a reading, so the
    /// send fetches ONE fresh reading, carries it and primes the cache, and
    /// reports it fresh (the TVL step must not fetch again).
    /// MUTATION (run 2026-10-02): `ensure_required_reading` returns `Ok(false)`
    /// before the fetch ⇒ red at "fetched fresh".
    #[test]
    fn ki239r_send_with_empty_cache_fetches_required_reading() {
        let mut w = claimant_after_cert_round("ki239r-empty", None);
        let addr = w.address().unwrap();
        let prev = last_prev(&w);
        assert!(axiom_sdk_core::send::round_needs_attested_tick(&addr, BOB, &prev),
            "precondition: Core refuses this send without a reading");
        let mock = OodsMock::new(Some(real_floor() + 3));
        let mut carried = None;
        let fresh = super::ensure_required_reading(&mut w, &mock, &["n1:1".to_string()], &addr, BOB, &prev, &mut carried)
            .expect("a node answered");
        assert!(fresh, "fetched fresh");
        assert_eq!(mock.calls(), 1, "exactly one Nabla query");
        assert_eq!(carried.as_ref().map(|a| a.tick), Some(real_floor() + 3), "the round carries it");
        assert_eq!(cached(&w).map(|a| a.tick), Some(real_floor() + 3), "the cache is primed with it");
        // The TVL step after it sees a fresh reading that clears: no second query.
        super::tvl_oods_gate(&mut w, &mock, &["n1:1".to_string()], &[], &mut carried, fresh).unwrap();
        assert_eq!(mock.calls(), 1, "never fetched twice in one send");
    }

    /// Zero Nabla IO when a reading is already carried — the cache, the stake-lock
    /// fetch, or an INJECTED adversary reading (chaos; never overwritten, so the
    /// tampered bytes still reach Core) — and when Core does not judge the round on
    /// an attested tick: prior witnesses without VBCs, a first move, an Ark endpoint.
    /// MUTATION (run 2026-10-02): drop the predicate (always fetch when nothing
    /// is carried) ⇒ red at "unjudged: no IO"; drop the `carried.is_some()`
    /// short-circuit ⇒ red at "a carried reading is never replaced".
    #[test]
    fn ki239r_cached_or_unjudged_round_costs_no_io() {
        let addrs = ["n1:1".to_string()];
        let mock = OodsMock::new(Some(real_floor() + 99));
        // Carried (cached / injected): untouched, even though Core requires one.
        let mut w = claimant_after_cert_round("ki239r-cached", Some(PREV_TICK));
        let addr = w.address().unwrap();
        let prev = last_prev(&w);
        let mut injected = Some(oods_reading(1));
        injected.as_mut().unwrap().nabla_node_pk = [0xAB; 32];
        assert!(!super::ensure_required_reading(&mut w, &mock, &addrs, &addr, BOB, &prev, &mut injected).unwrap());
        assert_eq!(injected.as_ref().map(|a| (a.tick, a.nabla_node_pk)), Some((1, [0xAB; 32])),
            "a carried reading is never replaced");
        assert_eq!(cached(&w).map(|a| a.tick), Some(PREV_TICK), "the cache is untouched");
        // Unjudged rounds with nothing carried.
        let mut r = zeroed_receipt();
        r.witness_sigs = vec![witness_sig(false); 3];
        let mut none = None;
        assert!(!super::ensure_required_reading(&mut w, &mock, &addrs, &addr, BOB, &[r], &mut none).unwrap());
        assert!(!super::ensure_required_reading(&mut w, &mock, &addrs, &addr, BOB, &[], &mut none).unwrap());
        let ark = axiom_core_logic::wallet_id::generate_all_wallet_ids("ark@axiom.internal", "42", &[0x5A; 32]).unwrap()
            .into_iter().find(|(_, k, _, _)| *k == axiom_core_logic::wallet_id::K_ARK).map(|(a, _, _, _)| a).unwrap();
        assert!(!super::ensure_required_reading(&mut w, &mock, &addrs, &addr, &ark, &prev, &mut none).unwrap());
        assert!(none.is_none());
        assert_eq!(mock.calls(), 0, "unjudged: no IO");
    }

    /// No node answers ⇒ retryable `NetworkTimeout` BEFORE any witness IO: every
    /// address asked once, nothing carried, cache still `None`, outbox empty.
    /// MUTATION (run 2026-10-02): map the fetch failure to `Ok(false)` (carry
    /// nothing, proceed) ⇒ red at "fails closed".
    #[test]
    fn ki239r_required_reading_unavailable_fails_closed() {
        let addrs = ["n1:1".to_string(), "n2:2".to_string()];
        let mut w = claimant_after_cert_round("ki239r-down", None);
        let addr = w.address().unwrap();
        let prev = last_prev(&w);
        let down = OodsMock::new(None);
        let mut carried = None;
        let err = super::ensure_required_reading(&mut w, &down, &addrs, &addr, BOB, &prev, &mut carried)
            .expect_err("fails closed");
        assert_eq!(err.code, ErrorCode::NetworkTimeout);
        assert_eq!(err.recovery, axiom_sdk_core::Recovery::Retry);
        assert_eq!(down.calls(), 2, "every address tried once");
        assert!(carried.is_none() && cached(&w).is_none(), "nothing carried, nothing cached");
        for sub in ["new", "tmp"] {
            let n = std::fs::read_dir(format!("{}/outbox/{sub}", w.dir())).map(|d| d.count()).unwrap_or(0);
            assert_eq!(n, 0, "no witness request may be written (outbox/{sub})");
        }
    }

    /// Which `send_imperative` entries may fetch the required reading: a plain
    /// send / scar re-initiation / emission claim may; a RESUME (carries the
    /// reading its sigs were made with), a CERTIFICATE REQUEST (`request_vbc`
    /// primed the reading its baseline is stamped from — a swapped reading is
    /// refused by the issuers) and an injected adversary reading may not.
    /// MUTATION (run 2026-10-02): drop the `vbc_request` clause ⇒ red at
    /// "certificate request".
    #[test]
    fn ki239r_fetch_guard_excludes_resume_vbc_request_and_injection() {
        assert!(super::send_may_fetch_required_reading(false, false, false), "plain / scar retry / emission claim");
        assert!(!super::send_may_fetch_required_reading(true, false, false), "resume");
        assert!(!super::send_may_fetch_required_reading(false, true, false), "certificate request");
        assert!(!super::send_may_fetch_required_reading(false, false, true), "injected reading");
    }

    /// KI#251 — the claim's SEND commit refuses a receipt that binds a CREDITED
    /// balance (the pre-KI#251 Core shape: `state_hash` over balance = amount)
    /// with `FactChainCorrupted`, mutating nothing; the receipt Core produces
    /// now (balance 0, UNCHANGED — YP §17.11.2 step 3) commits.
    /// MUTATION (m5): delete the `assert_receipt_anchors_state` call in
    /// `commit_claim_send` ⇒ the credited receipt commits ⇒ RED.
    #[test]
    fn ki251_claim_send_commit_refuses_a_credited_receipt() {
        let mut w = wave5_send_wallet("ki251-claim", vec![]);
        let amount = axiom_core_logic::types::GENESIS_CLAIM_AMOUNT;
        let produced = [0x5Eu8; 32];
        let receipt = |balance: u64| {
            let state_hash = axiom_core_logic::compute::compute_state_hash(
                w.public_key(), balance, 1, 0, 0, 0, 0, &axiom_core_logic::types::WalletFormat::CURRENT);
            let r = axiom_core_logic::receipt::build_send_receipt(axiom_core_logic::receipt::SendReceiptInputs {
                txid: [0x51; 32], state_hash, produced_state_id: produced, new_wallet_seq: 1,
                commitment_hash: [0x52; 32], epoch: 0, witness_sigs: vec![], required_k: 3,
                core_id: [0u8; 32], is_dev_class: true, oods_flag: None, confidence_index: None,
            });
            let mut b = Vec::new();
            ciborium::into_writer(&r, &mut b).unwrap();
            b
        };
        let chain = {
            let link = axiom_core_logic::types::FactLink {
                tx_id: [0x51; 32], previous_state_id: [0x0E; 32], new_state_id: produced, amount,
                required_k: 3, tick: 0, witnesses: Vec::new(), nabla_confirmation: None, burn_proof: None,
                burn_target_tx_id: None, sender_anchor: None, is_dev_class: true, recall_proof: None,
                out_of_order_confirmation: None, inherited_scar_txids: Vec::new(),
                inherited_scar_resolutions: Vec::new(), receiver_witness: None,
            };
            let mut b = Vec::new();
            ciborium::into_writer(&axiom_core_logic::types::FactChain { checkpoint: None, links: vec![link] }, &mut b).unwrap();
            b
        };
        let (credited, unchanged) = (receipt(amount), receipt(0));
        let before = w.state_id().to_vec();
        let err = super::commit_claim_send(&mut w, produced.to_vec(), 1, credited, chain.clone())
            .expect_err("a receipt binding a send-side CREDIT must be refused");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);
        assert_eq!(w.state_id(), before.as_slice(), "nothing mutated");
        assert_eq!((w.balance(), w.wallet_seq()), (0, 0), "nothing mutated");

        super::commit_claim_send(&mut w, produced.to_vec(), 1, unchanged, chain)
            .expect("the unchanged-balance receipt anchors the committed 0");
        assert_eq!((w.balance(), w.wallet_seq(), w.state_id()), (0, 1, produced.as_slice()));
    }
}

#[cfg(test)]
mod ki234_predispatch_uses_core_scar_rule {
    use axiom_core_logic::types::{FactChain, FactLink, NablaConfirmation};

    #[test]
    fn inherited_only_scar_forbids_parallel_predispatch() {
        let base = std::env::temp_dir().join(format!("axm-ki234-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create(
            "w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap();
        // A REGISTERED link (confirmation present) that inherited one UNRESOLVED
        // origin — the fork gate's Q after redeeming its fork cheque.
        let link = FactLink {
            tx_id: [1; 32], previous_state_id: [0u8; 32], new_state_id: [2; 32],
            amount: 500, required_k: 3, tick: 0, witnesses: Vec::new(),
            nabla_confirmation: Some(NablaConfirmation {
                nabla_node_id: [3; 32], nabla_signature: vec![4; 64], root_hash: [5; 32],
                ..Default::default()
            }),
            burn_proof: None, burn_target_tx_id: None,
            sender_anchor: None, is_dev_class: true, recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: vec![[9; 32]], inherited_scar_resolutions: Vec::new(),
            receiver_witness: None,
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&FactChain { checkpoint: None, links: vec![link] }, &mut cbor).unwrap();
        w.set_fact_chain(Some(cbor)).unwrap();
        assert!(axiom_core_logic::fact::link_is_scarred(
            &ciborium::from_reader::<FactChain, _>(w.fact_chain().unwrap()).unwrap().links[0]),
            "fixture: Core counts the inherited-only link as scarred");
        assert!(!super::predispatch_allowed_by_scars(&w),
            "a wallet whose only scar is INHERITED must take the sequential path (one gate, one passcode)");
        let _ = std::fs::remove_dir_all(&base);
    }
}

// ── KI#256 — the stored CLARA attestation: ONE writer, ONE reader, ONE attach rule ──
//
// Store (heal.rs `stored_clara_attestation_from_registered`) → read
// (`decode_stored_clara_attestation`) → attach (`clara_attestation_for_tx`) in
// BOTH witness-payload builders. Core's acceptance of the attached shape is
// pinned in `core/logic/tests/signing_integration.rs` (`ki256_cl2_*`).
//
// Mutations (run 2026-10-02, each reverted):
//   (i)   writer back to `ciborium::into_writer(&body)` (the KI#256 defect)
//         → `ki256_registered_body_stores_the_typed_attestation` RED.
//   (ii)  `clara_attestation_for_tx` drops the `healed_to == consumed` filter
//         → `ki256_v3_payload_carries_attestation_only_on_the_consuming_tx` and
//         `ki256_heal_payload_applies_the_same_rule` RED.
//   (iii) v3 builder back to `decode_stored_clara_attestation` without the rule
//         → `ki256_v3_payload_carries_attestation_only_on_the_consuming_tx` RED.
#[cfg(test)]
mod ki256_clara_attestation_store_and_attach {
    use axiom_core_logic::types::{ClaraAttestation, Transaction, WalletFormat, WitnessRequest};

    const WALLET_PK: [u8; 32] = [0x11; 32];
    const HEALED_TO: [u8; 32] = [0x22; 32];

    fn att() -> ClaraAttestation {
        ClaraAttestation {
            wallet_pk: WALLET_PK,
            healed_from_state_id: [0x33; 32],
            healed_to_state_id: HEALED_TO,
            healed_at_seq: 7,
            healed_balance: 1_234,
            heal_txid: [0x44; 32],
            garbage_state_ids: vec![[0x55; 32], [0x56; 32]],
            bloom_era_id: 3,
            bloom_era_root: [0x66; 32],
            nabla_tick: 1_777_000_000,
            nabla_node_pk: [0x77; 32],
            nabla_signature: vec![0x88; 64],
            nbc_issuer_pk: vec![0x99; 32],
            nbc_signature: vec![0xAA; 16],
            nbc_commitment: vec![0xBB; 40],
        }
    }

    /// The REGISTERED body exactly as the walk sees it: the `RegisterClaraResponse`
    /// value under the `WireMessage` envelope key, after a CBOR round trip.
    fn registered_body() -> ciborium::Value {
        let resp = axiom_core_logic::wire_client::RegisterClaraResponse {
            status: "REGISTERED".into(),
            attestation: Some(att()),
            confirmation_root_hash: vec![1; 32],
            confirmation_tick: 9,
            confirmation_node_id: vec![2; 32],
            error_code: String::new(),
            error_reason: String::new(),
        };
        let mut b = Vec::new();
        ciborium::into_writer(&resp, &mut b).unwrap();
        ciborium::from_reader(b.as_slice()).unwrap()
    }

    fn tx_consuming(consumed: [u8; 32]) -> Transaction {
        Transaction {
            consumed_state_id: consumed,
            client_pk: WALLET_PK.to_vec(),
            wallet_seq: 8,
            amount: 100,
            ..Default::default()
        }
    }

    fn stored() -> Vec<u8> {
        crate::heal::stored_clara_attestation_from_registered(&registered_body()).unwrap()
    }

    fn v3_payload(tx: &Transaction, clara: Option<&[u8]>) -> WitnessRequest {
        let bytes = super::build_witness_payload_cbor_v3(
            &tx.to_canonical_cbor_value(), &[], &[],
            1_234, 0, 0, 0, 0, WalletFormat::CURRENT, 100,
            None, None, clara, None, None, None, None, None, None, Vec::new(),
        ).unwrap();
        ciborium::from_reader(bytes.as_slice()).unwrap()
    }

    #[test]
    fn ki256_registered_body_stores_the_typed_attestation() {
        let bytes = stored();
        let back = super::decode_stored_clara_attestation(&bytes)
            .expect("the ONE reader must decode what the ONE writer stored");
        assert_eq!(back.healed_to_state_id, HEALED_TO);
        assert_eq!(back.healed_at_seq, 7);
        assert_eq!(back.healed_balance, 1_234);
        assert_eq!(back.garbage_state_ids, vec![[0x55; 32], [0x56; 32]]);
        assert_eq!(back.nabla_signature, vec![0x88; 64]);
        assert_eq!(bytes, super::encode_stored_clara_attestation(&att()),
            "stored bytes are the typed attestation's CBOR, nothing around it");
    }

    #[test]
    fn ki256_registered_without_attestation_is_refused() {
        let mut v = registered_body();
        if let ciborium::Value::Map(m) = &mut v {
            m.retain(|(k, _)| k.as_text() != Some("attestation"));
        }
        assert!(crate::heal::stored_clara_attestation_from_registered(&v).is_err());
    }

    /// A wallet still holding the pre-fix wrapper bytes: reads as `None`, no panic,
    /// and nothing rides the witness request (no migration shim).
    #[test]
    fn ki256_old_wrapper_bytes_read_as_none() {
        let mut old = Vec::new();
        ciborium::into_writer(&registered_body(), &mut old).unwrap();
        assert!(super::decode_stored_clara_attestation(&old).is_none());
        let req = v3_payload(&tx_consuming(HEALED_TO), Some(&old));
        assert!(req.clara_attestation.is_none());
    }

    #[test]
    fn ki256_v3_payload_carries_attestation_only_on_the_consuming_tx() {
        let bytes = stored();
        // The send right after the CLARA heal consumes healed_to → carried.
        let req = v3_payload(&tx_consuming(HEALED_TO), Some(&bytes));
        let carried = req.clara_attestation.expect("post-heal send must carry the attestation");
        assert_eq!(carried.healed_to_state_id, HEALED_TO);
        assert_eq!(carried.nabla_signature, vec![0x88; 64]);
        // Any later tx (the wallet moved past healed_to) → NOT carried: Core would
        // refuse it E_CLARA_STATE_NOT_GARBAGE at every fresh validator.
        let req = v3_payload(&tx_consuming([0x23; 32]), Some(&bytes));
        assert!(req.clara_attestation.is_none(), "stale attestation must not ride");
        // Another wallet's tx → NOT carried.
        let mut other = tx_consuming(HEALED_TO);
        other.client_pk = vec![0x12; 32];
        assert!(v3_payload(&other, Some(&bytes)).clara_attestation.is_none());
    }

    #[test]
    fn ki256_heal_payload_applies_the_same_rule() {
        let bytes = stored();
        let build = |tx: &Transaction| -> WitnessRequest {
            let b = super::build_witness_payload_for_heal(
                &tx.to_canonical_cbor_value(), &[],
                1_234, 0, 0, 0, 0, WalletFormat::CURRENT, 100,
                None, Some(&bytes), &[], None, None, None, None, Vec::new(),
            );
            ciborium::from_reader(b.as_slice()).unwrap()
        };
        assert!(build(&tx_consuming(HEALED_TO)).clara_attestation.is_some());
        assert!(build(&tx_consuming([0x23; 32])).clara_attestation.is_none());
    }
}
