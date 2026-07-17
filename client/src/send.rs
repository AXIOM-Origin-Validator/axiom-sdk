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
use axiom_sdk_core::send::{
    build_signing_message, build_signing_message_full,
    compute_owner_proof, compute_genesis_state_id,
};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::types::SendResult;
use axiom_sdk_core::Wallet;
use axiom_sdk_core::constants::{DUST_THRESHOLD, K_DEFAULT};

use crate::outbox::write_outbox_eml;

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

/// Filter a `(name, email)` validator list to those the wallet can
/// actually deliver a witness request to, given its carrier
/// preference.
///
/// This is a real reachability constraint, not a nicety. In the
/// dev/FATMAMA environment the SDK's outbound path is
/// outbox → Kiddo → FATMAMA SMTP, and FATMAMA is NOT a general MTA —
/// it routes only addresses registered in its table, i.e. the
/// validators that advertise a `fatmama:` carrier. A witness request
/// addressed to a validator with no matching carrier is undeliverable;
/// selecting it strands the witness round in a full-timeout. So the
/// candidate set handed to `select_validators` MUST be pre-filtered.
///
/// A validator passes if it advertises a carrier whose scheme is in
/// the carrier preference (`runtime::get_carrier_preference()`, default
/// `["fatmama"]`). Setting the preference to `["email"]` makes this a
/// no-op (every validator has an `email:` carrier) — the escape hatch
/// for a real-SMTP deployment. An empty preference also disables the
/// filter, and so does an uninitialised runtime (carrier data
/// unavailable — tests / tooling that bypass `setup()`).
fn carrier_reachable_validators(
    validators: &[([u8; 32], String, u32)],
) -> Vec<([u8; 32], String, u32)> {
    let prefs = crate::runtime::get_carrier_preference();
    if prefs.is_empty() || !crate::runtime::is_initialized() {
        return validators.to_vec();
    }
    let rt = crate::runtime::runtime();
    validators
        .iter()
        .filter(|(vid, _, _)| {
            rt.validator_by_id(vid)
                .is_some_and(|v| prefs.iter().any(|scheme| v.carrier(scheme).is_some()))
        })
        .cloned()
        .collect()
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
    send_imperative(wallet, to, amount, nabla, config, None, None, None)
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

/// A send paused by the scar-consent gate, awaiting the receiver's passcode.
/// serde-CBOR at `{wallet_dir}/scar_pending/current.cbor`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct PendingScarSend {
    pub format_version: u16,
    /// Txid of the paused tx (passcode-independent) — the validator's
    /// stored-passcode key. Hex of this is what the app shows the user.
    pub txid: [u8; 32],
    /// Staleness guards (same rule as PendingRound).
    pub consumed_state_id: Vec<u8>,
    pub wallet_seq: u64,
    /// Original call context — re-initiation rebuilds the tx from these
    /// plus the pinned nonce/epoch below.
    pub to: String,
    pub receiver_address: Option<String>,
    pub amount: u64,
    pub reference: String,
    /// Pinned txid inputs: reusing these (with the unchanged
    /// consumed_state_id above) reproduces the same txid.
    pub nonce: u64,
    pub epoch: u64,
    /// The validator that fired the gate (stored the passcode + notified
    /// the receiver). Re-initiation routes to it FIRST — it is the only
    /// validator that can verify the passcode; the voucher it issues then
    /// clears the round's other overlapped hops (YPX-001 §1.5.1).
    pub gate_validator_id: [u8; 32],
    pub created_at_secs: u64,
}

const PENDING_SCAR_SEND_FORMAT_VERSION: u16 = 2;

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

/// Internal: pinned re-initiation context threaded into `send_imperative`.
struct ScarRetry {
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
    let result = send_imperative(wallet, &to, amount, nabla, &cfg, None, Some(pr), None)?;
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
    let result = match send_imperative(wallet, to, amount, nabla, &cfg, Some(&mut tx_cbor), None, None) {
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

fn send_imperative<S: Storage, P: Platform, N: axiom_sdk_core::traits::NablaTransport>(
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
) -> SdkResult<SendResult> {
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
    // Drop validators the wallet's carrier can't reach (see
    // `carrier_reachable_validators`). Selecting an unreachable
    // validator strands the witness round in a timeout.
    config.validators = carrier_reachable_validators(&config.validators);
    let config = &config;

    // ── YPX-021 §8.2: the OODS reading rides the register RESPONSE ─────
    // The client does NOT separately query Nabla for it (AXIOM Origin 2026-07-03):
    // the previous register cached the writer's signed reading on the wallet;
    // carry that cached reading into THIS send's Core inputs so all k
    // validators bind the same flag into receipt_commitment. `None` until the
    // first register completes (flagless receipts are legal — Phase 1).
    // `mut` is consumed only by the `chaos`-gated OODS-inject block below;
    // without that feature the binding is read-only.
    #[cfg_attr(not(feature = "chaos"), allow(unused_mut))]
    let mut oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation> =
        wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok());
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
    // (OODS flag is stamped by Core CL3 from the carried attestation; the SDK no longer
    // needs a local copy now that partial-receipt synthesis is gone.)
    if oods_attestation.is_none() {
        eprintln!("[YPX-021] no cached OODS reading yet (no prior register) — \
                   this send's receipt will carry no health flag (Phase 1)");
    }

    // ── Validate ────────────────────────────────────────────────
    if amount < DUST_THRESHOLD {
        return Err(SdkError::fatal(
            ErrorCode::DustAmount,
            format!("Amount {} below dust threshold {}", amount, DUST_THRESHOLD),
        ));
    }
    if wallet.balance() < amount {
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
        let summary = crate::registration::complete_pending_registrations(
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

    // YPX-001 §1.5.1a — resolve INHERITED scars (pull-based): fetch the
    // origin txids' Nabla attestations (re-registered or BURNED) and
    // splice verified resolutions. Runs before the witness round so a
    // freshly-resolved chain doesn't re-gate at the consent check.
    let inherited_resolved = crate::nabla::resolve_inherited_scars(
        wallet, nabla, &config.nabla_addresses,
    );
    if inherited_resolved > 0 {
        eprintln!("[send] inherited-scar sweep: {} resolution(s) applied", inherited_resolved);
    }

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
    let k = match axiom_sdk_core::wallet_id_extract_k(to) {
        Some(receiver_k) => receiver_k,
        None => config.k, // fallback for special addresses (BURN, DEED, etc.)
    };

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

            let sig_msg = build_signing_message(
                wallet.state_id(), wallet_seq, &sender_addr, to,
                amount, &config.reference, nonce, epoch, false,
            );
            let client_sig = wallet.sign(&sig_msg)?;
            let owner_proof = compute_owner_proof(wallet.private_key(), &sig_msg)?;

            // Build the tx dict as CBOR map. `receiver_address` (YP §16.14.11)
            // is the optional cheque-delivery email override; signature already
            // binds to receiver_wallet_id, not receiver_address, so threading
            // this in after sig construction is correct. `scar_passcode` is
            // likewise outside the signing message (consent token, verified
            // against Lambda storage — not client-authenticated data).
            (build_tx(
                wallet.state_id(), wallet.public_key(), wallet_seq,
                &sender_addr, to, amount, &config.reference, nonce, epoch,
                &client_sig, &owner_proof,
                config.receiver_address.as_deref(),
                scar_retry.as_ref().map(|sr| sr.passcode),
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

    // YPX-022 RECALL: cache this send's serde-CBOR so a partial/undersized send can be
    // recalled — read via wallet.last_send_tx_cbor() to feed recall(failed_send_tx).
    {
        let mut tx_cbor = Vec::new();
        if ciborium::into_writer(&tx_struct, &mut tx_cbor).is_ok() {
            wallet.set_last_send_tx_cbor(Some(tx_cbor));
        }
    }

    let tx = tx_struct.to_canonical_cbor_value();

    // ── Select validators (YPX-007 §8.2 tier-aware) ────────────
    let available_ids: Vec<[u8; 32]> = config.validators.iter()
        .map(|(id, _, _)| *id).collect();
    // Parallel proof_caps slice: look up each validator's declared
    // capability from runtime. Unknown id defaults to Dmap (safe
    // default — overstates ZKP scarcity, never understates).
    let proof_caps: Vec<axiom_sdk_core::ProofCap> = available_ids.iter()
        .map(|id| crate::runtime::runtime()
            .validator_by_id(id)
            .map(|v| v.proof_cap)
            .unwrap_or(axiom_sdk_core::ProofCap::Dmap))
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

    let mut selected_indices = match &resume {
        // Resume: pin the ORIGINAL round's validator set (ids → current
        // indices; ids are stable across hint refreshes, indices are not).
        // Skipping re-selection keeps the round's S-ABR overlap exactly as
        // the collected sigs witnessed it.
        Some(pr) => pr.validator_ids.iter()
            .filter_map(|vid| available_ids.iter().position(|a| a == vid))
            .collect::<Vec<usize>>(),
        None => axiom_sdk_core::send::select_validators(
            &available_ids, Some(&proof_caps), requires_zkp, k,
            &effective_prev_ids, &effective_blacklist,
            &seed,
        ),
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
        if let Some(lr_val) = receipt_bytes_to_cbor_value(lr_bytes) {
            prev_receipts_cbor.push(lr_val);
        }
    }
    // Also include any caller-provided prev_receipts
    for pr_bytes in &config.prev_receipts {
        if let Some(pr_val) = receipt_bytes_to_cbor_value(pr_bytes) {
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
        let tx_json = match cbor_value_to_json(&tx) {
            Ok(j) => j,
            Err(_) => serde_json::Value::Null,
        };
        let state_json = serde_json::json!({
            "public_key": wallet.public_key().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "balance": wallet.balance(),
            "state_id": wallet.state_id().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "wallet_seq": wallet.wallet_seq(),
            // YPX-020: replay the wallet's hibernation deadline so Core's §15
            // anchor re-derives the witnessed state_hash (which binds it) and
            // the CL2 gate rejects WalletHibernating while in-window.
            "hibernation_until": wallet.hibernation_until(),
        });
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
            None, &tx_json, &state_json,
            &prev_receipt_bytes,
            wallet.fact_chain(),
            Some(wallet.private_key()),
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
    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<HashMap<String, ciborium::Value>> = Vec::new();
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    // Flat append-only set of every witness request_id this round has ever
    // issued — the late-response sweep keys, persisted on a timeout.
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
        // round may already be complete.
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
                responses.push(resp_map);
                wallet.bump_send_progress_responded();
                if let Some(v) = vid {
                    crate::runtime::note_validators_witnessed(&[v]);
                }
                eprintln!(
                    "[send] resume: salvaged a late witness response ({} of {} sigs)",
                    accumulated_sigs.len(), k,
                );
            }
        }
    }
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
    // Resume: skip validators whose sig we already HOLD — matched by the
    // sig's own validator_id, NOT by prefix position (the late-response
    // sweep can fill hops out of order: hop 2's response may arrive while
    // hop 1's never does). A fully-swept round no-ops into finalize.
    let signed_validator_ids: Vec<[u8; 32]> = accumulated_sigs.iter()
        .filter_map(sig_value_validator_id)
        .collect();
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
            _offered_fee,
            fact_chain_for_payload,
            nabla_hint_for_payload,
            config.clara_attestation.as_deref(),
            Some(&cl1_proof),
            oods_attestation.as_ref(),
            scar_voucher.as_ref(),
        )?;

        // Wrap in email and deliver via KIDDO
        // Idempotent redelivery (the dup-redeem lesson — carriers are legally
        // at-least-once, handlers replay by request_id): a resumed hop that
        // was ALREADY delivered re-uses its original request_id, so a
        // validator that committed but whose response was lost REPLAYS its
        // cached witness response instead of rejecting the re-consume.
        // Fresh hops mint fresh ids. `issued_request_ids` stays hop-aligned
        // (index = hop) so a second resume keeps the same mapping.
        let request_id = resume.as_ref()
            .and_then(|pr| pr.request_ids.get(hop_i))
            .filter(|s| !s.is_empty())
            .cloned()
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
                dispatch_envelope_to_validator(wallet.storage_ref(), wallet.dir(), vid, &email)?;
                eprintln!(
                    "[CHAOS] send die-at-hop {die_at} mode=after — validator idx {idx} WITNESSED \
                     (request dispatched) but client ABANDONING before receive; {hop_i} \
                     witness(es) collected client-side (validator ledger ahead of client).",
                );
                break;
            }
        }

        let email = build_email(
            &config.from_email, validator_email,
            "witness", &request_id, &payload_cbor,
        );
        dispatch_envelope_to_validator(wallet.storage_ref(), wallet.dir(), vid, &email)?;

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
                    });
                    eprintln!(
                        "[send] hop {} timed out — round persisted as RESUMABLE                          ({} of {} sigs held; resume_send() sweeps late responses)",
                        hop_i, accumulated_sigs.len(), k,
                    );
                }
                return Err(SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!(
                        "{} — the round was saved and can be RESUMED: the witness has no                          expiry, so a response arriving after this timeout still counts                          (resume_send picks it up).",
                        e.message,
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
            return Err(SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!(
                    "Validator {} did not return witness_signature (code={:?}, error={:?})",
                    validator_email, rejection_code, error_msg,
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
    // CHAOS-FIX-C's old job (synthesize a partial so a chaos test could exercise
    // the heal-forward pipeline) is obsolete: partial commits no longer exist and
    // that pipeline is deleted. Blacklist the responders and fail clean.
    if (config.allow_undersized || cancelled)
        && accumulated_sigs.len() < k
        && !accumulated_sigs.is_empty()
    {
        // Identity-based, NOT positional (2026-07-07 review fix): a RESUMED
        // round fills hops out of order (the late-response sweep can salvage
        // hop 1 while hop 0 never answered), so `take(n)` over the ordered
        // set would poison the WRONG validators — corrupting the
        // poisoned_committers bookkeeping TX_HEAL feeds. Derive the actual
        // responders from the sigs themselves.
        let responder_ids: Vec<[u8; 32]> = accumulated_sigs.iter()
            .filter_map(sig_value_validator_id)
            .collect();
        for vid in &responder_ids {
            wallet.add_poisoned_committer(vid);
        }
        let _ = wallet.save();
        eprintln!(
            "[send] undersized/cancelled ({}/{} sigs) — quorum gate: no partial recorded, wallet stays at B; responders blacklisted",
            accumulated_sigs.len(), k,
        );
        // Issue 3: the responders were just blacklisted — resuming into a
        // poisoned set is a contradiction. The round ends here.
        discard_pending_round(wallet);
        return Err(SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!(
                "Send did not reach quorum ({} of {} validators) — no funds moved; retry.",
                accumulated_sigs.len(), k,
            ),
        ));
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

    let new_balance = wallet.balance() - amount;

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
    // YPX-020: a normal send produces a non-hibernating state (Core binds
    // hibernation_until=0). Clear any prior lock BEFORE commit so the anchor
    // guard (commit_protocol_transition Gate 3) sees the final hibernation
    // atomically with state_id/balance/seq/receipt.
    wallet.set_hibernation_until(0);
    // YPX-020 anchor guard (defense-in-depth): the send receipt's state_hash MUST
    // anchor the (new_balance, seq, hibernation=0) we're about to commit, or the
    // next CL1 send bricks StateNotAnchored. Refuse rather than persist an
    // un-anchorable state. Runs after the hibernation clear above.
    wallet.assert_receipt_anchors_state(&receipt_cbor, new_balance, wallet_seq)?;
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        new_balance,
        wallet_seq,
        Some(receipt_cbor),
        Some(new_chain_bytes),
    )?;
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

    // Auto-register with Nabla (best-effort — send already succeeded)
    let reg_status = crate::nabla::register_with_nabla(
        wallet, nabla, nabla_addresses,
        &txid, &old_state_id, &produced_state_id, accumulated_sigs,
        amount, Some(&response_receipt),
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
                        is_genesis_claim: false,
                        created_at: now,
                        attempts: 1,
                        last_attempt_at: now,
                    },
                );
                let _ = wallet.save();
            }
        }
        crate::nabla::RegistrationStatus::Skipped => {}
    }

    Ok(SendResult {
        txid: txid_hex,
        cheques_written: 0,
        new_balance,
        registration: match reg_status {
            crate::nabla::RegistrationStatus::Confirmed => "confirmed".to_string(),
            crate::nabla::RegistrationStatus::Pending(_) => "pending".to_string(),
            crate::nabla::RegistrationStatus::Skipped => "skipped".to_string(),
        },
    })
}

// `send_via_machine` deleted. SendMachine accumulated 11 sibling-class
// drift bugs in a single session (every drift fix lifted code from the
// imperative path back into the Machine). `pub fn send` now routes
// directly to `send_imperative`. See the corresponding deletion of
// `sdk/core/src/machines/send.rs`.

/// Genesis claim configuration.
#[derive(Clone)]
pub struct FundConfig {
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
}

/// Execute a genesis claim — fund a wallet with AXC from the genesis pool.
///
/// §17.11 Genesis Claim: self-send TX with `is_genesis_claim=true`.
/// Returns `SendResult` with the genesis TX's state. The wallet still
/// needs to redeem the cheques and set auth_hash (done by the caller
/// or by a future `wallet.fund()` that wraps the full flow).
pub fn fund_genesis<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &FundConfig,
) -> SdkResult<SendResult> {
    // Gate: SDK must be set up. See sdk::runtime::ensure_setup for why.
    crate::runtime::ensure_setup()?;

    // Fill in defaults from runtime; see send() for the rationale.
    let mut config = fill_fund_config_defaults(config);
    // Drop validators the wallet's carrier can't reach. A genesis
    // claim is a k=3 witness round; picking a validator that FATMAMA
    // can't route to (no `fatmama:` carrier) would strand the round.
    config.validators = carrier_reachable_validators(&config.validators);
    if config.validators.len() < 3 {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            format!(
                "Genesis claim needs k=3 witnesses, but only {} validator(s) \
                 are reachable by this wallet's carrier. A validator must \
                 advertise a carrier in the carrier preference ({:?}) to \
                 receive witness mail — in the dev env that means a \
                 `fatmama:` carrier in validators.list (FATMAMA only routes \
                 registered addresses). Add `fatmama:` carriers / register \
                 the validators with FATMAMA, or widen the carrier \
                 preference.",
                config.validators.len(),
                crate::runtime::get_carrier_preference(),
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
    // Genesis state_id is per-tier (§10.5) — derive the tier from the wallet's address.
    let (gk, gpt) = axiom_core_logic::wallet_id::extract_security_level(&sender_addr)
        .map_err(|_| SdkError::fatal(ErrorCode::InvalidRecipient, "sender wallet_id has no valid tier"))?;
    let consumed_state_id = compute_genesis_state_id(wallet.public_key(), gk, gpt);

    let wallet_seq: u64 = 1; // First TX
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // Genesis claim signing message — special suffix
    let sig_msg = build_signing_message_full(
        &consumed_state_id, wallet_seq, &sender_addr, &sender_addr,
        config.amount, &config.reference, nonce, epoch,
        false, true, // is_heal=false, is_genesis_claim=true
    );
    let client_sig = wallet.sign(&sig_msg)?;
    let owner_proof = compute_owner_proof(wallet.private_key(), &sig_msg)?;

    // Build genesis TX. receiver_address is None — genesis is a self-
    // send so there's no delivery override.
    let mut tx = build_tx_cbor(
        &consumed_state_id, wallet.public_key(), wallet_seq,
        &sender_addr, &sender_addr, // self-send
        config.amount, &config.reference, nonce, epoch,
        &client_sig, &owner_proof,
        None,  // receiver_address: genesis is self-send, no override
    );
    // Add genesis-specific field
    if let ciborium::Value::Map(ref mut pairs) = tx {
        pairs.push((
            ciborium::Value::Text("is_genesis_claim".into()),
            ciborium::Value::Bool(true),
        ));
    }

    // CL1: client-side Core validation via embedded AVM. Lambda is
    // mandatory-CL1 since beta33 — without an execution proof here
    // the validator rejects with `CL1: missing execution proof`.
    // Genesis claims have no prev_receipts and no fact_chain, but the
    // proof is still required.
    let cl1_proof = {
        let tx_json = match cbor_value_to_json(&tx) {
            Ok(j) => j,
            Err(_) => serde_json::Value::Null,
        };
        let state_json = serde_json::json!({
            "public_key": wallet.public_key().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "balance": wallet.balance(),
            "state_id": wallet.state_id().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "wallet_seq": wallet.wallet_seq(),
            // YPX-020: replay the wallet's hibernation deadline so Core's §15
            // anchor re-derives the witnessed state_hash (which binds it) and
            // the CL2 gate rejects WalletHibernating while in-window.
            "hibernation_until": wallet.hibernation_until(),
        });
        match crate::cl1::run_cl1(
            None, &tx_json, &state_json,
            &[], None,  // genesis: no prev_receipts, no fact_chain
            Some(wallet.private_key()),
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
        .map(|id| crate::runtime::runtime()
            .validator_by_id(id)
            .map(|v| v.proof_cap)
            .unwrap_or(axiom_sdk_core::ProofCap::Dmap))
        .collect();
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&nonce.to_le_bytes());

    let selected = axiom_sdk_core::send::select_validators(
        &available_ids, Some(&proof_caps), false, 3, &[], &[], &seed,
    );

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
            &tx, &accumulated_sigs, &[],
            0, 0, _offered_fee, None, None, None,
            Some(&cl1_proof),
            None, // oods_attestation — genesis claim exempt (YPX-021 Phase 1)
            None, // scar_consent_voucher — genesis has no provenance to gate
        )?;

        let request_id = Uuid::new_v4().to_string();
        let email = build_email(
            &config.from_email, validator_email,
            "witness", &request_id, &payload,
        );
        dispatch_envelope_to_validator(wallet.storage_ref(), wallet.dir(), vid, &email)?;

        // 180s per validator. The witness round is strictly sequential
        // (S-ABR chains each signature into the next request's payload),
        // and a loaded env or a slow carrier can take well over a
        // minute per hop. 60s was too tight — a single slow validator
        // timed out and aborted the whole round after one mail.
        let response = poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur, std::slice::from_ref(&request_id), 200, 180,
            Some(if is_final_hop { FINAL_HOP_CANCEL_GRACE_SECS } else { 0 }),
        )?;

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

    // All-or-nothing wallet mutation now that the FACT link is in hand.
    // `commit_protocol_transition` enforces continuity + tip-vs-state_id
    // alignment before mutating any field; closes the uj-class
    // Tier 1 fund-loss hole at the genesis path too. (2026-06-08.)
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        0, // Balance credited at redeem, not send
        wallet_seq,
        Some(receipt_cbor),
        Some(new_chain_bytes),
    )?;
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
            axiom_core_logic::types::GENESIS_CLAIM_AMOUNT, Some(&response_receipt),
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
                    is_genesis_claim: true,
                    created_at: now,
                    attempts: 1,
                    last_attempt_at: now,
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

    let maildir_path = format!("{}/maildir", wallet.dir());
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
        dispatch_envelope_to_validator(wallet.storage_ref(), wallet.dir(), vid, &email)?;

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
        dispatch_envelope_to_validator(wallet.storage_ref(), wallet.dir(), vid, &email)?;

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
    client_sig: &[u8], owner_proof: &[u8],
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
        owner_proof: Some(owner_proof.to_vec()),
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
/// receiver would be forced through validators that don't advertise
/// ZKP capability. See YPX-007 §10 for the design and §10.3 for the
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
    /// How many of the prior TX's witness validators advertise
    /// `proof_cap = "zkvm"`. When < `required_overlap`, the
    /// force-through case applies — some of the witness round's
    /// signers will be DMAP-advertised validators that either
    /// (a) produce a slow ZKP proof (zkp_qualified=true) or
    /// (b) reject the request (zkp_qualified=false). See YPX-007 §10.4.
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
        .filter(|id| rt.validator_by_id(id)
            .is_some_and(|v| v.proof_cap == axiom_sdk_core::ProofCap::Zkvm))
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
    offered_fee: u64,
    fact_chain: Option<&[u8]>,
    clara_attestation: Option<&[u8]>,
    prev_receipts: &[ciborium::Value],
    cl1_execution_proof: Option<&[u8]>,
    recall_attestation: Option<axiom_core_logic::types::RecallAttestation>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
) -> Vec<u8> {
    // Typed-UMP wire build — mirrors `build_witness_payload_cbor_v3`.
    // Heal payloads ride the same `WitnessRequest` wire as plain send,
    // so the same typed-struct-direct pattern applies. No Map, no
    // drift-guard round-trip — typed struct → ciborium::into_writer.
    let transaction = decode_transaction_from_canonical_value(tx)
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

    let clara_attestation_typed: Option<axiom_core_logic::types::ClaraAttestation> =
        clara_attestation.and_then(|b| serde_json::from_slice(b).ok());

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
    );

    let mut canonical = Vec::new();
    ciborium::into_writer(&request, &mut canonical).expect("CBOR encode typed heal WitnessRequest");
    canonical
}

// (run_cl1_subprocess — removed 2026-05-21. Dead since the axiom-cl1
// binary path was dropped; CL1 now runs in-process via the embedded
// AvmInterpreter — see `runtime::warm_jit` and `cl1::run_cl1` for the
// live path.)

pub(crate) fn cbor_value_to_json(v: &ciborium::Value) -> Result<serde_json::Value, ()> {
    match v {
        ciborium::Value::Null => Ok(serde_json::Value::Null),
        ciborium::Value::Bool(b) => Ok(serde_json::Value::Bool(*b)),
        ciborium::Value::Integer(i) => {
            let n = i128::from(*i);
            Ok(serde_json::json!(n))
        }
        ciborium::Value::Text(s) => Ok(serde_json::Value::String(s.clone())),
        ciborium::Value::Bytes(b) => Ok(serde_json::json!(b)),
        ciborium::Value::Array(arr) => {
            let vals: Vec<serde_json::Value> = arr.iter()
                .filter_map(|v| cbor_value_to_json(v).ok())
                .collect();
            Ok(serde_json::Value::Array(vals))
        }
        ciborium::Value::Map(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                if let Some(key) = k.as_text() {
                    if let Ok(val) = cbor_value_to_json(v) {
                        map.insert(key.to_string(), val);
                    }
                }
            }
            Ok(serde_json::Value::Object(map))
        }
        _ => Err(()),
    }
}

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
    client_sig: &[u8], owner_proof: &[u8],
    receiver_address: Option<&str>,
) -> ciborium::Value {
    build_tx(
        consumed_state_id, client_pk, wallet_seq, sender_wallet_id,
        receiver_wallet_id, amount, reference, nonce, epoch,
        client_sig, owner_proof, receiver_address,
        None, // scar_passcode: genesis/heal callers never gate (self-sends)
    )
    .to_canonical_cbor_value()
}

/// Build the typed `Transaction` (pre-canonical-CBOR). Single source for both
/// the wire value (`build_tx_cbor`) and the Send Proof capture, so the two can
/// never drift.
fn build_tx(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, receiver_wallet_id: &str,
    amount: u64, reference: &str, nonce: u64, epoch: u64,
    client_sig: &[u8], owner_proof: &[u8],
    receiver_address: Option<&str>,
    scar_passcode: Option<u32>,
) -> axiom_core_logic::types::Transaction {
    use axiom_core_logic::types::{Transaction, TxKind};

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
        owner_proof: Some(owner_proof.to_vec()),
        scar_passcode,
        burn_target_tx_id: None,
        recall_target_tx_id: None,
        oracle_claim: None,
        required_k: 0,
        proof_type,
        core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
        core_id: crate::runtime::local_core_id_or_zero(),
        kind: TxKind::Normal,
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

/// Serialize one `ValidatorHint` into the CBOR map shape Lambda
/// deserializes back into `axiom_core_logic::types::ValidatorHint`.
/// Optional fields are omitted when absent rather than emitted as
/// null: a missing `Option` field deserializes to `None`, and
/// omitting `last_seen` leaves the receiver's own (newer) timestamp
/// intact instead of clobbering it with a stale or zero value.
fn validator_hint_to_cbor(h: &ValidatorHint) -> ciborium::Value {
    use ciborium::Value;
    let mut pairs = vec![
        (Value::Text("validator_id".into()), Value::Bytes(h.validator_id.to_vec())),
        (Value::Text("name".into()), Value::Text(h.name.clone())),
        (Value::Text("carriers".into()), Value::Array(
            h.carriers.iter().cloned().map(Value::Text).collect(),
        )),
    ];
    if let Some(pc) = &h.proof_cap {
        pairs.push((Value::Text("proof_cap".into()), Value::Text(pc.clone())));
    }
    if let Some(ls) = h.last_seen {
        pairs.push((Value::Text("last_seen".into()), Value::Integer(ls.into())));
    }
    if let Some(pk) = &h.ed25519_pk {
        pairs.push((Value::Text("ed25519_pk".into()), Value::Bytes(pk.to_vec())));
    }
    // Encryption fields ride alongside the carrier URIs (YP §27) so a
    // freshly-discovered validator can be encrypted-to without a VSP
    // round. Omitted when blank: the receiver's no-clobber-on-empty
    // UPSERT (storage::add_hint) then keeps whatever it already holds.
    if !h.encryption_public_key.is_empty() {
        pairs.push((
            Value::Text("encryption_public_key".into()),
            Value::Text(h.encryption_public_key.clone()),
        ));
    }
    if !h.supported_encryption.is_empty() {
        pairs.push((
            Value::Text("supported_encryption".into()),
            Value::Text(h.supported_encryption.clone()),
        ));
    }
    Value::Map(pairs)
}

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
    let mut hints: Vec<ValidatorHint> = crate::runtime::validator_hints_snapshot()
        .into_iter()
        .map(|c| ValidatorHint {
            // CachedHint.validator_id is hex (SDK display convention);
            // wire ValidatorHint.validator_id is the 32 raw bytes.
            // Decode at the conversion. Mac's hints.rs strict-id gate
            // rejects malformed hex on UPSERT, so decode here is
            // expected-to-succeed; junk hex → zero array which the
            // downstream verifier drops.
            validator_id: hex::decode(&c.validator_id)
                .ok()
                .and_then(|v| v.try_into().ok())
                .unwrap_or([0u8; 32]),
            name: c.name,
            carriers: c.carriers,
            proof_cap: c.proof_cap,
            last_seen: (c.last_seen > 0).then_some(c.last_seen),
            ed25519_pk: c.ed25519_pk,
            // Carried straight through from the cache: a hint observed
            // with the operator's encryption key relays it onward so
            // the key spreads on the same gossip path as the carriers.
            encryption_public_key: c.encryption_public_key,
            supported_encryption: c.supported_encryption,
        })
        .collect();

    sample_n(&mut hints, MAX_RELAY_HINTS);
    hints.iter().map(validator_hint_to_cbor).collect()
}

fn build_witness_payload_cbor_v3(
    tx: &ciborium::Value,
    accumulated_sigs: &[ciborium::Value],
    prev_receipts: &[ciborium::Value],
    declared_balance: u64,
    declared_hibernation_until: u64,
    offered_fee: u64,
    fact_chain_cbor: Option<&[u8]>,
    nabla_hint_json: Option<&[u8]>,
    clara_attestation_json: Option<&[u8]>,
    cl1_execution_proof: Option<&[u8]>,
    // YPX-021 §8.2 — the Nabla OODS reading fetched once per send; every
    // hop's request carries the SAME reading so all k validators derive
    // the same flag into receipt_commitment.
    oods_attestation: Option<&axiom_core_logic::types::NablaOodsAttestation>,
    // YPX-001 §1.5.1 — consent voucher from the passcode-verifying hop
    // (scar-consent retry rounds, hop 2+). None everywhere else.
    scar_consent_voucher: Option<&axiom_core_logic::types::ScarConsentVoucher>,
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

    // Transaction: round-trip Value → bytes → typed Transaction. The tx
    // Value came from `Transaction::to_canonical_cbor_value()` which
    // emits legacy `is_heal` / `is_validator_withdrawal_mint` bools for
    // receipt-commitment byte equality but no `kind` field; reconstruct
    // `TxKind` from those bools (mirror of ANTIE's
    // `deserialize_witness_request`).
    let transaction = decode_transaction_from_canonical_value(tx)?;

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

    // Optional NablaHint / ClaraAttestation come in as JSON bytes from
    // the harness/config layer. Deserialise via serde_json straight to
    // the typed struct.
    let nabla_hint: Option<axiom_core_logic::types::NablaHint> = nabla_hint_json
        .and_then(|b| serde_json::from_slice(b).ok());
    let clara_attestation: Option<axiom_core_logic::types::ClaraAttestation> = clara_attestation_json
        .and_then(|b| serde_json::from_slice(b).ok());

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
        offered_fee,
        validator_hints,
        sender_fact_chain,
        cl1_execution_proof.map(|p| p.to_vec()).unwrap_or_default(),
        nabla_hint,
        clara_attestation,
        oods_attestation.cloned(),
        None, // recall_attestation — a normal send is never a recall (YPX-022)
    );
    request.scar_consent_voucher = scar_consent_voucher.cloned();

    let mut canonical = Vec::new();
    ciborium::into_writer(&request, &mut canonical).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("CBOR encode of typed WitnessRequest failed: {}", e),
    ))?;

    Ok(canonical)
}

/// Decode a `Transaction` from the legacy canonical-CBOR shape produced
/// by `Transaction::to_canonical_cbor_value` (which emits `is_heal` /
/// `is_validator_withdrawal_mint` / `is_genesis_claim` bools but no
/// `kind` field). Mirror of ANTIE's `deserialize_witness_request` strip
/// logic, applied just to the transaction sub-tree.
fn decode_transaction_from_canonical_value(
    tx_value: &ciborium::Value,
) -> Result<axiom_core_logic::types::Transaction, SdkError> {
    use ciborium::Value;
    use axiom_core_logic::types::TxKind;

    // Clone so we can mutate the legacy bools out before typed decode.
    let mut tx_value = tx_value.clone();
    let (is_heal, is_mint, is_genesis, is_hal_reanchor, is_recall) = if let Value::Map(ref mut tx_pairs) = tx_value {
        let take = |pairs: &mut Vec<(Value, Value)>, key: &str| -> bool {
            if let Some(pos) = pairs.iter().position(|(k, _)| k.as_text() == Some(key)) {
                matches!(pairs.remove(pos).1, Value::Bool(true))
            } else {
                false
            }
        };
        (
            take(tx_pairs, "is_heal"),
            take(tx_pairs, "is_validator_withdrawal_mint"),
            take(tx_pairs, "is_genesis_claim"),
            // YPX-020 HAL: reconstruct the re-anchor kind so the typed
            // WitnessRequest the SDK ships to validators carries it (else
            // the kind degrades to Normal here and Core rejects with
            // SABRInsufficientOverlap instead of relaxing overlap).
            take(tx_pairs, "is_hal_reanchor"),
            // YPX-022 RECALL: strip + reconstruct like HAL so the typed WitnessRequest
            // carries kind=Recall (else it degrades to Normal and the <k gate is unreachable).
            take(tx_pairs, "is_recall"),
        )
    } else {
        (false, false, false, false, false)
    };

    let mut buf = Vec::new();
    ciborium::into_writer(&tx_value, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("Transaction strip-re-encode failed: {}", e),
    ))?;
    let mut tx: axiom_core_logic::types::Transaction =
        ciborium::from_reader(buf.as_slice()).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "Canonical Transaction Value did not decode into typed Transaction: {}",
                e,
            ),
        ))?;
    tx.kind = if is_mint {
        TxKind::ValidatorWithdrawalMint
    } else if is_genesis {
        TxKind::GenesisClaim
    } else if is_hal_reanchor {
        TxKind::HalReanchor
    } else if is_recall {
        TxKind::Recall
    } else if is_heal {
        TxKind::Heal
    } else {
        TxKind::Normal
    };
    Ok(tx)
}

/// Round-trip a `ciborium::Value` through bytes into a typed struct.
/// Used at the Value→typed boundaries in the witness-payload builder.
fn value_to_typed<T: serde::de::DeserializeOwned>(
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


/// Dispatch a UMP envelope to a validator over the highest-priority
/// carrier in the active preference list (`runtime::get_carrier_preference()`)
/// that the validator advertises in `validators.list`. Today this is a
/// two-way fork:
///
///   - **TOT** when prefs include `"tot"` AND the validator advertises
///     a `TOT:` carrier: direct TCP via `tot_outbound::submit_via_tot`,
///     no outbox / daemon round-trip.
///   - **Email (default)** otherwise: write the envelope to the wallet's
///     `maildir/outbox/`, where AxiomKiddo / a sibling transport daemon
///     picks it up and SMTPs it.
///
/// Empty preference list = today's email-only behaviour. Falling
/// through to the outbox is also the safe behaviour when `setup()`
/// hasn't run, so this never crashes a caller.
fn dispatch_envelope_to_validator<S: axiom_sdk_core::traits::Storage>(
    storage: &S,
    wallet_dir: &str,
    validator_id: &[u8; 32],
    envelope: &[u8],
) -> SdkResult<()> {
    let debug = std::env::var("AXIOM_CARRIER_DEBUG").ok().is_some_and(|v| v == "1");
    let vid_short = hex::encode(&validator_id[..8]);
    if !crate::runtime::is_initialized() {
        if debug { eprintln!("[carrier] dispatch: runtime not initialized → outbox"); }
        write_outbox_eml(storage, wallet_dir, envelope)?;
        return Ok(());
    }
    let prefs = crate::runtime::get_carrier_preference();
    if prefs.iter().any(|s| s == "tot") {
        let rt = crate::runtime::runtime();
        if let Some(v) = rt.validator_by_id(validator_id) {
            if let Some(tot_addr) = v.carrier("tot") {
                if debug { eprintln!("[carrier] dispatch: TOT {} → {} ({} bytes)", vid_short, tot_addr, envelope.len()); }
                return crate::tot_outbound::submit_via_tot(tot_addr, envelope);
            }
            if debug { eprintln!("[carrier] dispatch: validator '{}' has no TOT carrier → outbox", vid_short); }
        } else if debug {
            eprintln!("[carrier] dispatch: validator_id '{}' not in runtime → outbox", vid_short);
        }
    } else if debug {
        eprintln!("[carrier] dispatch: prefs={:?} → outbox", prefs);
    }
    write_outbox_eml(storage, wallet_dir, envelope)?;
    Ok(())
}

fn build_email(from: &str, to: &str, msg_type: &str, request_id: &str, payload_cbor: &[u8]) -> Vec<u8> {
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
            let _ = inbox_cur;
            wallet.storage_ref().remove(&filepath)?;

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
fn sig_value_validator_id(sig: &ciborium::Value) -> Option<[u8; 32]> {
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
    fn validator_hint_to_cbor_emits_required_and_optional_fields() {
        use ciborium::Value;
        // 2026-05-24: ValidatorHint.validator_id retyped String → [u8;32]
        // per the protocol cleanup that landed with the validator_id-keyed
        // S-ABR merge. Fixtures use [u8;32] arrays now.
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
        let Value::Map(pairs) = validator_hint_to_cbor(&full) else {
            panic!("expected a CBOR map");
        };
        let get = |k: &str| pairs.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v);
        // validator_id rides the wire as a 32-byte bytestring now.
        assert!(matches!(get("validator_id"), Some(Value::Bytes(b)) if b.len() == 32 && b[0] == 0xAA));
        assert_eq!(get("name").and_then(|v| v.as_text()), Some("alpha"));
        match get("carriers") {
            Some(Value::Array(a)) => assert_eq!(a.len(), 2),
            _ => panic!("carriers must be a 2-element array"),
        }
        assert_eq!(get("proof_cap").and_then(|v| v.as_text()), Some("dmap"));
        assert!(get("last_seen").is_some());
        assert!(matches!(get("ed25519_pk"), Some(Value::Bytes(b)) if b.len() == 32));
        assert_eq!(
            get("encryption_public_key").and_then(|v| v.as_text()),
            Some("-----BEGIN PGP PUBLIC KEY-----"),
        );
        assert_eq!(get("supported_encryption").and_then(|v| v.as_text()), Some("PGP"));

        // Optional fields are omitted (not emitted as null) when absent.
        let bare = ValidatorHint {
            validator_id: [0xBBu8; 32],
            name: "beta".into(),
            carriers: vec!["email:beta@axiom".into()],
            proof_cap: None,
            last_seen: None,
            ed25519_pk: None,
            encryption_public_key: String::new(),
            supported_encryption: String::new(),
        };
        let Value::Map(bp) = validator_hint_to_cbor(&bare) else { panic!("expected a map") };
        let has = |k: &str| bp.iter().any(|(kk, _)| kk.as_text() == Some(k));
        assert!(has("validator_id") && has("name") && has("carriers"));
        assert!(!has("proof_cap") && !has("last_seen") && !has("ed25519_pk"));
        assert!(!has("encryption_public_key") && !has("supported_encryption"));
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
}
