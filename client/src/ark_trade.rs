//! The Ark offline ⟠→⟠ trade driver (P3.7 tail, BUILD_ARK §3.3, YPX-010 §11-§12).
//!
//! Drives Core on BOTH sides of the four-leg offline session and moves the
//! legs over the EXISTING outbox/maildir flow (the Gate-0 transport ruling:
//! an Ark leg is an existing typed UMP delivered exactly like every other
//! tx — `tests/ark_transport_spike.py` proved the primitive). The Python
//! soak drives these entry points; a future mobile app replaces the maildir
//! with BLE/QR framing around the SAME UMP bytes.
//!
//! Leg map (§11.2) — each entry point is one device-side step, so the
//! harness can interleave many wallets without threads:
//!
//!   sender   [`ark_trade_initiate`]  → S1 `WitnessRequest`   (subject `AXIOM/ark_s1/<id>`)
//!   receiver [`ark_trade_respond`]   → R2 `WitnessResponse`  (subject `AXIOM/ark_r2/<id>`)
//!   sender   [`ark_trade_finalize`]  → S3 `ValidatorCheque`  (subject `AXIOM/ark_s3/<id>`)
//!   receiver [`ark_trade_redeem`]    → local k=0 CL5 redeem  (no reply leg)
//!   sender   [`ark_settle`]          → §12 settlement — replay the trade tx
//!                                      (replayed as-is; settlement is derived) through the ONE
//!                                      send pipeline via the resume entry
//!
//! Everything cryptographic is produced by Core or a shared no_std builder
//! (`ark_session`, `cheque_build`, `receipt`) — the driver only moves bytes
//! and applies Core's outputs to the wallet (CLAUDE.md §12).

use std::time::{SystemTime, UNIX_EPOCH};

use axiom_core_logic::types::{
    ChequeBundle, CoreLogicMode, FactChain, PublicInputs, Receipt, ReceiverWitness,
    Transaction, ValidatorCheque, WalletFormat, WalletState, WitnessRequest, WitnessResponse,
    WitnessSig,
};
use axiom_core_logic::wallet_id::K_ARK;
use axiom_sdk_core::ark_session;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::{Platform, Storage};
use axiom_sdk_core::wallet::Wallet;
use uuid::Uuid;

use crate::ark_finalize::run_ark_finalize;

/// v2 (KI#252, 2026-10-02): both pending records carry the full §15 tuple
/// (hibernation, lock, emission, floor, format) AND `pre_ark_prev`, so a
/// settlement revert / discard is exact. A record of any other version is a
/// LOUD error ([`check_record_version`]) — never silently skipped (a skipped
/// record strands a queued credit). OPS: drain the Ark queues (`ark_settle_all`
/// until empty, or `ark_discard`) on the old SDK BEFORE the rotation that ships v2.
const ARK_PENDING_FORMAT_VERSION: u16 = 2;

/// Driver context for one wallet's Ark legs. `peer_email` is the default
/// delivery target for sender legs; receiver legs reply to the incoming
/// message's `From:` header, so one receiver serves many peers.
#[derive(Clone)]
pub struct ArkTradeConfig {
    /// This wallet's own email (the legs' `From:` header / FATMAMA route key).
    pub from_email: String,
    /// The counterparty's email — where S1/S3 are addressed.
    pub peer_email: String,
    /// This wallet's maildir root (`{maildir}/inbox/new` is scanned).
    pub maildir_path: String,
    /// Payment reference for the trade tx.
    pub reference: String,
    /// Receiver auto-accept policy for YELLOW trades. The CI is ADVICE, not
    /// a gate (§11.6 / paper3 v0.18): Core never rejects on CI — these knobs
    /// are the app-supplied accept decision §11.6 requires, expressed as a
    /// headless policy because the driver IS the app for the harness. A real
    /// app surfaces the score and lets the human decide.
    pub accept_yellow: bool,
    /// Receiver auto-accept policy for RED trades. The risk-bearer retains
    /// FINAL discretion — RED is a strong refusal recommendation, never a
    /// protocol rejection, so a receiver who knowingly wants the trade can
    /// take it. Harness default: false (the soak's no-evidence matrix check
    /// asserts the DEFAULT policy refuses RED — a harness assertion about
    /// this knob, not a Core gate).
    pub accept_red: bool,
}

/// A trade the sender initiated and has not yet finalized (awaiting R2),
/// or — after finalize, moved to the settle queue — not yet settled.
/// Carries the PRE-trade wallet snapshot: the settlement replay (§12.2)
/// re-enters the send pipeline from exactly this state.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ArkPendingTrade {
    pub format_version: u16,
    pub request_id: String,
    /// serde-CBOR of the signed trade `Transaction`.
    pub tx_cbor: Vec<u8>,
    pub pre_balance: u64,
    pub pre_wallet_seq: u64,
    pub pre_state_id: Vec<u8>,
    pub pre_hibernation: u64,
    /// §15 anchored fields at trade time (v2) — the settlement revert sets them
    /// and the hop guard recomputes the snapshot's state hash from them.
    pub pre_wall_clock_lock: u64,
    pub pre_emission_claimed_epoch: u64,
    pub pre_stake_floor_until: u64,
    pub pre_wallet_format: WalletFormat,
    /// The k=3 VALIDATOR anchor (last_receipt) at trade time — the SETTLEMENT's
    /// S-ABR overlap anchor (§12). For the 2nd+ unsettled offline op it is the
    /// receipt of an OLDER state until the predecessor hop settles and
    /// [`promote_successors`] rewrites the snapshot (KI#252).
    pub pre_last_receipt: Option<Vec<u8>>,
    /// The OFFLINE chain-tip pointer (ark_prev) at trade time — the CONTINUITY
    /// anchor the finalize chains `consumed == prev.produced` against, matching
    /// the initiate's CL1. Distinct from pre_last_receipt (k=3 overlap anchor):
    /// the send consumes the OFFLINE state, so the finalize chains the offline
    /// anchor, not the k=3 one (soak InvalidStateId at finalize).
    /// No `serde(default)` (RULE 2): a record without it is not a v2 record.
    pub pre_ark_prev: Option<Vec<u8>>,
    pub pre_fact_chain: Option<Vec<u8>>,
    pub created_at_secs: u64,
}

/// A RECEIVER's offline redeem awaiting its settlement (§12.2, receiver leg).
/// The offline redeem already credited the gross amount and left a scarred
/// redeem-link; this record carries the PRE-redeem snapshot so the receiver
/// can revert and re-redeem the sender's validator-backed cheque online
/// (fee-free → idempotent) once it arrives, healing the scar and arming the
/// `cheque_claims` double-redeem defense. Keyed by the trade txid so the
/// arriving validator cheque (same txid) matches its record.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ArkPendingRedeem {
    pub format_version: u16,
    /// Trade txid (hex) — matches the incoming validator cheque's txid.
    pub txid_hex: String,
    pub amount: u64,
    pub pre_balance: u64,
    pub pre_wallet_seq: u64,
    pub pre_state_id: Vec<u8>,
    pub pre_hibernation: u64,
    /// §15 anchored fields at redeem time (v2) — see [`ArkPendingTrade`].
    pub pre_wall_clock_lock: u64,
    pub pre_emission_claimed_epoch: u64,
    pub pre_stake_floor_until: u64,
    pub pre_wallet_format: WalletFormat,
    pub pre_last_receipt: Option<Vec<u8>>,
    /// The OFFLINE chain-tip pointer at redeem time (v2) — restored by a
    /// settlement revert / discard (`set_last_receipt` overwrites `ark_prev`).
    pub pre_ark_prev: Option<Vec<u8>>,
    pub pre_fact_chain: Option<Vec<u8>>,
    pub created_at_secs: u64,
}

pub struct ArkInitiateResult {
    pub request_id: String,
    pub amount: u64,
}

pub struct ArkRespondOutcome {
    pub request_id: String,
    pub txid: [u8; 32],
    /// The receiver-computed CI decision (§11.6).
    pub ci_status: axiom_core_logic::ark::CIStatus,
    /// Whether R2 was emitted (CI accepted under the driver policy).
    pub accepted: bool,
    /// Core CL2 rejection when the trade didn't validate (CI not reached).
    pub rejection: Option<String>,
}

pub struct ArkFinalizeOutcome {
    pub request_id: String,
    pub txid: [u8; 32],
    pub new_balance: u64,
}

pub struct ArkRedeemOutcome {
    pub txid: [u8; 32],
    pub amount: u64,
    pub new_balance: u64,
}

pub struct ArkSettleOutcome {
    pub txid_hex: String,
    pub settled: bool,
    /// The pipeline's error when the settlement was refused (fork-refusal
    /// consume-once collisions surface here — §12.3 first-wins).
    pub error: Option<String>,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ── Pending-record storage ({wallet}/ark_pending + {wallet}/ark_settle) ──

fn pending_dir<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/ark_pending", wallet.dir())
}

fn settle_dir<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/ark_settle", wallet.dir())
}

/// Receiver-side redeem-settlement queue (§12.2, receiver leg).
fn redeem_settle_dir<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    format!("{}/ark_redeem_settle", wallet.dir())
}

fn write_redeem_record<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    name: &str,
    rec: &ArkPendingRedeem,
) -> SdkResult<()> {
    let dir = redeem_settle_dir(wallet);
    wallet.storage_ref().mkdir_p(&dir)?;
    let mut buf = Vec::new();
    ciborium::into_writer(rec, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("ark redeem-settle record encode: {e}"),
    ))?;
    wallet.storage_ref().write_atomic(&format!("{dir}/{name}.cbor"), &buf)
}

fn read_redeem_records<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> SdkResult<Vec<(String, ArkPendingRedeem)>> {
    read_queue(wallet, &redeem_settle_dir(wallet))
}

/// The version header every Ark pending record starts with — decoded FIRST so
/// an old-format record is reported as such, not as an opaque decode error.
#[derive(serde::Deserialize)]
struct RecordVersion {
    format_version: u16,
}

/// KI#252 (2026-10-02): a queued record of another format version is a LOUD
/// error. It used to be skipped silently, which strands the queued credit (the
/// settlement never runs, `ark_pending_status` never lists it, `ark_discard`
/// cannot find it). Drain the queues on the old SDK before a format rotation.
fn check_record_version(path: &str, bytes: &[u8]) -> SdkResult<()> {
    let v = ciborium::from_reader::<RecordVersion, _>(bytes).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("Ark pending record {path}: undecodable header ({e}) — not removed; inspect by hand"),
    ))?;
    if v.format_version != ARK_PENDING_FORMAT_VERSION {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "Ark pending record {path} has format_version {} but this SDK reads only {} — \
                 the Ark queues must be drained (settled or discarded) on the SDK that wrote \
                 them before upgrading; the record is left in place",
                v.format_version, ARK_PENDING_FORMAT_VERSION,
            ),
        ));
    }
    Ok(())
}

/// Read every `.cbor` record in one Ark queue directory. A missing directory is
/// an empty queue; an unreadable, old-version or undecodable record is a LOUD
/// error (KI#252) — never a silent skip.
fn read_queue<S: Storage, P: Platform, T: serde::de::DeserializeOwned>(
    wallet: &Wallet<S, P>,
    dir: &str,
) -> SdkResult<Vec<(String, T)>> {
    let mut out = Vec::new();
    let files = match wallet.storage_ref().list_dir(dir) {
        Ok(f) => f,
        Err(_) => return Ok(out),
    };
    for f in files {
        if !f.ends_with(".cbor") {
            continue;
        }
        let path = format!("{dir}/{f}");
        let Some(bytes) = wallet.storage_ref().read(&path)? else { continue };
        check_record_version(&path, &bytes)?;
        let rec = ciborium::from_reader::<T, _>(bytes.as_slice()).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("Ark pending record {path}: v{ARK_PENDING_FORMAT_VERSION} body undecodable ({e})"),
        ))?;
        out.push((f, rec));
    }
    Ok(out)
}

fn write_record<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    dir: &str,
    name: &str,
    rec: &ArkPendingTrade,
) -> SdkResult<()> {
    wallet.storage_ref().mkdir_p(dir)?;
    let mut buf = Vec::new();
    ciborium::into_writer(rec, &mut buf).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("ark pending record encode: {e}"),
    ))?;
    wallet.storage_ref().write_atomic(&format!("{dir}/{name}.cbor"), &buf)
}

fn read_records<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    dir: &str,
) -> SdkResult<Vec<(String, ArkPendingTrade)>> {
    read_queue(wallet, dir)
}

// ── Leg transport: email wrap / inbox scan (the maildir carrier contract) ──

/// Encode a typed leg payload as the standard UMP email and drop it in the
/// wallet's outbox (the carrier — Kiddo in the soak — ships it to FATMAMA,
/// which routes on the `To:` header). Same atomic outbox contract as send.
fn ship_leg<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    from: &str,
    to: &str,
    subject_tag: &str,
    request_id: &str,
    payload_cbor: &[u8],
) -> SdkResult<()> {
    let email = crate::send::build_email(from, to, subject_tag, request_id, payload_cbor);
    crate::outbox::write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;
    Ok(())
}

/// Scan `{maildir}/inbox/new` for Ark leg emails with the given subject tag.
/// Returns `(filename, from_header, inner_ump_bytes)`; the caller moves a
/// processed file to `cur` via [`consume_inbox_file`] (consume-once, the
/// KI#15 maildir pattern).
fn scan_legs<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    maildir_path: &str,
    subject_tag: &str,
) -> SdkResult<Vec<(String, String, Vec<u8>)>> {
    use base64::Engine;
    let inbox_new = format!("{maildir_path}/inbox/new");
    let mut out = Vec::new();
    let files = match wallet.storage_ref().list_dir(&inbox_new) {
        Ok(f) => f,
        Err(_) => return Ok(out),
    };
    let marker = format!("AXIOM/{subject_tag}/");
    for filename in files {
        let data = match wallet.storage_ref().read(&format!("{inbox_new}/{filename}"))? {
            Some(d) => d,
            None => continue,
        };
        let text = match std::str::from_utf8(&data) {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !text.contains(&marker) {
            continue;
        }
        let normalized = text.replace("\r\n", "\n");
        let mut parts = normalized.splitn(2, "\n\n");
        let headers = parts.next().unwrap_or("");
        let body = match parts.next() {
            Some(b) => b.trim().replace('\n', ""),
            None => continue,
        };
        let from = headers
            .lines()
            .find_map(|l| l.strip_prefix("From: "))
            .unwrap_or("")
            .trim()
            .to_string();
        let wire = match base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            Ok(w) => w,
            Err(_) => continue,
        };
        let ump = match axiom_core_logic::envelope::UmpEnvelope::from_cbor(&wire) {
            Some(axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes }) => ump_bytes,
            // Peer legs are never sealed (peers aren't validators with
            // published transport keys); anything else isn't ours.
            _ => continue,
        };
        out.push((filename, from, ump));
    }
    Ok(out)
}

fn consume_inbox_file<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    maildir_path: &str,
    filename: &str,
) {
    let src = format!("{maildir_path}/inbox/new/{filename}");
    let dst = format!("{maildir_path}/inbox/cur/{filename}:2,S");
    let _ = wallet.storage_ref().rename(&src, &dst);
}

// ── Shared typed-Core execution (the ark_finalize.rs literal, one owner) ──

/// Base offline `PublicInputs` — no validator apparatus, no Nabla artifacts
/// (§11.5), no OODS reading. Callers set the mode-specific fields.
pub(crate) fn offline_public_inputs(
    mode: CoreLogicMode,
    transaction: Transaction,
    current_state: Option<WalletState>,
    prev_receipts: Vec<Receipt>,
    sender_fact_chain: Option<FactChain>,
    // YP §26.17.6.5 B4 — the certificates `sender_fact_chain`'s witnesses resolve to.
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> PublicInputs {
    PublicInputs {
        zkq_request: None,
        fact_certificates,
        receiver_current_wall_clock_lock: None,
        receiver_current_emission_claimed_epoch: None,
        receiver_current_stake_floor_until: None,
        receiver_current_wallet_format: None,
        mode,
        transaction,
        current_state,
        prev_receipts,
        sender_fact_chain,
        receiver_witness: None,
        receiver_signing_key: None,
        oods_attestation: None,
        recall_attestation: None,
        fob_claim_attestation: None,
        claimant_vbc: None,
        vbc_bundle: None,
        cheque_bundle: None,
        receiver_pk: None,
        receiver_current_balance: None,
        receiver_wallet_seq: None,
        receiver_current_hibernation: None,
        receiver_new_balance: None,
        receiver_new_state_id: None,
        my_validator_pk: None,
        overlapped_signatures: vec![],
        group_member_index: None,
        max_fact_links: None,
        receiver_fact_chain: None,
        my_dilithium_sk: None,
        my_dilithium_pk: None,
        my_validator_id: None,
        fact_witness_sigs: vec![],
        issuer_sphincs_sk: None,
        cl1_execution_proof: None,
        zkp_nonce: None,
        audit_confirmation: None,
        nonce_response: None,
        audit_response: None,
        wallet_secret: None,
        fanout_message: None,
        nabla_stake_proof: None,
        frozen_wallets: None,
        console_current_cert: None,
        console_new_cert: None,
        console_selector_picks: None,
        console_nominations: None,
        txid_attestation: None,
        cheque_claim_proof: None,
        clara_attestation: None,
        phase_out_payload: None,
        phase_out_era_end_ticks: vec![],
        phase_out_blocked_era_ids: vec![],
        current_tick: 0,
        local_core_id: crate::runtime::local_core_id_or_zero(),
    }
}

/// Execute a typed offline Core run via the shared cl_common block.
fn execute_offline(
    inputs: PublicInputs,
    signing_key: Option<&[u8]>,
    label: &str,
) -> SdkResult<crate::cl_common::ClExecution> {
    let elf_bytes: Vec<u8> = if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            format!("{label}: axiom_sdk::setup() must run first — load the ELF"),
        ));
    };
    let config = axiom_dmap_vm::AvmConfig::from_elf(elf_bytes.clone());
    let avm = crate::cl_common::acquire_avm(elf_bytes);
    crate::cl_common::execute_and_attest_full(
        &avm, inputs, config.core_id, signing_key, label, "/tmp/axiom-ark-trade.log",
    )
}

/// The OFFLINE chain-tip receipt (`ark_prev`) as typed `prev_receipts` — the
/// offline CL1 continuity anchor (§12). Distinct from `typed_last_receipt`
/// (the k=3 validator anchor): during offline ⟠ trading the next op chains off
/// the PREVIOUS OFFLINE op, tracked in `ark_prev`, while `last_receipt` stays
/// the pure k=3 settlement anchor. `ark_prev` is kept always-populated (synced
/// from `last_receipt` at every k=3 round), so there is no fallback here.
fn typed_ark_prev<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Vec<Receipt> {
    wallet
        .ark_prev()
        .and_then(|b| ciborium::from_reader::<Receipt, _>(b).ok())
        .into_iter()
        .collect()
}

fn typed_fact_chain<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Option<FactChain> {
    wallet
        .fact_chain()
        .and_then(|b| ciborium::from_reader::<FactChain, _>(b).ok())
}

fn sk32<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> SdkResult<[u8; 32]> {
    wallet.private_key()[..32.min(wallet.private_key().len())]
        .try_into()
        .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "wallet sk not 32 bytes"))
}

// ── Leg S1: sender initiates ─────────────────────────────────────────────

/// Build + sign the k=0→k=0 trade tx, run the CL1 self-check, ship the S1
/// `WitnessRequest` to the peer, and persist the pending-trade record
/// (the PRE-trade snapshot the finalize and settlement legs replay from).
pub fn ark_trade_initiate<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    to_ark_wallet_id: &str,
    amount: u64,
    config: &ArkTradeConfig,
) -> SdkResult<ArkInitiateResult> {
    crate::runtime::ensure_setup()?;
    let self_addr = wallet.address()?;
    ark_session::ark_session_open(&self_addr, to_ark_wallet_id)?;

    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (nonce, epoch) = (now.as_micros() as u64, now.as_secs());
    let consumed: [u8; 32] = wallet.state_id().try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "wallet state_id not 32 bytes")
    })?;
    let pk: Vec<u8> = wallet.public_key().to_vec();

    let tx = ark_session::ark_sender_build_trade_tx(
        wallet.private_key(),
        &pk,
        &self_addr,
        to_ark_wallet_id,
        consumed,
        wallet.wallet_seq() + 1,
        amount,
        &config.reference,
        nonce,
        epoch,
        crate::runtime::local_core_id_or_zero(),
    )?;

    // CL1 self-check — Core sanctions the trade before anything ships and
    // the run's DMAP proof becomes the sender's reconciliation evidence
    // (it does NOT cross the p2p channel, §11.2).
    // OFFLINE continuity anchor = `ark_prev` (the offline chain tip), NOT
    // `last_receipt` (the pure k=3 anchor): the sender's CL1 and the receiver's
    // CL2 both chain `consumed_state == prev_receipt.produced` against the
    // PREVIOUS OFFLINE op. `ark_prev` is synced to the charge receipt on load,
    // so the first offline op off a charge reads the k=3 charge receipt with no
    // fallback. (The k=3 CI evidence the receiver scores is the FACT chain
    // below, not this.)
    let prev_receipts = typed_ark_prev(wallet);
    let chain = typed_fact_chain(wallet);
    let state = WalletState {
        wall_clock_lock: 0,
        emission_claimed_epoch: 0,
        stake_floor_until: wallet.stake_floor_until(), wallet_format: wallet.wallet_format(), // §6b.13 — read, never assumed
        public_key: pk.clone(),
        balance: wallet.balance(),
        wallet_seq: wallet.wallet_seq(),
        state_id: consumed,
        auth_hash: None,
        wallet_id: None,
        group_members: None,
        hibernation_until: wallet.hibernation_until(),
    };
    eprintln!("[ARK-PREV-DIAG initiate] consumed(state_id)={} ark_prev.produced={} chain_tip.new={} seq={}",
        hex::encode(&consumed[..8]),
        prev_receipts.first().map(|r| hex::encode(&r.produced_state_id[..8])).unwrap_or_else(|| "NONE".into()),
        chain.as_ref().and_then(|c| c.links.last()).map(|l| hex::encode(&l.new_state_id[..8])).unwrap_or_else(|| "NONE".into()),
        wallet.wallet_seq());
    // YP §26.17.6.5 B4 — the trader's own certificates for its chain's witnesses:
    // presented to its own CL1 here and carried on the leg for the peer's Core.
    let chain_certificates = chain.as_ref().map(|c| wallet.certificates_for(c)).unwrap_or_default();
    let cl1 = execute_offline(
        offline_public_inputs(
            CoreLogicMode::CL1, tx.clone(), Some(state), prev_receipts.clone(), chain.clone(),
            chain_certificates.clone(),
        ),
        Some(wallet.private_key()),
        "ARK-CL1",
    )?;
    if !cl1.accepted {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            crate::cl_common::cl_rejection_message("ark trade", &cl1.rejection_reason),
        ));
    }

    // S1: the EXISTING WitnessRequest envelope under the k=0 profile — the
    // receiver is the (sole) witness this request addresses.
    let request_id = format!("ark-{}", Uuid::new_v4());
    let mut req = axiom_sdk_core::ump::build_witness_request(
        tx.clone(),
        Vec::new(),           // no overlapped sigs offline
        prev_receipts,        // CI evidence: the sender's last online receipt
        wallet.balance(),
        wallet.hibernation_until(),
        wallet.wall_clock_lock(), // §5.2.2c — the anchor binds the PAIR
        wallet.emission_claimed_epoch(),
        wallet.stake_floor_until(), // §6b.13
        wallet.wallet_format(), // §6b.13
        0,                    // no fee offline — fees settle at reconciliation (§12)
        Vec::new(),           // no validator hints on a peer leg
        chain,                // CI evidence: the sender's chain
        cl1.execution_proof.clone(), // §11.2 (ruling 2026-07-20): the sender's CL1
                              // DMAP attestation — the WORLDLINE PROOF the receiver's
                              // Core verifies in-guest before witnessing. Was Vec::new().
        None,
        None,
        None,
        None,
        None, // fob_claim_attestation — not a fee claim (§10.0)
        None, // claimant_vbc — an Ark trade leg is not a subsidy claim (§5.2.2b)
        None, // vbc_request — an Ark leg is not a certificate request
        chain_certificates, // YP §26.17.6.5 B4 — the peer's Core binds the chain's witnesses from these
    );
    req.request_id = request_id.clone();
    // RAW WitnessRequest CBOR — `build_email` adds the ONE UmpEnvelope.
    // (`witness_request_to_ump` already envelope-wraps, which double-wrapped
    // the leg and made the receiver's typed decode fail silently — the
    // live "S1 never seen" stall.)
    let mut ump = Vec::new();
    ciborium::into_writer(&req, &mut ump).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError, format!("S1 encode: {e}"),
    ))?;
    ship_leg(wallet, &config.from_email, &config.peer_email, "ark_s1", &request_id, &ump)?;

    let mut tx_cbor = Vec::new();
    ciborium::into_writer(&tx, &mut tx_cbor).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError, format!("trade tx encode: {e}"),
    ))?;
    write_record(wallet, &pending_dir(wallet), &request_id, &ArkPendingTrade {
        format_version: ARK_PENDING_FORMAT_VERSION,
        request_id: request_id.clone(),
        tx_cbor,
        pre_balance: wallet.balance(),
        pre_wallet_seq: wallet.wallet_seq(),
        pre_state_id: wallet.state_id().to_vec(),
        pre_hibernation: wallet.hibernation_until(),
        pre_wall_clock_lock: wallet.wall_clock_lock(),
        pre_emission_claimed_epoch: wallet.emission_claimed_epoch(),
        pre_stake_floor_until: wallet.stake_floor_until(),
        pre_wallet_format: wallet.wallet_format(),
        pre_last_receipt: wallet.last_receipt().map(|b| b.to_vec()),
        pre_ark_prev: wallet.ark_prev().map(|b| b.to_vec()),
        pre_fact_chain: wallet.fact_chain().map(|b| b.to_vec()),
        created_at_secs: now_secs(),
    })?;

    Ok(ArkInitiateResult { request_id, amount })
}

// ── Leg R2: receiver validates, prices, and (on accept) witnesses ────────

/// Scan the maildir for S1 trades addressed to this wallet, re-execute Core
/// (CL2, k=0 profile) over the sender's presented evidence, compute the CI
/// (§11.6 — receiver-computed, never sender say-so), and on accept emit the
/// R2 `WitnessResponse` carrying the `ReceiverWitness`. RED is never
/// auto-accepted.
pub fn ark_trade_respond<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    config: &ArkTradeConfig,
) -> SdkResult<Vec<ArkRespondOutcome>> {
    crate::runtime::ensure_setup()?;
    let self_addr = wallet.address()?;
    let mut outcomes = Vec::new();

    for (filename, from, ump) in scan_legs(wallet, &config.maildir_path, "ark_s1")? {
        let req: WitnessRequest = match ciborium::from_reader(ump.as_slice()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let tx = req.transaction.clone();
        if tx.receiver_wallet_id != self_addr {
            continue; // someone else's trade — leave in new/
        }
        if ark_session::ark_session_open(&tx.sender_wallet_id, &tx.receiver_wallet_id).is_err() {
            consume_inbox_file(wallet, &config.maildir_path, &filename);
            continue;
        }

        // Re-execute Core over the sender's presented evidence — the
        // receiver-as-witness runs the SAME validate path a validator runs
        // (CL2, k=0 profile; no validator apparatus so the §11.7 online ban
        // passes through, P3.4). Strictly stronger than verifying the
        // sender's attestation (Gate 0).
        let declared_state = WalletState {
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: req.claimed_stake_floor_until, wallet_format: req.claimed_wallet_format, // §6b.13 — the sender's declared (anchored) values
            public_key: tx.client_pk.clone(),
            balance: req.claimed_balance_for_sabr,
            wallet_seq: tx.wallet_seq.saturating_sub(1),
            state_id: tx.consumed_state_id,
            auth_hash: None,
            wallet_id: None,
            group_members: None,
            hibernation_until: req.claimed_hibernation_until,
        };
        let mut cl2_inputs = offline_public_inputs(
            CoreLogicMode::CL2,
            tx.clone(),
            Some(declared_state),
            req.prev_receipts.clone(),
            req.sender_fact_chain.clone(),
            req.fact_certificates.clone(), // YP §26.17.6.5 B4 — what the trader carried
        );
        // §11.2 (ruling 2026-07-20): hand the sender's CL1 attestation to
        // the receiver's Core. The k=0 CL2 profile REQUIRES it (fail-closed,
        // ArkSenderProofMissing) and re-derives the sender's CL1 input hash
        // from these very inputs — so declared_state MUST mirror the
        // sender's CL1 state (guaranteed: both legs build through the one
        // offline_public_inputs literal, and wallet_seq/balance/hibernation
        // are the shipped values, see the reconstruction invariant in
        // modes.rs::execute_cl2).
        cl2_inputs.cl1_execution_proof = Some(req.cl1_execution_proof.clone());
        let cl2 = execute_offline(cl2_inputs, None, "ARK-CL2")?;
        let txid = axiom_core_logic::compute::compute_txid(&tx);
        if !cl2.accepted {
            consume_inbox_file(wallet, &config.maildir_path, &filename);
            outcomes.push(ArkRespondOutcome {
                request_id: req.request_id.clone(),
                txid,
                ci_status: axiom_core_logic::ark::CIStatus::Red,
                accepted: false,
                rejection: Some(format!("{:?}", cl2.rejection_reason)),
            });
            continue;
        }
        let produced = cl2.outputs.produced_state_id.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "ARK-CL2 accepted without produced_state_id",
        ))?;

        // §11.6 — the receiver-computed CI. Factors derive from the sender's
        // PRESENTED chain via the Core reader; the receiver adds its own
        // clock. `last_k3_at` uses the freshest k-signed receipt epoch the
        // sender presented (redeem receipts carry epoch 0 — fall back to the
        // trade tx's claimed epoch; pinning a Core-signed recency anchor for
        // charge-funded wallets is the known open CI-evidence item).
        // `sender_nabla_healthy` reads the presented receipt's OODS flag —
        // TIGHTEN-ONLY (B1); flagless ⇒ true.
        let receipts_epoch = req.prev_receipts.iter().map(|r| r.epoch).max().filter(|&e| e > 0);
        let has_k3_link = req.sender_fact_chain.as_ref()
            .map(|c| c.links.iter().any(|l| (l.required_k as usize) >= 3))
            .unwrap_or(false);
        // The tx.epoch fallback applies ONLY when the chain itself proves k=3
        // history (redeem receipts carry epoch 0) — a chain with NO k≥3 link
        // must yield k3_tick 0 so `has_any_k3` stays false and the
        // no-evidence override fires (a chained unsettled ⟠ trade is RED).
        let k3_tick = match (receipts_epoch, has_k3_link) {
            (Some(e), _) => e,
            (None, true) => tx.epoch,
            (None, false) => 0,
        };
        let sender_nabla_healthy = req.prev_receipts.iter().rev()
            .find_map(|r| r.oods_flag.as_ref().map(|f| f.healthy))
            .unwrap_or(true);
        let empty_chain = FactChain::new();
        let presented_chain = req.sender_fact_chain.as_ref().unwrap_or(&empty_chain);
        let sender_ci = axiom_core_logic::ark::compute_ci_factors(
            presented_chain, &tx.client_pk, req.claimed_balance_for_sabr, k3_tick,
        );
        // Offline receiver: no live tick (a dark receiver cannot fire L; the
        // soak's forced-fork adjudication happens at settlement, §12.3).
        let ci_status = ark_session::ark_receiver_confidence(
            &sender_ci, tx.amount, now_secs(), None, sender_nabla_healthy,
        );
        // The app-supplied accept decision (§11.6). Every arm is receiver
        // policy — Core has no CI gate and the protocol never overrides the
        // risk-bearer's choice in either direction.
        let accept = match ci_status {
            axiom_core_logic::ark::CIStatus::Green => true,
            axiom_core_logic::ark::CIStatus::Yellow => config.accept_yellow,
            axiom_core_logic::ark::CIStatus::Red => config.accept_red,
        };
        if !accept {
            consume_inbox_file(wallet, &config.maildir_path, &filename);
            outcomes.push(ArkRespondOutcome {
                request_id: req.request_id.clone(),
                txid,
                ci_status,
                accepted: false,
                rejection: None,
            });
            continue;
        }

        // The witness: the receiver's own key over the k=0 link's fact
        // commitment (shared no_std builder — leg R2).
        let rw = ark_session::ark_receiver_witness(
            wallet.private_key(),
            wallet.public_key(),
            txid,
            tx.consumed_state_id,
            produced,
            tx.amount,
            axiom_core_logic::wallet_id::is_dev_wallet(&tx.sender_wallet_id),
        )?;

        // R2 rides the EXISTING WitnessResponse envelope, k=0 profile: the
        // one witness sig is the receiver's Ed25519 `ReceiverWitness`
        // (receipt-style WitnessSig fields are Ed25519-native, so no
        // algorithm ambiguity; the FactLink-side type stays the dedicated
        // `ReceiverWitness`, §11.2.1).
        let resp = WitnessResponse {
            // An offline Ark leg issues no certificate.
            vbc_signature: None,
            request_id: req.request_id.clone(),
            success: true,
            witness_signature: Some(WitnessSig {
                validator_id: *blake3::hash(wallet.public_key()).as_bytes(),
                validator_pk: wallet.public_key().to_vec(),
                vbc_bundle: None,
                carrier_type: "ark".to_string(),
                carrier_address: String::new(),
                signature: rw.signature.to_vec(),
                execution_proof: Vec::new(),
                proof_type: 1,
                availability_attestation: None,
                validator_hints: Vec::new(),
                fact_signature: None,
                checkpoint_sig: None,
                receipt_signature: None,
                receipt_commitment_sig: None,
                rate_bps: 0,
                slot_amount: 0,
            }),
            overlapped_signatures: Vec::new(),
            rejection: None,
            cheque_for_receiver: None,
            receipt: None,
            produced_state_id: Some(produced.to_vec()),
            commitment_hash: None,
            state_hash: None,
            sender_state: None, // §32.3 — k=0 ark envelope carries no top-level lineage
            receipt_commitment: None,
            txid: txid.to_vec(),
            validator_hints: Vec::new(),
            sender_fact_chain: None,
            audit_demand: None,
            audit_request: None,
            nonce_challenge: None,
            pulse_proof: None,
            audit_failed: false,
            outbound_peer_audit: None,
            confidence_index: None,
            scar_consent_for_receiver: None,
            scar_consent_voucher: None,
        };
        let mut resp_cbor = Vec::new();
        ciborium::into_writer(&resp, &mut resp_cbor).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("R2 encode: {e}"),
        ))?;
        let reply_to = if from.is_empty() { config.peer_email.clone() } else { from.clone() };
        ship_leg(wallet, &config.from_email, &reply_to, "ark_r2", &req.request_id, &resp_cbor)?;
        consume_inbox_file(wallet, &config.maildir_path, &filename);
        outcomes.push(ArkRespondOutcome {
            request_id: req.request_id.clone(),
            txid,
            ci_status,
            accepted: true,
            rejection: None,
        });
    }
    Ok(outcomes)
}

// ── Leg S3: sender finalizes + issues the k=0 cheque ─────────────────────

/// Scan the maildir for R2 witness responses matching pending trades, run
/// `ArkSendFinalize` (Core assembles the k=0 send link), advance the wallet
/// to the produced state, ship the k=0 cheque (S3), and queue the trade for
/// settlement.
pub fn ark_trade_finalize<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    config: &ArkTradeConfig,
) -> SdkResult<Vec<ArkFinalizeOutcome>> {
    crate::runtime::ensure_setup()?;
    let mut outcomes = Vec::new();
    let pending = read_records(wallet, &pending_dir(wallet))?;

    for (filename, from, ump) in scan_legs(wallet, &config.maildir_path, "ark_r2")? {
        let resp: WitnessResponse = match ciborium::from_reader(ump.as_slice()) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Some((rec_file, rec)) = pending.iter()
            .find(|(_, r)| r.request_id == resp.request_id)
        else {
            continue; // not ours / already finalized — leave for later scans
        };
        let ws = match (&resp.success, &resp.witness_signature) {
            (true, Some(ws)) => ws,
            _ => {
                consume_inbox_file(wallet, &config.maildir_path, &filename);
                continue;
            }
        };
        let receiver_pk: [u8; 32] = match ws.validator_pk.as_slice().try_into() {
            Ok(pk) => pk,
            Err(_) => continue,
        };
        let signature: [u8; 64] = match ws.signature.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => continue,
        };
        let rw = ReceiverWitness { receiver_pk, signature };

        let tx: Transaction = ciborium::from_reader(rec.tx_cbor.as_slice())
            .map_err(|e| SdkError::fatal(
                ErrorCode::InternalError, format!("pending trade tx decode: {e}"),
            ))?;
        let pre_state = WalletState {
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: wallet.stake_floor_until(), wallet_format: wallet.wallet_format(), // §6b.13 — an Ark trade never changes the floor
            public_key: wallet.public_key().to_vec(),
            balance: rec.pre_balance,
            wallet_seq: rec.pre_wallet_seq,
            state_id: rec.pre_state_id.clone().try_into().unwrap_or([0u8; 32]),
            auth_hash: None,
            wallet_id: None,
            group_members: None,
            hibernation_until: rec.pre_hibernation,
        };
        // Finalize chains against the OFFLINE anchor (`ark_prev` at initiate),
        // same as the initiate's CL1 — NOT pre_last_receipt (the k=3 settlement
        // anchor), which would mismatch when offline ops advanced past the last
        // k=3 round (soak InvalidStateId at finalize).
        let prev: Vec<&[u8]> = rec.pre_ark_prev.iter().map(|b| b.as_slice()).collect();
        // KI#217 (2026-09-25): the certificates of the PRE-trade chain's witnesses
        // — the chain S1 was built from — so the sender's own Core can bind them
        // (Rule B2); they then ride the k=0 cheque for the receiver (B4).
        // Same source as S1's `chain_certificates`. A chain that does not decode
        // yields none and Core refuses honestly (no silent Vec::new()).
        let chain_certs: Vec<axiom_core_logic::types::VBCProofBundle> = rec
            .pre_fact_chain
            .as_deref()
            .and_then(|b| ciborium::de::from_reader::<axiom_core_logic::types::FactChain, _>(b).ok())
            .map(|c| wallet.certificates_for(&c))
            .unwrap_or_default();
        let fin = run_ark_finalize(
            tx.clone(),
            pre_state,
            &prev,
            rec.pre_fact_chain.as_deref(),
            rw,
            Some(wallet.private_key()),
            chain_certs.clone(),
        )?;
        if !fin.accepted {
            consume_inbox_file(wallet, &config.maildir_path, &filename);
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                crate::cl_common::cl_rejection_message("ark finalize", &fin.rejection_reason),
            ));
        }
        let txid = fin.txid.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "finalize accepted without txid",
        ))?;
        let chain = fin.ark_send_fact_chain.clone().ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "finalize accepted without ark_send_fact_chain",
        ))?;

        // Leg S3: the k=0 cheque — sender is the issuer (shared builder,
        // wallet-key-signed; rate 0, fees settle at reconciliation §12).
        let cheque = ark_session::ark_sender_build_cheque(
            wallet.private_key(),
            wallet.public_key(),
            &tx,
            txid,
            fin.new_state_hash.unwrap_or([0u8; 32]),
            fin.produced_state_id.unwrap_or([0u8; 32]),
            Some(chain.clone()),
            &fin.execution_proof,
            fin.dmap_input_hash,
            fin.dmap_output_hash,
            now_secs(),
            chain_certs, // KI#217 — B4: what the trader carried, for the receiver's CL5
        )?;
        let mut cheque_cbor = Vec::new();
        ciborium::into_writer(&cheque, &mut cheque_cbor).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("cheque encode: {e}"),
        ))?;

        // Advance the wallet to the finalized (offline) state. The
        // last_receipt deliberately stays the PRE-trade (k-signed) receipt —
        // it is the §15 anchor the settlement replay verifies against; the
        // settlement round replaces it with the witnessed settlement receipt.
        let new_balance = fin.new_balance.unwrap_or(rec.pre_balance - tx.amount);
        wallet.set_balance(new_balance);
        wallet.set_wallet_seq(fin.new_wallet_seq.unwrap_or(tx.wallet_seq));
        wallet.set_state_id(fin.produced_state_id.unwrap_or([0u8; 32]).to_vec());
        let mut chain_cbor = Vec::new();
        ciborium::into_writer(&chain, &mut chain_cbor).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("chain encode: {e}"),
        ))?;
        wallet.set_fact_chain(Some(chain_cbor))?;
        wallet.save()?;

        // Queue for §12 settlement (replay needs the same PRE-trade snapshot).
        write_record(wallet, &settle_dir(wallet), &hex::encode(txid), &ArkPendingTrade {
            format_version: ARK_PENDING_FORMAT_VERSION,
            ..clone_record(rec)
        })?;
        let _ = wallet.storage_ref().remove(&format!("{}/{}", pending_dir(wallet), rec_file));

        let reply_to = if from.is_empty() { config.peer_email.clone() } else { from.clone() };
        ship_leg(wallet, &config.from_email, &reply_to, "ark_s3", &resp.request_id, &cheque_cbor)?;
        consume_inbox_file(wallet, &config.maildir_path, &filename);

        outcomes.push(ArkFinalizeOutcome {
            request_id: resp.request_id.clone(),
            txid,
            new_balance,
        });
    }
    Ok(outcomes)
}

fn clone_record(r: &ArkPendingTrade) -> ArkPendingTrade {
    ArkPendingTrade {
        format_version: r.format_version,
        request_id: r.request_id.clone(),
        tx_cbor: r.tx_cbor.clone(),
        pre_balance: r.pre_balance,
        pre_wallet_seq: r.pre_wallet_seq,
        pre_state_id: r.pre_state_id.clone(),
        pre_hibernation: r.pre_hibernation,
        pre_wall_clock_lock: r.pre_wall_clock_lock,
        pre_emission_claimed_epoch: r.pre_emission_claimed_epoch,
        pre_stake_floor_until: r.pre_stake_floor_until,
        pre_wallet_format: r.pre_wallet_format,
        pre_last_receipt: r.pre_last_receipt.clone(),
        pre_ark_prev: r.pre_ark_prev.clone(),
        pre_fact_chain: r.pre_fact_chain.clone(),
        created_at_secs: r.created_at_secs,
    }
}

// ── Leg 4: receiver's local k=0 CL5 redeem ───────────────────────────────

/// Scan the maildir for S3 cheques addressed to this wallet and redeem each
/// LOCALLY: the receiver's own Core runs CL5 under the k=0 profile and
/// assembles the receiver-witnessed redeem link in-guest
/// (`receiver_signing_key`). The wallet then adopts Core's outputs and
/// stores the k=0 redeem receipt (the §11.3 floor-1 anchor: the receiver IS
/// the k=0 witness of its own redeem, so its key signs `commitment_hash` —
/// the reserved Receipt anchor slot realized with the existing Ed25519
/// `WitnessSig` shape).
pub fn ark_trade_redeem<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    config: &ArkTradeConfig,
) -> SdkResult<Vec<ArkRedeemOutcome>> {
    crate::runtime::ensure_setup()?;
    let self_addr = wallet.address()?;
    let mut outcomes = Vec::new();

    for (filename, _from, ump) in scan_legs(wallet, &config.maildir_path, "ark_s3")? {
        let cheque: ValidatorCheque = match ciborium::from_reader(ump.as_slice()) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if cheque.receiver_wallet_id != self_addr {
            continue;
        }
        let amount = cheque.amount;
        let txid = cheque.txid;
        // PRE-redeem snapshot (§12.2, receiver leg): captured BEFORE this
        // redeem mutates the wallet, so the receiver's settlement can revert
        // to exactly here and re-redeem the validator cheque idempotently.
        let pre_redeem = ArkPendingRedeem {
            format_version: ARK_PENDING_FORMAT_VERSION,
            txid_hex: hex::encode(txid),
            amount,
            pre_balance: wallet.balance(),
            pre_wallet_seq: wallet.wallet_seq(),
            pre_state_id: wallet.state_id().to_vec(),
            pre_hibernation: wallet.hibernation_until(),
            pre_wall_clock_lock: wallet.wall_clock_lock(),
            pre_emission_claimed_epoch: wallet.emission_claimed_epoch(),
            pre_stake_floor_until: wallet.stake_floor_until(),
            pre_wallet_format: wallet.wallet_format(),
            pre_last_receipt: wallet.last_receipt().map(|b| b.to_vec()),
            pre_ark_prev: wallet.ark_prev().map(|b| b.to_vec()),
            pre_fact_chain: wallet.fact_chain().map(|b| b.to_vec()),
            created_at_secs: now_secs(),
        };
        let bundle = ChequeBundle {
            fact_chain: cheque.sender_fact_chain.clone(),
            cheques: vec![cheque],
        };
        let state_id: [u8; 32] = wallet.state_id().try_into().unwrap_or([0u8; 32]);
        // The SHARED CL5 inputs builder (CLAUDE §12 instance 5-6) with the
        // k=0 profile's deltas: no Nabla artifacts, the wallet's own chain
        // for the in-guest link build, and the signing key for the witness.
        let mut inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
            wallet.public_key(),
            &bundle,
            wallet.balance(),
            wallet.wallet_seq(),
            wallet.hibernation_until(),
            // §5.2.2c — an Ark ⟠-trade wallet holds no validator stake lock, but
            // read it rather than assume: a staked wallet attempting one must be
            // refused by CL5's gate exactly as it is online, not exempted by a
            // hardcoded 0 on the offline leg.
            wallet.wall_clock_lock(),
            wallet.emission_claimed_epoch(),
            wallet.stake_floor_until(), // §6b.13 — carried by the redeem
            wallet.wallet_format(),
            state_id,
            // F-1(b): no receiver receipt — the OFFLINE k=0 redeem anchors to
            // `ark_prev` (YPX-010 §11), and Core's CL5 receiver anchor runs on
            // the k≥3 profile only (`is_k0_redeem` skips it).
            Vec::new(),
            None, // cheque_claim_proof — Nabla artifact, cannot exist offline (§11.4)
            None, // txid_attestation — same
            None, // oods_attestation — receiver is offline
            crate::runtime::local_core_id_or_zero(),
        );
        inputs.receiver_fact_chain = typed_fact_chain(wallet);
        inputs.receiver_signing_key = Some(sk32(wallet)?);
        // CL5 derives the redeem link's `previous_state_id` from
        // `current_state` (modes.rs ~2784), which the shared attestation
        // builder leaves None — zeros. An EMPTY receiver chain accepts a
        // zero-previous first link, which is why the fresh-wallet smoke
        // passed; a CHARGED receiver's continuity walk breaks
        // (E_FACT_CHAIN_BREAK on every soak trade — the first
        // charged-receiver execution). Supply the real pre-redeem state.
        inputs.current_state = Some(WalletState {
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: wallet.stake_floor_until(), wallet_format: wallet.wallet_format(), // §6b.13
            public_key: wallet.public_key().to_vec(),
            balance: wallet.balance(),
            wallet_seq: wallet.wallet_seq(),
            state_id,
            auth_hash: None,
            wallet_id: None,
            group_members: None,
            hibernation_until: wallet.hibernation_until(),
        });

        let cl5 = execute_offline(inputs, Some(wallet.private_key()), "ARK-CL5")?;
        if !cl5.accepted {
            consume_inbox_file(wallet, &config.maildir_path, &filename);
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                crate::cl_common::cl_rejection_message("ark redeem", &cl5.rejection_reason),
            ));
        }

        let new_balance = cl5.outputs.new_balance.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "ARK-CL5 accepted without new_balance",
        ))?;
        let produced = cl5.outputs.produced_state_id.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "ARK-CL5 accepted without produced_state_id",
        ))?;
        let redeem_chain = cl5.outputs.receiver_fact_chain.clone().ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "ARK-CL5 accepted without the k=0 redeem link (§11.2.1)",
        ))?;
        let commitment_hash = cl5.outputs.commitment_hash.unwrap_or([0u8; 32]);
        let new_wallet_seq = cl5.outputs.new_wallet_seq.unwrap_or(wallet.wallet_seq());

        // The k=0 redeem receipt: floor-1 anchor, receiver-as-witness of its
        // own redeem (§11.3 — receipt WitnessSigs are Ed25519-native).
        use ed25519_dalek::Signer;
        let sk = ed25519_dalek::SigningKey::from_bytes(&sk32(wallet)?);
        let self_sig = sk.sign(&commitment_hash).to_bytes().to_vec();
        // validate_witnesses demands BOTH a commitment_hash sig AND a
        // receipt_commitment sig from ≥1 witness — the k=0 witness is the
        // receiver itself, so it signs both (live: a chained trade's
        // receiver CL2 rejected ReceiptCommitmentMismatch because this
        // receipt carried only the commitment_hash sig).
        let receipt_commitment = cl5.outputs.receipt_commitment.unwrap_or([0u8; 32]);
        let self_rc_sig = sk.sign(&receipt_commitment).to_bytes().to_vec();
        let receipt = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                cheque_txid: txid,
                produced_state_id: produced,
                new_wallet_seq,
                commitment_hash,
                witness_sigs: vec![WitnessSig {
                    validator_id: *blake3::hash(wallet.public_key()).as_bytes(),
                    validator_pk: wallet.public_key().to_vec(),
                    vbc_bundle: None,
                    carrier_type: "ark".to_string(),
                    carrier_address: String::new(),
                    signature: self_sig,
                    execution_proof: Vec::new(),
                    proof_type: 1,
                    availability_attestation: None,
                    validator_hints: Vec::new(),
                    fact_signature: None,
                    checkpoint_sig: None,
                    receipt_signature: None,
                    receipt_commitment_sig: Some(self_rc_sig),
                    rate_bps: 0,
                    slot_amount: 0,
                }],
                required_k: K_ARK,
                core_id: crate::runtime::local_core_id_or_zero(),
                fee_breakdown: Vec::new(),
                state_hash: cl5.outputs.new_state_hash.unwrap_or([0u8; 32]),
                is_dev_class: cl5.outputs.is_dev_class.unwrap_or(false),
                oods_flag: None,
                // §32.3 — Core CL5's authoritative sender-lineage (this ran CL5
                // locally, so the value is bound into the same receipt_commitment
                // the self-witness just signed above).
                sender_state: cl5.outputs.sender_state,
            },
        );
        let mut receipt_cbor = Vec::new();
        ciborium::into_writer(&receipt, &mut receipt_cbor).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("k=0 redeem receipt encode: {e}"),
        ))?;
        let mut chain_cbor = Vec::new();
        ciborium::into_writer(&redeem_chain, &mut chain_cbor).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError, format!("redeem chain encode: {e}"),
        ))?;

        // Advance the wallet to the redeemed (offline) state. The offline k=0
        // receipt updates `ark_prev` (the OFFLINE chain-tip pointer the next
        // offline op's CL1 continuity reads), NOT `last_receipt` — no validator
        // witnessed this redeem, so the k=3 validator anchor `last_receipt`
        // stays pure and put (it moves only when a real k=3 round lands, at
        // settlement). This keeps the two "previous" concepts separate: k=3
        // overlap anchor (`last_receipt`) vs k=0 offline continuity (`ark_prev`).
        wallet.set_balance(new_balance);
        wallet.set_wallet_seq(new_wallet_seq);
        wallet.set_state_id(produced.to_vec());
        wallet.set_fact_chain(Some(chain_cbor))?;
        wallet.set_ark_prev(Some(receipt_cbor));
        wallet.save()?;
        consume_inbox_file(wallet, &config.maildir_path, &filename);

        // Queue the receiver-side settlement (§12.2): the value is credited
        // and spendable offline NOW, but scarred (unregistered). When the
        // sender settles its send, its validator-backed cheque (same txid)
        // arrives and `ark_settle_receive` reverts to `pre_redeem` and
        // re-redeems it online — healing the scar and arming consume-once.
        write_redeem_record(wallet, &pre_redeem.txid_hex.clone(), &pre_redeem)?;

        outcomes.push(ArkRedeemOutcome { txid, amount, new_balance });
    }
    Ok(outcomes)
}

// ── §12 settlement: replay through the ONE send pipeline ─────────────────

/// A full wallet position: what a settlement hop reverts to before its round,
/// and what a failed hop restores. KI#252 (2026-10-02) widened it to the whole
/// §15 tuple plus BOTH receipt pointers:
/// - `last_receipt`: the last k=3 receipt — Core's §15 / S-ABR anchor;
/// - `ark_prev`: the OFFLINE chain-tip receipt — the next offline op's CL1
///   continuity anchor.
///
/// A hop's anchor is its record's snapshot. For the 2nd+ unsettled offline op
/// the snapshot is rewritten when the predecessor hop settles
/// ([`promote_successors`]), so a hop always reverts to (last k=3 receipt, the
/// state it binds, the settled chain). The guard [`anchor_holds`] refuses to
/// run a round on a snapshot that is not in that shape.
#[derive(Clone)]
struct SettleAnchor {
    balance: u64,
    wallet_seq: u64,
    state_id: Vec<u8>,
    hibernation_until: u64,
    wall_clock_lock: u64,
    emission_claimed_epoch: u64,
    stake_floor_until: u64,
    wallet_format: WalletFormat,
    last_receipt: Option<Vec<u8>>,
    ark_prev: Option<Vec<u8>>,
    fact_chain: Option<Vec<u8>>,
}

impl SettleAnchor {
    /// The wallet's current position, every field.
    fn capture<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Self {
        SettleAnchor {
            balance: wallet.balance(),
            wallet_seq: wallet.wallet_seq(),
            state_id: wallet.state_id().to_vec(),
            hibernation_until: wallet.hibernation_until(),
            wall_clock_lock: wallet.wall_clock_lock(),
            emission_claimed_epoch: wallet.emission_claimed_epoch(),
            stake_floor_until: wallet.stake_floor_until(),
            wallet_format: wallet.wallet_format(),
            last_receipt: wallet.last_receipt().map(|b| b.to_vec()),
            ark_prev: wallet.ark_prev().map(|b| b.to_vec()),
            fact_chain: wallet.fact_chain().map(|b| b.to_vec()),
        }
    }
}

/// THE one revert/restore (KI#252 — replaces four duplicated five-setter blocks
/// that dropped the §15 fields and `ark_prev`). Sets every field of `a`.
///
/// ORDER MATTERS: `Wallet::set_last_receipt` ALSO overwrites `ark_prev` (a k=3
/// round syncs the offline anchor), so `last_receipt` is set FIRST and
/// `ark_prev` after it. The old blocks restored only `last_receipt`, which
/// clobbered the offline tip pointer with the k=3 receipt and broke the next
/// offline CL1's continuity.
///
/// The wallet has no format setter: the format block is `WalletFormat::CURRENT`
/// in every state Core admits, and changing it is a Core rotation. A position
/// whose format differs from the wallet's is refused LOUDLY before anything is
/// set, never half-applied.
fn revert_to_anchor<S: Storage, P: Platform>(
    wallet: &mut Wallet<S, P>,
    a: &SettleAnchor,
) -> SdkResult<()> {
    if a.wallet_format != wallet.wallet_format() {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Ark settlement revert: the snapshot's wallet format differs from the wallet's \
             (a format change is a Core rotation) — refusing a partial revert",
        ));
    }
    wallet.set_balance(a.balance);
    wallet.set_wallet_seq(a.wallet_seq);
    wallet.set_state_id(a.state_id.clone());
    wallet.set_hibernation_until(a.hibernation_until);
    wallet.set_wall_clock_lock(a.wall_clock_lock);
    wallet.set_emission_claimed_epoch(a.emission_claimed_epoch);
    wallet.set_stake_floor_until(a.stake_floor_until);
    wallet.set_last_receipt(a.last_receipt.clone()); // FIRST — it overwrites ark_prev
    wallet.set_ark_prev(a.ark_prev.clone());
    wallet.set_fact_chain(a.fact_chain.clone())?;
    wallet.save()
}

/// KI#252 guard: never run a round on an unanchored snapshot. The checks are
/// Core's own predicates over the snapshot, computed with Core's builder
/// (RULE 1 — `compute::compute_state_hash`, never re-derived):
/// - `receipt.new_wallet_seq == seq` and the §15 hash
///   (`validation::verify_declared_state_anchored`, which CL2 Step 1d and the
///   F-1(b) CL5 receiver anchor run);
/// - `receipt.produced_state_id == state_id` (CL2 Step 1c state-id chain).
///
/// No receipt = the opening state; Core passes it, so this does too.
fn anchor_holds(pk: &[u8], a: &SettleAnchor) -> Result<(), String> {
    let Some(bytes) = a.last_receipt.as_deref() else { return Ok(()) };
    let r: Receipt = ciborium::from_reader(bytes)
        .map_err(|e| format!("snapshot receipt undecodable: {e}"))?;
    if r.new_wallet_seq != a.wallet_seq {
        return Err(format!(
            "snapshot seq {} is not the receipt's new_wallet_seq {}", a.wallet_seq, r.new_wallet_seq,
        ));
    }
    if r.produced_state_id.as_slice() != a.state_id.as_slice() {
        return Err("snapshot state is not the receipt's produced state".to_string());
    }
    let h = axiom_core_logic::compute::compute_state_hash(
        pk,
        a.balance,
        a.wallet_seq,
        a.hibernation_until,
        a.wall_clock_lock,
        a.emission_claimed_epoch,
        a.stake_floor_until,
        &a.wallet_format,
    );
    if h != r.state_hash {
        return Err("snapshot §15 fields do not hash to the receipt's state_hash".to_string());
    }
    Ok(())
}

/// The snapshot a queued record carries, as an anchor. Both record kinds carry
/// the identical `pre_*` tuple (v2), so one impl serves.
trait PreSnapshot {
    fn pre_snapshot(&self) -> SettleAnchor;
    /// KI#252: overwrite the snapshot with a freshly SETTLED position.
    fn promote(&mut self, pos: &SettleAnchor);
}
macro_rules! impl_pre_snapshot {
    ($t:ty) => {
        impl PreSnapshot for $t {
            fn pre_snapshot(&self) -> SettleAnchor {
                SettleAnchor {
                    balance: self.pre_balance,
                    wallet_seq: self.pre_wallet_seq,
                    state_id: self.pre_state_id.clone(),
                    hibernation_until: self.pre_hibernation,
                    wall_clock_lock: self.pre_wall_clock_lock,
                    emission_claimed_epoch: self.pre_emission_claimed_epoch,
                    stake_floor_until: self.pre_stake_floor_until,
                    wallet_format: self.pre_wallet_format,
                    last_receipt: self.pre_last_receipt.clone(),
                    ark_prev: self.pre_ark_prev.clone(),
                    fact_chain: self.pre_fact_chain.clone(),
                }
            }
            fn promote(&mut self, pos: &SettleAnchor) {
                self.pre_balance = pos.balance;
                self.pre_wallet_seq = pos.wallet_seq;
                self.pre_state_id = pos.state_id.clone();
                self.pre_hibernation = pos.hibernation_until;
                self.pre_wall_clock_lock = pos.wall_clock_lock;
                self.pre_emission_claimed_epoch = pos.emission_claimed_epoch;
                self.pre_stake_floor_until = pos.stake_floor_until;
                self.pre_wallet_format = pos.wallet_format;
                self.pre_last_receipt = pos.last_receipt.clone();
                self.pre_ark_prev = pos.ark_prev.clone();
                self.pre_fact_chain = pos.fact_chain.clone();
            }
        }
    };
}
impl_pre_snapshot!(ArkPendingTrade);
impl_pre_snapshot!(ArkPendingRedeem);

/// One queued settlement hop.
enum Hop {
    Send { file: String, rec: ArkPendingTrade },
    /// `cheque_id` is `None` until the validator cheque has been delivered.
    Redeem { file: String, rec: ArkPendingRedeem, cheque_id: Option<String> },
}

impl Hop {
    fn created_at(&self) -> u64 {
        match self {
            Hop::Send { rec, .. } => rec.created_at_secs,
            Hop::Redeem { rec, .. } => rec.created_at_secs,
        }
    }
    fn pre_state_id(&self) -> &[u8] {
        match self {
            Hop::Send { rec, .. } => &rec.pre_state_id,
            Hop::Redeem { rec, .. } => &rec.pre_state_id,
        }
    }
    fn anchor(&self) -> SettleAnchor {
        match self {
            Hop::Send { rec, .. } => rec.pre_snapshot(),
            Hop::Redeem { rec, .. } => rec.pre_snapshot(),
        }
    }
    fn txid_hex(&self) -> String {
        match self {
            Hop::Send { file, rec } => ciborium::from_reader::<Transaction, _>(rec.tx_cbor.as_slice())
                .map(|tx| hex::encode(axiom_core_logic::compute::compute_txid(&tx)))
                .unwrap_or_else(|_| file.strip_suffix(".cbor").unwrap_or(file).to_string()),
            Hop::Redeem { rec, .. } => rec.txid_hex.clone(),
        }
    }
    fn remove<S: Storage, P: Platform>(&self, wallet: &Wallet<S, P>) {
        let path = match self {
            Hop::Send { file, .. } => format!("{}/{}", settle_dir(wallet), file),
            Hop::Redeem { file, .. } => format!("{}/{}", redeem_settle_dir(wallet), file),
        };
        let _ = wallet.storage_ref().remove(&path);
    }
}

/// What one settlement round did.
enum RoundResult {
    /// Registered; the wallet now sits at the hop's produced state, k=3 anchored.
    Settled,
    /// §12.3 fork loser: a sibling already consumed the shared predecessor.
    /// Definitive — the hop stays queued for `ark_discard`; the pass continues
    /// (hops chained on the loser are never promoted, so the guard holds them).
    ForkLoser(String),
    /// Anything else (transient, refused, not yet registered). The pass stops:
    /// later hops chain on this one.
    Failed(String),
}

/// KI#252 fix step 2: after a hop settles, every queued record whose
/// `pre_state_id` is the state just k=3-anchored gets that SETTLED position as
/// its snapshot (last k=3 receipt, the state it binds, the settled chain — no
/// k=0 link — and the §15 fields). Written to disk BEFORE the next hop, so it
/// holds across passes and restarts. Both queues are swept on disk (the
/// single-queue wrappers see only one); `later` is the in-memory rest of the pass.
fn promote_successors<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    pos: &SettleAnchor,
    later: &mut [Hop],
) -> SdkResult<()> {
    for (file, mut rec) in read_records(wallet, &settle_dir(wallet))? {
        if rec.pre_state_id == pos.state_id {
            rec.promote(pos);
            write_record(wallet, &settle_dir(wallet), file.strip_suffix(".cbor").unwrap_or(&file), &rec)?;
        }
    }
    for (file, mut rec) in read_redeem_records(wallet)? {
        if rec.pre_state_id == pos.state_id {
            rec.promote(pos);
            write_redeem_record(wallet, file.strip_suffix(".cbor").unwrap_or(&file), &rec)?;
        }
    }
    for hop in later.iter_mut() {
        if hop.pre_state_id() == pos.state_id.as_slice() {
            match hop {
                Hop::Send { rec, .. } => rec.promote(pos),
                Hop::Redeem { rec, .. } => rec.promote(pos),
            }
        }
    }
    Ok(())
}

/// The ONE settlement pass (KI#252 fix steps 2-4), shared by `ark_settle_all`
/// and the two single-queue wrappers. `round` runs one hop's online round on a
/// wallet already reverted to the hop's anchor.
///
/// - The offline-tip view is captured ONCE, at pass start.
/// - Before a hop: the guard [`anchor_holds`]; an unanchored snapshot is left
///   queued ("predecessor hop not settled") and no round is issued.
/// - On success: the record is removed and the successors are promoted.
/// - On a fork loss: the pre-hop view is restored (the network head is the
///   winner's settled state), `needs_resync` is cleared, and the pass continues.
/// - On any other failure: the offline tip is restored with `last_receipt` = the
///   newest k=3 receipt actually settled (the invariant is "last k=3"; offline
///   state normally runs ahead of it), and the pass STOPS.
fn settle_pass<S, P, F>(
    wallet: &mut Wallet<S, P>,
    mut hops: Vec<Hop>,
    mut round: F,
) -> SdkResult<Vec<ArkSettleOutcome>>
where
    S: Storage,
    P: Platform,
    F: FnMut(&mut Wallet<S, P>, &Hop) -> RoundResult,
{
    // Creation order = chain order (stable sort keeps directory order on ties).
    hops.sort_by_key(|h| h.created_at());
    let mut tip = SettleAnchor::capture(wallet);
    let mut settled_receipt = tip.last_receipt.clone();
    let mut outcomes = Vec::new();
    for i in 0..hops.len() {
        // A receive whose validator cheque has not arrived waits; its
        // successors are not promoted, so the guard holds them too.
        if let Hop::Redeem { cheque_id: None, .. } = &hops[i] {
            continue;
        }
        let txid_hex = hops[i].txid_hex();
        let anchor = hops[i].anchor();
        if let Err(why) = anchor_holds(wallet.public_key(), &anchor) {
            outcomes.push(ArkSettleOutcome {
                txid_hex,
                settled: false,
                error: Some(format!("predecessor hop not settled — left queued ({why})")),
            });
            continue;
        }
        let before = SettleAnchor::capture(wallet);
        revert_to_anchor(wallet, &anchor)?;
        match round(wallet, &hops[i]) {
            RoundResult::Settled => {
                hops[i].remove(wallet);
                let pos = SettleAnchor::capture(wallet);
                settled_receipt = pos.last_receipt.clone();
                // The tip itself just settled: from here on the settled view IS the tip.
                if tip.state_id == pos.state_id {
                    tip = pos.clone();
                }
                promote_successors(wallet, &pos, &mut hops[i + 1..])?;
                wallet.save()?;
                outcomes.push(ArkSettleOutcome { txid_hex, settled: true, error: None });
            }
            RoundResult::ForkLoser(msg) => {
                // A settlement replay is never a healable stale client: clear the
                // flag the shared register path set (the void credit is discarded
                // via `ark_discard`, never healed).
                wallet.set_needs_resync(false);
                revert_to_anchor(wallet, &before)?;
                outcomes.push(ArkSettleOutcome { txid_hex, settled: false, error: Some(msg) });
            }
            RoundResult::Failed(msg) => {
                let mut restore = tip.clone();
                restore.last_receipt = settled_receipt.clone();
                revert_to_anchor(wallet, &restore)?;
                outcomes.push(ArkSettleOutcome { txid_hex, settled: false, error: Some(msg) });
                break;
            }
        }
    }
    Ok(outcomes)
}

/// One offline SEND's settlement round (§12.2, sender leg), on a wallet already
/// reverted to the hop's anchor. Replays the SAME trade tx — same bytes, same
/// txid — through the ordinary witness pipeline via the resume entry;
/// Core/Lambda derive "settlement" from tier+context (no flag).
fn send_round<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &crate::send::SendConfig,
    rec: &ArkPendingTrade,
) -> RoundResult
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    let tx: Transaction = match ciborium::from_reader(rec.tx_cbor.as_slice()) {
        Ok(t) => t,
        Err(e) => return RoundResult::Failed(format!("queued trade tx undecodable: {e}")),
    };

    let available_ids: Vec<[u8; 32]> =
        config.validators.iter().map(|(id, _, _)| *id).collect();
    let prev_ids = wallet.last_receipt()
        .map(axiom_sdk_core::extract_witness_validator_ids)
        .unwrap_or_default();
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&tx.nonce.to_le_bytes());
    seed[8..16].copy_from_slice(&tx.epoch.to_le_bytes());
    let reachability_avoid: Vec<[u8; 32]> =
        crate::validator_avoid::deprioritized(wallet.dir(), crate::validator_avoid::now_secs());
    let selected = match axiom_sdk_core::send::select_validators(
        &available_ids, None, false, config.k, &prev_ids, &config.blacklist, &reachability_avoid, &seed,
    ) {
        Ok(s) => s,
        Err(sf) => return RoundResult::Failed(format!(
            "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101)",
            sf.reachable, sf.required)),
    };
    let validator_ids: Vec<[u8; 32]> =
        selected.iter().map(|&i| available_ids[i]).collect();

    let mut tx_cbor = Vec::new();
    let _ = ciborium::into_writer(&tx, &mut tx_cbor);
    crate::send::persist_pending_round_for_settlement(wallet, crate::send::PendingRound {
        format_version: 1,
        tx_cbor,
        consumed_state_id: rec.pre_state_id.clone(),
        wallet_seq: tx.wallet_seq,
        to: tx.receiver_wallet_id.clone(),
        amount: tx.amount,
        reference: tx.reference.clone(),
        validator_ids,
        accumulated_sigs_cbor: {
            let mut b = Vec::new();
            let _ = ciborium::into_writer(&Vec::<ciborium::Value>::new(), &mut b);
            b
        },
        responses_cbor: {
            let mut b = Vec::new();
            let _ = ciborium::into_writer(
                &Vec::<std::collections::HashMap<String, ciborium::Value>>::new(), &mut b);
            b
        },
        request_ids: Vec::new(),
        created_at_secs: now_secs(),
        proof_keep_vbc: None,
        proof_message: None,
        // An Ark settlement is not a certificate request.
        vbc_request_cbor: None,
        vbc_sigs_cbor: None,
        oods_attestation_cbor: None, // settlement keeps its prior source (the wallet cache)
    });

    // §12.2/§12.3: the settlement replays the offline send through the ordinary
    // register path. On a fork (two offline sends from the same predecessor P)
    // the FIRST settlement to register wins; the SECOND finds its `old_state`
    // already consumed. The shared register path treats that state-conflict
    // identically for EVERY caller — it marks the wallet `needs_resync` and
    // returns Pending. The fork LOSER is detected HERE, where the settlement
    // context is known, by inspecting `needs_resync()`.
    match crate::send::resume_send(wallet, nabla, config) {
        Ok(_) if wallet.needs_resync() => RoundResult::ForkLoser(
            "Ark send settlement REFUSED (fork loser — shared predecessor already \
             consumed by a sibling; first-wins)".to_string(),
        ),
        Ok(result) if result.registration == "confirmed" => RoundResult::Settled,
        Ok(result) => RoundResult::Failed(format!(
            "Ark send settlement not yet registered (registration={}) — retry",
            result.registration,
        )),
        Err(e) => RoundResult::Failed(e.message.clone()),
    }
}

/// One offline REDEEM's settlement round (§12.2, receiver leg), on a wallet
/// already reverted to the hop's anchor: re-redeem the delivered validator
/// cheque through the ordinary online `redeem()` — registering the claim
/// (arming `cheque_claims` consume-once) and healing the scar. Fee-free (§12.7)
/// + Core determinism ⇒ idempotent. A failure is NOT auto-discarded: §12.4/§12.9
/// make discard an app choice via `ark_discard` (`ark_pending_status` surfaces
/// the `rejected` status).
fn redeem_round<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &crate::redeem::RedeemConfig,
    cheque_id: &str,
) -> RoundResult
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    match crate::redeem::redeem(wallet, cheque_id, nabla, config) {
        Ok(_) => RoundResult::Settled,
        Err(e) => RoundResult::Failed(e.message.clone()),
    }
}

fn backfill_send_config(config: &crate::send::SendConfig) -> crate::send::SendConfig {
    let mut config = config.clone();
    if config.validators.is_empty() {
        config.validators = crate::runtime::runtime().validator_triples();
    }
    if config.nabla_addresses.is_empty() {
        config.nabla_addresses = crate::runtime::runtime().nabla_tcp.clone();
    }
    config
}

fn backfill_redeem_config(config: &crate::redeem::RedeemConfig) -> crate::redeem::RedeemConfig {
    let mut config = config.clone();
    if config.validators.is_empty() {
        config.validators = crate::runtime::runtime().validator_triples();
    }
    if config.nabla_tcp_addresses.is_empty() {
        config.nabla_tcp_addresses = crate::runtime::runtime().nabla_tcp.clone();
    }
    config
}

/// Deliver any settlement cheques and map trade txid → cheque_id.
fn delivered_cheques<S: Storage + Clone, P: Platform + Clone>(
    wallet: &mut Wallet<S, P>,
    maildir_path: &str,
) -> SdkResult<std::collections::HashMap<String, String>> {
    let received = wallet.recv(maildir_path)?;
    let mut by_txid = std::collections::HashMap::new();
    for c in &received {
        if let Some(t) = axiom_sdk_core::redeem::txid_from_cheque_id(&c.cheque_id) {
            by_txid.insert(t, c.cheque_id.clone());
        }
    }
    Ok(by_txid)
}

fn send_hops<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> SdkResult<Vec<Hop>> {
    Ok(read_records(wallet, &settle_dir(wallet))?
        .into_iter()
        .map(|(file, rec)| Hop::Send { file, rec })
        .collect())
}

fn redeem_hops<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    by_txid: &std::collections::HashMap<String, String>,
) -> SdkResult<Vec<Hop>> {
    Ok(read_redeem_records(wallet)?
        .into_iter()
        .map(|(file, rec)| {
            let cheque_id = by_txid.get(&rec.txid_hex).cloned();
            Hop::Redeem { file, rec, cheque_id }
        })
        .collect())
}

fn run_round<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    send_config: Option<&crate::send::SendConfig>,
    redeem_config: Option<&crate::redeem::RedeemConfig>,
    hop: &Hop,
) -> RoundResult
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    match (hop, send_config, redeem_config) {
        (Hop::Send { rec, .. }, Some(c), _) => send_round(wallet, nabla, c, rec),
        (Hop::Redeem { cheque_id: Some(cid), .. }, _, Some(c)) => redeem_round(wallet, nabla, c, cid),
        _ => RoundResult::Failed("Ark settlement: no config for this hop kind".to_string()),
    }
}

/// Settle queued offline SENDS only (§12.2, sender leg). Thin wrapper — prefer
/// [`ark_settle_all`], which settles sends AND receives in one chain-ordered
/// pass (a wallet's offline chain interleaves both, and settling them from
/// separate passes reverts a hop behind an already-registered later hop →
/// `needs_resync` divergence, soak 9).
pub fn ark_settle<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &crate::send::SendConfig,
) -> SdkResult<Vec<ArkSettleOutcome>>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    crate::runtime::ensure_setup()?;
    let config = backfill_send_config(config);
    let hops = send_hops(wallet)?;
    settle_pass(wallet, hops, |w, hop| run_round(w, nabla, Some(&config), None, hop))
}

/// Settle queued offline REDEEMS only (§12.2, receiver leg). Thin wrapper —
/// prefer [`ark_settle_all`] (see the ordering note there).
pub fn ark_settle_receive<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &crate::redeem::RedeemConfig,
) -> SdkResult<Vec<ArkSettleOutcome>>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    crate::runtime::ensure_setup()?;
    let config = backfill_redeem_config(config);
    let by_txid = delivered_cheques(wallet, &config.maildir_path)?;
    let hops = redeem_hops(wallet, &by_txid)?;
    settle_pass(wallet, hops, |w, hop| run_round(w, nabla, None, Some(&config), hop))
}

/// §12.2 UNIFIED settlement — the structural fix (soak 9). Settle the wallet's
/// WHOLE offline chain in ONE pass, sends and receives MERGED in chain
/// (creation) order. A wallet's offline history interleaves send links (it
/// paid) and receive links (it was paid) on one chain; each hop's registration
/// advances Nabla's head to exactly the state the NEXT hop consumes, so the two
/// legs MUST be replayed in that single order. Draining them from independent
/// passes reverts a hop to a snapshot sitting behind an already-registered
/// later hop → `reg.old_state ≠ Nabla head` → "registration does not match
/// receipt" → the wallet is wrongly flagged `needs_resync`. Here every
/// unsettled offline link settles forward from the last-settled tip; hop n+1
/// reverts to hop n's freshly SETTLED position (KI#252, [`settle_pass`]).
pub fn ark_settle_all<S, P, N>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    send_config: &crate::send::SendConfig,
    redeem_config: &crate::redeem::RedeemConfig,
) -> SdkResult<Vec<ArkSettleOutcome>>
where
    S: Storage + Clone,
    P: Platform + Clone,
    N: axiom_sdk_core::traits::NablaTransport,
{
    crate::runtime::ensure_setup()?;
    let send_config = backfill_send_config(send_config);
    let redeem_config = backfill_redeem_config(redeem_config);
    let by_txid = delivered_cheques(wallet, &redeem_config.maildir_path)?;
    let mut hops = send_hops(wallet)?;
    hops.extend(redeem_hops(wallet, &by_txid)?);
    settle_pass(wallet, hops, |w, hop| {
        run_round(w, nabla, Some(&send_config), Some(&redeem_config), hop)
    })
}

// ── §12.9 The Ark reconciliation PRIMITIVES — tools, not a process ──
//
// `ark_pending_status` (read) + `ark_discard` (local revert) surface information
// and do a local action; they contain NO policy, NO loops, NO auto-decisions.
// The app (wallet / integrator / soak harness) drives conservation to zero by
// reading the sweep, seeing a loser's `rejected` credit, and CHOOSING to
// discard. `ark_settle`/`ark_settle_all` above are the third primitive (§12.2).

/// One row of the read-only [`ark_pending_status`] sweep — the STANDARD Nabla
/// registration lifecycle for a single queued Ark settlement (§12.9). Nothing
/// Ark-specific is invented: `status` is exactly what any registration has.
pub struct ArkPendingStatusRow {
    /// `txid_hex` for a send record; the cheque_id (or, if the bundle is not on
    /// disk yet, the trade `txid_hex`) for a redeem record. This is the value
    /// [`ark_discard`] takes to drop the entry.
    pub id: String,
    /// `"send"` (sender-send settle queue) | `"redeem"` (receiver-redeem queue).
    pub kind: String,
    /// `"cleared"` (registered — happy path) | `"pending"` (in flight) |
    /// `"bundle_received"` (validator cheque present, not yet registered) |
    /// `"rejected"` (hard state-conflict / the source txid is not registered —
    /// the void / fork-loser case).
    pub status: String,
}

/// Read-only Nabla /query-txid probe. Returns `true` iff the txid is registered
/// / known to Nabla (`"REDEEMED"`/`"BURNED"` — i.e. its send completed), `false`
/// for `"NOT_REDEEMED"` or an unreachable node. Registers nothing; pure read.
fn txid_is_registered<N>(nabla: &N, txid_hex: &str) -> bool
where
    N: axiom_sdk_core::traits::NablaTransport,
{
    match crate::redeem::query_nabla_txid(nabla, &[], txid_hex) {
        Some(r) => matches!(r.status.as_str(), "REDEEMED" | "BURNED"),
        None => false,
    }
}

/// §12.9 — read-only sweep of BOTH Ark settlement queues (sender-send +
/// receiver-redeem). Reports one `{id, kind, status}` row per queued entry,
/// derived from the ordinary Nabla registration lifecycle (`/query-txid`). It
/// **registers nothing and touches no k0 link** — a pure read. It decides
/// nothing: the app reads it and CHOOSES `ark_settle` (wait/retry) or
/// `ark_discard` (give up).
///
/// Status derivation (invents nothing — §12.9 table):
///   - send row (own txid): registered → `cleared`; else → `pending`.
///   - redeem row (keyed on the BACKING SEND txid, which must register first,
///     §12.2): backing send not registered → `rejected` (void / fork-loser,
///     §12.3); registered + the validator cheque bundle present → `bundle_received`;
///     registered but bundle not yet on disk → `pending`.
pub fn ark_pending_status<S, P, N>(
    wallet: &Wallet<S, P>,
    nabla: &N,
    nabla_tcp_addresses: &[String],
) -> SdkResult<Vec<ArkPendingStatusRow>>
where
    S: Storage,
    P: Platform,
    N: axiom_sdk_core::traits::NablaTransport,
{
    // The picker is the source of truth for /query-txid; the arg is kept for
    // API symmetry with the other Ark entry points.
    let _ = nabla_tcp_addresses;

    // Read-only map trade-txid_hex → cheque_id from the wallet's cheque store,
    // so a redeem row can report its cheque_id and detect a present-but-
    // unregistered validator bundle. No `recv()` — pure read.
    let mut cheque_by_txid: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Ok(cheques) = wallet.list_cheques(axiom_sdk_core::types::ChequeStatus::All) {
        for c in cheques {
            if let Some(t) = axiom_sdk_core::redeem::txid_from_cheque_id(&c.cheque_id) {
                cheque_by_txid.entry(t).or_insert(c.cheque_id);
            }
        }
    }

    let mut rows = Vec::new();

    // ── Sender-send settle queue ──
    for (_file, rec) in read_records(wallet, &settle_dir(wallet))? {
        let txid_hex = match ciborium::from_reader::<Transaction, _>(rec.tx_cbor.as_slice()) {
            Ok(tx) => hex::encode(axiom_core_logic::compute::compute_txid(&tx)),
            Err(_) => continue,
        };
        let status = if txid_is_registered(nabla, &txid_hex) { "cleared" } else { "pending" };
        rows.push(ArkPendingStatusRow {
            id: txid_hex,
            kind: "send".to_string(),
            status: status.to_string(),
        });
    }

    // ── Receiver-redeem settle queue ──
    for (_file, rec) in read_redeem_records(wallet)? {
        let id = cheque_by_txid.get(&rec.txid_hex).cloned().unwrap_or_else(|| rec.txid_hex.clone());
        let status = if txid_is_registered(nabla, &rec.txid_hex) {
            // Backing send registered → the redeem can settle. Present cheque
            // bundle = ready to register; else still waiting on delivery.
            if cheque_by_txid.contains_key(&rec.txid_hex) { "bundle_received" } else { "pending" }
        } else {
            // Backing send never registered → void / fork-loser (§12.3).
            "rejected"
        };
        rows.push(ArkPendingStatusRow {
            id,
            kind: "redeem".to_string(),
            status: status.to_string(),
        });
    }

    Ok(rows)
}

/// §12.4 / §12.9 — LOCAL discard of an un-settled pending Ark credit (the "give
/// up" action). Takes a queue entry `id` (`txid_hex` for a send record,
/// `cheque_id` for a redeem record), loads the record, reverts the wallet to
/// that record's `pre_*` snapshot (dropping the optimistic credit for a
/// redeem), removes the queue entry file, and saves. **Local only — no network,
/// no witnesses** (§12.4: an un-settled fork-refused credit was never witnessed,
/// so there is nothing to burn; discard = revert). Returns the amount discarded.
pub fn ark_discard<S, P>(wallet: &mut Wallet<S, P>, id: &str) -> SdkResult<u64>
where
    S: Storage,
    P: Platform,
{
    // Both queues key their record files by `txid_hex`; a cheque_id is
    // "txid_hex:sender", so normalize to the leading txid_hex.
    let txid_hex = axiom_sdk_core::redeem::txid_from_cheque_id(id)
        .unwrap_or_else(|| id.to_string());

    // 1) Sender-send settle queue.
    for (file, rec) in read_records(wallet, &settle_dir(wallet))? {
        let rec_txid = ciborium::from_reader::<Transaction, _>(rec.tx_cbor.as_slice())
            .ok()
            .map(|tx| (hex::encode(axiom_core_logic::compute::compute_txid(&tx)), tx.amount));
        let file_txid = file.strip_suffix(".cbor").unwrap_or(&file);
        if file_txid == txid_hex || rec_txid.as_ref().map(|(t, _)| t.as_str()) == Some(txid_hex.as_str()) {
            let amount = rec_txid.map(|(_, a)| a).unwrap_or(0);
            revert_to_anchor(wallet, &rec.pre_snapshot())?;
            let _ = wallet.storage_ref().remove(&format!("{}/{}", settle_dir(wallet), file));
            wallet.save()?;
            return Ok(amount);
        }
    }

    // 2) Receiver-redeem settle queue — reverting to `pre_*` drops the
    //    optimistic +A credit the offline redeem applied.
    for (file, rec) in read_redeem_records(wallet)? {
        let file_txid = file.strip_suffix(".cbor").unwrap_or(&file);
        if file_txid == txid_hex || rec.txid_hex == txid_hex {
            let amount = rec.amount;
            revert_to_anchor(wallet, &rec.pre_snapshot())?;
            let _ = wallet.storage_ref().remove(&format!("{}/{}", redeem_settle_dir(wallet), file));
            wallet.save()?;
            return Ok(amount);
        }
    }

    Err(SdkError::fatal(
        ErrorCode::InternalError,
        format!("ark_discard: no queued Ark settlement entry matches id={id}"),
    ))
}

// ── KI#252 tests: multi-hop Ark settlement (F-6 audit §2 fix step 5) ──────
//
// The pass logic (`settle_pass`: guard, revert, promote, restore, stop) runs
// as shipped. The ONLINE round is simulated, because a real k=3 round needs
// live validators and Nabla: the simulated round applies Core's own anchor
// predicates with Core's builders — `verify_declared_state_anchored`'s body
// (seq == receipt seq, `compute::compute_state_hash` == receipt.state_hash;
// CL2 Step 1d / F-1(b) CL5 Step 3.6) plus CL2 Step 1c (consumed == receipt's
// produced state) for a send — and lands Core's deterministic produced state
// (`validation::compute_redeem_state_id` / `compute::compute_produced_state_id`).
// It refuses `StateNotAnchored` exactly where Core does. The live measurement
// is the soak's multi-hop settle, owed after the rotation.
//
// Mutations (run 2026-10-02, each reverted exactly):
//   (i)   drop the `promote_successors(..)` call in `settle_pass`
//         → `two_offline_receives_*`, `two_offline_sends_*` and
//         `fail_then_retry_*` RED (hop 2 left queued: "predecessor hop not settled").
//   (ii)  (i) + guard disabled (`anchor_holds` returns Ok) → hop 2 reaches the
//         simulated Core and is refused `StateNotAnchored` (same three RED, plus
//         `unanchored_hop_*`).
//   (iii) swap `set_last_receipt` / `set_ark_prev` in `revert_to_anchor`
//         → `fail_then_retry_*` RED (ark_prev clobbered with the k=3 receipt).
//   (iv)  restore the per-hop `before` view on `Failed` (the pre-fix
//         behaviour) → `fail_then_retry_*` RED (balance left at the settled
//         S1, not the offline tip).
//   (v)   accept any `format_version` in `check_record_version`
//         → `old_format_record_is_a_loud_error` RED.
#[cfg(test)]
mod ki252_settle_tests {
    use super::*;
    use axiom_core_logic::types::FactLink;

    type W = Wallet<crate::FsStorage, crate::DesktopPlatform>;

    fn wallet(tag: &str) -> W {
        let base = std::env::temp_dir()
            .join(format!("axm-ki252-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        crate::Wallet::create(
            "k2", "k2@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap()
    }

    fn state_hash(w: &W, balance: u64, seq: u64) -> [u8; 32] {
        axiom_core_logic::compute::compute_state_hash(
            w.public_key(), balance, seq, w.hibernation_until(), w.wall_clock_lock(),
            w.emission_claimed_epoch(), w.stake_floor_until(), &w.wallet_format(),
        )
    }

    /// A receipt binding (balance, seq, state) — `required_k` 3 = a validator
    /// round, 0 = an offline k=0 receipt.
    fn receipt(w: &W, txid: [u8; 32], balance: u64, seq: u64, state: [u8; 32], k: u8) -> Vec<u8> {
        let r = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                cheque_txid: txid,
                produced_state_id: state,
                new_wallet_seq: seq,
                commitment_hash: [0u8; 32],
                witness_sigs: Vec::new(),
                required_k: k,
                core_id: [0u8; 32],
                fee_breakdown: Vec::new(),
                state_hash: state_hash(w, balance, seq),
                is_dev_class: true,
                oods_flag: None,
                sender_state: None,
            },
        );
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        b
    }

    fn link(txid: [u8; 32], prev: [u8; 32], new: [u8; 32], amount: u64, k: u8) -> FactLink {
        FactLink {
            tx_id: txid,
            previous_state_id: prev,
            new_state_id: new,
            amount,
            tick: 0,
            required_k: k,
            witnesses: Vec::new(),
            nabla_confirmation: None,
            burn_proof: None,
            burn_target_tx_id: None,
            recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: Vec::new(),
            inherited_scar_resolutions: Vec::new(),
            sender_anchor: None,
            is_dev_class: true,
            receiver_witness: None,
        }
    }

    fn chain_of(w: &W) -> FactChain {
        w.fact_chain()
            .map(|b| ciborium::from_reader::<FactChain, _>(b).unwrap())
            .unwrap_or_else(FactChain::new)
    }

    fn set_chain(w: &mut W, c: &FactChain) {
        let mut b = Vec::new();
        ciborium::into_writer(c, &mut b).unwrap();
        w.set_fact_chain(Some(b)).unwrap();
    }

    fn arr(v: &[u8]) -> [u8; 32] { v.try_into().unwrap() }

    /// K2 after an online k≥3 charge: balance 1000 at S0, R0 binds S0.
    fn charged(tag: &str) -> W {
        let mut w = wallet(tag);
        let s0 = [0x50; 32];
        w.set_balance(1000);
        w.set_wallet_seq(4);
        w.set_state_id(s0.to_vec());
        let r0 = receipt(&w, [0xC0; 32], 1000, 4, s0, 3);
        w.set_last_receipt(Some(r0)); // also syncs ark_prev (wallet.rs)
        set_chain(&mut w, &FactChain { checkpoint: None, links: vec![link([0xC0; 32], [0x4F; 32], s0, 1000, 3)] });
        w.save().unwrap();
        w
    }

    fn snapshot_redeem(w: &W, txid: [u8; 32], amount: u64, created: u64) -> ArkPendingRedeem {
        ArkPendingRedeem {
            format_version: ARK_PENDING_FORMAT_VERSION,
            txid_hex: hex::encode(txid),
            amount,
            pre_balance: w.balance(),
            pre_wallet_seq: w.wallet_seq(),
            pre_state_id: w.state_id().to_vec(),
            pre_hibernation: w.hibernation_until(),
            pre_wall_clock_lock: w.wall_clock_lock(),
            pre_emission_claimed_epoch: w.emission_claimed_epoch(),
            pre_stake_floor_until: w.stake_floor_until(),
            pre_wallet_format: w.wallet_format(),
            pre_last_receipt: w.last_receipt().map(|b| b.to_vec()),
            pre_ark_prev: w.ark_prev().map(|b| b.to_vec()),
            pre_fact_chain: w.fact_chain().map(|b| b.to_vec()),
            created_at_secs: created,
        }
    }

    /// One OFFLINE k=0 receive, as `ark_trade_redeem` applies it: balance,
    /// state, chain and `ark_prev` move; `last_receipt` does not. Queues the
    /// pre-redeem record.
    fn offline_receive(w: &mut W, txid: [u8; 32], amount: u64, created: u64) {
        let rec = snapshot_redeem(w, txid, amount, created);
        let nb = w.balance() + amount;
        let seq = w.wallet_seq(); // CL5 does not bump seq
        let ns = axiom_core_logic::validation::compute_redeem_state_id(w.public_key(), nb, seq, &txid);
        let mut c = chain_of(w);
        c.links.push(link(txid, arr(w.state_id()), ns, amount, 0));
        let k0 = receipt(w, txid, nb, seq, ns, 0);
        w.set_balance(nb);
        w.set_state_id(ns.to_vec());
        set_chain(w, &c);
        w.set_ark_prev(Some(k0));
        w.save().unwrap();
        write_redeem_record(w, &rec.txid_hex.clone(), &rec).unwrap();
    }

    /// One OFFLINE k=0 send, as `ark_trade_finalize` applies it. Queues the
    /// pre-trade record. Returns the trade txid.
    fn offline_send(w: &mut W, amount: u64, nonce: u64, created: u64) -> [u8; 32] {
        let tx = Transaction {
            client_pk: w.public_key().to_vec(),
            consumed_state_id: arr(w.state_id()),
            wallet_seq: w.wallet_seq() + 1,
            amount,
            nonce,
            ..Default::default()
        };
        let txid = axiom_core_logic::compute::compute_txid(&tx);
        let mut tx_cbor = Vec::new();
        ciborium::into_writer(&tx, &mut tx_cbor).unwrap();
        let s = snapshot_redeem(w, txid, amount, created);
        let rec = ArkPendingTrade {
            format_version: ARK_PENDING_FORMAT_VERSION,
            request_id: format!("ark-test-{nonce}"),
            tx_cbor,
            pre_balance: s.pre_balance,
            pre_wallet_seq: s.pre_wallet_seq,
            pre_state_id: s.pre_state_id,
            pre_hibernation: s.pre_hibernation,
            pre_wall_clock_lock: s.pre_wall_clock_lock,
            pre_emission_claimed_epoch: s.pre_emission_claimed_epoch,
            pre_stake_floor_until: s.pre_stake_floor_until,
            pre_wallet_format: s.pre_wallet_format,
            pre_last_receipt: s.pre_last_receipt,
            pre_ark_prev: s.pre_ark_prev,
            pre_fact_chain: s.pre_fact_chain,
            created_at_secs: created,
        };
        let nb = w.balance() - amount;
        let ns = axiom_core_logic::compute::compute_produced_state_id(
            w.public_key(), nb, tx.wallet_seq, &tx.consumed_state_id, nonce);
        let mut c = chain_of(w);
        c.links.push(link(txid, tx.consumed_state_id, ns, amount, 0));
        let k0 = receipt(w, txid, nb, tx.wallet_seq, ns, 0);
        w.set_balance(nb);
        w.set_wallet_seq(tx.wallet_seq);
        w.set_state_id(ns.to_vec());
        set_chain(w, &c);
        w.set_ark_prev(Some(k0));
        w.save().unwrap();
        write_record(w, &settle_dir(w), &hex::encode(txid), &rec).unwrap();
        txid
    }

    /// Core's §15 predicate on the reverted wallet against its last receipt
    /// (`verify_declared_state_anchored`'s body, Core's builder).
    fn core_anchor(w: &W) -> Result<Receipt, String> {
        let r: Receipt = ciborium::from_reader(w.last_receipt().ok_or("no receipt")?).unwrap();
        if r.new_wallet_seq != w.wallet_seq()
            || state_hash(w, w.balance(), w.wallet_seq()) != r.state_hash
        {
            return Err("StateNotAnchored".into());
        }
        Ok(r)
    }

    /// The simulated validator round (see the module note): Core's anchor
    /// predicates, then Core's deterministic produced state, k=3 receipt and
    /// k=3 link.
    fn online_round(w: &mut W, hop: &Hop) -> RoundResult {
        let prev = match core_anchor(w) {
            Ok(r) => r,
            Err(e) => return RoundResult::Failed(e),
        };
        let (txid, nb, seq, consumed, ns, amount) = match hop {
            Hop::Redeem { rec, .. } => {
                let txid = arr(&hex::decode(&rec.txid_hex).unwrap());
                let nb = w.balance() + rec.amount;
                let seq = w.wallet_seq();
                let ns = axiom_core_logic::validation::compute_redeem_state_id(w.public_key(), nb, seq, &txid);
                (txid, nb, seq, arr(w.state_id()), ns, rec.amount)
            }
            Hop::Send { rec, .. } => {
                let tx: Transaction = ciborium::from_reader(rec.tx_cbor.as_slice()).unwrap();
                // CL2 Step 1c — consumed == the anchor receipt's produced state.
                if tx.consumed_state_id != prev.produced_state_id
                    || tx.consumed_state_id.as_slice() != w.state_id()
                {
                    return RoundResult::Failed("InvalidStateId".into());
                }
                let nb = w.balance() - tx.amount;
                let ns = axiom_core_logic::compute::compute_produced_state_id(
                    w.public_key(), nb, tx.wallet_seq, &tx.consumed_state_id, tx.nonce);
                (axiom_core_logic::compute::compute_txid(&tx), nb, tx.wallet_seq,
                 tx.consumed_state_id, ns, tx.amount)
            }
        };
        let mut c = chain_of(w);
        c.links.push(link(txid, consumed, ns, amount, 3));
        let r = receipt(w, txid, nb, seq, ns, 3);
        w.set_balance(nb);
        w.set_wallet_seq(seq);
        w.set_state_id(ns.to_vec());
        set_chain(w, &c);
        w.set_last_receipt(Some(r));
        w.save().unwrap();
        RoundResult::Settled
    }

    fn all_hops(w: &W) -> Vec<Hop> {
        let mut by_txid = std::collections::HashMap::new();
        for (_, r) in read_redeem_records(w).unwrap() {
            by_txid.insert(r.txid_hex.clone(), format!("{}:sender", r.txid_hex));
        }
        let mut h = send_hops(w).unwrap();
        h.extend(redeem_hops(w, &by_txid).unwrap());
        h
    }

    fn no_k0_link(w: &W) -> bool {
        chain_of(w).links.iter().all(|l| l.required_k != 0)
    }

    fn queued(w: &W) -> usize {
        read_records(w, &settle_dir(w)).unwrap().len() + read_redeem_records(w).unwrap().len()
    }

    /// (a) The F-6 §2(b) shape: charge → two offline receives → settle. Both
    /// hops settle; the chain carries no k=0 link; the wallet lands on the
    /// offline tip state, now k=3 anchored.
    #[test]
    fn two_offline_receives_both_hops_settle_and_chain_has_no_k0_link() {
        let mut w = charged("recv2");
        offline_receive(&mut w, [0xA1; 32], 100, 1);
        offline_receive(&mut w, [0xA2; 32], 50, 2);
        let tip_state = w.state_id().to_vec();
        let hops = all_hops(&w);
        let out = settle_pass(&mut w, hops, online_round).unwrap();
        assert_eq!(out.len(), 2, "two hops");
        assert!(out.iter().all(|o| o.settled), "both hops settle: {:?}",
                out.iter().map(|o| &o.error).collect::<Vec<_>>());
        assert_eq!(w.balance(), 1150);
        assert_eq!(w.state_id(), tip_state.as_slice(), "Core determinism lands on the offline tip");
        assert!(no_k0_link(&w), "the settled chain must not keep a k=0 link");
        assert!(core_anchor(&w).is_ok(), "the final state is anchored by the last k=3 receipt");
        assert_eq!(w.ark_prev(), w.last_receipt(), "a k=3 round syncs the offline anchor");
        assert_eq!(queued(&w), 0);
    }

    /// (b) Two offline SENDS (CL2 Step 1c + 1d on hop 2).
    #[test]
    fn two_offline_sends_both_hops_settle_and_chain_has_no_k0_link() {
        let mut w = charged("send2");
        offline_send(&mut w, 100, 11, 1);
        offline_send(&mut w, 30, 12, 2);
        let tip_state = w.state_id().to_vec();
        let hops = all_hops(&w);
        let out = settle_pass(&mut w, hops, online_round).unwrap();
        assert!(out.len() == 2 && out.iter().all(|o| o.settled), "both hops settle: {:?}",
                out.iter().map(|o| &o.error).collect::<Vec<_>>());
        assert_eq!(w.balance(), 870);
        assert_eq!(w.state_id(), tip_state.as_slice());
        assert!(no_k0_link(&w));
        assert_eq!(queued(&w), 0);
    }

    /// (c) Fail-then-retry: hop 2's round fails once. The pass stops; the wallet
    /// shows the OFFLINE TIP (balance and `ark_prev` survive), with
    /// `last_receipt` = the newest k=3 receipt actually settled; hop 2's record
    /// is promoted on disk. The next pass settles it.
    #[test]
    fn fail_then_retry_keeps_offline_tip_and_settles_on_retry() {
        let mut w = charged("retry");
        offline_receive(&mut w, [0xB1; 32], 100, 1);
        offline_receive(&mut w, [0xB2; 32], 50, 2);
        offline_receive(&mut w, [0xB3; 32], 7, 3);
        let tip_balance = w.balance();
        let tip_state = w.state_id().to_vec();
        let tip_ark_prev = w.ark_prev().map(|b| b.to_vec());

        let mut n = 0;
        let hops = all_hops(&w);
        let out = settle_pass(&mut w, hops, |w, hop| {
            n += 1;
            if n == 2 { RoundResult::Failed("transient".into()) } else { online_round(w, hop) }
        }).unwrap();
        assert_eq!(out.len(), 2, "the pass stops at the first failed hop (hop 3 not attempted)");
        assert!(out[0].settled && !out[1].settled);
        assert_eq!(w.balance(), tip_balance, "the offline balance survives the failure");
        assert_eq!(w.state_id(), tip_state.as_slice());
        assert_eq!(w.ark_prev().map(|b| b.to_vec()), tip_ark_prev,
                   "ark_prev must stay the offline tip pointer, not the k=3 receipt");
        let r: Receipt = ciborium::from_reader(w.last_receipt().unwrap()).unwrap();
        assert_eq!(r.required_k, 3);
        assert_eq!(r.txid, [0xB1; 32], "last_receipt = the newest k=3 receipt actually settled");
        let promoted = read_redeem_records(&w).unwrap().into_iter()
            .find(|(_, r)| r.txid_hex == hex::encode([0xB2; 32])).unwrap().1;
        assert_eq!(promoted.pre_last_receipt.as_deref(), w.last_receipt(),
                   "hop 2's snapshot was promoted to hop 1's settled position on disk");

        let hops = all_hops(&w);
        let out = settle_pass(&mut w, hops, online_round).unwrap();
        assert!(out.len() == 2 && out.iter().all(|o| o.settled), "retry settles hops 2 and 3: {:?}",
                out.iter().map(|o| &o.error).collect::<Vec<_>>());
        assert_eq!(w.balance(), tip_balance);
        assert!(no_k0_link(&w));
        assert_eq!(queued(&w), 0);
    }

    /// (d) The guard: an unpromoted 2nd hop (its snapshot pairs the offline
    /// S1 with R0) is left queued without a round.
    #[test]
    fn unanchored_hop_is_left_queued_without_a_round() {
        let mut w = charged("guard");
        offline_receive(&mut w, [0xD1; 32], 100, 1);
        offline_receive(&mut w, [0xD2; 32], 50, 2);
        let hops: Vec<Hop> = all_hops(&w).into_iter()
            .filter(|h| h.txid_hex() == hex::encode([0xD2; 32])).collect();
        let mut rounds = 0;
        let out = settle_pass(&mut w, hops, |_, _| { rounds += 1; RoundResult::Settled }).unwrap();
        assert_eq!(rounds, 0, "no doomed round is issued");
        assert!(!out[0].settled);
        assert!(out[0].error.as_deref().unwrap().contains("predecessor hop not settled"));
        assert_eq!(queued(&w), 2);
    }

    /// (e) RULE 2 / KI#252 step 2: an old-format record is a LOUD error, never
    /// a silent skip that strands the credit.
    #[test]
    fn old_format_record_is_a_loud_error() {
        let w = charged("ver");
        let mut rec = snapshot_redeem(&w, [0xE1; 32], 5, 1);
        rec.format_version = 1;
        write_redeem_record(&w, "old", &rec).unwrap();
        let err = read_redeem_records(&w).err().expect("a v1 record must not be skipped");
        assert!(err.message.contains("format_version 1"), "{}", err.message);
    }
}
