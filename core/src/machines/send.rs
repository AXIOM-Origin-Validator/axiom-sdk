//! `SendMachine` — browser/WASM normal send (sender → a different
//! receiver). Structurally the genesis fund machine with the normal-send
//! differences: `kind=Normal`, the wallet's real `consumed_state_id` +
//! `wallet_seq`, `prev_receipts` in CL1 + the witness payload, S-ABR
//! validator overlap, and `new_balance = balance − amount` (receiver-pays:
//! the sender loses only the amount; fees are paid by the receiver at
//! redeem). The sender never touches cheques — it commits its own state +
//! registers; the receiver `recv`s + redeems separately.
//!
//! Reuses the canonical builders ([`crate::ump::build_send_transaction`],
//! [`crate::ump::build_witness_request`]) and the genesis machine's shared
//! response/register helpers ([`crate::machines::genesis_claim::parse_response`]
//! et al.) — same typed-UMP-out / raw-CBOR-in pattern, no struct literals.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::types::{FactChain, Receipt, Transaction};
use axiom_core_logic::types::WitnessSig;

use crate::errors::{ErrorCode, SdkError};
use crate::machine::{IoRequest, IoResult, Machine, StepResult};
use crate::machines::ack_parsers::parse_register_ack;
use crate::machines::genesis_claim::{build_register_message, parse_response};
use crate::machines::pending_round::{PendingRound, PENDING_ROUND_FORMAT_VERSION};
use crate::machines::pending_scar::{PendingScarSend, PENDING_SCAR_SEND_FORMAT_VERSION};

/// One validator in the available pool. The machine S-ABR-selects `k`.
#[derive(Debug, Clone)]
pub struct SendValidator {
    pub validator_id: [u8; 32],
    pub email: String,
}

/// YPX-001 §1.5.1 — pinned re-initiation context for a scar-consent retry.
#[derive(Debug, Clone)]
pub struct ScarRetry {
    pub nonce: u64,
    pub epoch: u64,
    pub passcode: u32,
    /// The validator that generated + stored the passcode (and notified the
    /// receiver). Forced to hop 1.
    pub pinned_validator: [u8; 32],
}

/// Immutable inputs for a normal send.
#[derive(Debug, Clone)]
pub struct SendConfig {
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    pub sender_address: String,
    pub receiver_wallet_id: String,
    pub receiver_address: Option<String>,
    pub amount: u64,
    pub reference: String,
    pub offered_fee: u64,
    pub core_id: [u8; 32],
    /// Sender's current (pre-send) state.
    pub current_balance: u64,
    pub current_wallet_seq: u64,
    pub current_state_id: [u8; 32],
    /// Sender's last receipt (CBOR) — drives CL1 `prev_receipts` + the
    /// S-ABR overlap validator set. `None` only if the wallet has none.
    pub last_receipt_cbor: Option<Vec<u8>>,
    pub fact_chain_cbor: Option<Vec<u8>>,
    /// Available validator pool (≥ k); S-ABR picks k with overlap.
    pub validators: Vec<SendValidator>,
    pub k: usize,
    /// Poisoned committers to avoid (YPX-018 active recovery).
    pub blacklist: Vec<[u8; 32]>,
    pub nabla_tcp_addresses: Vec<String>,
    pub inbox_new: String,
    pub inbox_cur: String,
    pub poll_interval_ms: u64,
    pub poll_max_rounds: u32,
    /// YPX-021 §8.2 — the Nabla OODS reading the wallet fetched before
    /// starting the machine (the machine itself does no IO). `None` = no
    /// flag on the receipt (Phase 1).
    pub oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    /// Resumable rounds (2026-07-08): full path to persist/re-load the
    /// interrupted round, `{wallet_dir}/pending_round/current.cbor`. On a
    /// per-hop poll timeout the machine writes a [`PendingRound`] here via
    /// `IoRequest::StorageWrite`; a resume entry re-loads it into `resume`.
    pub pending_round_path: String,
    /// YPX-001 §1.5.1 — full path to `{wallet_dir}/scar_pending/current.cbor`.
    /// When the consent gate PAUSES this send, the machine persists a
    /// [`PendingScarSend`] here (mirror of the `pending_round_path` timeout
    /// persist) so the pause survives a restart and the caller can
    /// re-initiate once the receiver shares the passcode.
    pub scar_pending_path: String,
    /// `Some` on a scar-consent RE-INITIATION: pins the paused send's
    /// nonce/epoch (⇒ the SAME txid) plus the passcode and the validator that
    /// stored it (which MUST be hop 1 — only it can verify the code; the
    /// voucher it returns then clears the round's other overlapped hops).
    pub scar_retry: Option<ScarRetry>,

    /// `Some` on a RESUME entry: the persisted interrupted round to continue.
    /// A resume re-enters the SAME pipeline (not a second machine) — it
    /// pre-loads the collected sigs, sweeps the inbox for late responses, then
    /// continues the remaining hops with the SAME tx. `None` for a fresh send.
    pub resume: Option<PendingRound>,
}

/// Result of a send — the caller commits this to the wallet
/// (`commit_protocol_transition`).
#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub txid: Vec<u8>,
    pub produced_state_id: Vec<u8>,
    pub new_balance: u64,
    pub new_wallet_seq: u64,
    pub receipt_cbor: Vec<u8>,
    pub fact_chain_cbor: Vec<u8>,
    pub registered: bool,
    /// YPX-021 §8.2: the writer's OODS reading from the RegisterAck (ciborium
    /// bytes) — the caller stashes it (`wallet.set_last_oods_attestation`) so
    /// the NEXT op (esp. a recovery, which REQUIRES it) carries it.
    pub oods_attestation_cbor: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Start,
    AwaitEpoch,
    AwaitNonce,
    AwaitCl1,
    AwaitDeliver,
    AwaitList,
    AwaitRead,
    AwaitRename,
    AwaitSleep,
    AwaitRegister,
    AwaitFactConfirm,
    // Resumable rounds (2026-07-08).
    /// Wrote the [`PendingRound`] after a per-hop timeout; the next step
    /// surfaces the resumable `NetworkTimeout`.
    AwaitPersistTimeout,
    /// YPX-001 §1.5.1 — wrote the [`PendingScarSend`] after the consent gate
    /// PAUSED the send; the next step surfaces `ScarConsentRequired`.
    AwaitPersistScar,
    /// A resume entry sweeping the inbox for late responses to the round's
    /// validators before continuing the remaining hops.
    ResumeSweepList,
    ResumeSweepRead,
    ResumeSweepRename,
    Done,
}

pub struct SendMachine {
    cfg: SendConfig,
    phase: Phase,
    /// YPX-001 §1.5.1 — consent voucher issued by the passcode-verifying hop
    /// (scar-retry rounds only); carried on every SUBSEQUENT hop's request so
    /// the round's other overlapped validators verify consent instead of
    /// re-gating.
    scar_voucher: Option<axiom_core_logic::types::ScarConsentVoucher>,

    epoch: u64,
    nonce: u64,
    tx: Option<Transaction>,
    cl1_proof: Vec<u8>,
    prev_receipts: Vec<Receipt>,
    sender_fact_chain: Option<FactChain>,

    selected: Vec<SendValidator>,
    accumulated_sigs: Vec<WitnessSig>,
    hop: usize,

    // Resumable rounds: `true` while re-entering with a persisted round.
    resuming: bool,
    // Late-response sweep cursor (resume only).
    sweep_files: Vec<String>,
    sweep_idx: usize,

    poll_round: u32,
    poll_files: Vec<String>,
    read_idx: usize,

    receipt_cbor: Vec<u8>,
    fact_chain_cbor: Vec<u8>,
    produced_state_id: Vec<u8>,
    txid: Vec<u8>,

    register_msg: Vec<u8>,
    register_idx: usize,
    registered: bool,

    // YPX-021 §8.2 — the RegisterAck's OODS reading (captured for the caller).
    ack_oods_cbor: Option<Vec<u8>>,

    // FACT-confirm stage — splice nabla_confirmation onto the new send
    // link's tip so it is confirmed, not a false scar.
    fact_confirm_msg: Vec<u8>,
    confirm_idx: usize,
    confirm_tries: usize,
}

impl SendMachine {
    pub fn new(cfg: SendConfig) -> Self {
        Self {
            cfg,
            phase: Phase::Start,
            scar_voucher: None,
            epoch: 0,
            nonce: 0,
            tx: None,
            cl1_proof: Vec::new(),
            prev_receipts: Vec::new(),
            sender_fact_chain: None,
            selected: Vec::new(),
            accumulated_sigs: Vec::new(),
            hop: 0,
            resuming: false,
            sweep_files: Vec::new(),
            sweep_idx: 0,
            poll_round: 0,
            poll_files: Vec::new(),
            read_idx: 0,
            receipt_cbor: Vec::new(),
            fact_chain_cbor: Vec::new(),
            produced_state_id: Vec::new(),
            txid: Vec::new(),
            register_msg: Vec::new(),
            register_idx: 0,
            registered: false,
            ack_oods_cbor: None,
            fact_confirm_msg: Vec::new(),
            confirm_idx: 0,
            confirm_tries: 0,
        }
    }

    /// After a successful register, fetch the FACT confirmation and splice it
    /// onto the send link (the chain tip). Mirrors the genesis/redeem tail;
    /// non-fatal (state committed regardless). `is_genesis_claim=false`.
    fn start_fact_confirm(&mut self) -> StepResult<SendOutcome> {
        let new_state: [u8; 32] = match self.produced_state_id.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => return self.finish(),
        };
        self.fact_confirm_msg = match crate::machines::fact_confirm::build_fact_confirm_request(
            &self.cfg.public_key,
            &self.cfg.current_state_id,
            &new_state,
            &self.accumulated_sigs,
            false,
        ) {
            Ok(m) => m,
            Err(_) => return self.finish(),
        };
        self.confirm_idx = self.register_idx;
        self.confirm_tries = 0;
        self.phase = Phase::AwaitFactConfirm;
        StepResult::Yield(IoRequest::NablaTcp {
            address: self.cfg.nabla_tcp_addresses[self.confirm_idx].clone(),
            payload: self.fact_confirm_msg.clone(),
        })
    }

    fn fatal(msg: impl Into<String>) -> StepResult<SendOutcome> {
        StepResult::Err(SdkError::fatal(ErrorCode::InternalError, msg))
    }

    fn deliver_current_hop(&self) -> StepResult<SendOutcome> {
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("send: deliver before TX built"),
        };
        let mut req = crate::ump::build_witness_request(
            tx,
            self.accumulated_sigs.clone(),
            self.prev_receipts.clone(),
            self.cfg.current_balance,
            0, // claimed_hibernation_until — SendMachine handles normal (non-hibernating) sends; the HAL completion runs via the imperative heal path
            self.cfg.offered_fee,
            Vec::new(),
            self.sender_fact_chain.clone(),
            self.cl1_proof.clone(),
            None,
            None,
            self.cfg.oods_attestation.clone(),
            None, // recall_attestation — a normal send is never a recall (YPX-022)
        );
        // YPX-001 §1.5.1 — carry the consent voucher issued by the
        // passcode-verifying hop to the round's remaining overlapped hops.
        req.scar_consent_voucher = self.scar_voucher.clone();
        let payload = match crate::ump::witness_request_to_ump(&req) {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };
        StepResult::Yield(IoRequest::DeliverToValidator {
            validator_email: self.selected[self.hop].email.clone(),
            payload,
        })
    }

    fn start_poll_round(&mut self) -> StepResult<SendOutcome> {
        if self.poll_round >= self.cfg.poll_max_rounds {
            // Per-hop patience expired. NOT a protocol verdict: the tx + sigs
            // stay valid (no witness expiry), so persist the round as RESUMABLE
            // and surface a retryable NetworkTimeout — the machine's ONLY
            // NetworkTimeout, which the wasm driver keys on to KEEP the round.
            return self.begin_persist_timeout();
        }
        self.poll_round += 1;
        self.phase = Phase::AwaitList;
        StepResult::Yield(IoRequest::StorageList { path: self.cfg.inbox_new.clone() })
    }

    /// True iff we already hold a sig from `vid` (dedup key = the sig's own
    /// `validator_id`, exactly as the native late-response sweep dedups).
    fn validator_already_signed(&self, vid: &[u8; 32]) -> bool {
        self.accumulated_sigs.iter().any(|s| &s.validator_id == vid)
    }

    /// Advance `self.hop` past any validator whose sig we already hold. A
    /// no-op on a fresh send (hop grows in lock-step with the sigs); on a
    /// resume it skips the validators the persisted round + inbox sweep
    /// already covered so we only re-deliver to the ones still owed.
    fn skip_signed_hops(&mut self) {
        while self.hop < self.selected.len()
            && self.validator_already_signed(&self.selected[self.hop].validator_id)
        {
            self.hop += 1;
        }
    }

    /// After a sig is accumulated (a normal hop, or the resume sweep): either
    /// finalize/register (k reached) or deliver the next un-signed hop. Shared
    /// by `AwaitRename` and the resume `after_sweep` so there is ONE k-reached
    /// path (no forked finalize logic — the SendMachine lesson).
    fn on_hop_complete(&mut self) -> StepResult<SendOutcome> {
        if self.accumulated_sigs.len() >= self.cfg.k {
            return self.begin_register_or_finish();
        }
        self.skip_signed_hops();
        if self.hop >= self.selected.len() {
            return Self::fatal("send: validators exhausted before k sigs");
        }
        self.poll_round = 0;
        self.phase = Phase::AwaitDeliver;
        self.deliver_current_hop()
    }

    /// k sigs are in hand — verify the finalize data, then register with Nabla
    /// (or finish if none configured). Extracted from `AwaitRename` so the
    /// resume path reaches the identical tail.
    fn begin_register_or_finish(&mut self) -> StepResult<SendOutcome> {
        if self.produced_state_id.is_empty() {
            return Self::fatal("send: k sigs but no produced_state_id");
        }
        if self.receipt_cbor.is_empty() || self.fact_chain_cbor.is_empty() {
            return Self::fatal("send: k sigs but receipt/FACT chain missing (CLAUDE.md §1)");
        }
        if self.cfg.nabla_tcp_addresses.is_empty() {
            return self.finish();
        }
        self.register_msg = match build_register_message(
            &self.cfg.public_key,
            &self.cfg.sender_address,
            &self.txid,
            &self.receipt_cbor,
            self.cfg.amount,
            &self.cfg.current_state_id,
            &self.produced_state_id,
            &self.accumulated_sigs,
            false, // normal send
            false, // not HAL re-anchor
            false, // not RECALL,
                        None, // Machine path (WASM) — burn sends use the imperative path
                    ) {
            Ok(m) => m,
            Err(e) => return StepResult::Err(e),
        };
        self.register_idx = 0;
        self.phase = Phase::AwaitRegister;
        StepResult::Yield(IoRequest::NablaTcp {
            address: self.cfg.nabla_tcp_addresses[0].clone(),
            payload: self.register_msg.clone(),
        })
    }

    /// Selection + TX build + CL1 dispatch — shared by the normal path
    /// (after Clock/Random IO) and the YPX-001 §1.5.1 scar-consent
    /// re-initiation (which pins nonce/epoch instead of drawing them).
    /// ONE implementation: a scar retry must produce the byte-identical
    /// canonical tx (minus `scar_passcode`, which is txid-excluded).
    fn build_and_start_round(&mut self) -> StepResult<SendOutcome> {

                // S-ABR validator selection: overlap with the prior round's
                // committers (from last_receipt), avoiding the blacklist.
                let available: Vec<[u8; 32]> =
                    self.cfg.validators.iter().map(|v| v.validator_id).collect();
                let prev_ids: Vec<[u8; 32]> = self
                    .cfg
                    .last_receipt_cbor
                    .as_ref()
                    .map(|lr| crate::wallet::extract_witness_validator_ids(lr))
                    .unwrap_or_default();
                let mut seed = Vec::with_capacity(16);
                seed.extend_from_slice(&self.nonce.to_le_bytes());
                seed.extend_from_slice(&self.epoch.to_le_bytes());
                let idxs = crate::send::select_validators(
                    &available,
                    None,
                    false,
                    self.cfg.k,
                    &prev_ids,
                    &self.cfg.blacklist,
                    &seed,
                );
                self.selected = idxs.iter().filter_map(|&i| self.cfg.validators.get(i).cloned()).collect();
                if self.selected.len() < self.cfg.k {
                    return Self::fatal("send: validator selection returned fewer than k");
                }
                // YPX-001 §1.5.1 — on a scar-consent re-initiation the
                // passcode-STORING validator must be hop 1: it is the only one
                // that can verify the code, and the voucher it returns is what
                // clears the round's other overlapped hops. If selection didn't
                // include it, the stored passcode is unreachable this round —
                // fail with guidance instead of burning a round that ends in
                // "No pending scar passcode".
                if let Some(sr) = self.cfg.scar_retry.clone() {
                    match self.selected.iter().position(|v| v.validator_id == sr.pinned_validator) {
                        Some(pos) => self.selected.swap(0, pos),
                        None => {
                            return StepResult::Err(SdkError::fatal(
                                ErrorCode::ScarConsentRequired,
                                "The validator that notified the receiver was not selectable for \
                                 this round — the stored passcode can only be verified there. \
                                 Retry shortly; if it stays unreachable, start a fresh send (the \
                                 gate will re-pause it and issue the receiver a new passcode).",
                            ));
                        }
                    }
                }

                // Build the typed TX + decode prev_receipts / fact_chain once.
                let tx = match crate::ump::build_send_transaction(
                    &self.cfg.private_key,
                    &self.cfg.public_key,
                    &self.cfg.sender_address,
                    &self.cfg.receiver_wallet_id,
                    self.cfg.receiver_address.clone(),
                    self.cfg.current_state_id,
                    self.cfg.current_wallet_seq + 1,
                    self.cfg.amount,
                    &self.cfg.reference,
                    self.nonce,
                    self.epoch,
                    self.cfg.core_id,
                    // YPX-001 §1.5.1: the receiver's consent token, on a
                    // re-initiation only. Excluded from compute_txid, so the
                    // txid is unchanged from the paused attempt.
                    self.cfg.scar_retry.as_ref().map(|r| r.passcode),
                ) {
                    Ok(t) => t,
                    Err(e) => return StepResult::Err(e),
                };
                // A non-genesis send MUST carry the wallet's last receipt and
                // FACT chain so validators can verify provenance. If either is
                // present but doesn't decode as its typed struct, fail loudly
                // here — otherwise the send ships with an empty prev_receipts /
                // None FACT chain and the validator rejects with a vague
                // "FACT not included", masking the real (storage-format) cause.
                if let Some(lr) = &self.cfg.last_receipt_cbor {
                    if !lr.is_empty() {
                        match ciborium::from_reader::<Receipt, _>(lr.as_slice()) {
                            Ok(r) => self.prev_receipts.push(r),
                            Err(e) => return Self::fatal(format!(
                                "send: stored last_receipt did not decode as a Receipt: {e}"
                            )),
                        }
                    }
                }
                if let Some(fc) = &self.cfg.fact_chain_cbor {
                    if !fc.is_empty() {
                        match ciborium::from_reader(fc.as_slice()) {
                            Ok(c) => self.sender_fact_chain = Some(c),
                            Err(e) => return Self::fatal(format!(
                                "send: stored FACT chain did not decode as a FactChain: {e}"
                            )),
                        }
                    }
                }

                let tx_json = match serde_json::to_vec(&tx) {
                    Ok(j) => j,
                    Err(e) => return Self::fatal(format!("send: tx json: {e}")),
                };
                let state_json = build_send_state_json(
                    &self.cfg.public_key,
                    self.cfg.current_balance,
                    self.cfg.current_wallet_seq,
                    &self.cfg.current_state_id,
                );
                self.tx = Some(tx);
                self.phase = Phase::AwaitCl1;
                StepResult::Yield(IoRequest::RunCl1 {
                    tx_json,
                    current_state_json: state_json,
                    prev_receipts_json: self.cfg.last_receipt_cbor.clone(),
                    fact_chain_json: self.cfg.fact_chain_cbor.clone(),
                    client_private_key: self.cfg.private_key.clone(),
                })
    }
    /// YPX-001 §1.5.1 — the consent gate PAUSED this send. Persist a
    /// [`PendingScarSend`] (mirror of the timeout's `PendingRound` write) so
    /// the pause survives a restart, then surface `ScarConsentRequired`.
    /// Nothing was witnessed and no funds moved: the paused tx simply never
    /// happens unless the receiver consents.
    fn begin_persist_scar_pause(&mut self) -> StepResult<SendOutcome> {
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("send: scar pause before TX built"),
        };
        let txid = axiom_core_logic::compute::compute_txid(&tx);
        let gate_validator_id = self
            .selected
            .get(self.hop)
            .map(|v| v.validator_id)
            .unwrap_or([0u8; 32]);
        let record = PendingScarSend {
            format_version: PENDING_SCAR_SEND_FORMAT_VERSION,
            txid,
            consumed_state_id: self.cfg.current_state_id.to_vec(),
            wallet_seq: self.cfg.current_wallet_seq + 1,
            to: self.cfg.receiver_wallet_id.clone(),
            receiver_address: self.cfg.receiver_address.clone(),
            amount: self.cfg.amount,
            reference: self.cfg.reference.clone(),
            nonce: self.nonce,
            epoch: self.epoch,
            gate_validator_id,
            created_at_secs: self.epoch,
        };
        let mut data = Vec::new();
        if ciborium::into_writer(&record, &mut data).is_err() {
            return Self::fatal("send: scar pause record encode");
        }
        self.phase = Phase::AwaitPersistScar;
        StepResult::Yield(IoRequest::StorageWrite {
            path: self.cfg.scar_pending_path.clone(),
            data,
        })
    }

    /// Build + serialize the [`PendingRound`] for a per-hop timeout and yield
    /// its `StorageWrite`. Best-effort: even if the write fails downstream we
    /// still surface the resumable timeout (a resume just finds no round).
    fn begin_persist_timeout(&mut self) -> StepResult<SendOutcome> {
        let tx = match &self.tx {
            Some(t) => t,
            None => return Self::fatal("send: timeout before TX built"),
        };
        let mut tx_cbor = Vec::new();
        if ciborium::into_writer(tx, &mut tx_cbor).is_err() {
            return Self::fatal("send: timeout tx encode");
        }
        let round = PendingRound {
            format_version: PENDING_ROUND_FORMAT_VERSION,
            tx_cbor,
            consumed_state_id: self.cfg.current_state_id.to_vec(),
            wallet_seq: self.cfg.current_wallet_seq + 1,
            to: self.cfg.receiver_wallet_id.clone(),
            amount: self.cfg.amount,
            reference: self.cfg.reference.clone(),
            validator_ids: self.selected.iter().map(|v| v.validator_id).collect(),
            accumulated_sigs: self.accumulated_sigs.clone(),
            produced_state_id: self.produced_state_id.clone(),
            txid: self.txid.clone(),
            receipt_cbor: self.receipt_cbor.clone(),
            fact_chain_cbor: self.fact_chain_cbor.clone(),
            created_at_secs: self.epoch,
        };
        let mut data = Vec::new();
        if ciborium::into_writer(&round, &mut data).is_err() {
            return Self::fatal("send: timeout round encode");
        }
        self.phase = Phase::AwaitPersistTimeout;
        StepResult::Yield(IoRequest::StorageWrite {
            path: self.cfg.pending_round_path.clone(),
            data,
        })
    }

    /// Enter the resume flow: validate the guard, pre-load the persisted round
    /// (tx / sigs / validator set / harvested finalize data), then start the
    /// late-response inbox sweep. The guard (state-anchored) is the native
    /// `pending_round_is_current` re-check — cheap and load-bearing: resuming a
    /// stale round would build on a state some other TX already consumed.
    fn begin_resume(&mut self) -> StepResult<SendOutcome> {
        let round = match self.cfg.resume.take() {
            Some(r) => r,
            None => return Self::fatal("send: begin_resume with no round"),
        };
        if round.consumed_state_id.as_slice() != self.cfg.current_state_id
            || round.wallet_seq != self.cfg.current_wallet_seq + 1
        {
            return Self::fatal(
                "send: resume round is stale — the wallet moved since the interruption",
            );
        }
        let tx: Transaction = match ciborium::from_reader(round.tx_cbor.as_slice()) {
            Ok(t) => t,
            Err(e) => return Self::fatal(format!("send: resume tx decode: {e}")),
        };
        self.epoch = tx.epoch;
        self.nonce = tx.nonce;
        self.tx = Some(tx);
        // Pin the ORIGINAL round's validator set (ids → current entries, order
        // preserved) so the round's S-ABR overlap stays exactly as witnessed.
        self.selected = round
            .validator_ids
            .iter()
            .filter_map(|id| self.cfg.validators.iter().find(|v| &v.validator_id == id).cloned())
            .collect();
        if self.selected.len() != round.validator_ids.len() {
            return Self::fatal("send: resume validator set no longer available");
        }
        self.accumulated_sigs = round.accumulated_sigs;
        self.produced_state_id = round.produced_state_id;
        self.txid = round.txid;
        self.receipt_cbor = round.receipt_cbor;
        self.fact_chain_cbor = round.fact_chain_cbor;
        // Re-decode prev_receipt + FACT chain for the remaining hops' payloads
        // (same fail-loud checks as the fresh AwaitNonce path).
        if let Some(lr) = &self.cfg.last_receipt_cbor {
            if !lr.is_empty() {
                match ciborium::from_reader::<Receipt, _>(lr.as_slice()) {
                    Ok(r) => self.prev_receipts.push(r),
                    Err(e) => return Self::fatal(format!(
                        "send: resume last_receipt did not decode as a Receipt: {e}"
                    )),
                }
            }
        }
        if let Some(fc) = &self.cfg.fact_chain_cbor {
            if !fc.is_empty() {
                match ciborium::from_reader(fc.as_slice()) {
                    Ok(c) => self.sender_fact_chain = Some(c),
                    Err(e) => return Self::fatal(format!(
                        "send: resume FACT chain did not decode as a FactChain: {e}"
                    )),
                }
            }
        }
        self.resuming = true;
        self.sweep_idx = 0;
        self.phase = Phase::ResumeSweepList;
        StepResult::Yield(IoRequest::StorageList { path: self.cfg.inbox_new.clone() })
    }

    /// Yield the next sweep file read, or — when the inbox is exhausted —
    /// decide the post-sweep move (finalize if k reached, else run CL1 and
    /// continue the owed hops).
    fn read_resume_sweep_file(&mut self) -> StepResult<SendOutcome> {
        if self.sweep_idx >= self.sweep_files.len() {
            return self.after_sweep();
        }
        self.phase = Phase::ResumeSweepRead;
        StepResult::Yield(IoRequest::StorageRead {
            path: format!("{}/{}", self.cfg.inbox_new, self.sweep_files[self.sweep_idx]),
        })
    }

    /// The inbox sweep is done. If the salvaged sigs already meet k, finalize
    /// straight away; otherwise re-derive the CL1 proof for the SAME tx and
    /// deliver to the first still-owed validator.
    fn after_sweep(&mut self) -> StepResult<SendOutcome> {
        if self.accumulated_sigs.len() >= self.cfg.k {
            return self.begin_register_or_finish();
        }
        self.hop = 0;
        self.skip_signed_hops();
        if self.hop >= self.selected.len() {
            return Self::fatal(
                "send: resume — every validator already signed but the round is sub-quorum",
            );
        }
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("send: resume — no tx after sweep"),
        };
        let tx_json = match serde_json::to_vec(&tx) {
            Ok(j) => j,
            Err(e) => return Self::fatal(format!("send: resume tx json: {e}")),
        };
        let state_json = build_send_state_json(
            &self.cfg.public_key,
            self.cfg.current_balance,
            self.cfg.current_wallet_seq,
            &self.cfg.current_state_id,
        );
        self.phase = Phase::AwaitCl1;
        StepResult::Yield(IoRequest::RunCl1 {
            tx_json,
            current_state_json: state_json,
            prev_receipts_json: self.cfg.last_receipt_cbor.clone(),
            fact_chain_json: self.cfg.fact_chain_cbor.clone(),
            client_private_key: self.cfg.private_key.clone(),
        })
    }

    /// YPX-022 RECALL: serde-CBOR of the built send transaction — `Some`
    /// from the moment the tx is signed, so it is readable on success AND
    /// on failure (a sub-quorum partial is exactly the failure recall
    /// exists for). The driver stashes it via
    /// `wallet.set_last_send_tx_cbor()`, mirroring the native capture at
    /// `sdk/client/src/send.rs`.
    pub fn built_tx_cbor(&self) -> Option<Vec<u8>> {
        let tx = self.tx.as_ref()?;
        let mut buf = Vec::new();
        ciborium::into_writer(tx, &mut buf).ok()?;
        Some(buf)
    }

    fn finish(&mut self) -> StepResult<SendOutcome> {
        let new_balance = match self.cfg.current_balance.checked_sub(self.cfg.amount) {
            Some(b) => b,
            None => return Self::fatal("send: amount exceeds balance"),
        };
        self.phase = Phase::Done;
        StepResult::Done(SendOutcome {
            txid: core::mem::take(&mut self.txid),
            produced_state_id: core::mem::take(&mut self.produced_state_id),
            new_balance,
            new_wallet_seq: self.cfg.current_wallet_seq + 1,
            receipt_cbor: core::mem::take(&mut self.receipt_cbor),
            fact_chain_cbor: core::mem::take(&mut self.fact_chain_cbor),
            registered: self.registered,
            oods_attestation_cbor: core::mem::take(&mut self.ack_oods_cbor),
        })
    }
}

impl Machine for SendMachine {
    type Output = SendOutcome;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        match self.phase {
            Phase::Start => {
                // YPX-001 §1.5.1 — a scar-consent RE-INITIATION pins the paused
                // send's nonce + epoch so the rebuilt tx reproduces the SAME
                // txid (compute_txid excludes scar_passcode). Skip the
                // Clock/Random IO entirely: fresh values would mint a new txid
                // and the validator's stored passcode could never match.
                if let Some(sr) = self.cfg.scar_retry.clone() {
                    self.epoch = sr.epoch;
                    self.nonce = sr.nonce;
                    self.phase = Phase::AwaitNonce;
                    // Re-enter AwaitNonce's success arm with a synthetic input:
                    // simplest is to fall through by calling step again with the
                    // pinned bytes already set — handled by the guard below.
                    return self.build_and_start_round();
                }
                if self.cfg.k == 0 || self.cfg.validators.len() < self.cfg.k {
                    return Self::fatal("send: fewer validators than k");
                }
                if self.cfg.amount == 0 {
                    return Self::fatal("send: amount must be > 0");
                }
                // RESUME entry: re-enter the SAME pipeline with the persisted
                // round instead of building a fresh tx (a different ENTRY, not a
                // second machine).
                if self.cfg.resume.is_some() {
                    return self.begin_resume();
                }
                self.phase = Phase::AwaitEpoch;
                StepResult::Yield(IoRequest::Now)
            }

            Phase::AwaitEpoch => {
                self.epoch = match input {
                    Some(IoResult::Now(s)) => s,
                    _ => return Self::fatal("send: expected Now"),
                };
                self.phase = Phase::AwaitNonce;
                StepResult::Yield(IoRequest::Random { len: 8 })
            }

            Phase::AwaitNonce => {
                let bytes = match input {
                    Some(IoResult::Random(b)) if b.len() >= 8 => b,
                    _ => return Self::fatal("send: expected 8 random bytes"),
                };
                let mut n = [0u8; 8];
                n.copy_from_slice(&bytes[..8]);
                self.nonce = u64::from_le_bytes(n);
                self.build_and_start_round()
            }

            Phase::AwaitCl1 => {
                let proof = match input {
                    Some(IoResult::Cl1Done(Ok(p))) => p,
                    Some(IoResult::Cl1Done(Err(e))) => return Self::fatal(format!("send: CL1 failed: {e}")),
                    _ => return Self::fatal("send: expected Cl1Done"),
                };
                if proof.is_empty() {
                    return Self::fatal("send: CL1 produced empty proof (Core rejected)");
                }
                self.cl1_proof = proof;
                // Fresh send starts at hop 0; a resume continues from the first
                // still-owed validator (after_sweep already positioned it).
                if self.resuming {
                    self.skip_signed_hops();
                } else {
                    self.hop = 0;
                }
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitDeliver => {
                match input {
                    Some(IoResult::Delivered(Ok(()))) => {}
                    Some(IoResult::Delivered(Err(e))) => {
                        return Self::fatal(format!("send: deliver hop {} failed: {e}", self.hop))
                    }
                    _ => return Self::fatal("send: expected Delivered"),
                }
                self.poll_round = 0;
                self.start_poll_round()
            }

            Phase::AwaitList => {
                let files = match input {
                    Some(IoResult::StorageList(Ok(f))) => f,
                    Some(IoResult::StorageList(Err(e))) => return Self::fatal(format!("send: list: {e}")),
                    _ => return Self::fatal("send: expected StorageList"),
                };
                self.poll_files = files;
                self.read_idx = 0;
                if self.poll_files.is_empty() {
                    self.phase = Phase::AwaitSleep;
                    return StepResult::Yield(IoRequest::Sleep { ms: self.cfg.poll_interval_ms });
                }
                self.phase = Phase::AwaitRead;
                StepResult::Yield(IoRequest::StorageRead {
                    path: format!("{}/{}", self.cfg.inbox_new, self.poll_files[0]),
                })
            }

            Phase::AwaitRead => {
                let data = match input {
                    Some(IoResult::StorageRead(Ok(Some(d)))) => d,
                    Some(IoResult::StorageRead(Ok(None))) | Some(IoResult::StorageRead(Err(_))) => Vec::new(),
                    _ => return Self::fatal("send: expected StorageRead"),
                };
                let parsed = if data.is_empty() { None } else { parse_response(&data) };
                if let Some(p) = parsed {
                    if let Some(code) = p.rejection_code {
                        // YPX-001 §1.5.1 — the scar-consent gate PAUSED this
                        // send: nothing was witnessed, no funds moved, and the
                        // RECEIVER has been notified with a 6-digit passcode.
                        // Persist the paused send so the caller can re-initiate
                        // the SAME txid once the receiver shares it, then
                        // surface the typed code (a plain fatal string would
                        // leave the browser unable to tell a pause from a
                        // failure).
                        if code == "E_LAMBDA_SCAR_CONSENT_REQUIRED" {
                            return self.begin_persist_scar_pause();
                        }
                        // A wrong / expired / attempt-capped passcode. The
                        // stored entry survives at the validator (it is deleted
                        // only on a MATCH), so the local record is KEPT — the
                        // user re-enters the correct code.
                        if code == "E_LAMBDA_INVALID_SCAR_PASSCODE" {
                            return StepResult::Err(SdkError::fatal(
                                ErrorCode::ScarConsentRequired,
                                format!(
                                    "Scar passcode rejected: {}. Confirm the 6-digit code with \
                                     the receiver and try again. No funds moved.",
                                    p.rejection_msg.unwrap_or_default(),
                                ),
                            ));
                        }
                        return Self::fatal(format!(
                            "send: validator {} rejected: {} {}",
                            self.hop, code, p.rejection_msg.unwrap_or_default()
                        ));
                    }
                    // YPX-001 §1.5.1 — the passcode-verifying hop returns a
                    // consent voucher; carry it on every remaining hop so the
                    // other overlapped validators verify consent instead of
                    // re-gating (they hold no passcode entry of their own).
                    if self.scar_voucher.is_none() {
                        if let Some(v) = p.scar_consent_voucher {
                            self.scar_voucher = Some(v);
                        }
                    }
                    if let Some(ws) = p.witness_sig {
                        self.accumulated_sigs.push(ws);
                        if let Some(r) = p.receipt_cbor {
                            self.receipt_cbor = r;
                        }
                        if let Some(fc) = p.fact_chain_cbor {
                            self.fact_chain_cbor = fc;
                        }
                        if let Some(psid) = p.produced_state_id {
                            self.produced_state_id = psid;
                        }
                        if let Some(t) = p.txid {
                            self.txid = t;
                        }
                        let file = self.poll_files[self.read_idx].clone();
                        self.phase = Phase::AwaitRename;
                        return StepResult::Yield(IoRequest::StorageRename {
                            from: format!("{}/{}", self.cfg.inbox_new, file),
                            to: format!("{}/{}", self.cfg.inbox_cur, file),
                        });
                    }
                }
                self.read_idx += 1;
                if self.read_idx < self.poll_files.len() {
                    StepResult::Yield(IoRequest::StorageRead {
                        path: format!("{}/{}", self.cfg.inbox_new, self.poll_files[self.read_idx]),
                    })
                } else {
                    self.phase = Phase::AwaitSleep;
                    StepResult::Yield(IoRequest::Sleep { ms: self.cfg.poll_interval_ms })
                }
            }

            Phase::AwaitRename => {
                match input {
                    Some(IoResult::StorageRename(_)) => {}
                    _ => return Self::fatal("send: expected StorageRename"),
                }
                self.hop += 1;
                self.on_hop_complete()
            }

            Phase::AwaitSleep => {
                match input {
                    Some(IoResult::SleepDone) => {}
                    _ => return Self::fatal("send: expected SleepDone"),
                }
                self.start_poll_round()
            }

            Phase::AwaitRegister => {
                let acked = match &input {
                    Some(IoResult::NablaTcp(Ok(resp))) => {
                        let ok = parse_register_ack(resp);
                        if ok {
                            // YPX-021 §8.2: cache the writer's OODS reading
                            // for the caller (mirror of native nabla.rs).
                            self.ack_oods_cbor =
                                crate::machines::ack_parsers::register_ack_oods_cbor(resp);
                        }
                        ok
                    }
                    _ => false,
                };
                if acked {
                    self.registered = true;
                    return self.start_fact_confirm();
                }
                self.register_idx += 1;
                if self.register_idx < self.cfg.nabla_tcp_addresses.len() {
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.register_idx].clone(),
                        payload: self.register_msg.clone(),
                    });
                }
                // Register failed — not fatal (state committed; retryable).
                self.finish()
            }

            Phase::AwaitFactConfirm => {
                if let Some(IoResult::NablaTcp(Ok(resp))) = &input {
                    if let Some(new_fc) =
                        crate::machines::fact_confirm::attach_confirmation_from_response(
                            &self.fact_chain_cbor,
                            resp,
                        )
                    {
                        self.fact_chain_cbor = new_fc;
                        return self.finish();
                    }
                }
                self.confirm_tries += 1;
                self.confirm_idx = (self.confirm_idx + 1) % self.cfg.nabla_tcp_addresses.len();
                if self.confirm_tries < self.cfg.nabla_tcp_addresses.len() {
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.confirm_idx].clone(),
                        payload: self.fact_confirm_msg.clone(),
                    });
                }
                // Could not confirm against any Nabla — non-fatal.
                self.finish()
            }

            // ── Resumable rounds (2026-07-08) ───────────────────────────
            Phase::AwaitPersistScar => {
                // The paused send is on disk (best-effort — a failed write just
                // means the caller must re-send from scratch, which re-pauses
                // and re-notifies the receiver). Surface the typed pause.
                match input {
                    Some(IoResult::StorageWrite(_)) => {}
                    _ => return Self::fatal("send: expected StorageWrite (scar pause persist)"),
                }
                StepResult::Err(SdkError::fatal(
                    ErrorCode::ScarConsentRequired,
                    "This payment is paused: your money carries unverified provenance link(s), \
                     and the receiver must consent before inheriting them. The receiver has been \
                     notified with a 6-digit passcode — ask them for it, then re-initiate. No \
                     funds moved.",
                ))
            }

            Phase::AwaitPersistTimeout => {
                // The round is now on disk (best-effort — a failed write just
                // means a resume finds nothing). Surface the resumable timeout.
                // NetworkTimeout is the machine's ONLY retryable error; the wasm
                // spawn wrapper keys on it to KEEP the persisted round file
                // (every other error is a verdict/fatal that discards it).
                match input {
                    Some(IoResult::StorageWrite(_)) => {}
                    _ => return Self::fatal("send: expected StorageWrite (timeout persist)"),
                }
                StepResult::Err(SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!(
                        "send: hop {} timed out — the round was saved and can be RESUMED \
                         (witnessing has no expiry, so a response arriving after this \
                         timeout still counts; resumeSend sweeps it)",
                        self.hop,
                    ),
                ))
            }

            Phase::ResumeSweepList => {
                let files = match input {
                    Some(IoResult::StorageList(Ok(f))) => f,
                    Some(IoResult::StorageList(Err(e))) => {
                        return Self::fatal(format!("send: resume sweep list: {e}"))
                    }
                    _ => return Self::fatal("send: expected StorageList (resume sweep)"),
                };
                self.sweep_files = files;
                self.sweep_idx = 0;
                self.read_resume_sweep_file()
            }

            Phase::ResumeSweepRead => {
                let data = match input {
                    Some(IoResult::StorageRead(Ok(Some(d)))) => d,
                    Some(IoResult::StorageRead(Ok(None)))
                    | Some(IoResult::StorageRead(Err(_))) => Vec::new(),
                    _ => return Self::fatal("send: expected StorageRead (resume sweep)"),
                };
                // Only salvage witness sigs from validators we don't already
                // hold (dedup by validator_id). A rejection / cheque / other
                // wallet's mail is left in place — a stale verdict is not
                // consumed here (the native late-sweep has the same shape).
                if !data.is_empty() {
                    if let Some(p) = parse_response(&data) {
                        if let Some(ws) = p.witness_sig {
                            if !self.validator_already_signed(&ws.validator_id) {
                                self.accumulated_sigs.push(ws);
                                if let Some(r) = p.receipt_cbor {
                                    self.receipt_cbor = r;
                                }
                                if let Some(fc) = p.fact_chain_cbor {
                                    self.fact_chain_cbor = fc;
                                }
                                if let Some(psid) = p.produced_state_id {
                                    self.produced_state_id = psid;
                                }
                                if let Some(t) = p.txid {
                                    self.txid = t;
                                }
                                let file = self.sweep_files[self.sweep_idx].clone();
                                self.phase = Phase::ResumeSweepRename;
                                return StepResult::Yield(IoRequest::StorageRename {
                                    from: format!("{}/{}", self.cfg.inbox_new, file),
                                    to: format!("{}/{}", self.cfg.inbox_cur, file),
                                });
                            }
                        }
                    }
                }
                self.sweep_idx += 1;
                self.read_resume_sweep_file()
            }

            Phase::ResumeSweepRename => {
                match input {
                    Some(IoResult::StorageRename(_)) => {}
                    _ => return Self::fatal("send: expected StorageRename (resume sweep)"),
                }
                self.sweep_idx += 1;
                self.read_resume_sweep_file()
            }

            Phase::Done => Self::fatal("send: stepped after Done"),
        }
    }
}

/// CL1 `current_state_json` for a normal send — the wallet's real
/// pre-send state (balance / seq / state_id).
fn build_send_state_json(
    public_key: &[u8],
    balance: u64,
    wallet_seq: u64,
    state_id: &[u8; 32],
) -> Vec<u8> {
    let state = serde_json::json!({
        "public_key": public_key,
        "balance": balance,
        "state_id": state_id.as_slice(),
        "wallet_seq": wallet_seq,
    });
    serde_json::to_vec(&state).unwrap_or_else(|_| b"null".to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use axiom_core_logic::envelope::UmpEnvelope;
    use axiom_core_logic::types::{TxKind, WitnessRequest};
    use ed25519_dalek::SigningKey;

    fn dummy_ws(id: u8) -> WitnessSig {
        WitnessSig {
            validator_id: [id; 32], validator_pk: vec![id], vbc_bundle: None,
            carrier_type: "tot".into(), carrier_address: "v".into(), signature: vec![id; 64],
            execution_proof: Vec::new(), proof_type: 1, availability_attestation: None,
            validator_hints: Vec::new(), fact_signature: None, checkpoint_sig: None, receipt_signature: None,
            receipt_commitment_sig: None, rate_bps: 0, slot_amount: 0,
        }
    }

    fn witness_resp(ws: &WitnessSig) -> Vec<u8> {
        let mut sb = Vec::new();
        ciborium::into_writer(ws, &mut sb).unwrap();
        let sig_val: ciborium::Value = ciborium::from_reader(sb.as_slice()).unwrap();
        let pairs = vec![
            (ciborium::Value::Text("witness_signature".into()), sig_val),
            (ciborium::Value::Text("produced_state_id".into()), ciborium::Value::Bytes(vec![0xAB; 32])),
            (ciborium::Value::Text("txid".into()), ciborium::Value::Bytes(vec![0xCD; 32])),
            (ciborium::Value::Text("receipt".into()), ciborium::Value::Bytes(crate::machines::test_receipt_cbor())),
            (ciborium::Value::Text("sender_fact_chain".into()), ciborium::Value::Bytes(vec![4, 5, 6])),
        ];
        let mut b = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(pairs), &mut b).unwrap();
        b
    }

    fn cfg_k1() -> SendConfig {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        SendConfig {
            oods_attestation: None,
            private_key: sk.to_bytes().to_vec(),
            public_key: pk.to_vec(),
            sender_address: "alice@axiom/aaaa".into(),
            receiver_wallet_id: "bob@axiom/bbbb".into(),
            receiver_address: None,
            amount: 500,
            reference: "pay".into(),
            offered_fee: 100,
            core_id: [0u8; 32],
            current_balance: 1_000,
            current_wallet_seq: 3,
            current_state_id: [9u8; 32],
            last_receipt_cbor: None,
            fact_chain_cbor: None,
            validators: vec![SendValidator { validator_id: [0u8; 32], email: "v0@axiom".into() }],
            k: 1,
            blacklist: Vec::new(),
            nabla_tcp_addresses: Vec::new(), // skip register in this test
            inbox_new: "maildir/inbox/new".into(),
            inbox_cur: "maildir/inbox/cur".into(),
            poll_interval_ms: 200,
            poll_max_rounds: 5,
            pending_round_path: "wallet/pending_round/current.cbor".into(),
            scar_pending_path: "wallet/scar_pending/current.cbor".into(),
            scar_retry: None,
            resume: None,
        }
    }

    /// Two-validator config so a resumable round can hold one sig and salvage
    /// the second (k=2 exercises the "collected sigs persisted" + sweep path).
    fn cfg_k2() -> SendConfig {
        let mut c = cfg_k1();
        c.k = 2;
        c.validators = vec![
            SendValidator { validator_id: [0u8; 32], email: "v0@axiom".into() },
            SendValidator { validator_id: [1u8; 32], email: "v1@axiom".into() },
        ];
        c
    }

    /// Drive a k=2 send where hop 0 answers (1 sig) and hop 1's poll budget is
    /// exhausted, returning the CBOR bytes the machine persisted for the round.
    fn drive_k2_to_timeout_persist() -> Vec<u8> {
        let mut m = SendMachine::new(cfg_k2());
        let _ = m.step(None); // Now
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8]))); // → RunCl1
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))); // → deliver hop0
        let _ = m.step(Some(IoResult::Delivered(Ok(())))); // → list
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r0".to_string()])))); // → read
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0))))))); // → rename
        // hop0 sig accumulated → deliver hop1
        assert!(matches!(
            m.step(Some(IoResult::StorageRename(Ok(())))),
            StepResult::Yield(IoRequest::DeliverToValidator { .. })
        ));
        let _ = m.step(Some(IoResult::Delivered(Ok(())))); // → start poll (round 1)
        // Exhaust the poll budget (poll_max_rounds = 5) with empty inboxes.
        loop {
            match m.step(Some(IoResult::StorageList(Ok(vec![])))) {
                StepResult::Yield(IoRequest::Sleep { .. }) => {}
                other => panic!("expected Sleep during poll, got {other:?}"),
            }
            match m.step(Some(IoResult::SleepDone)) {
                StepResult::Yield(IoRequest::StorageList { .. }) => {}
                // Budget spent → the machine persists the round.
                StepResult::Yield(IoRequest::StorageWrite { path, data }) => {
                    assert_eq!(path, "wallet/pending_round/current.cbor");
                    // Confirm the resumable timeout is surfaced next.
                    match m.step(Some(IoResult::StorageWrite(Ok(())))) {
                        StepResult::Err(e) => assert_eq!(e.code, ErrorCode::NetworkTimeout),
                        other => panic!("expected NetworkTimeout Err, got {other:?}"),
                    }
                    return data;
                }
                other => panic!("expected StorageList or StorageWrite, got {other:?}"),
            }
        }
    }

    #[test]
    fn hop_timeout_persists_resumable_round_with_collected_sigs() {
        let data = drive_k2_to_timeout_persist();
        let round: PendingRound = ciborium::from_reader(data.as_slice()).unwrap();
        assert_eq!(round.format_version, PENDING_ROUND_FORMAT_VERSION);
        // hop 0's sig was collected before hop 1 timed out.
        assert_eq!(round.accumulated_sigs.len(), 1);
        assert_eq!(round.accumulated_sigs[0].validator_id, [0u8; 32]);
        // Guard fields anchor to the pre-send state (cfg_k1: state [9;32], seq 3).
        assert_eq!(round.consumed_state_id, vec![9u8; 32]);
        assert_eq!(round.wallet_seq, 4);
        assert_eq!(round.validator_ids.len(), 2);
        assert_eq!(round.amount, 500);
        assert_eq!(round.to, "bob@axiom/bbbb");
        // Finalize data harvested from hop 0's response rode along.
        assert_eq!(round.produced_state_id, vec![0xAB; 32]);
        assert!(!round.receipt_cbor.is_empty());
    }

    #[test]
    fn resume_sweeps_late_response_and_completes() {
        // Start from a real persisted round (1 of 2 sigs), then resume: the
        // second validator's late response is waiting in the inbox.
        let data = drive_k2_to_timeout_persist();
        let round: PendingRound = ciborium::from_reader(data.as_slice()).unwrap();

        let mut cfg = cfg_k2();
        cfg.resume = Some(round);
        // nabla_tcp_addresses stays empty → the machine finishes after k
        // without a register round (unit-test scope).
        let mut m = SendMachine::new(cfg);
        // Start → begin_resume → sweep list.
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::StorageList { .. })));
        // One late response file (validator 1's salvaged sig).
        assert!(matches!(
            m.step(Some(IoResult::StorageList(Ok(vec!["late".to_string()])))),
            StepResult::Yield(IoRequest::StorageRead { .. })
        ));
        // Reading it salvages the 2nd sig → rename to consume it.
        assert!(matches!(
            m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(1))))))),
            StepResult::Yield(IoRequest::StorageRename { .. })
        ));
        // Rename done → sweep exhausted → k=2 reached → finish (no nabla).
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Done(o) => {
                assert_eq!(o.new_balance, 500); // 1000 − 500 amount
                assert_eq!(o.new_wallet_seq, 4);
                assert_eq!(o.produced_state_id, vec![0xAB; 32]);
            }
            other => panic!("expected Done after sweep completes the round, got {other:?}"),
        }
    }

    #[test]
    fn resume_stale_round_is_fatal() {
        let data = drive_k2_to_timeout_persist();
        let mut round: PendingRound = ciborium::from_reader(data.as_slice()).unwrap();
        // Wallet moved: the round's consumed state no longer matches.
        round.consumed_state_id = vec![0xEE; 32];
        let mut cfg = cfg_k2();
        cfg.resume = Some(round);
        let mut m = SendMachine::new(cfg);
        match m.step(None) {
            StepResult::Err(_) => {}
            other => panic!("expected Err on stale resume, got {other:?}"),
        }
    }

    /// YPX-001 §1.5.1 — the consent gate is a PAUSE, not a failure. The machine
    /// must (a) persist the paused send so it survives a restart, and (b) surface
    /// the TYPED `ScarConsentRequired` code — a generic fatal string would leave
    /// the browser unable to tell "receiver must consent" from "send failed".
    #[test]
    fn scar_consent_gate_persists_the_pause_and_returns_typed_code() {
        let mut m = SendMachine::new(cfg_k1());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));

        let gate = {
            let pairs = vec![
                (
                    ciborium::Value::Text("rejection_code".into()),
                    ciborium::Value::Text("E_LAMBDA_SCAR_CONSENT_REQUIRED".into()),
                ),
                (
                    ciborium::Value::Text("error".into()),
                    ciborium::Value::Text("receiver consent required".into()),
                ),
            ];
            let mut b = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(pairs), &mut b).unwrap();
            b
        };

        // (a) The gate response yields a StorageWrite of the paused record.
        let path = match m.step(Some(IoResult::StorageRead(Ok(Some(gate))))) {
            StepResult::Yield(IoRequest::StorageWrite { path, data }) => {
                let rec: PendingScarSend = ciborium::from_reader(data.as_slice())
                    .expect("paused record must decode");
                assert_eq!(rec.format_version, PENDING_SCAR_SEND_FORMAT_VERSION);
                assert_eq!(rec.amount, cfg_k1().amount);
                assert_eq!(rec.to, cfg_k1().receiver_wallet_id);
                // The pinned txid inputs must be the ones the paused tx used —
                // this is what lets the re-initiation reproduce the SAME txid.
                assert_eq!(rec.epoch, 99);
                assert_ne!(rec.txid, [0u8; 32]);
                path
            }
            other => panic!("expected StorageWrite of the paused send, got {other:?}"),
        };
        assert!(path.ends_with("scar_pending/current.cbor"), "path was {path}");

        // (b) Once persisted, the typed pause surfaces.
        match m.step(Some(IoResult::StorageWrite(Ok(())))) {
            StepResult::Err(e) => assert_eq!(e.code, ErrorCode::ScarConsentRequired),
            other => panic!("expected ScarConsentRequired, got {other:?}"),
        }
    }

    /// A scar-consent RE-INITIATION must reproduce the paused txid: it pins the
    /// nonce/epoch (drawing fresh ones would mint a txid the validator has no
    /// stored passcode for) and never touches the Clock/Random IO at all.
    #[test]
    fn scar_retry_pins_nonce_and_epoch_and_skips_clock_io() {
        let mut cfg = cfg_k1();
        cfg.scar_retry = Some(ScarRetry {
            nonce: 0xDEAD_BEEF,
            epoch: 4242,
            passcode: 123_456,
            pinned_validator: cfg_k1().validators[0].validator_id,
        });
        let mut m = SendMachine::new(cfg);
        // First step goes STRAIGHT to CL1 — no Now/Random requests.
        match m.step(None) {
            StepResult::Yield(IoRequest::RunCl1 { .. }) => {}
            other => panic!("scar retry must skip Clock/Random and build the tx, got {other:?}"),
        }
    }

    #[test]
    fn rejection_does_not_persist_a_resumable_round() {
        // A validator VERDICT (rejection) ends the round; the machine returns
        // fatal WITHOUT ever writing a PendingRound (only a timeout persists).
        let mut m = SendMachine::new(cfg_k1());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        // A rejection response (no witness_signature).
        let reject = {
            let pairs = vec![
                (ciborium::Value::Text("rejection_code".into()), ciborium::Value::Text("E_NOPE".into())),
                (ciborium::Value::Text("error".into()), ciborium::Value::Text("denied".into())),
            ];
            let mut b = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(pairs), &mut b).unwrap();
            b
        };
        // Reads the rejection → fatal immediately (no StorageWrite yielded).
        match m.step(Some(IoResult::StorageRead(Ok(Some(reject))))) {
            StepResult::Err(e) => assert_ne!(e.code, ErrorCode::NetworkTimeout),
            other => panic!("expected fatal Err on rejection, got {other:?}"),
        }
    }

    #[test]
    fn first_deliver_carries_typed_normal_witness_request() {
        let mut m = SendMachine::new(cfg_k1());
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::Now)));
        assert!(matches!(m.step(Some(IoResult::Now(99))), StepResult::Yield(IoRequest::Random { .. })));
        assert!(matches!(
            m.step(Some(IoResult::Random(vec![1u8; 8]))),
            StepResult::Yield(IoRequest::RunCl1 { .. })
        ));
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { validator_email, payload }) => {
                assert_eq!(validator_email, "v0@axiom");
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env {
                    UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.transaction.kind, TxKind::Normal);
                assert_eq!(req.transaction.amount, 500);
                assert_eq!(req.transaction.receiver_wallet_id, "bob@axiom/bbbb");
                assert_eq!(req.transaction.wallet_seq, 4); // current 3 + 1
                assert_eq!(req.claimed_balance_for_sabr, 1_000);
                assert_eq!(req.cl1_execution_proof, vec![0xEE; 16]);
            }
            other => panic!("expected DeliverToValidator, got {other:?}"),
        }
    }

    #[test]
    fn full_round_debits_sender() {
        let mut m = SendMachine::new(cfg_k1());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))); // → deliver
        assert!(matches!(m.step(Some(IoResult::Delivered(Ok(())))), StepResult::Yield(IoRequest::StorageList { .. })));
        assert!(matches!(
            m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()])))),
            StepResult::Yield(IoRequest::StorageRead { .. })
        ));
        assert!(matches!(
            m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0))))))),
            StepResult::Yield(IoRequest::StorageRename { .. })
        ));
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Done(o) => {
                assert_eq!(o.new_balance, 500); // 1000 - 500 amount (receiver-pays)
                assert_eq!(o.new_wallet_seq, 4);
                assert_eq!(o.produced_state_id, vec![0xAB; 32]);
                assert_eq!(o.txid, vec![0xCD; 32]);
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[test]
    fn zero_amount_is_fatal() {
        let mut c = cfg_k1();
        c.amount = 0;
        let mut m = SendMachine::new(c);
        assert!(matches!(m.step(None), StepResult::Err(_)));
    }

    fn register_ack() -> Vec<u8> {
        let body = ciborium::Value::Map(vec![(
            ciborium::Value::Text("new_state".into()),
            ciborium::Value::Bytes(vec![0xAB; 32]),
        )]);
        let top = ciborium::Value::Map(vec![(ciborium::Value::Text("RegisterAck".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    fn fact_confirm_resp() -> Vec<u8> {
        let body = ciborium::Value::Map(vec![
            (ciborium::Value::Text("nabla_signature".into()), ciborium::Value::Bytes(vec![0xAA; 64])),
            (ciborium::Value::Text("nabla_node_pk".into()), ciborium::Value::Bytes(vec![0xBB; 32])),
        ]);
        let env = ciborium::Value::Map(vec![(ciborium::Value::Text("FactConfirmResponse".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&env, &mut buf).unwrap();
        buf
    }

    #[test]
    fn register_then_fact_confirm_confirms_send_link() {
        let mut c = cfg_k1();
        c.nabla_tcp_addresses = vec!["nabla-0:7300".into()];
        let mut m = SendMachine::new(c);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0)))))));
        // k sigs reached → register the send link.
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => assert!(!payload.is_empty()),
            other => panic!("expected NablaTcp register, got {other:?}"),
        }
        // RegisterAck → fetch FACT confirmation.
        match m.step(Some(IoResult::NablaTcp(Ok(register_ack())))) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected NablaTcp fact-confirm, got {other:?}"),
        }
        // FactConfirmResponse → Done(registered).
        match m.step(Some(IoResult::NablaTcp(Ok(fact_confirm_resp())))) {
            StepResult::Done(o) => {
                assert!(o.registered);
                assert_eq!(o.new_balance, 500);
            }
            other => panic!("expected Done(registered), got {other:?}"),
        }
    }
}
