//! `HealMachine` — browser/WASM wallet heal + scar-burn. Structurally the
//! SendMachine with heal semantics: a `kind=Heal` self-send (`is_heal`
//! bind) that either re-anchors a poisoned state (CLARA TX_HEAL,
//! `burn_target = None`) or resolves a scarred FACT link (scar-burn,
//! `burn_target = Some(tx_id)`). ~~Receiver == sender for both (the
//! depth-gate exemption is `is_heal && sender==receiver`).~~
//! ⚠ KI#241 F-2b (2026-10-01): a SCAR BURN is no longer a self-send —
//! `ump::build_heal_transaction` builds it in the YPX-001 §1.5.4
//! `BURN_ADDRESS` shape (`kind = Normal` on the wire; `cfg.kind` stays `Heal`
//! for the round) so Nabla's provenance exit sees it; Core exempts it from the
//! depth gate since F-9.4.
//!
//! Reuses the canonical builders ([`crate::ump::build_heal_transaction`],
//! [`crate::ump::build_witness_request`]) and the genesis machine's shared
//! response/register helpers — same typed-UMP-out / raw-CBOR-in pattern.
//!
//! v1 simplifications vs desktop `sdk/client/src/heal.rs` (documented, not silent):
//! the Nabla register is **plain** (as on desktop: the KI#5 `PartialBridgeReceipt`
//! was RETIRED and DELETED 2026-10-02 — a held head behind old_state is taken by
//! Nabla's KI#68 adopt), validator selection is standard S-ABR (not heal-forward
//! committer routing), and the CLARA register/attestation is left to the caller.
//! The common cases (re-anchor a poisoned state, burn a scar) work.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::types::{FactChain, Receipt, Transaction, TxKind, WitnessSig};

use crate::errors::{ErrorCode, SdkError};
use crate::machine::{IoRequest, IoResult, Machine, StepResult};
use crate::machines::ack_parsers::parse_register_ack;
use crate::machines::genesis_claim::{build_register_message, parse_response};

/// One validator in the available pool.
#[derive(Debug, Clone)]
pub struct HealValidator {
    pub validator_id: [u8; 32],
    pub email: String,
}

/// Immutable inputs for a heal / burn round.
#[derive(Debug, Clone)]
pub struct HealConfig {
    // §5.2.2c KI#132 — the wallet state this machine's registration announces.
    // DECLARED, verified by Nabla against the k-signed `receipt.state_hash`.
    pub declared_balance: u64,
    pub declared_hibernation_until: u64,
    pub declared_wall_clock_lock: u64,
    pub declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    pub declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    pub declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    pub address: String,
    /// The state the heal consumes: the poisoned state id (TX_HEAL) or the
    /// wallet's current state id (burn).
    pub consumed_state_id: [u8; 32],
    /// The heal TX's wallet_seq (poisoned_seq+1 for TX_HEAL, current+1 burn).
    pub wallet_seq: u64,
    /// CL1 / finalize base balance: poisoned (TX_HEAL) or live (burn).
    pub cl1_balance: u64,
    /// DUST (TX_HEAL) or the scar amount (burn). new_balance = cl1_balance − amount.
    pub amount: u64,
    /// "heal" (TX_HEAL) or "scar_burn" (burn).
    pub reference: String,
    /// `None` = TX_HEAL re-anchor; `Some(tx_id)` = burn the scarred link.
    pub burn_target: Option<[u8; 32]>,
    /// YPX-020: the self-send kind. `TxKind::Heal` is CLARA TX_HEAL +
    /// scar-burn; `TxKind::HalReanchor` is the dead-overlap re-anchor (Core
    /// CL2 relaxes overlap + stamps a hibernation lock); `TxKind::HalComplete`
    /// is the post-convergence self-send that clears the lock. The kind drives
    /// the signing-message bind, `transaction.kind`, the Nabla register flags,
    /// and the produced hibernation deadline.
    pub kind: TxKind,
    /// YPX-020: the wallet's CURRENT `hibernation_until`, replayed into the
    /// CL1 `current_state` + `claimed_hibernation_until` so §15 re-derives the
    /// witnessed state hash. `0` for a non-hibernating wallet (plain heal /
    /// burn / first re-anchor); the stored lock on a `HalComplete` (Core's CL2
    /// requires the wallet to be hibernating to accept a completion).
    pub cl1_hibernation_until: u64,
    /// §5.2.2c: the wallet's CURRENT `wall_clock_lock`, replayed alongside
    /// `cl1_hibernation_until` for the same reason — `compute_state_hash` binds
    /// BOTH, so declaring one without the other re-derives a hash that matches
    /// no k-signed receipt and the round dies `E_STATE_NOT_ANCHORED`. `0` for
    /// every wallet that never claimed a validator stake subsidy.
    pub cl1_wall_clock_lock: u64,
    pub core_id: [u8; 32],
    pub last_receipt_cbor: Option<Vec<u8>>,
    pub fact_chain_cbor: Option<Vec<u8>>,
    /// YP §26.17.6.5 B4 — see `SendConfig::fact_certificates`.
    pub fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
    pub validators: Vec<HealValidator>,
    pub k: usize,
    pub blacklist: Vec<[u8; 32]>,
    pub nabla_tcp_addresses: Vec<String>,
    pub inbox_new: String,
    pub inbox_cur: String,
    pub poll_interval_ms: u64,
    pub poll_max_rounds: u32,
    /// True for TX_HEAL — signals the caller to `clear_clara_state()`.
    pub is_tx_heal: bool,
    /// YPX-021 §8.5: the wallet's cached Nabla OODS reading
    /// (`wallet.last_oods_attestation()`, typed). Core's recovery gate
    /// REQUIRES a verified-healthy reading on heal / HAL re-anchor / recall
    /// (`None` ⇒ unconditional OodsUnhealthyRetry — live-gate bug #2,
    /// 2026-07-07); mirror of native `recovery_oods`
    /// (`sdk/client/src/heal.rs`).
    pub oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    /// YPX-022 RECALL (repurposed 2026-07-07): the COMPLETED send's serde-CBOR
    /// (the retract target's own signed tx — Nabla recomputes the txid from
    /// it), REQUIRED when `kind == Recall` and invalid for every other kind.
    /// The machine opens the recall RESERVATION at Nabla FIRST (§2.2.1 —
    /// consume-once, first-wins, idempotent per sender; the cheque stays
    /// redeemable until the witnessed self-send COMMITS at hibernation-entry)
    /// and threads the returned attestation into the witness round;
    /// `cfg.amount` is overridden by the attestation's Nabla-stamped amount
    /// (the txid-bound pin).
    pub recall_send_tx_cbor: Option<Vec<u8>>,
}

/// Result of a heal — the caller commits it (and clears CLARA state if
/// `clear_clara`).
#[derive(Debug, Clone)]
pub struct HealOutcome {
    pub txid: Vec<u8>,
    pub produced_state_id: Vec<u8>,
    pub new_balance: u64,
    pub new_wallet_seq: u64,
    pub receipt_cbor: Vec<u8>,
    pub fact_chain_cbor: Vec<u8>,
    pub registered: bool,
    pub clear_clara: bool,
    /// YPX-020: the hibernation deadline the produced state carries — the
    /// caller writes this to `wallet.set_hibernation_until()` on commit. A
    /// `HalReanchor` stamps `epoch + HIBERNATION_WINDOW * TICK_INTERVAL_SECS`,
    /// a `Recall` stamps `epoch + RECALL_HIBERNATION_WINDOW * TICK` (the SAME
    /// values Core bound into the witnessed state_hash); every other kind
    /// (heal / burn / HAL complete) clears it to `0`.
    pub hibernation_until: u64,
    /// YPX-021 §8.2: the writer's OODS reading from this round's RegisterAck
    /// (ciborium bytes) — the caller stashes it via
    /// `wallet.set_last_oods_attestation` so the NEXT op carries it.
    pub oods_attestation_cbor: Option<Vec<u8>>,
    /// YPX-022: on a `kind=Recall` run, the bookkeeping row the caller
    /// persists via `wallet.add_recall_record()` (§2 "Record the recall",
    /// REQUIRED). `None` for every other kind.
    pub recall: Option<RecallInfo>,
}

/// YPX-022: the recall bookkeeping fields a witnessed recall run produces —
/// mirrors `axiom_sdk_core::wallet::RecallRecord` (minus `recall_cheque_id`,
/// which fills at the recall cheque's later self-redeem).
#[derive(Debug, Clone)]
pub struct RecallInfo {
    pub recalled_txid: [u8; 32],
    pub recalled_state_id: [u8; 32],
    pub amount: u64,
    pub recall_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Start,
    /// YPX-022: awaiting Nabla's `RecallResponse` (consume-once register,
    /// runs BEFORE anything else on a `kind=Recall` round).
    AwaitRecallRegister,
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
    Done,
}

/// Map a non-OK `RecallResponse.status` to the SDK error the caller sees —
/// the ONE place the recall refusal vocabulary is read (native
/// `nabla::register_recall` and this machine both call it).
///
/// `"CLAIMED"` (YPX-022 §2.1.2a, KI#205) is the authenticated cheque claim
/// standing as the delivery terminal → `ErrorCode::RecallRefusedClaimed`.
/// Every other refusal (`REDEEMED` / `NOT_REGISTERED` / `TOO_EARLY` /
/// `TOO_LATE` / `CONFLICT` / `ALREADY_RECALLED` / `COMPLETED`) stays the
/// generic fatal it always was, carrying the server's legible sentence
/// verbatim. The wallet is untouched in every case.
pub fn recall_refusal_error(status: &str, server_msg: &str) -> SdkError {
    let text = if server_msg.is_empty() {
        format!("register_recall refused: {status}")
    } else {
        format!("register_recall refused ({status}): {server_msg}")
    };
    if status == "CLAIMED" {
        return SdkError::fatal(
            ErrorCode::RecallRefusedClaimed,
            format!(
                "This cheque was CLAIMED by the receiver it is addressed to — the send was \
                 delivered and there is nothing to recall. {text}"
            ),
        );
    }
    SdkError::fatal(ErrorCode::InternalError, text)
}

pub struct HealMachine {
    cfg: HealConfig,
    phase: Phase,
    epoch: u64,
    nonce: u64,
    tx: Option<Transaction>,
    cl1_proof: Vec<u8>,
    prev_receipts: Vec<Receipt>,
    sender_fact_chain: Option<FactChain>,
    selected: Vec<HealValidator>,
    accumulated_sigs: Vec<WitnessSig>,
    hop: usize,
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

    // FACT-confirm stage — confirm the heal link's tip (not a false scar).
    fact_confirm_msg: Vec<u8>,
    confirm_idx: usize,
    confirm_tries: usize,

    // YPX-021 §8.2 — the RegisterAck's OODS reading (captured for the caller).
    ack_oods_cbor: Option<Vec<u8>>,

    // YPX-022 RECALL — consume-once reservation stage (runs first).
    recall_msg: Vec<u8>,
    recall_idx: usize,
    recall_attestation: Option<axiom_core_logic::types::RecallAttestation>,
}

impl HealMachine {
    pub fn new(cfg: HealConfig) -> Self {
        Self {
            cfg,
            phase: Phase::Start,
            epoch: 0,
            nonce: 0,
            tx: None,
            cl1_proof: Vec::new(),
            prev_receipts: Vec::new(),
            sender_fact_chain: None,
            selected: Vec::new(),
            accumulated_sigs: Vec::new(),
            hop: 0,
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
            fact_confirm_msg: Vec::new(),
            confirm_idx: 0,
            confirm_tries: 0,
            ack_oods_cbor: None,
            recall_msg: Vec::new(),
            recall_idx: 0,
            recall_attestation: None,
        }
    }

    /// YPX-022: build the `WireMessage::RecallRequest` for the consume-once
    /// register at Nabla — mirror of native `nabla::register_recall` +
    /// `heal::recall` step 1 (`sdk/client/src/`): Ed25519 by the sender over
    /// `BLAKE3("AXIOM_RECALL" || txid)`, where Nabla recomputes the txid
    /// from the carried tx and never trusts a passed one.
    fn build_recall_request(&self) -> Result<Vec<u8>, SdkError> {
        use ed25519_dalek::Signer;
        let tx_cbor = self.cfg.recall_send_tx_cbor.as_ref().ok_or_else(|| {
            SdkError::fatal(ErrorCode::InternalError, "recall: no send tx supplied")
        })?;
        let completed_send_tx: Transaction = ciborium::from_reader(tx_cbor.as_slice())
            .map_err(|e| SdkError::fatal(
                ErrorCode::InternalError,
                format!("recall: send tx decode: {e}"),
            ))?;
        let txid = axiom_core_logic::compute::compute_txid(&completed_send_tx);
        // KI#55 — the ONE SDK builder of the reservation digest (native shares it).
        let digest = crate::send::recall_reservation_digest(&txid);
        let sk_bytes: [u8; 32] = self.cfg.private_key.as_slice().try_into().map_err(|_| {
            SdkError::fatal(ErrorCode::InternalError, "recall: private key not 32 bytes")
        })?;
        let sender_sig = ed25519_dalek::SigningKey::from_bytes(&sk_bytes)
            .sign(&digest)
            .to_bytes()
            .to_vec();
        let req = axiom_core_logic::nabla_wire::WireMessage::RecallRequest(
            axiom_core_logic::wire_client::RecallRequest {
                // Wire field name predates the repurpose — it carries the
                // COMPLETED send being retracted (Nabla recomputes the txid).
                failed_send_tx: completed_send_tx,
                sender_pk: self.cfg.public_key.clone(),
                sender_sig,
            },
        );
        let mut buf = Vec::new();
        ciborium::into_writer(&req, &mut buf).map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("recall: request encode: {e}"))
        })?;
        Ok(buf)
    }

    /// After a successful register, fetch the FACT confirmation and splice it
    /// onto the heal link (the chain tip). Mirrors the genesis/redeem/send
    /// tail; non-fatal. `is_genesis_claim=false`.
    fn start_fact_confirm(&mut self) -> StepResult<HealOutcome> {
        let new_state: [u8; 32] = match self.produced_state_id.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => return self.finish(),
        };
        self.fact_confirm_msg = match crate::machines::fact_confirm::build_fact_confirm_request(
            &self.cfg.public_key,
            &self.cfg.consumed_state_id,
            &new_state,
            &self.accumulated_sigs,
            false,
            0, // a heal is never a subsidy claim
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

    fn fatal(msg: impl Into<String>) -> StepResult<HealOutcome> {
        StepResult::Err(SdkError::fatal(ErrorCode::InternalError, msg))
    }

    fn deliver_current_hop(&self) -> StepResult<HealOutcome> {
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("heal: deliver before TX built"),
        };
        // offered_fee = 0 for a self-send heal.
        let req = crate::ump::build_witness_request(
            tx,
            self.accumulated_sigs.clone(),
            self.prev_receipts.clone(),
            self.cfg.cl1_balance,
            self.cfg.cl1_hibernation_until, // YPX-020: replay the wallet's current lock (§15 anchor)
            self.cfg.cl1_wall_clock_lock,   // §5.2.2c: the anchor re-derives BOTH deadlines
            self.cfg.declared_emission_claimed_epoch, // §4.2a: the sixth anchored field
            self.cfg.declared_stake_floor_until, // §6b.13
            self.cfg.declared_wallet_format, // §6b.13
            0,
            Vec::new(),
            self.sender_fact_chain.clone(),
            self.cl1_proof.clone(),
            None,
            None,
            // YPX-021 §8.5: the recovery gate requires a verified-healthy
            // reading on heal/HAL/recall — the pre-fix hardcoded None here
            // blocked EVERY browser recovery (live-gate bug #2).
            self.cfg.oods_attestation.clone(),
            // YPX-022: the Nabla-stamped attestation on a recall round —
            // Core CL2 hard-rejects a kind=Recall witness request without it.
            self.recall_attestation.clone(),
            None, // fob_claim_attestation — not a fee claim
            None, // claimant_vbc — not a subsidy claim (§5.2.2b)
            None, // vbc_request — heal is not a certificate request,
            self.cfg.fact_certificates.clone(),
        );
        let payload = match crate::ump::witness_request_to_ump(&req) {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };
        StepResult::Yield(IoRequest::DeliverToValidator {
            validator_email: self.selected[self.hop].email.clone(),
            payload,
        })
    }

    fn start_poll_round(&mut self) -> StepResult<HealOutcome> {
        if self.poll_round >= self.cfg.poll_max_rounds {
            return Self::fatal(format!("heal: hop {} timed out", self.hop));
        }
        self.poll_round += 1;
        self.phase = Phase::AwaitList;
        StepResult::Yield(IoRequest::StorageList { path: self.cfg.inbox_new.clone() })
    }


    /// YPX-022 RECALL: serde-CBOR of the built transaction — `Some` from the
    /// moment the tx is signed, so it is readable on success AND on failure.
    ///
    /// ⚠ A HEAL / HAL RE-ANCHOR / SCAR-BURN IS A SELF-TRANSACTION, so it writes TWO FACT links under one
    /// txid (YPX-001 §1.2.1) — the only shape on which KI#189's
    /// `unresolved_target_index` differs from a plain first-match. Until
    /// 2026-09-17 NOTHING retained these transactions on either the native or
    /// the browser path, so that case could not be recalled at all, let alone
    /// tested: `last_send_tx_cbor` was added (2026-07-04) purely to feed one
    /// soak flag from `send()`, and the flag was itself dead for three weeks
    /// (KI#194). The owner's ruling 2026-09-17: "recall should work for
    /// self-transaction". Mirrors `SendMachine::built_tx_cbor`; the driver
    /// stashes it via `wallet.set_last_send_tx_cbor()` / `stashLastSendTx`.
    pub fn built_tx_cbor(&self) -> Option<alloc::vec::Vec<u8>> {
        let tx = self.tx.as_ref()?;
        let mut buf = alloc::vec::Vec::new();
        ciborium::into_writer(tx, &mut buf).ok()?;
        Some(buf)
    }

    fn finish(&mut self) -> StepResult<HealOutcome> {
        // YPX-022: a recall's value is sourced from the stuck cheque
        // server-side — NO fresh debit (genesis-claim shape; the later
        // recall-cheque redeem is the only balance write: B−A + A = B).
        // Mirrors native `committed_balance` (sdk/client/src/heal.rs).
        let new_balance = if self.cfg.kind == TxKind::Recall {
            self.cfg.cl1_balance
        } else {
            self.cfg.cl1_balance.saturating_sub(self.cfg.amount)
        };
        // YPX-020/022: a HAL re-anchor / recall produces a hibernating state —
        // stamp the SAME deadline Core's `produced_hibernation_until()` bound
        // into the witnessed state_hash. One shared projection helper (Core /
        // Nabla / SDK all call it); every other kind clears to 0.
        let hibernation_until = axiom_core_logic::types::hibernation_until_for(
            self.epoch,
            self.cfg.kind == TxKind::HalReanchor,
            self.cfg.kind == TxKind::Recall,
            self.cfg.kind == TxKind::ValidatorFoundationStakeClaim,
            self.cfg.kind == TxKind::ValidatorCommunityStakeClaim,
            // Dev-wallet gate: same is_dev_wallet check Core applies to sender_wallet_id
            // (== this wallet's address for a self-send) → §15 lock-step. Public → full window.
            axiom_core_logic::wallet_id::is_dev_wallet(&self.cfg.address),
        );
        let recall = self.recall_attestation.as_ref().map(|att| RecallInfo {
            recalled_txid: att.txid,
            recalled_state_id: att.presend_state_hash,
            amount: att.amount,
            recall_tick: att.recall_tick,
        });
        self.phase = Phase::Done;
        StepResult::Done(HealOutcome {
            txid: core::mem::take(&mut self.txid),
            produced_state_id: core::mem::take(&mut self.produced_state_id),
            new_balance,
            new_wallet_seq: self.cfg.wallet_seq,
            receipt_cbor: core::mem::take(&mut self.receipt_cbor),
            fact_chain_cbor: core::mem::take(&mut self.fact_chain_cbor),
            registered: self.registered,
            clear_clara: self.cfg.is_tx_heal,
            hibernation_until,
            oods_attestation_cbor: core::mem::take(&mut self.ack_oods_cbor),
            recall,
        })
    }
}

impl Machine for HealMachine {
    type Output = HealOutcome;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        match self.phase {
            Phase::Start => {
                if self.cfg.k == 0 || self.cfg.validators.len() < self.cfg.k {
                    return Self::fatal("heal: fewer validators than k");
                }
                // YPX-022: a recall registers at Nabla FIRST (consume-once,
                // §2.2.1) — the attestation gates everything downstream.
                if self.cfg.kind == TxKind::Recall {
                    if self.cfg.nabla_tcp_addresses.is_empty() {
                        return Self::fatal("recall: no Nabla addresses (register_recall is mandatory)");
                    }
                    self.recall_msg = match self.build_recall_request() {
                        Ok(m) => m,
                        Err(e) => return StepResult::Err(e),
                    };
                    self.recall_idx = 0;
                    self.phase = Phase::AwaitRecallRegister;
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[0].clone(),
                        payload: self.recall_msg.clone(),
                    });
                } else if self.cfg.recall_send_tx_cbor.is_some() {
                    return Self::fatal("heal: recall tx supplied on a non-recall kind");
                }
                self.phase = Phase::AwaitEpoch;
                StepResult::Yield(IoRequest::Now)
            }

            Phase::AwaitRecallRegister => {
                // Decode {"RecallResponse": {status, attestation, error}}.
                // "OK" + attestation → proceed; "COMPLETED"/"CONFLICT" are
                // FATAL (retract refused / lost the race — wallet untouched,
                // mirror of native register_recall); transport/decode
                // failures retry the next Nabla.
                let parsed: Option<axiom_core_logic::wire_client::RecallResponse> =
                    match &input {
                        Some(IoResult::NablaTcp(Ok(resp))) => {
                            ciborium::from_reader::<ciborium::Value, _>(resp.as_slice())
                                .ok()
                                .and_then(|v| {
                                    let m = v.into_map().ok()?;
                                    let (_, body) = m.into_iter().find(|(k, _)| {
                                        k.as_text() == Some("RecallResponse")
                                    })?;
                                    let mut buf = Vec::new();
                                    ciborium::into_writer(&body, &mut buf).ok()?;
                                    ciborium::from_reader(buf.as_slice()).ok()
                                })
                        }
                        _ => None,
                    };
                match parsed {
                    Some(r) if r.status == "OK" => {
                        let att = match r.attestation {
                            Some(a) => a,
                            None => return Self::fatal("recall: OK but attestation missing"),
                        };
                        // The attestation pins the reclaim amount (Nabla
                        // stamped it off the verified failed_send_tx); Core
                        // CL2 requires tx.amount == att.amount.
                        self.cfg.amount = att.amount;
                        self.recall_attestation = Some(att);
                        self.phase = Phase::AwaitEpoch;
                        StepResult::Yield(IoRequest::Now)
                    }
                    Some(r) => StepResult::Err(recall_refusal_error(&r.status, &r.error)),
                    None => {
                        self.recall_idx += 1;
                        if self.recall_idx < self.cfg.nabla_tcp_addresses.len() {
                            return StepResult::Yield(IoRequest::NablaTcp {
                                address: self.cfg.nabla_tcp_addresses[self.recall_idx].clone(),
                                payload: self.recall_msg.clone(),
                            });
                        }
                        Self::fatal("register_recall: every Nabla unreachable / unusable response")
                    }
                }
            }

            Phase::AwaitEpoch => {
                self.epoch = match input {
                    Some(IoResult::Now(s)) => s,
                    _ => return Self::fatal("heal: expected Now"),
                };
                self.phase = Phase::AwaitNonce;
                StepResult::Yield(IoRequest::Random { len: 8 })
            }

            Phase::AwaitNonce => {
                let bytes = match input {
                    Some(IoResult::Random(b)) if b.len() >= 8 => b,
                    _ => return Self::fatal("heal: expected 8 random bytes"),
                };
                let mut n = [0u8; 8];
                n.copy_from_slice(&bytes[..8]);
                self.nonce = u64::from_le_bytes(n);

                // Standard S-ABR selection (heal-forward routing is a follow-up).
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
                let idxs = match crate::send::select_validators(
                    &available, None, false, self.cfg.k, &prev_ids, &self.cfg.blacklist,
                    &[], // reachability ordering: none in the WASM machines (CarrierBoundary §4.6 is client-side)
                    &seed,
                ) {
                    Ok(i) => i,
                    Err(sf) => return Self::fatal(alloc::format!(
                        "heal: S-ABR overlap shortfall — {} of {} previous witnesses reachable (KI#101)",
                        sf.reachable, sf.required)),
                };
                self.selected =
                    idxs.iter().filter_map(|&i| self.cfg.validators.get(i).cloned()).collect();
                if self.selected.len() < self.cfg.k {
                    return Self::fatal("heal: validator selection returned fewer than k");
                }

                let tx = match crate::ump::build_heal_transaction(
                    &self.cfg.private_key,
                    &self.cfg.public_key,
                    &self.cfg.address,
                    self.cfg.consumed_state_id,
                    self.cfg.wallet_seq,
                    self.cfg.amount,
                    &self.cfg.reference,
                    self.nonce,
                    self.epoch,
                    self.cfg.core_id,
                    self.cfg.burn_target,
                    self.cfg.kind.clone(),
                    // YPX-022: Core CL2 requires att.txid == recall_target_tx_id.
                    self.recall_attestation.as_ref().map(|a| a.txid),
                ) {
                    Ok(t) => t,
                    Err(e) => return StepResult::Err(e),
                };
                if let Some(lr) = &self.cfg.last_receipt_cbor {
                    if let Ok(r) = ciborium::from_reader::<Receipt, _>(lr.as_slice()) {
                        self.prev_receipts.push(r);
                    }
                }
                if let Some(fc) = &self.cfg.fact_chain_cbor {
                    if !fc.is_empty() {
                        self.sender_fact_chain = ciborium::from_reader(fc.as_slice()).ok();
                    }
                }

                // The typed `Transaction` rides `RunCl1` (KI#242); `kind` is a
                // field of it.
                //
                // ⚠ History (still the lesson): this site once INJECTED a bool
                // discriminator matching the kind into a JSON `tx_json`, because
                // the wasm CL1 builder rebuilt TxKind from bools ONLY and ignored
                // `kind`: a raw `serde_json::to_vec(&tx)` CL1-validated every
                // heal-family self-send as `Normal` → `SelfSendRejected` → "CL1
                // produced empty proof", which broke browser HEAL, HAL re-anchor
                // and RECALL identically (live-env gate, 2026-07-07). It was the
                // FIFTH bool site the 2026-09-07 census MISSED. There is no JSON
                // left to re-express anything in.
                //
                // CL1 anchors on the consumed state: balance=cl1_balance,
                // state_id=consumed, wallet_seq=tx_seq−1. Typed: every §15 field
                // is a compile-time obligation here (was a `json!` map whose
                // missing keys Core's serde defaults filled with 0).
                let current_state = axiom_core_logic::types::WalletState {
                    public_key: self.cfg.public_key.clone(),
                    balance: self.cfg.cl1_balance,
                    state_id: self.cfg.consumed_state_id,
                    wallet_seq: self.cfg.wallet_seq.saturating_sub(1),
                    auth_hash: None,
                    wallet_id: None,
                    group_members: None,
                    // YPX-020: replay the prior hibernation deadline so §15
                    // re-derives the witnessed hash. 0 on a first re-anchor;
                    // the stored lock on a HalComplete (Core CL2 requires the
                    // wallet to BE hibernating to accept the completion).
                    hibernation_until: self.cfg.cl1_hibernation_until,
                    // §5.2.2c + §4.2a — the same anchored pair the witness request declares.
                    wall_clock_lock: self.cfg.cl1_wall_clock_lock,
                    emission_claimed_epoch: self.cfg.declared_emission_claimed_epoch,
                    // ValidatorJoin §6b.13 — anchored too; mandatory on `WalletState`.
                    stake_floor_until: self.cfg.declared_stake_floor_until,
                    wallet_format: self.cfg.declared_wallet_format,
                };

                self.tx = Some(tx.clone());
                self.phase = Phase::AwaitCl1;
                StepResult::Yield(IoRequest::RunCl1 {
                    transaction: alloc::boxed::Box::new(tx),
                    current_state: Some(current_state),
                    prev_receipts_cbor: self.cfg.last_receipt_cbor.clone(),
                    fact_chain_cbor: self.cfg.fact_chain_cbor.clone(),
                    fact_certificates: self.cfg.fact_certificates.clone(),
                    client_private_key: self.cfg.private_key.clone(),
                })
            }

            Phase::AwaitCl1 => {
                let proof = match input {
                    Some(IoResult::Cl1Done(Ok(p))) => p,
                    Some(IoResult::Cl1Done(Err(e))) => return Self::fatal(format!("heal: CL1 failed: {e}")),
                    _ => return Self::fatal("heal: expected Cl1Done"),
                };
                if proof.is_empty() {
                    return Self::fatal("heal: CL1 produced empty proof (Core rejected)");
                }
                self.cl1_proof = proof;
                self.hop = 0;
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitDeliver => {
                match input {
                    Some(IoResult::Delivered(Ok(()))) => {}
                    Some(IoResult::Delivered(Err(e))) => {
                        return Self::fatal(format!("heal: deliver hop {} failed: {e}", self.hop))
                    }
                    _ => return Self::fatal("heal: expected Delivered"),
                }
                self.poll_round = 0;
                self.start_poll_round()
            }

            Phase::AwaitList => {
                let files = match input {
                    Some(IoResult::StorageList(Ok(f))) => f,
                    Some(IoResult::StorageList(Err(e))) => return Self::fatal(format!("heal: list: {e}")),
                    _ => return Self::fatal("heal: expected StorageList"),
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
                    _ => return Self::fatal("heal: expected StorageRead"),
                };
                let parsed = if data.is_empty() { None } else { parse_response(&data) };
                if let Some(p) = parsed {
                    if let Some(code) = p.rejection_code {
                        return Self::fatal(format!(
                            "heal: validator {} rejected: {} {}",
                            self.hop, code, p.rejection_msg.unwrap_or_default()
                        ));
                    }
                    if let Some(ws) = p.witness_sig {
                        self.accumulated_sigs.push(ws);
                        if let Some(r) = p.receipt_cbor { self.receipt_cbor = r; }
                        if let Some(fc) = p.fact_chain_cbor { self.fact_chain_cbor = fc; }
                        if let Some(psid) = p.produced_state_id { self.produced_state_id = psid; }
                        if let Some(t) = p.txid { self.txid = t; }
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
                    _ => return Self::fatal("heal: expected StorageRename"),
                }
                self.hop += 1;
                if self.accumulated_sigs.len() >= self.cfg.k {
                    if self.produced_state_id.is_empty() {
                        return Self::fatal("heal: k sigs but no produced_state_id");
                    }
                    if self.receipt_cbor.is_empty() || self.fact_chain_cbor.is_empty() {
                        return Self::fatal("heal: k sigs but receipt/FACT chain missing (CLAUDE.md §1)");
                    }
                    if self.cfg.nabla_tcp_addresses.is_empty() {
                        return self.finish();
                    }
                    // ForkSettlement wave 2a — the heal tx's leg.
                    let leg = match self.tx.as_ref().map(axiom_core_logic::nabla_wire::LegPreimage::send_of) {
                        Some(Ok(l)) => l,
                        _ => return Self::fatal("heal: no register leg (tx missing or client_pk not 32 bytes)"),
                    };
                    self.register_msg = match build_register_message(
                        &self.cfg.public_key,
                        &self.cfg.address,
                        &self.txid,
                        &self.receipt_cbor,
                        &leg,
                        0, // heal/HAL/recall self-sends: fee-empty receipts
                        &self.cfg.consumed_state_id,
                        &self.produced_state_id,
                        &self.accumulated_sigs,
                        false, // not genesis claim
                        self.cfg.kind == TxKind::HalReanchor, // YPX-020: Nabla stamps the lock
                        self.cfg.kind == TxKind::Recall, // YPX-022: same stamp block, recall window,
                        // KI#241 F-2b: a scar burn (BURN_ADDRESS shape) names its
                        // target so Nabla records it BURNED (YPX-001 §1.5.1a).
                        self.cfg.burn_target.filter(|_| self.cfg.kind == TxKind::Heal),
                        &self.cfg.private_key, // KI#46: sign the client state-sig
                        // KI#132: the state this registration announces — verified by
                        // Nabla against the k-signed receipt.state_hash.
                        self.cfg.declared_balance,
                        self.cfg.declared_hibernation_until,
                        self.cfg.declared_wall_clock_lock,
                        self.cfg.declared_emission_claimed_epoch,
                        self.cfg.declared_stake_floor_until, // §6b.13
                        self.cfg.declared_wallet_format, // §6b.13
                    ) {
                        Ok(m) => m,
                        Err(e) => return StepResult::Err(e),
                    };
                    self.register_idx = 0;
                    self.phase = Phase::AwaitRegister;
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[0].clone(),
                        payload: self.register_msg.clone(),
                    });
                }
                if self.hop >= self.selected.len() {
                    return Self::fatal("heal: validators exhausted before k sigs");
                }
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitSleep => {
                match input {
                    Some(IoResult::SleepDone) => {}
                    _ => return Self::fatal("heal: expected SleepDone"),
                }
                self.start_poll_round()
            }

            Phase::AwaitRegister => {
                let acked = match &input {
                    Some(IoResult::NablaTcp(Ok(resp))) => {
                        let ok = parse_register_ack(resp);
                        if ok {
                            // YPX-021 §8.2: cache the writer's OODS reading for
                            // the caller (mirror of native nabla.rs).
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
                self.finish()
            }

            Phase::Done => Self::fatal("heal: stepped after Done"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use axiom_core_logic::envelope::UmpEnvelope;
    use axiom_core_logic::types::{TxKind, WitnessRequest};
    use ed25519_dalek::SigningKey;

    /// YPX-022 §2.1.2a (KI#205): a `CLAIMED` recall refusal surfaces as the
    /// typed `RecallRefusedClaimed`, Fatal, with the server's sentence kept;
    /// the older refusal vocabulary is untouched (generic fatal). Mutation:
    /// drop the `"CLAIMED"` arm in `recall_refusal_error` → red.
    #[test]
    fn ki205_recall_status_claimed_parses_to_typed_refusal() {
        let e = recall_refusal_error("CLAIMED", "claimed by the addressed receiver at tick 42");
        assert_eq!(e.code, ErrorCode::RecallRefusedClaimed);
        assert_eq!(e.recovery, crate::errors::Recovery::Fatal);
        assert!(e.message.contains("CLAIMED"), "{}", e.message);
        assert!(e.message.contains("claimed by the addressed receiver at tick 42"), "{}", e.message);
        // Same class as its sibling terminal.
        assert_eq!(
            ErrorCode::RecallRefusedClaimed.canonical_recovery(),
            ErrorCode::ChequeAlreadyRedeemed.canonical_recovery(),
        );
        for other in ["REDEEMED", "TOO_EARLY", "TOO_LATE", "NOT_REGISTERED", "CONFLICT", "ALREADY_RECALLED"] {
            let e = recall_refusal_error(other, "");
            assert_eq!(e.code, ErrorCode::InternalError, "{other} must stay the generic refusal");
            assert!(e.message.contains(other));
        }
    }

    /// The machine itself routes a CLAIMED `RecallResponse` through the same
    /// helper — the typed code reaches the WASM caller, not a stringly fatal.
    #[test]
    fn ki205_machine_recall_claimed_is_typed() {
        use axiom_core_logic::nabla_wire::WireMessage;
        use axiom_core_logic::wire_client::RecallResponse;
        let completed = Transaction { consumed_state_id: [3u8; 32], amount: 777, ..Default::default() };
        let mut completed_cbor = Vec::new();
        ciborium::into_writer(&completed, &mut completed_cbor).unwrap();
        let mut c = cfg_kind(None, false, TxKind::Recall, 0);
        c.reference = "recall".into();
        c.nabla_tcp_addresses = alloc::vec!["nabla0".to_string()];
        c.recall_send_tx_cbor = Some(completed_cbor);
        let mut m = HealMachine::new(c);
        // Start → recall register request goes out.
        match m.step(None) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected the recall register, got {other:?}"),
        }
        let resp = WireMessage::RecallResponse(RecallResponse {
            status: "CLAIMED".into(),
            attestation: None,
            error: "claimed by the addressed receiver".into(),
        });
        let mut b = Vec::new();
        ciborium::into_writer(&resp, &mut b).unwrap();
        match m.step(Some(IoResult::NablaTcp(Ok(b)))) {
            StepResult::Err(e) => assert_eq!(e.code, ErrorCode::RecallRefusedClaimed),
            other => panic!("expected the typed CLAIMED refusal, got {other:?}"),
        }
    }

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

    fn cfg(burn_target: Option<[u8; 32]>, is_tx_heal: bool) -> HealConfig {
        cfg_kind(burn_target, is_tx_heal, TxKind::Heal, 0)
    }

    fn cfg_kind(
        burn_target: Option<[u8; 32]>,
        is_tx_heal: bool,
        kind: TxKind,
        cl1_hibernation_until: u64,
    ) -> HealConfig {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let reference = match kind {
            TxKind::HalReanchor => "hal-reanchor".into(),
            _ if burn_target.is_some() => "scar_burn".into(),
            _ => "heal".into(),
        };
        HealConfig {
            fact_certificates: Vec::new(),
            declared_balance: 0,
            declared_hibernation_until: 0,
            declared_wall_clock_lock: 0,
            declared_emission_claimed_epoch: 0,
            declared_stake_floor_until: 0,
            declared_wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            private_key: sk.to_bytes().to_vec(),
            public_key: pk.to_vec(),
            // KI#150: a real Standard-tier id — the register derives its class from it.
            address: axiom_core_logic::wallet_id::generate_wallet_id("alice@axiom.internal", "42", &pk).unwrap(),
            consumed_state_id: [9u8; 32],
            wallet_seq: 4,
            cl1_balance: 1_000,
            amount: 100,
            reference,
            burn_target,
            kind,
            cl1_hibernation_until,
            cl1_wall_clock_lock: 0, // §5.2.2c — these fixtures hold no validator stake
            core_id: [0u8; 32],
            last_receipt_cbor: None,
            fact_chain_cbor: None,
            validators: vec![HealValidator { validator_id: [0u8; 32], email: "v0@axiom".into() }],
            k: 1,
            blacklist: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            inbox_new: "maildir/inbox/new".into(),
            inbox_cur: "maildir/inbox/cur".into(),
            poll_interval_ms: 200,
            poll_max_rounds: 5,
            is_tx_heal,
            oods_attestation: None,
            recall_send_tx_cbor: None,
        }
    }

    fn drive_to_done(m: &mut HealMachine) -> HealOutcome {
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0)))))));
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Done(o) => o,
            other => panic!("expected Done, got {other:?}"),
        }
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
    fn register_then_fact_confirm_confirms_heal_link() {
        let mut c = cfg(None, true);
        c.nabla_tcp_addresses = vec!["nabla-0:7300".into()];
        let mut m = HealMachine::new(c);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0)))))));
        // k sigs reached → register the heal link.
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
            StepResult::Done(o) => assert!(o.registered),
            other => panic!("expected Done(registered), got {other:?}"),
        }
    }

    #[test]
    fn tx_heal_builds_heal_tx_and_clears_clara() {
        let mut m = HealMachine::new(cfg(None, true));
        // first deliver carries a kind=Heal self-send WitnessRequest
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env { UmpEnvelope::Plain { ump_bytes } => ump_bytes, _ => panic!() };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.transaction.kind, TxKind::Heal);
                assert_eq!(req.transaction.sender_wallet_id, req.transaction.receiver_wallet_id);
                assert!(req.transaction.burn_target_tx_id.is_none());
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        let mut m = HealMachine::new(cfg(None, true));
        let o = drive_to_done(&mut m);
        assert_eq!(o.new_balance, 900); // 1000 - 100
        assert!(o.clear_clara);
    }

    /// KI#241 F-2b — the browser scar burn is the YPX-001 §1.5.4 shape
    /// (`BURN_ADDRESS`, wire kind `Normal`, target set) — what Nabla's
    /// provenance exit recognises. ⚠ Was pinned as a `kind=Heal` self-send.
    /// MUTATION (run 2026-10-01): drop the `scar_burn` branch in
    /// `ump::build_heal_transaction` ⇒ RED.
    #[test]
    fn burn_sets_target_and_does_not_clear_clara() {
        let mut m = HealMachine::new(cfg(Some([0x5a; 32]), false));
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env { UmpEnvelope::Plain { ump_bytes } => ump_bytes, _ => panic!() };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.transaction.kind, TxKind::Normal);
                assert_eq!(req.transaction.receiver_wallet_id, axiom_core_logic::types::BURN_ADDRESS);
                assert_eq!(req.transaction.burn_target_tx_id, Some([0x5a; 32]));
                assert!(axiom_core_logic::fact::burn_target_is_authorized(&req.transaction));
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        let mut m = HealMachine::new(cfg(Some([0x5a; 32]), false));
        let o = drive_to_done(&mut m);
        assert!(!o.clear_clara);
    }

    #[test]
    fn hal_reanchor_builds_hal_tx_and_stamps_hibernation() {
        // First deliver carries a kind=HalReanchor self-send.
        let mut m = HealMachine::new(cfg_kind(None, false, TxKind::HalReanchor, 0));
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env { UmpEnvelope::Plain { ump_bytes } => ump_bytes, _ => panic!() };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.transaction.kind, TxKind::HalReanchor);
                assert_eq!(req.transaction.sender_wallet_id, req.transaction.receiver_wallet_id);
                assert!(req.transaction.burn_target_tx_id.is_none());
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        // Drive to Done: re-anchor stamps the hibernation deadline Core bound,
        // does NOT clear CLARA (HAL is for a HEALTHY dead-overlap wallet).
        let mut m = HealMachine::new(cfg_kind(None, false, TxKind::HalReanchor, 0));
        let o = drive_to_done(&mut m);
        let expected = 99u64
            + axiom_core_logic::types::HIBERNATION_WINDOW
                * axiom_core_logic::types::TICK_INTERVAL_SECS;
        assert_eq!(o.hibernation_until, expected, "re-anchor must stamp epoch + WINDOW×TICK");
        assert!(o.hibernation_until > 0);
        assert!(!o.clear_clara);
    }

    // (YPX-020 §2: there is no HalComplete machine path — completion is the
    // distress-cheque redeem. The former hal_complete_builds_hal_tx test was
    // removed with the kind.)

    #[test]
    fn hal_reanchor_signing_bind_distinguishes_from_plain_heal() {
        // The HAL bind must make the signing message differ from a plain heal
        // (otherwise a gateway could flip the kind). Build both heal TXs and
        // confirm the client_sig differs (different signed message → different sig).
        let heal_tx = crate::ump::build_heal_transaction(
            &SigningKey::from_bytes(&[7u8; 32]).to_bytes(),
            &SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes(),
            "alice@axiom/aaaa", [9u8; 32], 4, 100, "heal", 1, 99, [0u8; 32], None,
            TxKind::Heal, None,
        ).unwrap();
        let hal_tx = crate::ump::build_heal_transaction(
            &SigningKey::from_bytes(&[7u8; 32]).to_bytes(),
            &SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes(),
            "alice@axiom/aaaa", [9u8; 32], 4, 100, "hal-reanchor", 1, 99, [0u8; 32], None,
            TxKind::HalReanchor, None,
        ).unwrap();
        assert_ne!(heal_tx.client_sig, hal_tx.client_sig,
            "HAL bind must change the signed message vs plain heal");
        assert_eq!(hal_tx.kind, TxKind::HalReanchor);
    }
    /// Live-gate regression (2026-07-07): the CL1 transaction (was `tx_json`) of every heal-family
    /// kind must carry its KIND. Without it the round CL1-validates as `Normal`
    /// → `SelfSendRejected` → "CL1 produced empty proof", which broke browser
    /// HEAL, HAL re-anchor and RECALL identically. (The recall assertion lives in
    /// `recall_round_registers_first_and_carries_attestation` — a recall round
    /// starts with the Nabla reservation stage, so it cannot run this plain loop.)
    ///
    /// Asserts the kind survives into a typed `Transaction`, not that a bool key
    /// is present: the bools are gone (2026-09-07) and the property the CL1
    /// builder depends on was always the kind, never the spelling.
    #[test]
    fn cl1_transaction_carries_the_kind_for_all_heal_kinds() {
        for kind in [TxKind::Heal, TxKind::HalReanchor] {
            let mut c = cfg_kind(None, false, kind.clone(), 0);
            c.reference = "x".into();
            let mut m = HealMachine::new(c);
            let _ = m.step(None);
            let _ = m.step(Some(IoResult::Now(99)));
            match m.step(Some(IoResult::Random(alloc::vec![1u8; 8]))) {
                StepResult::Yield(IoRequest::RunCl1 { transaction, .. }) => {
                    assert_eq!(transaction.kind, kind,
                        "{kind:?} was lost in the CL1 transaction — it read as {:?}, and a \
                         heal-family self-send that CL1-validates as Normal dies \
                         SelfSendRejected with 'CL1 produced empty proof'.", transaction.kind);
                }
                other => panic!("expected RunCl1 for {kind:?}, got {other:?}"),
            }
        }
    }

    /// YPX-021 §8.5 (live-gate bug #2): a recovery-kind witness request must
    /// carry the wallet's OODS reading — Core rejects heal/HAL/recall with
    /// OodsUnhealthyRetry when it is None. Also pins the RegisterAck capture:
    /// the ack's folded reading must surface on the outcome for the caller to
    /// stash. Fails without both halves of the fix.
    #[test]
    fn recovery_carries_oods_reading_and_captures_ack_reading() {
        use axiom_core_logic::types::NablaOodsAttestation;
        let att = NablaOodsAttestation {
            oods_size: 9, tick: 42, baseline_size: 10, baseline_tick: 40,
            nabla_node_pk: [7u8; 32],
            nabla_signature: alloc::vec![1u8; 64],
            nbc_issuer_pk: alloc::vec![2u8; 8],
            nbc_signature: alloc::vec![3u8; 8],
            nbc_commitment: alloc::vec![4u8; 8],
        };
        let mut c = cfg_kind(None, false, TxKind::HalReanchor, 0);
        c.reference = "hal-reanchor".into();
        c.nabla_tcp_addresses = alloc::vec!["nabla0".to_string()];
        c.oods_attestation = Some(att.clone());
        let mut m = HealMachine::new(c);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(alloc::vec![1u8; 8])));
        // deliver: the witness request must carry the reading
        match m.step(Some(IoResult::Cl1Done(Ok(alloc::vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env { UmpEnvelope::Plain { ump_bytes } => ump_bytes, _ => panic!() };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                let carried = req.oods_attestation
                    .expect("recovery witness request must carry the OODS reading (§8.5 gate)");
                assert_eq!(carried.oods_size, 9);
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(alloc::vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0)))))));
        // register: ack carries a FRESH reading (tick 43) → outcome captures it
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected register NablaTcp, got {other:?}"),
        }
        let fresh = NablaOodsAttestation { tick: 43, ..att };
        let mut att_buf = Vec::new();
        ciborium::into_writer(&fresh, &mut att_buf).unwrap();
        let att_val: ciborium::Value = ciborium::from_reader(att_buf.as_slice()).unwrap();
        let ack = ciborium::Value::Map(alloc::vec![(
            ciborium::Value::Text("RegisterAck".into()),
            ciborium::Value::Map(alloc::vec![
                (ciborium::Value::Text("oods_attestation".into()), att_val),
            ]),
        )]);
        let mut ack_bytes = Vec::new();
        ciborium::into_writer(&ack, &mut ack_bytes).unwrap();
        // acked → FACT-confirm round starts; fail it (non-fatal) → Done
        match m.step(Some(IoResult::NablaTcp(Ok(ack_bytes)))) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected fact-confirm NablaTcp, got {other:?}"),
        }
        let out = match m.step(Some(IoResult::NablaTcp(Ok(alloc::vec![0u8])))) {
            StepResult::Done(o) => o,
            other => panic!("expected Done, got {other:?}"),
        };
        let captured = out.oods_attestation_cbor.expect("outcome must capture the ack's reading");
        let round: NablaOodsAttestation = ciborium::from_reader(captured.as_slice()).unwrap();
        assert_eq!(round.tick, 43, "the FRESH ack reading, not the config one");
    }

    /// YPX-022: a `kind=Recall` round must (1) open the recall RESERVATION at
    /// Nabla FIRST (consume-once, §2.2.1), (2) pin the tx amount to the
    /// attestation's, (3) carry `recall_target_tx_id` + the attestation into
    /// the witness request, (4) debit NOTHING at finish, and (5) stamp the
    /// recall hibernation window. Fails without the machine's recall path.
    #[test]
    fn recall_round_registers_first_and_carries_attestation() {
        use axiom_core_logic::nabla_wire::WireMessage;
        use axiom_core_logic::types::{RecallAttestation, Transaction};
        use axiom_core_logic::wire_client::RecallResponse;

        let completed = Transaction {
            consumed_state_id: [3u8; 32],
            amount: 777,
            ..Default::default()
        };
        let mut completed_cbor = Vec::new();
        ciborium::into_writer(&completed, &mut completed_cbor).unwrap();
        let txid = axiom_core_logic::compute::compute_txid(&completed);

        let mut c = cfg_kind(None, false, TxKind::Recall, 0);
        c.reference = "recall".into();
        c.amount = 0; // placeholder — the attestation pin must override it
        c.nabla_tcp_addresses = alloc::vec!["nabla0".to_string()];
        c.recall_send_tx_cbor = Some(completed_cbor);
        let mut m = HealMachine::new(c);

        // (1) the consume-once RecallRequest goes out BEFORE anything else.
        let recall_payload = match m.step(None) {
            StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => payload,
            other => panic!("expected recall NablaTcp first, got {other:?}"),
        };
        match ciborium::from_reader::<WireMessage, _>(recall_payload.as_slice()).unwrap() {
            WireMessage::RecallRequest(r) => {
                assert_eq!(r.failed_send_tx.amount, 777);
                assert_eq!(r.sender_sig.len(), 64, "Ed25519 sig over AXIOM_RECALL||txid");
            }
            other => panic!("expected RecallRequest, got {other:?}"),
        }

        let att = RecallAttestation {
            txid,
            presend_state_hash: [3u8; 32],
            amount: 777,
            recall_tick: 42,
            nabla_node_pk: [0u8; 32],
            nabla_signature: alloc::vec![0u8; 64],
            nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(),
            nbc_commitment: Vec::new(),
        };
        let resp = WireMessage::RecallResponse(RecallResponse {
            status: "OK".into(),
            attestation: Some(att),
            error: String::new(),
        });
        let mut resp_b = Vec::new();
        ciborium::into_writer(&resp, &mut resp_b).unwrap();
        match m.step(Some(IoResult::NablaTcp(Ok(resp_b)))) {
            StepResult::Yield(IoRequest::Now) => {}
            other => panic!("expected Now after recall register, got {other:?}"),
        }

        // (2) standard round; the CL1 tx must carry the pinned amount AND the
        // kind (live-gate regression 2026-07-07 — without it the recall
        // CL1-validates as Normal and dies SelfSendRejected).
        let _ = m.step(Some(IoResult::Now(99)));
        match m.step(Some(IoResult::Random(alloc::vec![1u8; 8]))) {
            StepResult::Yield(IoRequest::RunCl1 { transaction, .. }) => {
                assert_eq!(transaction.amount, 777, "tx amount must be the attestation pin");
                assert_eq!(transaction.kind, TxKind::Recall,
                    "CL1 transaction must carry kind=Recall; it read as {:?}", transaction.kind);
            }
            other => panic!("expected RunCl1, got {other:?}"),
        }
        // (3) the witness request carries the attestation + target txid.
        match m.step(Some(IoResult::Cl1Done(Ok(alloc::vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env { UmpEnvelope::Plain { ump_bytes } => ump_bytes, _ => panic!() };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.transaction.kind, TxKind::Recall);
                assert_eq!(req.transaction.recall_target_tx_id, Some(txid));
                let att = req.recall_attestation.expect("witness request must carry the attestation");
                assert_eq!(att.txid, txid);
                assert_eq!(att.amount, 777);
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(alloc::vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0)))))));
        // k=1 reached → register (nabla list non-empty); a non-ack response
        // exhausts the single address and finishes.
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected register NablaTcp, got {other:?}"),
        }
        let out = match m.step(Some(IoResult::NablaTcp(Ok(alloc::vec![0u8])))) {
            StepResult::Done(o) => o,
            other => panic!("expected Done, got {other:?}"),
        };
        // (4) no debit; (5) recall hibernation window stamped; record fields present.
        assert_eq!(out.new_balance, 1_000, "recall must not debit");
        assert_eq!(
            out.hibernation_until,
            99 + axiom_core_logic::types::RECALL_HIBERNATION_WINDOW
                * axiom_core_logic::types::TICK_INTERVAL_SECS,
        );
        let rc = out.recall.expect("recall outcome must carry the record fields");
        assert_eq!(rc.recalled_txid, txid);
        assert_eq!(rc.amount, 777);
        assert_eq!(rc.recall_tick, 42);
    }

    /// KI#55 step-0 anchor (kept as the round-trip after the refactor): the
    /// machine's RecallRequest signature verifies over the ONE builder's digest
    /// (`send::recall_reservation_digest(compute_txid(tx))`) — the inline preimage
    /// it carried before KI#55 was byte-identical (measured, not inferred).
    /// MUTATION (run 2026-10-02): the machine signs `txid` with a one-byte-off
    /// tag ⇒ red.
    #[test]
    fn ki55_recall_request_signs_the_one_builders_digest() {
        use axiom_core_logic::nabla_wire::WireMessage;
        use axiom_core_logic::types::Transaction;
        use ed25519_dalek::Verifier;
        let completed = Transaction { consumed_state_id: [3u8; 32], amount: 777, ..Default::default() };
        let mut completed_cbor = Vec::new();
        ciborium::into_writer(&completed, &mut completed_cbor).unwrap();
        let txid = axiom_core_logic::compute::compute_txid(&completed);
        let mut c = cfg_kind(None, false, TxKind::Recall, 0);
        c.nabla_tcp_addresses = alloc::vec!["nabla0".to_string()];
        c.recall_send_tx_cbor = Some(completed_cbor);
        let vk = ed25519_dalek::VerifyingKey::from_bytes(
            &c.public_key.as_slice().try_into().unwrap()).unwrap();
        let mut m = HealMachine::new(c);
        let payload = match m.step(None) {
            StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => payload,
            other => panic!("expected recall NablaTcp first, got {other:?}"),
        };
        let r = match ciborium::from_reader::<WireMessage, _>(payload.as_slice()).unwrap() {
            WireMessage::RecallRequest(r) => r,
            other => panic!("expected RecallRequest, got {other:?}"),
        };
        let sig = ed25519_dalek::Signature::from_slice(&r.sender_sig).unwrap();
        vk.verify(&crate::send::recall_reservation_digest(&txid), &sig)
            .expect("the machine signs the ONE builder's recall digest");
    }

    /// YPX-022: the SDK-built recall tx must verify under CORE's own
    /// signing-message computation (`verify_client_signature_public`) — the
    /// AXIOM_RECALL_BIND byte layout cannot drift between sdk-core and Core.
    #[test]
    fn recall_tx_signature_verifies_under_core_bind() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let tx = crate::ump::build_heal_transaction(
            &sk.to_bytes(),
            &sk.verifying_key().to_bytes(),
            "alice@axiom/aaaa", [9u8; 32], 4, 777, "recall", 1, 99, [0u8; 32], None,
            TxKind::Recall, Some([5u8; 32]),
        ).unwrap();
        assert_eq!(tx.kind, TxKind::Recall);
        assert_eq!(tx.recall_target_tx_id, Some([5u8; 32]));
        axiom_core_logic::validation::verify_client_signature_public(&tx)
            .expect("Core must accept the SDK recall bind (AXIOM_RECALL_BIND parity)");
        // And the bind must DIFFER from a plain heal (kind unflippable).
        let heal_tx = crate::ump::build_heal_transaction(
            &sk.to_bytes(),
            &sk.verifying_key().to_bytes(),
            "alice@axiom/aaaa", [9u8; 32], 4, 777, "recall", 1, 99, [0u8; 32], None,
            TxKind::Heal, None,
        ).unwrap();
        assert_ne!(tx.client_sig, heal_tx.client_sig);
    }
}
