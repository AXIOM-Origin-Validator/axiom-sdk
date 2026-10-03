//! `GenesisClaimMachine` — browser/WASM genesis dev-funds claim, fund phase.
//!
//! Drives the genesis self-send that mints a dev wallet's first cheque
//! bundle: build a `kind=GenesisClaim` transaction, run CL1 locally
//! (embedded AVM → signed DMAP attestation), then a serial k-witness
//! round (one validator at a time, accumulating `WitnessSig`s), and
//! finalize by pulling the receipt + FACT chain + `produced_state_id`
//! out of the k-th response.
//!
//! Every outbound wire payload is built with the typed-UMP layer
//! ([`crate::ump`]) — a typed `WitnessRequest` wrapped in
//! `UmpEnvelope::Plain`, never a hand-rolled `ciborium::Value::Map`.
//!
//! After the round it also **registers** the txid with Nabla (typed
//! `WireMessage::Register` over `NablaTcp`) so the cheque becomes
//! redeemable — `register_with_nabla_genesis`'s analog.
//!
//! ## What this machine returns
//!
//! [`GenesisFundOutcome`] — the `produced_state_id`, the receipt + FACT
//! chain CBOR (which the caller commits to the wallet), the txid, and
//! whether the Nabla register acked (`registered`). After this machine the
//! caller commits the state and **redeems** the resulting cheque bundle
//! (the redeem half is the same path a normal receive uses — a separate
//! `RedeemMachine`, intentionally NOT duplicated here).
//!
//! ## Boundaries that MUST be validated against the live env
//!
//! Two formats are not byte-checkable offline and are validated by an
//! env-running integration gate (boot `axiom-env`, claim, assert
//! `balance > 0`), per `[[feedback_machine_drift_risk]]`:
//!
//! 1. **CL1 input.** The typed `Transaction` + pre-state ride
//!    `IoRequest::RunCl1` as Core types (KI#242, 2026-10-02); the kind is
//!    the `kind` field. ~~The wasm CL1-input builder rebuilt `TxKind` from
//!    legacy bools in a JSON `tx_json`, so the machine injected
//!    `is_genesis_claim: true`~~ — gone 2026-09-07 (bools) and 2026-10-02
//!    (JSON).
//! 2. **Inbound response shape** ([`parse_response`]). The carrier receive
//!    leg (kiddo on browser) strips the email wrapper and lands **raw
//!    CBOR** in the inbox — MIME never reaches no_std machine code (Linux
//!    ruling 2026-06-09; see the invariant in [`crate::machines`]). A
//!    witness response is raw `ResponsePayload` CBOR (NOT `UmpEnvelope`-
//!    wrapped — ANTIE `email::build_response` ciborium-encodes the payload
//!    directly), which we read by key because `ResponsePayload` is not a
//!    single `core/logic` typed struct.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use ciborium::Value;
use serde::de::DeserializeOwned;

use axiom_core_logic::types::{Transaction, WitnessSig};

use crate::errors::{ErrorCode, SdkError};
use crate::machine::{IoRequest, IoResult, Machine, StepResult};

/// One validator in the genesis k-witness round.
#[derive(Debug, Clone)]
pub struct GenesisValidator {
    pub validator_id: [u8; 32],
    pub email: String,
}

/// Immutable configuration for a genesis claim fund round.
#[derive(Debug, Clone)]
pub struct GenesisClaimConfig {
    // §5.2.3 — the SUBSIDY TIER this claim is for (0 = ordinary genesis airdrop,
    // 2 = Foundation, 3 = Bootstrap). Mirrors the native path, which takes it
    // from `wallet.take_stake_claim_pending()` at register time. It MUST reach
    // `build_fact_confirm_request` — that leg is where the pool grant fires, so
    // a hardcoded 0 makes a tier-2/3 claim a silent no-op at the pool while the
    // transaction succeeds.
    pub stake_claim_tier: u8,
    // §5.2.2c KI#132 — the wallet state this machine's registration announces.
    // DECLARED, verified by Nabla against the k-signed `receipt.state_hash`.
    // The balance is the wallet's own (`wallet.balance()`), like every other
    // machine: a claim's send leaves it UNCHANGED (YP §17.11.2 step 3, KI#251).
    // ~~Not configured — the CREDITED balance from
    // `genesis_claim_declared_balance` (ForkSettlement §9m)~~ — that builder
    // mirrored Core's send-side credit, which was the defect; both deleted
    // 2026-10-02.
    pub declared_balance: u64,
    // (no `declared_hibernation_until`: the register declares the hibernation
    // the claim PRODUCES — `Transaction::produced_hibernation_until`, Core's
    // rule — never the wallet's pre-round value; see the register step.)
    pub declared_wall_clock_lock: u64,
    pub declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    pub declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    pub declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    /// The wallet's own Standard-tier address (self-send target).
    pub address: String,
    pub amount: u64,
    pub reference: String,
    pub offered_fee: u64,
    /// `BLAKE3(elf_bytes)` for the canonical Core ELF this client runs.
    pub core_id: [u8; 32],
    /// k validators, tried in order; the round needs `k` sigs.
    pub validators: Vec<GenesisValidator>,
    pub k: usize,
    /// Nabla TCP endpoints (tunnelled via TOT `/nabla/<n>`), tried in
    /// order for the post-round register. Empty = skip register (the
    /// fund still succeeds; `registered` is `false`).
    pub nabla_tcp_addresses: Vec<String>,
    /// Wallet inbox dirs (clean-CBOR responses land in `inbox_new`).
    pub inbox_new: String,
    pub inbox_cur: String,
    /// Poll backoff between inbox scans.
    pub poll_interval_ms: u64,
    /// Max empty/no-match poll rounds before a hop is declared timed out.
    pub poll_max_rounds: u32,
}

/// Result of the fund phase — the caller commits this to the wallet,
/// then registers + redeems.
#[derive(Debug, Clone)]
pub struct GenesisFundOutcome {
    pub txid: Vec<u8>,
    pub produced_state_id: Vec<u8>,
    pub receipt_cbor: Vec<u8>,
    pub fact_chain_cbor: Vec<u8>,
    pub witness_count: usize,
    /// `true` once a Nabla acked the register (txid landed in the SMT —
    /// required before the cheque can be redeemed). `false` if register
    /// was skipped or every Nabla failed; the caller may retry register.
    pub registered: bool,
    /// YPX-021 §8.2: the writer's OODS reading from the RegisterAck (ciborium
    /// bytes) — the caller stashes it so the next op carries a reading
    /// (recoveries REQUIRE one under Core's §8.5 gate).
    pub oods_attestation_cbor: Option<Vec<u8>>,
    /// §5.2.2c — the hibernation the claim's state carries (Core's
    /// `produced_hibernation_until`): the caller MUST commit it with the state
    /// (`commitGenesisFund`), or the wallet's own §15 state disagrees with the
    /// k-signed receipt — measured natively 2026-09-06 as
    /// E_STAKE_LOCK_TIME_DISAGREEMENT at the claim's redeem. 0 for a tier-0
    /// airdrop.
    pub produced_hibernation_until: u64,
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
    Done,
}

/// Fields extracted from one inbound response. See [`parse_response`].
#[derive(Default)]
pub(crate) struct ParsedResponse {
    pub(crate) witness_sig: Option<WitnessSig>,
    pub(crate) rejection_code: Option<String>,
    pub(crate) rejection_msg: Option<String>,
    pub(crate) receipt_cbor: Option<Vec<u8>>,
    pub(crate) fact_chain_cbor: Option<Vec<u8>>,
    pub(crate) produced_state_id: Option<Vec<u8>>,
    pub(crate) txid: Option<Vec<u8>>,
    /// YPX-001 §1.5.1 — the consent voucher a passcode-verifying validator
    /// returns; the sender carries it to the round's remaining overlapped hops.
    pub(crate) scar_consent_voucher:
        Option<axiom_core_logic::types::ScarConsentVoucher>,
}

pub struct GenesisClaimMachine {
    cfg: GenesisClaimConfig,
    phase: Phase,

    epoch: u64,
    nonce: u64,
    tx: Option<Transaction>,
    cl1_proof: Vec<u8>,

    accumulated_sigs: Vec<WitnessSig>,
    hop: usize,

    // Inbox poll cursor for the current hop.
    poll_round: u32,
    poll_files: Vec<String>,
    read_idx: usize,
    pending_rename_file: Option<String>,

    // Finalize accumulators (last non-empty wins).
    receipt_cbor: Vec<u8>,
    fact_chain_cbor: Vec<u8>,
    produced_state_id: Vec<u8>,
    txid: Vec<u8>,

    // Register stage.
    register_msg: Vec<u8>,
    register_idx: usize,
    registered: bool,
    // YPX-021 §8.2 — the RegisterAck's OODS reading (captured for the caller).
    ack_oods_cbor: Option<Vec<u8>>,

    // FACT-confirm stage (Steps 4/5 — splice nabla_confirmation onto the
    // tip link so it is confirmed, not a false scar).
    fact_confirm_msg: Vec<u8>,
    confirm_idx: usize,
    confirm_tries: usize,
}

impl GenesisClaimMachine {
    pub fn new(cfg: GenesisClaimConfig) -> Self {
        Self {
            cfg,
            phase: Phase::Start,
            epoch: 0,
            nonce: 0,
            tx: None,
            cl1_proof: Vec::new(),
            accumulated_sigs: Vec::new(),
            hop: 0,
            poll_round: 0,
            poll_files: Vec::new(),
            read_idx: 0,
            pending_rename_file: None,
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

    /// Kick off the FACT-confirm round against the Nabla that just acked
    /// the register (the writer that holds our state). Builds the typed
    /// `FactConfirmRequest` once; resent to each Nabla in turn (skipping
    /// reader-redirects) until one returns a usable confirmation, which is
    /// spliced onto the FACT chain's tip link. Failure is non-fatal — the
    /// fund already committed; the link just stays scarred (recoverable by
    /// a later supplemental register / heal), same as desktop.
    fn start_fact_confirm(&mut self) -> StepResult<GenesisFundOutcome> {
        let old_state = self
            .tx
            .as_ref()
            .map(|t| t.consumed_state_id)
            .unwrap_or([0u8; 32]);
        let new_state: [u8; 32] = match self.produced_state_id.as_slice().try_into() {
            Ok(s) => s,
            Err(_) => return self.finish(), // no 32-byte state → can't confirm
        };
        self.fact_confirm_msg = match crate::machines::fact_confirm::build_fact_confirm_request(
            &self.cfg.public_key,
            &old_state,
            &new_state,
            &self.accumulated_sigs,
            true, // genesis claim
            self.cfg.stake_claim_tier, // §5.2.3 the subsidy tier (0 = ordinary airdrop)
        ) {
            Ok(m) => m,
            Err(_) => return self.finish(), // can't build → finish unconfirmed
        };
        self.confirm_idx = self.register_idx;
        self.confirm_tries = 0;
        self.phase = Phase::AwaitFactConfirm;
        StepResult::Yield(IoRequest::NablaTcp {
            address: self.cfg.nabla_tcp_addresses[self.confirm_idx].clone(),
            payload: self.fact_confirm_msg.clone(),
        })
    }

    /// Build the final outcome and transition to `Done`.

    /// YPX-022 RECALL: serde-CBOR of the built transaction — `Some` from the
    /// moment the tx is signed, so it is readable on success AND on failure.
    ///
    /// ⚠ A GENESIS / POOL / STAKE CLAIM IS A SELF-TRANSACTION, so it writes TWO FACT links under one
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

    fn finish(&mut self) -> StepResult<GenesisFundOutcome> {
        self.phase = Phase::Done;
        StepResult::Done(GenesisFundOutcome {
            txid: core::mem::take(&mut self.txid),
            produced_state_id: core::mem::take(&mut self.produced_state_id),
            receipt_cbor: core::mem::take(&mut self.receipt_cbor),
            fact_chain_cbor: core::mem::take(&mut self.fact_chain_cbor),
            witness_count: self.accumulated_sigs.len(),
            registered: self.registered,
            oods_attestation_cbor: core::mem::take(&mut self.ack_oods_cbor),
            produced_hibernation_until: self.produced_hibernation_until(),
        })
    }

    /// §5.2.2c — the `hibernation_until` of the state this claim PRODUCED, by
    /// Core's own rule (`Transaction::produced_hibernation_until` →
    /// `hibernation_until_for`): the tier-2/3 stake lock window from the
    /// claim's epoch, 0 for an ordinary airdrop. The register declares it and
    /// the caller commits it, exactly as the native `fund_genesis` does.
    fn produced_hibernation_until(&self) -> u64 {
        self.tx.as_ref().map(|t| t.produced_hibernation_until()).unwrap_or(0)
    }

    fn fatal(msg: impl Into<String>) -> StepResult<GenesisFundOutcome> {
        StepResult::Err(SdkError::fatal(ErrorCode::InternalError, msg))
    }

    /// Build + UMP-wrap the typed `WitnessRequest` for the current hop.
    fn deliver_current_hop(&self) -> StepResult<GenesisFundOutcome> {
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("genesis: deliver before TX built"),
        };
        let req = crate::ump::build_genesis_witness_request(
            tx,
            self.accumulated_sigs.clone(),
            self.cfg.offered_fee,
            self.cl1_proof.clone(),
            Vec::new(),
        );
        let payload = match crate::ump::witness_request_to_ump(&req) {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };
        StepResult::Yield(IoRequest::DeliverToValidator {
            validator_email: self.cfg.validators[self.hop].email.clone(),
            payload,
        })
    }

    /// Yield the next inbox scan or, if the budget is spent, fail the hop.
    fn start_poll_round(&mut self) -> StepResult<GenesisFundOutcome> {
        if self.poll_round >= self.cfg.poll_max_rounds {
            return Self::fatal(format!(
                "genesis: hop {} timed out after {} poll rounds",
                self.hop, self.cfg.poll_max_rounds
            ));
        }
        self.poll_round += 1;
        self.phase = Phase::AwaitList;
        StepResult::Yield(IoRequest::StorageList {
            path: self.cfg.inbox_new.clone(),
        })
    }
}

impl Machine for GenesisClaimMachine {
    type Output = GenesisFundOutcome;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        match self.phase {
            Phase::Start => {
                if self.cfg.validators.len() < self.cfg.k || self.cfg.k == 0 {
                    return Self::fatal("genesis: fewer validators than k");
                }
                self.phase = Phase::AwaitEpoch;
                StepResult::Yield(IoRequest::Now)
            }

            Phase::AwaitEpoch => {
                let secs = match input {
                    Some(IoResult::Now(s)) => s,
                    _ => return Self::fatal("genesis: expected Now result"),
                };
                self.epoch = secs;
                self.phase = Phase::AwaitNonce;
                StepResult::Yield(IoRequest::Random { len: 8 })
            }

            Phase::AwaitNonce => {
                let bytes = match input {
                    Some(IoResult::Random(b)) if b.len() >= 8 => b,
                    _ => return Self::fatal("genesis: expected 8 random bytes"),
                };
                let mut n = [0u8; 8];
                n.copy_from_slice(&bytes[..8]);
                self.nonce = u64::from_le_bytes(n);

                // KI#152 (b), 2026-09-13: a subsidised stake claim (tier 2/3) is
                // built ONLY to the claimant's Standard-tier address — Core
                // refuses any other tier (E_STAKE_CLAIM_TIER_INVALID); refuse
                // here first so a mis-addressed claim never spends a round.
                if matches!(self.cfg.stake_claim_tier, 2 | 3) {
                    let ok = matches!(
                        axiom_core_logic::wallet_id::extract_security_level(&self.cfg.address),
                        Ok((k, pt)) if k == axiom_core_logic::wallet_id::K_DEFAULT
                            && pt == axiom_core_logic::wallet_id::PROOF_TYPE_DMAP
                    );
                    if !ok {
                        return Self::fatal(alloc::format!(
                            "stake claim must be addressed to the Standard-tier (k=3) address; {} is not (KI#152)",
                            self.cfg.address));
                    }
                }
                let tx = match crate::ump::build_genesis_claim_transaction(
                    &self.cfg.private_key,
                    &self.cfg.public_key,
                    &self.cfg.address,
                    self.cfg.amount,
                    &self.cfg.reference,
                    self.nonce,
                    self.epoch,
                    self.cfg.core_id,
                    // §5.2.3 — the armed tier selects the TxKind. Without it a tier-2/3
                    // amount ships as a plain GenesisClaim and Core refuses it with
                    // GenesisClaimInvalidAmount (measured from a real browser claim).
                    self.cfg.stake_claim_tier,
                ) {
                    Ok(t) => t,
                    Err(e) => return StepResult::Err(e),
                };

                let current_state = cl1_genesis_pre_state(&self.cfg.public_key, &tx.consumed_state_id);

                self.tx = Some(tx.clone());
                self.phase = Phase::AwaitCl1;
                StepResult::Yield(IoRequest::RunCl1 {
                    transaction: alloc::boxed::Box::new(tx),
                    current_state: Some(current_state),
                    prev_receipts_cbor: None,
                    fact_chain_cbor: None,
                    fact_certificates: Vec::new(),
                    client_private_key: self.cfg.private_key.clone(),
                })
            }

            Phase::AwaitCl1 => {
                let proof = match input {
                    Some(IoResult::Cl1Done(Ok(p))) => p,
                    Some(IoResult::Cl1Done(Err(e))) => {
                        return Self::fatal(format!("genesis: CL1 failed: {e}"))
                    }
                    _ => return Self::fatal("genesis: expected Cl1Done"),
                };
                if proof.is_empty() {
                    // Empty proof = Core rejected the local CL1 run. Genesis
                    // cannot proceed; validators would reject for missing
                    // proof anyway (CLAUDE.md §15).
                    return Self::fatal("genesis: CL1 produced empty proof (Core rejected)");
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
                        return Self::fatal(format!("genesis: deliver hop {} failed: {e}", self.hop))
                    }
                    _ => return Self::fatal("genesis: expected Delivered"),
                }
                self.poll_round = 0;
                self.start_poll_round()
            }

            Phase::AwaitList => {
                let files = match input {
                    Some(IoResult::StorageList(Ok(f))) => f,
                    Some(IoResult::StorageList(Err(e))) => {
                        return Self::fatal(format!("genesis: inbox list failed: {e}"))
                    }
                    _ => return Self::fatal("genesis: expected StorageList"),
                };
                self.poll_files = files;
                self.read_idx = 0;
                if self.poll_files.is_empty() {
                    self.phase = Phase::AwaitSleep;
                    return StepResult::Yield(IoRequest::Sleep {
                        ms: self.cfg.poll_interval_ms,
                    });
                }
                self.phase = Phase::AwaitRead;
                StepResult::Yield(IoRequest::StorageRead {
                    path: format!("{}/{}", self.cfg.inbox_new, self.poll_files[0]),
                })
            }

            Phase::AwaitRead => {
                let data = match input {
                    Some(IoResult::StorageRead(Ok(Some(d)))) => d,
                    // Missing file (race) or read error → skip to next file.
                    Some(IoResult::StorageRead(Ok(None)))
                    | Some(IoResult::StorageRead(Err(_))) => Vec::new(),
                    _ => return Self::fatal("genesis: expected StorageRead"),
                };

                let parsed = if data.is_empty() {
                    None
                } else {
                    parse_response(&data)
                };

                if let Some(p) = parsed {
                    if let Some(code) = p.rejection_code {
                        return Self::fatal(format!(
                            "genesis: validator {} rejected: {} {}",
                            self.hop,
                            code,
                            p.rejection_msg.unwrap_or_default()
                        ));
                    }
                    if let Some(ws) = p.witness_sig {
                        // Real witness response for this hop. Accumulate +
                        // harvest finalize data (present on the k-th).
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
                        // Consume the file, then advance the hop.
                        let file = self.poll_files[self.read_idx].clone();
                        self.pending_rename_file = Some(file.clone());
                        self.phase = Phase::AwaitRename;
                        return StepResult::Yield(IoRequest::StorageRename {
                            from: format!("{}/{}", self.cfg.inbox_new, file),
                            to: format!("{}/{}", self.cfg.inbox_cur, file),
                        });
                    }
                }

                // Not a matching response — try the next file or sleep.
                self.read_idx += 1;
                if self.read_idx < self.poll_files.len() {
                    StepResult::Yield(IoRequest::StorageRead {
                        path: format!("{}/{}", self.cfg.inbox_new, self.poll_files[self.read_idx]),
                    })
                } else {
                    self.phase = Phase::AwaitSleep;
                    StepResult::Yield(IoRequest::Sleep {
                        ms: self.cfg.poll_interval_ms,
                    })
                }
            }

            Phase::AwaitRename => {
                match input {
                    Some(IoResult::StorageRename(_)) => {}
                    _ => return Self::fatal("genesis: expected StorageRename"),
                }
                self.pending_rename_file = None;
                self.hop += 1;
                if self.hop >= self.cfg.k {
                    // Round complete. Require the finalize data the k-th
                    // response must carry.
                    if self.produced_state_id.is_empty() {
                        return Self::fatal("genesis: round complete but no produced_state_id");
                    }
                    if self.receipt_cbor.is_empty() || self.fact_chain_cbor.is_empty() {
                        return Self::fatal(
                            "genesis: round complete but receipt/FACT chain missing (CLAUDE.md §1)",
                        );
                    }
                    // No Nabla configured → skip register (fund still
                    // succeeded; caller can register/redeem later).
                    if self.cfg.nabla_tcp_addresses.is_empty() {
                        return self.finish();
                    }
                    // Build the typed register message once; resent to each
                    // Nabla in turn until one acks.
                    let consumed = self
                        .tx
                        .as_ref()
                        .map(|t| t.consumed_state_id)
                        .unwrap_or([0u8; 32]);
                    // ForkSettlement wave 2a — the claim tx's leg.
                    let leg = match self.tx.as_ref().map(
                        axiom_core_logic::nabla_wire::LegPreimage::send_of,
                    ) {
                        Some(Ok(l)) => l,
                        _ => return StepResult::Err(SdkError::fatal(
                            ErrorCode::InternalError,
                            "genesis: no register leg (claim tx missing or client_pk not 32 bytes)",
                        )),
                    };
                    self.register_msg = match build_register_message(
                        &self.cfg.public_key,
                        &self.cfg.address,
                        &self.txid,
                        &self.receipt_cbor,
                        &leg,
                        self.cfg.amount,
                        &consumed,
                        &self.produced_state_id,
                        &self.accumulated_sigs,
                        true,  // genesis claim
                        false, // not HAL re-anchor
                        false, // not RECALL,
                        None, // genesis claim is never a burn
                        &self.cfg.private_key, // KI#46: sign the client state-sig
                        // KI#132: the state this registration announces — verified by
                        // Nabla against the k-signed receipt.state_hash. KI#251: the
                        // wallet's own (unchanged) balance — the claim's send credits
                        // nothing; the pool funds it at the redeem.
                        self.cfg.declared_balance,
                        // §5.2.2c — the hibernation the claim PRODUCED: Core binds
                        // `tx.produced_hibernation_until()` into the k-signed
                        // `new_state_hash` (`validation.rs`, `new_hibernation`), so
                        // a tier-2/3 stake claim's register must declare THAT, or
                        // Nabla's §15 recompute never reproduces the receipt.
                        // ~~`self.cfg.declared_hibernation_until`~~ — the wallet's
                        // PRE-round value (0 for a claimant): right for a tier-0
                        // airdrop (its kind hibernates for 0), wrong for every
                        // stake claim. The native path stamps the same value
                        // before registering (`send.rs::fund_genesis`,
                        // `hibernation_until_for`). One rule: Core's.
                        self.produced_hibernation_until(),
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
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitSleep => {
                match input {
                    Some(IoResult::SleepDone) => {}
                    _ => return Self::fatal("genesis: expected SleepDone"),
                }
                self.start_poll_round()
            }

            Phase::AwaitRegister => {
                let acked = match &input {
                    Some(IoResult::NablaTcp(Ok(resp))) => {
                        let ok = crate::machines::ack_parsers::parse_register_ack(resp);
                        if ok {
                            // YPX-021 §8.2: cache the writer's OODS reading
                            // for the caller (mirror of native nabla.rs).
                            self.ack_oods_cbor =
                                crate::machines::ack_parsers::register_ack_oods_cbor(resp);
                        }
                        ok
                    }
                    // Transport error or wrong variant — try the next Nabla.
                    _ => false,
                };
                if acked {
                    self.registered = true;
                    // Register acked, but the link is still scarred until we
                    // fetch + attach the FACT confirmation (Steps 4/5).
                    return self.start_fact_confirm();
                }
                self.register_idx += 1;
                if self.register_idx < self.cfg.nabla_tcp_addresses.len() {
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.register_idx].clone(),
                        payload: self.register_msg.clone(),
                    });
                }
                // Every Nabla failed. Not fatal — the fund round committed;
                // the caller can retry register before redeeming.
                self.finish()
            }

            Phase::AwaitFactConfirm => {
                // Try to splice the confirmation onto the tip link. A usable
                // FactConfirmResponse confirms the link; a reader-redirect /
                // no-sig / transport error means try the next Nabla.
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
                // Not usable — fan out to the next Nabla, capped at one pass
                // over the list so a reader-heavy mesh can't loop forever.
                self.confirm_tries += 1;
                self.confirm_idx = (self.confirm_idx + 1) % self.cfg.nabla_tcp_addresses.len();
                if self.confirm_tries < self.cfg.nabla_tcp_addresses.len() {
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.confirm_idx].clone(),
                        payload: self.fact_confirm_msg.clone(),
                    });
                }
                // Could not confirm against any Nabla. Non-fatal — the fund
                // committed and registered; the link stays scarred and is
                // recoverable by a later supplemental register / heal.
                self.finish()
            }

            Phase::Done => Self::fatal("genesis: stepped after Done"),
        }
    }
}

// (was `build_cl1_tx_json`: serialised the typed `Transaction` to JSON for the
// CL1 driver. KI#242 — the `Transaction` itself now rides `IoRequest::RunCl1`.
// Its history note, still true: the JSON once RE-EXPRESSED the kind as legacy
// bools, hardcoded `is_genesis_claim: true` for a tier-2/3 claim — Core refused
// it with `GenesisClaimInvalidAmount`; the kind rides the `kind` field.)


/// Build the typed Nabla register `WireMessage::Register` for the genesis
/// claim (mirrors `axiom_sdk::nabla::build_register_message`). `old_state`
/// is the genesis consumed-state id (NOT zeros — verified against the
/// desktop caller), `new_state` the produced state from the round.
/// `txid` is the PROTOCOL txid from the witness round (`Receipt.txid` =
/// `compute_txid(tx)`, the value the k validators signed into
/// `receipt_commitment`) — ONE txid domain, normative 2026-07-07; the old
/// derived `BLAKE3("AXIOM_TXHASH"||old||new)` state-hash is DELETED (see
/// AXIOM_GUIDE_Nabla.md register flow). The k=3 typed `WitnessSig`s are
/// converted to CBOR `Value`s for the proven
/// `K3Receipt::from_witness_values` extractor.
pub(crate) fn build_register_message(
    public_key: &[u8],
    address: &str,
    txid: &[u8],
    // Faithful receipts ("Step 7", 2026-07-07): the canonical Receipt CBOR
    // from the round. Decoded here so the K3Receipt ships the REAL
    // commitment inputs (state_hash / wallet_seq / commitment_hash / epoch /
    // fees / oods_flag / is_dev_class) — what `verify_seq_proof` and Nabla's
    // commitment-chain verify check the k signatures against.
    // ⚠ ForkSettlement wave 2a (2026-09-28): an EMPTY slice is an ERROR. It
    // used to build the legacy skeleton (zeroed commitment inputs), which
    // Nabla's door step 5b′ refuses and whose missing fields no longer decode.
    receipt_cbor: &[u8],
    // ForkSettlement wave 2a — the leg this register announces
    // (`Registration::preimage`): `LegPreimage::send_of(&tx)` for the
    // send-shaped machines, `Redeem` for the redeem machine.
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    // Fee-cap input for fee-carrying registers; inert on empty fees.
    tx_amount: u64,
    old_state: &[u8; 32],
    produced_state_id: &[u8],
    witness_sigs: &[WitnessSig],
    is_genesis_claim: bool,
    // YPX-020: a HAL re-anchor register tells Nabla to STAMP the hibernation
    // lock on the SMT advance. `false` for every non-HAL register (genesis,
    // send, redeem, plain heal, scar-burn). (§2: completion is the distress-cheque
    // redeem, which clears the lock at Core/Nabla without a dedicated flag.)
    is_hal_reanchor: bool,
    // YPX-022: a RECALL register fires Nabla's SAME hibernation stamp block
    // with the recall window (mirrors is_hal_reanchor on the wire). `false`
    // for every non-recall register.
    is_recall: bool,
    // YPX-001 §1.5.1a: Some(target) on a burn send's register.
    burn_target_tx_id: Option<[u8; 32]>,
    // KI#46 — the wallet's Ed25519 seed, to sign the YPX-009 client
    // state-sig. Machine-path registers used to ship client_pk=[0;32]
    // (the zero-pk gossip exemption): they propagated but carried NO
    // authorship. Signing here is the prerequisite for closing that
    // exemption (KnownIssues KI#46 follow-ups).
    client_private_key: &[u8],
    // §5.2.2c KI#132 — the `compute_state_hash` preimage fields a Registration
    // did not carry. DECLARED, never trusted: Nabla recomputes and compares to
    // the k-signed `receipt.state_hash`. ⚠ MUST match what the wallet committed
    // for THIS transition — the SECOND builder (`sdk/client/src/nabla.rs`) does
    // the same, and the two must not drift (nabla_wire.rs:11 already flags the
    // pair).
    declared_balance: u64,
    declared_hibernation_until: u64,
    declared_wall_clock_lock: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
) -> Result<Vec<u8>, SdkError> {
    use axiom_core_logic::nabla_wire::{DeedTransaction, Registration, WireMessage};

    let new_state: [u8; 32] = produced_state_id.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "register: produced_state_id not 32 bytes")
    })?;
    let wallet_id: [u8; 32] = public_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "register: public_key not 32 bytes")
    })?;

    let tx_hash: [u8; 32] = txid.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "register: txid not 32 bytes")
    })?;

    let mut sig_values = Vec::with_capacity(witness_sigs.len());
    for ws in witness_sigs {
        let mut buf = Vec::new();
        ciborium::into_writer(ws, &mut buf).map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("register: witness encode: {e}"))
        })?;
        let v: Value = ciborium::from_reader(buf.as_slice()).map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("register: witness decode: {e}"))
        })?;
        sig_values.push(v);
    }

    let is_dev_claim = axiom_core_logic::wallet_id::is_dev_wallet(address);
    let canonical: axiom_core_logic::types::Receipt = skeleton_free_receipt(receipt_cbor)?;
    // ONE builder (KI#38): hand-copying fields here missed `confidence_index`
    // — see `types::k3_receipt_from_canonical`.
    let receipt = crate::types::k3_receipt_from_canonical(
        old_state.as_slice(), new_state.as_slice(), &sig_values,
        tx_amount, &canonical,
    );

    let reg = Registration {
        declared_balance,
        declared_hibernation_until,
        declared_wall_clock_lock,
        declared_emission_claimed_epoch,
        declared_stake_floor_until,
        declared_wallet_format,
        fob_claim: None, // §10.0 — genesis register is not a fee claim
        is_recall,
        wallet_id,
        // YP §16.14.12 v2.19.0 (KI#149): the registration's class is derived
        // from the claimant address (3 for every online tier; the ark member
        // never genesis-claims — it charges), never stamped as a literal.
        k_tier: crate::wallet_id_state_class_k(address).ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError, "register: claimant address decodes no tier"))?,
        old_state: *old_state,
        new_state,
        tx_hash,
        receipt,
        // KI#46: real authorship — pk + a sig the flood/AE verify. An
        // empty sig with a non-zero pk is dropped mesh-wide, so a local
        // signing failure must surface, never ship.
        client_pk: wallet_id,
        client_sig: {
            let sig = crate::state_sig::sign_client_state(
                client_private_key, public_key, address, &new_state, &tx_hash,
            );
            if sig.is_empty() {
                return Err(SdkError::fatal(
                    crate::errors::ErrorCode::InternalError,
                    "KI#46: client state-sig failed locally (malformed wallet seed) — \
                     register not built".to_string(),
                ));
            }
            sig
        },
        is_genesis_claim,
        is_hal_reanchor,
        claimant_wallet_id: String::from(address),
        is_dev_claim,
        burn_target_tx_id,
        preimage: preimage.clone(), // ForkSettlement wave 2a — door step 5b′
    };
    let deed_tx = DeedTransaction {
        sender_wallet_id: wallet_id,
        receiver_wallet_id: [0xDE; 32],
        amount: 1000,
        signature: alloc::vec![0xFF; 64],
    };

    let mut buf = Vec::new();
    ciborium::into_writer(&WireMessage::Register(reg, deed_tx), &mut buf).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("register: WireMessage encode: {e}"))
    })?;
    Ok(buf)
}

/// Decode the canonical Receipt a register must ship. An EMPTY slice is the
/// legacy "skeleton" path — an ERROR since ForkSettlement wave 2a: a skeleton
/// K3Receipt (zeroed commitment inputs) can never pass Nabla's door step 5b′,
/// and its missing fields no longer decode on the wire. Refused here, with the
/// reason, before anything is sent.
pub(crate) fn skeleton_free_receipt(
    receipt_cbor: &[u8],
) -> Result<axiom_core_logic::types::Receipt, SdkError> {
    if receipt_cbor.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "register: no canonical receipt — a skeleton K3Receipt cannot be verified by \
             Nabla (ForkSettlement wave 2a, door step 5b′); refusing to build the register",
        ));
    }
    ciborium::from_reader(receipt_cbor).map_err(|e| {
        SdkError::fatal(
            ErrorCode::InternalError,
            alloc::format!("register: canonical receipt decode: {e}"),
        )
    })
}

/// The CL1 `current_state` for the genesis pre-state (balance 0,
/// wallet_seq 0, state_id = genesis state id, every §15 history term 0, the
/// current format block). Typed (KI#242): was a `json!` map Core's serde
/// defaults completed.
fn cl1_genesis_pre_state(
    public_key: &[u8],
    consumed_state_id: &[u8; 32],
) -> axiom_core_logic::types::WalletState {
    axiom_core_logic::types::WalletState {
        public_key: public_key.to_vec(),
        balance: 0,
        wallet_seq: 0,
        state_id: *consumed_state_id,
        auth_hash: None,
        wallet_id: None,
        group_members: None,
        hibernation_until: 0,
        wall_clock_lock: 0,
        emission_claimed_epoch: 0,
        // ValidatorJoin §6b.13 — a wallet's first state has no floor and the
        // current format block.
        stake_floor_until: 0,
        wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
    }
}

/// Extract the fields we need from one inbound response. The inbox holds
/// raw CBOR (kiddo strips the email wrapper upstream — see [`response_value`]);
/// we read fields by key because ANTIE's `ResponsePayload` is not one typed
/// struct. Returns `None` if the bytes are not a response (e.g. a cheque, or
/// another wallet's mail).
pub(crate) fn parse_response(bytes: &[u8]) -> Option<ParsedResponse> {
    let value = response_value(bytes)?;
    let map = value.as_map()?;
    let get = |key: &str| map.iter().find(|(k, _)| k.as_text() == Some(key)).map(|(_, v)| v);

    let mut out = ParsedResponse::default();

    if let Some(v) = get("scar_consent_voucher") {
        if !v.is_null() {
            let mut buf = alloc::vec::Vec::new();
            if ciborium::into_writer(v, &mut buf).is_ok() {
                out.scar_consent_voucher = ciborium::from_reader(buf.as_slice()).ok();
            }
        }
    }

    if let Some(v) = get("witness_signature") {
        if !v.is_null() {
            out.witness_sig = value_to_typed::<WitnessSig>(v);
        }
    }
    out.rejection_code = get("rejection_code").and_then(|v| v.as_text().map(|s| s.to_string()));
    out.rejection_msg = get("error").and_then(|v| v.as_text().map(|s| s.to_string()));
    out.produced_state_id = get("produced_state_id").and_then(cbor_bytes);
    out.txid = get("txid").and_then(cbor_bytes);
    if let Some(v) = get("receipt") {
        if !v.is_null() {
            // Faithful receipts (2026-07-07): receipt_cbor must decode as a
            // typed `Receipt`. A byte-string value already IS the raw Receipt
            // CBOR — unwrap it (reencode would wrap it in a byte-string
            // header and the register builder's decode would fail loudly).
            // A map-shaped value re-encodes to the same typed bytes.
            out.receipt_cbor = match v {
                Value::Bytes(b) => Some(b.clone()),
                other => reencode(other),
            };
        }
    }
    if let Some(v) = get("sender_fact_chain") {
        if !v.is_null() {
            out.fact_chain_cbor = reencode(v);
        }
    }
    Some(out)
}

/// Resolve an inbox file to its response CBOR `Value`.
///
/// The carrier receive leg (kiddo on browser, the desktop Kiddo carrier)
/// has already stripped the email wrapper — the inbox file is **raw CBOR**.
/// MIME/base64 never reaches no_std machine code (see the invariant note in
/// `crate::machines`). A witness response is raw `ResponsePayload` CBOR —
/// NOT `UmpEnvelope`-wrapped (ANTIE `email::build_response` ciborium-encodes
/// the payload directly; only the forward request path + validator gossip
/// are enveloped). [`looks_like_response`] skips non-response files (e.g. a
/// cheque CBOR) that share the inbox.
fn response_value(bytes: &[u8]) -> Option<Value> {
    let v: Value = ciborium::from_reader(bytes).ok()?;
    if looks_like_response(&v) {
        Some(v)
    } else {
        None
    }
}

/// True if a `Value` is a map carrying at least one field a witness
/// response always has — guards against `from_reader` succeeding on
/// non-response bytes (e.g. an email's leading header bytes).
fn looks_like_response(v: &Value) -> bool {
    v.as_map()
        .map(|m| {
            m.iter().any(|(k, _)| {
                matches!(
                    k.as_text(),
                    Some("witness_signature")
                        | Some("rejection_code")
                        | Some("produced_state_id")
                        | Some("success")
                )
            })
        })
        .unwrap_or(false)
}

/// Re-encode a `Value` back to CBOR (so the caller can store it / decode
/// it as a typed struct later).
fn reencode(v: &Value) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).ok()?;
    Some(buf)
}

/// Decode a `Value` into a typed `T` via a CBOR round-trip.
fn value_to_typed<T: DeserializeOwned>(v: &Value) -> Option<T> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

/// A CBOR byte-string OR an array-of-ints (JSON-lossy paths emit the
/// latter) → bytes.
fn cbor_bytes(v: &Value) -> Option<Vec<u8>> {
    if let Some(b) = v.as_bytes() {
        return Some(b.to_vec());
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for e in arr {
            out.push(e.as_integer().and_then(|i| u8::try_from(i).ok())?);
        }
        return Some(out);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use axiom_core_logic::envelope::UmpEnvelope;
    use axiom_core_logic::types::{TxKind, WitnessRequest};
    use ed25519_dalek::SigningKey;

    /// ForkSettlement wave 2a — the skeleton register path is an ERROR with a
    /// reason, for every machine (they all build through
    /// `build_register_message` → `skeleton_free_receipt`). MUTATION: make the
    /// empty-slice arm fall through to decode → the message assertion goes red.
    #[test]
    fn wave2a_skeleton_register_is_refused_with_a_reason() {
        let err = skeleton_free_receipt(&[]).expect_err("empty receipt = skeleton = refused");
        assert!(err.message.contains("skeleton") && err.message.contains("5b′"),
            "the refusal must say WHY: {}", err.message);
        assert!(skeleton_free_receipt(&[0xFF, 0x00]).is_err(), "garbage is refused too");
        let err = build_register_message(
            &[1u8; 32], "alice@axiom.internal/0123456789", &[2u8; 32], &[],
            &axiom_core_logic::nabla_wire::LegPreimage::Redeem { redeem: axiom_core_logic::types::RedeemPreimage {
                cheque_txid: [2u8; 32], receiver_pk: [1u8; 32], new_balance: 0,
                new_state_id: [4u8; 32], consumed_state_id: [3u8; 32],
            }, cheque: axiom_core_logic::types::OriginRecord { preimage: axiom_core_logic::types::WitnessPreimage { consumed_state_id: [0; 32], client_pk: [0x22; 32], wallet_seq: 1, receiver_wallet_id: Default::default(), amount: 0, nonce: 0 }, epoch: 0, kind: axiom_core_logic::types::LegKind::Send } /* KI#241 F-2: fixture origin, never verified here */ }, 0, &[3u8; 32], &[4u8; 32], &[],
            false, false, false, None, &[5u8; 32], 0, 0, 0, 0, 0, axiom_core_logic::types::WalletFormat::CURRENT,
        ).expect_err("the builder itself refuses a skeleton");
        assert!(err.message.contains("skeleton"), "{}", err.message);
    }

    fn cfg(k: usize) -> GenesisClaimConfig {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let validators = (0..k)
            .map(|i| GenesisValidator {
                validator_id: [i as u8; 32],
                email: format!("v{i}@axiom.internal"),
            })
            .collect();
        GenesisClaimConfig {
            stake_claim_tier: 0,
            declared_balance: 0,
            declared_wall_clock_lock: 0,
            declared_emission_claimed_epoch: 0,
            declared_stake_floor_until: 0,
            declared_wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            private_key: sk.to_bytes().to_vec(),
            public_key: pk.to_vec(),
            // Real Standard-tier wallet_id (valid tier checksum) — genesis claim
            // reads the tier from the address (§10.5), so a stub won't parse.
            address: axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap(),
            amount: 1_000,
            reference: "sdk".to_string(),
            offered_fee: 100,
            core_id: [0u8; 32],
            validators,
            k,
            inbox_new: "maildir/inbox/new".to_string(),
            inbox_cur: "maildir/inbox/cur".to_string(),
            poll_interval_ms: 200,
            poll_max_rounds: 5,
            nabla_tcp_addresses: Vec::new(),
        }
    }

    /// CBOR `{ "RegisterAck": { <RegistrationAck fields> } }` — the real
    /// success shape, which carries NO `status` field. The `_status` arg is
    /// retained for call-site compatibility but ignored (the variant tag IS
    /// the success signal).
    fn make_register_ack(_status: &str) -> Vec<u8> {
        let ack = Value::Map(vec![
            (Value::Text("wallet_id".into()), Value::Bytes(vec![0u8; 32])),
            (Value::Text("new_state".into()), Value::Bytes(vec![0xAB; 32])),
            (Value::Text("tick".into()), Value::Integer(7.into())),
        ]);
        let top = Value::Map(vec![(Value::Text("RegisterAck".into()), ack)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    // `parse_register_ack` moved to `crate::machines::ack_parsers` (Rule 8
    // canonical site); its unit tests live there now.

    /// A minimal usable `FactConfirmResponse` envelope (non-empty
    /// nabla_signature + nabla_node_pk so it isn't treated as a redirect).
    fn make_fact_confirm_response() -> Vec<u8> {
        let body = vec![
            (Value::Text("status".into()), Value::Text("CONFIRMED".into())),
            (Value::Text("nabla_signature".into()), Value::Bytes(vec![0xAA; 64])),
            (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![0xBB; 32])),
            (Value::Text("tick".into()), Value::Integer(7.into())),
        ];
        let env = Value::Map(vec![(
            Value::Text("FactConfirmResponse".into()),
            Value::Map(body),
        )]);
        let mut buf = Vec::new();
        ciborium::into_writer(&env, &mut buf).unwrap();
        buf
    }

    /// Drive the machine from start through the final witness rename (the
    /// point where register begins / the round finalizes). Returns the
    /// machine mid-flight right after the k-th StorageRename completes —
    /// caller feeds the StorageRename(Ok) result to advance.
    fn drive_to_final_rename(m: &mut GenesisClaimMachine) {
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        for hop in 0..3 {
            let final_hop = hop == 2;
            let _ = m.step(Some(IoResult::Delivered(Ok(()))));
            let _ = m.step(Some(IoResult::StorageList(Ok(vec!["resp".to_string()]))));
            let resp = make_response(&dummy_sig(hop as u8), final_hop);
            let _ = m.step(Some(IoResult::StorageRead(Ok(Some(resp)))));
            if !final_hop {
                // rename → next deliver
                let _ = m.step(Some(IoResult::StorageRename(Ok(()))));
            }
            // final_hop: leave the machine awaiting the k-th rename.
        }
    }

    /// Decode a delivered payload exactly as ANTIE would.
    fn decode_delivered(payload: &[u8]) -> WitnessRequest {
        let env = UmpEnvelope::from_cbor(payload).expect("from_cbor");
        let inner = match env {
            UmpEnvelope::Plain { ump_bytes } => ump_bytes,
            _ => panic!("expected Plain"),
        };
        ciborium::from_reader(inner.as_slice()).expect("WitnessRequest decode")
    }

    /// Build a synthetic ANTIE-style response (clean CBOR map).
    fn make_response(sig: &WitnessSig, final_hop: bool) -> Vec<u8> {
        let mut sig_buf = Vec::new();
        ciborium::into_writer(sig, &mut sig_buf).unwrap();
        let sig_val: Value = ciborium::from_reader(sig_buf.as_slice()).unwrap();

        let mut pairs = vec![
            (Value::Text("witness_signature".into()), sig_val),
            (
                Value::Text("produced_state_id".into()),
                Value::Bytes(vec![0xAB; 32]),
            ),
            (Value::Text("txid".into()), Value::Bytes(vec![0xCD; 32])),
        ];
        if final_hop {
            // receipt + sender_fact_chain only on the k-th response.
            pairs.push((Value::Text("receipt".into()), Value::Bytes(crate::machines::test_receipt_cbor())));
            pairs.push((
                Value::Text("sender_fact_chain".into()),
                Value::Bytes(vec![4, 5, 6]),
            ));
        }
        let mut buf = Vec::new();
        ciborium::into_writer(&Value::Map(pairs), &mut buf).unwrap();
        buf
    }

    fn dummy_sig(id: u8) -> WitnessSig {
        WitnessSig {
            validator_id: [id; 32],
            validator_pk: vec![id],
            vbc_bundle: None,
            carrier_type: "tot".into(),
            carrier_address: "v".into(),
            signature: vec![id; 64],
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
        }
    }

    #[test]
    fn first_deliver_carries_typed_genesis_witness_request() {
        let mut m = GenesisClaimMachine::new(cfg(3));
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::Now)));
        assert!(matches!(
            m.step(Some(IoResult::Now(99))),
            StepResult::Yield(IoRequest::Random { len: 8 })
        ));
        assert!(matches!(
            m.step(Some(IoResult::Random(vec![1u8; 8]))),
            StepResult::Yield(IoRequest::RunCl1 { .. })
        ));
        // CL1 returns a non-empty proof → first DeliverToValidator.
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { validator_email, payload }) => {
                assert_eq!(validator_email, "v0@axiom.internal");
                let req = decode_delivered(&payload);
                assert_eq!(req.transaction.kind, TxKind::GenesisClaim);
                assert_eq!(req.transaction.amount, 1_000);
                assert_eq!(req.cl1_execution_proof, vec![0xEE; 16]);
                assert!(req.overlapped_signatures.is_empty()); // first hop
                assert!(req.prev_receipts.is_empty());
            }
            other => panic!("expected DeliverToValidator, got {other:?}"),
        }
    }

    /// The CL1 transaction carries the claim's REAL kind, for EVERY tier.
    ///
    /// ⚠ Replaces `cl1_tx_json_carries_is_genesis_claim_bool`, which asserted
    /// `is_genesis_claim == true` for tier 0 ONLY — and so passed while the
    /// (now deleted) `build_cl1_tx_json` HARDCODED that bool, which is precisely
    /// how a browser tier-3 stake claim shipped describing itself as an ordinary
    /// genesis claim and Core refused it with `GenesisClaimInvalidAmount`. A
    /// guard that drives one tier cannot see a hardcode; this one drives all
    /// three — through the MACHINE, reading the typed `RunCl1.transaction` the
    /// driver hands Core (KI#242: no JSON hop left to lose the kind in).
    #[test]
    fn cl1_transaction_carries_the_claim_kind_for_every_tier() {
        for (tier, want) in [(0u8, TxKind::GenesisClaim),
                             (2, TxKind::ValidatorFoundationStakeClaim),
                             (3, TxKind::ValidatorCommunityStakeClaim)] {
            let mut c = cfg(3);
            c.stake_claim_tier = tier;
            let mut m = GenesisClaimMachine::new(c.clone());
            let _ = m.step(None);
            let _ = m.step(Some(IoResult::Now(99)));
            match m.step(Some(IoResult::Random(vec![1u8; 8]))) {
                StepResult::Yield(IoRequest::RunCl1 { transaction, current_state, .. }) => {
                    assert_eq!(transaction.kind, want,
                        "tier {tier}: the kind did not survive into CL1 — it read as {:?}. \
                         Core prices a claim by its kind, so a degraded one is refused \
                         (GenesisClaimInvalidAmount) or debited instead of credited.",
                        transaction.kind);
                    // The pre-state CL1 anchors on: the opening state, as
                    // Core types (every §15 history term 0, current format).
                    let st = current_state.expect("CL1 must run on the genesis pre-state");
                    assert_eq!(st.state_id, transaction.consumed_state_id);
                    assert_eq!(st.public_key, c.public_key);
                    assert_eq!((st.balance, st.wallet_seq, st.hibernation_until, st.wall_clock_lock,
                                st.emission_claimed_epoch, st.stake_floor_until), (0, 0, 0, 0, 0, 0));
                    assert_eq!(st.wallet_format, axiom_core_logic::types::WalletFormat::CURRENT);
                }
                other => panic!("tier {tier}: expected RunCl1, got {other:?}"),
            }
        }
    }

    #[test]
    fn empty_cl1_proof_fails_loudly() {
        let mut m = GenesisClaimMachine::new(cfg(3));
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        match m.step(Some(IoResult::Cl1Done(Ok(Vec::new())))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err on empty proof, got {other:?}"),
        }
    }

    #[test]
    fn full_k3_round_accumulates_and_finalizes() {
        let mut m = GenesisClaimMachine::new(cfg(3));
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))); // → deliver hop 0

        for hop in 0..3 {
            let final_hop = hop == 2;
            // delivered ok → list inbox
            assert!(matches!(
                m.step(Some(IoResult::Delivered(Ok(())))),
                StepResult::Yield(IoRequest::StorageList { .. })
            ));
            // one response file present
            assert!(matches!(
                m.step(Some(IoResult::StorageList(Ok(vec!["resp".to_string()])))),
                StepResult::Yield(IoRequest::StorageRead { .. })
            ));
            // read it → rename (consume) the matched response
            let resp = make_response(&dummy_sig(hop as u8), final_hop);
            match m.step(Some(IoResult::StorageRead(Ok(Some(resp))))) {
                StepResult::Yield(IoRequest::StorageRename { .. }) => {}
                other => panic!("hop {hop}: expected rename, got {other:?}"),
            }
            // rename done → either next deliver or Done
            let after = m.step(Some(IoResult::StorageRename(Ok(()))));
            if final_hop {
                match after {
                    StepResult::Done(outcome) => {
                        assert_eq!(outcome.witness_count, 3);
                        assert_eq!(outcome.produced_state_id, vec![0xAB; 32]);
                        assert_eq!(outcome.txid, vec![0xCD; 32]);
                        // Faithful receipts (2026-07-07): a byte-string
                        // "receipt" value is UNWRAPPED — receipt_cbor is the
                        // raw typed-Receipt CBOR itself, not a re-wrapped
                        // byte string.
                        let r: axiom_core_logic::types::Receipt =
                            ciborium::from_reader(outcome.receipt_cbor.as_slice()).unwrap();
                        assert_eq!(r.txid, [0xAB; 32], "fixture receipt round-trips typed");
                        let fc: Value =
                            ciborium::from_reader(outcome.fact_chain_cbor.as_slice()).unwrap();
                        assert_eq!(fc.as_bytes().map(|b| b.as_slice()), Some([4u8, 5, 6].as_slice()));
                    }
                    other => panic!("expected Done, got {other:?}"),
                }
            } else {
                // next hop's deliver carries the accumulated sig(s)
                match after {
                    StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                        let req = decode_delivered(&payload);
                        assert_eq!(req.overlapped_signatures.len(), hop + 1);
                    }
                    other => panic!("hop {hop}: expected next deliver, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn parses_raw_cbor_not_email() {
        // The machine reads RAW CBOR — kiddo (the carrier leg) strips the
        // email wrapper upstream. A raw ResponsePayload CBOR parses; an
        // email-wrapped body does NOT (MIME never reaches the machine).
        let resp_cbor = make_response(&dummy_sig(0), true);
        let parsed = parse_response(&resp_cbor).expect("raw CBOR response parses");
        assert!(parsed.witness_sig.is_some());
        assert_eq!(parsed.produced_state_id, Some(alloc::vec![0xAB; 32]));
        assert!(parsed.receipt_cbor.is_some());

        let b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &resp_cbor,
        );
        let email = format!("Subject: AXIOM/witness/response\n\n{b64}");
        assert!(
            parse_response(email.as_bytes()).is_none(),
            "machine must NOT parse an email — that's kiddo's job"
        );
    }

    #[test]
    fn register_after_final_round() {
        let mut c = cfg(3);
        c.nabla_tcp_addresses = vec!["nabla-0:7300".to_string()];
        let mut m = GenesisClaimMachine::new(c);
        drive_to_final_rename(&mut m);
        // final rename completes → register over NablaTcp
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Yield(IoRequest::NablaTcp { address, payload }) => {
                assert_eq!(address, "nabla-0:7300");
                assert!(!payload.is_empty(), "register payload must be the typed WireMessage");
            }
            other => panic!("expected NablaTcp register, got {other:?}"),
        }
        // RegisterAck CONFIRMED → fetch FACT confirmation (Steps 4/5)
        // before finishing.
        match m.step(Some(IoResult::NablaTcp(Ok(make_register_ack("CONFIRMED"))))) {
            StepResult::Yield(IoRequest::NablaTcp { address, payload }) => {
                assert_eq!(address, "nabla-0:7300");
                assert!(!payload.is_empty(), "fact-confirm payload must be the typed request");
            }
            other => panic!("expected NablaTcp fact-confirm, got {other:?}"),
        }
        // A usable FactConfirmResponse → Done(registered=true).
        match m.step(Some(IoResult::NablaTcp(Ok(make_fact_confirm_response())))) {
            StepResult::Done(o) => {
                assert!(o.registered);
                assert_eq!(o.witness_count, 3);
                assert_eq!(o.produced_state_id, vec![0xAB; 32]);
            }
            other => panic!("expected Done(registered), got {other:?}"),
        }
    }

    /// fix-B open point (2026-10-02) — a tier-2/3 STAKE claim's register
    /// declares, and its outcome reports, the hibernation the claim PRODUCED —
    /// Core's `Transaction::produced_hibernation_until` (the stake lock window
    /// from the claim's epoch) — exactly what the native `fund_genesis` stamps
    /// before registering. A tier-0 airdrop declares 0. The wallet's pre-round
    /// value (0) would never reproduce a stake claim's k-signed state_hash.
    /// MUTATION: declare `0` (the old pre-round value) in the register ⇒ RED on
    /// tiers 2 and 3; drop the outcome field's value ⇒ RED.
    #[test]
    fn stake_claim_register_declares_the_produced_hibernation() {
        for tier in [0u8, 2, 3] {
            let mut c = cfg(3);
            c.stake_claim_tier = tier;
            c.nabla_tcp_addresses = vec!["nabla-0:7300".to_string()];
            let mut m = GenesisClaimMachine::new(c);
            drive_to_final_rename(&mut m);
            let want = m.tx.as_ref().unwrap().produced_hibernation_until();
            assert_eq!(want == 0, tier == 0, "tier {tier}: Core's rule — only a stake claim hibernates");
            let reg = match m.step(Some(IoResult::StorageRename(Ok(())))) {
                StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => {
                    match ciborium::from_reader::<axiom_core_logic::nabla_wire::WireMessage, _>(payload.as_slice())
                        .expect("typed register")
                    {
                        axiom_core_logic::nabla_wire::WireMessage::Register(r, _) => r,
                        other => panic!("expected Register, got {other:?}"),
                    }
                }
                other => panic!("tier {tier}: expected NablaTcp register, got {other:?}"),
            };
            assert_eq!(reg.declared_hibernation_until, want,
                "tier {tier}: the register must declare the PRODUCED hibernation");
            match m.step(Some(IoResult::NablaTcp(Err("refused".to_string())))) {
                StepResult::Done(o) => assert_eq!(o.produced_hibernation_until, want,
                    "tier {tier}: the outcome must carry it for commitGenesisFund"),
                other => panic!("tier {tier}: expected Done, got {other:?}"),
            }
        }
    }

    #[test]
    fn register_failure_is_not_fatal() {
        let mut c = cfg(3);
        c.nabla_tcp_addresses = vec!["nabla-0:7300".to_string()];
        let mut m = GenesisClaimMachine::new(c);
        drive_to_final_rename(&mut m);
        let _ = m.step(Some(IoResult::StorageRename(Ok(())))); // → NablaTcp
        // transport failure, no more Nablas → Done(registered=false), NOT Err
        // (the fund round already committed; the caller can retry register).
        match m.step(Some(IoResult::NablaTcp(Err("refused".to_string())))) {
            StepResult::Done(o) => assert!(!o.registered),
            other => panic!("expected Done(registered=false), got {other:?}"),
        }
    }

    #[test]
    fn validator_rejection_is_fatal() {
        let mut m = GenesisClaimMachine::new(cfg(3));
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        let _ = m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16]))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));

        let reject = {
            let pairs = vec![
                (Value::Text("rejection_code".into()), Value::Text("E_NOPE".into())),
                (Value::Text("error".into()), Value::Text("denied".into())),
            ];
            let mut buf = Vec::new();
            ciborium::into_writer(&Value::Map(pairs), &mut buf).unwrap();
            buf
        };
        match m.step(Some(IoResult::StorageRead(Ok(Some(reject))))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err on rejection, got {other:?}"),
        }
    }
}
