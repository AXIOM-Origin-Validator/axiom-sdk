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
    /// YP §26.17.6.5 B4 — the wallet's certificates for the chain's witnesses
    /// (`Wallet::certificates_for_current_chain`); presented at CL1 and in every
    /// witness request. Empty = the validator must resolve them from its store.
    pub fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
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
    /// YPX-021 §8.2 — the wallet's CACHED Nabla OODS reading (from the last
    /// register ack). `None` = no flag on the receipt (Phase 1). ⚠ KI#227: when
    /// it cannot clear the §23.15 TVL floor against `last_receipt_cbor`, a fresh
    /// entry REPLACES it with one fresh `OodsReadingRequest` answer
    /// (`Phase::AwaitOodsReading`) before any witness IO — the machine twin of
    /// native `send_imperative`'s TVL refresh.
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
    /// ForkSettlement §9m — the wallet's W7e `provenance_held` (the HELD
    /// receives a register ack reported). The inherited-scar sweep lets an
    /// UNVOUCHED origin proceed to the consent gate only when this names it;
    /// any other unvouched origin waits (`inherited_sweep::wait_unless_held`)
    /// — unless a node SIGNED it `Held` (§9p, `OriginAnswer::Held`: no wait).
    pub provenance_held: Option<Vec<[u8; 32]>>,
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
    /// ForkSettlement §4 (R3/R21, wave 5) — a FRESH send asking Nabla about
    /// each inherited origin (`QueryTxidRequest`, up to
    /// `inherited_sweep::NODES_PER_ORIGIN` addresses per origin) before any
    /// Clock/Random/CL1/witness IO.
    SweepQuery,
    /// §23.15 TVL (KI#227) — the cached OODS reading cannot clear the velocity
    /// floor; asked Nabla (`OodsReadingRequest`) for ONE fresh reading, before
    /// any Clock/Random/CL1/witness IO.
    AwaitOodsReading,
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

    // §23.15 TVL refresh (KI#227). `tvl_floor` = the lowest tick Core accepts;
    // `tvl_addr_idx` = the node being asked; `tvl_scar_retry` = which entry
    // continues after it; `tvl_fresh_cbor` = the fresh reading, handed to the
    // caller in `SendOutcome::oods_attestation_cbor` when the register ack
    // carries none (so the cache is primed like native).
    tvl_floor: u64,
    tvl_addr_idx: usize,
    tvl_scar_retry: bool,
    tvl_fresh_cbor: Option<Vec<u8>>,
    // KI#239 (residual): the fetch is for a reading Core REQUIRES (nothing was
    // cached and the prior witnesses carry VBCs) — "no node answered" is then
    // `NetworkTimeout` (Retry), not a velocity wait.
    tvl_required: bool,

    // FACT-confirm stage — splice nabla_confirmation onto the new send
    // link's tip so it is confirmed, not a false scar.
    fact_confirm_msg: Vec<u8>,
    confirm_idx: usize,
    confirm_tries: usize,

    // ForkSettlement wave 5 — the inherited-scar sweep (fresh entries only).
    inh_wanted: Vec<crate::inherited_sweep::WantedOrigin>,
    inh_sources: Vec<[u8; 32]>,
    inh_src_idx: usize,
    inh_answers: Vec<axiom_core_logic::types::NablaTxidAttestation>,
    /// The address each `inh_answers` entry came from (parallel vec).
    inh_answer_addrs: Vec<String>,
    /// The addresses asked for the CURRENT origin (in order).
    inh_asked: Vec<String>,
    /// F-4 — whether the current origin already spent its ONE spare query.
    inh_spare_asked: bool,
    /// F-4 — addresses that ALONE signed `Held` against a vouch in THIS sweep
    /// (`inherited_sweep::select_with_avoid`): asked last for later origins.
    inh_avoid: Vec<String>,
    inh_per_origin: Vec<crate::inherited_sweep::OriginAnswer>,
    /// TEST SEAM (plan A8): an SDK unit test cannot mint an NBC-anchored
    /// attestation, so tests may accept unsigned ones. Not constructible
    /// outside `cfg(test)`; production always runs Core's pre-verify.
    #[cfg(test)]
    test_accept_unverified: bool,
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
            tvl_floor: 0,
            tvl_addr_idx: 0,
            tvl_scar_retry: false,
            tvl_fresh_cbor: None,
            tvl_required: false,
            fact_confirm_msg: Vec::new(),
            confirm_idx: 0,
            confirm_tries: 0,
            inh_wanted: Vec::new(),
            inh_sources: Vec::new(),
            inh_src_idx: 0,
            inh_answers: Vec::new(),
            inh_answer_addrs: Vec::new(),
            inh_asked: Vec::new(),
            inh_spare_asked: false,
            inh_avoid: Vec::new(),
            inh_per_origin: Vec::new(),
            #[cfg(test)]
            test_accept_unverified: false,
        }
    }

    /// Core's pre-verify (`inherited_sweep::attestation_preverify`), or the
    /// `cfg(test)` seam.
    fn attestation_verified(&self, att: &axiom_core_logic::types::NablaTxidAttestation) -> bool {
        #[cfg(test)]
        if self.test_accept_unverified {
            return true;
        }
        crate::inherited_sweep::attestation_preverify(att)
    }

    /// The fresh-round IO start (Clock, then Random, then CL1) — after the
    /// §23.15 TVL gate.
    fn start_fresh_round(&mut self) -> StepResult<SendOutcome> {
        self.tvl_gate(false)
    }

    /// §23.15 TVL (KI#227) — before a fresh witness round (a fresh entry or a
    /// scar-consent re-initiation; never a resume, which carries the reading its
    /// collected sigs were made with): if the CACHED reading cannot clear Core's
    /// velocity floor against the last receipt (`send::tvl_reading_short`, Core's
    /// consts through `dev_or_real`), ask Nabla for ONE fresh reading. A cache
    /// that clears (the common path) costs no IO. The cache is refreshed only by
    /// a register ack, so a failed register left the previous send's own tick in
    /// it and every later round was `E_TX_VELOCITY_TOO_FAST` forever.
    ///
    /// ⚠ RULE 5: convenience — Core's `verify_tx_velocity` is the rule; this
    /// only stops the SDK carrying a reading it knows Core will refuse.
    ///
    /// KI#239 (residual) — the machine twin of native `ensure_required_reading`:
    /// with NO cached reading, when Core judges this round on an attested tick
    /// (`send::round_needs_attested_tick` — the prior witnesses carry VBCs; Core's
    /// own `verify_vbc_expiry`, asked) the round would be refused at hop 1
    /// (`E_VBC_NO_ATTESTED_TICK`), so ask Nabla for ONE reading here too. It must
    /// still clear the §23.15 floor (else `TxVelocityWait`); no node answering is
    /// `NetworkTimeout` (Retry). A cached reading is never replaced by this step.
    fn tvl_gate(&mut self, scar_retry: bool) -> StepResult<SendOutcome> {
        let prev: Option<Receipt> = self.cfg.last_receipt_cbor.as_deref()
            .filter(|b| !b.is_empty())
            .and_then(|b| ciborium::from_reader(b).ok()); // undecodable ⇒ build_and_start_round fails loudly
        let required = self.cfg.oods_attestation.is_none()
            && crate::send::round_needs_attested_tick(
                &self.cfg.sender_address, &self.cfg.receiver_wallet_id,
                prev.as_slice());
        let floor = if required {
            prev.as_ref().and_then(crate::send::tvl_floor_tick).unwrap_or(0)
        } else {
            match crate::send::tvl_reading_short(prev.as_ref(), self.cfg.oods_attestation.as_ref()) {
                None => return self.after_tvl(scar_retry),
                Some(f) => f,
            }
        };
        self.tvl_required = required;
        self.tvl_floor = floor;
        if self.cfg.nabla_tcp_addresses.is_empty() {
            self.phase = Phase::Done;
            return StepResult::Err(self.no_reading_error());
        }
        self.tvl_addr_idx = 0;
        self.tvl_scar_retry = scar_retry;
        self.yield_oods_reading()
    }

    /// No Nabla node answered the OODS fetch: a REQUIRED reading (KI#239) ⇒
    /// `NetworkTimeout` (Retry); a TVL refresh ⇒ the velocity wait (KI#227).
    fn no_reading_error(&self) -> crate::errors::SdkError {
        if self.tvl_required {
            crate::send::required_reading_unavailable_error()
        } else {
            crate::send::tvl_wait_error(self.tvl_floor, None)
        }
    }

    fn yield_oods_reading(&mut self) -> StepResult<SendOutcome> {
        let payload = match crate::machines::redeem::build_oods_reading_request() {
            Ok(p) => p,
            Err(e) => return StepResult::Err(e),
        };
        self.phase = Phase::AwaitOodsReading;
        StepResult::Yield(IoRequest::NablaTcp {
            address: self.cfg.nabla_tcp_addresses[self.tvl_addr_idx].clone(),
            payload,
        })
    }

    /// Continue the entry the TVL gate interrupted.
    fn after_tvl(&mut self, scar_retry: bool) -> StepResult<SendOutcome> {
        if scar_retry {
            return self.build_and_start_round();
        }
        self.phase = Phase::AwaitEpoch;
        StepResult::Yield(IoRequest::Now)
    }

    /// ForkSettlement §4 (R3, Q4 — wave 5): before a FRESH send spends any IO,
    /// ask Nabla about every inherited origin the chain still waits on
    /// (`inherited_sweep::wanted_origins` — Core's `inherited_unresolved_txids`).
    /// SETTLED answers are spliced into `cfg.fact_chain_cbor`, so CL1 and every
    /// witness request carry the cleared chain (Lambda's consent gate reads the
    /// request's `sender_fact_chain`) and the finalizer's chain — which
    /// `commitSend` persists — includes them. A still-SETTLING origin ends the
    /// machine with `ScarSettling` (RetryAfter N) and NO witness IO. The browser
    /// runs the SAME module as the native path (RULE 1); it lives in the machine,
    /// not the page, because the webclient is a messenger and a JS-side step is
    /// skippable by any page (design §4: R3 applies to every client). No
    /// inherited origin (or no Nabla configured) ⇒ zero Nabla IO.
    fn begin_inherited_sweep(&mut self) -> StepResult<SendOutcome> {
        let wanted = match self.cfg.fact_chain_cbor.as_deref() {
            Some(fc) if !fc.is_empty() => match crate::inherited_sweep::wanted_origins_from_cbor(fc) {
                Ok(w) => w,
                Err(e) => return StepResult::Err(e),
            },
            _ => Vec::new(),
        };
        if wanted.is_empty() || self.cfg.nabla_tcp_addresses.is_empty() {
            return self.start_fresh_round();
        }
        // Plan A10: cap the distinct origins one send asks about; the rest read
        // as not-asked (no Settling verdict ⇒ they cannot make the send wait).
        self.inh_sources = crate::inherited_sweep::distinct_sources(&wanted)
            .into_iter()
            .take(crate::inherited_sweep::MAX_ORIGINS_PER_SEND)
            .collect();
        self.inh_wanted = wanted;
        self.inh_src_idx = 0;
        self.reset_inherited_origin();
        self.inh_avoid.clear();
        self.inh_per_origin.clear();
        self.yield_inherited_query()
    }

    fn reset_inherited_origin(&mut self) {
        self.inh_answers.clear();
        self.inh_answer_addrs.clear();
        self.inh_asked.clear();
        self.inh_spare_asked = false;
    }

    /// The next address to ask for the current origin: the configured order,
    /// F-4-avoided addresses LAST (a preference, never a ban — the native
    /// picker's rule), skipping any already asked. `None` = none left.
    fn next_inherited_address(&self) -> Option<String> {
        let addrs = &self.cfg.nabla_tcp_addresses;
        addrs.iter().filter(|a| !self.inh_avoid.contains(a))
            .chain(addrs.iter().filter(|a| self.inh_avoid.contains(a)))
            .find(|a| !self.inh_asked.contains(a))
            .cloned()
    }

    /// F-4 (a) — the nodes [`select_with_avoid`](crate::inherited_sweep::select_with_avoid)
    /// sets aside for the current origin (union over the links that inherit it).
    fn inherited_origin_avoid(&self) -> Vec<String> {
        use crate::inherited_sweep::{classify_verified, select_with_avoid, OriginAnswer};
        let source = self.inh_sources[self.inh_src_idx];
        let mut out: Vec<String> = Vec::new();
        for w in self.inh_wanted.iter().filter(|w| w.source_txid == source) {
            let sel = select_with_avoid(self.inh_answers.iter().map(|a| {
                if self.attestation_verified(a) { classify_verified(a, &source, w.is_dev_class) }
                else { OriginAnswer::Unvouched }
            }));
            for i in sel.avoid {
                if !out.contains(&self.inh_answer_addrs[i]) {
                    out.push(self.inh_answer_addrs[i].clone());
                }
            }
        }
        out
    }

    fn yield_inherited_query(&mut self) -> StepResult<SendOutcome> {
        let req = match crate::machines::redeem::build_query_txid_request(self.inh_sources[self.inh_src_idx]) {
            Ok(r) => r,
            Err(e) => return StepResult::Err(e),
        };
        let Some(address) = self.next_inherited_address() else {
            return StepResult::Err(SdkError::fatal(ErrorCode::InternalError,
                String::from("inherited sweep: no Nabla address left to ask")));
        };
        self.inh_asked.push(address.clone());
        self.phase = Phase::SweepQuery;
        StepResult::Yield(IoRequest::NablaTcp { address, payload: req })
    }

    /// One origin's answers are in: R21-select per wanted link (settled only
    /// when ≥ 2 answers all agree, §9k), splice the SETTLED ones, record the
    /// verdicts.
    fn close_inherited_origin(&mut self) -> Result<(), SdkError> {
        use crate::inherited_sweep::{classify_verified, select, splice_inherited_resolution, OriginAnswer};
        let source = self.inh_sources[self.inh_src_idx];
        let wanted: Vec<_> = self.inh_wanted.iter().filter(|w| w.source_txid == source).cloned().collect();
        for w in wanted {
            // §9m — unvouched + young + not KNOWN held ⇒ wait (`wait_unless_held`);
            // §9p — a node's SIGNED Held (`OriginAnswer::Held`) never waits.
            let now = crate::inherited_sweep::latest_verified_nabla_tick(
                self.inh_answers.iter(), |a| self.attestation_verified(a));
            let best = crate::inherited_sweep::wait_unless_held(select(self.inh_answers.iter().map(|a| {
                if self.attestation_verified(a) { classify_verified(a, &source, w.is_dev_class) }
                else { OriginAnswer::Unvouched }
            })), &w, self.cfg.provenance_held.as_deref(), now);
            let answer = match best {
                OriginAnswer::Settled(att) => {
                    let spliced = self.cfg.fact_chain_cbor.as_deref()
                        .map(|fc| splice_inherited_resolution(fc, &w.link_txid, &source, &att));
                    match spliced {
                        Some(Ok(out)) => {
                            self.cfg.fact_chain_cbor = Some(out);
                            OriginAnswer::Settled(att)
                        }
                        // Left scarred: the consent gate is the protocol's answer.
                        _ => OriginAnswer::Unvouched,
                    }
                }
                other => other,
            };
            self.inh_per_origin.push(answer);
        }
        Ok(())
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
            0, // a send is never a subsidy claim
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

    /// The sender's DECLARED pre-send state — the ONE value both the witness
    /// request's `claimed_*` fields and the CL1 self-check's `current_state`
    /// read (KI#242, 2026-10-02).
    ///
    /// ⚠ The CL1 state used to be a separate `json!` map (`build_send_state_json`)
    /// that OMITTED `emission_claimed_epoch` (and the two deadlines); Core's
    /// `#[serde(default)]` filled them with 0. The witness request declared the
    /// wallet's REAL epoch, so a browser wallet that had ever claimed emission
    /// (§4.2a — it carries the epoch forever) ran CL1 on a state whose §15 hash
    /// matched no receipt → StateNotAnchored → empty proof → every send refused
    /// locally. Found by typing the state, not by a failure report.
    ///
    /// `hibernation_until` / `wall_clock_lock` are 0 BY SCOPE: this machine
    /// serves normal (non-hibernating, unstaked) sends — the HAL completion runs
    /// via the imperative heal path. It is FAIL-CLOSED, not fail-open: a staked
    /// or hibernating wallet's send is refused by the §15 anchor (the hash binds
    /// the real values), never accepted with a shed lock. Serving one from the
    /// browser means giving `SendConfig` both deadlines here, not elsewhere.
    fn declared_pre_state(&self) -> axiom_core_logic::types::WalletState {
        axiom_core_logic::types::WalletState {
            public_key: self.cfg.public_key.clone(),
            balance: self.cfg.current_balance,
            wallet_seq: self.cfg.current_wallet_seq,
            state_id: self.cfg.current_state_id,
            auth_hash: None,
            wallet_id: None,
            group_members: None,
            hibernation_until: 0,
            wall_clock_lock: 0,
            // §4.2a — the sixth §15 field: carried from the wallet, never 0 by
            // assumption (a wallet that has claimed once carries its epoch forever).
            emission_claimed_epoch: self.cfg.declared_emission_claimed_epoch,
            stake_floor_until: self.cfg.declared_stake_floor_until, // §6b.13
            wallet_format: self.cfg.declared_wallet_format, // §6b.13
        }
    }

    fn deliver_current_hop(&self) -> StepResult<SendOutcome> {
        let tx = match &self.tx {
            Some(t) => t.clone(),
            None => return Self::fatal("send: deliver before TX built"),
        };
        // The state this round DECLARES — the ONE value the CL1 self-check runs
        // on too (`declared_pre_state`, KI#242), so the two cannot disagree.
        let declared = self.declared_pre_state();
        let mut req = crate::ump::build_witness_request(
            tx,
            self.accumulated_sigs.clone(),
            self.prev_receipts.clone(),
            declared.balance,
            declared.hibernation_until,
            declared.wall_clock_lock,
            declared.emission_claimed_epoch,
            declared.stake_floor_until, // §6b.13
            declared.wallet_format, // §6b.13
            self.cfg.offered_fee,
            Vec::new(),
            self.sender_fact_chain.clone(),
            self.cl1_proof.clone(),
            None,
            None,
            self.cfg.oods_attestation.clone(),
            None, // recall_attestation — a normal send is never a recall (YPX-022),
            None, // fob_claim_attestation — not a fee claim
            None, // claimant_vbc — not a subsidy claim (§5.2.2b)
            None, // vbc_request — a send is not a certificate request,
            self.cfg.fact_certificates.clone(),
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
        // ForkSettlement wave 2a — the send tx's leg.
        let leg = match self.tx.as_ref().map(axiom_core_logic::nabla_wire::LegPreimage::send_of) {
            Some(Ok(l)) => l,
            _ => return Self::fatal("send: no register leg (tx missing or client_pk not 32 bytes)"),
        };
        self.register_msg = match build_register_message(
            &self.cfg.public_key,
            &self.cfg.sender_address,
            &self.txid,
            &self.receipt_cbor,
            &leg,
            self.cfg.amount,
            &self.cfg.current_state_id,
            &self.produced_state_id,
            &self.accumulated_sigs,
            false, // normal send
            false, // not HAL re-anchor
            false, // not RECALL,
                        None, // Machine path (WASM) — burn sends use the imperative path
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
                let idxs = match crate::send::select_validators(
                    &available,
                    None,
                    false,
                    self.cfg.k,
                    &prev_ids,
                    &self.cfg.blacklist,
                    &[], // reachability ordering: none in the WASM machines (CarrierBoundary §4.6 is client-side)
                    &seed,
                ) {
                    Ok(i) => i,
                    Err(sf) => return Self::fatal(alloc::format!(
                        "send: S-ABR overlap shortfall — {} of {} previous witnesses reachable (KI#101)",
                        sf.reachable, sf.required)),
                };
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

                self.tx = Some(tx.clone());
                self.phase = Phase::AwaitCl1;
                StepResult::Yield(IoRequest::RunCl1 {
                    transaction: alloc::boxed::Box::new(tx),
                    current_state: Some(self.declared_pre_state()),
                    prev_receipts_cbor: self.cfg.last_receipt_cbor.clone(),
                    fact_chain_cbor: self.cfg.fact_chain_cbor.clone(),
                    fact_certificates: self.cfg.fact_certificates.clone(),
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
        self.phase = Phase::AwaitCl1;
        StepResult::Yield(IoRequest::RunCl1 {
            transaction: alloc::boxed::Box::new(tx),
            current_state: Some(self.declared_pre_state()),
            prev_receipts_cbor: self.cfg.last_receipt_cbor.clone(),
            fact_chain_cbor: self.cfg.fact_chain_cbor.clone(),
            fact_certificates: self.cfg.fact_certificates.clone(),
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
            // The register ack's reading wins; else the TVL-fresh one (KI#227),
            // so the caller's stash primes the cache like native does.
            oods_attestation_cbor: core::mem::take(&mut self.ack_oods_cbor)
                .or_else(|| core::mem::take(&mut self.tvl_fresh_cbor)),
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
                    // §23.15 TVL (KI#227): a re-initiation is a NEW witness round,
                    // so it carries a reading that can clear the floor.
                    return self.tvl_gate(true);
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
                // FRESH entry (not scar-retry, not resume — both returned above:
                // a resume may already have COMMITTED, KI#112; a scar-retry
                // already holds the receiver's consent) → the settle sweep.
                self.begin_inherited_sweep()
            }

            Phase::SweepQuery => {
                // A node that fails or answers garbage is simply one fewer
                // answer (fail-closed toward Unvouched, never toward Settled).
                if let Some(IoResult::NablaTcp(Ok(resp))) = input {
                    if let Some(att) = crate::machines::redeem::parse_query_txid_attestation(&resp) {
                        self.inh_answers.push(att);
                        self.inh_answer_addrs.push(self.inh_asked.last().cloned().unwrap_or_default());
                    }
                }
                let per_origin = core::cmp::min(
                    crate::inherited_sweep::NODES_PER_ORIGIN, self.cfg.nabla_tcp_addresses.len());
                // R21 (§9k): collect EVERY answer asked — settled needs ≥ 2
                // answers that all agree (~~stop at the first settled~~).
                if self.inh_asked.len() < per_origin {
                    return self.yield_inherited_query();
                }
                // F-4 (a) — a lone Held contradicted by a vouch: its node is
                // avoided for the rest of this sweep and, when an unasked
                // address exists, its answer is REPLACED by ONE spare node's
                // ("re-ask others"; the native path does it next round via the
                // picker). No spare ⇒ keep every answer: `select` already set the
                // Held aside (a wait, never a clear).
                if !self.inh_spare_asked {
                    let avoid = self.inherited_origin_avoid();
                    if !avoid.is_empty() {
                        for a in &avoid {
                            if !self.inh_avoid.contains(a) {
                                self.inh_avoid.push(a.clone());
                            }
                        }
                        if self.next_inherited_address().is_some_and(|a| !self.inh_avoid.contains(&a)) {
                            self.inh_spare_asked = true;
                            let keep: Vec<bool> = self.inh_answer_addrs.iter().map(|a| !avoid.contains(a)).collect();
                            let mut k = keep.iter();
                            self.inh_answers.retain(|_| *k.next().unwrap_or(&true));
                            self.inh_answer_addrs.retain(|a| !avoid.contains(a));
                            return self.yield_inherited_query();
                        }
                    }
                }
                if let Err(e) = self.close_inherited_origin() {
                    return StepResult::Err(e);
                }
                self.inh_src_idx += 1;
                self.reset_inherited_origin();
                if self.inh_src_idx < self.inh_sources.len() {
                    return self.yield_inherited_query();
                }
                // §9m — a burn (receiver `BURN_ADDRESS`) never waits.
                let is_burn = self.cfg.receiver_wallet_id == axiom_core_logic::types::BURN_ADDRESS;
                match crate::inherited_sweep::decide(&self.inh_per_origin, is_burn) {
                    crate::inherited_sweep::SweepDecision::Proceed => self.start_fresh_round(),
                    crate::inherited_sweep::SweepDecision::Settling { retry_after_secs, pending } => {
                        self.phase = Phase::Done;
                        StepResult::Err(crate::inherited_sweep::scar_settling_error(retry_after_secs, pending))
                    }
                }
            }

            Phase::AwaitOodsReading => {
                // A node that fails or answers without a reading is one fewer
                // answer — ask the next. The FIRST reading decides: it clears
                // the floor (carry it) or it does not (refuse with the wait —
                // asking more nodes would not move the network's clock). ONE
                // pass over the addresses, never a loop.
                let att = match input {
                    Some(IoResult::NablaTcp(Ok(resp))) => crate::machines::redeem::parse_oods_reading_attestation(&resp),
                    _ => None,
                };
                match att {
                    Some(a) if a.tick >= self.tvl_floor => {
                        let mut buf = Vec::new();
                        if ciborium::into_writer(&a, &mut buf).is_ok() {
                            self.tvl_fresh_cbor = Some(buf);
                        }
                        self.cfg.oods_attestation = Some(a);
                        let scar_retry = self.tvl_scar_retry;
                        self.after_tvl(scar_retry)
                    }
                    Some(a) => {
                        self.phase = Phase::Done;
                        StepResult::Err(crate::send::tvl_wait_error(self.tvl_floor, Some(a.tick)))
                    }
                    None => {
                        self.tvl_addr_idx += 1;
                        if self.tvl_addr_idx < self.cfg.nabla_tcp_addresses.len() {
                            return self.yield_oods_reading();
                        }
                        self.phase = Phase::Done;
                        StepResult::Err(self.no_reading_error())
                    }
                }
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
            fact_certificates: Vec::new(),
            declared_balance: 0,
            declared_hibernation_until: 0,
            declared_wall_clock_lock: 0,
            declared_emission_claimed_epoch: 0,
            declared_stake_floor_until: 0,
            declared_wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            oods_attestation: None,
            private_key: sk.to_bytes().to_vec(),
            public_key: pk.to_vec(),
            // KI#150: a real Standard-tier id — the register derives its class from it.
            sender_address: axiom_core_logic::wallet_id::generate_wallet_id("alice@axiom.internal", "42", &pk).unwrap(),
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
            provenance_held: None,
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

    /// KI#242 — the CL1 self-check runs on EXACTLY the state the witness
    /// request declares: the typed `current_state` and the request's
    /// `claimed_*` fields come from one builder (`declared_pre_state`).
    ///
    /// The bug this pins (found by typing the state, 2026-10-02): the CL1 JSON
    /// map omitted `emission_claimed_epoch` (serde default 0) while the request
    /// declared the wallet's real epoch, so a browser wallet that had ever
    /// claimed emission ran CL1 on a §15 state no receipt binds. MUTATION: set
    /// `emission_claimed_epoch: 0` in `declared_pre_state`'s CL1 use (i.e. the
    /// old map) ⇒ RED on the epoch assertion.
    #[test]
    fn ki242_cl1_runs_on_the_state_the_witness_request_declares() {
        let mut c = cfg_k1();
        c.declared_emission_claimed_epoch = 7;
        c.declared_stake_floor_until = 1_234;
        let mut m = SendMachine::new(c.clone());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::Now(99)));
        let st = match m.step(Some(IoResult::Random(vec![1u8; 8]))) {
            StepResult::Yield(IoRequest::RunCl1 { transaction, current_state, .. }) => {
                assert_eq!(transaction.kind, TxKind::Normal);
                assert_eq!(transaction.amount, 500);
                current_state.expect("CL1 must run on the declared pre-send state")
            }
            other => panic!("expected RunCl1, got {other:?}"),
        };
        assert_eq!(st.public_key, c.public_key);
        assert_eq!((st.balance, st.wallet_seq, st.state_id), (1_000, 3, [9u8; 32]));
        assert_eq!(st.emission_claimed_epoch, 7, "the sixth §15 field must reach CL1");
        assert_eq!(st.stake_floor_until, 1_234);
        let req: WitnessRequest = match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let inner = match UmpEnvelope::from_cbor(&payload).unwrap() {
                    UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                ciborium::from_reader(inner.as_slice()).unwrap()
            }
            other => panic!("expected DeliverToValidator, got {other:?}"),
        };
        assert_eq!(
            (req.claimed_balance_for_sabr, req.claimed_hibernation_until, req.claimed_wall_clock_lock,
             req.claimed_emission_claimed_epoch, req.claimed_stake_floor_until, req.claimed_wallet_format),
            (st.balance, st.hibernation_until, st.wall_clock_lock,
             st.emission_claimed_epoch, st.stake_floor_until, st.wallet_format),
            "CL1 and the witness round must declare one state",
        );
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

    // ── ForkSettlement wave 5: the inherited-scar settle sweep (tests 14–16) ──

    fn origin(amount: u64) -> (axiom_core_logic::types::WitnessPreimage, u64, [u8; 32]) {
        let p = axiom_core_logic::types::WitnessPreimage {
            consumed_state_id: [0x31; 32], client_pk: [0xA1; 32], wallet_seq: 7,
            receiver_wallet_id: "receiver@test.com#42".into(), amount, nonce: 99,
        };
        let t = p.txid(500);
        (p, 500, t)
    }

    fn origin_att(t: [u8; 32], p: &axiom_core_logic::types::WitnessPreimage, e: u64, reg: u64, tick: u64)
        -> axiom_core_logic::types::NablaTxidAttestation
    {
        axiom_core_logic::types::NablaTxidAttestation {
            txid: t, status: "NOT_REDEEMED".into(), nabla_tick: tick,
            origin: Some(axiom_core_logic::types::OriginRecord {
                preimage: p.clone(), epoch: e, kind: axiom_core_logic::types::LegKind::Send }),
            sender_registered_at_tick: reg,
            // R53 (W7a): the vouching node was OODS-healthy — a genuine vouch.
            oods_size: 10, oods_healthy: true,
            // §9p: a vouching node signs Vouched with its origin.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            ..Default::default()
        }
    }

    /// cfg_k1 whose FACT chain has ONE link inheriting `t` (real class), plus
    /// two Nabla addresses.
    fn cfg_inheriting(t: [u8; 32]) -> SendConfig {
        let link = axiom_core_logic::types::FactLink {
            tx_id: [7; 32], previous_state_id: [0; 32], new_state_id: [9; 32], amount: 100, required_k: 3,
            tick: 0, witnesses: Vec::new(), nabla_confirmation: None, burn_proof: None,
            burn_target_tx_id: None, sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None, inherited_scar_txids: vec![t],
            inherited_scar_resolutions: Vec::new(), receiver_witness: None,
        };
        let mut fc = Vec::new();
        ciborium::into_writer(&FactChain { checkpoint: None, links: vec![link] }, &mut fc).unwrap();
        let mut c = cfg_k1();
        c.fact_chain_cbor = Some(fc);
        c.nabla_tcp_addresses = vec!["n0:7300".into(), "n1:7300".into()];
        c
    }

    fn machine(cfg: SendConfig) -> SendMachine {
        let mut m = SendMachine::new(cfg);
        m.test_accept_unverified = true; // plan A8 seam — unsigned fixtures
        m
    }

    /// Test 14 — a registered-but-unsettled origin ends a FRESH send with
    /// `ScarSettling` (RetryAfter = min remaining over the nodes) before ANY
    /// Clock / CL1 / witness IO. Mutation: skip the sweep phase (Start →
    /// `start_fresh_round`) → first yield is `Now` → red.
    #[test]
    fn send_machine_returns_scar_settling_before_any_witness_request() {
        let (p, e, t) = origin(5);
        let mut m = machine(cfg_inheriting(t));
        let mut yields = Vec::new();
        let mut step = m.step(None);
        let answers = [origin_att(t, &p, e, 1_000, 1_100), origin_att(t, &p, e, 1_000, 1_170)];
        let mut i = 0;
        loop {
            match step {
                StepResult::Yield(IoRequest::NablaTcp { address, payload }) => {
                    match ciborium::from_reader::<axiom_core_logic::nabla_wire::WireMessage, _>(payload.as_slice()).unwrap() {
                        axiom_core_logic::nabla_wire::WireMessage::QueryTxidRequest(q) => assert_eq!(q.txid, t),
                        other => panic!("the first IO must be the origin query, got {other:?}"),
                    }
                    yields.push(address);
                    step = m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&answers[i])))));
                    i += 1;
                }
                StepResult::Err(e) => {
                    assert_eq!(e.code, ErrorCode::ScarSettling);
                    assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(30), "min remaining (200 − 170)");
                    break;
                }
                other => panic!("no witness / clock IO may happen before the verdict, got {other:?}"),
            }
        }
        assert_eq!(yields, vec!["n0:7300".to_string(), "n1:7300".to_string()], "asks each node (R21)");
    }

    /// §9m (bounded) — the WASM path: an origin NO node vouches ends a FRESH
    /// send with `ScarSettling` (one tick) before any witness IO while the
    /// inheriting link is younger than 2 × settle floor and not KNOWN held;
    /// past the bound, KNOWN held, or a BURN, the round starts (first IO `Now`).
    /// MUTATIONS (run 2026-09-29): `close_inherited_origin` passes no
    /// Nabla-signed now ⇒ red at "within the bound"; drop the bound ⇒ red at
    /// "past the bound"; `decide` ignores `is_burn` ⇒ red at "burn".
    /// ForkSettlement §9p (2026-09-30): a node that SIGNS `Held` ends the wait at
    /// once even when the wallet's Held list does not name the origin (the
    /// TRANSITIVE origin a laundering receiver inherits — KI#221 residual 1).
    /// MUTATION (run 2026-09-30): `classify_verified` ignores `origin_status`
    /// ⇒ red at "signed Held".
    #[test]
    fn send_machine_waits_on_unvouched_origin_within_bound_unless_held_or_burn() {
        use axiom_core_logic::types::OriginVouchStatus as S;
        let (p, e, t) = origin(5);
        let committed = 1_000u64;
        let bound = 2 * axiom_core_logic::fact::settle_floor_secs(false);
        let run_signed = |tick: u64, held: Option<Vec<[u8; 32]>>, burn: bool, status: S| {
            let mut unvouched = origin_att(t, &p, e, 1_000, tick);
            unvouched.origin = None;
            unvouched.sender_registered_at_tick = 0;
            unvouched.origin_status = status;
            let mut c = cfg_inheriting(t);
            let mut chain: FactChain = ciborium::from_reader(c.fact_chain_cbor.as_deref().unwrap()).unwrap();
            chain.links[0].nabla_confirmation = Some(axiom_core_logic::types::NablaConfirmation {
                committed_at_tick: committed, ..Default::default()
            });
            let mut fc = Vec::new();
            ciborium::into_writer(&chain, &mut fc).unwrap();
            c.fact_chain_cbor = Some(fc);
            c.provenance_held = held;
            if burn {
                c.receiver_wallet_id = axiom_core_logic::types::BURN_ADDRESS.to_string();
            }
            let mut m = machine(c);
            let mut step = m.step(None);
            loop {
                match step {
                    StepResult::Yield(IoRequest::NablaTcp { .. }) => {
                        step = m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&unvouched)))));
                    }
                    other => return other,
                }
            }
        };
        let run = |tick: u64, held: Option<Vec<[u8; 32]>>, burn: bool| run_signed(tick, held, burn, S::Unknown);
        match run(committed + bound - 1, None, false) {
            StepResult::Err(e) => {
                assert_eq!(e.code, ErrorCode::ScarSettling, "within the bound: wait, never the consent gate");
                assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(crate::inherited_sweep::UNVOUCHED_RETRY_SECS));
            }
            other => panic!("within the bound: expected ScarSettling, got {other:?}"),
        }
        assert!(matches!(run(committed + bound, None, false), StepResult::Yield(IoRequest::Now)),
            "past the bound: an ordinary scar — the round starts (consent path)");
        assert!(matches!(run(committed + bound - 1, Some(vec![t]), false), StepResult::Yield(IoRequest::Now)),
            "KNOWN held: the round starts (consent path)");
        assert!(matches!(run(committed + bound - 1, None, true), StepResult::Yield(IoRequest::Now)),
            "burn: never waits");
        assert!(matches!(run_signed(committed + bound - 1, None, false, S::Held), StepResult::Yield(IoRequest::Now)),
            "signed Held (§9p), no Held list: no wait — the round starts (consent path)");
    }

    /// F-4 (Fable review 2026-10-01) — the WASM twin of the native gate: ONE
    /// node signing `Held` against two settled answers is set aside. With a
    /// spare address the machine asks it ONCE in place of the liar ("re-ask
    /// others") and — all three remaining answers settled — splices and starts
    /// the round; with no spare it WAITS (`ScarSettling`, one tick), never the
    /// consent/burn prompt. MUTATIONS (run 2026-10-01): restore "any Held ⇒
    /// Held" in `select_with_avoid`, or empty its `avoid` ⇒ red at "asks the
    /// spare" (no spare asked, the Held wins); skip the spare-query block ⇒ red
    /// at "asks the spare".
    #[test]
    fn send_machine_sets_aside_a_lone_contradicted_held_and_asks_a_spare_f4() {
        use axiom_core_logic::types::OriginVouchStatus as S;
        let (p, e, t) = origin(5);
        let mut liar = origin_att(t, &p, e, 0, 1_250);
        liar.origin = None;
        liar.origin_status = S::Held;
        let settled = origin_att(t, &p, e, 1_000, 1_250);
        let run = |addrs: Vec<&str>| {
            let mut c = cfg_inheriting(t);
            c.nabla_tcp_addresses = addrs.iter().map(|a| a.to_string()).collect();
            let mut m = machine(c);
            let mut asked = Vec::new();
            let mut step = m.step(None);
            loop {
                match step {
                    StepResult::Yield(IoRequest::NablaTcp { address, .. }) => {
                        let a = if address == "liar:1" { &liar } else { &settled };
                        asked.push(address);
                        step = m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(a)))));
                    }
                    other => return (other, asked),
                }
            }
        };
        let (out, asked) = run(vec!["liar:1", "n1:1", "n2:2", "n3:3"]);
        assert_eq!(asked, vec!["liar:1", "n1:1", "n2:2", "n3:3"], "asks the spare in place of the lone Held");
        assert!(matches!(out, StepResult::Yield(IoRequest::Now)),
            "three agreeing settled answers after the replacement ⇒ spliced, the round starts; got {out:?}");
        match run(vec!["liar:1", "n1:1", "n2:2"]) {
            (StepResult::Err(e), _) => {
                assert_eq!(e.code, ErrorCode::ScarSettling, "no spare: wait, never the consent/burn prompt");
                assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(crate::inherited_sweep::UNAGREED_RETRY_SECS));
            }
            (other, _) => panic!("no spare: expected ScarSettling, got {other:?}"),
        }
    }

    /// Test 15 — a SETTLED answer is spliced into the chain the round CARRIES:
    /// the first witness request's `sender_fact_chain` holds the resolution.
    /// Mutation: splice into a local copy only (not `cfg.fact_chain_cbor`) → red.
    #[test]
    fn send_machine_splices_settled_origin_into_request_chain() {
        let (p, e, t) = origin(5);
        let mut m = machine(cfg_inheriting(t));
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::NablaTcp { .. })));
        // R21 (§9k): node 0 SETTLED is not enough — the machine asks node 1
        // too (no early stop); both settled → agreed → clock IO.
        let settled = origin_att(t, &p, e, 1_000, 1_250);
        assert!(matches!(
            m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&settled))))),
            StepResult::Yield(IoRequest::NablaTcp { .. })
        ), "one settled answer is not a verdict — ask the next node");
        let settled2 = origin_att(t, &p, e, 1_000, 1_260);
        assert!(matches!(
            m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&settled2))))),
            StepResult::Yield(IoRequest::Now)
        ));
        let _ = m.step(Some(IoResult::Now(99)));
        match m.step(Some(IoResult::Random(vec![1u8; 8]))) {
            StepResult::Yield(IoRequest::RunCl1 { fact_chain_cbor, .. }) => {
                let c: FactChain = ciborium::from_reader(fact_chain_cbor.unwrap().as_slice()).unwrap();
                assert_eq!(c.links[0].inherited_unresolved(), 0, "CL1 sees the cleared chain");
            }
            other => panic!("expected RunCl1, got {other:?}"),
        }
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let inner = match UmpEnvelope::from_cbor(&payload).unwrap() {
                    UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                let chain = req.sender_fact_chain.expect("chain carried");
                assert_eq!(chain.links[0].inherited_scar_resolutions.len(), 1);
                assert_eq!(chain.links[0].inherited_unresolved(), 0,
                    "the witness request carries the SETTLED resolution — no consent gate");
            }
            other => panic!("expected DeliverToValidator, got {other:?}"),
        }
    }

    /// Test 16 — resume and scar-retry entries never run the settle refusal
    /// (a resume may already have COMMITTED, KI#112; a scar-retry holds
    /// consent). Mutation: run the sweep on the scar-retry entry → red.
    #[test]
    fn send_machine_scar_retry_and_resume_skip_the_settle_refusal() {
        let (_, _, t) = origin(5);
        let mut c = cfg_inheriting(t);
        c.scar_retry = Some(ScarRetry { nonce: 1, epoch: 2, passcode: 3, pinned_validator: [0u8; 32] });
        let mut m = machine(c);
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::RunCl1 { .. })),
            "scar-retry goes straight to CL1 — no Nabla query");
        let data = drive_k2_to_timeout_persist();
        let round: PendingRound = ciborium::from_reader(data.as_slice()).unwrap();
        let mut c = cfg_inheriting(t);
        c.k = 2;
        c.validators = cfg_k2().validators;
        c.resume = Some(round);
        let mut m = machine(c);
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::StorageList { .. })),
            "resume goes straight to its inbox sweep — no Nabla query");
        // And a chain with NO inherited txid yields no Nabla IO at all.
        let mut c = cfg_k1();
        c.nabla_tcp_addresses = vec!["n0:7300".into()];
        assert!(matches!(machine(c).step(None), StepResult::Yield(IoRequest::Now)));
    }

    // ── §23.15 TVL refresh (KI#227) — the WASM twin of native `tvl_oods_gate` ──

    const PREV_TICK: u64 = 1_700_000_000;

    fn oods_reading(tick: u64) -> axiom_core_logic::types::NablaOodsAttestation {
        axiom_core_logic::types::NablaOodsAttestation {
            oods_size: 10, tick, baseline_size: 10, baseline_tick: 1,
            nabla_node_pk: [3u8; 32], nabla_signature: vec![0u8; 64],
            nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
        }
    }
    fn oods_resp(tick: u64) -> Vec<u8> {
        let resp = axiom_core_logic::wire_client::OodsReadingResponse { attestation: Some(oods_reading(tick)) };
        let mut body = Vec::new();
        ciborium::into_writer(&resp, &mut body).unwrap();
        let v: ciborium::Value = ciborium::from_reader(body.as_slice()).unwrap();
        let mut out = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(vec![(ciborium::Value::Text("OodsReadingResponse".into()), v)]), &mut out).unwrap();
        out
    }
    /// Core's own real-class floor over PREV_TICK.
    fn real_floor() -> u64 {
        PREV_TICK + axiom_core_logic::validation::TX_VELOCITY_MIN_TICKS.to_secs()
    }
    /// A send whose last receipt carries `oods_flag.tick = PREV_TICK` (real class)
    /// and whose CACHED reading is at `cached_tick`.
    fn cfg_tvl(cached_tick: u64) -> SendConfig {
        let mut r: Receipt = ciborium::from_reader(crate::machines::test_receipt_cbor().as_slice()).unwrap();
        r.oods_flag = Some(axiom_core_logic::types::OodsFlag { tick: PREV_TICK, oods_size: 10, healthy: true });
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        let mut c = cfg_k1();
        c.last_receipt_cbor = Some(b);
        c.oods_attestation = Some(oods_reading(cached_tick));
        c.nabla_tcp_addresses = vec!["n0:7300".into(), "n1:7300".into()];
        c
    }
    fn is_oods_request(req: &StepResult<SendOutcome>) -> bool {
        match req {
            StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => matches!(
                ciborium::from_reader::<axiom_core_logic::nabla_wire::WireMessage, _>(payload.as_slice()),
                Ok(axiom_core_logic::nabla_wire::WireMessage::OodsReadingRequest(_))),
            _ => false,
        }
    }

    /// KI#227 — the register after the previous send FAILED, so the cached
    /// reading is that send's own tick. A fresh entry asks Nabla for ONE fresh
    /// reading BEFORE the clock/CL1/witness IO and the witness request carries it.
    /// MUTATION (run 2026-09-29): `tvl_gate` always `after_tvl` (skip the refresh)
    /// ⇒ red at "first IO is the OODS reading".
    #[test]
    fn send_machine_tvl_fetches_fresh_reading_when_cache_stale() {
        let fresh = real_floor() + 40;
        let mut m = SendMachine::new(cfg_tvl(PREV_TICK));
        assert!(is_oods_request(&m.step(None)), "first IO is the OODS reading");
        assert!(matches!(m.step(Some(IoResult::NablaTcp(Ok(oods_resp(fresh))))), StepResult::Yield(IoRequest::Now)));
        let _ = m.step(Some(IoResult::Now(99)));
        let _ = m.step(Some(IoResult::Random(vec![1u8; 8])));
        match m.step(Some(IoResult::Cl1Done(Ok(vec![0xEE; 16])))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let inner = match UmpEnvelope::from_cbor(&payload).unwrap() {
                    UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                let req: WitnessRequest = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.oods_attestation.map(|a| a.tick), Some(fresh), "the round carries the FRESH reading");
            }
            other => panic!("expected DeliverToValidator, got {other:?}"),
        }
        assert!(m.tvl_fresh_cbor.is_some(), "the fresh reading is handed back for the cache");
    }

    /// The common path: a cached reading that clears (exactly AT the floor)
    /// costs NO Nabla IO — the first IO is the clock, as before KI#227.
    /// MUTATION (run 2026-09-29): drop the `tvl_reading_short` early return
    /// (always fetch) ⇒ red.
    #[test]
    fn send_machine_tvl_no_extra_fetch_when_cached_reading_clears() {
        let mut m = SendMachine::new(cfg_tvl(real_floor()));
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::Now)), "no extra fetch when the cache clears");
    }

    /// The fresh reading is STILL inside the floor ⇒ `TxVelocityWait`
    /// (RetryAfter = floor − fresh tick) with no clock/CL1/witness IO, after ONE
    /// answer (never asks the next node). No node answering ⇒ the same wait
    /// (`Retry`) after ONE pass over the addresses. A scar-consent re-initiation
    /// is a new witness round too: it refreshes, then goes to CL1.
    #[test]
    fn send_machine_tvl_refuses_without_witness_io_and_scar_retry_refreshes() {
        let mut m = SendMachine::new(cfg_tvl(PREV_TICK));
        assert!(is_oods_request(&m.step(None)));
        match m.step(Some(IoResult::NablaTcp(Ok(oods_resp(real_floor() - 15))))) {
            StepResult::Err(e) => {
                assert_eq!(e.code, ErrorCode::TxVelocityWait);
                assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(15));
            }
            other => panic!("still inside the floor: expected TxVelocityWait, got {other:?}"),
        }
        let mut m = SendMachine::new(cfg_tvl(PREV_TICK));
        assert!(is_oods_request(&m.step(None)));
        assert!(is_oods_request(&m.step(Some(IoResult::NablaTcp(Err("down".into()))))), "a failed node ⇒ ask the next");
        match m.step(Some(IoResult::NablaTcp(Err("down".into())))) {
            StepResult::Err(e) => {
                assert_eq!(e.code, ErrorCode::TxVelocityWait);
                assert_eq!(e.recovery, crate::errors::Recovery::Retry);
            }
            other => panic!("no node answered: expected TxVelocityWait, got {other:?}"),
        }
        let mut c = cfg_tvl(PREV_TICK);
        c.scar_retry = Some(ScarRetry { nonce: 1, epoch: 2, passcode: 3, pinned_validator: [0u8; 32] });
        let mut m = SendMachine::new(c);
        assert!(is_oods_request(&m.step(None)), "a scar re-initiation refreshes too");
        assert!(matches!(m.step(Some(IoResult::NablaTcp(Ok(oods_resp(real_floor()))))),
            StepResult::Yield(IoRequest::RunCl1 { .. })), "then straight to CL1 (pinned nonce/epoch)");
    }

    // ── KI#239 residual — the machine twin of native `ensure_required_reading` ──

    /// `cfg_tvl` whose last receipt's witnesses carry (or not) their VBCs and
    /// whose cache is EMPTY (a restored wallet).
    fn cfg_required(with_vbc: bool) -> SendConfig {
        let mut r: Receipt = ciborium::from_reader(crate::machines::test_receipt_cbor().as_slice()).unwrap();
        r.oods_flag = Some(axiom_core_logic::types::OodsFlag { tick: PREV_TICK, oods_size: 10, healthy: true });
        r.witness_sigs = alloc::vec![crate::send::tvl_tests::witness_sig(with_vbc); 3];
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        let mut c = cfg_tvl(PREV_TICK);
        c.last_receipt_cbor = Some(b);
        c.oods_attestation = None;
        c
    }

    /// KI#239 residual — empty cache, prior witnesses carry VBCs: Core refuses
    /// the round without a reading, so the FIRST IO is an OODS request; a reading
    /// past the floor is carried (then the clock) and handed back for the cache.
    /// A reading still inside the §23.15 floor is the velocity wait. Prior
    /// witnesses WITHOUT VBCs ⇒ no IO (first IO is the clock, as before).
    /// MUTATION (run 2026-10-02): `required = false` (skip the branch) ⇒ red at
    /// "first IO is the required OODS reading".
    #[test]
    fn ki239r_machine_empty_cache_yields_oods_request() {
        let mut m = SendMachine::new(cfg_required(true));
        assert!(is_oods_request(&m.step(None)), "first IO is the required OODS reading");
        assert!(matches!(m.step(Some(IoResult::NablaTcp(Ok(oods_resp(real_floor() + 40))))),
            StepResult::Yield(IoRequest::Now)), "carried, then the clock");
        assert_eq!(m.cfg.oods_attestation.as_ref().map(|a| a.tick), Some(real_floor() + 40));
        assert!(m.tvl_fresh_cbor.is_some(), "the fresh reading is handed back for the cache");

        let mut m = SendMachine::new(cfg_required(true));
        assert!(is_oods_request(&m.step(None)));
        match m.step(Some(IoResult::NablaTcp(Ok(oods_resp(real_floor() - 7))))) {
            StepResult::Err(e) => {
                assert_eq!(e.code, ErrorCode::TxVelocityWait);
                assert_eq!(e.recovery, crate::errors::Recovery::RetryAfter(7));
            }
            other => panic!("inside the floor: expected TxVelocityWait, got {other:?}"),
        }

        let mut m = SendMachine::new(cfg_required(false));
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::Now)), "unjudged round: no extra IO");
    }

    /// No node answers a REQUIRED reading ⇒ `NetworkTimeout` (Retry) after ONE
    /// pass over the addresses, no clock/CL1/witness IO — not a velocity wait.
    /// MUTATION (run 2026-10-02): `no_reading_error` always the TVL wait ⇒ red.
    #[test]
    fn ki239r_machine_required_reading_unavailable_is_network_timeout() {
        let mut m = SendMachine::new(cfg_required(true));
        assert!(is_oods_request(&m.step(None)));
        assert!(is_oods_request(&m.step(Some(IoResult::NablaTcp(Err("down".into()))))), "ask the next node");
        match m.step(Some(IoResult::NablaTcp(Err("down".into())))) {
            StepResult::Err(e) => {
                assert_eq!(e.code, ErrorCode::NetworkTimeout);
                assert_eq!(e.recovery, crate::errors::Recovery::Retry);
            }
            other => panic!("no node answered: expected NetworkTimeout, got {other:?}"),
        }
    }
}
