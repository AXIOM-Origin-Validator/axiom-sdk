//! `RedeemMachine` building blocks — the redeem-specific Nabla pre-flight
//! wire primitives, verified field-for-field against the desktop redeem
//! path (`axiom_sdk::redeem` + `axiom_sdk::nabla`).
//!
//! A genesis self-redeem (and any receive-redeem) needs two Nabla round
//! trips before CL5, both over `NablaTcp` (TOT `/nabla/<n>` tunnel):
//!
//! 1. **query-txid** → a [`NablaTxidAttestation`] proving the cheque's txid
//!    is `NOT_REDEEMED` (double-redeem guard; Core CL5 requires it).
//! 2. **register-cheque-claim** → a [`ChequeClaimProof`] (the §4.6
//!    Nabla-writer-signed claim; Core CL5 requires it).
//!
//! The wire responses are **externally-tagged** WireMessage envelopes
//! (`{ "QueryTxidResponse": { … } }`), matching
//! `axiom_sdk::nabla::nabla_wire_request`'s decode. `receiver_sig` reuses
//! the existing [`crate::redeem::compute_redeem_hash`]
//! (`BLAKE3("AXIOM_REDEEM" || txid || receiver_pk)`).
//!
//! The full FSM (load bundle → query-txid → cheque-claim → `RunCl5` →
//! typed [`RedeemRequestEnvelope`] → serial k-witness round accumulating
//! `fact_witness_sigs` → finalize + commit + post-redeem register) drives
//! these primitives and is built on top — same outbound typed-UMP
//! ([`crate::ump::redeem_envelope_to_ump`]) + raw-CBOR-inbound pattern as
//! [`crate::machines::genesis_claim`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::nabla_wire::WireMessage;
use axiom_core_logic::types::{
    ChequeClaimProof, FeeShare, NablaTxidAttestation, RedeemRequestEnvelope, WalletState, WitnessSig,
};
use axiom_core_logic::wire_client::{
    OodsReadingRequest, OodsReadingResponse, QueryTxidRequest, QueryTxidResponse, RegisterChequeClaimRequest, RegisterChequeClaimResponse,
};
use ciborium::Value;

use crate::errors::{ErrorCode, SdkError, SdkResult};
use crate::machine::{IoRequest, IoResult, Machine, StepResult};
use crate::machines::ack_parsers::parse_register_ack;
use crate::machines::genesis_claim::build_register_message;
use crate::redeem::{build_signed_cheque_claim, sign_ed25519, ChequeClaimant};

/// Build the `NablaTcp` payload for a `/query-txid` request: the typed
/// `WireMessage::QueryTxidRequest`, ciborium-encoded (the JS transport adds
/// the `[4-byte BE length]` frame).
pub fn build_query_txid_request(txid: [u8; 32]) -> SdkResult<Vec<u8>> {
    encode(&WireMessage::QueryTxidRequest(QueryTxidRequest { txid }))
}

/// Build the `/register-cheque-claim` request payload — the AUTHENTICATED
/// claim (YPX-022 §2.1.2a, KI#205): address + `claim_sig` come from the ONE
/// builder [`crate::redeem::build_signed_cheque_claim`], shared with the
/// native path. `k_tier` is the claimant's state class (YPX-010 §14).
pub fn build_register_cheque_claim_request(
    claimant: &ChequeClaimant<'_>,
    cheque_id: [u8; 32],
    k_tier: u8,
) -> SdkResult<Vec<u8>> {
    let req: RegisterChequeClaimRequest = build_signed_cheque_claim(claimant, cheque_id, k_tier)?;
    encode(&WireMessage::RegisterChequeClaimRequest(req))
}

/// Build the `NablaTcp` payload for a standalone OODS reading request
/// (`WireMessage::OodsReadingRequest`) — the machine twin of native
/// `axiom_sdk::nabla::fetch_oods_attestation`. Used by `SendMachine`'s §23.15
/// TVL refresh (KI#227) when the cached reading cannot clear the floor.
pub fn build_oods_reading_request() -> SdkResult<Vec<u8>> {
    encode(&WireMessage::OodsReadingRequest(OodsReadingRequest {}))
}

/// Decode an `OodsReadingResponse` envelope into the signed reading. `None` when
/// the bytes are not that envelope or the node had no reading (no NBC loaded) —
/// the same "one fewer answer" the native fetch loop treats it as.
pub fn parse_oods_reading_attestation(resp: &[u8]) -> Option<axiom_core_logic::types::NablaOodsAttestation> {
    let body = tagged_body(resp, "OodsReadingResponse")?;
    value_to_typed::<OodsReadingResponse>(&body)?.attestation
}

/// Decode a `/query-txid` response and build the typed
/// [`NablaTxidAttestation`] Core CL5 consumes. Returns `None` if the bytes
/// aren't a `QueryTxidResponse` envelope or the node pk isn't 32 bytes.
pub fn parse_query_txid_attestation(resp: &[u8]) -> Option<NablaTxidAttestation> {
    attestation_of_query_txid_response(parse_query_txid_response(resp)?)
}

/// The ONE converter from a node's typed `QueryTxidResponse` (what the node
/// serializes) to the [`NablaTxidAttestation`] Core CL5 consumes — shared by
/// this machine and the native SDK (`axiom_sdk::redeem`, KI#242: the native
/// path used to reach the same type through a `serde_json::Value`). `None`
/// when the node pk is not 32 bytes.
pub fn attestation_of_query_txid_response(r: QueryTxidResponse) -> Option<NablaTxidAttestation> {
    let nabla_node_pk: [u8; 32] = r.nabla_node_pk.as_slice().try_into().ok()?;
    Some(NablaTxidAttestation {
        txid: r.txid,
        status: r.status,
        registered_by: r.registered_by,
        nabla_node_pk,
        nabla_signature: r.nabla_signature,
        nabla_tick: r.nabla_tick,
        // YPX-001 §1.5.1b — the SIGNED origin record + registration tick,
        // copied 1:1 (both are inside the Ed25519 payload Core verifies at
        // CL5 Step 3.5; dropping or defaulting either would break the
        // signature, never loosen it). A response lacking
        // `sender_registered_at_tick` does not decode (no serde(default), §13).
        origin: r.origin,
        sender_registered_at_tick: r.sender_registered_at_tick,
        txid_service: r.txid_service,
        nbc_issuer_pk: r.nbc_issuer_pk,
        nbc_signature: r.nbc_signature,
        nbc_commitment: r.nbc_commitment,
        // ForkSettlement §9h [R53] (W7a) — the node's SIGNED OODS reading and
        // verdict, copied 1:1: both are inside `txid_attest_payload`, and Core's
        // settle predicate requires `oods_healthy`. A response lacking either
        // does not decode (no serde(default), §13).
        oods_size: r.oods_size,
        oods_healthy: r.oods_healthy,
        // ForkSettlement §9p — the SIGNED origin status, copied 1:1 (inside
        // `txid_attest_payload`; Core refuses one that disagrees with
        // `origin`). A response lacking it does not decode (§13).
        origin_status: r.origin_status,
    })
}

/// Decode a `/register-cheque-claim` response and pull out the typed
/// [`ChequeClaimProof`]. Returns `None` if the envelope is missing or the
/// response carried no proof (status != "OK").
pub fn parse_cheque_claim_proof(resp: &[u8]) -> Option<ChequeClaimProof> {
    let body = tagged_body(resp, "RegisterChequeClaimResponse")?;
    let r: RegisterChequeClaimResponse = value_to_typed(&body)?;
    r.proof
}

/// YPX-010 §14 — did the answering Nabla have the SENDER's transaction
/// registered?
///
/// `Some(false)` is the one a caller with a backlog must act on. The redeem
/// itself registers fine — Nabla's accept test looks only at the registering
/// wallet's own head. The cost is that the link INHERITS the sender's
/// unresolved txid (YPX-001 §1.5.1a) and stays scarred until the ORIGIN
/// resolves; `heal()` cannot clear it, so the only exit is a burn, which
/// destroys the value. Skip it and redeem the rest — there is no ordering
/// cost, since a receiver's chain order is simply its own redeem order, and
/// the cheque becomes claimable later when its sender registers.
///
/// `None` means the response could not be parsed at all. Callers MUST treat it
/// as NOT READY — fail closed. Absence of evidence that the sender registered
/// is not evidence that it did, and there is no older population to
/// accommodate: a wire change rolls all ten nodes together.
pub fn parse_cheque_claim_readiness(resp: &[u8]) -> Option<bool> {
    let body = tagged_body(resp, "RegisterChequeClaimResponse")?;
    let r: RegisterChequeClaimResponse = value_to_typed(&body)?;
    Some(r.sender_registered)
}

/// YPX-022 — the UNSIGNED `claim_status` reason on a query-txid response:
/// `"RETRACTED"` (the sender's recall committed — the cheque is permanently
/// dead), `"RETRACT_PENDING"` (an open recall reservation — the cheque is
/// still live and a redeem that finalizes now WINS), or the §4.6 claim
/// states. Informational only (not part of the signed attestation); used
/// for legible receiver-side errors — mirror of native `redeem.rs`'s
/// RETRACTED check.
pub fn parse_query_txid_claim_status(resp: &[u8]) -> Option<String> {
    Some(parse_query_txid_response(resp)?.claim_status)
}

/// Decode a `/query-txid` response envelope (`{ "QueryTxidResponse": … }`)
/// into the typed [`QueryTxidResponse`]. The ONE decoder for this response
/// in `axiom-sdk-core` — the attestation / claim-status readers above and
/// [`crate::machines::NablaQueryTxidMachine`] all go through it. `None` if the
/// bytes are not that envelope (a rejection, a different variant, garbage).
/// The result is UNVERIFIED: the Nabla signature is Core's to check.
pub fn parse_query_txid_response(resp: &[u8]) -> Option<QueryTxidResponse> {
    let body = tagged_body(resp, "QueryTxidResponse")?;
    value_to_typed(&body)
}

// ── helpers ──────────────────────────────────────────────────────────────

fn encode<T: serde::Serialize>(msg: &T) -> SdkResult<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(msg, &mut buf)
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, alloc::format!("wire encode: {e}")))?;
    Ok(buf)
}

/// Pull the body of an externally-tagged WireMessage response envelope
/// (`{ "<variant>": <body> }`).
fn tagged_body(resp: &[u8], variant: &str) -> Option<Value> {
    let env: Value = ciborium::from_reader(resp).ok()?;
    let map = env.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some(variant))
        .map(|(_, v)| v.clone())
}

fn value_to_typed<T: serde::de::DeserializeOwned>(v: &Value) -> Option<T> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).ok()?;
    ciborium::from_reader(buf.as_slice()).ok()
}

// ── RedeemMachine FSM ────────────────────────────────────────────────────

/// One validator in the redeem k-witness round.
#[derive(Debug, Clone)]
pub struct RedeemValidator {
    pub validator_id: [u8; 32],
    pub email: String,
}

/// Immutable inputs for a redeem round.
#[derive(Debug, Clone)]
pub struct RedeemConfig {
    // §5.2.3 — the SUBSIDY TIER this claim is for (0 = ordinary genesis airdrop,
    // 2 = Foundation, 3 = Bootstrap). Mirrors the native path, which takes it
    // from `wallet.take_stake_claim_pending()` at register time. It MUST reach
    // `build_fact_confirm_request` — that leg is where the pool grant fires, so
    // a hardcoded 0 makes a tier-2/3 claim a silent no-op at the pool while the
    // transaction succeeds.
    pub stake_claim_tier: u8,
    // §5.2.2c KI#132 — the wallet state this machine's registration announces.
    // DECLARED, verified by Nabla against the k-signed `receipt.state_hash`.
    pub declared_balance: u64,
    pub declared_hibernation_until: u64,
    pub declared_wall_clock_lock: u64,
    pub private_key: Vec<u8>,
    pub public_key: Vec<u8>,
    /// Receiver's own Standard-tier address (claimant_wallet_id for the
    /// post-redeem Nabla register).
    pub address: String,
    /// Receiver's pre-redeem state.
    pub current_balance: u64,
    pub current_wallet_seq: u64,
    pub current_state_id: [u8; 32],
    /// YPX-020: receiver's current `hibernation_until` (0 = not hibernating).
    /// Threaded into CL5 so the §15 anchor re-derives and Core rejects a
    /// redeem on a hibernating wallet.
    pub current_hibernation: u64,
    /// §4.2a — the receiver's current `emission_claimed_epoch`, carried into the
    /// CL5 post-redeem anchor like `current_hibernation`.
    pub current_emission_claimed_epoch: u64,
    pub current_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    pub current_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    /// §5.2.2c — the receiver's current stake lock (0 for every wallet that
    /// never claimed a validator subsidy).
    pub current_wall_clock_lock: u64,
    /// The assembled cheque bundle (serialized typed `ChequeBundle`).
    pub cheque_bundle_cbor: Vec<u8>,
    /// The cheque's txid + total amount being redeemed.
    pub txid: [u8; 32],
    pub cheque_amount: u64,
    /// KI#241 F-2 — the cheque's ORIGIN (ANTIE `send_origin`, verified on
    /// ingest by `crate::recv::send_origin_matches_cheque`; read from the
    /// stored bundle by `crate::recv::send_origin_of_bundle`). The redeem leg
    /// carries it; `None` ⇒ no leg (credited, NOT registered — loud refusal).
    pub cheque_origin: Option<axiom_core_logic::types::OriginRecord>,
    /// Receiver's prior FACT chain (CBOR); `None` for the first redeem.
    pub receiver_fact_chain_cbor: Option<Vec<u8>>,
    pub validators: Vec<RedeemValidator>,
    pub k: usize,
    pub core_id: [u8; 32],
    pub is_dev_class: bool,
    /// Nabla TCP endpoints (via TOT `/nabla/<n>`) for pre-flight + register.
    pub nabla_tcp_addresses: Vec<String>,
    pub inbox_new: String,
    pub inbox_cur: String,
    pub poll_interval_ms: u64,
    pub poll_max_rounds: u32,
    /// YPX-021 §8.2 / YPX-022 §2.2.2: the wallet's cached Nabla OODS reading
    /// (`wallet.last_oods_attestation()`, typed). Carried into BOTH the local
    /// CL5 run and the redeem envelope — Core CL5 gates the hibernation-EXIT
    /// self-redeem (HAL/RECALL completion) on a verified-healthy reading, so
    /// a completion redeem without one is refused retryable
    /// (E_OODS_UNHEALTHY_RETRY). Mirror of native `redeem.rs`'s
    /// `last_oods_attestation` carry.
    pub oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    /// Fable review 2026-10-01 F-1(b) — the receiver's LAST k-signed receipt
    /// (`wallet.last_receipt()`, typed; EMPTY for a first-time receiver). Core
    /// CL5 anchors the declared state to it and runs the redeem S-ABR overlap
    /// against its witnesses; it rides BOTH the local CL5 run (attestation
    /// input hash) and the envelope (`RedeemRequestEnvelope::prev_receipts`).
    pub prev_receipts: Vec<axiom_core_logic::types::Receipt>,
}

/// Result of a redeem round — the caller commits this to the wallet
/// (`commit_protocol_transition` + `mark_cheque_redeemed`).
#[derive(Debug, Clone)]
pub struct RedeemOutcome {
    pub produced_state_id: Vec<u8>,
    pub new_balance: u64,
    pub new_wallet_seq: u64,
    pub receipt_cbor: Vec<u8>,
    pub fact_chain_cbor: Vec<u8>,
    pub registered: bool,
    /// Per-validator receiver-pays fee split for this redeem (each
    /// validator_id + the atoms it earned). Surfaced so the UI can show
    /// where the redeem fee went.
    pub fee_breakdown: Vec<FeeShare>,
    /// YPX-021 §8.2: the writer's OODS reading from the RegisterAck (ciborium
    /// bytes) — the caller stashes it so the next op carries a reading
    /// (recoveries REQUIRE one under Core's §8.5 gate).
    pub oods_attestation_cbor: Option<Vec<u8>>,
    /// ForkSettlement §4 (R3, wave 5) — settle state of the cheque's origin in
    /// the attestation this redeem carried into CL5. Informational: the SDK
    /// never delays a redeem (RULE 5B); the app decides whether to wait.
    pub origin_settlement: crate::types::OriginSettlement,
    /// Fork Settlement W7e-a — `Some(message)` when the redeem's leg did NOT
    /// reproduce the commitment the k validators signed
    /// (`ErrorCode::RedeemLegUnverifiable`): the redeem is k-signed and the
    /// caller still commits it (Lambda has already advanced), but it was NOT
    /// registered at Nabla (`registered == false`) and must not be retried
    /// with this leg. `None` otherwise.
    pub redeem_leg_refusal: Option<String>,
    /// Fork Settlement W7e — the register ack's `provenance` (`None` = no ack
    /// / not reported). The caller records it on the wallet
    /// (`Wallet::record_nabla_provenance`) so `diagnose()` offers the burn
    /// exit of a `Held` state; nothing is burned here (RULE 5B).
    pub provenance: Option<crate::types::NablaProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Start,
    AwaitQueryTxid,
    AwaitChequeClaim,
    AwaitCl5,
    AwaitDeliver,
    AwaitList,
    AwaitRead,
    AwaitRename,
    AwaitSleep,
    AwaitRegister,
    AwaitFactConfirm,
    Done,
}

#[derive(Default)]
struct ParsedRedeemResp {
    witness_sig: Option<WitnessSig>,
    rejection_code: Option<String>,
    rejection_msg: Option<String>,
    produced_state_id: Option<Vec<u8>>,
    commitment_hash: Option<Vec<u8>>,
    // YPX-020 §2: Core's authoritative §15 state_hash (carries the receiver's
    // hibernation on a stranger redeem, clears it on a self-redeem). Adopt it
    // instead of recomputing locally with hib=0 — same as the imperative
    // redeem path (sdk/client/src/redeem.rs).
    state_hash: Option<Vec<u8>>,
    receiver_fact_chain_cbor: Option<Vec<u8>>,
}

/// Drives: query-txid → register-cheque-claim → CL5 → typed
/// `RedeemRequestEnvelope` (UMP-wrapped via [`crate::ump`]) → serial
/// k-witness round (accumulating `fact_witness_sigs`) → finalize (new
/// balance, redeem receipt) → optional post-redeem register. Mirrors
/// `axiom_sdk::redeem::redeem`; same typed-UMP-out / raw-CBOR-in pattern
/// as [`crate::machines::genesis_claim`].
pub struct RedeemMachine {
    cfg: RedeemConfig,
    phase: Phase,

    txid_attestation_cbor: Vec<u8>,
    cheque_claim_proof_cbor: Vec<u8>,
    cl5_proof: Vec<u8>,

    accumulated_sigs: Vec<WitnessSig>,
    hop: usize,

    poll_round: u32,
    poll_files: Vec<String>,
    read_idx: usize,

    // Nabla cursor (pre-flight query-txid + cheque-claim retries).
    nabla_idx: usize,

    // Finalize accumulators.
    produced_state_id: Vec<u8>,
    commitment_hash: Vec<u8>,
    // YPX-020 §2: Core's authoritative §15 state_hash from the finalizer
    // response (empty until received) — used on the receipt instead of a local
    // hib=0 recompute.
    state_hash: Vec<u8>,
    new_fact_chain_cbor: Vec<u8>,
    registered: bool,
    // YPX-021 §8.2 — the RegisterAck's OODS reading (captured for the caller).
    ack_oods_cbor: Option<Vec<u8>>,
    // Fork Settlement W7e — the RegisterAck's provenance (captured for the caller).
    ack_provenance: Option<crate::types::NablaProvenance>,

    // Post-redeem register + FACT-confirm stage (advance the receiver's SMT
    // and stamp the redeem link's nabla_confirmation so it isn't a scar).
    register_msg: Vec<u8>,
    register_idx: usize,
    fact_confirm_msg: Vec<u8>,
    confirm_idx: usize,
    confirm_tries: usize,

    // Faithful receipts: the canonical redeem receipt (CBOR), built once —
    // shipped in the register's K3Receipt AND stored via the outcome.
    canonical_receipt_cbor: Vec<u8>,

    // ForkSettlement wave 5 (R21) — the query-txid answers collected from up
    // to `inherited_sweep::NODES_PER_ORIGIN` nodes (raw bytes kept for the
    // unsigned `claim_status` reason), and the settle report.
    q_answers: Vec<NablaTxidAttestation>,
    q_raw: Vec<Vec<u8>>,
    origin_settlement: crate::types::OriginSettlement,
    /// Fork Settlement W7e-a — the redeem-leg CANDIDATE from the local CL5
    /// run (declared state), verified against the k-signed commitment in
    /// `start_register`; and the refusal if it did not verify.
    redeem_leg_candidate: Option<axiom_core_logic::nabla_wire::LegPreimage>,
    redeem_leg_refusal: Option<String>,
    /// TEST SEAM (plan A8) — see `SendMachine::test_accept_unverified`.
    #[cfg(test)]
    test_accept_unverified: bool,
}

impl RedeemMachine {
    pub fn new(mut cfg: RedeemConfig) -> Self {
        // S2 (Fable review 2026-10-01 F-1(b)): hops run in list order, each
        // carrying the sigs gathered so far, and Core CL5 refuses a validator
        // that did not witness the receiver's last receipt unless it carries
        // `sabr_overlap(prev_k)` of those witnesses' sigs. So the receipt's
        // witnesses go FIRST (stable — the caller's order within each group is
        // kept), the same overlap-first order `send::select_validators` returns.
        if let Some(last) = cfg.prev_receipts.last() {
            let witnesses: alloc::vec::Vec<[u8; 32]> =
                last.witness_sigs.iter().map(|w| w.validator_id).collect();
            let (mut overlap, fresh): (alloc::vec::Vec<RedeemValidator>, alloc::vec::Vec<RedeemValidator>) =
                core::mem::take(&mut cfg.validators).into_iter()
                    .partition(|v| witnesses.contains(&v.validator_id));
            overlap.extend(fresh);
            cfg.validators = overlap;
        }
        Self {
            cfg,
            phase: Phase::Start,
            txid_attestation_cbor: Vec::new(),
            cheque_claim_proof_cbor: Vec::new(),
            cl5_proof: Vec::new(),
            accumulated_sigs: Vec::new(),
            hop: 0,
            poll_round: 0,
            poll_files: Vec::new(),
            read_idx: 0,
            nabla_idx: 0,
            produced_state_id: Vec::new(),
            commitment_hash: Vec::new(),
            state_hash: Vec::new(),
            new_fact_chain_cbor: Vec::new(),
            registered: false,
            ack_oods_cbor: None,
            ack_provenance: None,
            register_msg: Vec::new(),
            register_idx: 0,
            fact_confirm_msg: Vec::new(),
            confirm_idx: 0,
            confirm_tries: 0,
            canonical_receipt_cbor: Vec::new(),
            q_answers: Vec::new(),
            redeem_leg_candidate: None,
            redeem_leg_refusal: None,
            q_raw: Vec::new(),
            origin_settlement: crate::types::OriginSettlement::NotQueried,
            #[cfg(test)]
            test_accept_unverified: false,
        }
    }

    /// Core's pre-verify (`inherited_sweep::attestation_preverify` = sig + NBC,
    /// the native `fetch_trusted_txid_attestation` trust test), or the test seam.
    fn attestation_verified(&self, att: &NablaTxidAttestation) -> bool {
        #[cfg(test)]
        if self.test_accept_unverified {
            return true;
        }
        crate::inherited_sweep::attestation_preverify(att)
    }

    /// After the k-witness round, register the receiver's new state with
    /// Nabla (advance the SMT) so the redeem link can be confirmed. Mirrors
    /// `GenesisClaimMachine`'s register stage; `is_genesis_claim=false` (the
    /// redeem is a normal receive, not the genesis bootstrap). No Nabla
    /// configured → skip straight to finish (link stays scarred, recoverable
    /// by heal — same non-fatal contract as genesis).
    ///
    /// Faithful receipts (2026-07-07, "Mac review" resolved): the register
    /// ships the CANONICAL redeem receipt — the same bytes `finish()`
    /// surfaces on the outcome — so the K3Receipt carries the REAL signed
    /// commitment inputs and the register has seq-proof weight (WI3 flood
    /// gate / dsfork ban / B2 marks). Mirror of native `redeem.rs`'s
    /// `register_with_nabla(..., cheque_amount, Some(&receipt))`; every
    /// field is known before the register (the k-witness round is done).
    fn start_register(&mut self) -> StepResult<RedeemOutcome> {
        if self.cfg.nabla_tcp_addresses.is_empty() {
            return self.finish();
        }
        let receipt_cbor = match self.build_canonical_receipt_cbor() {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };
        // Fork Settlement W7e-a (spec R52c): the leg is the candidate built from
        // the local CL5 run + the DECLARED receiver state (why: see
        // `crate::redeem::redeem_leg_of_local_cl5`), VERIFIED here against the
        // commitment the k validators signed. An unverifiable leg is never
        // registered (Nabla's door would refuse it anyway — RULE 5): finish
        // unregistered and report the refusal on the outcome.
        let k_signed: [u8; 32] = self.commitment_hash.as_slice().try_into().unwrap_or([0u8; 32]);
        let leg = match crate::redeem::verify_redeem_leg(self.redeem_leg_candidate.as_ref(), &k_signed) {
            Ok(l) => l,
            Err(e) => {
                self.redeem_leg_refusal = Some(e.message);
                return self.finish();
            }
        };
        self.register_msg = match build_register_message(
            &self.cfg.public_key,
            &self.cfg.address,
            &self.cfg.txid,
            &receipt_cbor,
            // ForkSettlement wave 2a / W7e-a — the verified `Redeem` leg,
            // carrying its RedeemPreimage.
            &leg,
            // Fee-cap input: the redeem register carries fees — cap against
            // the cheque's face value (native passes cheque_amount).
            self.cfg.cheque_amount,
            &self.cfg.current_state_id,
            &self.produced_state_id,
            &self.accumulated_sigs,
            false, // not genesis claim
            false, // not HAL re-anchor
            false, // not RECALL,
                        None, // redeem register is never a burn
                        &self.cfg.private_key, // KI#46: sign the client state-sig
                        // KI#132: the state this registration announces — verified by
                        // Nabla against the k-signed receipt.state_hash.
                        self.cfg.declared_balance,
                        self.cfg.declared_hibernation_until,
                        self.cfg.declared_wall_clock_lock,
                        self.cfg.current_emission_claimed_epoch, // §4.2a
                        self.cfg.current_stake_floor_until, // §6b.13
                        self.cfg.current_wallet_format, // §6b.13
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

    /// The canonical redeem receipt (CBOR) — ONE builder for the register
    /// stage and `finish()`, so the bytes Nabla verifies are the bytes the
    /// wallet stores (parallel receipt builds are the drift class CLAUDE.md
    /// §12 exists for). Built from round state: everything is known once
    /// the k-witness round completed. Cached on first build.
    fn build_canonical_receipt_cbor(&mut self) -> Result<Vec<u8>, SdkError> {
        if !self.canonical_receipt_cbor.is_empty() {
            return Ok(self.canonical_receipt_cbor.clone());
        }
        let total_fee: u64 = self.accumulated_sigs.iter().map(|s| s.slot_amount).sum();
        let new_balance = self
            .cfg
            .current_balance
            .checked_add(self.cfg.cheque_amount)
            .and_then(|x| x.checked_sub(total_fee))
            .ok_or_else(|| SdkError::fatal(
                ErrorCode::InternalError,
                "redeem: balance overflow / fee exceeds credit",
            ))?;
        let produced: [u8; 32] = self.produced_state_id.as_slice().try_into().map_err(|_| {
            SdkError::fatal(ErrorCode::InternalError, "redeem: produced_state_id not 32 bytes")
        })?;
        let commitment_hash: [u8; 32] =
            self.commitment_hash.as_slice().try_into().unwrap_or([0u8; 32]);
        // YPX-020 §2: adopt Core's authoritative state_hash from the finalizer
        // response — it carries the receiver's hibernation on a stranger redeem
        // and clears it on a self-redeem. Fall back to a local recompute using
        // the receiver's REAL current_hibernation (NOT 0) only if the response
        // omitted it. Hardcoding 0 here was the WASM twin of the imperative
        // redeem brick (sdk/client/src/redeem.rs Layer 1).
        let state_hash: [u8; 32] = match <[u8; 32]>::try_from(self.state_hash.as_slice()) {
            Ok(sh) => sh,
            Err(_) => axiom_core_logic::compute::compute_state_hash(
                &self.cfg.public_key,
                new_balance,
                self.cfg.current_wallet_seq,
                self.cfg.current_hibernation,
                0, // §5.2.2c wall-clock lock — SDK mirror; see wallet.rs
                self.cfg.current_emission_claimed_epoch,
                self.cfg.current_stake_floor_until, // §6b.13 — a redeem carries it
                &self.cfg.current_wallet_format, // §6b.13
            ),
        };
        let fee_breakdown: Vec<FeeShare> = self
            .accumulated_sigs
            .iter()
            .map(|s| FeeShare { validator_id: s.validator_id, amount: s.slot_amount })
            .collect();
        // §32.3 — reproduce Core CL5's sender-lineage from the SAME cheque
        // bundle so the SDK's stored receipt_commitment matches the k-signed one
        // (the witness sigs signed the commitment WITH `sender_state` bound; a
        // diverging value would fail the NEXT send's CL2 prev_receipt verify).
        // The machine sends no separate `sender_fact_chain`, so Core derives the
        // anchor from the cheque bundle's embedded chain — passing `&None` here
        // takes the identical `redeem_fact_sender_anchor` branch.
        let sender_state: Option<[u8; 32]> =
            ciborium::from_reader::<axiom_core_logic::types::ChequeBundle, _>(
                self.cfg.cheque_bundle_cbor.as_slice(),
            )
            .ok()
            .and_then(|cb| axiom_core_logic::fact::redeem_fact_sender_anchor(&cb, &None));
        let receipt = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                cheque_txid: self.cfg.txid,
                produced_state_id: produced,
                new_wallet_seq: self.cfg.current_wallet_seq,
                commitment_hash,
                witness_sigs: self.accumulated_sigs.clone(),
                required_k: self.cfg.k as u8,
                core_id: self.cfg.core_id,
                fee_breakdown,
                state_hash,
                is_dev_class: self.cfg.is_dev_class,
                // YPX-021 §8.2: mirror the flag Core computed from the carried
                // attestation and bound into the k-signed receipt_commitment —
                // a locally-stored receipt with a diverging flag breaks the
                // NEXT op's §15 anchor re-derivation. Same computation as
                // native `redeem.rs`'s `oods_flag_local`.
                oods_flag: self.cfg.oods_attestation.as_ref().map(|a| {
                    axiom_core_logic::types::OodsFlag {
                        tick: a.tick,
                        oods_size: a.oods_size,
                        healthy: axiom_core_logic::validation::oods_healthy(
                            a.oods_size, a.baseline_size,
                        ),
                    }
                }),
                sender_state,
            },
        );
        let mut receipt_cbor = Vec::new();
        ciborium::into_writer(&receipt, &mut receipt_cbor).map_err(|_| {
            SdkError::fatal(ErrorCode::InternalError, "redeem: receipt encode failed")
        })?;
        self.canonical_receipt_cbor = receipt_cbor.clone();
        Ok(receipt_cbor)
    }

    /// After a successful register, fetch the FACT confirmation and splice it
    /// onto the redeem link (the chain tip). Mirrors `GenesisClaimMachine`.
    fn start_fact_confirm(&mut self) -> StepResult<RedeemOutcome> {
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
            self.cfg.stake_claim_tier, // §5.2.3 — the claim cheque's redeem carries it too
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

    fn fatal(msg: impl Into<String>) -> StepResult<RedeemOutcome> {
        StepResult::Err(SdkError::fatal(ErrorCode::InternalError, msg))
    }

    /// The identity this machine claims cheques under (YPX-022 §2.1.2a): the
    /// config's key pair + own address, borrowed for the ONE claim builder.
    fn claimant(&self) -> ChequeClaimant<'_> {
        ChequeClaimant {
            private_key: &self.cfg.private_key,
            public_key: &self.cfg.public_key,
            wallet_address: &self.cfg.address,
        }
    }

    /// The receiver's DECLARED pre-redeem state — the ONE value both the
    /// envelope's `current_state` and the redeem-leg builder
    /// (`crate::redeem::redeem_leg_of_local_cl5`) read.
    fn declared_state(&self) -> WalletState {
        WalletState {
            public_key: self.cfg.public_key.clone(),
            balance: self.cfg.current_balance,
            wallet_seq: self.cfg.current_wallet_seq,
            state_id: self.cfg.current_state_id,
            auth_hash: None,
            wallet_id: None,
            group_members: None,
            // YPX-020 §2: send the receiver's REAL hibernation so Lambda carries
            // it (was hardcoded 0 — the WASM twin of the imperative envelope bug).
            hibernation_until: self.cfg.current_hibernation,
            // §5.2.2c — the receiver's REAL lock. ⚠ Was hardcoded `0` while the
            // local CL5 ran on `cfg.current_wall_clock_lock`, so a locked browser
            // wallet's envelope disagreed with its own proof (Lambda's recompute
            // hashes the envelope's state). Since 2026-10-01 Core anchors this
            // declared value to the last receipt (F-1(b)), so it must be true.
            wall_clock_lock: self.cfg.current_wall_clock_lock,
            emission_claimed_epoch: self.cfg.current_emission_claimed_epoch, // §4.2a — carry
            stake_floor_until: self.cfg.current_stake_floor_until, // §6b.13 — carry
            wallet_format: self.cfg.current_wallet_format, // §6b.13
        }
    }

    /// Build + UMP-wrap the typed `RedeemRequestEnvelope` for the current hop.
    fn deliver_current_hop(&self) -> StepResult<RedeemOutcome> {
        let envelope = match self.build_envelope() {
            Ok(e) => e,
            Err(e) => return StepResult::Err(e),
        };
        let payload = match crate::ump::redeem_envelope_to_ump(&envelope) {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };
        StepResult::Yield(IoRequest::DeliverToValidator {
            validator_email: self.cfg.validators[self.hop].email.clone(),
            payload,
        })
    }

    /// Construct the typed `RedeemRequestEnvelope` with the current
    /// accumulated `fact_witness_sigs`.
    fn build_envelope(&self) -> SdkResult<RedeemRequestEnvelope> {
        let cheque_bundle = ciborium::from_reader(self.cfg.cheque_bundle_cbor.as_slice())
            .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("redeem: bundle decode: {e}")))?;
        let current_state = self.declared_state();
        let txid_hex = hex::encode(self.cfg.txid);
        let redeem_hash = crate::redeem::compute_redeem_hash(&txid_hex, &self.cfg.public_key)?;
        let receiver_sig = sign_ed25519(&self.cfg.private_key, &redeem_hash)?;

        let receiver_fact_chain = match &self.cfg.receiver_fact_chain_cbor {
            Some(b) if !b.is_empty() => Some(
                ciborium::from_reader(b.as_slice())
                    .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("redeem: rfc decode: {e}")))?,
            ),
            _ => None,
        };
        let txid_attestation = decode_opt(&self.txid_attestation_cbor)?;
        let cheque_claim_proof = decode_opt(&self.cheque_claim_proof_cbor)?;

        // Construct via the canonical site (ump.rs) — no struct literal in
        // the machine (typed-wire drift check Rule 2).
        Ok(crate::ump::build_redeem_envelope(
            cheque_bundle,
            self.cfg.public_key.clone(),
            current_state,
            receiver_sig,
            self.cl5_proof.clone(),
            receiver_fact_chain,
            txid_attestation,
            cheque_claim_proof,
            // YPX-022 §2.2.2: Core CL5 refuses a hibernation-exit self-redeem
            // (HAL/RECALL completion) without a verified-healthy reading —
            // the pre-fix hardcoded None blocked every browser completion.
            self.cfg.oods_attestation.clone(),
            self.accumulated_sigs.clone(),
            self.cfg.prev_receipts.clone(),
        ))
    }

    fn start_poll_round(&mut self) -> StepResult<RedeemOutcome> {
        if self.poll_round >= self.cfg.poll_max_rounds {
            return Self::fatal(format!("redeem: hop {} timed out", self.hop));
        }
        self.poll_round += 1;
        self.phase = Phase::AwaitList;
        StepResult::Yield(IoRequest::StorageList { path: self.cfg.inbox_new.clone() })
    }

    fn finish(&mut self) -> StepResult<RedeemOutcome> {
        let total_fee: u64 = self.accumulated_sigs.iter().map(|s| s.slot_amount).sum();
        let new_balance = match self
            .cfg
            .current_balance
            .checked_add(self.cfg.cheque_amount)
            .and_then(|x| x.checked_sub(total_fee))
        {
            Some(b) => b,
            None => return Self::fatal("redeem: balance overflow / fee exceeds credit"),
        };
        let fee_breakdown_out: Vec<FeeShare> = self
            .accumulated_sigs
            .iter()
            .map(|s| FeeShare { validator_id: s.validator_id, amount: s.slot_amount })
            .collect();

        // ONE canonical receipt per round: the register stage already built
        // (and shipped) these bytes; a skipped register (no Nabla configured)
        // builds them here. Identical bytes either way — the wallet stores
        // what Nabla verified.
        let receipt_cbor = match self.build_canonical_receipt_cbor() {
            Ok(b) => b,
            Err(e) => return StepResult::Err(e),
        };

        self.phase = Phase::Done;
        StepResult::Done(RedeemOutcome {
            produced_state_id: core::mem::take(&mut self.produced_state_id),
            new_balance,
            new_wallet_seq: self.cfg.current_wallet_seq,
            receipt_cbor,
            fact_chain_cbor: core::mem::take(&mut self.new_fact_chain_cbor),
            registered: self.registered,
            fee_breakdown: fee_breakdown_out,
            oods_attestation_cbor: core::mem::take(&mut self.ack_oods_cbor),
            origin_settlement: self.origin_settlement,
            redeem_leg_refusal: self.redeem_leg_refusal.take(),
            provenance: self.ack_provenance.take(),
        })
    }
}

impl Machine for RedeemMachine {
    type Output = RedeemOutcome;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        match self.phase {
            Phase::Start => {
                if self.cfg.k == 0 || self.cfg.validators.len() < self.cfg.k {
                    return Self::fatal("redeem: fewer validators than k");
                }
                if self.cfg.nabla_tcp_addresses.is_empty() {
                    return Self::fatal("redeem: no Nabla for query-txid pre-flight");
                }
                self.nabla_idx = 0;
                self.phase = Phase::AwaitQueryTxid;
                let req = match build_query_txid_request(self.cfg.txid) {
                    Ok(r) => r,
                    Err(e) => return StepResult::Err(e),
                };
                StepResult::Yield(IoRequest::NablaTcp {
                    address: self.cfg.nabla_tcp_addresses[0].clone(),
                    payload: req,
                })
            }

            Phase::AwaitQueryTxid => {
                // ForkSettlement §4 R21 (wave 5): collect up to NODES_PER_ORIGIN
                // parsed answers (trying the addresses in order), then carry the
                // best into CL5 — ~~"first parse wins"~~ (each node signs its OWN
                // `sender_registered_at_tick`, so the first answer is not a verdict
                // on settledness). Never an extra wait (RULE 5B).
                if let Some(IoResult::NablaTcp(Ok(resp))) = input {
                    if let Some(att) = parse_query_txid_attestation(&resp) {
                        self.q_answers.push(att);
                        self.q_raw.push(resp);
                    }
                }
                self.nabla_idx += 1;
                let want = core::cmp::min(
                    crate::inherited_sweep::NODES_PER_ORIGIN, self.cfg.nabla_tcp_addresses.len());
                // R21 (§9k): no early stop on a settled answer — settled needs
                // ≥ 2 answers that all agree.
                let first_redeemed = self.q_answers.first().map(|a| a.status == "REDEEMED").unwrap_or(false);
                if self.q_answers.len() < want && self.nabla_idx < self.cfg.nabla_tcp_addresses.len()
                    && !first_redeemed
                {
                    let req = build_query_txid_request(self.cfg.txid).unwrap_or_default();
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.nabla_idx].clone(),
                        payload: req,
                    });
                }
                if self.q_answers.is_empty() {
                    return Self::fatal("redeem: query-txid failed on every Nabla");
                }
                // No carryable answer ⇒ the first UNVERIFIED one, as before (CL5
                // then rejects an untrusted attestation deterministically) —
                // never a verified settled answer the §9k rule did not agree
                // on (that is the false settled R21 forbids): then retry.
                let idx = match crate::inherited_sweep::pick_redeem_attestation(
                    &self.q_answers, &self.cfg.txid, self.cfg.is_dev_class, |a| self.attestation_verified(a),
                ).or_else(|| self.q_answers.iter().position(|a| !self.attestation_verified(a))) {
                    Some(i) => i,
                    None => return StepResult::Err(SdkError::retryable(
                        ErrorCode::NetworkTimeout,
                        "redeem: the Nabla nodes asked do not agree the cheque's origin is settled \
                         (R21: ≥ 2 answers, all settled) — nothing was witnessed; retry",
                    )),
                };
                let att = self.q_answers[idx].clone();
                if att.status == "REDEEMED" {
                    // YPX-022 (repurpose): a RETRACTED reason means the
                    // SENDER recalled this payment — not a double-redeem.
                    // Fail with the legible receiver-side sentence
                    // (mirror of native redeem.rs).
                    let retracted = parse_query_txid_claim_status(&self.q_raw[idx])
                        .map(|c| c == "RETRACTED")
                        .unwrap_or(false);
                    if retracted {
                        return Self::fatal(
                            "redeem: this payment was retracted by the sender — the cheque is permanently cancelled and can no longer be redeemed",
                        );
                    }
                    return Self::fatal("redeem: cheque already REDEEMED (Nabla)");
                }
                self.origin_settlement = crate::inherited_sweep::settlement_of_answer(
                    &if self.attestation_verified(&att) {
                        crate::inherited_sweep::classify_verified(&att, &self.cfg.txid, self.cfg.is_dev_class)
                    } else {
                        crate::inherited_sweep::OriginAnswer::Unvouched
                    });
                self.txid_attestation_cbor = match encode(&att) {
                    Ok(b) => b,
                    Err(e) => return StepResult::Err(e),
                };
                // → register-cheque-claim
                self.nabla_idx = 0;
                self.phase = Phase::AwaitChequeClaim;
                // YP §16.14.12 v2.19.0 (KI#149): the claim registers under
                // the claimant's STATE CLASS — derived, never guessed.
                let k_tier = match crate::wallet_id_state_class_k(&self.cfg.address) {
                    Some(k) => k,
                    None => return Self::fatal("redeem: own address decodes no tier"),
                };
                let req = match build_register_cheque_claim_request(
                    &self.claimant(), self.cfg.txid, k_tier) {
                    Ok(r) => r,
                    Err(e) => return StepResult::Err(e),
                };
                StepResult::Yield(IoRequest::NablaTcp {
                    address: self.cfg.nabla_tcp_addresses[0].clone(),
                    payload: req,
                })
            }

            Phase::AwaitChequeClaim => {
                let proof = match input {
                    Some(IoResult::NablaTcp(Ok(resp))) => parse_cheque_claim_proof(&resp),
                    _ => None,
                };
                if let Some(proof) = proof {
                    self.cheque_claim_proof_cbor = match encode(&proof) {
                        Ok(b) => b,
                        Err(e) => return StepResult::Err(e),
                    };
                    // → CL5
                    self.phase = Phase::AwaitCl5;
                    return StepResult::Yield(IoRequest::RunCl5 {
                        receiver_pk: self.cfg.public_key.clone(),
                        cheque_bundle_cbor: self.cfg.cheque_bundle_cbor.clone(),
                        current_balance: self.cfg.current_balance,
                        wallet_seq: self.cfg.current_wallet_seq,
                        current_hibernation: self.cfg.current_hibernation,
                        current_wall_clock_lock: self.cfg.current_wall_clock_lock,
                        current_emission_claimed_epoch: self.cfg.current_emission_claimed_epoch,
                        current_stake_floor_until: self.cfg.current_stake_floor_until,
                        current_wallet_format: self.cfg.current_wallet_format,
                        state_id: self.cfg.current_state_id,
                        // F-1(b) — the same receipt the envelope ships.
                        prev_receipts: self.cfg.prev_receipts.clone(),
                        cheque_claim_proof_cbor: Some(self.cheque_claim_proof_cbor.clone()),
                        txid_attestation_cbor: Some(self.txid_attestation_cbor.clone()),
                        // §2.2.2: the local CL5 must see the same reading the
                        // envelope carries, or the client self-rejects its own
                        // hibernation-exit redeem (attestation-input parity).
                        oods_attestation_cbor: self.cfg.oods_attestation.as_ref().and_then(|a| {
                            let mut b = Vec::new();
                            ciborium::into_writer(a, &mut b).ok().map(|_| b)
                        }),
                        client_private_key: self.cfg.private_key.clone(),
                    });
                }
                self.nabla_idx += 1;
                if self.nabla_idx < self.cfg.nabla_tcp_addresses.len() {
                    let k_tier = match crate::wallet_id_state_class_k(&self.cfg.address) {
                        Some(k) => k,
                        None => return Self::fatal("redeem: own address decodes no tier"),
                    };
                    let req = match build_register_cheque_claim_request(
                        &self.claimant(), self.cfg.txid, k_tier) {
                        Ok(r) => r,
                        Err(e) => return StepResult::Err(e),
                    };
                    return StepResult::Yield(IoRequest::NablaTcp {
                        address: self.cfg.nabla_tcp_addresses[self.nabla_idx].clone(),
                        payload: req,
                    });
                }
                Self::fatal("redeem: register-cheque-claim failed on every Nabla")
            }

            Phase::AwaitCl5 => {
                let run = match input {
                    Some(IoResult::Cl5Done(Ok(r))) => r,
                    Some(IoResult::Cl5Done(Err(e))) => return Self::fatal(format!("redeem: CL5 failed: {e}")),
                    _ => return Self::fatal("redeem: expected Cl5Done"),
                };
                if run.proof.is_empty() {
                    return Self::fatal("redeem: CL5 produced empty proof (Core rejected)");
                }
                // W7e-a — the leg candidate from THIS run (verified later).
                // KI#241 F-2: the leg carries the cheque's verified origin.
                self.redeem_leg_candidate = self.cfg.cheque_origin.as_ref().and_then(|o| {
                    crate::redeem::redeem_leg_of_local_cl5(&run.inputs, &run.outputs, &self.declared_state(), o)
                });
                self.cl5_proof = run.proof;
                self.hop = 0;
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitDeliver => {
                match input {
                    Some(IoResult::Delivered(Ok(()))) => {}
                    Some(IoResult::Delivered(Err(e))) => {
                        return Self::fatal(format!("redeem: deliver hop {} failed: {e}", self.hop))
                    }
                    _ => return Self::fatal("redeem: expected Delivered"),
                }
                self.poll_round = 0;
                self.start_poll_round()
            }

            Phase::AwaitList => {
                let files = match input {
                    Some(IoResult::StorageList(Ok(f))) => f,
                    Some(IoResult::StorageList(Err(e))) => return Self::fatal(format!("redeem: list: {e}")),
                    _ => return Self::fatal("redeem: expected StorageList"),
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
                    _ => return Self::fatal("redeem: expected StorageRead"),
                };
                let parsed = if data.is_empty() { None } else { parse_redeem_response(&data) };
                if let Some(p) = parsed {
                    if let Some(code) = p.rejection_code {
                        return Self::fatal(format!(
                            "redeem: validator {} rejected: {} {}",
                            self.hop, code, p.rejection_msg.unwrap_or_default()
                        ));
                    }
                    if let Some(ws) = p.witness_sig {
                        self.accumulated_sigs.push(ws);
                        if let Some(psid) = p.produced_state_id {
                            self.produced_state_id = psid;
                        }
                        if let Some(ch) = p.commitment_hash {
                            self.commitment_hash = ch;
                        }
                        if let Some(sh) = p.state_hash {
                            self.state_hash = sh;
                        }
                        if let Some(fc) = p.receiver_fact_chain_cbor {
                            self.new_fact_chain_cbor = fc;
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
                    _ => return Self::fatal("redeem: expected StorageRename"),
                }
                self.hop += 1;
                if self.accumulated_sigs.len() >= self.cfg.k {
                    if self.produced_state_id.is_empty() {
                        return Self::fatal("redeem: k sigs but no produced_state_id");
                    }
                    if self.new_fact_chain_cbor.is_empty() {
                        return Self::fatal("redeem: k sigs but no receiver_fact_chain (CLAUDE.md §1)");
                    }
                    // Post-redeem Nabla register (advance the receiver's SMT)
                    // + FACT confirm, so the redeem link is confirmed, not a
                    // scar. Non-fatal: balance credit happens at the caller's
                    // commit regardless of register success.
                    return self.start_register();
                }
                if self.hop >= self.cfg.validators.len() {
                    return Self::fatal("redeem: validators exhausted before k sigs");
                }
                self.poll_round = 0;
                self.phase = Phase::AwaitDeliver;
                self.deliver_current_hop()
            }

            Phase::AwaitSleep => {
                match input {
                    Some(IoResult::SleepDone) => {}
                    _ => return Self::fatal("redeem: expected SleepDone"),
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
                            self.ack_provenance =
                                crate::machines::ack_parsers::register_ack_provenance(resp);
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
                // Every Nabla failed — non-fatal; the redeem committed, the
                // link just stays scarred (recoverable by heal).
                self.finish()
            }

            Phase::AwaitFactConfirm => {
                if let Some(IoResult::NablaTcp(Ok(resp))) = &input {
                    if let Some(new_fc) =
                        crate::machines::fact_confirm::attach_confirmation_from_response(
                            &self.new_fact_chain_cbor,
                            resp,
                        )
                    {
                        self.new_fact_chain_cbor = new_fc;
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

            Phase::Done => Self::fatal("redeem: stepped after Done"),
        }
    }
}

/// Serialize `Some(typed)` to CBOR, or `&[]` → `None`.
fn decode_opt<T: serde::de::DeserializeOwned>(cbor: &[u8]) -> SdkResult<Option<T>> {
    if cbor.is_empty() {
        return Ok(None);
    }
    ciborium::from_reader(cbor)
        .map(Some)
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("redeem: opt decode: {e}")))
}

/// Parse a raw-CBOR `ResponsePayload` for the fields the redeem round reads
/// (by key — same shape as the genesis witness response).
fn parse_redeem_response(bytes: &[u8]) -> Option<ParsedRedeemResp> {
    let v: Value = ciborium::from_reader(bytes).ok()?;
    let map = v.as_map()?;
    let get = |k: &str| map.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, vv)| vv);
    // Guard against non-response CBOR (e.g. a cheque) sharing the inbox.
    let is_resp = ["witness_signature", "rejection_code", "produced_state_id", "success"]
        .iter()
        .any(|k| get(k).is_some());
    if !is_resp {
        return None;
    }
    let mut out = ParsedRedeemResp::default();
    if let Some(ws) = get("witness_signature") {
        if !ws.is_null() {
            out.witness_sig = value_to_typed::<WitnessSig>(ws);
        }
    }
    out.rejection_code = get("rejection_code").and_then(|v| v.as_text().map(String::from));
    out.rejection_msg = get("error").and_then(|v| v.as_text().map(String::from));
    out.produced_state_id = get("produced_state_id").and_then(value_bytes);
    out.commitment_hash = get("commitment_hash").and_then(value_bytes);
    out.state_hash = get("state_hash").and_then(value_bytes);
    if let Some(fc) = get("receiver_fact_chain") {
        if !fc.is_null() {
            let mut buf = Vec::new();
            if ciborium::into_writer(fc, &mut buf).is_ok() {
                out.receiver_fact_chain_cbor = Some(buf);
            }
        }
    }
    Some(out)
}

/// A CBOR byte-string OR array-of-ints → bytes.
fn value_bytes(v: &Value) -> Option<Vec<u8>> {
    if let Some(b) = v.as_bytes() {
        return Some(b.clone());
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
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn query_txid_request_round_trips() {
        let txid = [9u8; 32];
        let bytes = build_query_txid_request(txid).unwrap();
        let msg: WireMessage = ciborium::from_reader(bytes.as_slice()).unwrap();
        match msg {
            WireMessage::QueryTxidRequest(r) => assert_eq!(r.txid, txid),
            _ => panic!("wrong variant"),
        }
    }

    /// The wire payload the machine ships is the AUTHENTICATED claim (YPX-022
    /// §2.1.2a): it round-trips with the claimant's address and a `claim_sig`
    /// that verifies under the config key over Core's payload.
    #[test]
    fn cheque_claim_request_round_trips() {
        use ed25519_dalek::Verifier;
        let cfg = cfg_k1();
        let claimant = ChequeClaimant {
            private_key: &cfg.private_key,
            public_key: &cfg.public_key,
            wallet_address: &cfg.address,
        };
        let k_tier = crate::wallet_id_state_class_k(&cfg.address).unwrap();
        let bytes = build_register_cheque_claim_request(&claimant, [7u8; 32], k_tier).unwrap();
        let msg: WireMessage = ciborium::from_reader(bytes.as_slice()).unwrap();
        match msg {
            WireMessage::RegisterChequeClaimRequest(r) => {
                assert_eq!(r.cheque_id, [7u8; 32]);
                assert_eq!(r.client_pk, cfg.public_key);
                assert_eq!(r.k_tier, k_tier);
                assert_eq!(r.wallet_address, cfg.address);
                let payload = axiom_core_logic::compute::cheque_claim_signing_payload(
                    &r.cheque_id, &r.client_pk, r.k_tier, &r.wallet_address,
                );
                let pk = ed25519_dalek::VerifyingKey::from_bytes(
                    cfg.public_key.as_slice().try_into().unwrap(),
                ).unwrap();
                let sig = ed25519_dalek::Signature::from_slice(&r.claim_sig).unwrap();
                pk.verify(&payload, &sig).expect("machine claim_sig verifies under the config key");
            }
            _ => panic!("wrong variant"),
        }
    }

    /// Build an externally-tagged `{ "QueryTxidResponse": {...} }` envelope
    /// exactly as Nabla emits it, then parse it back to a typed attestation.
    #[test]
    fn query_txid_response_parses_to_attestation() {
        let resp = QueryTxidResponse {
            txid: [1u8; 32],
            status: "NOT_REDEEMED".to_string(),
            registered_by: Vec::new(),
            nabla_node_pk: vec![2u8; 32],
            nabla_signature: vec![3u8; 64],
            nabla_tick: 42,
            // Honest transitional values until Nabla signs origins (wave 3):
            // the node vouches for no origin.
            origin: None,
            sender_registered_at_tick: 0,
            txid_service: "hashmap".to_string(),
            nbc_issuer_pk: vec![4u8; 5],
            nbc_signature: vec![5u8; 6],
            nbc_commitment: vec![6u8; 7],
            // R53: a distinctive reading so the copy is checked field-for-field.
            oods_size: 17,
            oods_healthy: true,
            // §9p: a distinctive status (Held) so the copy is checked 1:1.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Held,
            claim_status: "UNCLAIMED".to_string(),
            completion_tick: None,
        };
        let mut body = Vec::new();
        ciborium::into_writer(&resp, &mut body).unwrap();
        let body_val: Value = ciborium::from_reader(body.as_slice()).unwrap();
        let env = Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body_val)]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&env, &mut bytes).unwrap();

        let att = parse_query_txid_attestation(&bytes).expect("parses");
        assert_eq!(att.txid, [1u8; 32]);
        assert_eq!(att.status, "NOT_REDEEMED");
        assert_eq!(att.nabla_node_pk, [2u8; 32]);
        assert_eq!(att.nabla_tick, 42);
        assert_eq!(att.origin, None);
        assert_eq!(att.sender_registered_at_tick, 0);
        assert_eq!(att.txid_service, "hashmap");
        assert_eq!(att.oods_size, 17, "R53: the signed OODS size is copied 1:1");
        assert!(att.oods_healthy, "R53: the signed OODS verdict is copied 1:1");
        assert_eq!(att.origin_status, axiom_core_logic::types::OriginVouchStatus::Held,
            "§9p: the signed origin status is copied 1:1");
        // …and an UNHEALTHY verdict stays unhealthy (a converter that forces
        // or drops the bit would turn an eclipsed node's vouch into a settle).
        let mut sick = resp.clone();
        sick.oods_healthy = false;
        let mut body = Vec::new();
        ciborium::into_writer(&sick, &mut body).unwrap();
        let body_val: Value = ciborium::from_reader(body.as_slice()).unwrap();
        let mut bytes = Vec::new();
        ciborium::into_writer(&Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body_val)]), &mut bytes).unwrap();
        assert!(!parse_query_txid_attestation(&bytes).unwrap().oods_healthy, "R53: unhealthy copied 1:1");
    }

    /// §13 — the registration tick is SIGNED and mandatory: a response
    /// without `sender_registered_at_tick` must not decode into an
    /// attestation (no serde(default); a defaulted 0 would be a value the
    /// node never signed).
    #[test]
    fn query_txid_response_without_registration_tick_does_not_parse() {
        let resp = QueryTxidResponse {
            txid: [1u8; 32], status: "NOT_REDEEMED".to_string(), registered_by: Vec::new(),
            nabla_node_pk: vec![2u8; 32], nabla_signature: vec![3u8; 64], nabla_tick: 42,
            origin: None, sender_registered_at_tick: 0,
            txid_service: "hashmap".to_string(), nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
            oods_size: 0, oods_healthy: false,
            origin_status: axiom_core_logic::types::OriginVouchStatus::Unknown,
            claim_status: "UNCLAIMED".to_string(), completion_tick: None,
        };
        let mut body = Vec::new();
        ciborium::into_writer(&resp, &mut body).unwrap();
        // ForkSettlement §9h [R53] (W7a): the two OODS fields are SIGNED and
        // mandatory too — a response missing either must not decode. So is
        // the §9p `origin_status`.
        for field in ["sender_registered_at_tick", "oods_size", "oods_healthy", "origin_status"] {
            let mut body_val: Value = ciborium::from_reader(body.as_slice()).unwrap();
            match &mut body_val {
                Value::Map(m) => m.retain(|(k, _)| k.as_text() != Some(field)),
                _ => panic!("QueryTxidResponse encodes as a map"),
            }
            let env = Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body_val)]);
            let mut bytes = Vec::new();
            ciborium::into_writer(&env, &mut bytes).unwrap();
            assert!(parse_query_txid_attestation(&bytes).is_none(),
                "a response lacking the signed `{field}` must not decode");
        }
    }

    #[test]
    fn cheque_claim_response_parses_to_proof() {
        let proof = ChequeClaimProof {
            cheque_id: [8u8; 32],
            client_pk: [9u8; 32],
            k_tier: 3,
            wallet_address: "who@axiom.internal/3-0".to_string(),
            claim_sig: vec![5u8; 64],
            claim_tick: 7,
            nabla_node_pk: [1u8; 32],
            nabla_signature: vec![2u8; 64],
            nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(),
            nbc_commitment: Vec::new(),
        };
        let resp = RegisterChequeClaimResponse {
            status: "OK".to_string(),
            proof: Some(proof.clone()),
            error: String::new(),
                    sender_registered: true,
        };
        let mut body = Vec::new();
        ciborium::into_writer(&resp, &mut body).unwrap();
        let body_val: Value = ciborium::from_reader(body.as_slice()).unwrap();
        let env = Value::Map(vec![(
            Value::Text("RegisterChequeClaimResponse".into()),
            body_val,
        )]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&env, &mut bytes).unwrap();

        let got = parse_cheque_claim_proof(&bytes).expect("parses");
        assert_eq!(got.cheque_id, [8u8; 32]);
        assert_eq!(got.claim_tick, 7);
    }

    #[test]
    fn non_envelope_returns_none() {
        assert!(parse_query_txid_attestation(b"not cbor").is_none());
        assert!(parse_cheque_claim_proof(&[0xFF, 0xFF]).is_none());
    }

    // ── FSM tests ────────────────────────────────────────────────────────

    use crate::machine::{IoRequest, IoResult, Machine, StepResult};

    fn tagged(variant: &str, body: &[u8]) -> Vec<u8> {
        let body_val: Value = ciborium::from_reader(body).unwrap();
        let env = Value::Map(vec![(Value::Text(variant.into()), body_val)]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&env, &mut bytes).unwrap();
        bytes
    }

    fn query_resp(status: &str) -> Vec<u8> {
        let r = QueryTxidResponse {
            txid: [1u8; 32], status: status.to_string(), registered_by: Vec::new(),
            nabla_node_pk: vec![2u8; 32], nabla_signature: vec![3u8; 64], nabla_tick: 1,
            origin: None, sender_registered_at_tick: 0,
            txid_service: "hashmap".to_string(), nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
            // Unsigned fixture (never verifies) — no settled vouch is claimed.
            oods_size: 0, oods_healthy: false,
            origin_status: axiom_core_logic::types::OriginVouchStatus::Unknown,
            claim_status: "UNCLAIMED".to_string(),
            completion_tick: None,
        };
        let mut b = Vec::new(); ciborium::into_writer(&r, &mut b).unwrap();
        tagged("QueryTxidResponse", &b)
    }

    // ── YPX-010 §14: readiness must FAIL CLOSED ──

    /// A claim response with the readiness field genuinely ABSENT — what an
    /// older node, a truncated body, or a hand-rolled peer would send.
    fn claim_resp_without_readiness() -> Vec<u8> {
        // Build the map by hand and omit `sender_registered` entirely; a struct
        // literal cannot express "field missing".
        let proof = ChequeClaimProof {
            cheque_id: [1u8; 32], client_pk: [9u8; 32], k_tier: 3,
            wallet_address: "who@axiom.internal/3-0".to_string(), claim_sig: vec![5u8; 64],
            claim_tick: 1, nabla_node_pk: [1u8; 32], nabla_signature: vec![2u8; 64],
            nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
        };
        let mut pbuf = Vec::new();
        ciborium::into_writer(&proof, &mut pbuf).unwrap();
        let pval: ciborium::Value = ciborium::from_reader(pbuf.as_slice()).unwrap();
        let map = ciborium::Value::Map(vec![
            (ciborium::Value::Text("status".into()), ciborium::Value::Text("OK".into())),
            (ciborium::Value::Text("proof".into()), pval),
            (ciborium::Value::Text("error".into()), ciborium::Value::Text(String::new())),
            // sender_registered: DELIBERATELY ABSENT
        ]);
        let mut b = Vec::new();
        ciborium::into_writer(&map, &mut b).unwrap();
        tagged("RegisterChequeClaimResponse", &b)
    }

    #[test]
    fn ypx010_s14_absent_readiness_is_not_ready() {
        // Fail closed. An earlier draft defaulted absent to `true` so an older
        // node would not block a good cheque — backward-compat nobody asked
        // for, in the fail-OPEN direction, on the field that decides whether we
        // create a link we can never register. No evidence the sender
        // registered is NOT evidence that it did.
        let got = parse_cheque_claim_readiness(&claim_resp_without_readiness());
        assert_eq!(got, Some(false),
            "an absent sender_registered MUST read as NOT ready, never as permissive-unknown");
    }

    #[test]
    fn ypx010_s14_present_readiness_is_honoured() {
        // The control: a response that DOES carry the field must report it, or
        // the test above would pass against a parser hardwired to false.
        assert_eq!(parse_cheque_claim_readiness(&claim_resp()), Some(true));
    }

    fn claim_resp() -> Vec<u8> {
        let proof = ChequeClaimProof {
            cheque_id: [1u8; 32], client_pk: [9u8; 32], k_tier: 3,
            wallet_address: "who@axiom.internal/3-0".to_string(), claim_sig: vec![5u8; 64],
            claim_tick: 1, nabla_node_pk: [1u8; 32], nabla_signature: vec![2u8; 64],
            nbc_issuer_pk: Vec::new(), nbc_signature: Vec::new(), nbc_commitment: Vec::new(),
        };
        let r = RegisterChequeClaimResponse { status: "OK".to_string(), proof: Some(proof), error: String::new(), sender_registered: true };
        let mut b = Vec::new(); ciborium::into_writer(&r, &mut b).unwrap();
        tagged("RegisterChequeClaimResponse", &b)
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

    /// W7e-a — a REAL local CL5 run (the sdk-core fixture) for the receiver
    /// declaring `prior_sid` (zero = fresh), as the driver would deliver it,
    /// plus the commitment the k validators signed (the enforcing run).
    fn fixture_run(prior_sid: [u8; 32]) -> (crate::machine::Cl5Run, [u8; 32]) {
        use crate::redeem::test_fixture::{local_cl5_run, prior_state};
        let prior = prior_state(prior_sid);
        let (inputs, outputs, k_signed) =
            local_cl5_run(if prior_sid == [0u8; 32] { None } else { Some(&prior) });
        (crate::machine::Cl5Run {
            proof: vec![0xEE; 16], inputs: alloc::boxed::Box::new(inputs), outputs: alloc::boxed::Box::new(outputs),
        }, k_signed)
    }

    /// A fixture-shaped run carrying `proof` (for tests that stop before the register).
    fn run_with_proof(proof: Vec<u8>) -> crate::machine::Cl5Run {
        let (mut r, _) = fixture_run([0u8; 32]);
        r.proof = proof;
        r
    }

    fn witness_resp(ws: &WitnessSig, commitment: [u8; 32]) -> Vec<u8> {
        let mut sb = Vec::new(); ciborium::into_writer(ws, &mut sb).unwrap();
        let sig_val: Value = ciborium::from_reader(sb.as_slice()).unwrap();
        let pairs = vec![
            (Value::Text("witness_signature".into()), sig_val),
            (Value::Text("produced_state_id".into()), Value::Bytes(vec![0xAB; 32])),
            (Value::Text("commitment_hash".into()), Value::Bytes(commitment.to_vec())),
            (Value::Text("receiver_fact_chain".into()), Value::Bytes(vec![1, 2, 3])),
        ];
        let mut b = Vec::new(); ciborium::into_writer(&Value::Map(pairs), &mut b).unwrap();
        b
    }

    fn cfg_k1() -> RedeemConfig {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let bundle = axiom_core_logic::types::ChequeBundle { cheques: Vec::new(), fact_chain: None };
        let mut bundle_cbor = Vec::new();
        ciborium::into_writer(&bundle, &mut bundle_cbor).unwrap();
        RedeemConfig {
            stake_claim_tier: 0,
            declared_balance: 0,
            declared_hibernation_until: 0,
            declared_wall_clock_lock: 0,
            private_key: sk.to_bytes().to_vec(), public_key: pk.to_vec(),
            // KI#150: the register stamps the class DERIVED from the address —
            // a stub decodes no tier and is refused, so use a real Standard id.
            address: axiom_core_logic::wallet_id::generate_wallet_id("who@axiom.internal", "42", &pk).unwrap(),
            current_balance: 0, current_wallet_seq: 1, current_state_id: [0u8; 32],
            current_wall_clock_lock: 0, // §5.2.2c — fixture holds no stake lock
            current_hibernation: 0,
            current_emission_claimed_epoch: 0,
            current_stake_floor_until: 0,
            current_wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            cheque_bundle_cbor: bundle_cbor, txid: [1u8; 32], cheque_amount: 1_000,
            // KI#241 F-2: the fixture cheque's origin (the sender's tx is fixed,
            // so it is the same for every `fixture_run`).
            cheque_origin: Some(crate::redeem::test_fixture::local_cl5_run_with_origin(None).3),
            receiver_fact_chain_cbor: None,
            validators: vec![RedeemValidator { validator_id: [0u8; 32], email: "v0@axiom.internal".into() }],
            k: 1, core_id: [0u8; 32], is_dev_class: true,
            nabla_tcp_addresses: vec!["nabla-0:7300".into()],
            inbox_new: "maildir/inbox/new".into(), inbox_cur: "maildir/inbox/cur".into(),
            poll_interval_ms: 200, poll_max_rounds: 5,
            oods_attestation: None,
            prev_receipts: Vec::new(),
        }
    }

    /// S2 (Fable review 2026-10-01 F-1(b)): the machine runs hops in list
    /// order, so it seats the receiver's previous witnesses FIRST — a fresh
    /// first hop carries no sigs and Core CL5 refuses it. Stable within each
    /// group. Mutation-tested: deleting the partition in `new` turns this red.
    #[test]
    fn previous_witnesses_are_dispatched_first() {
        let mut c = cfg_k1();
        let v = |b: u8| RedeemValidator { validator_id: [b; 32], email: alloc::format!("v{b}@axiom.internal") };
        c.validators = vec![v(1), v(2), v(3), v(4), v(5)];
        let witness = |b: u8| axiom_core_logic::types::WitnessSig {
            validator_id: [b; 32], validator_pk: vec![b; 32], vbc_bundle: None,
            carrier_type: String::new(), carrier_address: String::new(), signature: vec![],
            execution_proof: vec![], proof_type: 0, availability_attestation: None,
            validator_hints: vec![], fact_signature: None, checkpoint_sig: None,
            receipt_signature: None, receipt_commitment_sig: None, rate_bps: 0, slot_amount: 0,
        };
        let mut r = axiom_core_logic::receipt::build_send_receipt(axiom_core_logic::receipt::SendReceiptInputs {
            txid: [0; 32], state_hash: [0; 32], produced_state_id: [0; 32], new_wallet_seq: 1,
            commitment_hash: [0; 32], epoch: 0, witness_sigs: vec![], required_k: 3, core_id: [0; 32],
            is_dev_class: true, oods_flag: None, confidence_index: None,
        });
        r.witness_sigs = vec![witness(4), witness(2), witness(5)];
        c.prev_receipts = vec![r];
        let m = RedeemMachine::new(c);
        let order: Vec<u8> = m.cfg.validators.iter().map(|v| v.validator_id[0]).collect();
        assert_eq!(order, vec![2, 4, 5, 1, 3], "witnesses first (caller order kept), then the rest");
        // A first-time receiver (no receipt): the caller's order, untouched.
        let mut c = cfg_k1();
        c.validators = vec![v(1), v(2), v(3)];
        let m = RedeemMachine::new(c);
        let order: Vec<u8> = m.cfg.validators.iter().map(|v| v.validator_id[0]).collect();
        assert_eq!(order, vec![1, 2, 3]);
    }

    #[test]
    fn full_redeem_round_credits_balance() {
        // W7e-a: the receiver declares a PRIOR state; the validators' commitment
        // is the enforcing run's over that state.
        let mut c = cfg_k1();
        c.current_state_id = [0x77; 32];
        let (run, k_signed) = fixture_run([0x77; 32]);
        let mut m = RedeemMachine::new(c);
        // Start → query-txid
        assert!(matches!(m.step(None), StepResult::Yield(IoRequest::NablaTcp { .. })));
        // query-txid NOT_REDEEMED → cheque-claim
        assert!(matches!(
            m.step(Some(IoResult::NablaTcp(Ok(query_resp("NOT_REDEEMED"))))),
            StepResult::Yield(IoRequest::NablaTcp { .. })
        ));
        // cheque-claim OK → RunCl5
        assert!(matches!(
            m.step(Some(IoResult::NablaTcp(Ok(claim_resp())))),
            StepResult::Yield(IoRequest::RunCl5 { .. })
        ));
        // CL5 proof → deliver hop 0 (typed RedeemRequestEnvelope, UMP-wrapped)
        match m.step(Some(IoResult::Cl5Done(Ok(run)))) {
            StepResult::Yield(IoRequest::DeliverToValidator { validator_email, payload }) => {
                assert_eq!(validator_email, "v0@axiom.internal");
                // decode as ANTIE would: UmpEnvelope::Plain → RedeemRequestEnvelope
                let env = axiom_core_logic::envelope::UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env {
                    axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                let req: RedeemRequestEnvelope = ciborium::from_reader(inner.as_slice()).unwrap();
                assert_eq!(req.cl5_execution_proof, vec![0xEE; 16]);
                assert_eq!(req.receiver_sig.len(), 64);
                assert!(req.txid_attestation.is_some());
                assert!(req.cheque_claim_proof.is_some());
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        // delivered → list → read → rename → Done(credited)
        assert!(matches!(m.step(Some(IoResult::Delivered(Ok(())))), StepResult::Yield(IoRequest::StorageList { .. })));
        assert!(matches!(
            m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()])))),
            StepResult::Yield(IoRequest::StorageRead { .. })
        ));
        assert!(matches!(
            m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0), k_signed)))))),
            StepResult::Yield(IoRequest::StorageRename { .. })
        ));
        // k sigs reached → post-redeem Nabla register (advance receiver SMT).
        // Faithful receipts (2026-07-07): the register's K3Receipt must ship
        // the CANONICAL commitment inputs (finalizer state_hash / wallet_seq /
        // commitment_hash + protocol txid) — the legacy skeleton has no
        // seq-proof weight. Fails with the pre-fix `&[]` receipt.
        let outcome_receipt_check: axiom_core_logic::nabla_wire::K3Receipt =
            match m.step(Some(IoResult::StorageRename(Ok(())))) {
                StepResult::Yield(IoRequest::NablaTcp { payload, .. }) => {
                    assert!(!payload.is_empty(), "register payload must be the typed WireMessage");
                    match ciborium::from_reader::<axiom_core_logic::nabla_wire::WireMessage, _>(
                        payload.as_slice(),
                    )
                    .unwrap()
                    {
                        axiom_core_logic::nabla_wire::WireMessage::Register(reg, _) => {
                            assert_eq!(reg.tx_hash, [1u8; 32], "register keys on the PROTOCOL txid");
                            assert_eq!(reg.receipt.new_wallet_seq, 1, "canonical wallet_seq");
                            assert_eq!(
                                reg.receipt.commitment_hash, k_signed,
                                "canonical commitment_hash from the finalizer response",
                            );
                            // W7e-a: the register carries the VERIFIED redeem leg,
                            // whose preimage recomputes the k-signed commitment.
                            let p = reg.preimage.redeem_preimage()
                                .expect("a redeem registers a Redeem leg with its RedeemPreimage");
                            assert_eq!(p.consumed_state_id, [0x77; 32], "the declared prior state");
                            assert_eq!(p.commitment_hash(), k_signed);
                            assert_ne!(
                                reg.receipt.state_hash, [0u8; 32],
                                "canonical state_hash — the skeleton's zeros have no seq-proof weight",
                            );
                            reg.receipt
                        }
                        other => panic!("expected WireMessage::Register, got {other:?}"),
                    }
                }
                other => panic!("expected NablaTcp register, got {other:?}"),
            };
        // RegisterAck → fetch FACT confirmation.
        match m.step(Some(IoResult::NablaTcp(Ok(register_ack())))) {
            StepResult::Yield(IoRequest::NablaTcp { .. }) => {}
            other => panic!("expected NablaTcp fact-confirm, got {other:?}"),
        }
        // FactConfirmResponse → Done(credited, registered).
        match m.step(Some(IoResult::NablaTcp(Ok(fact_confirm_resp())))) {
            StepResult::Done(o) => {
                assert!(o.registered);
                assert_eq!(o.redeem_leg_refusal, None);
                // W7e: the ack's provenance reaches the outcome (the caller records it).
                assert_eq!(o.provenance, Some(crate::types::NablaProvenance::Held(vec![[0xCD; 32]])));
                assert_eq!(o.new_balance, 1_000); // 0 + 1000 - 0 fee
                assert_eq!(o.produced_state_id, vec![0xAB; 32]);
                assert!(!o.receipt_cbor.is_empty());
                assert!(!o.fact_chain_cbor.is_empty());
                // ONE receipt per round: the outcome's canonical receipt and
                // the register's K3Receipt must agree on the signed inputs.
                let stored: axiom_core_logic::types::Receipt =
                    ciborium::from_reader(o.receipt_cbor.as_slice()).unwrap();
                assert_eq!(stored.state_hash, outcome_receipt_check.state_hash);
                assert_eq!(stored.new_wallet_seq, outcome_receipt_check.new_wallet_seq);
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    /// `{ "RegisterAck": { .. } }` — success variant (no status field).
    fn register_ack() -> Vec<u8> {
        // W7e: carries a Held provenance in Nabla's serde shape (bytes form here).
        let held = Value::Map(vec![(Value::Text("Held".into()), Value::Array(vec![Value::Bytes(vec![0xCD; 32])]))]);
        let ack = Value::Map(vec![
            (Value::Text("new_state".into()), Value::Bytes(vec![0xAB; 32])),
            (Value::Text("provenance".into()), held),
        ]);
        let top = Value::Map(vec![(Value::Text("RegisterAck".into()), ack)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&top, &mut buf).unwrap();
        buf
    }

    /// Minimal usable `FactConfirmResponse` envelope.
    fn fact_confirm_resp() -> Vec<u8> {
        let body = Value::Map(vec![
            (Value::Text("nabla_signature".into()), Value::Bytes(vec![0xAA; 64])),
            (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![0xBB; 32])),
        ]);
        let env = Value::Map(vec![(Value::Text("FactConfirmResponse".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&env, &mut buf).unwrap();
        buf
    }

    /// YPX-022 §2.2.2 (live-gate class of bug #2): a redeem configured with the
    /// wallet's cached OODS reading must carry it into BOTH the local CL5 run
    /// (attestation-input parity — else the client self-rejects its own
    /// hibernation-exit completion) and the redeem envelope (Core's gate), and
    /// the locally-built receipt must mirror the flag Core binds into the
    /// k-signed commitment. Fails with the pre-fix hardcoded `None`s.
    #[test]
    fn redeem_carries_oods_reading_into_cl5_and_envelope() {
        use axiom_core_logic::types::NablaOodsAttestation;
        let att = NablaOodsAttestation {
            oods_size: 9, tick: 42, baseline_size: 10, baseline_tick: 40,
            nabla_node_pk: [7u8; 32],
            nabla_signature: vec![1u8; 64],
            nbc_issuer_pk: vec![2u8; 8],
            nbc_signature: vec![3u8; 8],
            nbc_commitment: vec![4u8; 8],
        };
        let mut cfg = cfg_k1();
        cfg.oods_attestation = Some(att.clone());
        let mut m = RedeemMachine::new(cfg);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaTcp(Ok(query_resp("NOT_REDEEMED")))));
        // cheque-claim OK → RunCl5 must carry the reading (CBOR).
        match m.step(Some(IoResult::NablaTcp(Ok(claim_resp())))) {
            StepResult::Yield(IoRequest::RunCl5 { oods_attestation_cbor, .. }) => {
                let b = oods_attestation_cbor
                    .expect("RunCl5 must carry the OODS reading (§2.2.2 exit gate)");
                let carried: NablaOodsAttestation =
                    ciborium::from_reader(b.as_slice()).unwrap();
                assert_eq!(carried.oods_size, 9);
            }
            other => panic!("expected RunCl5, got {other:?}"),
        }
        // CL5 proof → the envelope must carry the same reading.
        let (run, k_signed) = fixture_run([0u8; 32]);
        match m.step(Some(IoResult::Cl5Done(Ok(run)))) {
            StepResult::Yield(IoRequest::DeliverToValidator { payload, .. }) => {
                let env = axiom_core_logic::envelope::UmpEnvelope::from_cbor(&payload).unwrap();
                let inner = match env {
                    axiom_core_logic::envelope::UmpEnvelope::Plain { ump_bytes } => ump_bytes,
                    _ => panic!("expected Plain"),
                };
                let req: RedeemRequestEnvelope = ciborium::from_reader(inner.as_slice()).unwrap();
                let carried = req.oods_attestation
                    .expect("redeem envelope must carry the OODS reading (§2.2.2 exit gate)");
                assert_eq!(carried.tick, 42);
            }
            other => panic!("expected deliver, got {other:?}"),
        }
        // drive to Done — the local receipt must mirror Core's stamped flag.
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0), k_signed))))));
        let _ = m.step(Some(IoResult::StorageRename(Ok(()))));
        let _ = m.step(Some(IoResult::NablaTcp(Ok(register_ack()))));
        match m.step(Some(IoResult::NablaTcp(Ok(fact_confirm_resp())))) {
            StepResult::Done(o) => {
                let receipt: axiom_core_logic::types::Receipt =
                    ciborium::from_reader(o.receipt_cbor.as_slice()).unwrap();
                let flag = receipt.oods_flag
                    .expect("local receipt must mirror the Core-stamped oods_flag");
                assert_eq!(flag.oods_size, 9);
                assert!(flag.healthy, "9·3 ≥ 10 ⇒ healthy");
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[test]
    fn already_redeemed_is_fatal() {
        let mut m = RedeemMachine::new(cfg_k1());
        let _ = m.step(None);
        match m.step(Some(IoResult::NablaTcp(Ok(query_resp("REDEEMED"))))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err on REDEEMED, got {other:?}"),
        }
    }

    #[test]
    fn empty_cl5_proof_is_fatal() {
        let mut m = RedeemMachine::new(cfg_k1());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaTcp(Ok(query_resp("NOT_REDEEMED")))));
        let _ = m.step(Some(IoResult::NablaTcp(Ok(claim_resp()))));
        match m.step(Some(IoResult::Cl5Done(Ok(run_with_proof(Vec::new()))))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err on empty CL5, got {other:?}"),
        }
    }

    /// W7e-a — the declared state is NOT what the validators consumed (their
    /// commitment binds 0x77, the wallet declares 0x78): the leg does not
    /// verify, so the machine NEVER yields a register — it finishes
    /// unregistered with the structured refusal on the outcome (the caller
    /// still commits the k-signed redeem). MUTATION: skip
    /// `redeem_preimage_matches` in `verify_redeem_leg` → red (a register is
    /// yielded).
    #[test]
    fn unverifiable_redeem_leg_is_never_registered() {
        let mut c = cfg_k1();
        c.current_state_id = [0x78; 32];
        let (mut run, k_signed) = fixture_run([0x77; 32]); // validators consumed 0x77
        run.proof = vec![0xEE; 16];
        let mut m = RedeemMachine::new(c);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaTcp(Ok(query_resp("NOT_REDEEMED")))));
        let _ = m.step(Some(IoResult::NablaTcp(Ok(claim_resp()))));
        let _ = m.step(Some(IoResult::Cl5Done(Ok(run))));
        let _ = m.step(Some(IoResult::Delivered(Ok(()))));
        let _ = m.step(Some(IoResult::StorageList(Ok(vec!["r".to_string()]))));
        let _ = m.step(Some(IoResult::StorageRead(Ok(Some(witness_resp(&dummy_ws(0), k_signed))))));
        match m.step(Some(IoResult::StorageRename(Ok(())))) {
            StepResult::Done(o) => {
                assert!(!o.registered, "an unverifiable leg is never registered");
                let why = o.redeem_leg_refusal.expect("the refusal is reported");
                assert!(why.contains("redeem leg does not reproduce the validators' commitment"), "{why}");
                assert_eq!(o.new_balance, 1_000, "the k-signed redeem is still returned for commit");
            }
            other => panic!("expected Done without a register, got {other:?}"),
        }
    }

    // ── ForkSettlement wave 5 (R21 + settles_in) — tests 17–18 ──

    fn origin_for(amount: u64) -> (axiom_core_logic::types::WitnessPreimage, u64, [u8; 32]) {
        let p = axiom_core_logic::types::WitnessPreimage {
            consumed_state_id: [0x31; 32], client_pk: [0xA1; 32], wallet_seq: 7,
            receiver_wallet_id: "receiver@test.com#42".into(), amount, nonce: 99,
        };
        let t = p.txid(500);
        (p, 500, t)
    }

    fn att_at(t: [u8; 32], p: &axiom_core_logic::types::WitnessPreimage, reg: u64, tick: u64) -> NablaTxidAttestation {
        NablaTxidAttestation {
            txid: t, status: "NOT_REDEEMED".into(), nabla_tick: tick,
            origin: Some(axiom_core_logic::types::OriginRecord {
                preimage: p.clone(), epoch: 500, kind: axiom_core_logic::types::LegKind::Send }),
            sender_registered_at_tick: reg,
            // R53 (W7a): the vouching node was OODS-healthy — a genuine vouch.
            oods_size: 10, oods_healthy: true,
            // §9p: a vouching node signs Vouched with its origin.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            ..Default::default()
        }
    }

    /// Drive Start + the query phase with `answers` (one per address, in
    /// order); return the attestation the machine carries into the claim/CL5.
    fn drive_query(t: [u8; 32], answers: &[NablaTxidAttestation], real_class: bool) -> (RedeemMachine, NablaTxidAttestation) {
        let mut c = cfg_k1();
        c.txid = t;
        c.is_dev_class = !real_class;
        c.nabla_tcp_addresses = (0..answers.len()).map(|i| alloc::format!("n{i}:7300")).collect();
        let mut m = RedeemMachine::new(c);
        m.test_accept_unverified = true; // plan A8 seam — unsigned fixtures
        let mut step = m.step(None);
        let mut i = 0;
        loop {
            match step {
                StepResult::Yield(IoRequest::NablaTcp { payload, .. }) if m.phase == Phase::AwaitQueryTxid => {
                    let _ = payload;
                    step = m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&answers[i])))));
                    i += 1;
                }
                StepResult::Yield(IoRequest::NablaTcp { .. }) => break, // → cheque-claim
                other => panic!("unexpected step {other:?}"),
            }
        }
        let carried: NablaTxidAttestation = ciborium::from_reader(m.txid_attestation_cbor.as_slice()).unwrap();
        (m, carried)
    }

    /// Test 17 — R21 (§9k): node A settling + node B SETTLED → NOT settled,
    /// A's (settling) attestation is carried; A and B both settled → the
    /// first settled is carried; a LONE settled answer is never carried (a
    /// retryable refusal). Mutation: first verified settled answer wins → red.
    #[test]
    fn redeem_machine_carries_settled_only_when_nodes_agree() {
        let (p, _, t) = origin_for(5);
        let (_, carried) = drive_query(t, &[att_at(t, &p, 1_000, 1_100), att_at(t, &p, 1_000, 1_250)], true);
        assert_eq!(carried.nabla_tick, 1_100, "disagreement → the NOT-settled answer is carried into CL5");
        let (m, carried) = drive_query(t, &[att_at(t, &p, 1_000, 1_250), att_at(t, &p, 1_000, 1_300)], true);
        assert_eq!(carried.nabla_tick, 1_250, "two agreeing settled answers → the first is carried");
        assert_eq!(m.origin_settlement, crate::types::OriginSettlement::Settled);
        // A lone settled answer (one address): nothing carryable → retry, never a false settled.
        let mut c = cfg_k1();
        c.txid = t;
        c.nabla_tcp_addresses = alloc::vec!["n0:7300".into()];
        let mut m = RedeemMachine::new(c);
        m.test_accept_unverified = true;
        let _ = m.step(None);
        match m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&att_at(t, &p, 1_000, 1_300)))))) {
            StepResult::Err(e) => assert_eq!(e.code, ErrorCode::NetworkTimeout),
            other => panic!("a lone settled answer must not be carried, got {other:?}"),
        }
    }

    /// Test 18 — the outcome reports the settle state of the carried
    /// attestation (never delays). Mutation: always report `Settled` → red.
    #[test]
    fn redeem_outcome_reports_settles_in() {
        let (p, _, t) = origin_for(5);
        // Both settling: min remaining is carried (200 − 150 = 50).
        let (m, carried) = drive_query(t, &[att_at(t, &p, 1_000, 1_100), att_at(t, &p, 1_000, 1_150)], true);
        assert_eq!(carried.nabla_tick, 1_150);
        assert_eq!(m.origin_settlement, crate::types::OriginSettlement::SettlesIn(50));
        let (m, _) = drive_query(t, &[att_at(t, &p, 1_000, 1_300), att_at(t, &p, 1_000, 1_310)], true);
        assert_eq!(m.origin_settlement, crate::types::OriginSettlement::Settled);
        let (m, _) = drive_query(t, &[att_at(t, &p, 0, 1_300)], true);
        assert_eq!(m.origin_settlement, crate::types::OriginSettlement::Unvouched);
        // Without the seam (real Core pre-verify) an unsigned attestation vouches nothing.
        let mut c = cfg_k1();
        c.txid = t;
        let mut m = RedeemMachine::new(c);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaTcp(Ok(crate::machines::test_query_txid_response(&att_at(t, &p, 1_000, 1_300))))));
        assert_eq!(m.origin_settlement, crate::types::OriginSettlement::Unvouched);
    }
}
