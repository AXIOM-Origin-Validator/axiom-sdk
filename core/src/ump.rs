//! Typed UMP payload construction — the ONLY sanctioned way to build a
//! wire payload in the browser / WASM SDK path.
//!
//! Every wire payload is a **typed `core/logic` struct**
//! ([`WitnessRequest`], [`RedeemRequestEnvelope`], …) serialized with
//! ciborium and wrapped in a [`UmpEnvelope`]. There is NO hand-rolled
//! `ciborium::Value::Map` here — the struct *is* the schema, and the
//! wire bytes are exactly `ciborium::into_writer(&TypedStruct, …)`.
//!
//! ANTIE on the validator side decodes symmetrically:
//! `UmpEnvelope::from_cbor(bytes)` → `Plain { ump_bytes }` →
//! `ciborium::from_reader::<WitnessRequest>(ump_bytes)`. The round-trip
//! tests in this module mirror that exact decode, so a construction bug
//! is caught locally instead of as a silent reject at the next hop.
//!
//! This is the antithesis of the imperative `axiom_sdk::send` builders
//! that hand-roll a `Value::Map` and then round-trip it through the
//! typed struct as a *drift guard*. Here the typed struct is built
//! directly — there is no intermediate Map to drift from.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::envelope::UmpEnvelope;
use axiom_core_logic::types::{
    ChequeBundle, ChequeClaimProof, FactChain, NablaTxidAttestation, RedeemRequestEnvelope,
    Transaction, TxKind, ValidatorHint, WalletState, WitnessRequest, WitnessSig,
};

use crate::errors::{ErrorCode, SdkError, SdkResult};

/// Serialize a typed [`WitnessRequest`] and wrap it in a plaintext UMP
/// envelope. The returned bytes are what the carrier ships and what
/// ANTIE `UmpEnvelope::from_cbor`s then decodes as a `WitnessRequest`.
pub fn witness_request_to_ump(req: &WitnessRequest) -> SdkResult<Vec<u8>> {
    wrap_plain(req)
}

/// Serialize a typed [`RedeemRequestEnvelope`] and wrap it in a
/// plaintext UMP envelope. Symmetric to [`witness_request_to_ump`].
pub fn redeem_envelope_to_ump(req: &RedeemRequestEnvelope) -> SdkResult<Vec<u8>> {
    wrap_plain(req)
}

/// Serialize any typed wire struct and wrap the bytes in
/// `UmpEnvelope::Plain`. The single owner of "typed struct → UMP wire
/// bytes" for the browser path.
fn wrap_plain<T: serde::Serialize>(value: &T) -> SdkResult<Vec<u8>> {
    let mut ump_bytes = Vec::new();
    ciborium::into_writer(value, &mut ump_bytes).map_err(|e| {
        SdkError::fatal(
            ErrorCode::InternalError,
            format!("UMP inner CBOR encode failed: {e}"),
        )
    })?;
    let env = UmpEnvelope::Plain { ump_bytes };
    env.to_cbor().ok_or_else(|| {
        SdkError::fatal(ErrorCode::InternalError, "UmpEnvelope CBOR encode failed")
    })
}

/// Build the typed genesis-claim [`Transaction`] (a signed self-send
/// with `kind = TxKind::GenesisClaim`).
///
/// Mirrors the imperative `axiom_sdk::send::fund_genesis` TX assembly,
/// but constructs the typed struct directly — no CBOR Map. The
/// `consumed_state_id` is the wallet's genesis state id
/// (`compute_genesis_state_id`), `wallet_seq` is fixed at 1 (first TX),
/// and sender == receiver (self-send).
///
/// `core_id` is `BLAKE3(elf_bytes)` for the canonical Core ELF this
/// client runs — Core CL2 fast-rejects on `CoreIdMismatch` if it
/// disagrees with the validator's.
#[allow(clippy::too_many_arguments)]
pub fn build_genesis_claim_transaction(
    private_key: &[u8],
    public_key: &[u8],
    address: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    core_id: [u8; 32],
    // §5.2.3 — the SUBSIDY TIER. 0 = the ordinary §17.11 genesis airdrop
    // (what every pre-existing caller means); 2 = Foundation, 3 = Community.
    //
    // ⚠ THE TIER SELECTS THE `TxKind`, and Core pins each kind to its own
    // amount. A tier-3 amount sent as a plain `GenesisClaim` is refused with
    // `GenesisClaimInvalidAmount` — measured from a real browser claim on
    // 2026-09-07, before this parameter existed.
    stake_claim_tier: u8,
) -> SdkResult<Transaction> {
    use ed25519_dalek::Signer;

    // Tier from the wallet's own address — the genesis state_id is per-tier
    // (§10.5), and this is a self-send at `address`.
    let (k, proof_type) = axiom_core_logic::wallet_id::extract_security_level(address)
        .map_err(|_| SdkError::fatal(ErrorCode::InvalidRecipient, "bad sender wallet_id tier"))?;
    let consumed_state_id: [u8; 32] = crate::send::compute_genesis_state_id(public_key, k, proof_type)
        .as_slice()
        .try_into()
        .map_err(|_| {
            SdkError::fatal(ErrorCode::InternalError, "genesis state_id not 32 bytes")
        })?;

    // ── §5.2.3 the tier selects the kind — MIRRORS `axiom_sdk::send` ────────
    //
    // ONE mapping, stated the same way in both drivers (`sdk/client/src/send.rs`
    // does exactly this). A browser claim that skipped it built a plain
    // GenesisClaim carrying a tier-3 AMOUNT, and Core refused it with
    // `GenesisClaimInvalidAmount`: the kind and the amount are pinned to each
    // other, so signalling the tier only at the register is not enough.
    let claim_kind = crate::send::claim_kind_for_tier(stake_claim_tier);

    // Byte-exact signing message — Core's builder (KI#55). ⚠ THE DISCRIMINANT IS
    // BOUND for every claim kind, so an intermediary cannot RE-LABEL the claim
    // after signing — relabelling is how a tier-3 claim would become a tier-2 draw.
    let signing_message = crate::send::signing_message(
        &consumed_state_id,
        1,
        address,
        address,
        amount,
        reference,
        nonce,
        epoch,
        None,
        claim_kind.clone(),
    );

    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let client_sig = signing_key.sign(&signing_message).to_bytes().to_vec();


    Ok(Transaction {
        consumed_state_id,
        client_pk: public_key.to_vec(),
        sender_wallet_id: String::from(address),
        wallet_seq: 1,
        receiver_wallet_id: String::from(address),
        receiver_address: None,
        amount,
        reference: String::from(reference),
        nonce,
        epoch,
        client_sig,
        core_id,
        kind: claim_kind,
        ..Default::default()
    })
}

/// Build the typed [`Transaction`] for a normal send (`kind = Normal`).
/// Mirrors [`build_genesis_claim_transaction`] but with the wallet's real
/// `consumed_state_id` + `wallet_seq`, a distinct receiver, and no genesis
/// bind in the signing message.
#[allow(clippy::too_many_arguments)]
pub fn build_send_transaction(
    private_key: &[u8],
    public_key: &[u8],
    sender_address: &str,
    receiver_wallet_id: &str,
    receiver_address: Option<String>,
    consumed_state_id: [u8; 32],
    wallet_seq: u64,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    core_id: [u8; 32],
    // YPX-001 §1.5.1 — `Some` only on a scar-consent re-initiation.
    scar_passcode: Option<u32>,
) -> SdkResult<Transaction> {
    use ed25519_dalek::Signer;

    // Normal send: no kind bind (Core's builder, KI#55).
    let signing_message = crate::send::signing_message(
        &consumed_state_id,
        wallet_seq,
        sender_address,
        receiver_wallet_id,
        amount,
        reference,
        nonce,
        epoch,
        None,
        TxKind::Normal,
    );
    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let client_sig = ed25519_dalek::SigningKey::from_bytes(&sk_bytes)
        .sign(&signing_message)
        .to_bytes()
        .to_vec();

    Ok(Transaction {
        consumed_state_id,
        client_pk: public_key.to_vec(),
        sender_wallet_id: String::from(sender_address),
        wallet_seq,
        receiver_wallet_id: String::from(receiver_wallet_id),
        receiver_address,
        amount,
        reference: String::from(reference),
        nonce,
        epoch,
        client_sig,
        core_id,
        kind: TxKind::Normal,
        // YPX-001 §1.5.1: the receiver's consent token on a re-initiated
        // scarred send. Outside the signing message by design (it is a
        // consent token verified against Lambda storage, not
        // client-authenticated data) and outside compute_txid, so the
        // re-initiated tx keeps the SAME txid.
        scar_passcode,
        ..Default::default()
    })
}

/// Build the typed [`Transaction`] for a heal-family round. Two modes via
/// `burn_target` on a `kind = Heal` round:
/// `None` = CLARA TX_HEAL (re-anchor a poisoned state: `kind = Heal`,
/// self-send, `is_heal` bind); `Some(tx_id)` = scar-burn (resolve the scarred
/// FACT link `tx_id`) in the YPX-001 §1.5.4 shape — `receiver = BURN_ADDRESS`,
/// `kind = Normal`, no heal bind — the only shape Nabla's provenance burn exit
/// can recognise (only `receiver_wallet_id` is k-bound at Nabla).
/// ⚠ Corrected 2026-10-01 (KI#241 F-2b, RULE 3 shape 7): this said "receiver ==
/// sender here even for burn (the post-fix shape; NOT BURN_ADDRESS)" because
/// the depth-gate exemption was `is_heal && sender==receiver` only. Core now
/// exempts the `BURN_ADDRESS`+target burn too (F-9.4, `validation.rs` Step
/// 0b'), and the self-send burn made every browser burn invisible to Nabla.
/// (The native SDK keeps the self-send as a depth-refused FALLBACK —
/// `sdk/client/src/heal.rs::ScarBurnShape`; the browser round has none: it runs
/// against the rotated Core only.)
#[allow(clippy::too_many_arguments)]
pub fn build_heal_transaction(
    private_key: &[u8],
    public_key: &[u8],
    address: &str,
    consumed_state_id: [u8; 32],
    wallet_seq: u64,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    core_id: [u8; 32],
    burn_target: Option<[u8; 32]>,
    // YPX-020: the self-send kind. `TxKind::Heal` covers CLARA TX_HEAL +
    // scar-burn (both `is_heal` bound); `TxKind::HalReanchor`/`HalComplete`
    // are the dead-overlap re-anchor / hibernation-clear self-sends, which
    // are NOT `is_heal` and instead carry the kind-specific HAL bind.
    kind: TxKind,
    // YPX-022 RECALL: the recalled (failed sub-quorum) send's txid. Core CL2
    // requires `att.txid == recall_target_tx_id` (bound via the Nabla
    // attestation's equality, not the signing message). `None` for every
    // non-recall kind.
    recall_target_tx_id: Option<[u8; 32]>,
) -> SdkResult<Transaction> {
    use ed25519_dalek::Signer;

    // KI#241 F-2b — a scar burn is the YPX-001 §1.5.4 BURN_ADDRESS shape.
    let scar_burn = burn_target.is_some() && matches!(kind, TxKind::Heal);
    let receiver: &str = if scar_burn { axiom_core_logic::types::BURN_ADDRESS } else { address };
    let kind = if scar_burn { TxKind::Normal } else { kind };
    // Heal → AXIOM_HEAL_BIND; HAL re-anchor / RECALL / pool claims → their own
    // bind; a scar burn (Normal) → none. Core's OWN builder (KI#55), so the
    // message cannot drift from compute_signing_message (validation.rs).
    let signing_message = crate::send::signing_message(
        &consumed_state_id,
        wallet_seq,
        address,
        receiver,
        amount,
        reference,
        nonce,
        epoch,
        burn_target,
        kind.clone(),
    );
    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let client_sig = ed25519_dalek::SigningKey::from_bytes(&sk_bytes)
        .sign(&signing_message)
        .to_bytes()
        .to_vec();

    Ok(Transaction {
        consumed_state_id,
        client_pk: public_key.to_vec(),
        sender_wallet_id: String::from(address),
        wallet_seq,
        receiver_wallet_id: String::from(receiver),
        receiver_address: None,
        amount,
        reference: String::from(reference),
        nonce,
        epoch,
        client_sig,
        burn_target_tx_id: burn_target,
        core_id,
        kind,
        recall_target_tx_id,
        ..Default::default()
    })
}

/// Build the typed [`RedeemRequestEnvelope`] — the **canonical
/// construction site** (Rule 2 of `scripts/check_typed_wire_drift.sh`).
/// The `RedeemMachine` assembles the inputs and calls here; it must NOT
/// construct the struct literal itself. `fact_witness_sigs` carries the
/// accumulated witness sigs from the redeem round (also its S-ABR overlap
/// carrier at a fresh validator); `prev_receipts` is the receiver's LAST
/// k-signed receipt — `[]` for a first-time receiver — which Core CL5 anchors
/// the declared `current_state` to (Fable review 2026-10-01 F-1(b)).
///
/// ⚠ WRONG READING, corrected 2026-10-01 (RULE 0 §4): this builder set
/// `overlapped_signatures: Vec::new()` with the note "redeem has no S-ABR
/// overlap". YP §17.3.1.4 says redeem S-ABR is identical to the send path's; the
/// field was a ghost nothing could verify. It is replaced by `prev_receipts`.
#[allow(clippy::too_many_arguments)]
pub fn build_redeem_envelope(
    cheque_bundle: ChequeBundle,
    receiver_pk: Vec<u8>,
    current_state: WalletState,
    receiver_sig: Vec<u8>,
    cl5_execution_proof: Vec<u8>,
    receiver_fact_chain: Option<FactChain>,
    txid_attestation: Option<NablaTxidAttestation>,
    cheque_claim_proof: Option<ChequeClaimProof>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    fact_witness_sigs: Vec<WitnessSig>,
    prev_receipts: Vec<axiom_core_logic::types::Receipt>,
) -> RedeemRequestEnvelope {
    RedeemRequestEnvelope {
        request_id: String::new(),
        oods_attestation,
        cheque_bundle,
        receiver_pk,
        current_state: Some(current_state),
        prev_receipts,
        receiver_sig,
        validator_hints: Vec::new(),
        receiver_fact_chain,
        cl5_execution_proof,
        txid_attestation,
        cheque_claim_proof,
        fact_witness_sigs,
    }
}

/// Assemble the typed [`WitnessRequest`] for one hop of the genesis
/// k-witness round.
///
/// `overlapped_signatures` carries the accumulated [`WitnessSig`]s from
/// prior validators in this round (empty on the first hop). The CL1
/// execution proof is mandatory — Lambda rejects an empty proof per
/// CLAUDE.md §15. Genesis has no prior receipts and no sender FACT
/// chain, so those are empty / `None`.
///
/// Thin wrapper of [`build_witness_request`] with genesis defaults.
/// The compile-time field-presence guarantee comes from the wrapper —
/// if a new field is added to `WitnessRequest`, the compiler tells
/// `build_witness_request` and from there every caller, including
/// this wrapper.
pub fn build_genesis_witness_request(
    transaction: Transaction,
    overlapped_signatures: Vec<WitnessSig>,
    offered_fee: u64,
    cl1_execution_proof: Vec<u8>,
    validator_hints: Vec<ValidatorHint>,
) -> WitnessRequest {
    build_witness_request(
        transaction,
        overlapped_signatures,
        Vec::new(),    // prev_receipts — genesis has none
        0,             // claimed_balance_for_sabr — genesis from zero
        0,             // claimed_hibernation_until — genesis is never hibernating
        0,             // claimed_wall_clock_lock — a genesis wallet holds no stake lock (§5.2.2c)
        0,             // claimed_emission_claimed_epoch — a genesis wallet has never claimed (§4.2a)
        0,             // claimed_stake_floor_until — a genesis claim is the first tx; no floor (§6b.13)
        axiom_core_logic::types::WalletFormat::CURRENT, // claimed_wallet_format (§6b.13)
        offered_fee,
        validator_hints,
        None,          // sender_fact_chain — genesis has no prior chain
        cl1_execution_proof,
        None,          // nabla_hint — genesis sets in Nabla register, not witness
        None,          // clara_attestation — no CLARA recovery on genesis
        None,          // oods_attestation — genesis claim carries no reading (YPX-021 Phase 1)
        None,          // recall_attestation — genesis is not a recall (YPX-022)
        None,          // fob_claim_attestation — genesis is not a fee claim (§10.0)
        None,          // claimant_vbc — §17.11 airdrop is not a subsidy claim
        None,          // vbc_request — genesis is not a certificate request
        Vec::new(),    // fact_certificates — no chain yet, nothing to bind (YP §26.17.6.5)
    )
}

/// Assemble a typed [`WitnessRequest`] for the general send/heal/redeem
/// witness round. The single canonical construction site for
/// `WitnessRequest` — every caller in the SDK / wasm machines / harness
/// MUST go through this helper. A struct literal anywhere outside this
/// file is a `check_typed_wire_drift.sh` CI failure.
///
/// **Layering — what this helper sets vs what it elides.** Every field
/// of `WitnessRequest` is listed explicitly below; no `..Default::default()`
/// shortcut, no `#[serde(default)]` reliance. Adding a new field to
/// `WitnessRequest` is a compile error here, which is a compile error
/// at every caller, which is the entire point of one canonical site.
///
/// The fields not on the parameter list are intentionally always one
/// fixed value:
/// - `request_id` / `requester_address`: empty; ANTIE substitutes the
///   real id from the carrier envelope header post-deserialize.
/// - `produced_state_id` / `commitment_hash`: `None`; Lambda fills these
///   from Core CL3's output.
/// - `group_member_index`: `None`; only set on group-wallet withdrawal
///   TXs, a separate flow that isn't exercised by the current call
///   sites (when it is, add a separate `build_group_withdrawal_request`
///   wrapper here).
/// - `auth_hash`: `None`; set only on §17.11 genesis-claim TXs, and
///   genesis goes through [`build_genesis_witness_request`] which is
///   the thin wrapper above.
/// - `audit_confirmation` / `nonce_response` / `audit_response`: `None`;
///   YPX-009 Pulse audit fields, set by the audit-response carrier code
///   when populated (separate code path, not these wire builders).
///
/// CLAUDE.md §12 — this is the structural close to the parallel-builder
/// drift class. See [[feedback_typed_ump_consolidation_no_drift]] for
/// the rationale.
#[allow(clippy::too_many_arguments)]
pub fn build_witness_request(
    transaction: Transaction,
    overlapped_signatures: Vec<WitnessSig>,
    prev_receipts: Vec<axiom_core_logic::types::Receipt>,
    claimed_balance_for_sabr: u64,
    claimed_hibernation_until: u64,
    // §5.2.2c: the wallet's stake lock. Sits next to `claimed_hibernation_until`
    // because `compute_state_hash` binds the PAIR — declaring one without the
    // other reproduces neither the k-signed hash nor the bug it hides.
    claimed_wall_clock_lock: u64,
    claimed_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    // ValidatorJoin §6b.13 — the wallet's floor and format block, declared for
    // the same reason as the lock: `compute_state_hash` binds them.
    claimed_stake_floor_until: u64,
    claimed_wallet_format: axiom_core_logic::types::WalletFormat,
    offered_fee: u64,
    validator_hints: Vec<ValidatorHint>,
    sender_fact_chain: Option<axiom_core_logic::types::FactChain>,
    cl1_execution_proof: Vec<u8>,
    nabla_hint: Option<axiom_core_logic::types::NablaHint>,
    clara_attestation: Option<axiom_core_logic::types::ClaraAttestation>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    // YPX-022 RECALL: the Nabla-stamped, txid-bound attestation Core CL2
    // requires on a `kind=Recall` self-send. `None` for sends/heal/HAL.
    recall_attestation: Option<axiom_core_logic::types::RecallAttestation>,
    // §10.0 FOB fee-claim: the Nabla pool/linkage attestation Core CL2
    // requires on a `kind=ValidatorWithdrawalMint` self-send. `None` for
    // every other operation.
    fob_claim_attestation: Option<axiom_core_logic::types::FobClaimAttestation>,
    // §5.2.2b: the CLAIMANT's provisional VBC, required by Core on a subsidy
    // claim kind. `None` for every other operation.
    claimant_vbc: Option<axiom_core_logic::types::VBCProofBundle>,
    // §5.2.2d: the candidate's UNSIGNED certificate on a `kind=VbcRequest`
    // round — the thing this round exists to have signed. `None` for every
    // other operation, including a subsidy claim (which PRESENTS a cert in
    // `claimant_vbc` rather than requesting one).
    vbc_request: Option<axiom_core_logic::types::VBCProofBundle>,
    // YP §26.17.6.5 B4 — the certificates the wallet holds for its chain's witnesses.
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> WitnessRequest {
    WitnessRequest {
        request_id: String::new(),
        oods_attestation,
        recall_attestation,
        fob_claim_attestation,
        claimant_vbc,
        vbc_request,
        transaction,
        overlapped_signatures,
        prev_receipts,
        claimed_balance_for_sabr,
        claimed_hibernation_until,
        claimed_wall_clock_lock,
        claimed_emission_claimed_epoch,
        claimed_stake_floor_until,
        claimed_wallet_format,
        requester_address: String::new(),
        offered_fee,
        validator_hints,
        produced_state_id: None,
        commitment_hash: None,
        group_member_index: None,
        sender_fact_chain,
        fact_certificates,
        cl1_execution_proof,
        auth_hash: None,
        audit_confirmation: None,
        nonce_response: None,
        audit_response: None,
        nabla_hint,
        clara_attestation,
        // YPX-001 §1.5.1: set post-construction by the one caller that
        // carries a consent voucher (scar-retry rounds, hop 2+); every
        // other producer ships None.
        scar_consent_voucher: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};

    /// Deterministic dev keypair for tests.
    fn keypair() -> ([u8; 32], [u8; 32]) {
        let sk_seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&sk_seed);
        let pk = sk.verifying_key().to_bytes();
        (sk_seed, pk)
    }

    /// ANTIE's exact decode path: UMP envelope → inner bytes → typed
    /// struct. A construction bug fails right here, in-process.
    fn decode_witness_ump(bytes: &[u8]) -> WitnessRequest {
        let env = UmpEnvelope::from_cbor(bytes).expect("UmpEnvelope::from_cbor");
        let ump_bytes = match env {
            UmpEnvelope::Plain { ump_bytes } => ump_bytes,
            _ => panic!("expected UmpEnvelope::Plain"),
        };
        ciborium::from_reader::<WitnessRequest, _>(ump_bytes.as_slice())
            .expect("from_reader::<WitnessRequest>")
    }

    #[test]
    fn witness_request_round_trips_through_ump() {
        let (sk, pk) = keypair();
        // A REAL Standard-tier wallet_id (valid 10-hex tier checksum) — the genesis
        // claim now reads the tier from the address (§10.5), so a stub won't parse.
        let addr_owned = axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap();
        let addr = addr_owned.as_str();
        let tx = build_genesis_claim_transaction(&sk, &pk, addr, 1_000, "sdk", 42, 99, [0u8; 32], 0)
            .expect("build tx");
        let req = build_genesis_witness_request(tx, Vec::new(), 100, vec![1, 2, 3], Vec::new());

        let wire = witness_request_to_ump(&req).expect("to_ump");
        let decoded = decode_witness_ump(&wire);

        // The fields ANTIE / Lambda actually read must survive the trip.
        assert_eq!(decoded.transaction.amount, 1_000);
        assert_eq!(decoded.transaction.wallet_seq, 1);
        assert_eq!(decoded.transaction.kind, TxKind::GenesisClaim);
        assert_eq!(decoded.transaction.sender_wallet_id, addr);
        assert_eq!(decoded.transaction.receiver_wallet_id, addr);
        assert_eq!(decoded.cl1_execution_proof, vec![1, 2, 3]);
        assert_eq!(decoded.claimed_balance_for_sabr, 0);
        assert!(decoded.prev_receipts.is_empty());
        assert!(decoded.sender_fact_chain.is_none());
    }

    #[test]
    fn genesis_tx_client_sig_verifies_against_pk() {
        let (sk, pk) = keypair();
        // A REAL Standard-tier wallet_id (valid 10-hex tier checksum) — the genesis
        // claim now reads the tier from the address (§10.5), so a stub won't parse.
        let addr_owned = axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap();
        let addr = addr_owned.as_str();
        let tx =
            build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [9u8; 32], 0).expect("tx");

        // Rebuild the exact signing message and verify the client_sig.
        // Catches any drift between the builder and the signed bytes.
        let msg = crate::send::signing_message(
            &tx.consumed_state_id, 1, addr, addr, 500, "ref", 7, 8, None, TxKind::GenesisClaim,
        );
        let vk = VerifyingKey::from_bytes(&pk).expect("vk");
        let sig = Signature::from_slice(&tx.client_sig).expect("sig");
        vk.verify(&msg, &sig).expect("client_sig must verify over genesis signing message");

        assert_eq!(tx.kind, TxKind::GenesisClaim);
        assert_eq!(tx.client_sig.len(), 64);
        assert_eq!(tx.core_id, [9u8; 32]);
    }

    #[test]
    fn genesis_tx_is_deterministic() {
        let (sk, pk) = keypair();
        // A REAL Standard-tier wallet_id (valid 10-hex tier checksum) — the genesis
        // claim now reads the tier from the address (§10.5), so a stub won't parse.
        let addr_owned = axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap();
        let addr = addr_owned.as_str();
        let a = build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [0u8; 32], 0).unwrap();
        let b = build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [0u8; 32], 0).unwrap();
        assert_eq!(a.client_sig, b.client_sig);
        assert_eq!(a.consumed_state_id, b.consumed_state_id);
    }

    #[test]
    fn redeem_envelope_wraps_as_plain_ump() {
        // A near-empty RedeemRequestEnvelope still wraps + decodes as the
        // typed struct (proves the generic wrap_plain works for redeem too).
        let env = RedeemRequestEnvelope {
            oods_attestation: None,
            request_id: String::new(),
            cheque_bundle: axiom_core_logic::types::ChequeBundle {
                cheques: Vec::new(),
                fact_chain: None,
            },
            receiver_pk: vec![1, 2, 3],
            current_state: None,
            prev_receipts: Vec::new(),
            receiver_sig: vec![4, 5, 6],
            validator_hints: Vec::new(),
            receiver_fact_chain: None,
            cl5_execution_proof: vec![7, 8, 9],
            txid_attestation: None,
            cheque_claim_proof: None,
            fact_witness_sigs: Vec::new(),
        };
        let wire = redeem_envelope_to_ump(&env).expect("to_ump");
        let outer = UmpEnvelope::from_cbor(&wire).expect("from_cbor");
        let inner = match outer {
            UmpEnvelope::Plain { ump_bytes } => ump_bytes,
            _ => panic!("expected Plain"),
        };
        let decoded: RedeemRequestEnvelope =
            ciborium::from_reader(inner.as_slice()).expect("decode redeem");
        assert_eq!(decoded.receiver_pk, vec![1, 2, 3]);
        assert_eq!(decoded.cl5_execution_proof, vec![7, 8, 9]);
    }
}
