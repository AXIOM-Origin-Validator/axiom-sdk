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

    // Byte-exact signing message with the genesis bind appended
    // (is_heal=false, is_genesis_claim=true).
    let signing_message = crate::send::build_signing_message_full(
        &consumed_state_id,
        1,
        address,
        address,
        amount,
        reference,
        nonce,
        epoch,
        false,
        true,
    );

    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
    let client_sig = signing_key.sign(&signing_message).to_bytes().to_vec();

    let owner_proof = crate::send::compute_owner_proof(private_key, &signing_message)?;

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
        owner_proof: Some(owner_proof),
        core_id,
        kind: TxKind::GenesisClaim,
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

    // Normal send: is_heal=false, is_genesis_claim=false (no bind appended).
    let signing_message = crate::send::build_signing_message(
        &consumed_state_id,
        wallet_seq,
        sender_address,
        receiver_wallet_id,
        amount,
        reference,
        nonce,
        epoch,
        false,
    );
    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let client_sig = ed25519_dalek::SigningKey::from_bytes(&sk_bytes)
        .sign(&signing_message)
        .to_bytes()
        .to_vec();
    let owner_proof = crate::send::compute_owner_proof(private_key, &signing_message)?;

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
        owner_proof: Some(owner_proof),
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

/// Build the typed [`Transaction`] for a heal (`kind = Heal`, self-send,
/// `is_heal` bind in the signing message). Two modes via `burn_target`:
/// `None` = CLARA TX_HEAL (re-anchor a poisoned state); `Some(tx_id)` =
/// scar-burn (resolve the scarred FACT link `tx_id`). The depth-gate
/// exemption is `is_heal && sender==receiver`, so receiver == sender here
/// even for burn (the post-fix shape; NOT BURN_ADDRESS).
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

    let burn_bytes = burn_target.unwrap_or([0u8; 32]);
    // Heal/burn → is_heal=true (AXIOM_HEAL_BIND); HAL re-anchor/complete →
    // is_heal=false plus the HAL bind appended. Single owner of the byte
    // layout in crate::send so the message can't drift from Core's
    // compute_signing_message (validation.rs).
    let is_heal_bind = matches!(kind, TxKind::Heal);
    let mut signing_message = crate::send::build_burn_signing_message(
        &consumed_state_id,
        wallet_seq,
        address,
        address,
        amount,
        reference,
        nonce,
        epoch,
        &burn_bytes,
        is_heal_bind,
    );
    crate::send::append_hal_signing_bind(&mut signing_message, &kind);
    let sk_bytes: [u8; 32] = private_key.try_into().map_err(|_| {
        SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes")
    })?;
    let client_sig = ed25519_dalek::SigningKey::from_bytes(&sk_bytes)
        .sign(&signing_message)
        .to_bytes()
        .to_vec();
    let owner_proof = crate::send::compute_owner_proof(private_key, &signing_message)?;

    Ok(Transaction {
        consumed_state_id,
        client_pk: public_key.to_vec(),
        sender_wallet_id: String::from(address),
        wallet_seq,
        receiver_wallet_id: String::from(address),
        receiver_address: None,
        amount,
        reference: String::from(reference),
        nonce,
        epoch,
        client_sig,
        owner_proof: Some(owner_proof),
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
/// construct the struct literal itself. `overlapped_signatures` is empty
/// (redeem has no S-ABR overlap); `fact_witness_sigs` carries the
/// accumulated witness sigs from the redeem round.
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
) -> RedeemRequestEnvelope {
    RedeemRequestEnvelope {
        request_id: String::new(),
        oods_attestation,
        cheque_bundle,
        receiver_pk,
        current_state: Some(current_state),
        overlapped_signatures: Vec::new(),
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
        offered_fee,
        validator_hints,
        None,          // sender_fact_chain — genesis has no prior chain
        cl1_execution_proof,
        None,          // nabla_hint — genesis sets in Nabla register, not witness
        None,          // clara_attestation — no CLARA recovery on genesis
        None,          // oods_attestation — genesis claim carries no reading (YPX-021 Phase 1)
        None,          // recall_attestation — genesis is not a recall (YPX-022)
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
) -> WitnessRequest {
    WitnessRequest {
        request_id: String::new(),
        oods_attestation,
        recall_attestation,
        transaction,
        overlapped_signatures,
        prev_receipts,
        claimed_balance_for_sabr,
        claimed_hibernation_until,
        requester_address: String::new(),
        offered_fee,
        validator_hints,
        produced_state_id: None,
        commitment_hash: None,
        group_member_index: None,
        sender_fact_chain,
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
        let tx = build_genesis_claim_transaction(&sk, &pk, addr, 1_000, "sdk", 42, 99, [0u8; 32])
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
            build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [9u8; 32]).expect("tx");

        // Rebuild the exact signing message and verify the client_sig.
        // Catches any drift between the builder and the signed bytes.
        let msg = crate::send::build_signing_message_full(
            &tx.consumed_state_id, 1, addr, addr, 500, "ref", 7, 8, false, true,
        );
        let vk = VerifyingKey::from_bytes(&pk).expect("vk");
        let sig = Signature::from_slice(&tx.client_sig).expect("sig");
        vk.verify(&msg, &sig).expect("client_sig must verify over genesis signing message");

        assert_eq!(tx.kind, TxKind::GenesisClaim);
        assert_eq!(tx.client_sig.len(), 64);
        assert!(tx.owner_proof.is_some());
        assert_eq!(tx.core_id, [9u8; 32]);
    }

    #[test]
    fn genesis_tx_is_deterministic() {
        let (sk, pk) = keypair();
        // A REAL Standard-tier wallet_id (valid 10-hex tier checksum) — the genesis
        // claim now reads the tier from the address (§10.5), so a stub won't parse.
        let addr_owned = axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap();
        let addr = addr_owned.as_str();
        let a = build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [0u8; 32]).unwrap();
        let b = build_genesis_claim_transaction(&sk, &pk, addr, 500, "ref", 7, 8, [0u8; 32]).unwrap();
        assert_eq!(a.client_sig, b.client_sig);
        assert_eq!(a.owner_proof, b.owner_proof);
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
            overlapped_signatures: Vec::new(),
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
