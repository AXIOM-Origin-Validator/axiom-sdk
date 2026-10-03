//! ArkSendFinalize: the offline k=0 send-link finalize via embedded AVM.
//!
//! Mirror of `cl1.rs::run_cl1` / `cl5.rs::run_cl5` for the offline ⟠-trade
//! sender (YPX-010 §11.2.1, P3.7). After leg R2 (the receiver's
//! `ReceiverWitness`), the sender's own Core — never the SDK (CLAUDE.md
//! §12) — assembles the k=0 send link: `CoreLogicMode::ArkSendFinalize`
//! validates the k=0 Ark→Ark transfer, enforces §11.7 exclusivity,
//! verifies the receiver's Ed25519 co-signature over the link's
//! `compute_fact_commitment`, and returns the updated chain in
//! `PublicOutputs.ark_send_fact_chain` for the leg-3 cheque.
//!
//! Unlike CL1 (which is fed wire-shaped JSON), the caller here is the
//! native Ark trade driver holding typed values from the `ark_session`
//! builders, so the inputs are typed end-to-end — no strip-and-reconstruct
//! sites to audit for new discriminants.

use axiom_dmap_vm::AvmConfig;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_core_logic::types::{
    CoreLogicMode, FactChain, PublicInputs, Receipt, ReceiverWitness, Transaction,
    ValidationError, WalletState,
};

/// ArkSendFinalize execution result.
///
/// Beyond the CL1/CL5-shaped accept/proof fields, this carries the Core
/// outputs the offline driver consumes directly: the assembled chain
/// (the leg-3 cheque's `sender_fact_chain`), the produced state the
/// wallet advances to, and the DMAP hashes `ark_sender_build_cheque`
/// binds into the k=0 cheque commitment.
pub struct ArkFinalizeResult {
    /// Whether Core accepted the finalize.
    pub accepted: bool,
    /// The sender's FACT chain WITH the freshly-assembled k=0 send link
    /// (receiver-as-witness attached). `None` when rejected.
    pub ark_send_fact_chain: Option<FactChain>,
    /// DMAP execution proof — CBOR-encoded `DmapAttestation`. Kept for
    /// reconciliation evidence (§12); it does NOT cross the p2p channel.
    pub execution_proof: Vec<u8>,
    /// Core ID (BLAKE3 of ELF — must match the peer's, §11.8 same-Core).
    pub core_id: [u8; 32],
    /// Core's verdict when `accepted == false` (None when accepted).
    pub rejection_reason: Option<ValidationError>,
    /// BLAKE3("AXIOM_TXID" || …) of the finalized trade.
    pub txid: Option<[u8; 32]>,
    /// The state the sender's wallet advances to.
    pub produced_state_id: Option<[u8; 32]>,
    /// state_hash of the produced state.
    pub new_state_hash: Option<[u8; 32]>,
    /// Sender balance after the trade.
    pub new_balance: Option<u64>,
    /// Sender wallet_seq after the trade.
    pub new_wallet_seq: Option<u64>,
    /// BLAKE3 of the CBOR'd `PublicInputs` — cheque commitment input.
    pub dmap_input_hash: [u8; 32],
    /// BLAKE3 of the CBOR'd `PublicOutputs` — cheque commitment input.
    pub dmap_output_hash: [u8; 32],
}

/// Run the offline k=0 send-link finalize via the embedded AVM.
///
/// `transaction` is the leg-S1 trade tx (from
/// `ark_session::ark_sender_build_trade_tx`); `receiver_witness` is the
/// leg-R2 co-signature. `current_state` / `prev_receipts_cbor` /
/// `fact_chain_cbor` are the sender's PRE-trade state, last receipt(s),
/// and stored chain — exactly what CL1 saw at leg S1, so Core's
/// determinism reproduces the `produced_state_id` the receiver signed.
pub fn run_ark_finalize(
    transaction: Transaction,
    current_state: WalletState,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    receiver_witness: ReceiverWitness,
    sender_private_key: Option<&[u8]>,
    // YP §26.17.6.5 B2/B4 — the certificates of `fact_chain_cbor`'s witnesses
    // (the sender's EXISTING chain: its charge-redeem link carries three
    // validator witnesses that must bind). The new k=0 link has none, which
    // is what the old `Vec::new()` here mistook for "nothing to present" —
    // every Ark finalize since KI#145 rotated (2026-09-11) was refused
    // `E_FACT_WITNESS_UNCERTIFIED` by the sender's own Core (measured
    // 2026-09-25, `tests/ark_offline_trade_smoke.py`, KI#119 → KI#217).
    fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
) -> SdkResult<ArkFinalizeResult> {
    let elf_bytes: Vec<u8> = if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            "ArkSendFinalize: axiom_sdk::setup() must run before run_ark_finalize — load the ELF first".to_string(),
        ));
    };
    let config = AvmConfig::from_elf(elf_bytes.clone());
    let avm = crate::cl_common::acquire_avm(elf_bytes);

    // Parse prev_receipts / fact_chain from raw CBOR bytes — same
    // reasoning as CL1: witness signatures are raw byte strings a JSON
    // intermediate would corrupt.
    let mut prev_receipts: Vec<Receipt> = Vec::with_capacity(prev_receipts_cbor.len());
    for (idx, bytes) in prev_receipts_cbor.iter().enumerate() {
        let r: Receipt = ciborium::de::from_reader(*bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("ArkSendFinalize: bad prev_receipts[{}]: {}", idx, e),
            )
        })?;
        prev_receipts.push(r);
    }
    let sender_fact_chain: Option<FactChain> = match fact_chain_cbor {
        Some(bytes) if !bytes.is_empty() => Some(
            ciborium::de::from_reader(bytes).map_err(|e| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("ArkSendFinalize: bad fact_chain: {}", e),
                )
            })?,
        ),
        _ => None,
    };

    let inputs = PublicInputs {
        zkq_request: None,
        fact_certificates,
        receiver_current_wall_clock_lock: None,
        receiver_current_emission_claimed_epoch: None,
        receiver_current_stake_floor_until: None,
        receiver_current_wallet_format: None,
        mode: CoreLogicMode::ArkSendFinalize,
        transaction,
        current_state: Some(current_state),
        prev_receipts,
        sender_fact_chain,
        receiver_witness: Some(receiver_witness),
        receiver_signing_key: None,
        // Offline: no validator apparatus, no Nabla artifacts (§11.5),
        // no OODS reading. Everything below mirrors CL1's construction.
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
    };

    let exec = crate::cl_common::execute_and_attest_full(
        &avm,
        inputs,
        config.core_id,
        sender_private_key,
        "ARK-FINALIZE",
        "/tmp/axiom-ark-finalize.log",
    )?;

    Ok(ArkFinalizeResult {
        accepted: exec.accepted,
        ark_send_fact_chain: exec.outputs.ark_send_fact_chain.clone(),
        execution_proof: exec.execution_proof,
        core_id: config.core_id,
        rejection_reason: exec.rejection_reason,
        txid: exec.outputs.txid,
        produced_state_id: exec.outputs.produced_state_id,
        new_state_hash: exec.outputs.new_state_hash,
        new_balance: exec.outputs.new_balance,
        new_wallet_seq: exec.outputs.new_wallet_seq,
        dmap_input_hash: exec.input_hash,
        dmap_output_hash: exec.output_hash,
    })
}
