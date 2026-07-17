//! CL5: Client-side Core redeem validation via embedded AVM.
//!
//! Mirror of `sdk/src/cl1.rs::run_cl1` for the redeem path. Produces
//! the DMAP attestation that Lambda's §15 mandatory-CL5-proof gate
//! at `lambda/src/consensus.rs::process_redeem_request` verifies.
//!
//! Input shape is owned by `axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs`
//! — a SHARED function called by both this SDK path AND Lambda's
//! attestation-verification recompute. Any drift between the two
//! breaks the `input_hash` check, and that drift is now structurally
//! impossible: there's exactly one builder, in one no_std crate,
//! consumed by both sides. See CLAUDE.md §12 6th mirror-struct
//! instance + `core/logic/src/cl5_inputs.rs`.

use axiom_dmap_vm::AvmConfig;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_core_logic::types::{
    ChequeBundle, ChequeClaimProof, NablaTxidAttestation, WalletState,
};

/// CL5 execution result.
pub struct Cl5Result {
    /// Whether Core accepted the redeem.
    pub accepted: bool,
    /// DMAP execution proof — CBOR-encoded `DmapAttestation` ready to ship
    /// in `RedeemRequestEnvelope.cl5_execution_proof`.
    pub execution_proof: Vec<u8>,
    /// Core ID (BLAKE3 of ELF — must match validators).
    pub core_id: [u8; 32],
    /// Core's verdict when `accepted == false` (None when accepted).
    pub rejection_reason: Option<axiom_core_logic::types::ValidationError>,
}

/// Run CL5 redeem validation on a cheque bundle via the embedded AVM.
///
/// `current_state` is the receiver's wallet state pre-redeem. For
/// first-time receivers this must be a zero-valued `WalletState`
/// (state_id=[0u8;32], balance=0, wallet_seq=0) per CLAUDE.md §15.
///
/// `cheque_claim_proof` is the Nabla-writer-signed §4.6 verify
/// receipt. Core CL5 rejects with `ChequeClaimProofMissing` if `None`.
///
/// `txid_attestation` is the YPX-014 global-double-redeem gate.
///
pub fn run_cl5(
    receiver_pk: &[u8],
    bundle: &ChequeBundle,
    current_state: &WalletState,
    cheque_claim_proof: Option<ChequeClaimProof>,
    txid_attestation: Option<NablaTxidAttestation>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    receiver_private_key: Option<&[u8]>,
) -> SdkResult<Cl5Result> {
    let elf_bytes: Vec<u8> = if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        return Err(SdkError::fatal(
            ErrorCode::SdkNotInitialized,
            "CL5: axiom_sdk::setup() must run before run_cl5 — load the ELF first".to_string(),
        ));
    };
    let config = AvmConfig::from_elf(elf_bytes.clone());

    // Reuse the runtime's pre-warmed AVM if available, else build fresh.
    let avm = crate::cl_common::acquire_avm(elf_bytes);

    // SHARED builder — same function Lambda calls for attestation
    // verification. Drift between the two becomes structurally
    // impossible. local_core_id is the SDK's loaded ELF CoreID; for
    // the attestation to verify on Lambda's side, both must point at
    // the same CoreID (Lambda passes its `expected_core_id`).
    let inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
        receiver_pk,
        bundle,
        current_state.balance,
        current_state.wallet_seq,
        current_state.hibernation_until, // YPX-020 — carry the receiver's hibernation
        current_state.state_id,
        cheque_claim_proof,
        txid_attestation,
        oods_attestation,
        config.core_id,
    );

    // Execute + build the signed DMAP attestation via the shared helper.
    // The block is byte-identical to CL1's (only the log label/path
    // differ); the input_hash it produces must stay byte-equivalent to
    // Lambda's recompute at consensus.rs:5484. See cl_common.
    let (accepted, proof, rejection_reason) = crate::cl_common::execute_and_attest(
        &avm,
        inputs,
        config.core_id,
        receiver_private_key,
        "CL5",
        "/tmp/axiom-cl5.log",
    )?;

    Ok(Cl5Result {
        accepted,
        execution_proof: proof,
        core_id: config.core_id,
        rejection_reason,
    })
}
