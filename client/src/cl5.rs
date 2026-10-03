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
    /// §5.2.2c — the wall-clock lock on the state THIS redeem produces, taken
    /// from Core's own outputs. Read, never re-derived: it is bound into the
    /// receipt's `state_hash`, so a client-side recomputation is the Pattern 1
    /// shape (RULE 1) and a one-atom disagreement bricks the wallet's next send.
    pub wall_clock_lock: u64,
    pub emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    /// ValidatorJoin §6b.13 — the produced state's floor and format block, read
    /// from Core's outputs for the same reason as the lock above.
    pub stake_floor_until: u64,
    pub wallet_format: axiom_core_logic::types::WalletFormat,
    /// Fork Settlement W7e-a (spec R52c) — the redeem leg CANDIDATE built from
    /// THIS run by `axiom_sdk_core::redeem::redeem_leg_of_local_cl5` (inputs +
    /// `current_state` = the declared `current_state` passed in). Unverified:
    /// the caller checks it against the k-signed commitment
    /// (`verify_redeem_leg`) before registering. `None` when Core rejected, or
    /// when no verified cheque origin was supplied (KI#241 F-2: a redeem leg
    /// carries its cheque's `send_origin`; without one there is no leg).
    pub redeem_leg: Option<axiom_core_logic::nabla_wire::LegPreimage>,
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
    // Fable review 2026-10-01 F-1(b) — the receiver's last k-signed receipt
    // (`[]` for a first-time receiver); the envelope ships the SAME value.
    prev_receipts: Vec<axiom_core_logic::types::Receipt>,
    cheque_claim_proof: Option<ChequeClaimProof>,
    txid_attestation: Option<NablaTxidAttestation>,
    oods_attestation: Option<axiom_core_logic::types::NablaOodsAttestation>,
    receiver_private_key: Option<&[u8]>,
    // KI#241 F-2 — the cheque's verified origin (ANTIE `send_origin`, checked
    // on receive by `axiom_sdk_core::recv::send_origin_matches_cheque`); the
    // redeem leg carries it. `None` ⇒ no leg (the redeem is credited but not
    // registered — `RedeemLegUnverifiable`, loud).
    cheque_origin: Option<&axiom_core_logic::types::OriginRecord>,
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
    // [CL5-ID-DIAG] one-line identity trace (the [STORE-DIAG] convention):
    // the exact identity inputs the guest's CL5 checks. An empty bundle or a
    // mismatched pk here explains an InvalidWalletId reject without re-running
    // by hand — this is how the 938ae779 charge-redeem empty-bundle bug
    // (effective_redeem_k) was pinned live.
    eprintln!(
        "[CL5-ID-DIAG] receiver_pk({})={} bundle_receiver={:?} bundle_sender={:?} cheques={}",
        receiver_pk.len(),
        hex::encode(&receiver_pk[..receiver_pk.len().min(32)]),
        bundle.receiver_wallet_id(),
        bundle.cheques.first().map(|c| c.sender_wallet_id.as_str()),
        bundle.cheques.len(),
    );
    let inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
        receiver_pk,
        bundle,
        current_state.balance,
        current_state.wallet_seq,
        current_state.hibernation_until, // YPX-020 — carry the receiver's hibernation
        current_state.wall_clock_lock,   // §5.2.2c — the wallet's own lock (local pre-check)
        current_state.emission_claimed_epoch,
        current_state.stake_floor_until,  // §6b.13 — carried by the redeem
        current_state.wallet_format,      // §6b.13 — CL5 refuses a non-current block
        current_state.state_id,
        prev_receipts,
        cheque_claim_proof,
        txid_attestation,
        oods_attestation,
        config.core_id,
    );

    // Execute + build the signed DMAP attestation via the shared helper.
    // The block is byte-identical to CL1's (only the log label/path
    // differ); the input_hash it produces must stay byte-equivalent to
    // Lambda's recompute at consensus.rs:5484. See cl_common.
    // W7e-a: keep the run's inputs for the redeem-leg builder (the AVM
    // consumes them).
    let leg_inputs = inputs.clone();
    let full = crate::cl_common::execute_and_attest_full(
        &avm,
        inputs,
        config.core_id,
        receiver_private_key,
        "CL5",
        "/tmp/axiom-cl5.log",
    )?;

    let redeem_leg = cheque_origin.and_then(|o| axiom_sdk_core::redeem::redeem_leg_of_local_cl5(
        &leg_inputs, &full.outputs, current_state, o,
    ));
    Ok(Cl5Result {
        redeem_leg,
        accepted: full.accepted,
        execution_proof: full.execution_proof,
        core_id: config.core_id,
        rejection_reason: full.rejection_reason,
        wall_clock_lock: full.outputs.wall_clock_lock,
        emission_claimed_epoch: full.outputs.emission_claimed_epoch,
        stake_floor_until: full.outputs.stake_floor_until,
        wallet_format: full.outputs.wallet_format,
    })
}
