//! In-browser Core execution — the browser end of the "same Core,
//! different VM" seam (docs/AXIOM_DESIGN_WasmClient.md §2).
//!
//! Loads the ONE canonical `axiom-core.elf` — byte-identical to what
//! Mac/Windows/mobile/validators run — and executes it through the
//! WASM-compiled RISC-V interpreter (`axiom-dmap-vm` with `features=["wasm"]`).
//! Same ELF bytes → same CoreID → same DMAP attestation that Lambda
//! verifies. The browser performs ZERO protocol crypto outside this AVM.
//!
//! Phase 0 wires `init` + `core_id`. The CL1/CL5 `execute_and_attest`
//! port (the analog of `axiom-sdk`'s `cl_common.rs`) lands in Phase 1 and
//! is what fulfils `IoRequest::RunCl1` / `RunCl5` in the async driver.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use spin::Mutex;
use wasm_bindgen::JsValue;

use axiom_dmap_vm::config::AvmConfig;
use axiom_dmap_vm::dmap::DmapAttestation;
use axiom_dmap_vm::AvmInterpreter;
use axiom_core_logic::types::{PublicInputs, PublicOutputs, ValidationResult};
use ed25519_dalek::{Signer, SigningKey};

/// Process-global AVM, loaded once at `setup()`. Browser is single
/// threaded, so a spin mutex over `Option<_>` is sufficient and matches
/// the cached-interpreter pattern the desktop SDK uses (one construction,
/// reused per CL run).
static AVM: Mutex<Option<AvmState>> = Mutex::new(None);

struct AvmState {
    interpreter: AvmInterpreter,
    core_id: [u8; 32],
}

// `AvmInterpreter` is built for the single-threaded WASM target; the
// static handle is only ever touched from the one browser/worker thread.
unsafe impl Send for AvmState {}

/// Load the canonical Core ELF into the AVM and return its CoreID.
/// Replaces any prior instance (re-`setup()` is allowed).
pub fn init(elf_bytes: &[u8]) -> Result<[u8; 32], String> {
    let config = AvmConfig::from_elf(elf_bytes.to_vec());
    let core_id = config.core_id;
    let interpreter = AvmInterpreter::new(config.elf_bytes, [0u8; 32]);
    *AVM.lock() = Some(AvmState { interpreter, core_id });
    Ok(core_id)
}

/// CoreID (BLAKE3 of the loaded ELF). Errors if `setup()` hasn't run.
pub fn core_id() -> Result<[u8; 32], String> {
    AVM.lock()
        .as_ref()
        .map(|s| s.core_id)
        .ok_or_else(|| "AVM not initialized — call setup() first".to_string())
}

/// True once `init` has loaded an ELF.
pub fn is_initialized() -> bool {
    AVM.lock().is_some()
}

/// Run `f` with the loaded interpreter, or error if uninitialized.
/// Phase 1's CL1/CL5 execute path goes through here.
#[allow(dead_code)]
pub(crate) fn with_interpreter<R>(
    f: impl FnOnce(&AvmInterpreter, [u8; 32]) -> R,
) -> Result<R, String> {
    let guard = AVM.lock();
    let state = guard
        .as_ref()
        .ok_or_else(|| "AVM not initialized — call setup() first".to_string())?;
    Ok(f(&state.interpreter, state.core_id))
}

/// Run built `PublicInputs` through the AVM with DMAP trace collection and
/// produce the signed, CBOR-encoded `DmapAttestation`.
///
/// No_std port of `axiom-sdk`'s `cl_common::execute_and_attest` (the load-
/// bearing CL1/CL5 proof producer): the timestamp comes from the caller
/// (the driver's `Now`) instead of `SystemTime`, and the `/tmp` rejection
/// log is a browser `console.warn`. Everything that feeds a hash —
/// `ciborium::into_writer` over the typed `PublicInputs` / `PublicOutputs`,
/// BLAKE3, the Ed25519 signature — is byte-for-byte the desktop path, so
/// the attestation a browser produces is identical to what every other
/// client produces for the same inputs.
///
/// Returns `(accepted, execution_proof)`. `execution_proof` is empty when
/// Core rejected or produced no DMAP trace — the same graceful-degradation
/// surface desktop returns (the validator then rejects for missing proof).
fn execute_and_attest(
    interp: &AvmInterpreter,
    inputs: PublicInputs,
    core_id: [u8; 32],
    client_private_key: Option<&[u8]>,
    now_secs: u64,
    label: &str,
) -> Result<(bool, Vec<u8>), String> {
    execute_and_attest_full(interp, inputs, core_id, client_private_key, now_secs, label)
        .map(|(accepted, proof, _outputs)| (accepted, proof))
}

/// [`execute_and_attest`] that also returns Core's `PublicOutputs` (the CL5
/// redeem leg needs them — Fork Settlement W7e-a). Same bytes, same checks.
fn execute_and_attest_full(
    interp: &AvmInterpreter,
    inputs: PublicInputs,
    core_id: [u8; 32],
    client_private_key: Option<&[u8]>,
    now_secs: u64,
    label: &str,
) -> Result<(bool, Vec<u8>, PublicOutputs), String> {
    // CBOR (not JSON) for the input hash — must stay byte-equivalent to
    // Lambda's recompute. JSON map ordering / float repr is non-
    // deterministic. [[feedback_no_json_in_protocol_path]].
    let inputs_for_hash = {
        let mut buf = Vec::new();
        ciborium::into_writer(&inputs, &mut buf)
            .map_err(|e| format!("CBOR encode {label} inputs: {e}"))?;
        buf
    };

    let result = interp
        .execute_with_dmap(inputs)
        .map_err(|e| format!("{label} AVM execution failed: {e}"))?;

    let accepted = result.outputs.result == ValidationResult::Accept;
    if !accepted {
        web_sys::console::warn_1(&JsValue::from_str(&format!(
            "[wasm {label}] Core rejected: result={:?} reason={:?}",
            result.outputs.result, result.outputs.rejection_reason,
        )));
        return Ok((false, Vec::new(), result.outputs));
    }

    let trace = match result.dmap_trace {
        Some(ref t) => t,
        None => return Ok((true, Vec::new(), result.outputs)),
    };

    let input_hash = *blake3::hash(&inputs_for_hash).as_bytes();
    let output_hash = {
        let mut buf = Vec::new();
        ciborium::into_writer(&result.outputs, &mut buf)
            .map_err(|e| format!("CBOR encode {label} outputs: {e}"))?;
        *blake3::hash(&buf).as_bytes()
    };

    // Derive the client's Ed25519 identity from the private key (never
    // logged, never leaves WASM memory). Empty / short key → unsigned
    // attestation with a zero PK (graceful: validator rejects downstream).
    let (client_pk, client_sk) = match client_private_key {
        Some(sk) if sk.len() >= 32 => {
            let arr: [u8; 32] = sk[..32].try_into().unwrap_or([0u8; 32]);
            let signing_key = SigningKey::from_bytes(&arr);
            let pk = signing_key.verifying_key().to_bytes();
            (pk, Some(signing_key))
        }
        _ => ([0u8; 32], None),
    };

    let mut attestation =
        DmapAttestation::from_trace(core_id, input_hash, output_hash, trace, now_secs, client_pk);
    if let Some(ref sk) = client_sk {
        let payload = attestation.signing_payload();
        attestation.signature = sk.sign(&payload).to_bytes().to_vec();
    }

    let mut proof = Vec::new();
    ciborium::ser::into_writer(&attestation, &mut proof)
        .map_err(|e| format!("CBOR encode {label} attestation: {e}"))?;
    Ok((true, proof, result.outputs))
}

/// Fulfil `IoRequest::RunCl1`: build CL1 inputs (wasm-local builder) + run
/// them through the AVM, returning the signed DMAP attestation bytes. Empty
/// on Core reject (graceful degradation, mirrors desktop `run_cl1`).
#[allow(clippy::too_many_arguments)]
pub fn run_cl1(
    tx: &axiom_core_logic::types::Transaction,
    current_state: Option<&axiom_core_logic::types::WalletState>,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    fact_certificates: &[axiom_core_logic::types::VBCProofBundle],
    client_private_key: &[u8],
    now_secs: u64,
) -> Result<Vec<u8>, String> {
    let sk = if client_private_key.is_empty() {
        None
    } else {
        Some(client_private_key)
    };
    let (_accepted, proof) = with_interpreter(|interp, core_id| {
        let inputs = crate::cl1_inputs::build_cl1_inputs(
            tx,
            current_state,
            prev_receipts_cbor,
            fact_chain_cbor,
            fact_certificates,
            core_id,
        )?;
        execute_and_attest(interp, inputs, core_id, sk, now_secs, "CL1")
    })??;
    Ok(proof)
}

/// Fulfil `IoRequest::RunCl5`: build the canonical CL5 attestation inputs
/// via the single-source `build_cl5_attestation_inputs` (the same function
/// Lambda recomputes against — CLAUDE.md §12), run them through the AVM,
/// and return the run ([`axiom_sdk_core::Cl5Run`]: the signed DMAP
/// attestation bytes — empty on Core reject, graceful degradation, mirrors
/// desktop `run_cl5` — plus the inputs it ran and Core's outputs, which the
/// redeem leg needs, Fork Settlement W7e-a).
#[allow(clippy::too_many_arguments)]
pub fn run_cl5_full(
    receiver_pk: &[u8],
    cheque_bundle_cbor: &[u8],
    current_balance: u64,
    wallet_seq: u64,
    current_hibernation: u64, // YPX-020 — receiver's hibernation_until (web wallet must supply)
    // §5.2.2c — the wallet's stake lock. CL5 refuses a redeem while it is held
    // (KI#133), so the browser must supply it for the same local pre-check the
    // desktop SDK does. (Since 2026-10-01 every CL5 run anchors this DECLARED
    // value to the receiver's last receipt — Fable review F-1(b); Lambda's row
    // is no longer substituted for it.)
    current_wall_clock_lock: u64,
    current_emission_claimed_epoch: u64, // §4.2a — the sixth §15 field, same rule as the lock
    current_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    current_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    state_id: [u8; 32],
    // Fable review 2026-10-01 F-1(b) — the receiver's last k-signed receipt
    // (empty for a first-time receiver); the envelope ships the same value.
    prev_receipts: alloc::vec::Vec<axiom_core_logic::types::Receipt>,
    cheque_claim_proof_cbor: Option<&[u8]>,
    txid_attestation_cbor: Option<&[u8]>,
    oods_attestation_cbor: Option<&[u8]>, // YPX-022 §2.2.2 — hibernation-exit gate reading
    client_private_key: &[u8],
    now_secs: u64,
) -> Result<axiom_sdk_core::Cl5Run, String> {
    use axiom_core_logic::types::{ChequeBundle, ChequeClaimProof, NablaTxidAttestation};

    let bundle: ChequeBundle = ciborium::de::from_reader(cheque_bundle_cbor)
        .map_err(|e| format!("RunCl5: bad cheque bundle: {e}"))?;
    let claim: Option<ChequeClaimProof> = match cheque_claim_proof_cbor {
        Some(b) => Some(
            ciborium::de::from_reader(b)
                .map_err(|e| format!("RunCl5: bad cheque_claim_proof: {e}"))?,
        ),
        None => None,
    };
    let txid_att: Option<NablaTxidAttestation> = match txid_attestation_cbor {
        Some(b) => Some(
            ciborium::de::from_reader(b)
                .map_err(|e| format!("RunCl5: bad txid_attestation: {e}"))?,
        ),
        None => None,
    };
    let oods_att: Option<axiom_core_logic::types::NablaOodsAttestation> =
        match oods_attestation_cbor {
            Some(b) => Some(
                ciborium::de::from_reader(b)
                    .map_err(|e| format!("RunCl5: bad oods_attestation: {e}"))?,
            ),
            None => None,
        };
    let sk = if client_private_key.is_empty() {
        None
    } else {
        Some(client_private_key)
    };

    let (_accepted, proof, inputs, outputs) = with_interpreter(|interp, core_id| {
        let inputs = axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs(
            receiver_pk,
            &bundle,
            current_balance,
            wallet_seq,
            current_hibernation,
            current_wall_clock_lock,
            current_emission_claimed_epoch,
            current_stake_floor_until,
            current_wallet_format,
            state_id,
            prev_receipts,
            claim,
            txid_att,
            // YPX-021 §8.2 / YPX-022 §2.2.2 — the reading rides the register
            // ack (stashed on the wallet), no TCP fetch needed. Core CL5
            // refuses a hibernation-exit self-redeem (HAL/RECALL completion)
            // without a verified-healthy reading; a plain redeem with None
            // stays a legal flagless receipt.
            oods_att,
            core_id,
        );
        // W7e-a: keep the inputs the AVM ran — the redeem leg is built from them.
        let kept = inputs.clone();
        execute_and_attest_full(interp, inputs, core_id, sk, now_secs, "CL5")
            .map(|(a, p, o)| (a, p, kept, o))
    })??;
    Ok(axiom_sdk_core::Cl5Run {
        proof,
        inputs: alloc::boxed::Box::new(inputs),
        outputs: alloc::boxed::Box::new(outputs),
    })
}
