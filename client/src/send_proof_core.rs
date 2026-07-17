//! Core-attested Send Proof verification (mode `CL12`) — the AUTHORITATIVE path.
//!
//! There are two verifiers for a retained Send Proof, and they are complementary:
//!
//! - **Library path** (`axiom_sdk_core::send_proof::verify_send_proof` /
//!   `verify_send_proof_pq`): fast, offline, WASM-safe. The verdict is produced by
//!   SDK code. `verify_send_proof_pq` already walks each witness's VBC chain to the
//!   genesis roots, so it is cryptographically as strong — but the *verdict itself*
//!   is the SDK's, and a third party must trust the SDK binary that produced it.
//!
//! - **Core-attested path (this module)**: runs the SAME checks INSIDE the canonical
//!   Core ELF (mode `CL12`) via the DMAP-VM. The verdict is **Core's**, reproducible
//!   by anyone against the published CoreID, and — running the identical `CL12` mode
//!   under the zkVM instead of the DMAP-VM — attestable as a zero-knowledge receipt a
//!   forum can verify without trusting the verifier's machine. Core judges VBC expiry
//!   at the receipt's epoch ("were these legitimate validators WHEN they witnessed"),
//!   the consensus-faithful question.
//!
//! Use `verify_send_proof_pq` for a quick local/offline check; use this for the
//! authoritative, court-grade verdict. Both anchor to the same `ROOT_AUTHORITY_PKS`.
//!
//! Mirrors `cl1::run_cl1`'s ELF loading + AVM acquisition (no new ELF discovery).

use axiom_core_logic::types::{Receipt, Transaction, ValidationResult};
use axiom_core_logic::PublicInputs;
use axiom_sdk_core::send_proof::RetainedSend;

use crate::errors::{ErrorCode, SdkError, SdkResult};

/// Core's verdict on a retained Send Proof (the verdict is Core's, not the SDK's).
#[derive(Clone, Debug)]
pub struct CoreSendProofVerdict {
    /// True iff Core (mode CL12) accepted the proof.
    pub valid: bool,
    /// On reject, Core's `ValidationError` (Debug-formatted); `None` when valid.
    pub reason: Option<String>,
    /// The txid Core attested (hex), when valid.
    pub txid_hex: String,
    /// CoreID = BLAKE3(ELF) the verdict was produced under — pin this against the
    /// published anchor.
    pub core_id_hex: String,
}

/// Verify a retained Send Proof bundle INSIDE the Core ELF (mode `CL12`).
///
/// The decisive difference from the library `verify_send_proof`: Core verifies
/// every witness's VBC chains to the genesis `ROOT_AUTHORITY_PKS` (forgery-closing)
/// and the verdict is Core's, reproducible against the published CoreID.
///
/// `elf_path = None` reuses the SDK runtime's cached canonical ELF (call
/// `axiom_sdk::setup()` first), exactly like `run_cl1`; an explicit path bypasses
/// the cache (tests / one-off tooling). A malformed/undecodable bundle returns
/// `Err`; a decodable-but-rejected bundle returns `Ok` with `valid = false`.
pub fn verify_send_proof_core(
    proof_bytes: &[u8],
    elf_path: Option<&str>,
) -> SdkResult<CoreSendProofVerdict> {
    // ELF: explicit path > runtime cache > on-disk discovery (mirror run_cl1).
    let elf_bytes: Vec<u8> = if let Some(path) = elf_path {
        std::fs::read(path).map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("CL12: cannot read ELF {}: {}", path, e))
        })?
    } else if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        crate::cl1::load_elf_with_path(None)?.0
    };

    // Decode the bundle + its inner canonical CBOR. (The library digest/message
    // checks live in verify_send_proof; CL12 verifies the cryptographic core in
    // Core — txid bind, client sig, commitment, receipt commitment, per-witness
    // Ed25519 + VBC-to-genesis, k floor.)
    let rec: RetainedSend = ciborium::from_reader(proof_bytes).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("CL12: decode RetainedSend: {}", e))
    })?;
    let tx: Transaction = ciborium::from_reader(&rec.transaction_cbor[..]).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("CL12: decode transaction: {}", e))
    })?;
    let receipt: Receipt = ciborium::from_reader(&rec.receipt_cbor[..]).map_err(|e| {
        SdkError::fatal(ErrorCode::InternalError, format!("CL12: decode receipt: {}", e))
    })?;

    // Hand it to Core. The verdict below is Core's.
    let avm = crate::cl_common::acquire_avm(elf_bytes);
    let result = avm
        .execute_with_dmap(PublicInputs::for_send_proof_verify(tx, receipt))
        .map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("CL12: Core execution failed: {:?}", e))
        })?;

    let core_id_hex = hex_lower(&result.core_id);
    match result.outputs.result {
        ValidationResult::Accept => Ok(CoreSendProofVerdict {
            valid: true,
            reason: None,
            txid_hex: result.outputs.txid.map(|t| hex_lower(&t)).unwrap_or_default(),
            core_id_hex,
        }),
        ValidationResult::Reject | ValidationResult::Fatal => Ok(CoreSendProofVerdict {
            valid: false,
            reason: Some(
                result
                    .outputs
                    .rejection_reason
                    .map(|r| format!("{:?}", r))
                    .unwrap_or_else(|| "rejected".into()),
            ),
            txid_hex: rec.txid_hex,
            core_id_hex,
        }),
    }
}

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}
