//! Shared CL execute-and-attest helper for the embedded-AVM proof paths.
//!
//! `cl1.rs::run_cl1` (send) and `cl5.rs::run_cl5` (redeem) built their
//! own `PublicInputs` then ran a byte-identical block: CBOR the inputs
//! for the hash, `execute_with_dmap`, check Accept, log rejections to a
//! per-mode `/tmp/axiom-clN.log`, and on accept assemble + sign the
//! `DmapAttestation` and CBOR-encode it. That block is load-bearing —
//! the `input_hash` it produces must stay byte-equivalent to Lambda's
//! recompute — so it lived twice and had to be kept in lock-step by
//! hand. This is the single owner; both run_cl1 and run_cl5 build their
//! mode-specific inputs and hand them here.
//!
//! The only per-mode differences are the log label / path (folded into
//! `label` + `log_path` params); everything below is identical for CL1
//! and CL5 by construction.

use std::sync::Arc;

use axiom_core_logic::types::ValidationError;
use axiom_dmap_vm::AvmInterpreter;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// Acquire the AVM interpreter for a CL run: reuse the runtime's
/// pre-warmed instance when `setup()` ran and `warm_jit()` populated
/// the cache, otherwise construct fresh from `elf_bytes`.
///
/// The JIT compile happens inside `AvmInterpreter::new` (Cranelift
/// translates every block at construction, ~8s on M-series), so
/// sharing one cached instance pays that cost once per process. The
/// fresh-construct fallback covers tests / tooling that skip `setup()`.
/// `elf_bytes` is consumed only on the fallback path.
pub(crate) fn acquire_avm(elf_bytes: Vec<u8>) -> Arc<AvmInterpreter> {
    if crate::runtime::is_initialized() {
        if let Some(cached) = crate::runtime::runtime().avm.get() {
            return cached.clone();
        }
    }
    Arc::new(AvmInterpreter::new(elf_bytes, [0u8; 32]))
}

/// Run the built `PublicInputs` through the AVM with DMAP trace
/// collection and produce the signed, CBOR-encoded `DmapAttestation`.
///
/// Returns `(accepted, execution_proof, rejection_reason)`.
/// `execution_proof` is empty when Core rejected or no DMAP trace was
/// produced; `rejection_reason` carries Core's actual verdict when
/// `accepted == false` (and is `None` on accept) so callers can surface
/// the real cause — e.g. "Only the wallet owner can charge their Ark
/// wallet" — instead of a generic "may need heal" message.
///
/// `label` is the short mode tag ("CL1" / "CL5") used in the eprintln +
/// file log; `log_path` is the per-mode rolling rejection log.
pub(crate) fn execute_and_attest(
    avm: &Arc<AvmInterpreter>,
    inputs: axiom_core_logic::types::PublicInputs,
    core_id: [u8; 32],
    client_private_key: Option<&[u8]>,
    label: &str,
    log_path: &str,
) -> SdkResult<(bool, Vec<u8>, Option<ValidationError>)> {
    // Save inputs for hash computation (before execute consumes them).
    // CBOR not JSON — JSON's HashMap ordering / escaping / float
    // representation is non-deterministic enough to produce false-positive
    // InputHashMismatch between SDK and Lambda even when both build
    // identical typed values. [[feedback_no_json_in_protocol_path]].
    let inputs_for_hash = {
        let mut buf = Vec::new();
        ciborium::into_writer(&inputs, &mut buf)
            .unwrap_or_else(|e| panic!("CBOR encode {} inputs: {}", label, e));
        buf
    };

    // Execute with DMAP trace collection
    match avm.execute_with_dmap(inputs) {
        Ok(result) => {
            let accepted = result.outputs.result == axiom_core_logic::types::ValidationResult::Accept;
            let rejection_reason = if accepted { None } else { result.outputs.rejection_reason.clone() };
            if !accepted {
                // Surface the rejection cause. Without this the SDK silently
                // returns an empty execution_proof and Lambda rejects with
                // "missing execution proof" — diagnosing that requires
                // re-running by hand. Print the rejection_reason so the
                // root cause shows up in the soak parent log directly.
                eprintln!(
                    "[SDK {}] Core rejected: result={:?} reason={:?}",
                    label, result.outputs.result, result.outputs.rejection_reason,
                );
                // Also persist to the per-mode log so GUI apps (Mac
                // wallet) whose stderr lands in a tty buffer leave a
                // diagnosable trail on disk. Append-only; serves as a
                // rolling rejection log across sessions.
                let line = format!(
                    "[{}] result={:?} reason={:?}\n",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    result.outputs.result,
                    result.outputs.rejection_reason,
                );
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_path)
                    .and_then(|mut f| {
                        use std::io::Write;
                        f.write_all(line.as_bytes())
                    });
            }

            // Build DMAP attestation from trace
            let proof = if accepted {
                if let Some(ref trace) = result.dmap_trace {
                    let input_hash = *blake3::hash(&inputs_for_hash).as_bytes();
                    let output_hash = {
                        let mut buf = Vec::new();
                        ciborium::into_writer(&result.outputs, &mut buf)
                            .unwrap_or_else(|e| panic!("CBOR encode {} outputs: {}", label, e));
                        *blake3::hash(&buf).as_bytes()
                    };
                    // Derive client's Ed25519 PK for attestation identity
                    let (client_pk, client_sk_opt) = if let Some(sk_bytes) = client_private_key {
                        if sk_bytes.len() >= 32 {
                            let sk_arr: [u8; 32] = sk_bytes[..32].try_into().unwrap_or([0u8; 32]);
                            let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_arr);
                            let pk = signing_key.verifying_key().to_bytes();
                            (pk, Some(signing_key))
                        } else {
                            ([0u8; 32], None)
                        }
                    } else {
                        ([0u8; 32], None)
                    };

                    let mut attestation = axiom_dmap_vm::dmap::DmapAttestation::from_trace(
                        core_id,
                        input_hash,
                        output_hash,
                        trace,
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                        client_pk,
                    );

                    // Sign the attestation with client's Ed25519 key
                    if let Some(ref sk) = client_sk_opt {
                        use ed25519_dalek::Signer;
                        let payload = attestation.signing_payload();
                        let sig = sk.sign(&payload);
                        attestation.signature = sig.to_bytes().to_vec();
                    }

                    // CBOR — matches Lambda's verify path which decodes via
                    // ciborium. Sending JSON here when Lambda expects CBOR
                    // makes every proof fail to parse, the check returns
                    // false, and Lambda rejects every request success=false.
                    {
                        let mut buf = Vec::new();
                        let _ = ciborium::ser::into_writer(&attestation, &mut buf);
                        buf
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            Ok((accepted, proof, rejection_reason))
        }
        Err(e) => {
            // AVM execution error — not a protocol reject, an actual error
            Err(SdkError::fatal(
                ErrorCode::InternalError,
                format!("{} AVM execution failed: {}", label, e),
            ))
        }
    }
}

/// Build a precise, user-facing message for a CL (CL1 send / CL5 redeem)
/// rejection from Core's own `rejection_reason`.
///
/// Before this existed, every CL reject surfaced one hardcoded string —
/// "Local CL1 rejected the transaction … Wallet may need heal … Refusing
/// to send without a Core-signed execution proof." That mislabeled every
/// protocol-policy rejection (Ark rules, self-send, domain isolation, …)
/// as a proof or wallet-state problem and told the user to heal a
/// perfectly healthy wallet. A user sending to someone else's Ark address
/// (rejected with `ArkChargeNotOwner`, §11.9.1) got "may need heal" with
/// no hint of the real cause.
///
/// The heal hint is now appended ONLY for `StateNotAnchored` — the one
/// rejection whose documented recovery is `wallet.heal()` (CLAUDE.md §15).
/// Every other reason is reported verbatim via its `Display` text and
/// framed as a protocol rule, not a state/proof failure. `verb` is the
/// action for the message ("send", "genesis claim", "heal", "redeem").
pub(crate) fn cl_rejection_message(verb: &str, reason: &Option<ValidationError>) -> String {
    match reason {
        Some(ValidationError::StateNotAnchored) => format!(
            "Core rejected this {verb}: {}. The wallet's local state has diverged \
             from what the validators last witnessed — run wallet.heal() before \
             retrying (CLAUDE.md §15).",
            ValidationError::StateNotAnchored,
        ),
        Some(r) => format!(
            "Core rejected this {verb}: {r}. This is a protocol rule, not a \
             wallet-state or proof problem — the transaction is not permitted as \
             constructed.",
        ),
        None => format!(
            "Core rejected this {verb} but reported no reason. Refusing to proceed \
             without a Core-signed execution proof.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ark_charge_reject_names_real_cause_and_does_not_suggest_heal() {
        let msg = cl_rejection_message("send", &Some(ValidationError::ArkChargeNotOwner));
        // The real cause must be surfaced (Display of ArkChargeNotOwner).
        assert!(
            msg.contains("Only the wallet owner can charge their Ark wallet"),
            "Ark-charge reject must name the real cause, got: {msg}"
        );
        // The old bug: telling the user to heal a healthy wallet on a
        // pure policy rejection. Must NOT happen.
        assert!(
            !msg.to_lowercase().contains("heal"),
            "policy reject must not suggest heal, got: {msg}"
        );
    }

    #[test]
    fn state_not_anchored_reject_suggests_heal() {
        let msg = cl_rejection_message("send", &Some(ValidationError::StateNotAnchored));
        assert!(
            msg.contains("wallet.heal()"),
            "StateNotAnchored is the one healable reject, got: {msg}"
        );
    }

    #[test]
    fn missing_reason_falls_back_to_proof_message() {
        let msg = cl_rejection_message("send", &None);
        assert!(
            msg.contains("no reason") && msg.contains("execution proof"),
            "missing-reason fallback wrong, got: {msg}"
        );
    }
}
