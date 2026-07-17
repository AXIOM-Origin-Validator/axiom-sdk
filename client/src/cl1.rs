//! CL1: Client-side Core validation via embedded AVM.
//!
//! Runs the same Core ELF as validators to validate a transaction
//! before sending it. Produces a DMAP attestation that validators
//! verify to prove the client ran the correct Core version.
//!
//! ELF is loaded from file at runtime (not compiled in) so Core
//! updates don't require SDK rebuilds.

use std::path::PathBuf;

use axiom_dmap_vm::AvmConfig;
use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// CL1 execution result.
pub struct Cl1Result {
    /// Whether Core accepted the transaction.
    pub accepted: bool,
    /// DMAP execution proof (for validators to verify).
    /// Empty if Core rejected or AVM not available.
    pub execution_proof: Vec<u8>,
    /// Core ID (BLAKE3 of ELF — must match validators).
    pub core_id: [u8; 32],
    /// Core's verdict when `accepted == false` (None when accepted).
    /// Lets callers surface the real cause (e.g. `ArkChargeNotOwner`)
    /// instead of a generic message.
    pub rejection_reason: Option<axiom_core_logic::types::ValidationError>,
}

/// Run CL1 validation on a transaction via the embedded AVM.
///
/// Loads the Core ELF from `elf_path`, creates an AVM interpreter,
/// and runs CL1 mode on the provided inputs. Returns the DMAP
/// attestation that proves the client ran the correct Core.
///
/// ELF discovery prefers the committed, git-synced
/// `core/artifacts/axiom-core.elf`, falling back to a local
/// `core/avm-guest/target/` build; `$AXIOM_CORE_ELF` overrides both.
pub fn run_cl1(
    elf_path: Option<&str>,
    tx_json: &serde_json::Value,
    current_state_json: &serde_json::Value,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    client_private_key: Option<&[u8]>,
) -> SdkResult<Cl1Result> {
    // Find ELF. Caller-supplied path bypasses the runtime cache (used
    // by tests / one-off tooling); normal SDK callers should have
    // called `axiom_sdk::setup()` at process start, in which case the
    // ELF is already cached in the runtime and we reuse it.
    let elf_bytes: Vec<u8> = if let Some(path) = elf_path {
        std::fs::read(path).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("CL1: cannot read ELF {}: {}", path, e),
        ))?
    } else if crate::runtime::is_initialized() {
        crate::runtime::runtime().elf_bytes.clone()
    } else {
        load_elf(None)?
    };
    let config = AvmConfig::from_elf(elf_bytes.clone());

    // Reuse the runtime's pre-warmed AVM if available, else build fresh.
    let avm = crate::cl_common::acquire_avm(elf_bytes);

    // Build PublicInputs for CL1 mode
    let inputs = build_cl1_inputs(tx_json, current_state_json, prev_receipts_cbor, fact_chain_cbor)?;

    // Execute + build the signed DMAP attestation. The execute/attest
    // block is identical for CL1 and CL5 (only the log label/path differ)
    // and is load-bearing — its input_hash must stay byte-equivalent to
    // Lambda's recompute — so it lives once in cl_common.
    let (accepted, proof, rejection_reason) = crate::cl_common::execute_and_attest(
        &avm,
        inputs,
        config.core_id,
        client_private_key,
        "CL1",
        "/tmp/axiom-cl1.log",
    )?;

    Ok(Cl1Result {
        accepted,
        execution_proof: proof,
        core_id: config.core_id,
        rejection_reason,
    })
}

/// Find and load the Core ELF file.
fn load_elf(explicit_path: Option<&str>) -> SdkResult<Vec<u8>> {
    let (bytes, _path) = load_elf_with_path(explicit_path)?;
    Ok(bytes)
}

/// Like [`load_elf`] but also returns the path the bytes were loaded
/// from. Used by `axiom_sdk::setup()` so the runtime can surface
/// "loaded from X" in diagnostics.
pub(crate) fn load_elf_with_path(
    explicit_path: Option<&str>,
) -> SdkResult<(Vec<u8>, String)> {
    if let Some(path) = explicit_path {
        let bytes = std::fs::read(path).map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("CL1: cannot read ELF {}: {}", path, e),
        ))?;
        return Ok((bytes, path.to_string()));
    }

    // AXIOM_CORE_ELF env var — explicit override (highest priority).
    if let Ok(env_path) = std::env::var("AXIOM_CORE_ELF") {
        if let Ok(bytes) = std::fs::read(&env_path) {
            return Ok((bytes, env_path));
        }
    }

    // Standard search locations, in priority order:
    //   1. core/artifacts/ — the committed, git-synced published ELF.
    //      After a `git pull` that republishes it ("chore: publish
    //      ELF ..."), this is the canonical Core the rest of the tree
    //      agrees on. Preferred so a stale local build cannot silently
    //      win and trip the canonical-CoreID gate.
    //   2. core/avm-guest/target/ — a gitignored local build output;
    //      fallback only. To deliberately run a locally rebuilt Core,
    //      set AXIOM_CORE_ELF (handled above) — you opt into a
    //      non-canonical Core, never trip into a stale one by accident.
    // Each tier also resolves `~/axiom/src/...` so Mac + Linux dev
    // layouts both work without AXIOM_CORE_ELF (pre-fix only the Linux
    // box's absolute path was hardcoded, silently degrading CL1 proofs
    // to empty on every other host).
    let home = std::env::var("HOME").ok();
    let dirs_for = |sub: &str| -> Vec<PathBuf> {
        let mut v = Vec::new();
        if let Some(h) = &home {
            v.push(PathBuf::from(format!(
                "{}/axiom/src/core/{}/axiom-core.elf", h, sub)));
        }
        v.push(PathBuf::from(format!("core/{}/axiom-core.elf", sub)));
        v.push(PathBuf::from(format!("../core/{}/axiom-core.elf", sub)));
        // (the legacy hardcoded /home/<user>/axiom/src absolute was removed —
        // the $HOME-based path above already resolves it on the Linux box, and a
        // baked operator username violates the reproducible-build path hygiene.)
        v
    };
    let mut candidates: Vec<PathBuf> = dirs_for("artifacts");
    candidates.extend(dirs_for("avm-guest/target"));

    for path in &candidates {
        if let Ok(bytes) = std::fs::read(path) {
            return Ok((bytes, path.display().to_string()));
        }
    }

    let searched = candidates.iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n  - ");
    Err(SdkError::fatal(
        ErrorCode::InternalError,
        format!(
            "CL1: Core ELF not found. Searched:\n  - {}\n\
             Pull latest master to get the published core/artifacts/ ELF, \
             or set AXIOM_CORE_ELF=<path> to point at a local Core build.",
            searched,
        ),
    ))
}

/// Build PublicInputs for CL1 mode from JSON values.
fn build_cl1_inputs(
    tx_json: &serde_json::Value,
    current_state_json: &serde_json::Value,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
) -> SdkResult<axiom_core_logic::types::PublicInputs> {
    use axiom_core_logic::types::*;

    // Parse transaction. The wire-format CBOR (produced by
    // `Transaction::to_canonical_cbor_value`) emits three bool
    // discriminators — `is_heal`, `is_validator_withdrawal_mint`, plus
    // SDK-side `is_genesis_claim` — that are NOT fields on the
    // `Transaction` struct (post-9B.1 they're decomposed from `kind`).
    // With `#[serde(deny_unknown_fields)]` on Transaction, leaving them
    // in would cause "CL1: bad TX: unknown field …" rejection.
    //
    // Strip them off first and use them to reconstruct `kind` after
    // the struct is parsed. This keeps the canonical encoder as the
    // single source of truth for wire bytes while letting the AVM
    // guest's input PublicInputs.transaction.kind carry the right
    // discriminant.
    let (kind, tx_json_clean) = {
        use serde_json::Value;
        let mut json = tx_json.clone();
        let is_heal;
        let is_mint;
        let is_genesis;
        let is_hal_reanchor;
        let is_recall;
        if let Some(obj) = json.as_object_mut() {
            is_heal         = matches!(obj.remove("is_heal"),                      Some(Value::Bool(true)));
            is_mint         = matches!(obj.remove("is_validator_withdrawal_mint"), Some(Value::Bool(true)));
            is_genesis      = matches!(obj.remove("is_genesis_claim"),             Some(Value::Bool(true)));
            // YPX-020 HAL: the local CL1 proof MUST execute Core with the
            // re-anchor kind, or the proof's input hash won't match Lambda's
            // recompute (which decodes the same bool) and the TX is rejected.
            is_hal_reanchor = matches!(obj.remove("is_hal_reanchor"),             Some(Value::Bool(true)));
            // YPX-022 RECALL: strip the same way HAL does — the local CL1 proof must
            // execute Core with the Recall kind AND the typed Transaction must not carry
            // an unknown `is_recall` field (the ELF's serde deserialize rejects it).
            is_recall       = matches!(obj.remove("is_recall"),                    Some(Value::Bool(true)));
        } else {
            is_heal = false; is_mint = false; is_genesis = false; is_hal_reanchor = false; is_recall = false;
        }
        // Mutual exclusion is enforced by the struct's TxKind enum;
        // priority order here mirrors that — mint and genesis are
        // narrower categories that subsume the heal bool when both
        // would match (shouldn't happen, but be deterministic).
        let kind = if is_mint        { TxKind::ValidatorWithdrawalMint }
                   else if is_genesis { TxKind::GenesisClaim }
                   else if is_hal_reanchor { TxKind::HalReanchor }
                   else if is_recall  { TxKind::Recall }
                   else if is_heal    { TxKind::Heal }
                   else               { TxKind::Normal };
        (kind, json)
    };
    let mut tx: Transaction = serde_json::from_value(tx_json_clean)
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("CL1: bad TX: {}", e)))?;
    tx.kind = kind;

    // Parse current state
    let state: Option<WalletState> = if !current_state_json.is_null() {
        serde_json::from_value(current_state_json.clone()).ok()
    } else {
        None
    };

    // Parse prev_receipts directly from CBOR bytes — Core CL1 requires
    // the sender's last receipt as S-ABR overlap proof when wallet_seq > 1;
    // without it CL1 rejects MissingPrevReceipts and every post-genesis
    // send fails. Going through serde_json::Value would flatten byte
    // strings into integer arrays and risk silent corruption; CL1 expects
    // the same byte types Core CL3 wrote.
    let mut prev_receipts: Vec<Receipt> = Vec::with_capacity(prev_receipts_cbor.len());
    for (idx, bytes) in prev_receipts_cbor.iter().enumerate() {
        let r: Receipt = ciborium::de::from_reader(*bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("CL1: bad prev_receipts[{}]: {}", idx, e),
            )
        })?;
        prev_receipts.push(r);
    }

    // [CL1-READ-HASH] — pair with [STORE-DIAG] from sdk-core wallet.rs.
    // If the read-side blake3[..8] matches a write-side blake3[..8], the
    // wallet save/load round-trip preserved the bytes byte-for-byte and
    // corruption (if any) is in-memory at write time. If they differ,
    // the wallet file format mutates the bytes between save and load.
    if let Some(bytes) = fact_chain_cbor {
        if !bytes.is_empty() {
            let h = blake3::hash(bytes);
            let hex8: String = h.as_bytes().iter().take(8)
                .map(|x| format!("{:02x}", x)).collect();
            eprintln!(
                "[CL1-READ-HASH] fact_chain_cbor len={} blake3[..8]={}",
                bytes.len(), hex8,
            );
        }
    }

    // Parse sender_fact_chain directly from CBOR bytes (same reasoning —
    // FactWitness signatures are raw bytes, JSON would corrupt them).
    let fact_chain: Option<FactChain> = match fact_chain_cbor {
        Some(bytes) if !bytes.is_empty() => Some(
            ciborium::de::from_reader(bytes).map_err(|e| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("CL1: bad fact_chain: {}", e),
                )
            })?,
        ),
        _ => None,
    };

    // CL1-side struct-level pre-flight on the deserialized FactChain.
    //
    // Heal CL1 fails with FactInvalidSignature on the same bytes that
    // heal.rs:631's pre-flight verifies natively as OK. That pre-flight
    // verifies the wallet's raw CBOR bytes (`wallet.fact_chain()`); this
    // verify runs on the struct that was just decoded from those same
    // bytes — i.e., the exact value about to be embedded in PublicInputs
    // and shipped to the AVM via `into_writer(&inputs)`.
    //
    // Outcome cases:
    //   PASS here + AVM reject → divergence is in host-serialize →
    //     guest-deserialize → guest verify_fact_chain (ELF or wire).
    //   FAIL here → struct decoded from those bytes is internally
    //     inconsistent. Compare with heal.rs:631 — if that says OK and
    //     this says FAIL on the same bytes, somebody mutated
    //     wallet.fact_chain() between the two reads.
    //
    // Eprintln-only — does not change the returned inputs.
    if let Some(ref fc) = fact_chain {
        match axiom_core_logic::fact::verify_fact_chain(fc) {
            Ok(scar_count) => eprintln!(
                "[CL1-DIAG] post-deserialize fact_chain OK: links={}, scars={}",
                fc.links.len(), scar_count,
            ),
            Err(e) => eprintln!(
                "[CL1-DIAG] post-deserialize fact_chain FAILED: {:?} (links={}). \
                 Same bytes that heal.rs:631 verifies natively. If pre-flight passed \
                 but this failed, the wallet bytes mutated between reads OR ciborium \
                 decode dropped a field on a code path with different feature flags.",
                e, fc.links.len(),
            ),
        }
    }

    Ok(PublicInputs {
        mode: CoreLogicMode::CL1,
        // YPX-021: CL1 is the client self-check — it stamps no receipt, so
        // no OODS reading rides its inputs. The flag is derived at CL3/CL5.
        oods_attestation: None,
        recall_attestation: None,
        transaction: tx,
        current_state: state,
        prev_receipts,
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
        sender_fact_chain: fact_chain,
        max_fact_links: None,
        receiver_fact_chain: None,
        my_dilithium_sk: None,
        my_dilithium_pk: None,
        my_validator_id: None,
        fact_witness_sigs: vec![],
        issuer_sphincs_sk: None,
        cl1_execution_proof: None,
        zkp_nonce: None,
        scar_heal_tx_id: None,
        scar_heal_nabla_id: None,
        scar_heal_root_hash: None,
        audit_confirmation: None,
        nonce_response: None,
        audit_response: None,
        wallet_secret: None,
        fanout_message: None,
        candidate_balance: None,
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
    
        withdrawal_inputs: None,
    })
}
