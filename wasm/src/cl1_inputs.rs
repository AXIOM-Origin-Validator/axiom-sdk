//! CL1 attestation-input builder — wasm-local.
//!
//! A faithful no_std port of `axiom-sdk`'s `cl1.rs::build_cl1_inputs`, kept
//! ENTIRELY in the wasm crate so Mac's `sdk/client/src/cl1.rs` is never touched
//! (the "additive sdk-core / don't disturb Mac" rule). This is safe re:
//! CLAUDE.md §12 because — unlike CL5 — Lambda does NOT recompute the CL1
//! `input_hash` from its own builder: the witness path verifies the proof's
//! self-declared `dmap_input_hash` and re-runs Core itself plus the §15
//! anchor check (see lambda/src/consensus.rs witness path). So the CL1
//! inputs only need to make Core CL1 *accept* and the DMAP proof verify —
//! byte-identity with desktop is not a correctness requirement here. When
//! AXIOM Origin green-lights a shared-builder consolidation, this collapses into
//! one no_std function both sides call.
//!
//! `tx_json` / `current_state_json` are JSON (serde_json::Value);
//! `prev_receipts_cbor` / `fact_chain_cbor` are CBOR bytes — NOT JSON,
//! which would corrupt the raw byte-strings (witness sigs / FACT
//! signatures) into integer arrays. Mirrors the desktop contract exactly.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use axiom_core_logic::types::{
    CoreLogicMode, FactChain, PublicInputs, Receipt, Transaction, TxKind, WalletState,
};

/// Build CL1-mode `PublicInputs` from the `RunCl1` payloads.
pub(crate) fn build_cl1_inputs(
    tx_json: &[u8],
    current_state_json: &[u8],
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    local_core_id: [u8; 32],
) -> Result<PublicInputs, String> {
    // The canonical wire CBOR emits three bool discriminators — `is_heal`,
    // `is_validator_withdrawal_mint`, `is_genesis_claim` — that are NOT
    // fields on `Transaction` (post-9B.1 they decompose from `kind`). With
    // `#[serde(deny_unknown_fields)]` they'd reject; strip + rebuild `kind`.
    let tx_val: serde_json::Value =
        serde_json::from_slice(tx_json).map_err(|e| format!("CL1: bad tx json: {e}"))?;
    let (kind, tx_clean) = {
        use serde_json::Value;
        let mut json = tx_val;
        let (is_heal, is_mint, is_genesis, is_hal_reanchor, is_recall);
        if let Some(obj) = json.as_object_mut() {
            is_heal = matches!(obj.remove("is_heal"), Some(Value::Bool(true)));
            is_mint = matches!(obj.remove("is_validator_withdrawal_mint"), Some(Value::Bool(true)));
            is_genesis = matches!(obj.remove("is_genesis_claim"), Some(Value::Bool(true)));
            // YPX-020 HAL — keep the re-anchor kind so the CL1 proof matches.
            is_hal_reanchor = matches!(obj.remove("is_hal_reanchor"), Some(Value::Bool(true)));
            is_recall = matches!(obj.remove("is_recall"), Some(Value::Bool(true)));
        } else {
            is_heal = false;
            is_mint = false;
            is_genesis = false;
            is_hal_reanchor = false;
            is_recall = false;
        }
        let kind = if is_mint {
            TxKind::ValidatorWithdrawalMint
        } else if is_genesis {
            TxKind::GenesisClaim
        } else if is_recall {
            TxKind::Recall
        } else if is_hal_reanchor {
            TxKind::HalReanchor
        } else if is_heal {
            TxKind::Heal
        } else {
            TxKind::Normal
        };
        (kind, json)
    };
    let mut tx: Transaction =
        serde_json::from_value(tx_clean).map_err(|e| format!("CL1: bad TX: {e}"))?;
    tx.kind = kind;

    let current_state: Option<WalletState> = {
        let v: serde_json::Value = serde_json::from_slice(current_state_json)
            .unwrap_or(serde_json::Value::Null);
        if v.is_null() {
            None
        } else {
            serde_json::from_value(v).ok()
        }
    };

    // prev_receipts: CBOR, one Receipt per slice (raw byte types preserved).
    let mut prev_receipts: Vec<Receipt> = Vec::with_capacity(prev_receipts_cbor.len());
    for (idx, bytes) in prev_receipts_cbor.iter().enumerate() {
        let r: Receipt = ciborium::de::from_reader(*bytes)
            .map_err(|e| format!("CL1: bad prev_receipts[{idx}]: {e}"))?;
        prev_receipts.push(r);
    }

    let sender_fact_chain: Option<FactChain> = match fact_chain_cbor {
        Some(bytes) if !bytes.is_empty() => Some(
            ciborium::de::from_reader(bytes).map_err(|e| format!("CL1: bad fact_chain: {e}"))?,
        ),
        _ => None,
    };

    Ok(PublicInputs {
        oods_attestation: None, // YPX-021 — CL1 self-check stamps no receipt
        recall_attestation: None,
        mode: CoreLogicMode::CL1,
        local_core_id,
        withdrawal_inputs: None,
        receiver_current_hibernation: None,
        transaction: tx,
        current_state,
        prev_receipts,
        vbc_bundle: None,
        cheque_bundle: None,
        receiver_pk: None,
        receiver_current_balance: None,
        receiver_wallet_seq: None,
        receiver_new_balance: None,
        receiver_new_state_id: None,
        my_validator_pk: None,
        overlapped_signatures: vec![],
        group_member_index: None,
        sender_fact_chain,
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
    })
}
