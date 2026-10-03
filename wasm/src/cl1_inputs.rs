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
//! The transaction and declared state arrive as the Core types (KI#242,
//! 2026-10-02 — they were `tx_json` / `current_state_json` bytes re-parsed
//! through `serde_json::Value`); `prev_receipts_cbor` / `fact_chain_cbor` are
//! the wallet's stored CBOR blobs. Mirrors the desktop contract exactly.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use axiom_core_logic::types::{
    CoreLogicMode, FactChain, PublicInputs, Receipt, Transaction, WalletState,
};

/// Build CL1-mode `PublicInputs` from the `RunCl1` payloads.
pub(crate) fn build_cl1_inputs(
    tx: &Transaction,
    current_state: Option<&WalletState>,
    prev_receipts_cbor: &[&[u8]],
    fact_chain_cbor: Option<&[u8]>,
    // YP §26.17.6.5 B4 — the wallet's certificates for the chain's witnesses.
    fact_certificates: &[axiom_core_logic::types::VBCProofBundle],
    local_core_id: [u8; 32],
) -> Result<PublicInputs, String> {
    // The Core types themselves — no decode left to drift.
    //
    // ⚠ WAS `serde_json::from_slice(tx_json)` → `from_value::<Transaction>` and a
    // state decoded `.ok()` (a malformed one became `None`: CL1 on NO state) —
    // and before that a strip-and-reconstruct block, the browser twin of
    // `sdk/client/src/cl1.rs`, which had DRIFTED from it (it tested `is_recall`
    // before `is_hal_reanchor`; the native one tested hal first). `kind` is a
    // field of the `Transaction`, and since KI#242 there is no JSON hop either.
    let tx: Transaction = tx.clone();
    let current_state: Option<WalletState> = current_state.cloned();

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
        fact_certificates: fact_certificates.to_vec(),
        oods_attestation: None, // YPX-021 — CL1 self-check stamps no receipt
        recall_attestation: None,
        fob_claim_attestation: None,
        // §5.2.2b — a credential PRESENTED as admission. CL1 is the client
        // self-check and never carries one; the native twin agrees.
        claimant_vbc: None,
        // §5.2.2c — the RECEIVER's stake lock, which only a validator holding
        // stored state can supply. None on the client self-check.
        receiver_current_wall_clock_lock: None,
        receiver_current_emission_claimed_epoch: None,
        receiver_current_stake_floor_until: None,
        receiver_current_wallet_format: None,
        zkq_request: None, // YPX-007 §9.2 — mode ZkpQualify only
        receiver_witness: None,
        receiver_signing_key: None,
        mode: CoreLogicMode::CL1,
        local_core_id,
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
    })
}
