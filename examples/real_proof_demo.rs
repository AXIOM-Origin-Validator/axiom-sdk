//! Produce a CRYPTOGRAPHICALLY-REAL Send Proof, verify it through the actual
//! `verify_send_proof`, and render the certificate from the VERIFIED verdict.
//!
//! Unlike `send_cert_demo` (which hand-sets a verdict for layout preview), this
//! builds a genuine bundle — real Ed25519 client_sig, real AXIOM_WITNESS_V2
//! commitment, real receipt_commitment, 3 distinct real-signing validators — so
//! `verify_send_proof` returns VALID over the SAME code path a live
//! `send_retained` proof hits (the verifier checks signature validity, not VBC
//! membership, so test keys are indistinguishable from network validators).
//!
//! Writes /tmp/real_send_proof.cbor (feed it to UNCLE Sam / the webclient) and
//! /tmp/real_send_certificate.pdf.
//!
//!   cargo run -p axiom-sdk --example real_proof_demo --features axiom-core-logic/dev-mode

use axiom_core_logic::types::{Receipt, Transaction, WitnessSig};
use axiom_sdk::{
    render_send_certificate_pdf, verify_send_proof, RetainedSend,
    AXIOM_VERIFICATION_ANCHOR_REF, SEND_PROOF_FORMAT_VERSION,
};
use ed25519_dalek::{Signer, SigningKey};

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b { s.push_str(&format!("{:02x}", x)); }
    s
}

fn main() {
    let message: &[u8] = b"Invoice INV-2026-0815 - net 30 - PO #44821";
    let reference = blake3::hash(message).to_hex().to_string();
    let core_id = [9u8; 32];

    let client = SigningKey::from_bytes(&[7u8; 32]);
    let mut tx = Transaction {
        consumed_state_id: [4u8; 32],
        client_pk: client.verifying_key().to_bytes().to_vec(),
        sender_wallet_id: "treasury@acme-bank.com/a3f7b2c1".to_string(),
        wallet_seq: 7,
        receiver_wallet_id: "payments@vendor-co.com/9e4d1f08".to_string(),
        amount: 250_000_000_000,
        reference: reference.clone(),
        nonce: 4_418_205,
        epoch: 1771,
        core_id,
        ..Default::default()
    };
    let sig_msg = axiom_core_logic::validation::compute_signing_message_public(&tx);
    tx.client_sig = client.sign(&sig_msg).to_bytes().to_vec();

    let txid = axiom_core_logic::compute::compute_txid(&tx);
    let commitment = {
        let mut h = blake3::Hasher::new();
        h.update(b"AXIOM_WITNESS_V2");
        h.update(&tx.consumed_state_id);
        h.update(&tx.client_pk);
        h.update(&tx.wallet_seq.to_le_bytes());
        h.update(tx.receiver_wallet_id.as_bytes());
        h.update(&tx.amount.to_le_bytes());
        h.update(&tx.nonce.to_le_bytes());
        *h.finalize().as_bytes()
    };

    let mk_ws = |seed: u8| -> WitnessSig {
        let v = SigningKey::from_bytes(&[seed; 32]);
        WitnessSig {
            validator_id: [seed; 32],
            validator_pk: v.verifying_key().to_bytes().to_vec(),
            vbc_bundle: None,
            carrier_type: String::new(),
            carrier_address: String::new(),
            signature: v.sign(&commitment).to_bytes().to_vec(),
            execution_proof: Vec::new(),
            proof_type: 0,
            availability_attestation: None,
            validator_hints: Vec::new(),
            fact_signature: None,
            checkpoint_sig: None,
            receipt_signature: None,
            receipt_commitment_sig: None,
            rate_bps: 0,
            slot_amount: 0,
        }
    };
    let state_hash = [1u8; 32];
    let receipt = Receipt {
        txid,
        state_hash,
        produced_state_id: [2u8; 32],
        new_wallet_seq: tx.wallet_seq,
        commitment_hash: commitment,
        sdid: [3u8; 32],
        lineage_hash: [0u8; 32],
        core_version: String::new(),
        core_id,
        witness_sigs: vec![mk_ws(11), mk_ws(12), mk_ws(13)],
        epoch: tx.epoch,
        fact_proof: None,
        required_k: 3,
        receipt_commitment: axiom_core_logic::compute::compute_receipt_commitment(
            &txid, &state_hash, tx.wallet_seq, &commitment, tx.epoch, false,
        ),
        fee_breakdown: Vec::new(),
        is_dev_class: false,
    };

    let mut tx_cbor = Vec::new();
    ciborium::into_writer(&tx, &mut tx_cbor).unwrap();
    let mut receipt_cbor = Vec::new();
    ciborium::into_writer(&receipt, &mut receipt_cbor).unwrap();
    let rec = RetainedSend {
        format_version: SEND_PROOF_FORMAT_VERSION,
        kind: "send".to_string(),
        txid_hex: hex_lower(&txid),
        transaction_cbor: tx_cbor,
        receipt_cbor,
        message: Some(message.to_vec()),
        anchor_ref: AXIOM_VERIFICATION_ANCHOR_REF.to_string(),
        bundle_digest: [0u8; 32],
    }
    .sealed();
    let mut proof = Vec::new();
    ciborium::into_writer(&rec, &mut proof).unwrap();

    // Verify through the REAL verifier the apps call.
    let verdict = verify_send_proof(&proof, Some(core_id), None).expect("decode");
    assert!(verdict.valid, "real proof must verify VALID; reason={:?}", verdict.reason);
    println!("verify_send_proof => VALID");
    println!("  witnesses {}  amount {}  txid {}", verdict.witness_count, verdict.amount, verdict.txid_hex);

    std::fs::write("/tmp/real_send_proof.cbor", &proof).unwrap();
    println!("wrote /tmp/real_send_proof.cbor ({} bytes) — feed to UNCLE Sam / webclient", proof.len());

    let pdf = render_send_certificate_pdf(&verdict, &proof).expect("render");
    std::fs::write("/tmp/real_send_certificate.pdf", &pdf).unwrap();
    println!("wrote /tmp/real_send_certificate.pdf ({} bytes)", pdf.len());
}
