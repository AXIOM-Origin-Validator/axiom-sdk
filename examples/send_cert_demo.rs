//! Render a Send Proof certificate PDF from sample data, to preview the layout.
//! The rendering path is the real `render_send_certificate_pdf`; only the verdict
//! data is illustrative (a real verdict comes from `verify_send_proof`).
//!
//!   cargo run -p axiom-sdk --example send_cert_demo --features axiom-core-logic/dev-mode

use axiom_sdk::{render_send_certificate_pdf, RetainedSend, SendProofVerdict};

fn main() {
    let message = b"Invoice INV-2026-0042 - retainer, June 2026 (SWIFT MT103 :70:)".to_vec();
    let reference = blake3::hash(&message).to_hex().to_string();

    let record = RetainedSend {
        format_version: 1,
        kind: "send".to_string(),
        txid_hex: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string(),
        transaction_cbor: Vec::new(), // illustrative — real bundle binds the canonical tx
        receipt_cbor: Vec::new(),
        message: Some(message.clone()),
        anchor_ref: "axiom-mainnet-genesis-roots-v1".to_string(),
        bundle_digest: [0u8; 32],
    };
    let mut proof = Vec::new();
    ciborium::into_writer(&record, &mut proof).expect("encode RetainedSend");

    let verdict = SendProofVerdict {
        valid: true,
        reason: None,
        txid_hex: record.txid_hex.clone(),
        sender_wallet_id: "alice.axc-3f2a9c1e4b7d8056".to_string(),
        receiver_wallet_id: "bob.axc-9d1c4e7a2b6f3018".to_string(),
        amount: 12_500_000_000, // 1.25 AXC (10 atoms/AXC * 1e9)
        reference,
        message: Some(message),
        core_id_hex: "d339169577d45954e12f17221f9e244357bc8cc1c4464330adea8bb9ab7236fe".to_string(),
        sdid_hex: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        witness_count: 3,
    };

    let pdf = render_send_certificate_pdf(&verdict, &proof).expect("render PDF");
    let out = "/tmp/axiom_send_certificate.pdf";
    std::fs::write(out, &pdf).expect("write PDF");
    println!("wrote {} ({} bytes)", out, pdf.len());

    // Also dump the text certificate for quick inspection.
    let text = axiom_sdk::render_send_certificate(&verdict, &proof);
    std::fs::write("/tmp/axiom_send_certificate.txt", &text).expect("write txt");
    println!("text certificate:\n{}", text);
}
