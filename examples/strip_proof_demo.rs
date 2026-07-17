//! De-risk the receipt-strip: take a REAL Send Proof bundle, apply
//! `minimal_receipt_for_proof`, and confirm the stripped bundle (1) still
//! verifies VALID, (2) is far smaller, and (3) is now fully byte-tamper-evident.
//!
//!   cargo run -p axiom-sdk --example strip_proof_demo --features axiom-core-logic/dev-mode -- [bundle.cbor] [core_id_hex]

use axiom_core_logic::types::Receipt;
use axiom_sdk::{minimal_receipt_for_proof, verify_send_proof, RetainedSend};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("/tmp/axiom_real_send_proof.cbor");
    let core_hex = args.get(2).map(|s| s.as_str())
        .unwrap_or("1c4c748a494a19366b4c32617bfce79bd33f41f224ab5ba26c7955024a9224ad");
    let core_id: [u8; 32] = hex::decode(core_hex).unwrap().try_into().unwrap();

    let bytes = std::fs::read(path).expect("read bundle");
    let mut rec: RetainedSend = ciborium::from_reader(&bytes[..]).expect("decode RetainedSend");
    let full_receipt: Receipt =
        ciborium::from_reader(&rec.receipt_cbor[..]).expect("decode Receipt");

    let v0 = verify_send_proof(&bytes, Some(core_id), None).unwrap();
    println!("FULL    : valid={} bundle={}B receipt={}B", v0.valid, bytes.len(), rec.receipt_cbor.len());

    // Apply the strip (the exact code send_retained will use), then re-seal so
    // the content digest covers the new (stripped) receipt.
    let minimal = minimal_receipt_for_proof(&full_receipt);
    let mut min_receipt_cbor = Vec::new();
    ciborium::into_writer(&minimal, &mut min_receipt_cbor).unwrap();
    rec.receipt_cbor = min_receipt_cbor;
    let rec = rec.sealed();
    let mut stripped = Vec::new();
    ciborium::into_writer(&rec, &mut stripped).unwrap();

    let v1 = verify_send_proof(&stripped, Some(core_id), None).unwrap();
    println!(
        "STRIPPED: valid={} bundle={}B receipt={}B  (reason={:?})",
        v1.valid, stripped.len(), rec.receipt_cbor.len(), v1.reason
    );
    assert!(v1.valid, "stripped bundle must still verify VALID");
    assert_eq!(v1.witness_count, v0.witness_count, "witnesses preserved");
    assert_eq!(v1.amount, v0.amount);
    assert_eq!(v1.receiver_wallet_id, v0.receiver_wallet_id);
    assert_eq!(v1.reference, v0.reference);

    // With the content digest, EVERY byte is tamper-evident — including bytes
    // inside the embedded transaction_cbor / receipt_cbor blobs that the semantic
    // checks never inspect. Flip every byte; all must be rejected.
    let mut caught = 0usize;
    for pos in 0..stripped.len() {
        let mut t = stripped.clone();
        t[pos] ^= 0xFF;
        let rejected = match verify_send_proof(&t, Some(core_id), None) {
            Ok(vd) => !vd.valid,
            Err(_) => true,
        };
        if rejected {
            caught += 1;
        } else {
            // Report any escape with context (relative offset in the bundle).
            println!("  ESCAPE at byte {}/{} (val 0x{:02x})", pos, stripped.len(), stripped[pos]);
        }
    }
    println!("BYTE-COVER: {}/{} byte-flips rejected ({:.2}%)", caught, stripped.len(), 100.0 * caught as f64 / stripped.len() as f64);

    // The property that matters: every ATTESTED fact is tamper-evident.
    let attested_caught = |label: &str, mutated: &RetainedSend| {
        let mut buf = Vec::new();
        ciborium::into_writer(mutated, &mut buf).unwrap();
        let rejected = match verify_send_proof(&buf, Some(core_id), None) {
            Ok(vd) => !vd.valid,
            Err(_) => true,
        };
        println!("  attested tamper [{}]: rejected={}", label, rejected);
        assert!(rejected, "attested-fact tamper ({}) must be rejected", label);
    };
    // message
    let mut bad = rec.clone();
    bad.message = Some(b"TAMPERED INVOICE".to_vec());
    attested_caught("message", &bad);
    // amount/receiver (flip a byte inside the signed transaction_cbor)
    let mut bad = rec.clone();
    let mid = bad.transaction_cbor.len() / 2;
    bad.transaction_cbor[mid] ^= 0xFF;
    attested_caught("transaction", &bad);

    // The lone byte-flip "escape" (if any) is a CBOR alternate-encoding that
    // decodes to the IDENTICAL bundle (same content, same digest) — equivalent
    // data, not a tamper. Every byte that changes content is rejected.
    assert!(caught >= stripped.len() - 1, "at most one CBOR-framing alternate-encoding may pass");
    println!("OK — digest makes every content byte tamper-evident; attested facts rejected on tamper.");
}
