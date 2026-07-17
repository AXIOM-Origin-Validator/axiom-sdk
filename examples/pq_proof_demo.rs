//! De-risk the PQ-durable Send Proof: take a REAL full Receipt (with each
//! witness's VBC bundle intact — e.g. a wallet's stored `last_receipt`), apply
//! `minimal_receipt_for_proof_keep_vbc`, seal a bundle, and confirm:
//!   (1) `verify_send_proof_pq` walks each witness's SPHINCS+ VBC chain to the
//!       genesis roots and returns VALID — proving the witnesses are REAL network
//!       validators, post-quantum, with no network lookup;
//!   (2) the classical `verify_send_proof` also accepts it (PQ bundle is a
//!       superset);
//!   (3) the SAME bundle stripped of VBCs (the classical/forgery shape) is
//!       REJECTED by `verify_send_proof_pq` — the forgery gap the PQ variant closes.
//!
//! Input is a RetainedSend CBOR whose receipt still carries `vbc_bundle`s — the
//! easiest source is `send(retain=True, pq=True)` (Python) / `send_retained_pq`.
//!
//!   cargo run -p axiom-sdk --example pq_proof_demo --features axiom-core-logic/dev-mode -- <pq_bundle.cbor> [core_id_hex]

use axiom_sdk::{minimal_receipt_for_proof, verify_send_proof, verify_send_proof_pq, RetainedSend};
use axiom_core_logic::types::Receipt;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("/tmp/axiom_pq_send_proof.cbor");
    let core_hex = args.get(2).map(|s| s.as_str())
        .unwrap_or("1c4c748a494a19366b4c32617bfce79bd33f41f224ab5ba26c7955024a9224ad");
    let core_id: [u8; 32] = hex::decode(core_hex).unwrap().try_into().unwrap();

    let bytes = std::fs::read(path).expect("read PQ bundle");
    let rec: RetainedSend = ciborium::from_reader(&bytes[..]).expect("decode RetainedSend");
    let full: Receipt = ciborium::from_reader(&rec.receipt_cbor[..]).expect("decode Receipt");
    let with_vbc = full.witness_sigs.iter().filter(|w| w.vbc_bundle.is_some()).count();
    println!(
        "INPUT   : bundle={}B receipt={}B witnesses={} (with VBC: {})",
        bytes.len(), rec.receipt_cbor.len(), full.witness_sigs.len(), with_vbc
    );
    assert!(with_vbc > 0, "input bundle has no retained VBCs — produce it with send_retained_pq / pq=True");

    // (1) PQ verify — walks every witness VBC chain to the genesis roots.
    let pq = verify_send_proof_pq(&bytes, Some(core_id), None).unwrap();
    println!("PQ      : valid={} witnesses={} reason={:?}", pq.valid, pq.witness_count, pq.reason);
    assert!(pq.valid, "PQ verify must accept a real-validator-VBC bundle");

    // (2) Classical verify — PQ bundle is a superset, still accepted.
    let cl = verify_send_proof(&bytes, Some(core_id), None).unwrap();
    println!("CLASS   : valid={} (PQ bundle is a classical superset)", cl.valid);
    assert!(cl.valid, "classical verify must also accept the PQ bundle");

    // (3) Strip the VBCs (classical/forgery shape) and re-seal — PQ must REJECT.
    let stripped = minimal_receipt_for_proof(&full);
    let mut stripped_cbor = Vec::new();
    ciborium::into_writer(&stripped, &mut stripped_cbor).unwrap();
    let mut rec2 = rec.clone();
    rec2.receipt_cbor = stripped_cbor;
    let rec2 = rec2.sealed();
    let mut buf2 = Vec::new();
    ciborium::into_writer(&rec2, &mut buf2).unwrap();
    let pq_stripped = verify_send_proof_pq(&buf2, Some(core_id), None).unwrap();
    println!("PQ(noVBC): valid={} reason={:?}", pq_stripped.valid, pq_stripped.reason);
    assert!(!pq_stripped.valid, "PQ verify must REJECT a bundle with no VBCs (forgery-shaped)");

    println!("OK — PQ verify accepts REAL validator VBCs (chained to genesis roots), \
              rejects the no-VBC forgery shape; classical accepts the superset.");
}
