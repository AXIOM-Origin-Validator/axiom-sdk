//! Reconstruct a PQ-durable Send Proof from REAL network artifacts and verify it
//! through `verify_send_proof_pq`. The witnesses' VBC chains are REAL dev-env
//! validator certificates, so this exercises the full SPHINCS+ walk to the
//! genesis roots against live data — the path the synthetic unit test can't reach.
//!
//! Inputs:
//!   - a wallet's `wallet.axiom` whose `last_receipt` is the FULL receipt (with
//!     each witness's `vbc_bundle`) for the txid below;
//!   - the classical Send Proof bundle for that same txid (for the signed
//!     transaction + message + anchor_ref).
//!
//!   cargo run -p axiom-sdk --example pq_from_real_receipt --features axiom-core-logic/dev-mode -- <wallet.axiom> <classical_bundle.cbor> [core_id_hex]

use axiom_core_logic::types::Receipt;
use axiom_sdk::{
    minimal_receipt_for_proof_keep_vbc, verify_send_proof, verify_send_proof_pq, RetainedSend,
    SEND_PROOF_FORMAT_VERSION,
};
use axiom_sdk_core::wallet::WalletState;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let wallet_path = args.get(1).expect("arg1: wallet.axiom path");
    let bundle_path = args.get(2).expect("arg2: classical bundle cbor path");
    let core_hex = args.get(3).map(|s| s.as_str())
        .unwrap_or("1c4c748a494a19366b4c32617bfce79bd33f41f224ab5ba26c7955024a9224ad");
    let core_id: [u8; 32] = hex::decode(core_hex).unwrap().try_into().unwrap();

    // FULL receipt (with VBCs) from the wallet's stored last_receipt.
    let ws_bytes = std::fs::read(wallet_path).expect("read wallet.axiom");
    // Wallet file = 4-byte magic "AXWL" + 2-byte version + CBOR(WalletState).
    assert_eq!(&ws_bytes[..4], b"AXWL", "bad wallet magic");
    let ws: WalletState = ciborium::from_reader(&ws_bytes[6..]).expect("decode WalletState");
    let lr = ws.last_receipt.expect("wallet has a last_receipt");
    let full: Receipt = ciborium::from_reader(&lr[..]).expect("decode full Receipt");
    let with_vbc = full.witness_sigs.iter().filter(|w| w.vbc_bundle.is_some()).count();
    println!(
        "FULL RECEIPT: witnesses={} (with real VBC: {}) txid={}",
        full.witness_sigs.len(), with_vbc,
        hex::encode(full.txid),
    );
    assert!(with_vbc > 0, "wallet's last_receipt carries no VBCs");

    // Signed transaction + message + anchor from the matching classical bundle.
    let cl_bytes = std::fs::read(bundle_path).expect("read classical bundle");
    let cl: RetainedSend = ciborium::from_reader(&cl_bytes[..]).expect("decode classical RetainedSend");
    assert_eq!(cl.txid_hex, hex::encode(full.txid), "bundle/txid must match the wallet's last_receipt");

    // Build the PQ-durable bundle: same tx, VBC-retaining receipt strip.
    let pq_receipt = minimal_receipt_for_proof_keep_vbc(&full);
    let mut pq_receipt_cbor = Vec::new();
    ciborium::into_writer(&pq_receipt, &mut pq_receipt_cbor).unwrap();
    let rec = RetainedSend {
        format_version: SEND_PROOF_FORMAT_VERSION,
        kind: "send".to_string(),
        txid_hex: cl.txid_hex.clone(),
        transaction_cbor: cl.transaction_cbor.clone(),
        receipt_cbor: pq_receipt_cbor,
        message: cl.message.clone(),
        anchor_ref: cl.anchor_ref.clone(),
        bundle_digest: [0u8; 32],
    }
    .sealed();
    let mut pq_bytes = Vec::new();
    ciborium::into_writer(&rec, &mut pq_bytes).unwrap();
    std::fs::write("/tmp/axiom_pq_send_proof.cbor", &pq_bytes).unwrap();
    println!("PQ BUNDLE  : {}B (classical was {}B) -> /tmp/axiom_pq_send_proof.cbor", pq_bytes.len(), cl_bytes.len());

    // (1) PQ verify — walks each REAL validator VBC chain to the genesis roots.
    let pq = verify_send_proof_pq(&pq_bytes, Some(core_id), None).unwrap();
    println!("PQ VERIFY  : valid={} witnesses={} reason={:?}", pq.valid, pq.witness_count, pq.reason);
    assert!(pq.valid, "PQ verify must accept a REAL validator-VBC bundle; reason={:?}", pq.reason);

    // (2) Classical verify also accepts the superset.
    let cl_v = verify_send_proof(&pq_bytes, Some(core_id), None).unwrap();
    assert!(cl_v.valid, "classical verify must accept the PQ superset bundle");
    println!("CLASS VERIFY: valid={}", cl_v.valid);

    // (3) The original classical (no-VBC) bundle is REJECTED by PQ — forgery gap.
    let pq_on_classical = verify_send_proof_pq(&cl_bytes, Some(core_id), None).unwrap();
    println!("PQ on noVBC: valid={} reason={:?}", pq_on_classical.valid, pq_on_classical.reason);
    assert!(!pq_on_classical.valid, "PQ must reject the no-VBC classical bundle");

    println!(
        "OK — PQ verify ACCEPTED {} real dev-validator VBC chains to the genesis roots, \
         and REJECTS the no-VBC shape. Forgery gap closed on live data.",
        pq.witness_count
    );
}
