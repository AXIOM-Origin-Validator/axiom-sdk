//! Verify a REAL Send Proof bundle (e.g. produced by a live send_retained and
//! read from {wallet_dir}/send_proofs/{txid}.cbor) and render its certificate.
//!
//!   cargo run -p axiom-sdk --example render_real_cert --features axiom-core-logic/dev-mode -- <bundle.cbor> <core_id_hex>

use axiom_sdk::{render_send_certificate_pdf, verify_send_proof};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("/tmp/axiom_real_send_proof.cbor");
    let core_hex = args.get(2).map(|s| s.as_str())
        .unwrap_or("1c4c748a494a19366b4c32617bfce79bd33f41f224ab5ba26c7955024a9224ad");
    let bytes = std::fs::read(path).expect("read bundle");
    let core_id: [u8; 32] = hex::decode(core_hex).expect("hex").try_into().expect("32 bytes");

    let v = verify_send_proof(&bytes, Some(core_id), None).expect("verify");
    println!(
        "verdict: valid={} witnesses={} {} -> {} amount={} msg={:?}",
        v.valid, v.witness_count, v.sender_wallet_id, v.receiver_wallet_id, v.amount,
        v.message.as_ref().map(|m| String::from_utf8_lossy(m).into_owned()),
    );
    assert!(v.valid, "bundle must verify VALID; reason={:?}", v.reason);

    let pdf = render_send_certificate_pdf(&v, &bytes).expect("render");
    let out = "/tmp/axiom_real_send_certificate.pdf";
    std::fs::write(out, &pdf).expect("write pdf");
    println!("wrote {} ({} bytes)", out, pdf.len());
}
