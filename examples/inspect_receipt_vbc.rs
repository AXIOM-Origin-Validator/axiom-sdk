//! Decode a wallet.axiom's stored last_receipt (the FULL, un-stripped witness
//! response from the live env) and report, per witness, whether a vbc_bundle is
//! present and whether it verifies to the genesis roots. Ground-truth check for
//! "do the deployed validators attach VBCs to witness sigs?".
//!
//!   cargo run -p axiom-sdk --example inspect_receipt_vbc --features axiom-core-logic/dev-mode -- <wallet.axiom>

use axiom_core_logic::types::Receipt;
use axiom_sdk_core::wallet::WalletState;

fn main() {
    let path = std::env::args().nth(1).expect("arg1: wallet.axiom path");
    let bytes = std::fs::read(&path).expect("read wallet.axiom");
    assert_eq!(&bytes[..4], b"AXWL", "bad wallet magic");
    let ws: WalletState = ciborium::from_reader(&bytes[6..]).expect("decode WalletState");
    let lr = ws.last_receipt.expect("wallet has no last_receipt");
    let r: Receipt = ciborium::from_reader(&lr[..]).expect("decode Receipt");
    println!("txid={} witnesses={} epoch={}", hex::encode(r.txid), r.witness_sigs.len(), r.epoch);
    for (i, w) in r.witness_sigs.iter().enumerate() {
        match &w.vbc_bundle {
            None => println!("  w[{i}] vbc=NONE  val={}", hex::encode(&w.validator_id[..4])),
            Some(b) => {
                let chain = axiom_core_logic::vbc::verify_vbc_bundle_no_time(b);
                let bound = b.target_vbc.subject_pubkey_ed25519 == w.validator_pk;
                println!(
                    "  w[{i}] vbc=PRESENT  chain_to_root={}  ed25519_bound={}  node={:?}",
                    chain.is_ok(), bound, b.target_vbc.node_name
                );
            }
        }
    }
}
