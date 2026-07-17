//! Exercise the SDK's Core-attested CL12 entry (`axiom_sdk::verify_send_proof_core`)
//! — the authoritative path that runs the Core ELF via the DMAP-VM. Confirms it
//! agrees with the standalone `axiom-verify-send-proof` CLI: a real-VBC proof is
//! VALID, a no-VBC (forgery-shaped) proof is INVALID with InvalidVBC.
//!
//!   cargo run -p axiom-sdk --example cl12_sdk_demo --features axiom-core-logic/dev-mode -- <elf> <accept.cbor> <reject.cbor>

use axiom_sdk::verify_send_proof_core;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let elf = a.get(1).map(|s| s.as_str()).unwrap_or("core/artifacts/axiom-core.elf");
    let accept = a.get(2).map(|s| s.as_str()).unwrap_or("/tmp/axiom_pq_send_proof.cbor");
    let reject = a.get(3).map(|s| s.as_str()).unwrap_or("/tmp/real_send_proof.cbor");

    let acc = std::fs::read(accept).expect("read accept proof");
    let v1 = verify_send_proof_core(&acc, Some(elf)).expect("CL12 run (accept)");
    println!("ACCEPT: valid={} txid={} coreid={} reason={:?}", v1.valid, v1.txid_hex, v1.core_id_hex, v1.reason);
    assert!(v1.valid, "real-VBC proof must be Core-VALID");

    let rej = std::fs::read(reject).expect("read reject proof");
    let v2 = verify_send_proof_core(&rej, Some(elf)).expect("CL12 run (reject)");
    println!("REJECT: valid={} reason={:?} coreid={}", v2.valid, v2.reason, v2.core_id_hex);
    assert!(!v2.valid, "no-VBC forgery-shaped proof must be Core-REJECTED");
    assert_eq!(v2.reason.as_deref(), Some("InvalidVBC"), "reject reason should be InvalidVBC");

    assert_eq!(v1.core_id_hex, v2.core_id_hex, "same ELF → same CoreID");
    println!("OK — SDK verify_send_proof_core agrees with Core CL12: accept real VBCs, reject no-VBC. CoreID {}", v1.core_id_hex);
}
