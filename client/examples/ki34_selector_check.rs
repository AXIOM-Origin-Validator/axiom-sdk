// KI#34 WI2/WI5 — selector + malicious-sender-hint live check.
//
// Demonstrates the receiver-choice NablaSelectionMode end to end with a real
// picker and a real (lying) node:
//
//   * stand up 4 of the receiver's OWN seed nodes + 1 ATTACKER node (the
//     malicious sender hint), each a TCP listener counting how many times it
//     gets consulted;
//   * for each mode, build the §4.6 consultation set with the attacker as the
//     sender hint, then actually CONNECT to every node in the set (what
//     verify_cheque does), and count attacker hits:
//       Default — attacker IS consulted (the sender hint is used);
//       Secure  — attacker is EXCLUDED + never queried, an OWN node is used
//                 (a malicious sender cannot steer the check to its own node);
//       Random  — attacker excluded.
//
// 2-of-N agreement remains the trust signal downstream; this proves the
// selector decides WHO is asked exactly per mode. Self-contained (ephemeral
// 127.0.0.1:0 listeners) — no env dependency, safe alongside a running soak.
//
// Run: cargo run --example ki34_selector_check -p axiom-sdk

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axiom_sdk::nabla::build_consultation_set;
use axiom_sdk::nabla_picker::NablaPicker;
use axiom_sdk::runtime::NablaSelectionMode;
use axiom_sdk_core::app::NablaNodeHint;

/// A TCP listener that counts inbound connections (a stand-in for a Nabla node
/// being consulted). Returns its `host:port` + the shared counter.
fn spawn_counter() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = l.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    thread::spawn(move || {
        for stream in l.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_millis(40)));
            let mut buf = [0u8; 8];
            let _ = s.read(&mut buf);
        }
    });
    (addr, hits)
}

fn main() {
    let owns: Vec<(String, Arc<AtomicUsize>)> = (0..4).map(|_| spawn_counter()).collect();
    let (attacker, attacker_hits) = spawn_counter();
    thread::sleep(Duration::from_millis(120)); // let listeners come up

    let own_addrs: Vec<String> = owns.iter().map(|(a, _)| a.clone()).collect();
    let hints: Vec<NablaNodeHint> = own_addrs
        .iter()
        .map(|a| NablaNodeHint {
            name: "own".into(),
            ed25519_pk: None,
            carriers: vec![format!("TCP:{a}")],
        })
        .collect();
    let picker = NablaPicker::new(hints, std::path::PathBuf::from("/tmp/ki34_selcheck_unused"));

    println!("KI#34 selector + malicious-hint live check");
    println!("  receiver's OWN seed nodes : {own_addrs:?}");
    println!("  ATTACKER (malicious sender hint): {attacker}\n");

    let mut failures = 0u32;
    for (label, mode, hint_expected) in [
        ("Default", NablaSelectionMode::Default, true),
        ("Secure", NablaSelectionMode::Secure, false),
        ("Random", NablaSelectionMode::Random, false),
    ] {
        let before = attacker_hits.load(Ordering::SeqCst);
        let set = build_consultation_set(mode, Some(&attacker), &picker, 3);
        let has_attacker = set.contains(&attacker);
        let has_own = set.iter().any(|a| own_addrs.contains(a));
        // Actually consult (connect to) every node in the set, like verify_cheque.
        for a in &set {
            let _ = TcpStream::connect(a);
        }
        thread::sleep(Duration::from_millis(60));
        let hit = attacker_hits.load(Ordering::SeqCst) - before;

        let ok = has_attacker == hint_expected
            && (hit > 0) == hint_expected
            && (label != "Secure" || has_own);
        println!("[{label}] consulted = {set:?}");
        println!(
            "   attacker in set: {has_attacker} | attacker QUERIED: {hit}x | own node present: {has_own}"
        );
        if ok {
            let why = if hint_expected {
                "Default uses the sender hint"
            } else {
                "malicious hint EXCLUDED and never queried"
            };
            println!("   [PASS] {why}\n");
        } else {
            println!("   [FAIL] wrong behaviour for {label}\n");
            failures += 1;
        }
    }

    if failures == 0 {
        println!(
            "KI#34 selector LIVE: PASS — Default consults the sender hint; Secure/Random EXCLUDE \
             it and never query it. A malicious sender cannot steer a Secure receiver onto its \
             own node; an honest own-node is always consulted instead."
        );
    } else {
        println!("KI#34 selector LIVE: {failures} FAILURE(S)");
        std::process::exit(1);
    }
}
