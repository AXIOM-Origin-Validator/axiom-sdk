// KI#34 WI2/WI5 — LIVE redeem-path Secure-mode consultation harness.
//
// This drives the ACTUAL deployed redeem-path Nabla consultation —
// `axiom_sdk::nabla::verify_cheque`, the §4.6 step `redeem()` invokes at
// redeem.rs:599/1922 — against the RUNNING env, and proves the receiver's
// `NablaSelectionMode` is honored end-to-end:
//
//   verify_cheque() reads the runtime mode via get_nabla_selection_mode(),
//   builds the consultation set from the runtime picker (seeded from the env's
//   nabla-nodes.list by setup()), and then actually TCP-queries every node in
//   that set (query_wallet_state + register_cheque_claim). We plant a counting
//   TCP node as the malicious SENDER HINT carried on the cheque and observe who
//   the live redeem path actually contacts:
//
//     Default — the sender hint IS consulted (1-from-hint + 2 random);
//     Secure  — the sender hint is EXCLUDED and never contacted, the receiver's
//               OWN env nodes are consulted instead. A malicious sender cannot
//               steer a Secure receiver's redeem-time check onto its own node.
//
// Unlike `ki34_selector_check` (which exercised only `build_consultation_set` in
// isolation), this runs the real `verify_cheque` function with the runtime mode
// against the live mesh — the exact code the SDK redeem executes. The 2-of-N
// agreement downstream is unchanged; this proves WHO the deployed redeem asks.
//
// Safe alongside a running soak: throwaway sender pk + random cheque txid (the
// query just misses — we count CONNECTIONS, not redeem success), and the planted
// hint is an ephemeral 127.0.0.1:0 listener.
//
// Usage: cargo run --example ki34_secure_redeem -p axiom-sdk -- [app_dir]
//        (default app_dir: $HOME/axiom — the env's seeded dir)

use std::io::Read;
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axiom_core_logic::types::NablaHint;
use axiom_sdk::nabla::verify_cheque;
use axiom_sdk::runtime::{set_nabla_selection_mode, NablaSelectionMode};
use axiom_sdk::TcpNablaTransport;

/// A TCP listener that counts inbound connections (a stand-in for the malicious
/// sender-hint Nabla node being consulted). Returns its `host:port` + counter.
fn spawn_counter() -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = l.local_addr().unwrap().to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    thread::spawn(move || {
        for stream in l.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            let mut s = stream;
            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
            let mut buf = [0u8; 16];
            let _ = s.read(&mut buf);
        }
    });
    (addr, hits)
}

fn main() {
    let app_dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| format!("{}/axiom", std::env::var("HOME").unwrap_or_else(|_| ".".into())));

    // setup() seeds the runtime nabla_picker from <app_dir>/nabla-nodes.list —
    // the env's 10 nodes. verify_cheque consults THAT picker.
    if let Err(e) = axiom_sdk::setup(&app_dir) {
        eprintln!("setup({app_dir}) failed: {e}\nPoint at an env-seeded app dir with nabla-nodes.list.");
        std::process::exit(2);
    }

    // verify_cheque ignores `nabla_addresses` for SELECTION (it uses the runtime
    // picker) but has a top-of-fn guard that rejects an EMPTY list — pass the env
    // nodes to clear it. The actual consultation set is still picker-driven.
    let env_addrs: Vec<String> = axiom_sdk::runtime::runtime().nabla_picker.anchor_addrs();

    let (attacker, attacker_hits) = spawn_counter();
    thread::sleep(Duration::from_millis(120));
    let transport = TcpNablaTransport::new();
    let sender_pk = [0x7Au8; 32]; // throwaway — wallet-state query just misses
    let txid_hex = "cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34cc34"; // 32B, never registered
    let hint = NablaHint { node_name: "attacker-sender-hint".into(), address: attacker.clone() };

    println!("KI#34 live redeem-path Secure-mode consultation check");
    println!("  app dir (runtime picker = env nodes): {app_dir}");
    println!("  ATTACKER sender hint (counting node) : {attacker}\n");

    // Diagnostic: what does the runtime picker hold, and what set does each mode
    // build with the attacker as the hint?
    {
        use axiom_sdk::nabla::build_consultation_set;
        let picker = &axiom_sdk::runtime::runtime().nabla_picker;
        println!("  [diag] picker anchors: {:?}", picker.anchor_addrs());
        for (l, m) in [("Default", NablaSelectionMode::Default), ("Secure", NablaSelectionMode::Secure)] {
            let s = build_consultation_set(m, Some(&attacker), picker, 3);
            println!("  [diag] {l} consultation set: {s:?}");
        }
        println!();
    }

    let mut failures = 0u32;
    for (label, mode, hint_expected) in [
        ("Default", NablaSelectionMode::Default, true),
        ("Secure", NablaSelectionMode::Secure, false),
    ] {
        set_nabla_selection_mode(mode);
        let before = attacker_hits.load(Ordering::SeqCst);
        // The exact call the deployed redeem path makes at its §4.6 step.
        // KI#150: the claim registers under the claimant's class — a throwaway
        // Standard-tier address here (the wallet-state query misses anyway).
        // KI#205 (YPX-022 §2.1.2a): the claim is SIGNED by the claimant's key
        // over its address, so the throwaway needs a real key pair.
        let claimant_sk = ed25519_dalek::SigningKey::from_bytes(&[0x7Bu8; 32]);
        let claimant_pk = claimant_sk.verifying_key().to_bytes();
        let claimant_addr = axiom_core_logic::wallet_id::generate_wallet_id(
            "ki34@axiom.internal", "3", &claimant_pk).expect("claimant id");
        let claimant = axiom_sdk_core::redeem::ChequeClaimant {
            private_key: &claimant_sk.to_bytes(),
            public_key: &claimant_pk,
            wallet_address: &claimant_addr,
        };
        let result = verify_cheque(&transport, &env_addrs, &sender_pk, txid_hex, &claimant, 0, Some(&hint));
        thread::sleep(Duration::from_millis(80));
        let hit = attacker_hits.load(Ordering::SeqCst) - before;

        let status = result.status;
        let reason = result.reason.as_str();
        // "reached the env" = the consultation actually contacted real nodes
        // (not the all-unreachable short-circuit).
        let reached_env = reason != "all Nabla nodes unreachable" && reason != "no Nabla nodes";

        let ok = (hit > 0) == hint_expected && reached_env;
        println!("[{label}] verify_cheque status={status:?} reason={reason:?}");
        println!("   attacker-hint QUERIED: {hit}x | reached env nodes: {reached_env}");
        if ok {
            let why = if hint_expected {
                "Default consults the sender hint on the live redeem path"
            } else {
                "Secure EXCLUDES the malicious hint — never contacted; env nodes consulted instead"
            };
            println!("   [PASS] {why}\n");
        } else {
            println!("   [FAIL] wrong live behaviour for {label} (hit={hit}, reached_env={reached_env})\n");
            failures += 1;
        }
    }

    if failures == 0 {
        println!(
            "KI#34 Secure-mode LIVE: PASS — the deployed redeem path (verify_cheque) honors the \
             receiver's NablaSelectionMode. Default consults the sender hint; Secure ignores it \
             and consults the receiver's own env nodes. A malicious sender cannot steer a Secure \
             receiver's redeem-time Nabla check."
        );
    } else {
        println!("KI#34 Secure-mode LIVE: {failures} FAILURE(S)");
        std::process::exit(1);
    }
}
