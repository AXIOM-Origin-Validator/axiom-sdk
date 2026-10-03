//! Ark liveness gate L — Phase 2 demo: L fires on a REAL live-tick measurement.
//!
//! The receiver evaluates the SAME constructed stale sender two ways, differing
//! only in whether it can reach the network:
//!   - env reachable  → real signed OODS fetch → verified live_tick=Some(tick) → RED
//!   - receiver dark  → no fetch               → live_tick=None                → YELLOW
//! That RED-vs-YELLOW on identical sender data, driven by a REAL Nabla-attested
//! tick (not a harness-passed one), is L graduating from "demonstrated on the
//! logic" (Phase 1) to "fires on a live receiver" (Phase 2).
//!
//! CoreID-NEUTRAL: ark::evaluate_ci + verify_oods_attestation run natively in the
//! SDK; the ELF is untouched. Run against a running env:
//!   cargo run -p axiom-sdk --features dev-mode --example ark_l_phase2
//!
//! DEPENDENCY (honest): the literal offline round-trip still needs the offline
//! k=0 send + reconcile (items 1+3). This demonstrates the RECEIVER side — real
//! tick → verify → CI → decide — with a CONSTRUCTED stale sender.

use axiom_sdk::TcpNablaTransport;
use axiom_core_logic::ark::CIStatus;
use axiom_core_logic::types::ConfidenceIndex;
use std::time::{SystemTime, UNIX_EPOCH};

/// A strong sender (dense history, deep ecosystem), but its last k=3 is ancient —
/// exactly the profile that caps at YELLOW without L.
fn strong_but_stale_sender() -> ConfidenceIndex {
    ConfidenceIndex {
        wallet_pk: vec![1u8; 32],
        last_k3_at: 1000, // ancient vs any real tick → Cold, and gap ≫ Δ under L
        ark_tx_count_since_k3: 20, // HIGH history
        k3_balance: 1_000_000,
        ark_tx_mean_amount: 10_000,
        ark_validator_count: 5, // Deep ecosystem
        has_fact_scar: false,
        has_any_k3: true,
        conflict_count: 0,
        validator_signature: vec![],
        issuer_validator_pk: vec![],
    }
}

fn tag(s: CIStatus) -> &'static str {
    match s { CIStatus::Green => "GREEN", CIStatus::Yellow => "YELLOW", CIStatus::Red => "RED" }
}

fn main() {
    let app_dir = std::env::args().nth(1)
        .unwrap_or_else(|| format!("{}/axiom", std::env::var("HOME").unwrap_or_else(|_| ".".into())));
    if let Err(e) = axiom_sdk::setup(&app_dir) {
        eprintln!("setup({app_dir}) failed: {e}\nPoint at an env-seeded app dir.");
        std::process::exit(2);
    }
    let env_addrs: Vec<String> = axiom_sdk::runtime::runtime().nabla_picker.anchor_addrs();
    let transport = TcpNablaTransport::new();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let amount = 5_000u64;
    let sender = strong_but_stale_sender();

    println!("=== Ark liveness gate L — Phase 2 (real live-tick measurement) ===");
    println!("env nabla addrs: {} node(s); receiver clock now={now}", env_addrs.len());

    // Show the RAW fetch + verification so it's clearly a real signed measurement.
    match axiom_sdk::nabla::fetch_oods_attestation(&transport, &env_addrs) {
        Some(att) => {
            let verified = axiom_core_logic::validation::verify_oods_attestation(&att).is_ok();
            println!("fetched signed OODS reading: tick={} oods_size={} verify_oods_attestation={}",
                     att.tick, att.oods_size, if verified { "OK" } else { "REJECTED" });
        }
        None => println!("no OODS reading fetched (env unreachable or no NBC loaded)"),
    }

    // ── The L split — same sender, only the receiver's reachability differs ──
    let live = axiom_sdk::nabla::evaluate_ark_ci_live(&transport, &env_addrs, &sender, amount, now, true);
    let dark = axiom_sdk::nabla::evaluate_ark_ci_live(&transport, &[], &sender, amount, now, true);

    println!("\n  receiver LIVE (real tick fetched from env) → {}", tag(live));
    println!("  receiver DARK (no addresses, no fetch)      → {}", tag(dark));
    println!("\n  → SAME stale sender: {} (live) vs {} (dark).", tag(live), tag(dark));

    if live == CIStatus::Red && dark == CIStatus::Yellow {
        println!("  ✓ L FIRES ON A REAL NETWORK MEASUREMENT (Phase 2).");
    } else {
        println!("  ✗ unexpected split (live={}, dark={}) — is the env up + nabla rebuilt with the OODS handler?",
                 tag(live), tag(dark));
        std::process::exit(1);
    }
}
