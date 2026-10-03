//! Ark liveness gate L — the paper's three-row measurement, on the CURRENT build.
//!
//! Phase 2 (`ark_l_phase2`) showed the RED-vs-YELLOW split. This emits the full
//! three-row table paper3 §6.1(b) reports, against a running env, and writes a
//! JSON artifact so the paper can cite a run rather than a claim:
//!
//!   | receiver's live-tick        | sender staleness | CI     |
//!   | None (receiver also dark)   | 24 h (Cold)      | YELLOW |
//!   | Some(now), gap > Δ          | 24 h (Cold)      | RED    |
//!   | Some(now), gap ≤ Δ          | current          | GREEN  |
//!
//! Every row uses the SHIPPED `ark::evaluate_ci` and, for the two live rows, a
//! REAL registry-signed liveness attestation the receiver verifies itself
//! (`verify_oods_attestation`) — the tick is the network's signed word, not a
//! harness input. The dark row passes no addresses, so no fetch happens at all.
//!
//! CoreID-NEUTRAL: verification and `evaluate_ci` run natively in the receiver;
//! no Core mode, no ELF execution, no rotation. It is therefore valid on any
//! deployed build and is re-run per rotation to keep §6.1 on the current one.
//!
//! Read-only against the env (one query per live row); mutates nothing.
//!
//!   cargo run -p axiom-sdk --features dev-mode --example ark_l_matrix

use axiom_sdk::TcpNablaTransport;
use axiom_core_logic::ark::{CIStatus, L_DELTA_SECS};
use axiom_core_logic::types::ConfidenceIndex;
use std::time::{SystemTime, UNIX_EPOCH};

/// A STRONG sender (dense history, deep ecosystem) whose last k=3 is ancient —
/// exactly the profile the compensatory matrix caps at YELLOW without L, so any
/// RED here is L's doing and nothing else.
fn strong_but_stale(last_k3_at: u64) -> ConfidenceIndex {
    ConfidenceIndex {
        wallet_pk: vec![1u8; 32],
        last_k3_at,
        ark_tx_count_since_k3: 20, // HIGH history
        k3_balance: 1_000_000,
        ark_tx_mean_amount: 10_000,
        ark_validator_count: 5, // deep ecosystem
        has_fact_scar: false,
        has_any_k3: true,
        conflict_count: 0,
        validator_signature: vec![],
        issuer_validator_pk: vec![],
    }
}

fn tag(s: CIStatus) -> &'static str {
    match s {
        CIStatus::Green => "GREEN",
        CIStatus::Yellow => "YELLOW",
        CIStatus::Red => "RED",
    }
}

fn main() {
    let app_dir = std::env::args().nth(1).unwrap_or_else(|| {
        format!("{}/axiom", std::env::var("HOME").unwrap_or_else(|_| ".".into()))
    });
    if let Err(e) = axiom_sdk::setup(&app_dir) {
        eprintln!("setup({app_dir}) failed: {e}\nPoint at an env-seeded app dir.");
        std::process::exit(2);
    }
    let env_addrs: Vec<String> = axiom_sdk::runtime::runtime().nabla_picker.anchor_addrs();
    let transport = TcpNablaTransport::new();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let amount = 5_000u64;
    let core_id = hex::encode(axiom_sdk::runtime::local_core_id_or_zero());

    println!("=== Ark liveness gate L — three-row measurement ===");
    println!("CoreID (deployed, for the record): {core_id}");
    println!("env nabla addrs: {} node(s); receiver clock now={now}; Δ={L_DELTA_SECS}s",
             env_addrs.len());

    // The receiver's own measurement: fetch a registry-signed liveness attestation
    // and VERIFY it before trusting the tick.
    let att = axiom_sdk::nabla::fetch_oods_attestation(&transport, &env_addrs);
    let (attested_tick, oods_size, verified) = match &att {
        Some(a) => {
            let ok = axiom_core_logic::validation::verify_oods_attestation(a).is_ok();
            println!("fetched signed liveness attestation: tick={} view={} nodes verify={}",
                     a.tick, a.oods_size, if ok { "OK" } else { "REJECTED" });
            (Some(a.tick), a.oods_size, ok)
        }
        None => {
            eprintln!("no attestation fetched — env unreachable or no NBC loaded; cannot measure");
            std::process::exit(1);
        }
    };
    if !verified {
        eprintln!("attestation FAILED verification — refusing to report a measurement");
        std::process::exit(1);
    }
    let tick = attested_tick.unwrap();

    // Row 1 — receiver ALSO dark: no addresses, no fetch, live_tick = None.
    // Sender 24 h stale (Cold). L is silent; the matrix caps a strong sender at YELLOW.
    let cold_sender = strong_but_stale(tick.saturating_sub(24 * 3600));
    let row_dark = axiom_sdk::nabla::evaluate_ark_ci_live(&transport, &[], &cold_sender, amount, now, true);

    // Row 2 — receiver LIVE, sender gap > Δ: same sender, real verified tick.
    let row_live_stale =
        axiom_sdk::nabla::evaluate_ark_ci_live(&transport, &env_addrs, &cold_sender, amount, now, true);

    // Row 3 — receiver LIVE, sender gap ≤ Δ: a CURRENT sender anchored at the
    // attested tick itself. Nothing to explain → the contrast row.
    let fresh_sender = strong_but_stale(tick);
    let row_live_fresh =
        axiom_sdk::nabla::evaluate_ark_ci_live(&transport, &env_addrs, &fresh_sender, amount, now, true);

    println!("\n| receiver's live-tick        | sender staleness | CI     |");
    println!("|-----------------------------|------------------|--------|");
    println!("| None (receiver also dark)   | 24 h (Cold)      | {:6} |", tag(row_dark));
    println!("| Some(tick), gap > Δ         | 24 h (Cold)      | {:6} |", tag(row_live_stale));
    println!("| Some(tick), gap ≤ Δ         | current          | {:6} |", tag(row_live_fresh));

    let expected = row_dark == CIStatus::Yellow
        && row_live_stale == CIStatus::Red
        && row_live_fresh == CIStatus::Green;

    // Citable artifact — the paper cites this file, not a transcript.
    let artifact = format!(
        "{{\"measurement\":\"ark_l_matrix\",\"core_id\":\"{core_id}\",\
\"attested_tick\":{tick},\"attestation_verified\":true,\"view_nodes\":{oods_size},\
\"receiver_clock\":{now},\"delta_secs\":{L_DELTA_SECS},\"ark_amount\":{amount},\
\"rows\":[{{\"live_tick\":null,\"sender_staleness_secs\":86400,\"ci\":\"{}\"}},\
{{\"live_tick\":{tick},\"sender_staleness_secs\":86400,\"ci\":\"{}\"}},\
{{\"live_tick\":{tick},\"sender_staleness_secs\":0,\"ci\":\"{}\"}}],\
\"expected_split\":{expected}}}\n",
        tag(row_dark), tag(row_live_stale), tag(row_live_fresh)
    );
    let out = format!("{}/docs/measurements/ark_l_matrix_{}_{}.json",
                      std::env::var("AXIOM_SRC").unwrap_or_else(|_| ".".into()),
                      &core_id[..8.min(core_id.len())], tick);
    match std::fs::write(&out, &artifact) {
        Ok(()) => println!("\nartifact: {out}"),
        Err(e) => println!("\n(artifact not written to {out}: {e})\n{artifact}"),
    }

    if expected {
        println!("✓ L three-row split reproduced on {}", &core_id[..8.min(core_id.len())]);
    } else {
        eprintln!("✗ unexpected verdicts — is the env up and the registry serving attestations?");
        std::process::exit(1);
    }
}
