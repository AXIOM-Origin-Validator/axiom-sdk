//! Concrete [`crate::machine::Machine`] implementations.
//!
//! Each protocol operation that needs platform-portable IO lives here
//! as a dedicated submodule. Drivers in the platform crates
//! (`axiom-sdk`, `axiom-sdk-wasm`) loop a chosen Machine via
//! [`crate::machine::Machine::step`].
//!
//! ## History
//!
//! `send` was previously here as `SendMachine`. Deleted after it
//! accumulated 11 sibling-class drift bugs in a single session, all
//! lifts of code from the imperative `axiom_sdk::send::send` body.
//! The 2c cutover (eb214aa7) was reverted; `pub fn send` now routes
//! directly through `send_imperative`. See
//! [[feedback_machine_drift_risk]] + [[feedback_send_machine_value_map_not_ump]].
//!
//! `redeem`, `heal`, and `cheque_verify` were similarly deleted in
//! eb2f9987 after the 3c/4c cutover regressed.
//!
//! ## INVARIANT — no carrier-format parsing in machine code (Linux ruling, 2026-06-09)
//!
//! Machine code here must NEVER touch MIME headers, RFC822 line-folding, or
//! base64. The email wrapper (RFC822 + base64) is a **carrier** concern —
//! SMTP can't ship binary, so the carrier wraps it. UMP CBOR is a
//! **protocol** concern. The strip belongs in the carrier daemon (kiddo on
//! browser, `axiom_sdk_transports::kiddo::Carrier` on desktop), so the inbox
//! a machine reads is always **raw CBOR**, both directions:
//!
//! ```text
//!   TOT /intake               → raw UMP frame   → Machine   (outbound)
//!   TOT POP-drain ─ kiddo strips email ─→ raw CBOR → Machine (inbound)
//! ```
//!
//! Keeping MIME out of `sdk-core` is what lets it stay genuinely no_std
//! (MIME parsing is std-flavoured). If you find yourself wanting to decode
//! an email here: STOP — the strip belongs upstream in the carrier daemon.
//! Forward-direction `UmpEnvelope::Encrypted` decryption DOES stay in the
//! SDK (it needs wallet keys); the carrier strips the wrapper only.

pub mod ack_parsers;
pub mod fact_confirm;
pub mod genesis_claim;
pub mod heal;
pub mod nabla_query_txid;
pub mod pending_round;
pub mod pending_scar;
pub mod redeem;
pub mod send;

pub use genesis_claim::{GenesisClaimConfig, GenesisClaimMachine, GenesisFundOutcome, GenesisValidator};
pub use nabla_query_txid::NablaQueryTxidMachine;
pub use pending_round::{PendingRound, PENDING_ROUND_FORMAT_VERSION};
pub use redeem::{RedeemConfig, RedeemMachine, RedeemOutcome, RedeemValidator};
pub use heal::{HealConfig, HealMachine, HealOutcome, HealValidator};
pub use send::{SendConfig, SendMachine, SendOutcome, SendValidator};

/// Test-only: a minimal VALID `Receipt` CBOR blob for machine fixtures.
/// The register builder now DECODES the canonical receipt (faithful
/// receipts, 2026-07-07) — `Value::Bytes(vec![1,2,3])` fixtures fail
/// loudly by design, so tests ship a real (zeroed) Receipt instead.
/// ForkSettlement wave 5 test helper — a `{ "QueryTxidResponse": {...} }`
/// envelope carrying `att`, exactly as Nabla emits it.
#[cfg(test)]
pub(crate) fn test_query_txid_response(att: &axiom_core_logic::types::NablaTxidAttestation) -> alloc::vec::Vec<u8> {
    use ciborium::Value;
    let resp = axiom_core_logic::wire_client::QueryTxidResponse {
        txid: att.txid, status: att.status.clone(), registered_by: alloc::vec::Vec::new(),
        nabla_node_pk: att.nabla_node_pk.to_vec(), nabla_signature: att.nabla_signature.clone(),
        nabla_tick: att.nabla_tick, origin: att.origin.clone(),
        sender_registered_at_tick: att.sender_registered_at_tick,
        txid_service: "hashmap".into(), nbc_issuer_pk: alloc::vec::Vec::new(),
        nbc_signature: alloc::vec::Vec::new(), nbc_commitment: alloc::vec::Vec::new(),
        // R53 — the attestation's OWN signed reading, carried verbatim.
        oods_size: att.oods_size, oods_healthy: att.oods_healthy,
        origin_status: att.origin_status, // §9p — signed, verbatim
        claim_status: "UNCLAIMED".into(), completion_tick: None,
    };
    let mut body = alloc::vec::Vec::new();
    ciborium::into_writer(&resp, &mut body).unwrap();
    let body_v: Value = ciborium::from_reader(body.as_slice()).unwrap();
    let mut out = alloc::vec::Vec::new();
    ciborium::into_writer(&Value::Map(alloc::vec![(Value::Text("QueryTxidResponse".into()), body_v)]), &mut out).unwrap();
    out
}

#[cfg(test)]
pub(crate) fn test_receipt_cbor() -> alloc::vec::Vec<u8> {
    let r = axiom_core_logic::types::Receipt {
        sender_state: None,
        txid: [0xAB; 32],
        state_hash: [0u8; 32],
        produced_state_id: [0xAB; 32],
        new_wallet_seq: 1,
        commitment_hash: [0u8; 32],
        sdid: [0u8; 32],
        lineage_hash: [0u8; 32],
        core_version: alloc::string::String::new(),
        core_id: [0u8; 32],
        witness_sigs: alloc::vec::Vec::new(),
        epoch: 0,
        fact_proof: None,
        required_k: 3,
        receipt_commitment: [0u8; 32],
        fee_breakdown: alloc::vec::Vec::new(),
        is_dev_class: false,
        oods_flag: None,
        confidence_index: None,
    };
    let mut v = alloc::vec::Vec::new();
    ciborium::into_writer(&r, &mut v).expect("test receipt encodes");
    v
}
