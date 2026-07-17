//! Persisted interrupted send round — the no_std twin of the native
//! `axiom_sdk::send::PendingRound` (which lives in `sdk/client` and uses
//! std file IO). Serde-CBOR at `{wallet_dir}/pending_round/current.cbor`,
//! written by [`crate::machines::SendMachine`] on a per-hop poll timeout via
//! its `IoRequest::StorageWrite` and re-loaded by a `resume` entry into the
//! same machine.
//!
//! ## Resumable rounds — late-response salvage (2026-07-08)
//!
//! Witnessing has NO protocol expiry: a signed tx and any witness sigs
//! collected so far stay valid until the wallet's state moves (the quorum
//! gate counts assembled sigs whenever a receipt anchors — there is no
//! epoch-freshness gate in Core). The only timeout in the system is the
//! CLIENT's per-hop patience. So a per-hop poll timeout is not a protocol
//! verdict — the round isn't dead, the client just gave up early, and the
//! unanswered validator's response may still land in the inbox afterwards.
//!
//! On that timeout the SendMachine persists this record and a resume entry
//! re-enters the SAME pipeline with it: sweep the inbox for late responses to
//! the round's validators (dedup by each sig's own `validator_id`), then
//! continue the remaining hops with the SAME tx. Resuming the *same* tx is the
//! safe retry — a new tx from the same state while a validator committed the
//! old one is a same-seq/different-state divergence the wallet then has to heal
//! out of.
//!
//! ## Idempotent redelivery is content-addressed here (no request_id)
//!
//! The native path carries a per-hop `request_id` so a re-delivered hop hits
//! the request_id witness-idempotency cache. The SendMachine path has no
//! request_id on the wire (`IoRequest::DeliverToValidator` ships an opaque UMP
//! frame, and the browser TOT `/intake` leg carries no Subject). Idempotent
//! redelivery is instead provided by the **content-addressed YPX-016 witness
//! cache**, keyed on `(wallet_pk, BLAKE3(Transaction), consumed_state_id,
//! wallet_seq)`: because a resume re-delivers the byte-identical canonical tx
//! (same `tx_cbor` ⇒ same BLAKE3 tx_hash ⇒ same txid), a validator that
//! committed but whose response was lost REPLAYS its cached witness response
//! instead of rejecting the re-consume. So `tx_cbor` must round-trip to the
//! exact canonical bytes the original round signed — hence we persist the
//! serde-CBOR of the typed `Transaction` and never rebuild it on resume.

use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::types::WitnessSig;

/// Bump only on a field-shape change; a decoded round whose version differs
/// is DISCARDED, never migrated (CLAUDE.md §13 — every format is "current").
pub const PENDING_ROUND_FORMAT_VERSION: u16 = 1;

/// A witness round interrupted by a per-hop poll timeout, resumable while the
/// wallet hasn't moved. ONE per wallet (single-flight) at
/// `{wallet_dir}/pending_round/current.cbor`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingRound {
    pub format_version: u16,
    /// serde-CBOR of the typed `Transaction` — decoding reproduces the round's
    /// canonical tx byte-identically (same txid; same BLAKE3 tx_hash so the
    /// content-keyed YPX-016 witness cache replays a committed validator's
    /// response on a resumed re-delivery — no request_id needed on this path).
    pub tx_cbor: Vec<u8>,
    /// Resume guards: the round is valid only while these still match the
    /// wallet (any committed TX in between invalidates it). `consumed_state_id`
    /// is the pre-send `state_id`; `wallet_seq` is the tx's (post-send) seq.
    pub consumed_state_id: Vec<u8>,
    pub wallet_seq: u64,
    /// Call context (mirrors the native `ResumableSendRow` surface: to/amount).
    pub to: String,
    pub amount: u64,
    pub reference: String,
    /// The selected validator set, in round order (ids are stable across
    /// hint-file refreshes; indices are not). Its length is the round's k.
    pub validator_ids: Vec<[u8; 32]>,
    /// Sigs accepted before the timeout — typed, exactly as the machine
    /// accumulated them. The late-response sweep dedups against these by
    /// `WitnessSig.validator_id`.
    pub accumulated_sigs: Vec<WitnessSig>,
    /// Finalize data harvested from responses so far (last-response-wins). A
    /// fully-swept resume finalizes/registers straight from these; a partial
    /// one carries them forward until the k-th response arrives.
    pub produced_state_id: Vec<u8>,
    pub txid: Vec<u8>,
    pub receipt_cbor: Vec<u8>,
    pub fact_chain_cbor: Vec<u8>,
    /// Unix seconds the round started (the send's epoch) — surfaced for the UI
    /// "interrupted send" affordance.
    pub created_at_secs: u64,
}
