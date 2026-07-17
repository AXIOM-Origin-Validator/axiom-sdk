//! YPX-001 §1.5.1 — the scar-consent PAUSED send (shared by native + WASM).
//!
//! When the overlapped validator fires the consent gate it PAUSES the send:
//! nothing is witnessed, no funds move, and the RECEIVER is notified
//! out-of-band with a 6-digit passcode. The sender re-initiates the SAME
//! transaction once the receiver shares it — same `consumed_state_id` /
//! `nonce` / `epoch` ⇒ the SAME txid (`compute_txid` excludes
//! `scar_passcode`), so the validator can match its stored entry.
//!
//! This record is what makes the pause survive a process restart. It is the
//! ONE definition (CLAUDE.md §12 one-builder rule): `sdk/client` (native)
//! and `sdk/wasm` (browser) both persist and re-load exactly these bytes at
//! `{wallet_dir}/scar_pending/current.cbor`.

use alloc::string::String;
use alloc::vec::Vec;

/// Wire/format version for `{wallet_dir}/scar_pending/current.cbor`.
/// Pre-mainnet: a version mismatch DISCARDS the record (never migrate).
pub const PENDING_SCAR_SEND_FORMAT_VERSION: u16 = 2;

/// A send paused by the scar-consent gate, awaiting the receiver's passcode.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingScarSend {
    pub format_version: u16,
    /// Txid of the paused tx — passcode-independent, so the re-initiated tx
    /// reproduces it exactly. This is the validator's stored-passcode key.
    pub txid: [u8; 32],
    /// Staleness guards: the record is valid only while the wallet has not
    /// moved (any committed TX changes `consumed_state_id`, at which point the
    /// stored txid can never match again — the record self-invalidates).
    pub consumed_state_id: Vec<u8>,
    pub wallet_seq: u64,
    /// Original call context — re-initiation rebuilds the tx from these plus
    /// the pinned nonce/epoch below.
    pub to: String,
    pub receiver_address: Option<String>,
    pub amount: u64,
    pub reference: String,
    /// Pinned txid inputs: reusing these (with the unchanged
    /// `consumed_state_id`) reproduces the same txid.
    pub nonce: u64,
    pub epoch: u64,
    /// The validator that fired the gate — it STORED the passcode and notified
    /// the receiver, and it is the only validator that can verify the code.
    /// Re-initiation routes to it FIRST; the `ScarConsentVoucher` it then
    /// issues clears the round's other overlapped hops (YPX-001 §1.5.1).
    pub gate_validator_id: [u8; 32],
    pub created_at_secs: u64,
}
