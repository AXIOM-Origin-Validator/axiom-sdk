//! Public types returned by SDK functions.
//!
//! These are the only types a developer interacts with. No protocol
//! internals (validators, Nabla, S-ABR, CLARA, FACT chains) are exposed.

use alloc::string::String;
use alloc::vec::Vec;

/// Result of `wallet.send()`.
#[derive(Debug, Clone)]
pub struct SendResult {
    /// Transaction ID (hex-encoded).
    pub txid: String,
    /// Number of cheque files written to outbox.
    pub cheques_written: u32,
    /// New wallet balance after send.
    pub new_balance: u64,
    /// Whether the state change was registered on Nabla.
    /// "confirmed" = registered, FACT chain clean.
    /// "pending" = registration failed, FACT chain scarred. Call heal() later.
    /// "skipped" = no Nabla addresses configured.
    pub registration: String,
}

/// A cheque waiting to be redeemed, returned by `wallet.recv()`.
#[derive(Debug, Clone)]
pub struct PendingCheque {
    /// Unique cheque identifier for use with `wallet.redeem()`.
    pub cheque_id: String,
    /// Sender's display address.
    pub sender: String,
    /// Amount in atoms.
    pub amount: u64,
    /// When the cheque was received (Unix timestamp).
    pub received_at: u64,
    /// Whether enough validator signatures are present for redemption.
    pub ready: bool,
}

/// Result of `wallet.redeem()`.
#[derive(Debug, Clone)]
pub struct RedeemResult {
    /// Transaction ID of the redeem (hex-encoded).
    pub txid: String,
    /// New wallet balance after redeem.
    pub new_balance: u64,
    /// Whether the state change was registered on Nabla.
    pub registration: String,
    /// State of the resulting FACT chain link. `Confirmed` when the
    /// redeem-time §4.6 verify pass returned `Ready { Clean }`;
    /// `Scarred` when the caller's [`ChequeAcceptance`] policy
    /// permitted redemption despite an unconfirmed / pending /
    /// unavailable verification.
    pub fact_state: FactState,
}

/// State of a redeem's resulting FACT link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactState {
    /// Cheque verified clean at submit time. Link is fully confirmed.
    Confirmed,
    /// Cheque could not be verified clean — caller chose to proceed
    /// under [`ChequeAcceptance::AcceptScarred`]. The resulting
    /// FACT link is scarred and the caller should run `wallet.heal()`
    /// later to register the link's nabla_confirmation.
    Scarred,
}

/// Caller-supplied policy for `wallet.redeem()`. Decides what to do
/// when the redeem-time §4.6 verify pass returns anything other than
/// `Ready { Clean }`.
///
/// Two simple options — the SDK does not embed amount thresholds or
/// other policy. Apps that want amount-aware behavior compute the
/// policy themselves from the cheque amount + their UX before calling
/// `redeem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChequeAcceptance {
    /// Only redeem if the §4.6 verify pass returns `Ready { Clean }`.
    /// Pending / Unavailable / Ready{Scarred} are all rejected.
    /// This is the default and matches strict-mode wallets.
    #[default]
    RequireConfirmed,
    /// Redeem even when verification cannot confirm the sender —
    /// produces a [`FactState::Scarred`] link the caller can later
    /// heal. Useful for low-amount UX where the user prefers to
    /// proceed rather than wait.
    AcceptScarred,
}

/// Result of `wallet.heal()`.
#[derive(Debug, Clone)]
pub struct HealSummary {
    /// Number of issues detected.
    pub issues_found: u32,
    /// Number of issues successfully fixed.
    pub issues_fixed: u32,
    /// Whether the wallet is now fully healthy.
    pub healthy: bool,
}

/// A cheque (pending or redeemed), returned by `wallet.list_cheques()`.
#[derive(Debug, Clone)]
pub struct Cheque {
    /// Unique cheque identifier.
    pub cheque_id: String,
    /// Sender's display address.
    pub sender: String,
    /// Receiver's display address.
    pub receiver: String,
    /// Amount in atoms.
    pub amount: u64,
    /// Whether this cheque has been redeemed.
    pub redeemed: bool,
    /// When the cheque was created (Unix timestamp).
    pub created_at: u64,
    /// Optional reference string.
    pub reference: Option<String>,
    /// Number of validator signatures currently accumulated in the
    /// bundle. Starts at 1 (first cheque arrival) and grows as more
    /// validators forward their copy. The bundle is ready to redeem
    /// once `signature_count >= required_k`.
    pub signature_count: u32,
    /// Quorum size required for this cheque's tier (k = 1 / 3 / 5 / …),
    /// decoded from the sender's wallet_id. UIs render a k-dot strip
    /// with `signature_count` filled green and the rest gray.
    pub required_k: u32,
}

/// Filter for cheque listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChequeStatus {
    Pending,
    Redeemed,
    All,
}

/// A transaction record, returned by `wallet.history()`.
#[derive(Debug, Clone)]
pub struct TxRecord {
    /// Transaction ID (hex-encoded).
    pub txid: String,
    /// Type of transaction.
    pub tx_type: TxType,
    /// Amount in atoms. For `Redeem`, this is the GROSS cheque face
    /// value; the net credited to the wallet is `amount - sum(fee_breakdown.amount)`.
    pub amount: u64,
    /// Counterparty address (sender for receives, receiver for sends).
    pub counterparty: String,
    /// When the transaction occurred (Unix timestamp).
    pub timestamp: u64,
    /// Optional reference string.
    pub reference: Option<String>,
    /// Receiver-pays service fees attributed to each witnessing
    /// validator (`Redeem` only — per the cashier's-cheque model,
    /// `fee_breakdown` is empty on `Send`/`Heal`/`Burn`/`Genesis`).
    /// Each entry pairs a 32-byte `validator_id` with the atoms that
    /// validator earned on this redeem; the same shape as
    /// `axiom_core_logic::types::FeeShare` so we can populate
    /// directly from the receipt without remapping.
    pub fee_breakdown: Vec<TxFeeShare>,
}

/// Per-validator fee share row, stored alongside `TxRecord` for the
/// receiver's history display. Mirrors `axiom_core_logic::types::FeeShare`
/// — kept here as a `sdk-core`-local type so this crate doesn't have
/// to re-export `core/logic` types through its public history surface.
///
/// Doubles as a witness-participation row: on `Send` history records
/// the SDK populates `fee_breakdown` with `(validator_id, amount=0,
/// is_overlapped)` for each accumulated witness sig so the UI can
/// render the validator set without claiming fees were charged. The
/// `is_overlapped` flag distinguishes validators that were carried
/// from the prior round's witness set (S-ABR overlap) from fresh
/// picks — the Mac wallet shows a green border on the "witness"
/// pill for overlapped validators.
#[derive(Debug, Clone)]
pub struct TxFeeShare {
    /// Validator's `blake3(sphincs_pk)` — same identifier carried on
    /// every `WitnessSig.validator_id` and indexed by
    /// `Nabla.validator_earnings`. Hex-encoded for the FFI/UI; raw
    /// bytes live on the receipt itself.
    pub validator_id_hex: String,
    /// Atoms this validator earned for witnessing this redeem.
    /// `0` on send-row witness-participation entries (sender pays no
    /// fee per the cashier's-cheque model).
    pub amount: u64,
    /// True iff this validator was carried over from the prior
    /// round's witness set (S-ABR overlap). Populated by:
    ///   - `send.rs`: prev_validator_ids ∋ validator_id
    ///   - `redeem.rs`: cheque_signer_ids ∋ validator_id
    /// Wallets that need to inspect overlap distribution post-hoc
    /// (auditors, support) read this without re-running the picker.
    pub is_overlapped: bool,
}

/// Transaction type for history records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxType {
    Send,
    Receive,
    Redeem,
    Heal,
    Burn,
    Genesis,
    /// YPX-020 HAL re-anchor self-send (dead-overlap recovery). Distinct
    /// from `Heal` so Activity shows "HAL re-anchor", not "Heal".
    /// (There is no `HalComplete` — under §2 completion is the REDEEM of the
    /// re-anchor's distress cheque, recorded as a `Redeem`.)
    HalReanchor,
}

/// Filter for transaction history.
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    /// Filter by transaction type.
    pub tx_type: Option<TxType>,
    /// Maximum number of records to return.
    pub limit: Option<u32>,
}

/// Wallet state snapshot (read-only view for display).
#[derive(Debug, Clone)]
pub struct WalletInfo {
    /// Wallet name.
    pub name: String,
    /// Primary wallet address (k=3 Standard tier).
    pub address: String,
    /// All 7 wallet addresses (one per security tier).
    pub addresses: Vec<(String, String)>, // (tier_name, address)
    /// Email associated with the wallet.
    pub email: String,
    /// Current balance in atoms.
    pub balance: u64,
    /// SDK version that last wrote this wallet.
    pub sdk_version: String,
}

/// Full wallet status snapshot — pure local read, no network.
///
/// Everything a developer needs to understand their wallet's state
/// and decide what to do next: display, pre-send checks, debugging,
/// recovery decisions.
#[derive(Debug, Clone)]
pub struct WalletStatus {
    /// Current balance in atoms.
    pub balance: u64,
    /// Formatted balance string ("1.5 AXC").
    pub balance_axc: String,
    /// Wallet health: "healthy", "scarred", "poisoned", "needs_heal".
    pub health: String,
    /// Number of FACT links missing nabla_confirmation (unscarred).
    pub scar_count: u32,
    /// Current wallet sequence number.
    pub wallet_seq: u64,
    /// Hex-encoded 32-byte state_id.
    pub state_id: String,
    /// Primary wallet address (Standard tier).
    pub address: String,
    /// Number of unredeemed cheques in cheques/ dir.
    pub pending_cheques: u32,
    /// Validator IDs from last receipt (`witness_sigs[].validator_id`,
    /// `blake3(sphincs_pk)`) — used for S-ABR overlap selection.
    pub last_validator_ids: Vec<[u8; 32]>,
    /// Whether last_receipt exists.
    pub has_receipt: bool,
    /// Whether fact_chain exists.
    pub has_fact_chain: bool,
    /// Validator IDs (`blake3(sphincs_pk)`) that caused partial commits
    /// (need heal).
    pub poisoned_committers: Vec<[u8; 32]>,
    /// Number of garbage state_ids (need burn).
    pub garbage_states: u32,
    /// Wallet name.
    pub name: String,
    /// Email associated with the wallet.
    pub email: String,
}

/// A recommended recovery action from `wallet.diagnose()`.
///
/// Each action tells the developer what to do, why, and which SDK
/// function to call. Priority-ordered — first action is most urgent.
#[derive(Debug, Clone)]
pub struct DiagnoseAction {
    /// Action verb: "wait", "register", "burn", "heal", "recv", "redeem", "compress".
    pub action: String,
    /// Human-readable reason (suitable for UI display).
    pub reason: String,
    /// SDK function to call (e.g. "heal", "nabla_register", "recv").
    pub call: String,
    /// Optional context: txid, cheque_id, validator name, etc.
    pub detail: String,
}
