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
    /// ForkSettlement §4 / R3 (KI#221, SDK wave 5) — whether the cheque's
    /// ORIGIN registration had SETTLED in the txid attestation this redeem
    /// carried into CL5 (Core `fact::origin_settle_ready_at` /
    /// `origin_settled_link`, link form, under the cheque's class).
    /// INFORMATIONAL ONLY: a redeem of an unsettled origin inherits a TRANSIENT
    /// scar that clears by itself once the origin settles (the receiver's next
    /// send sweeps it; meanwhile such a send returns `ScarSettling`). Whether to
    /// redeem now or wait is the APPLICATION's policy (RULE 5B) — the SDK never
    /// delays a redeem on its own. See [`OriginSettlement`].
    pub origin_settlement: OriginSettlement,
    /// Fork Settlement W7e — the register ack's `provenance` (§9k rulings 1 +
    /// 3), `None` when no ack was received (register skipped / pending) or
    /// the node did not report one. `Held` is ALSO recorded on the wallet so
    /// `diagnose()` offers the burn exit; the SDK never burns (RULE 5B).
    pub provenance: Option<NablaProvenance>,
}

/// Fork Settlement W7d/W7e — what the Nabla register ack reports about the
/// wallet's NEW state (`RegistrationAck.provenance`, UX only: unsigned,
/// never a Core input). A held redeem is ACCEPTED; the hold is discovered
/// here, at the next Nabla interaction (§9k ruling 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NablaProvenance {
    /// Grounded in the node's records, no hold.
    Ok,
    /// Not judgeable yet — the existing "settling" UX (retry later).
    Wait,
    /// Descends from a fork: the HELD receives' cheque txids. Burning EXACTLY
    /// one such cheque's amount (a burn of its FACT link) releases that one
    /// receive. Empty = no cheque listed: the wallet itself forked
    /// (unburnable), or > 32 roots collapsed into Nabla's burn LEDGER that
    /// burning every scarred link pays down (KI#241 F-9, 2026-10-01).
    Held(Vec<[u8; 32]>),
}

/// The ONE binding-facing form of a result's provenance (FFI / Python / WASM):
/// `("ok" | "settling" | "held" | "not_reported", held cheque txids as hex)`.
/// `Wait` is reported as `"settling"` — the existing retry-later UX.
pub fn provenance_parts(p: Option<&NablaProvenance>) -> (&'static str, Vec<String>) {
    match p {
        None => ("not_reported", Vec::new()),
        Some(NablaProvenance::Ok) => ("ok", Vec::new()),
        Some(NablaProvenance::Wait) => ("settling", Vec::new()),
        Some(NablaProvenance::Held(v)) => ("held", v.iter().map(hex::encode).collect()),
    }
}

/// ForkSettlement §4 (R3, KI#221) — the settle state of a cheque's origin as ONE
/// Nabla node attested it (the one whose attestation the redeem carried).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginSettlement {
    /// The origin's registration settled — the redeem link inherits no scar
    /// (Core CL5 skips it, `origin_settled_cl5`).
    Settled,
    /// Registered, not yet settled: settles in this many SECONDS on the
    /// vouching node's clock (`ready_at − nabla_tick`; a duration, never a
    /// timestamp to compare with a local clock). The redeem link carries a
    /// transient inherited scar until then.
    SettlesIn(u64),
    /// No verifiable settle vouch (not registered, contested, registrant
    /// banned, or the attestation failed the signature / NBC pre-verify).
    /// The inherited scar is real unless another node later vouches.
    Unvouched,
    /// ForkSettlement §9p — the node SIGNED that the origin is HELD (it
    /// descends from a fork or a held receive in its records): the inherited
    /// scar is real; waiting will not clear it (burn is the exit).
    Held,
    /// No txid attestation was fetched for this redeem (dev genesis / k=0
    /// offline paths).
    NotQueried,
}

/// The ONE binding-facing form of an [`OriginSettlement`] (FFI / Python / WASM,
/// RULE 1 — the three bindings carried a copy each until ForkSettlement §9p
/// added `Held`): `("settled" | "settling" | "unvouched" | "held" |
/// "not_queried", settles-in seconds — `Some` only for "settling")`.
pub fn origin_settlement_parts(o: OriginSettlement) -> (&'static str, Option<u64>) {
    match o {
        OriginSettlement::Settled => ("settled", None),
        OriginSettlement::SettlesIn(s) => ("settling", Some(s)),
        OriginSettlement::Unvouched => ("unvouched", None),
        OriginSettlement::Held => ("held", None),
        OriginSettlement::NotQueried => ("not_queried", None),
    }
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
    /// KI#124: tx hexes the supplemental sweep dropped on the mesh's explicit
    /// "conflicting state transition" verdict — proven-permanent dead
    /// siblings; the caller's burn policy may act on these immediately.
    pub permanent_conflicts: Vec<String>,
    /// KI#204: tx hexes of scarred links that are ANCESTORS in this wallet's own
    /// chain — Nabla adopted a later head over them and refuses their register.
    /// They are real, k-witnessed history awaiting Nabla's Backfill; a burn
    /// policy MUST NOT treat them as burn-eligible (burning one destroys
    /// legitimately witnessed money to escape a gap in the protocol).
    pub awaiting_backfill: Vec<String>,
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
    /// Number of FACT links missing nabla_confirmation.
    ///
    /// ⚠ READ AS 0 / NON-ZERO ONLY — never threshold on it. The magnitude
    /// plateaus (a `> 4` policy was a live bug, CLAUDE.md #14) and the two
    /// scar definitions in this tree disagree on fully-witnessed-but-
    /// unregistered links. Drive recovery off `diagnose()`, which returns an
    /// ACTION. (The old doc said "(unscarred)", which read as the opposite of
    /// what this counts.)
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

// ── KI#38 — the ONE faithful-K3Receipt builder ──────────────────────────────

/// Build the faithful `K3Receipt` from the canonical `Receipt` — the ONE
/// place that copies every commitment-bound field onto the wire receipt.
///
/// KI#38 final root cause (2026-08-01): this copy existed TWICE (imperative
/// `axiom_sdk::nabla` path + the `genesis_claim` machine path) and both
/// copied `oods_flag` + `is_dev_class` but MISSED `confidence_index` when
/// P3.6 added the CI fold to `compute_receipt_commitment`. Every k=3 send
/// therefore shipped `confidence_index: None`; nabla's §5b recompute and
/// `verify_seq_proof` folded different bytes than the k validators signed,
/// so all 3 (valid!) `receipt_commitment_sig`s "failed"
/// (`proof=CARRIED-BUT-FAILED`) and send seq-advances could never replicate
/// over flood/AE. Classic Pattern-1 parallel-builder drift
/// (`AXIOM_GUIDE_CodeQuality.md`); fixed by consolidating here. If the
/// commitment ever gains another input, add the copy HERE and the test in
/// `k3_receipt_from_canonical_carries_all_commitment_inputs` fails until
/// you do.
pub fn k3_receipt_from_canonical(
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[ciborium::Value],
    tx_amount: u64,
    r: &axiom_core_logic::types::Receipt,
) -> axiom_core_logic::nabla_wire::K3Receipt {
    // KI#200 — re-align (heal) fee_breakdown fix. A heal/re-align re-announces
    // an ALREADY-witnessed state transition to a Nabla node that missed it; by
    // construction it declares `tx_amount == 0` (heal.rs `register_with_nabla(..,
    // 0, ..)` at every re-register site). Carrying the canonical receipt's
    // ORIGINAL `fee_breakdown` on that zero-amount announce trips Nabla's
    // fee-cap: `validate_fee_breakdown(0, non_empty)` derives a per-validator
    // cap of `0 * 30 * k == 0`, so ANY fee share exceeds it and the register is
    // refused (InvalidReceipt / validator_reject — the soak's heal-recovery
    // stalls). This is why the fix is here and not a Nabla-side skip:
    //
    //   * SAFE — `fee_breakdown` is NOT bound by the k=3 signatures.
    //     `compute_receipt_commitment` (crypto.rs) folds txid/state_hash/
    //     new_wallet_seq/commitment_hash/epoch/is_dev_class/confidence/
    //     sender_state and NOTHING else; emptying the fees leaves every
    //     commitment input — and therefore the sigs — intact. Nabla's cap check
    //     (registration.rs, gated `if !fee_breakdown.is_empty()`) is the ONLY
    //     fee guard, so a Nabla-side skip would open a forged-fee hole; emptying
    //     the fees here passes the cap legitimately (the check goes INERT on
    //     empty — its own documented contract) with no guard removed.
    //   * CORRECT — the transition's fees were accounted at its ORIGINAL k=3
    //     witness round (the witnessing validators' §19.6 ledgers, AE-converged),
    //     keyed by txid. Nabla's fee-ledger recording is itself gated on
    //     non-empty fees, so a re-align has never been the accounting event; this
    //     restores the pre-KI#185 heal shape (empty skeleton) while KEEPING the
    //     KI#185 commitment fields (state_hash/commitment_hash/…) that the
    //     faithful-receipt sig verify needs.
    //
    // `tx_amount == 0` uniquely identifies the re-align: every value-moving
    // register (send/redeem/genesis-claim) declares a positive amount, and a
    // zero-amount register with fees can NEVER pass Nabla's cap (cap 0) anyway —
    // so this is also the only shape under which such a register could succeed.
    let is_realign = tx_amount == 0;
    let wire_fee_breakdown = if is_realign {
        alloc::vec::Vec::new()
    } else {
        r.fee_breakdown.clone()
    };
    let mut rt = axiom_core_logic::nabla_wire::K3Receipt::from_witness_values_with_fees(
        old_state,
        new_state,
        witness_sigs,
        tx_amount,
        r.state_hash,
        r.new_wallet_seq,
        r.commitment_hash,
        r.epoch,
        wire_fee_breakdown,
    );
    rt.oods_flag = r.oods_flag;
    rt.is_dev_class = r.is_dev_class;
    rt.confidence_index = r.confidence_index.clone();
    rt.sender_state = r.sender_state; // §32.3 — commitment-bound; must be copied
    rt
}

#[cfg(test)]
mod k3_canonical_tests {
    use super::*;

    /// Every input `compute_receipt_commitment` folds must survive the
    /// canonical→K3Receipt copy, byte-for-byte: recomputing the commitment
    /// from the K3Receipt's fields must reproduce the commitment computed
    /// from the canonical Receipt's fields. This is the test that fails if
    /// a future commitment input is added to `Receipt` but not copied here
    /// (the exact KI#38 miss: `confidence_index`).
    #[test]
    fn k3_receipt_from_canonical_carries_all_commitment_inputs() {
        use axiom_core_logic::compute::compute_receipt_commitment;
        use axiom_core_logic::types::{ConfidenceIndex, OodsFlag, Receipt};

        let txid = [0xE0u8; 32];
        let mut r = Receipt {
            sender_state: None,
            txid,
            state_hash: [0x77; 32],
            produced_state_id: [0; 32],
            new_wallet_seq: 2,
            commitment_hash: [0xB2; 32],
            sdid: [0; 32],
            lineage_hash: [0; 32],
            core_version: String::new(),
            core_id: [0; 32],
            witness_sigs: Vec::new(),
            epoch: 1_785_585_191,
            fact_proof: None,
            required_k: 0,
            receipt_commitment: [0; 32],
            fee_breakdown: Vec::new(),
            is_dev_class: false,
            oods_flag: None,
            confidence_index: None,
        };
        r.oods_flag = Some(OodsFlag { tick: 1_785_585_189, oods_size: 11, healthy: true });
        r.confidence_index = Some(ConfidenceIndex {
            wallet_pk: alloc::vec![0xE8; 32],
            last_k3_at: 1_785_585_191,
            ark_tx_count_since_k3: 0,
            k3_balance: 8_970_000_000,
            ark_tx_mean_amount: 0,
            ark_validator_count: 5,
            has_fact_scar: false,
            has_any_k3: true,
            conflict_count: 0,
            validator_signature: alloc::vec::Vec::new(),
            issuer_validator_pk: alloc::vec::Vec::new(),
        });

        let signed = compute_receipt_commitment(
            &r.txid, &r.state_hash, r.new_wallet_seq, &r.commitment_hash,
            r.epoch, r.is_dev_class, r.oods_flag.as_ref(), r.confidence_index.as_ref(),
            r.sender_state.as_ref(),
        );

        let rt = k3_receipt_from_canonical(&[0x01; 32], &[0x02; 32], &[], 0, &r);
        let recomputed = compute_receipt_commitment(
            &txid, &rt.state_hash, rt.new_wallet_seq, &rt.commitment_hash,
            rt.epoch, rt.is_dev_class, rt.oods_flag.as_ref(), rt.confidence_index.as_ref(),
            rt.sender_state.as_ref(),
        );
        assert_eq!(
            signed, recomputed,
            "K3Receipt lost a commitment-bound field in the canonical copy \
             (KI#38 class: seq proofs will fail CARRIED-BUT-FAILED mesh-wide)"
        );
        // The specific KI#38 miss, asserted by name:
        assert!(rt.confidence_index.is_some(), "confidence_index must ride the wire receipt");
        assert!(rt.oods_flag.is_some());
    }

    /// KI#200 — a re-align (heal) declares `tx_amount == 0`; its wire receipt
    /// MUST drop the canonical fee_breakdown so Nabla's zero-amount fee-cap
    /// (`validate_fee_breakdown(0, ..)`, cap 0) does not refuse it, while a
    /// value-moving register (positive amount) MUST keep its fees. Emptying the
    /// fees is safe because `fee_breakdown` is not a commitment input — asserted
    /// alongside by recomputing the commitment for both shapes.
    #[test]
    fn realign_drops_fees_valuemove_keeps_them_ki200() {
        use axiom_core_logic::compute::compute_receipt_commitment;
        use axiom_core_logic::types::{FeeShare, Receipt};

        let mut r = Receipt {
            sender_state: None,
            txid: [0x11; 32],
            state_hash: [0x22; 32],
            produced_state_id: [0; 32],
            new_wallet_seq: 4,
            commitment_hash: [0x33; 32],
            sdid: [0; 32],
            lineage_hash: [0; 32],
            core_version: String::new(),
            core_id: [0; 32],
            witness_sigs: Vec::new(),
            epoch: 1_785_585_191,
            fact_proof: None,
            required_k: 0,
            receipt_commitment: [0; 32],
            fee_breakdown: alloc::vec![
                FeeShare { validator_id: [0xA1; 32], amount: 900 },
                FeeShare { validator_id: [0xA2; 32], amount: 900 },
                FeeShare { validator_id: [0xA3; 32], amount: 900 },
            ],
            is_dev_class: false,
            oods_flag: None,
            confidence_index: None,
        };

        // Re-align: amount 0 → fees dropped (so Nabla's cap goes inert on empty).
        let realign = k3_receipt_from_canonical(&[0x01; 32], &[0x02; 32], &[], 0, &r);
        assert!(
            realign.fee_breakdown.is_empty(),
            "KI#200: a zero-amount re-align must ship an EMPTY fee_breakdown, \
             else Nabla's cap (0*30*k = 0) refuses every fee share"
        );

        // Value-moving: positive amount → fees preserved verbatim (still cap-checked).
        let valuemove = k3_receipt_from_canonical(&[0x01; 32], &[0x02; 32], &[], 60_000, &r);
        assert_eq!(
            valuemove.fee_breakdown.len(), 3,
            "a value-moving register must keep its canonical fee_breakdown"
        );

        // Dropping the fees does not disturb the commitment (fees aren't bound):
        // both shapes recompute to the SAME commitment as the canonical receipt.
        let signed = compute_receipt_commitment(
            &r.txid, &r.state_hash, r.new_wallet_seq, &r.commitment_hash,
            r.epoch, r.is_dev_class, r.oods_flag.as_ref(), r.confidence_index.as_ref(),
            r.sender_state.as_ref(),
        );
        for rt in [&realign, &valuemove] {
            let recomputed = compute_receipt_commitment(
                &r.txid, &rt.state_hash, rt.new_wallet_seq, &rt.commitment_hash,
                rt.epoch, rt.is_dev_class, rt.oods_flag.as_ref(), rt.confidence_index.as_ref(),
                rt.sender_state.as_ref(),
            );
            assert_eq!(
                signed, recomputed,
                "KI#200: dropping/keeping fees must not change the k-signed commitment"
            );
        }
        let _ = &mut r;
    }
}
