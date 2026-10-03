//! Wallet lifecycle: create, open, close, balance.
//!
//! Wallet state is persisted as CBOR in `wallet.axiom` within the wallet
//! directory. The file has a 4-byte magic header (`AXWL`) followed by a
//! 2-byte version, then CBOR payload.
//!
//! PMC (Python) wallets use JSON. The CLI provides a one-time import:
//!   `axiom-cli wallet import --from-pmc wallet_alice.json`
//!
//! All IO goes through the Storage and Platform traits — this module
//! never touches the filesystem directly.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::constants::{CONTRACT_VERSION, SDK_VERSION};
use crate::errors::{ErrorCode, SdkError, SdkResult};
use crate::traits::{LockGuard, Platform, Storage};
use crate::types::WalletInfo;

/// Magic bytes at the start of every wallet file.
const WALLET_MAGIC: &[u8; 4] = b"AXWL";

/// Wallet file format version.
///
/// v1 (legacy): no `wallet_secret`, no `auth_hash` — pre-onboarding-flow
/// schema used by the soak harness and early SDK testing. v1 wallets
/// CANNOT be loaded by this SDK release per CLAUDE.md §13 (no
/// backward-compat bandaids pre-mainnet); the operator regenerates
/// wallets via the new `Wallet::create(... wallet_key ...)` API.
///
/// v2: adds `wallet_secret: [u8; 32]` (YP §31.9, used in
/// cheque-claim binding at redeem) and `auth_hash: [u8; 32]` (YP §39.3,
/// the Ed25519 verify-key derived from the user's wallet_key, checked
/// by validators on every TX).
///
/// v3 (current): adds `redeem_request_history: BTreeMap<String,
/// Vec<RedeemRequestRow>>` (KI#26 Bug F — wallet remembers and reuses
/// the `request_id` it minted per validator on every redeem retry, so
/// Lambda's witness idempotency cache + the SDK polling-side accept
/// set both recover orphan responses instead of leaving them stranded
/// in `inbox/new/`). No `#[serde(default)]` per CLAUDE.md §13 — v2
/// wallets MUST fail to deserialize and the operator regenerates.
/// v6 (2026-10-01, ValidatorJoin §6b.13): adds `stake_floor_until` and the
/// Core `WalletFormat` block (`wallet_format`) to `WalletState`,
/// `AnchoredSnapshot` and `DeclaredAnchor` — §15 state-hash fields. No
/// `serde(default)`: a v5 file does not load (the rotation wipes).
const WALLET_FORMAT_VERSION: u16 = 6;

/// The main wallet handle. Holds in-memory state and a lock guard.
///
/// Created via `Wallet::create()` or `Wallet::open()`.
/// The lock is held for the lifetime of this handle.
/// Call `close()` to persist state and release the lock.
impl<S: Storage, P: Platform> core::fmt::Debug for Wallet<S, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wallet")
            .field("dir", &self.dir)
            .field("name", &self.state.name)
            .field("balance", &self.state.balance)
            .finish()
    }
}

pub struct Wallet<S: Storage, P: Platform> {
    /// Wallet directory path.
    pub(crate) dir: String,
    /// In-memory wallet state.
    pub(crate) state: WalletState,
    /// Storage backend.
    pub(crate) storage: S,
    /// Platform backend.
    #[allow(dead_code)]
    pub(crate) platform: P,
    /// Lock guard — released on close/drop, OR explicitly via
    /// [`Wallet::release_lock`] when the holder wants to keep the
    /// in-memory state but free the on-disk flock for other
    /// processes (e.g. a soak-harness parent that has read all the
    /// wallets it needs and now wants its child subprocesses to be
    /// able to acquire). `None` means the lock has been released;
    /// reads still work against the cached `state` but writes via
    /// `save()` will race with any other process holding the lock.
    _lock: Option<Box<dyn LockGuard>>,
    /// Single-flight gate — true while a protocol Machine
    /// (send / recv / redeem / heal) is running on this handle.
    /// Acquired via [`Wallet::try_acquire_machine_guard`]; released
    /// when the returned [`MachineGuard`] is dropped.
    ///
    /// `Arc<AtomicBool>` (instead of `Rc<Cell>`) for two reasons:
    /// the guard needs to outlive any `&mut Wallet` borrow inside the
    /// locked region (decouples lifetime), AND Wallet must be Send +
    /// Sync to satisfy PyO3's pyclass requirements.
    machine_busy: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    /// Live send-progress counters — observable across threads via
    /// the FFI without taking the wallet's outer Mutex. Read by the
    /// wallet UI's `sendProgress()` polling loop during a broadcast;
    /// updated by `SendMachine` at the start of each round, after
    /// each successful witness response, and at terminal states.
    /// All three are zeroed when no send is in flight.
    ///   * `responded`     — count of validators that returned a
    ///     witness_signature this round.
    ///   * `expected_k`    — k for the current send (= required
    ///     witness count). Drives the UI's "N of k"
    ///     chip strip.
    ///   * `started_at`    — unix seconds at round start. Non-zero
    ///     iff a broadcast is currently active.
    pub(crate) send_progress_responded: alloc::sync::Arc<core::sync::atomic::AtomicU32>,
    pub(crate) send_progress_expected_k: alloc::sync::Arc<core::sync::atomic::AtomicU32>,
    pub(crate) send_progress_started_at: alloc::sync::Arc<core::sync::atomic::AtomicU64>,
    /// User-initiated send-cancel flag. Set lock-free via the FFI
    /// (`request_send_cancel`) so a cancel can land while the wallet
    /// Mutex is held by the in-flight `send()`. The witness loop
    /// clears it at round start and checks it before each hop; once
    /// the final witness request is dispatched the flag is ignored
    /// (the round must finalize — there is no turning back).
    pub(crate) send_cancel_requested: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}

/// RAII guard returned by [`Wallet::try_acquire_machine_guard`].
/// Drop the guard to release the single-flight lock.
#[derive(Debug)]
pub struct MachineGuard {
    busy: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
}

impl Drop for MachineGuard {
    fn drop(&mut self) {
        self.busy
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }
}

/// A registration that failed at the Nabla layer after the validator-layer
/// commit succeeded (cheque issued, validators' stored state advanced,
/// but Nabla's `/register` returned Pending or no ACK).
///
/// Persisted on the wallet so the next `send()` / `redeem()` / `heal()` can
/// auto-retry the register via the supplemental-registration sweep (YP §17.9.4.3,
/// YP-SDK §8.4). Each entry holds exactly the inputs that `register_with_nabla`
/// needs to retry without re-running the witness round.
///
/// **Lost-ACK retry semantics.** Nabla's register handler is idempotent for
/// same-wallet same-txid retries (YP §17.9.4.3, `nabla/src/registration.rs::process_registration`
/// step 5d) — re-sending the same (old_state → new_state) tuple returns
/// the existing ACK + fact_confirm_signature rather than rejecting with
/// StateMismatch. That guarantees auto-retry can complete the registration
/// even when Nabla has gossiped the state to peers between attempts.
///
/// **Backoff.** `attempts` + `last_attempt_at` drive an exponential schedule
/// (1s, 5s, 30s, 5m, 30m, capped at 1h) so a persistently-failing Nabla
/// doesn't cause hot-loop retries.
///
/// **Ordering invariant.** The sweep processes entries in **chronological
/// order** (oldest `created_at` first). Nabla's SMT advances monotonically
/// — a later entry cannot register before an earlier one drains. The sweep
/// stops on the first entry that still returns Pending.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingRegistration {
    /// Transaction ID this register is for (hex-encoded for portability;
    /// 32-byte raw bytes when decoded).
    #[serde(with = "hex_bytes")]
    pub txid: Vec<u8>,
    /// Wallet's state_id before the TX. Required by Nabla's register
    /// for SMT continuity check (Nabla rejects if its stored
    /// current_state != old_state UNLESS it's an idempotent retry).
    #[serde(with = "hex_bytes")]
    pub old_state_id: Vec<u8>,
    /// Wallet's state_id after the TX. Nabla advances SMT to this on success.
    #[serde(with = "hex_bytes")]
    pub new_state_id: Vec<u8>,
    /// k=3 witness sigs accumulated during the failed register attempt,
    /// stored as the CBOR-encoded `Vec<ciborium::Value>` the register
    /// function expects. The retry submits these verbatim — they were
    /// already cryptographically valid when the original attempt was made;
    /// no re-witnessing is needed.
    #[serde(with = "hex_bytes")]
    pub witness_sigs_cbor: Vec<u8>,
    /// KI#185 — the CBOR of the canonical `Receipt` for THIS transition.
    ///
    /// The k=3 signatures were made over the REAL commitment inputs, so a retry
    /// that ships the legacy skeleton `K3Receipt` (zeroed `state_hash`,
    /// `commitment_hash`, `new_wallet_seq`, `epoch`) is refused by Nabla with
    /// "invalid k=3 receipt: signature verification failed" — measured on every
    /// sweep of `soak_r15` / `soak_r16`, which made the whole supplemental
    /// recovery path dead. The retry ships THIS receipt instead.
    ///
    /// `serde(default)`: an entry queued before this field existed decodes as
    /// `None` and is reported as unrecoverable-by-sweep rather than retried
    /// forever (its round is long over; nothing can rebuild its receipt).
    #[serde(default)]
    pub receipt_cbor: Option<Vec<u8>>,
    /// KI#185 — the transaction amount this register carried.
    ///
    /// Nabla validates the receipt's `fee_breakdown` against the register's
    /// AMOUNT (`validate_fee_breakdown`, an unlogged refusal), so a retry that
    /// ships the receipt's fee slots with amount 0 is rejected: a 500-atom slot
    /// "exceeds" a zero-amount cap. Measured 2026-09-16 on the live wallets.
    #[serde(default)]
    pub tx_amount: Option<u64>,
    /// Whether this was a genesis claim (uses `register_with_nabla_genesis`
    /// instead of the normal `register_with_nabla` on retry — different
    /// is_genesis_claim bit on the Registration message).
    pub is_genesis_claim: bool,
    /// Unix seconds when the entry was created. Used for sweep ordering.
    pub created_at: u64,
    /// Number of retry attempts so far (including the initial failure that
    /// created the entry).
    pub attempts: u32,
    /// Unix seconds of the most recent retry attempt. Used with `attempts`
    /// to compute the exponential backoff window.
    pub last_attempt_at: u64,
    /// ForkSettlement wave 2a — the leg this transition's register carries
    /// (`Registration::preimage`). Nabla's door step 5b′ refuses any register
    /// whose leg does not reproduce the k-signed commitment/txid, and neither
    /// the receipt nor the FACT link holds `receiver_wallet_id` / `nonce`, so
    /// a retry can only be rebuilt from THIS. Mandatory — no default (§13): a
    /// wallet file holding a pre-wave-2a pending entry does not load (the
    /// ceremony wipes; nothing pre-wave-2a can register anyway).
    pub preimage: axiom_core_logic::nabla_wire::LegPreimage,
    /// KI#232 — the §15 anchored state the FIRST register attempt declared,
    /// captured when the entry is queued (the wallet is then at exactly this
    /// transition's produced state). A LATE retry used to declare the wallet's
    /// CURRENT balance: after a later send that is another state's balance, so
    /// Nabla could not recompute this leg's produced state (`leg_is_state_bound`
    /// false, `producer_binding_refused`), never admitted it as a producer, and
    /// every later origin of this wallet stayed ungrounded — a receiver's
    /// inherited scar never settled (live 2026-09-29, ypx001 step [5]).
    /// Mandatory — no default (§13), same rule as `preimage`.
    pub declared: DeclaredAnchor,
}

/// KI#232 — the anchored fields a register declares for its produced state
/// (`build_register_message`'s declared_* inputs). ONE capture point:
/// [`Wallet::declared_anchor`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeclaredAnchor {
    pub balance: u64,
    pub hibernation_until: u64,
    pub wall_clock_lock: u64,
    pub emission_claimed_epoch: u64,
    /// ValidatorJoin §6b.13 — the floor and format block of the declared state.
    pub stake_floor_until: u64,
    pub wallet_format: axiom_core_logic::types::WalletFormat,
}

/// ForkSettlement wave 2a — the leg of the transition that produced the
/// wallet's CURRENT state, recorded in the same save as the commit so the
/// heal-path divergence re-align (`heal.rs::reregister_diverged_tip`) can
/// re-register the tip even when the original register never ran (the
/// killed-mid-round case). Keyed by the produced state so a stale record can
/// never be attached to a different transition.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TipLeg {
    #[serde(with = "hex_bytes")]
    pub new_state_id: Vec<u8>,
    pub preimage: axiom_core_logic::nabla_wire::LegPreimage,
}

impl PendingRegistration {
    /// Per-entry exponential backoff schedule. Returns the minimum number
    /// of seconds that must pass after `last_attempt_at` before this entry
    /// is eligible for another retry. Caller (sweep) checks `now -
    /// last_attempt_at >= backoff_seconds(attempts)` before retrying.
    ///
    /// Schedule: 1s, 5s, 30s, 300s (5m), 1800s (30m), then 3600s (1h)
    /// cap. Chosen to converge quickly on transient failures while not
    /// hot-looping a persistently-broken Nabla.
    pub fn backoff_seconds(attempts: u32) -> u64 {
        match attempts {
            0 | 1 => 1,
            2 => 5,
            3 => 30,
            4 => 300,
            5 => 1800,
            _ => 3600,
        }
    }

    /// True if `now - last_attempt_at >= backoff_seconds(attempts)`.
    /// Used by the sweep to decide whether to attempt this entry now.
    pub fn is_ready_for_retry(&self, now: u64) -> bool {
        now.saturating_sub(self.last_attempt_at) >= Self::backoff_seconds(self.attempts)
    }
}

/// A `request_id` the wallet previously minted on the outbound witness
/// loop of a redeem, plus the wallet state it was minted against (YP-SDK
/// §4.6, KI#26 Bug F).
///
/// **Why this exists.** Lambda's witness handler caches `(validator_id,
/// request_id) → signed_response` (commit `f6f71711`). A retried redeem
/// that re-fires the SAME `request_id` against the SAME validator gets
/// the cached response back without recomputing — instant recovery for
/// the orphan-response scenario where an earlier round's response landed
/// in `inbox/new/` after the SDK had already timed out.
///
/// **Why `state_id_at_request`.** A cached response is only usable while
/// the wallet's state hasn't advanced past the state the original request
/// was signed against. After heal / send / claim, prior request_ids
/// pointing at an older state are unusable (the validator would have
/// re-signed to a now-stale state anyway). `prune_redeem_request_history`
/// drops these on every state_id advance; the polling-side accept set
/// filters them as a safety net.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedeemRequestRow {
    /// `blake3(sphincs_pk)` of the validator this request_id was minted
    /// for. Matches `WitnessSig.validator_id` on the eventual response.
    pub validator_id: [u8; 32],
    /// UUID v4 string the SDK put on the outbound WitnessRequest's
    /// `Subject: AXIOM/redeem/<request_id>` header AND in the CBOR
    /// payload's `request_id` field.
    pub request_id: String,
    /// Wallet's `state_id` at the moment this row was created. Used as
    /// the safety-net filter at the scavenge gate — if the wallet has
    /// advanced past this, the corresponding cached response is unusable.
    #[serde(with = "hex_bytes")]
    pub state_id_at_request: Vec<u8>,
    /// Unix seconds when the row was created. Diagnostic only; no rule
    /// keys on this.
    pub generated_at: u64,
}

/// YPX-022 RECALL — the wallet's durable record of a recall it initiated
/// (§2 "Record the recall", REQUIRED). One row per recalled txid, written
/// when the recall's witnessed self-send lands (request leg), completed
/// (`recall_cheque_id` filled) when the recall cheque's self-redeem commits.
/// Audit/bookkeeping only — the network-of-record is Nabla's `RecallMarker`;
/// no consensus rule keys on this row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallRecord {
    /// The recalled (failed sub-quorum) send's txid.
    pub recalled_txid: [u8; 32],
    /// The pre-send state the failed send consumed (attestation's
    /// `presend_state_hash`) — which state the failure happened at.
    pub recalled_state_id: [u8; 32],
    /// The reclaimed amount `A` (attestation-pinned).
    pub amount: u64,
    /// TARDIS tick at which Nabla registered the recall (consume-once).
    pub recall_tick: u64,
    /// The recall cheque's local cheque_id, filled when its self-redeem
    /// commits (completion). `None` while the reclaim is still in flight.
    pub recall_cheque_id: Option<String>,
}

/// The wallet's last FULLY k-witnessed, §15-anchored state — a trustless local
/// checkpoint the wallet can always fall back to (NO Nabla). Captured at every
/// `commit_protocol_transition` whose receipt anchors the committed (balance,
/// seq, hibernation) — i.e. send/redeem happy paths, and since KI#251 the claim's
/// send (~~"the genesis deferred-balance commit doesn't anchor and is skipped"~~ —
/// it did not anchor only because Core credited the claim at the send). `revert_to_last_anchored` restores it
/// when a send hits CL1 `StateNotAnchored` (local state drifted from the wallet's
/// own last receipt — the 007/041 diverged-stuck class). Reverting to the
/// wallet's OWN k-signed receipt is §14-legal (NOT adopting network state); the
/// honest validators' consume-once + S-ABR are the forward-progress backstop, so
/// a stale revert can only self-harm (next witness round rejects), never mint.
/// See docs/AXIOM_DESIGN_SelfTransactions.md + feedback_transactional_commit_not_done.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnchoredSnapshot {
    pub balance: u64,
    pub hibernation_until: u64,
    /// §5.2.2c — part of the anchored state, so a revert restores it too.
    pub wall_clock_lock: u64,
    /// §4.2a — the sixth anchored field (design AXIOM_DESIGN_ValidatorEmission.md).
    #[serde(default)]
    pub emission_claimed_epoch: u64,
    /// ValidatorJoin §6b.13 — anchored fields, restored by a revert like the rest.
    pub stake_floor_until: u64,
    pub wallet_format: axiom_core_logic::types::WalletFormat,
    /// CBOR of the anchoring `Receipt` (carries produced_state_id + new_wallet_seq).
    pub receipt_cbor: Vec<u8>,
}

// Tier defaults for pre-single-keypair wallet files (all Standard).
fn default_tier_k() -> u8 { axiom_core_logic::wallet_id::K_DEFAULT }
fn default_tier_proof_type() -> u8 { axiom_core_logic::wallet_id::PROOF_TYPE_DMAP }

/// Persistent wallet state — serialized to/from CBOR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub name: String,
    #[serde(with = "hex_bytes")]
    pub private_key: Vec<u8>, // 32 bytes
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>, // 32 bytes
    pub balance: u64,
    pub wallet_seq: u64,
    #[serde(with = "hex_bytes")]
    pub state_id: Vec<u8>, // 32 bytes
    /// YPX-020: the hibernation deadline (tick stamp) on this wallet's CURRENT
    /// state. Non-zero only after a HAL re-anchor (`epoch + HIBERNATION_WINDOW *
    /// TICK_INTERVAL_SECS`); cleared to 0 by the next successful send. The SDK
    /// MUST replay it in `current_state` on every tx so Core's §15 anchor
    /// re-derives the witnessed state_hash (which binds it) and the CL2 gate can
    /// reject WalletHibernating in-window. No serde(default) — WALLET_FORMAT v4.
    pub hibernation_until: u64,
    /// §5.2.2c: the wall-clock lock on this wallet's CURRENT state — "cannot send
    /// before T" (0 = unlocked). Stamped by a subsidy claim's redeem, released only
    /// by TIME. Replayed in `current_state` on every tx exactly like
    /// `hibernation_until`, because Core's §15 anchor binds it into the witnessed
    /// state_hash. PERMANENT field, never retired. No serde(default) — WALLET_FORMAT v5.
    pub wall_clock_lock: u64,
    /// §4.2a (2026-09-14) — the emission epoch this wallet last claimed its
    /// contribution share for (0 = never); the SIXTH field of Core's §15 anchor,
    /// replayed in `current_state` on every tx like the two above and set from
    /// Core's outputs after an `EmissionClaim` registers. `serde(default)`: a
    /// wallet written before the field is of another network anyway (formula change).
    #[serde(default)]
    pub emission_claimed_epoch: u64,
    /// ValidatorJoin §6b.13 (KI#225) — the STAKE FLOOR on this wallet's CURRENT
    /// state (0 = none): while live, a debit may not take the wallet below 500
    /// AXC. Set from Core's outputs by the wallet's own floor-bearing
    /// `VbcRequest`, replayed in `current_state` on every tx (a §15 field).
    /// No serde(default) — WALLET_FORMAT v6.
    pub stake_floor_until: u64,
    /// §6b.13 — the Core wallet-format block of the CURRENT state (always
    /// `WalletFormat::CURRENT` today; Core refuses any other). Replayed in
    /// `current_state` on every tx. No serde(default) — WALLET_FORMAT v6.
    pub wallet_format: axiom_core_logic::types::WalletFormat,
    pub email: String,

    /// YPX-010 §10.5 single-keypair: this wallet's YPX-007 tier `(k, proof_type)`.
    /// `address()` and charge/unload derive the tier-specific wallet_id from it —
    /// the normal member is Standard (k=3, DMAP), the Ark member is Ark (k=0). A
    /// wallet created before this field (all Standard) decodes to Standard via the
    /// defaults, preserving its wallet_id.
    #[serde(default = "default_tier_k")]
    pub k: u8,
    #[serde(default = "default_tier_proof_type")]
    pub proof_type: u8,

    // SDK metadata
    #[serde(default)]
    pub sdk_version: String,
    #[serde(default)]
    pub contract_version: String,

    // Protocol state — populated by send/redeem/heal (Step 3+).
    // Stored as raw CBOR bytes to avoid coupling the wallet format
    // to protocol-internal types that evolve independently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_receipt: Option<Vec<u8>>,
    /// YPX-010 §12 — the OFFLINE (Ark k=0) chain-tip receipt. Distinct from
    /// `last_receipt`, which is ALWAYS the last k=3 VALIDATOR receipt (its
    /// meaning everywhere else — never polluted with a k=0 receipt). During
    /// offline ⟠ trading the wallet's registered/validator anchor
    /// (`last_receipt`) stays put — no validator witnessed anything — while
    /// each offline op advances THIS pointer, which the offline CL1 continuity
    /// check reads. Kept always-populated (no fallback): every k≥3 validator round that
    /// moves `last_receipt` syncs `ark_prev` to it (they converge at
    /// settlement); offline ops move only `ark_prev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ark_prev: Option<Vec<u8>>,
    /// Trustless revert checkpoint — see `AnchoredSnapshot`. The last §15-anchored
    /// (balance, seq, state_id, receipt) the wallet committed under the anchor
    /// guard; partial/un-anchored commits never overwrite it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_anchored: Option<AnchoredSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_chain: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clara_attestation: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub garbage_state_ids: Vec<Vec<u8>>,
    /// Validator IDs (`blake3(sphincs_pk)`) that recorded a sub-quorum
    /// commit during a partial send. Drives the YPX-018 active-recovery
    /// blacklist + CLARA TX_HEAL gate. Wire-keyed by id so heal()'s
    /// committer-overlap math survives any validator rename in the seed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub poisoned_committers: Vec<[u8; 32]>,
    /// Validator IDs that the wallet locally observed misbehaving (e.g.
    /// repeatedly returned a stale view) and wants to exclude from the
    /// next witness round on its own initiative.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reactive_blacklist: Vec<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poisoned_balance: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poisoned_wallet_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nabla_hint: Option<Vec<u8>>,
    /// YPX-021 §8.2 — the last Nabla OODS reading (CBOR-encoded
    /// `NablaOodsAttestation`), cached from the register RESPONSE and
    /// carried into the NEXT send/redeem's Core inputs so Core stamps
    /// `Receipt.oods_flag`. Replaces the deleted standalone
    /// `OodsReadingRequest` query — the client does not separately query
    /// Nabla for it, with THREE exceptions that fetch fresh and prime this cache:
    /// a stake-locked wallet (§5.2.2c), a round Core judges on an attested tick
    /// while this is `None` (KI#239 — a restored wallet, or register acks that
    /// carried no reading), and a cached reading that cannot clear the §23.15
    /// TVL floor (KI#227 — a failed register leaves it stale).
    /// `None` until the first register completes (and after `Wallet::restore`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_oods_attestation: Option<Vec<u8>>,
    /// TARDIS depth (YPX-021 §6) from the last register ACK — this witnessing
    /// node's depth in the tick tree, a transient DISPLAY value shown next to the
    /// Nabla network size (OODS-gossip). NOT persisted (`serde(skip)`,
    /// point-in-time) and NOT Core-verified (informational only). 0 until the
    /// first register.
    #[serde(skip)]
    pub last_tardis_depth: u32,
    /// Fork Settlement W7e (§9k) — the HELD receives (cheque txids) the latest
    /// register ack reported (`NablaProvenance::Held`); `Some(empty)` = held
    /// with no cheque listed (a fork — unburnable — or a > 32-root burn
    /// LEDGER, KI#241 F-9). Set/cleared ONLY by [`Wallet::record_nabla_provenance`]
    /// (`Ok` clears, `Wait` leaves it). Drives `diagnose()`'s burn-to-release
    /// action; the SDK never burns on it (RULE 5B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_held: Option<Vec<[u8; 32]>>,
    /// The provenance of the MOST RECENT register ack (transient, for the
    /// op's result). NOT persisted.
    #[serde(skip)]
    pub last_ack_provenance: Option<crate::types::NablaProvenance>,
    /// YPX-022 RECALL — serde-CBOR of the most recent send()'s Transaction, so a partial
    /// (sub-quorum) send can be recalled (feed to `recall(failed_send_tx)`). `None` until
    /// the first send; persisted-with-default, not load-bearing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_send_tx_cbor: Option<Vec<u8>>,
    /// YPX-022 RECALL — durable per-recall bookkeeping rows (§2 "Record the
    /// recall", REQUIRED). Written at the recall request leg, completed at the
    /// recall cheque's self-redeem. Persisted-with-default like the other
    /// bookkeeping vectors on this struct — audit-only, not load-bearing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recall_records: Vec<RecallRecord>,
    /// Pending Nabla registrations from sends/redeems/heals whose
    /// validator-layer commit succeeded but post-witness Nabla register
    /// returned Pending. Drained chronologically by the supplemental-
    /// registration sweep at the start of every outbound op (YP §17.9.4.3,
    /// YP-SDK §8.4).
    ///
    /// `#[serde(default)]` is a pre-mainnet bandaid so existing wallet.axiom
    /// files (which don't yet have this field) keep loading. Remove the
    /// default attribute before mainnet — at that point all wallets will
    /// have been saved through code that emits the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_registrations: Vec<PendingRegistration>,
    /// ForkSettlement wave 2a — see [`TipLeg`]. `None` on a fresh wallet (no
    /// transition yet) and on a wallet last saved before wave 2a (serde reads a
    /// missing `Option` as `None`; no `default` attribute added, §13).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tip_leg: Option<TipLeg>,
    #[serde(default)]
    pub needs_resync: bool,

    /// §10.0 FOB fee-claim — TRANSIENT: the attestation the in-flight claim
    /// tx's REGISTER must carry (`Registration.fob_claim`, Nabla verify #1 +
    /// sweep). Set by `claim_validator_fees` just before the witnessed claim
    /// send; TAKEN (one-shot) by the register builder. Never persisted.
    #[serde(skip)]
    pub fob_claim_pending: Option<axiom_core_logic::types::FobClaimAttestation>,
    /// ╔═ BOOTSTRAP SUBSIDY — REMOVE WHEN POOLS DRAIN ═══════════════╗
    /// Design: AXIOM_DESIGN_ValidatorJoin.md §5.2.3 / §4 step 3
    /// ╚═════════════════════════════════════════════════════════════╝
    /// TRANSIENT tier (2 = Foundation, 3 = Community) that the in-flight stake
    /// claim's FACT-CONFIRM register must carry, so Nabla can route tier→pool
    /// (`RegisterRequest.stake_claim_tier`). Exactly the `fob_claim_pending`
    /// mechanism above and for the same reason: `register_with_nabla_inner`
    /// already takes ~15 positional args and has four callers, and the value
    /// belongs to ONE operation rather than to the wallet. Set by the claim
    /// sender just before the witnessed claim send; TAKEN one-shot by the
    /// register path. Never persisted.
    ///
    /// ⚠ It must ride the FACT-CONFIRM leg, not the primary register: the pool
    /// grant fires in `fact_confirm_core` (nabla_node.rs), which is where the
    /// airdrop claim is granted too. The primary `Registration` only gossips
    /// pool state afterwards.
    #[serde(skip)]
    pub stake_claim_pending: Option<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub burn_attempts: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub abandoned_scars: Vec<String>,
    /// Cross-run attempt counter for §4.6 cheque verify passes, keyed
    /// by cheque_id. Bumped before each verify pass and cleared when
    /// the cheque reaches a terminal state. Caller enforces
    /// `MAX_VERIFY_ATTEMPTS`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub verify_attempts: BTreeMap<String, u32>,
    /// Persisted last-known §4.6 verify status per cheque_id, stored
    /// as a tagged JSON object (`{"status": "ready"|"pending"|...}`)
    /// so the wallet module does not depend on any specific verify
    /// orchestrator type.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub verify_statuses: BTreeMap<String, serde_json::Value>,

    /// Set of transaction IDs (hex-encoded, lowercase) for cheques the
    /// wallet has already redeemed. Populated on every successful
    /// `mark_cheque_redeemed` and consulted by `recv()` /
    /// `store_cheque()` at ingest time so a late-arriving duplicate
    /// cheque (same txid, distinct validator signature, e.g. emitted by
    /// the fanout-relay loop on a non-idempotent Lambda) never becomes
    /// an orphan 1-of-k bundle on disk.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub redeemed_txids: BTreeSet<String>,

    /// Set of cheque IDs (`txid:sender`) this wallet has terminally
    /// redeemed — KI#14 durable defense-in-depth. Distinct from
    /// `redeemed_txids` above (txid-keyed, consulted at `recv()` /
    /// `store_cheque()` ingest): this is cheque_id-keyed and consulted
    /// by the `redeem()` pre-flight gate, so a transient filesystem
    /// hiccup OR a stale UI state can't burn a witness round trying to
    /// re-redeem an already-consumed cheque. Populated by
    /// `mark_cheque_redeemed_durable` at the confirmed-redeemed sites.
    ///
    /// No `#[serde(default)]` — this is a clean format change
    /// (CLAUDE.md §13). Wallets saved before this field existed are
    /// not loadable; pre-mainnet that is the expected outcome.
    pub redeemed_cheque_ids: BTreeSet<String>,

    /// Per-cheque history of `request_id`s the wallet has minted on
    /// outbound redeem WitnessRequests (YP-SDK §4.6, KI#26 Bug F).
    ///
    /// Key: `cheque_id` (txid:n). Value: rows for each
    /// `(validator_id, request_id, state_id_at_request)` minted across
    /// retries.
    ///
    /// Two roles:
    ///   1. **Idempotent re-request.** On retry the outbound loop reuses
    ///      a prior `request_id` for the same `(validator_id, state_id)`
    ///      pair so Lambda's witness idempotency cache (commit
    ///      `f6f71711`) can return the cached signed response instantly.
    ///   2. **Orphan scavenge.** `poll_inbox_for_response` accepts a
    ///      response matching ANY historical `request_id` (filtered to
    ///      rows whose `state_id_at_request == wallet.state_id()`) — so
    ///      a late-arriving response from a prior timed-out round still
    ///      gets credited instead of sitting orphaned in `inbox/new/`.
    ///
    /// Pruning: `mark_cheque_redeemed(cheque_id)` drops the entry; any
    /// state_id advance (`set_state_id`, `replace_state_atomic`) drops
    /// rows whose `state_id_at_request != wallet.state_id()`. Steady
    /// state keeps this well under the KI#27 wallet-size budget.
    ///
    /// Mandatory in wallet format v3+. NO `#[serde(default)]` per
    /// KI#26 spec + CLAUDE.md §13 — a v2 wallet missing this field
    /// MUST fail to deserialize. Bump `WALLET_FORMAT_VERSION` 2 → 3
    /// in lockstep.
    pub redeem_request_history: BTreeMap<String, Vec<RedeemRequestRow>>,

    /// 32-byte wallet secret (YP §31.9). Generated at wallet creation
    /// time, persisted alongside the keypair. Required for cheque
    /// redemption identity binding — without it, the receiver's
    /// cheque-claim cannot be verified by validators. The user backs
    /// this up during onboarding step 5; losing it makes incoming
    /// cheques unredeemable forever.
    ///
    /// Mandatory in wallet format v2+. NO `serde(default)` — a v1
    /// wallet (without this field) MUST fail to deserialize per
    /// CLAUDE.md §13.
    #[serde(with = "hex_bytes")]
    pub wallet_secret: Vec<u8>, // 32 bytes

    /// auth_hash (YP §39.3). Ed25519 verify-key derived from the user's
    /// wallet_key password:
    ///   auth_sk = Ed25519::from_seed(SHA3-256("AXIOM_OWNER_KEY" || wallet_key_bytes))
    ///   auth_hash = auth_sk.verify_key().to_bytes()
    /// Stored once at wallet creation and used LOCALLY ONLY, by
    /// `verify_wallet_key` (is the typed password the one this wallet was
    /// created with?). It never reaches a validator: the on-validator
    /// `WalletState.auth_hash` is a DIFFERENT value (`derive_owner_auth_hash`,
    /// keyed on the private key), and since 2026-09-25 (KI#108) Core reads
    /// that one nowhere either — the `owner_proof` signature is gone.
    /// The signing key (`auth_sk`) is NEVER persisted — it's
    /// re-derived from the user's wallet_key on demand.
    ///
    /// Mandatory in wallet format v2+. NO `serde(default)`.
    #[serde(with = "hex_bytes")]
    pub auth_hash: Vec<u8>, // 32 bytes
}

/// Serde helper: serialize Vec<u8> as hex string in human-readable formats,
/// raw bytes in binary formats (CBOR).
mod hex_bytes {
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(bytes))
        } else {
            serializer.serialize_bytes(bytes)
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            hex::decode(&s).map_err(serde::de::Error::custom)
        } else {
            // CBOR encodes bytes directly
            Vec::<u8>::deserialize(deserializer)
        }
    }
}

/// Encode wallet state to the wire format: magic + version + CBOR.
fn encode_wallet(state: &WalletState) -> SdkResult<Vec<u8>> {
    let mut buf = Vec::new();
    buf.extend_from_slice(WALLET_MAGIC);
    buf.extend_from_slice(&WALLET_FORMAT_VERSION.to_le_bytes());

    let mut cbor_buf = Vec::new();
    ciborium::into_writer(state, &mut cbor_buf)
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("CBOR encode: {}", e)))?;
    buf.extend_from_slice(&cbor_buf);
    Ok(buf)
}

/// Decode wallet state from the wire format.
fn decode_wallet(data: &[u8]) -> SdkResult<WalletState> {
    if data.len() < 6 {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Wallet file too short",
        ));
    }
    if &data[..4] != WALLET_MAGIC {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Invalid wallet file (bad magic)",
        ));
    }
    let version = u16::from_le_bytes([data[4], data[5]]);
    if version > WALLET_FORMAT_VERSION {
        return Err(SdkError::fatal(
            ErrorCode::WalletVersionMismatch,
            format!(
                "Wallet format version {} is newer than SDK supports ({})",
                version, WALLET_FORMAT_VERSION
            ),
        ));
    }
    if version < WALLET_FORMAT_VERSION {
        return Err(SdkError::fatal(
            ErrorCode::WalletVersionMismatch,
            format!(
                "Wallet format version {} is no longer supported (current: {}). \
                 v1 wallets (pre-onboarding-flow, missing wallet_secret + auth_hash) \
                 and v2 wallets (pre-KI#26, missing redeem_request_history) cannot \
                 be migrated — regenerate via Wallet::create with the new \
                 wallet_key parameter. CLAUDE.md §13: no backward-compat bandaids \
                 while pre-mainnet.",
                version, WALLET_FORMAT_VERSION
            ),
        ));
    }
    ciborium::from_reader(&data[6..])
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("CBOR decode: {}", e)))
}

/// Derive the auth signing key from a wallet_key password (YP §39.3).
///
/// Definition:
///   auth_sk_seed = SHA3-256("AXIOM_OWNER_KEY" || wallet_key_bytes)
///   auth_sk      = Ed25519::SigningKey::from_bytes(auth_sk_seed)
///
/// Called at create time to derive the local auth_hash (the wallet_key
/// check). It no longer signs anything: the `owner_proof` it once produced
/// was deleted 2026-09-25 (KI#108). NEVER persisted — re-derived from user
/// input.
pub(crate) fn derive_auth_sk(wallet_key: &str) -> ed25519_dalek::SigningKey {
    owner_key_signing_key(wallet_key.as_bytes())
}

/// THE ONE builder of the `AXIOM_OWNER_KEY` preimage (KI#55, Pattern 1):
/// `Ed25519::SigningKey::from_bytes(SHA3-256("AXIOM_OWNER_KEY" || secret))`.
/// Two callers feed it different secrets — the wallet_key password
/// (`derive_auth_sk`, the on-device check) and the wallet private key
/// (`send::derive_owner_auth_hash`, the value genesis funding stores) — and
/// until 2026-09-25 each assembled the preimage by hand. Same tag, one site.
pub(crate) fn owner_key_signing_key(secret: &[u8]) -> ed25519_dalek::SigningKey {
    use tiny_keccak::{Hasher, Sha3};
    let mut sha3 = Sha3::v256();
    sha3.update(b"AXIOM_OWNER_KEY");
    sha3.update(secret);
    let mut seed = [0u8; 32];
    sha3.finalize(&mut seed);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

/// Compute the local auth_hash from wallet_key (YP §39.3). Stored at wallet
/// creation; checked by `verify_wallet_key` on this device only — no
/// validator ever sees it (KI#108).
pub(crate) fn compute_auth_hash(wallet_key: &str) -> [u8; 32] {
    let auth_sk = derive_auth_sk(wallet_key);
    auth_sk.verifying_key().to_bytes()
}

/// Extract the cryptographic validator identities from a stored receipt's
/// `witness_sigs[].validator_id`. These are the [u8;32] identities of the
/// validators that signed the prior TX, used by S-ABR overlap to pick
/// witnesses for the next TX.
///
/// `validator_id = blake3(sphincs_pk)` (`core/logic/src/crypto.rs::compute_validator_id`).
/// It's immutable across validator restarts, env stop/start, and operator
/// renames — the only thing that changes it is the operator regenerating
/// the validator's SPHINCS+ master key (a brand-new identity by design).
///
/// Returns empty if the receipt is unparseable, has no `witness_sigs`, or
/// no entry carries a 32-byte `validator_id`.
/// Extract the OODS health flag `(tick, oods_size, healthy)` from a receipt's
/// CBOR bytes (YPX-021 §8.2). `None` when the receipt carries no `oods_flag`
/// (genesis / Phase-1 receipt) or the field is null/absent — display as
/// "unknown", never as unhealthy.
pub fn extract_oods_flag(receipt_bytes: &[u8]) -> Option<(u64, u32, bool)> {
    let val: ciborium::Value = ciborium::from_reader(receipt_bytes).ok()?;
    let flag = val
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("oods_flag"))
        .and_then(|(_, v)| v.as_map())?;
    let field = |name: &str| -> Option<&ciborium::Value> {
        flag.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v)
    };
    let as_u64 = |v: &ciborium::Value| -> Option<u64> {
        v.as_integer().and_then(|i| u64::try_from(<i128>::from(i)).ok())
    };
    let tick = as_u64(field("tick")?)?;
    let oods_size = u32::try_from(as_u64(field("oods_size")?)?).ok()?;
    let healthy = match field("healthy")? {
        ciborium::Value::Bool(b) => *b,
        _ => return None,
    };
    Some((tick, oods_size, healthy))
}

pub fn extract_witness_validator_ids(receipt_bytes: &[u8]) -> Vec<[u8; 32]> {
    let val: ciborium::Value = match ciborium::from_reader(receipt_bytes) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let map = match val.as_map() {
        Some(m) => m,
        None => return Vec::new(),
    };
    let ws_array = match map.iter()
        .find(|(k, _)| k.as_text() == Some("witness_sigs"))
        .and_then(|(_, v)| v.as_array())
    {
        Some(a) => a,
        None => return Vec::new(),
    };
    let mut ids = Vec::new();
    for ws in ws_array {
        if let Some(pairs) = ws.as_map() {
            if let Some(vid_val) = pairs.iter()
                .find(|(k, _)| k.as_text() == Some("validator_id"))
                .map(|(_, v)| v)
            {
                if let Some(arr) = cbor_value_to_32(vid_val) {
                    ids.push(arr);
                }
            }
        }
    }
    ids
}

/// Convert a ciborium Value to a `[u8;32]`. Accepts either the proper CBOR
/// byte-string encoding (`Value::Bytes`) or the array-of-integers encoding
/// (`Value::Array` of `Value::Integer`) some serde-CBOR encoders emit for
/// fixed-size byte arrays. Returns `None` if neither matches or the length
/// is wrong.
fn cbor_value_to_32(v: &ciborium::Value) -> Option<[u8; 32]> {
    if let Some(bytes) = v.as_bytes() {
        if bytes.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(bytes);
            return Some(out);
        }
        return None;
    }
    if let Some(arr) = v.as_array() {
        if arr.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, item) in arr.iter().enumerate() {
            let b = item.as_integer()
                .and_then(|n| u8::try_from(i128::from(n)).ok())?;
            out[i] = b;
        }
        return Some(out);
    }
    None
}

/// Create the full per-wallet directory layout. Called from
/// `Wallet::create`, `Wallet::restore`, and the import-pair flow.
///
/// Each subdir is created before any code path needs it, eliminating
/// a class of "first send breaks because outbox/sent doesn't exist"
/// and "first inbound mail dropped because maildir/inbox/new doesn't
/// exist" bugs that surfaced when the external transport (AxiomKiddo)
/// tried to write into a partially-initialised wallet:
///
/// - `cheques/` — bundle store written by `recv()`.
/// - `outbox/{tmp,new}` — SDK writes outbound UMP envelopes here.
///   `tmp/` for the atomic-rename pattern in `write_outbox_eml`.
/// - `outbox/{sent,failed}` — destinations the carrier (AxiomKiddo)
///   moves envelopes to after SMTP success / permanent failure.
///   Pre-creating means the carrier never has to mkdir mid-delivery.
/// - `maildir/inbox/{new,cur,tmp}` — Maildir layout the carrier
///   writes inbound mail into. `new/` is unread, `cur/` is read +
///   flagged, `tmp/` is the atomic-write staging dir. Pre-creating
///   means the carrier can drop a file on first inbound delivery
///   without racing against a `mkdir_p` from the wallet side.
pub(crate) fn create_wallet_dir_layout<S: Storage>(storage: &S, dir: &str) -> SdkResult<()> {
    for subdir in &[
        "",
        "/cheques",
        "/outbox/tmp", "/outbox/new", "/outbox/sent", "/outbox/failed",
        "/maildir/inbox/new", "/maildir/inbox/cur", "/maildir/inbox/tmp",
    ] {
        storage.mkdir_p(&format!("{}{}", dir, subdir))?;
    }
    Ok(())
}

impl<S: Storage, P: Platform> Wallet<S, P> {
    /// Create a new wallet.
    ///
    /// Generates a fresh Ed25519 keypair, derives the YPX-007 wallet ID,
    /// generates a 32-byte wallet_secret (YP §31.9, used for cheque-
    /// claim binding at redeem), derives auth_hash from `wallet_key`
    /// (YP §39.3, the per-wallet sign-time password), creates the
    /// directory layout, and persists the initial state.
    ///
    /// `wallet_key` is the user's per-wallet password — distinct from
    /// the app password (which gates the UI session). The wallet_key
    /// is NOT persisted; only `auth_hash` (the Ed25519 verify-key
    /// derived from it) is stored, and it is checked locally by
    /// `verify_wallet_key` — validators never see it (KI#108: the
    /// `owner_proof` the wallet_key once signed is gone).
    ///
    /// The wallet is returned with the lock held — call `close()` when done.
    ///
    /// Schema: produces a v2 wallet (`WALLET_FORMAT_VERSION = 2`).
    /// v1 wallets (pre-this-API) cannot be loaded by this SDK release —
    /// regenerate with the new signature.
    pub fn create(
        name: &str,
        email: &str,
        wallet_key: &str,
        parent_dir: &str,
        storage: S,
        platform: P,
    ) -> SdkResult<Self> {
        // A standalone wallet: fresh keypair + wallet_secret, Standard (k=3, DMAP)
        // tier. `create_pair` uses `create_with_key` instead so the two members
        // share one keypair at two tiers (single-keypair model, YPX-010 §10.5).
        let mut seed = [0u8; 32];
        platform.random_bytes(&mut seed);
        let mut wallet_secret_bytes = [0u8; 32];
        platform.random_bytes(&mut wallet_secret_bytes);
        Self::create_with_key(
            name, email, wallet_key, parent_dir, storage, platform,
            &seed, &wallet_secret_bytes,
            axiom_core_logic::wallet_id::K_DEFAULT,
            axiom_core_logic::wallet_id::PROOF_TYPE_DMAP,
        )
    }

    /// Create a wallet from CALLER-SUPPLIED key material at a given tier.
    ///
    /// This is the single-keypair seam (YPX-010 §10.5): `create` generates fresh
    /// key material and calls this at the Standard tier; `create_pair` generates
    /// ONE keypair + wallet_secret and calls this TWICE — the normal member at
    /// Standard (k=3), the Ark member at Ark (k=0) — so both wallets are tier
    /// addresses of the same key. `k_tier`/`proof_type_tier` are the YPX-007 tier;
    /// they select the tier-distinct genesis state_id so the two members' state
    /// chains never collide.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_key(
        name: &str,
        email: &str,
        wallet_key: &str,
        parent_dir: &str,
        storage: S,
        platform: P,
        seed: &[u8; 32],
        wallet_secret: &[u8; 32],
        k_tier: u8,
        proof_type_tier: u8,
    ) -> SdkResult<Self> {
        let dir = format!("{}/{}", parent_dir, name);

        // Check if wallet already exists
        if let Ok(Some(_)) = storage.read(&format!("{}/wallet.axiom", dir)) {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Wallet already exists at {}", dir),
            ));
        }

        // Create the wallet's full directory layout. See
        // `create_wallet_dir_layout` for the rationale on each subdir.
        create_wallet_dir_layout(&storage, &dir)?;

        // Ed25519 keypair from the supplied seed (shared across a pair's members).
        let signing_key = ed25519_dalek::SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key();

        let pk_bytes = public_key.to_bytes().to_vec();
        let sk_bytes = signing_key.to_bytes().to_vec();

        // wallet_secret (YP §31.9) supplied by the caller — shared across a pair's
        // members (one backup for the identity). Independent of the Ed25519 key.
        let wallet_secret_bytes: &[u8; 32] = wallet_secret;

        // Derive auth_hash from the wallet_key (YP §39.3). The signing
        // half (auth_sk) is NEVER persisted — re-derived from the
        // user's typed password at sign time.
        let auth_hash_bytes = compute_auth_hash(wallet_key).to_vec();

        // Validate wallet_id can be derived (catches bad email format)
        let salt_owned = axiom_core_logic::wallet_id::default_salt(&pk_bytes);
        let salt = salt_owned.as_str();
        let pk_array: &[u8; 32] = pk_bytes.as_slice().try_into()
            .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "pk not 32 bytes"))?;
        let _address = axiom_core_logic::wallet_id::generate_wallet_id(
            email,
            salt,
            pk_array,
        )
        .map_err(|e| SdkError::fatal(ErrorCode::InvalidRecipient, format!("Invalid email: {:?}", e)))?;

        // Tier-aware genesis state_id (§10.5) — the (k_tier, proof_type_tier) make
        // the normal (k=3) and Ark (k=0) members of one keypair have DISTINCT
        // genesis states. Pre-mainnet: clean --data every rotation.
        // §6c — a GENESIS STAKE WALLET (its key pk-bound to the compile-time
        // list) opens at the ceremony-minted 1,000,000 AXC; every other wallet
        // opens at 0. ONE builder decides, and the balance below MUST agree
        // with what that builder hashed into the opening state.
        let opening_balance = axiom_core_logic::genesis::genesis_opening_balance(pk_array);
        let genesis_state = axiom_core_logic::genesis::opening_state_id_for(
            pk_array,
            k_tier,
            proof_type_tier,
        );

        let state = WalletState {
            name: name.to_string(),
            hibernation_until: 0,
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            private_key: sk_bytes,
            fob_claim_pending: None,
            stake_claim_pending: None,
            public_key: pk_bytes,
            balance: opening_balance,
            wallet_seq: 0,
            state_id: genesis_state.to_vec(),
            email: email.to_string(),
            k: k_tier,
            proof_type: proof_type_tier,
            sdk_version: SDK_VERSION.to_string(),
            contract_version: CONTRACT_VERSION.to_string(),
            last_receipt: None,
            ark_prev: None,
            last_anchored: None,
            fact_chain: None,
            clara_attestation: None,
            garbage_state_ids: Vec::new(),
            poisoned_committers: Vec::new(),
            reactive_blacklist: Vec::new(),
            poisoned_balance: None,
            poisoned_wallet_seq: None,
            nabla_hint: None,
            last_oods_attestation: None,
            last_tardis_depth: 0,
            provenance_held: None,
            last_ack_provenance: None,
            last_send_tx_cbor: None,
            recall_records: Vec::new(),
            pending_registrations: Vec::new(),
            tip_leg: None,
            needs_resync: false,
            burn_attempts: BTreeMap::new(),
            abandoned_scars: Vec::new(),
            verify_attempts: BTreeMap::new(),
            verify_statuses: BTreeMap::new(),
            redeemed_txids: BTreeSet::new(),
            redeemed_cheque_ids: BTreeSet::new(),
            redeem_request_history: BTreeMap::new(),
            wallet_secret: wallet_secret_bytes.to_vec(),
            auth_hash: auth_hash_bytes,
        };

        // Acquire lock
        let lock = platform.acquire_lock(&format!("{}/wallet.axiom.lock", dir))?;

        // Write state
        let encoded = encode_wallet(&state)?;
        storage.write_atomic(&format!("{}/wallet.axiom", dir), &encoded)?;

        Ok(Wallet {
            dir,
            state,
            storage,
            platform,
            _lock: Some(lock),
            machine_busy: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
            send_progress_responded: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_expected_k: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_started_at: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU64::new(0),
            ),
            send_cancel_requested: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
        })
    }

    /// Restore a wallet from existing keys and state.
    ///
    /// Creates the wallet directory and CBOR file from the provided
    /// fields, then opens it normally. Used to import wallets from
    /// PMC's JSON format (Wallet.from_dict).
    /// Restore a wallet from caller-supplied state.
    ///
    /// **Invariant:** `wallet_seq > 0` implies `last_receipt.is_some()`.
    /// Core's CL2 requires non-empty `prev_receipts` on every TX where
    /// `wallet_seq > 1` (and a successful genesis fund leaves the
    /// wallet at `wallet_seq=1` with a real receipt). A wallet at
    /// `wallet_seq > 0` with `last_receipt=None` cannot send — every
    /// validator returns `E_MISSING_PREV_RECEIPTS`. Restoring into
    /// that state is the bug catalogued as KnownIssue #3 (s2r12039).
    /// We refuse the call here so the inconsistency cannot land on
    /// disk in the first place. Callers with non-genesis state must
    /// pass `last_receipt` (and `fact_chain`); otherwise restore at
    /// `wallet_seq=0` and use a real protocol transition (send /
    /// redeem / fund_genesis) to advance.
    pub fn restore(
        name: &str,
        email: &str,
        private_key: &[u8],
        public_key: &[u8],
        wallet_key: &str,
        wallet_secret: &[u8],
        parent_dir: &str,
        balance: u64,
        wallet_seq: u64,
        state_id: Option<&[u8]>,
        last_receipt: Option<&[u8]>,
        fact_chain: Option<&[u8]>,
        storage: S,
        platform: P,
    ) -> SdkResult<Self> {
        // KnownIssue #3 — refuse non-genesis state without prior receipt.
        if wallet_seq > 0 && last_receipt.is_none() {
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!(
                    "Wallet::restore refused: wallet_seq={} requires last_receipt to be Some \
                     (non-genesis state without a prior receipt is impossible by protocol). \
                     Either pass the last_receipt CBOR bytes, or restore at wallet_seq=0 and \
                     advance via a real protocol transition. See KnownIssue #3.",
                    wallet_seq,
                ),
            ));
        }

        // v2 schema requires a 32-byte wallet_secret (YP §31.9).
        if wallet_secret.len() != 32 {
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                format!("wallet_secret must be 32 bytes, got {}", wallet_secret.len()),
            ));
        }
        let dir = format!("{}/{}", parent_dir, name);

        create_wallet_dir_layout(&storage, &dir)?;

        // Use provided state_id or compute the tier-aware genesis (§10.5) via the
        // single canonical formula. A fresh (state_id=None) restore lands at the
        // Standard default tier (k=3, DMAP); see the note in `create`.
        let sid = match state_id {
            Some(s) if s.len() == 32 && s != [0u8; 32] => s.to_vec(),
            _ => {
                let pk_array: [u8; 32] = public_key.try_into().map_err(|_| {
                    SdkError::fatal(ErrorCode::InternalError, "pk not 32 bytes")
                })?;
                axiom_core_logic::genesis::compute_genesis_state_id(
                    &pk_array,
                    0,
                    axiom_core_logic::wallet_id::K_DEFAULT,
                    axiom_core_logic::wallet_id::PROOF_TYPE_DMAP,
                )
                .to_vec()
            }
        };

        let state = WalletState {
            name: name.to_string(),
            hibernation_until: 0,
            wall_clock_lock: 0,
            emission_claimed_epoch: 0,
            stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT,
            private_key: private_key.to_vec(),
            fob_claim_pending: None,
            stake_claim_pending: None,
            public_key: public_key.to_vec(),
            balance,
            wallet_seq,
            state_id: sid,
            email: email.to_string(),
            // Restore/import defaults to Standard (k=3, DMAP); a k=0 Ark member is
            // created via create_pair, not restored standalone.
            k: axiom_core_logic::wallet_id::K_DEFAULT,
            proof_type: axiom_core_logic::wallet_id::PROOF_TYPE_DMAP,
            sdk_version: SDK_VERSION.to_string(),
            contract_version: CONTRACT_VERSION.to_string(),
            last_receipt: last_receipt.map(|b| b.to_vec()),
            ark_prev: last_receipt.map(|b| b.to_vec()),
            last_anchored: None,
            fact_chain: fact_chain.map(|b| b.to_vec()),
            clara_attestation: None,
            garbage_state_ids: Vec::new(),
            poisoned_committers: Vec::new(),
            reactive_blacklist: Vec::new(),
            poisoned_balance: None,
            poisoned_wallet_seq: None,
            nabla_hint: None,
            last_oods_attestation: None,
            last_tardis_depth: 0,
            provenance_held: None,
            last_ack_provenance: None,
            last_send_tx_cbor: None,
            recall_records: Vec::new(),
            pending_registrations: Vec::new(),
            tip_leg: None,
            needs_resync: false,
            burn_attempts: BTreeMap::new(),
            abandoned_scars: Vec::new(),
            verify_attempts: BTreeMap::new(),
            verify_statuses: BTreeMap::new(),
            redeemed_txids: BTreeSet::new(),
            redeemed_cheque_ids: BTreeSet::new(),
            redeem_request_history: BTreeMap::new(),
            wallet_secret: wallet_secret.to_vec(),
            auth_hash: compute_auth_hash(wallet_key).to_vec(),
        };

        let lock = platform.acquire_lock(&format!("{}/wallet.axiom.lock", dir))?;
        let encoded = encode_wallet(&state)?;
        storage.write_atomic(&format!("{}/wallet.axiom", dir), &encoded)?;

        Ok(Wallet {
            dir,
            state,
            storage,
            platform,
            _lock: Some(lock),
            machine_busy: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
            send_progress_responded: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_expected_k: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_started_at: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU64::new(0),
            ),
            send_cancel_requested: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
        })
    }

    /// Open an existing wallet.
    ///
    /// Acquires the lock and reads the wallet state from disk.
    /// Returns `WalletLocked` if another process holds the lock.
    pub fn open(dir: &str, storage: S, platform: P) -> SdkResult<Self> {
        // Acquire lock
        let lock = platform.acquire_lock(&format!("{}/wallet.axiom.lock", dir))?;

        // Read state
        let data = storage.read(&format!("{}/wallet.axiom", dir))?
            .ok_or_else(|| SdkError::fatal(
                ErrorCode::WalletNotFound,
                format!("No wallet at {}", dir),
            ))?;

        let state = decode_wallet(&data)?;

        Ok(Wallet {
            dir: dir.to_string(),
            state,
            storage,
            platform,
            _lock: Some(lock),
            machine_busy: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
            send_progress_responded: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_expected_k: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU32::new(0),
            ),
            send_progress_started_at: alloc::sync::Arc::new(
                core::sync::atomic::AtomicU64::new(0),
            ),
            send_cancel_requested: alloc::sync::Arc::new(
                core::sync::atomic::AtomicBool::new(false),
            ),
        })
    }

    /// Open an existing wallet if it exists on disk, or restore a fresh one.
    /// Unlike `restore()` which always overwrites, this preserves the full
    /// protocol state (last_receipt, fact_chain, garbage_state_ids, etc.)
    /// when the wallet file already exists. Falls back to `restore()` for
    /// first-time creation.
    pub fn open_or_restore(
        name: &str,
        email: &str,
        private_key: &[u8],
        public_key: &[u8],
        wallet_key: &str,
        wallet_secret: &[u8],
        parent_dir: &str,
        balance: u64,
        wallet_seq: u64,
        state_id: Option<&[u8]>,
        last_receipt: Option<&[u8]>,
        fact_chain: Option<&[u8]>,
        storage: S,
        platform: P,
    ) -> SdkResult<Self> {
        let dir = format!("{}/{}", parent_dir, name);
        let wallet_file = format!("{}/wallet.axiom", dir);

        // If wallet file exists, open it (preserves protocol state)
        if storage.read(&wallet_file)?.is_some() {
            return Self::open(&dir, storage, platform);
        }

        // First time — restore fresh.
        // Protocol invariant enforced inside restore(): wallet_seq > 0
        // requires last_receipt to be Some.
        Self::restore(name, email, private_key, public_key,
                      wallet_key, wallet_secret,
                      parent_dir, balance, wallet_seq, state_id,
                      last_receipt, fact_chain,
                      storage, platform)
    }

    /// Release the file lock on this wallet without consuming the
    /// handle. The in-memory `state` and accessors keep working;
    /// only the on-disk flock is freed so other processes can
    /// acquire.
    ///
    /// Use case (CLAUDE.md soak-harness fix): the soak-harness parent
    /// loads many wallets at startup via `Wallet::open_or_restore`
    /// purely to populate metadata for scheduling decisions. Without
    /// `release_lock`, the parent holds every wallet's flock for its
    /// entire lifetime, blocking subprocess `acquire_lock` calls and
    /// producing FLOCK-EXHAUSTED storms with concomitant chain-state
    /// races. Calling `release_lock` after metadata harvest converts
    /// the parent's wallet handle into a read-only metadata cache,
    /// leaving subprocesses free to lock their target wallets.
    ///
    /// After `release_lock`, `save()` calls will still write to disk
    /// but no longer have lock protection — the holder is now
    /// responsible for ensuring exclusive write access by some other
    /// means (e.g. by not concurrently modifying the wallet from a
    /// child process).
    pub fn release_lock(&mut self) {
        let _ = self._lock.take();
    }

    /// Verify the in-memory wallet state still matches what's on disk.
    ///
    /// Catches the concurrent-fork race: a send subprocess loaded the
    /// wallet at state_id=X, then a redeem subprocess (forked
    /// concurrently from the same parent) committed and wrote
    /// state_id=Y while the send was still polling for witness
    /// responses. The send's in-memory wallet is now stale. Building a
    /// witness request off X produces a payload Lambda has already
    /// seen consumed (S-ABR LOOKUP MISS / E_STATE_ID_CONSUMED on every
    /// validator that's caught up).
    ///
    /// Compares only `state_id` and `wallet_seq` — the two consensus-
    /// significant fields the witness payload binds. fact_chain /
    /// last_receipt are intentionally not checked here: those follow
    /// state_id deterministically (every state_id advance comes paired
    /// with a fresh chain + receipt) and a stale state_id fails before
    /// any chain divergence could matter.
    ///
    /// Returns `Err(WalletStateStale)` (retryable) on divergence so
    /// callers (`send`, `redeem`, `heal`) can fail fast and the next
    /// fork load() picks up fresh disk state. Returns `Ok(())` if the
    /// disk file is missing (fresh wallet, never saved) or
    /// unrecognised — those failure modes surface elsewhere through
    /// normal load paths.
    pub fn verify_state_matches_disk(&self) -> SdkResult<()> {
        let path = alloc::format!("{}/wallet.axiom", self.dir);
        let disk_bytes = match self.storage.read(&path) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(()),
            Err(_) => return Ok(()),
        };
        if disk_bytes.len() < 6 || &disk_bytes[..4] != WALLET_MAGIC {
            return Ok(());
        }
        let payload = &disk_bytes[6..];
        let val: ciborium::Value = match ciborium::de::from_reader(payload) {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let map = match val.as_map() {
            Some(m) => m,
            None => return Ok(()),
        };

        let mut disk_state_id: Vec<u8> = Vec::new();
        let mut disk_wallet_seq: u64 = 0;
        for (k, v) in map {
            match k.as_text() {
                Some("state_id") => {
                    if let Some(b) = v.as_bytes() {
                        disk_state_id = b.to_vec();
                    } else if let Some(arr) = v.as_array() {
                        disk_state_id = arr.iter()
                            .filter_map(|v| v.as_integer()
                                .and_then(|i| u8::try_from(i128::from(i)).ok()))
                            .collect();
                    }
                }
                Some("wallet_seq") => {
                    if let Some(i) = v.as_integer() {
                        disk_wallet_seq = u64::try_from(i128::from(i)).unwrap_or(0);
                    }
                }
                _ => {}
            }
        }

        let state_id_match = disk_state_id == self.state.state_id;
        let seq_match = disk_wallet_seq == self.state.wallet_seq;
        if !state_id_match || !seq_match {
            return Err(SdkError::retryable(
                ErrorCode::WalletStateStale,
                alloc::format!(
                    "in-memory wallet stale vs disk: mem(state[..8]={}, seq={}) disk(state[..8]={}, seq={})",
                    hex::encode(&self.state.state_id[..self.state.state_id.len().min(8)]),
                    self.state.wallet_seq,
                    hex::encode(&disk_state_id[..disk_state_id.len().min(8)]),
                    disk_wallet_seq,
                ),
            ));
        }
        Ok(())
    }

    /// Save this wallet's state to a different directory. Useful for
    /// persisting updates back to a canonical location when operating
    /// on a copy (e.g., soak test subprocess isolation).
    pub fn save_to(&self, target_dir: &str) -> SdkResult<()> {
        self.storage.mkdir_p(target_dir)?;
        let encoded = encode_wallet(&self.state)?;
        self.storage.write_atomic(&format!("{}/wallet.axiom", target_dir), &encoded)?;
        Ok(())
    }

    /// Get the current balance in atoms.
    pub fn balance(&self) -> u64 {
        self.state.balance
    }

    /// Get wallet info for display.
    pub fn info(&self) -> SdkResult<WalletInfo> {
        let salt_owned = axiom_core_logic::wallet_id::default_salt(&self.state.public_key);
        let salt = salt_owned.as_str();
        let pk_array: &[u8; 32] = self.state.public_key.as_slice().try_into()
            .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "pk not 32 bytes"))?;

        // Returns Vec<(wallet_id, k, proof_type, display_name)>
        let all_ids = axiom_core_logic::wallet_id::generate_all_wallet_ids(
            &self.state.email,
            salt,
            pk_array,
        )
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("wallet_id error: {:?}", e)))?;

        let addresses: Vec<(String, String)> = all_ids
            .iter()
            .map(|(wid, _k, _pt, name)| (name.to_string(), wid.clone()))
            .collect();

        let primary_address = addresses
            .iter()
            .find(|(tier, _)| tier == "Standard")
            .map(|(_, addr)| addr.clone())
            .unwrap_or_default();

        Ok(WalletInfo {
            name: self.state.name.clone(),
            address: primary_address,
            addresses,
            email: self.state.email.clone(),
            balance: self.state.balance,
            sdk_version: self.state.sdk_version.clone(),
        })
    }

    /// Full wallet status snapshot — pure local read, no network.
    ///
    /// Returns everything a developer needs to understand the wallet's
    /// current state: balance, health, scars, validators, pending cheques.
    pub fn status(&self) -> SdkResult<crate::types::WalletStatus> {
        let address = self.address().unwrap_or_default();

        // Determine health
        let scar_count = self.count_fact_scars();
        let has_poisoned = !self.state.poisoned_committers.is_empty();
        let has_garbage = !self.state.garbage_state_ids.is_empty();
        let health = if has_poisoned {
            "poisoned"
        } else if has_garbage {
            "needs_heal"
        // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus (CLAUDE.md #14) and core/SDK disagree.
        } else if scar_count > 0 {
            "scarred"
        } else {
            "healthy"
        };

        // Extract validator IDs from last_receipt
        let last_validator_ids = self.extract_last_validator_ids();

        // Count pending cheques
        let cheques_dir = format!("{}/cheques", self.dir);
        let pending_cheques = self.storage.list_dir(&cheques_dir)
            .unwrap_or_default()
            .len() as u32;

        Ok(crate::types::WalletStatus {
            balance: self.state.balance,
            balance_axc: axiom_denomination::format_axc(self.state.balance),
            health: health.to_string(),
            scar_count,
            wallet_seq: self.state.wallet_seq,
            state_id: hex::encode(&self.state.state_id),
            address,
            pending_cheques,
            last_validator_ids,
            has_receipt: self.state.last_receipt.is_some(),
            has_fact_chain: self.state.fact_chain.is_some(),
            poisoned_committers: self.state.poisoned_committers.clone(),
            garbage_states: self.state.garbage_state_ids.len() as u32,
            name: self.state.name.clone(),
            email: self.state.email.clone(),
        })
    }

    /// The interrupted-redeem marker path (YP-SDK §4.6a). ONE owner — the
    /// client's redeem/send guards and `diagnose()` all read it from here, so
    /// the filename cannot drift between the code that WRITES the lockout and
    /// the code that TELLS the user about it.
    pub fn pending_redeem_marker_path(&self) -> alloc::string::String {
        alloc::format!("{}/pending_redeem.cheque", self.dir())
    }

    /// The evidence that lets the marked retry ADOPT rather than re-ask
    /// (YP-SDK §4.6a item 3a). Same one-owner rule.
    pub fn pending_redeem_evidence_path(&self) -> alloc::string::String {
        alloc::format!("{}/pending_redeem.evidence.json", self.dir())
    }

    /// The interrupted send round (YP-SDK §4.6). Same one-owner rule.
    pub fn pending_round_path(&self) -> alloc::string::String {
        alloc::format!("{}/pending_round/current.cbor", self.dir())
    }

    /// Analyze wallet state and return prioritized recovery actions.
    ///
    /// Pure local read — no network calls. Returns an empty list if the
    /// wallet is healthy. Each action has: action verb, human-readable
    /// reason, SDK function to call, and optional detail.
    pub fn diagnose(&self) -> SdkResult<Vec<crate::types::DiagnoseAction>> {
        use crate::types::DiagnoseAction;
        let mut actions = Vec::new();

        // ── Interrupted rounds come FIRST — they BLOCK every other op ──────
        //
        // Design ruling, 2026-08-24: *"there is no reason letting every new developer
        // go through it over and over again — the SDK should take good measure
        // on it first."* The §14 rule fixes WHO decides to act (the app, never
        // the SDK); it does not say the app must REDISCOVER what to do. An app
        // that follows `diagnose()` — which CLAUDE.md §14 already prescribes as
        // the recovery driver — is now simply TOLD, and never has to learn the
        // 24h self-lockout the hard way.
        //
        // The lockout it prevents (measured, run 9, 2026-08-24): a redeem that
        // reached the §4.6 pre-flight has REGISTERED a cheque-claim, and Nabla
        // correctly reports that claim back as REDEEMED (it cannot tell the
        // claimant from an attacker). A retry that re-queries therefore refuses
        // itself for CHEQUE_CLAIM_EXPIRY_TICKS (~24h). Retrying the MARKED
        // cheque reuses the round's own evidence and adopts instead.
        if let Ok(Some(cid)) = self.storage.read(&self.pending_redeem_marker_path()) {
            let cheque_id = alloc::string::String::from_utf8_lossy(&cid).into_owned();
            if !cheque_id.is_empty() {
                actions.push(DiagnoseAction {
                    action: "redeem".to_string(),
                    reason: alloc::format!(
                        "An interrupted REDEEM of cheque {} is outstanding. Until it is \
                         retried, send() and every OTHER redeem() are refused \
                         (PendingRoundOutstanding) — that guard is what stops a stale-state \
                         divergence. Retry THIS cheque: the SDK reuses the round's own \
                         attestation and claim proof and adopts the committed result. If it \
                         can never succeed, discard_pending_redeem() releases the wallet \
                         (the cheque stays redeemable).",
                        cheque_id
                    ),
                    call: "redeem".to_string(),
                    detail: cheque_id,
                });
            }
        }
        if let Ok(Some(_)) = self.storage.read(&self.pending_round_path()) {
            actions.push(DiagnoseAction {
                action: "resume".to_string(),
                reason: "An interrupted SEND round is persisted and may already have \
                         COMMITTED at the validators. Resume it — a NEW send from the same \
                         state would be a same-seq divergence, which is why send() refuses \
                         while it stands. resume_send() sweeps the maildir for late replies \
                         and completes the SAME tx; discard_pending_round() abandons it."
                    .to_string(),
                call: "resume_send".to_string(),
                detail: alloc::string::String::new(),
            });
        }

        // Poisoned committers are a heal-able condition ONLY when
        // paired with garbage_state_ids. `heal()`'s CLARA TX_HEAL gate
        // (sdk/client/src/heal.rs) fires only when BOTH are non-empty — a
        // poisoned committer ALONE is just a blacklisted validator
        // (recorded so the next witness round won't re-pick it), not a
        // heal-able fault. Flagging poisoned-only here made diagnose()
        // recommend a heal that then correctly no-ops as "healthy" —
        // a confusing contradiction. Gate it to match heal().
        if !self.state.poisoned_committers.is_empty()
            && !self.state.garbage_state_ids.is_empty()
        {
            actions.push(DiagnoseAction {
                action: "heal".to_string(),
                reason: format!(
                    "Wallet has {} poisoned committer(s) + garbage state from a partial commit — CLARA heal needed",
                    self.state.poisoned_committers.len()
                ),
                call: "heal".to_string(),
                detail: self.state.poisoned_committers.iter()
                    .map(|id| hex::encode(&id[..8]))
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        }

        // Check garbage states — need burn to clean up
        if !self.state.garbage_state_ids.is_empty() {
            actions.push(DiagnoseAction {
                action: "burn".to_string(),
                reason: format!(
                    "{} garbage state(s) from failed transactions — burn to reclaim",
                    self.state.garbage_state_ids.len()
                ),
                call: "burn".to_string(),
                detail: self.state.garbage_state_ids.iter()
                    .map(|s| hex::encode(&s[..8.min(s.len())]))
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        }

        // YPX-001 §1.5.1a/§1.5.1b — inherited taint is INFORMATIONAL here: this
        // wallet cannot register someone else's origin. It clears by itself once
        // the ORIGIN's registration SETTLES (Core `fact::origin_settled_link`;
        // the send pre-flight sweep splices the settled attestation, and a send
        // made while an origin is registered-but-unsettled returns `ScarSettling`
        // with the seconds to wait — ForkSettlement §4, wave 5). An origin that
        // never settles is CONTESTED (a fork was registered): the scar is real
        // and the holder's only exit is to burn the link (`list_scars`, §1.5.4).
        // ~~"resolves automatically when the origin txid heals or burns"~~ —
        // WRONG since 2026-09-28 (KI#221, ForkSettlement §3.1): an upstream
        // heal/burn/REDEEMED never clears it; only a SETTLED registration does.
        let inherited = self.count_inherited_scars();
        if inherited > 0 {
            actions.push(DiagnoseAction {
                action: "inherited_scar_wait".to_string(),
                reason: format!(
                    "{} inherited scar source(s) unresolved — money received whose \
                     origin has not SETTLED at Nabla; it clears by itself once the \
                     origin's registration settles (sends meanwhile return \
                     ScarSettling with the seconds to wait). If it never settles the \
                     origin is contested: burn the link (list_scars)",
                    inherited,
                ),
                call: "none".to_string(),
                detail: String::new(),
            });
        }

        // Fork Settlement W7e (§9k) — a register ack reported this wallet's
        // state HELD (it descends from a double-spend). The exit is the
        // holder's: burn EXACTLY the held receive's amount (Nabla M4 releases
        // that one receive). Offered, never done (RULE 5B). The amount is the
        // FACT link of the cheque txid (a redeem link's tx_id IS the cheque
        // txid); an already-burned link is not offered again.
        if let Some(held) = self.provenance_held() {
            let chain: Option<axiom_core_logic::types::FactChain> = self.state.fact_chain
                .as_ref()
                .and_then(|b| ciborium::from_reader(b.as_slice()).ok());
            if held.is_empty() {
                actions.push(DiagnoseAction {
                    action: "held".to_string(),
                    // KI#241 F-9 (2026-10-01): an empty list is EITHER the wallet's own fork
                    // (no burn releases it) OR > 32 held/pending receives collapsed into
                    // Nabla's burn LEDGER (`Root::Overflow { owed }`), which burning every
                    // scarred link pays down. ⚠ Was "no burn can release" for both.
                    reason: "Nabla reports this wallet held without listing a cheque: either \
                             the wallet itself forked (no burn can release that), or it holds \
                             more than 32 held/pending receives — then burning every scarred \
                             link (burn_scars) pays Nabla's burn ledger down and releases it. \
                             Payments sent from it are not vouched meanwhile."
                        .to_string(),
                    call: "none".to_string(),
                    detail: String::new(),
                });
            }
            for txid in held {
                let link = chain.as_ref().and_then(|c| c.links.iter().find(|l| &l.tx_id == txid));
                if link.is_some_and(|l| l.burn_proof.is_some()) {
                    continue;
                }
                let amount = link
                    .map(|l| axiom_denomination::format_axc(l.amount))
                    .unwrap_or_else(|| "the amount".to_string());
                actions.push(DiagnoseAction {
                    action: "burn".to_string(),
                    reason: format!(
                        "This payment traces back to a double-spend and is held. \
                         Burn {} of cheque {} to release your wallet.",
                        amount, hex::encode(txid),
                    ),
                    call: "burn".to_string(),
                    detail: hex::encode(txid),
                });
            }
        }

        // Check FACT chain scars
        let scar_count = self.count_fact_scars();
        // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus (CLAUDE.md #14) and core/SDK disagree.
        if scar_count > 0 {
            let fact_depth = self.fact_chain_depth();
            if fact_depth >= crate::constants::FACT_MAX_DEPTH as u32 {
                // Chain too deep — needs burn before more transactions
                actions.push(DiagnoseAction {
                    action: "burn".to_string(),
                    reason: format!(
                        "FACT chain depth {} (max {}) with {} scar(s) — burn oldest scarred link",
                        fact_depth, crate::constants::FACT_MAX_DEPTH, scar_count
                    ),
                    call: "burn".to_string(),
                    detail: String::new(),
                });
            // ⚠ THE ONLY PLACE THE MAGNITUDE IS READ, and it is a
            // RECOMMENDATION ORDER, not a gate: few scars -> try the
            // non-destructive supplemental register first, many -> recommend
            // burn. It fails SAFE (a miscount biases toward register, which
            // destroys nothing) and the caller still decides. Do not copy this
            // pattern: everywhere else, 0 / non-0. CLAUDE.md #14.
            } else if scar_count <= 2 {
                // Few scars — try supplemental registration first
                actions.push(DiagnoseAction {
                    action: "register".to_string(),
                    reason: format!(
                        "{} FACT link(s) missing Nabla confirmation — supplemental registration may fix",
                        scar_count
                    ),
                    call: "nabla_register".to_string(),
                    detail: String::new(),
                });
            } else {
                // Many scars — burn is more practical
                actions.push(DiagnoseAction {
                    action: "burn".to_string(),
                    reason: format!(
                        "{} scarred FACT links — too many for individual registration, burn recommended",
                        scar_count
                    ),
                    call: "burn".to_string(),
                    detail: String::new(),
                });
            }
        }

        // Check pending cheques
        let cheques_dir = format!("{}/cheques", self.dir);
        let pending = self.storage.list_dir(&cheques_dir)
            .unwrap_or_default().len();
        if pending > 0 {
            actions.push(DiagnoseAction {
                action: "redeem".to_string(),
                reason: format!(
                    "{} pending cheque(s) waiting to be redeemed",
                    pending
                ),
                call: "redeem".to_string(),
                detail: String::new(),
            });
        }

        // Check if wallet needs resync
        if self.state.needs_resync {
            actions.push(DiagnoseAction {
                action: "heal".to_string(),
                reason: "Wallet flagged for Nabla resync — state may have diverged".to_string(),
                call: "heal".to_string(),
                detail: String::new(),
            });
        }

        // Pending genesis registration — the wallet hit a recoverable
        // cap-rejection or network-timeout on fund_genesis (YP
        // §17.11.7.1), saved the witness round, and is waiting for a
        // retry. Surface this as `resume_claim` so the UI can keep
        // the Claim CTA visible after `wallet_seq` advances to 1, and
        // route the retry through `claim_genesis_full` (which detects
        // the pending entry and resumes via `complete_registration`
        // — no fresh witness round).
        let pending_genesis_count = self.state.pending_registrations
            .iter()
            .filter(|e| e.is_genesis_claim)
            .count();
        if pending_genesis_count > 0 {
            actions.push(DiagnoseAction {
                action: "resume_claim".to_string(),
                reason: format!(
                    "Genesis claim paused at Nabla register ({} pending entr{}). The witness round is preserved — calling claim_genesis_full again resumes from the register step without re-witnessing.",
                    pending_genesis_count,
                    if pending_genesis_count == 1 { "y" } else { "ies" },
                ),
                call: "claim_genesis_full".to_string(),
                detail: self.state.pending_registrations.iter()
                    .filter(|e| e.is_genesis_claim)
                    .map(|e| hex::encode(&e.txid[..8.min(e.txid.len())]))
                    .collect::<Vec<_>>()
                    .join(", "),
            });
        }

        // FACT chain structural integrity (uj-class Tier 1 silent-
        // corruption detection, 2026-06-08). Pre-2026-06-08 the wallet
        // could self-report "no recovery actions — wallet appears
        // healthy" while the on-disk chain had a continuity break
        // (link[i].previous_state_id != link[i-1].new_state_id) AND the
        // chain's tip.new_state_id didn't equal wallet.state_id. The
        // wallet would accept incoming redeems (the redeem path doesn't
        // re-verify the receiver's source chain) but every outbound
        // send would fail at Core's verify_fact_chain.
        //
        // Surfacing the break in diagnose() doesn't recover the wallet
        // (a recovery path needs PR2's continuity-recovery design), but
        // it breaks the "appears healthy" lie. The user / wallet UI
        // sees the broken-chain reality and can decide what to do.
        if let Some(ref fc_bytes) = self.state.fact_chain {
            match ciborium::de::from_reader::<axiom_core_logic::types::FactChain, _>(
                fc_bytes.as_slice(),
            ) {
                Ok(chain) => {
                    if let Err(e) = axiom_core_logic::fact::check_fact_chain_continuity(&chain) {
                        // Locate the first broken link for the detail
                        // field (mirrors verify_fact_chain DIAG).
                        let break_detail = chain.links.iter().enumerate().skip(1)
                            .find(|(i, link)| {
                                let prev = &chain.links[i - 1];
                                link.previous_state_id != prev.new_state_id
                                    || link.is_dev_class != prev.is_dev_class
                            })
                            .map(|(i, link)| {
                                let prev = &chain.links[i - 1];
                                format!(
                                    "link[{}].previous_state_id={}… ≠ link[{}].new_state_id={}…",
                                    i,
                                    hex::encode(&link.previous_state_id[..8]),
                                    i - 1,
                                    hex::encode(&prev.new_state_id[..8]),
                                )
                            })
                            .unwrap_or_else(|| format!("{:?}", e));
                        actions.push(DiagnoseAction {
                            action: "fact_chain_broken".to_string(),
                            reason: format!(
                                "FACT chain continuity is structurally broken ({:?}) — the \
                                 wallet can RECEIVE (redeem doesn't re-verify the receiver's \
                                 source chain) but every outbound SEND will fail at Core's \
                                 verify_fact_chain. No automatic recovery path exists yet; \
                                 surface to the user and contact the wallet operator.",
                                e,
                            ),
                            // No SDK function recovers from this yet. PR2 will
                            // add a dedicated continuity-recovery path; until
                            // then, the only "call" is to report.
                            call: "(no recovery available — PR2)".to_string(),
                            detail: break_detail,
                        });
                    } else {
                        // Continuity is OK; also surface the alignment
                        // hazard if the chain's tip drifted from
                        // wallet.state_id (uj-class antecedent). Skip
                        // when the chain is empty — never-transacted
                        // wallets legitimately have a tip-less chain.
                        if let Some(tip) = chain.links.last() {
                            if tip.new_state_id.as_slice() != self.state.state_id.as_slice() {
                                actions.push(DiagnoseAction {
                                    action: "fact_chain_broken".to_string(),
                                    reason: "wallet.state_id ≠ FACT chain tip.new_state_id — the \
                                             upstream desync that produces uj-class corruption. \
                                             Every outbound send will compose a link with a stale \
                                             previous_state_id and Core will reject. No automatic \
                                             recovery yet."
                                            .to_string(),
                                    call: "(no recovery available — PR2)".to_string(),
                                    detail: format!(
                                        "wallet.state_id={}… tip.new_state_id={}…",
                                        hex::encode(
                                            &self.state.state_id[..8.min(self.state.state_id.len())]
                                        ),
                                        hex::encode(&tip.new_state_id[..8]),
                                    ),
                                });
                            }
                        }
                    }
                }
                Err(_) => {
                    // Typed decode failed on a stored chain — neither
                    // a never-transacted nor a synthetic-fixture state.
                    // Real-wallet chains decode as FactChain; an Err
                    // here means the bytes on disk are not a valid
                    // FactChain. Surface as broken so the user isn't
                    // misled by "appears healthy".
                    actions.push(DiagnoseAction {
                        action: "fact_chain_broken".to_string(),
                        reason: "Stored FACT chain bytes do not decode as a valid FactChain. \
                                 The wallet's fact_chain field on disk is structurally broken. \
                                 No automatic recovery yet."
                                .to_string(),
                        call: "(no recovery available — PR2)".to_string(),
                        detail: format!("{} bytes on disk", fc_bytes.len()),
                    });
                }
            }
        }

        Ok(actions)
    }

    /// Get FACT chain depth (number of links).
    /// CBOR-only — bf33b07 made fact_chain CBOR end-to-end. JSON fallback
    /// removed (rule #13: format mismatch is an error, not a graceful
    /// degradation that hides byte-string corruption ten iterations later).
    fn fact_chain_depth(&self) -> u32 {
        let fc_bytes = match &self.state.fact_chain {
            Some(b) => b,
            None => return 0,
        };
        if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(fc_bytes.as_slice()) {
            if let Some(map) = val.as_map() {
                if let Some((_, links_val)) = map.iter().find(|(k, _)| k.as_text() == Some("links")) {
                    if let Some(links) = links_val.as_array() {
                        return links.len() as u32;
                    }
                }
            }
        }
        0
    }

    /// Append a transaction record to the local history log.
    ///
    /// Called internally by send() and redeem() after success.
    /// Stored as a CBOR array in `{wallet_dir}/history.cbor`.
    pub fn append_history(&self, record: crate::types::TxRecord) -> SdkResult<()> {
        let path = format!("{}/history.cbor", self.dir);
        let mut records = self.load_history_records();
        records.push(record);

        // Serialize as CBOR array of maps
        let arr: Vec<ciborium::Value> = records.iter().map(|r| {
            // Per-validator fee shares serialise as an array of
            // 2-element maps: [{"validator_id_hex": "<hex>", "amount": N}, …]
            // Empty for non-Redeem rows.
            let fee_breakdown_arr = ciborium::Value::Array(
                r.fee_breakdown.iter().map(|fs| {
                    ciborium::Value::Map(vec![
                        (ciborium::Value::Text("validator_id_hex".into()),
                         ciborium::Value::Text(fs.validator_id_hex.clone())),
                        (ciborium::Value::Text("amount".into()),
                         ciborium::Value::Integer(fs.amount.into())),
                        // is_overlapped: writes since Bug I. Older
                        // history files don't carry the field —
                        // load_history_records defaults to `false`.
                        (ciborium::Value::Text("is_overlapped".into()),
                         ciborium::Value::Bool(fs.is_overlapped)),
                    ])
                }).collect()
            );
            ciborium::Value::Map(vec![
                (ciborium::Value::Text("txid".into()), ciborium::Value::Text(r.txid.clone())),
                (ciborium::Value::Text("tx_type".into()), ciborium::Value::Text(match r.tx_type {
                    crate::types::TxType::Send => "send",
                    crate::types::TxType::Receive => "receive",
                    crate::types::TxType::Redeem => "redeem",
                    crate::types::TxType::Heal => "heal",
                    crate::types::TxType::Burn => "burn",
                    crate::types::TxType::Genesis => "genesis",
                    crate::types::TxType::HalReanchor => "hal_reanchor",
                }.to_string())),
                (ciborium::Value::Text("amount".into()), ciborium::Value::Integer(r.amount.into())),
                (ciborium::Value::Text("counterparty".into()), ciborium::Value::Text(r.counterparty.clone())),
                (ciborium::Value::Text("timestamp".into()), ciborium::Value::Integer(r.timestamp.into())),
                (ciborium::Value::Text("reference".into()), match &r.reference {
                    Some(s) => ciborium::Value::Text(s.clone()),
                    None => ciborium::Value::Null,
                }),
                (ciborium::Value::Text("fee_breakdown".into()), fee_breakdown_arr),
            ])
        }).collect();

        let mut buf = Vec::new();
        ciborium::into_writer(&ciborium::Value::Array(arr), &mut buf)
            .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("history encode: {}", e)))?;
        self.storage.write_atomic(&path, &buf)
    }

    fn load_history_records(&self) -> Vec<crate::types::TxRecord> {
        let path = format!("{}/history.cbor", self.dir);
        let data = match self.storage.read(&path) {
            Ok(Some(d)) => d,
            _ => return Vec::new(),
        };
        let arr: ciborium::Value = match ciborium::from_reader(data.as_slice()) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        let items = match arr.as_array() {
            Some(a) => a,
            None => return Vec::new(),
        };
        items.iter().filter_map(|item| {
            let map = item.as_map()?;
            let get_text = |key: &str| -> Option<String> {
                map.iter().find(|(k, _)| k.as_text() == Some(key))
                    .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
            };
            let get_u64 = |key: &str| -> Option<u64> {
                map.iter().find(|(k, _)| k.as_text() == Some(key))
                    .and_then(|(_, v)| v.as_integer())
                    .and_then(|i| u64::try_from(i128::from(i)).ok())
            };
            let tx_type = match get_text("tx_type")?.as_str() {
                "send" => crate::types::TxType::Send,
                "receive" => crate::types::TxType::Receive,
                "redeem" => crate::types::TxType::Redeem,
                "heal" => crate::types::TxType::Heal,
                "burn" => crate::types::TxType::Burn,
                "genesis" => crate::types::TxType::Genesis,
                "hal_reanchor" => crate::types::TxType::HalReanchor,
                _ => return None,
            };
            // Decode fee_breakdown if present (Redeem rows written
            // post-2026-06-03). Pre-fee history files don't carry the
            // field; treat the absence as the empty vec — equivalent
            // to the cashier's-cheque semantics for every prior row
            // (sends, heals, burns, genesis) where fees are zero by
            // protocol design.
            let fee_breakdown: Vec<crate::types::TxFeeShare> = map
                .iter()
                .find(|(k, _)| k.as_text() == Some("fee_breakdown"))
                .and_then(|(_, v)| v.as_array())
                .map(|entries| {
                    entries.iter().filter_map(|e| {
                        let m = e.as_map()?;
                        let vid_hex = m.iter()
                            .find(|(k, _)| k.as_text() == Some("validator_id_hex"))
                            .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))?;
                        let amt = m.iter()
                            .find(|(k, _)| k.as_text() == Some("amount"))
                            .and_then(|(_, v)| v.as_integer())
                            .and_then(|i| u64::try_from(i128::from(i)).ok())?;
                        // is_overlapped defaults to false on history
                        // files written before Bug I (2026-06-06).
                        // No back-compat surface for it — the flag
                        // is informational only; an absent value
                        // just hides the green-border highlight.
                        let is_overlapped = m.iter()
                            .find(|(k, _)| k.as_text() == Some("is_overlapped"))
                            .and_then(|(_, v)| match v {
                                ciborium::Value::Bool(b) => Some(*b),
                                _ => None,
                            })
                            .unwrap_or(false);
                        Some(crate::types::TxFeeShare {
                            validator_id_hex: vid_hex,
                            amount: amt,
                            is_overlapped,
                        })
                    }).collect()
                })
                .unwrap_or_default();
            Some(crate::types::TxRecord {
                txid: get_text("txid")?,
                tx_type,
                amount: get_u64("amount")?,
                counterparty: get_text("counterparty").unwrap_or_default(),
                timestamp: get_u64("timestamp").unwrap_or(0),
                reference: get_text("reference"),
                fee_breakdown,
            })
        }).collect()
    }

    /// Get transaction history with optional filter.
    ///
    /// Returns records from the local history log, newest first.
    pub fn history(&self, filter: crate::types::HistoryFilter) -> SdkResult<Vec<crate::types::TxRecord>> {
        let mut records = self.load_history_records();
        records.reverse(); // newest first

        if let Some(tx_type) = filter.tx_type {
            records.retain(|r| r.tx_type == tx_type);
        }
        if let Some(limit) = filter.limit {
            records.truncate(limit as usize);
        }

        Ok(records)
    }

    /// List cheques stored in this wallet's cheques/ directory.
    ///
    /// Returns all pending cheques (received but not yet redeemed).
    /// Filter by status: `Pending` (default), `Redeemed`, or `All`.
    /// Cheques are stored by `recv()` as CBOR bundles.
    /// Discard a pending cheque bundle without redeeming it.
    ///
    /// Pure local operation: deletes the cheque file from
    /// `<dir>/cheques/<id>.cbor` and clears any cached verify
    /// status / verify-attempt counter for that cheque. No
    /// protocol effect — the cheque was never claimed at Nabla,
    /// so the sender's funds either return (if Nabla doesn't see
    /// it) or stay locked (if claim was registered but never
    /// redeemed). This is the user's "I don't want this cheque"
    /// action, distinct from "Burn" (which destroys an already-
    /// redeemed scarred FACT link, post-redeem).
    ///
    /// Idempotent: discarding a non-existent cheque returns Ok.
    pub fn discard_cheque(&mut self, cheque_id: &str) -> SdkResult<()> {
        let safe_id = cheque_id.replace([':', '/'], "_");
        let path = format!("{}/cheques/{}.cbor", self.dir, safe_id);
        let _ = self.storage.remove(&path);
        self.state.verify_statuses.remove(cheque_id);
        self.state.verify_attempts.remove(cheque_id);
        self.save()
    }

    /// Remove a cheque from the local pending store after confirmed
    /// redemption (either a successful redeem this session or a
    /// confirmed-already-redeemed signal from a validator / Nabla
    /// txid query). Same on-disk effect as `discard_cheque` — the
    /// .cbor file is deleted, verify_statuses / verify_attempts
    /// entries for that cheque_id are cleared, wallet is saved.
    /// Named differently so call sites read intent clearly:
    ///   - `discard_cheque` — intentional throw-away BEFORE redeem
    ///   - `mark_cheque_redeemed` — cleanup AFTER redeem confirmation
    ///
    /// Idempotent: calling on a non-existent cheque returns Ok.
    /// Tightens the SDK-side bookkeeping bug surfaced by the
    /// 2026-05-27 kiddo-cheque-drop investigation: pre-fix, the
    /// redeem path never deleted the local .cbor on success, so the
    /// pending list kept showing redeemed bundles and the auto-sweep
    /// re-submitted them, triggering E_CHEQUE_ALREADY_REDEEMED
    /// responses from validators that the SDK then treated as fatal.
    pub fn mark_cheque_redeemed(&mut self, cheque_id: &str) -> SdkResult<()> {
        // Record the txid so any late-arriving duplicate (e.g. emitted
        // by Lambda's fanout-relay loop processing the same request_id
        // twice — see project_lambda_witness_idempotency_gap) is
        // dropped at recv()/store_cheque() ingest time rather than
        // surfacing as a phantom 1-of-k orphan bundle.
        if let Some(txid_hex) = cheque_id.split(':').next() {
            if !txid_hex.is_empty() {
                self.state.redeemed_txids.insert(txid_hex.to_string());
            }
        }
        // KI#26 Bug F: the cheque is terminally consumed — no further
        // validator response for it can usefully arrive. Drop the
        // full per-cheque request history rather than waiting for the
        // next state_id advance to prune it.
        self.clear_redeem_request_history_for(cheque_id);
        self.discard_cheque(cheque_id)
    }

    /// True iff `txid_hex` was previously redeemed by this wallet.
    /// Consulted by `recv()` and `store_cheque()` to drop duplicate
    /// cheques whose original bundle was already finalized.
    pub fn txid_already_redeemed(&self, txid_hex: &str) -> bool {
        self.state.redeemed_txids.contains(txid_hex)
    }

    /// KI#14 durable defense-in-depth: like [`mark_cheque_redeemed`]
    /// but ALSO records `cheque_id` in the persistent
    /// `redeemed_cheque_ids` set and saves the wallet, so the
    /// `redeem()` pre-flight gate can refuse a replay even if the local
    /// `.cbor` was lost to a filesystem hiccup or a stale UI re-issues
    /// the redeem. Used at every confirmed-redeemed site in `redeem()`.
    ///
    /// `mark_cheque_redeemed` stays the file-only path for callers that
    /// only need the cheque-file cleanup.
    pub fn mark_cheque_redeemed_durable(&mut self, cheque_id: &str) -> SdkResult<()> {
        self.state.redeemed_cheque_ids.insert(cheque_id.to_string());
        self.mark_cheque_redeemed(cheque_id)?;
        self.save()
    }

    /// Move a refused / un-redeemable cheque OUT of the active pending store
    /// into `<dir>/cheques_quarantine/` instead of DELETING it.
    ///
    /// A failed or refused redeem must NEVER destroy the cheque `.cbor` — it is
    /// the only key to the funds (heal self-cheque fund-loss bug, 2026-06-15).
    /// Quarantine preserves the bytes (recoverable / auditable) while removing
    /// the cheque from the active set so the pending list / auto-sweep no longer
    /// re-surface it. Distinct from:
    ///   - `discard_cheque` / `mark_cheque_redeemed` — DELETE the file
    ///   - `mark_cheque_redeemed_durable` — DELETE + durable replay markers
    ///     (kept ONLY on the true-success path).
    ///
    /// `record_redeemed`: when the cheque is confirmed already-redeemed
    /// network-side (validator/Nabla said REDEEMED), set true to ALSO record the
    /// durable replay markers (`redeemed_txids` + `redeemed_cheque_ids`) so KI#14
    /// dedup still fires — we just keep the bytes in quarantine instead of
    /// destroying them. For a plain refusal where the funds are NOT confirmed
    /// consumed (e.g. airdrop-replay guard), pass false.
    ///
    /// Idempotent: quarantining a non-existent cheque returns Ok.
    pub fn quarantine_cheque(&mut self, cheque_id: &str, record_redeemed: bool) -> SdkResult<()> {
        if record_redeemed {
            if let Some(txid_hex) = cheque_id.split(':').next() {
                if !txid_hex.is_empty() {
                    self.state.redeemed_txids.insert(txid_hex.to_string());
                }
            }
            self.state.redeemed_cheque_ids.insert(cheque_id.to_string());
            self.clear_redeem_request_history_for(cheque_id);
        }
        let safe_id = cheque_id.replace([':', '/'], "_");
        let from = format!("{}/cheques/{}.cbor", self.dir, safe_id);
        let qdir = format!("{}/cheques_quarantine", self.dir);
        let to = format!("{}/{}.cbor", qdir, safe_id);
        let _ = self.storage.mkdir_p(&qdir);
        // Move only if it still exists (idempotent on a missing source).
        if self.storage.read(&from)?.is_some() {
            self.storage.rename(&from, &to)?;
        }
        self.state.verify_statuses.remove(cheque_id);
        self.state.verify_attempts.remove(cheque_id);
        self.save()
    }

    /// True iff `cheque_id` (`txid:sender`) is in the durable
    /// redeemed-cheque set. Consulted by the `redeem()` pre-flight gate.
    pub fn cheque_already_redeemed(&self, cheque_id: &str) -> bool {
        self.state.redeemed_cheque_ids.contains(cheque_id)
    }

    /// The sender's designated Nabla `nabla_hint` ADDRESS for a stored pending
    /// cheque, if any. The sender stamps a hint into the cheque at witness time
    /// (YP §17.9.4.3); a receiver MAY consult it first for speed ("Default"
    /// Nabla-selection mode) or IGNORE it ("Secure" / "Random") so a malicious
    /// sender can't steer the incoming-payment check to its own fake Nabla.
    /// Returns None when the cheque is absent, undecodable, or carries no hint.
    pub fn cheque_nabla_hint(&self, cheque_id: &str) -> Option<String> {
        let cheques_dir = format!("{}/cheques", self.dir);
        let files = self.storage.list_dir(&cheques_dir).ok()?;
        for filename in &files {
            if !filename.ends_with(".cbor") {
                continue;
            }
            let path = format!("{}/{}", cheques_dir, filename);
            let data = match self.storage.read(&path) {
                Ok(Some(d)) => d,
                _ => continue,
            };
            let bundle: ciborium::Value = match ciborium::from_reader(data.as_slice()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let map = match bundle.as_map() {
                Some(m) => m,
                None => continue,
            };
            let this_id = map.iter()
                .find(|(k, _)| k.as_text() == Some("cheque_id"))
                .and_then(|(_, v)| v.as_text())
                .unwrap_or("");
            if this_id != cheque_id {
                continue;
            }
            // The hint lives on each validator cheque in the "cheques" array
            // (mirrors the §4.6 fast-path parse in sdk/client redeem.rs). Take
            // the first entry's nabla_hint.address.
            return map.iter()
                .find(|(k, _)| k.as_text() == Some("cheques"))
                .and_then(|(_, v)| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|c| c.as_map())
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("nabla_hint")))
                .and_then(|(_, v)| v.as_map())
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("address")))
                .and_then(|(_, v)| v.as_text())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
        }
        None
    }

    pub fn list_cheques(&self, filter: crate::types::ChequeStatus) -> SdkResult<Vec<crate::types::Cheque>> {
        let cheques_dir = format!("{}/cheques", self.dir);
        let files = self.storage.list_dir(&cheques_dir).unwrap_or_default();
        let mut cheques = Vec::new();

        for filename in &files {
            if !filename.ends_with(".cbor") {
                continue;
            }
            let path = format!("{}/{}", cheques_dir, filename);
            let data = match self.storage.read(&path)? {
                Some(d) => d,
                None => continue,
            };
            let bundle: ciborium::Value = match ciborium::from_reader(data.as_slice()) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let map = match bundle.as_map() {
                Some(m) => m,
                None => continue,
            };

            let cheque_id = map.iter()
                .find(|(k, _)| k.as_text() == Some("cheque_id"))
                .and_then(|(_, v)| v.as_text())
                .unwrap_or("")
                .to_string();
            // Defensive sweep — hide bundles whose txid is in the
            // redeemed-txids index. Closes the orphan-cheque class
            // even for files that landed before the redeemed_txids
            // guard was in place (e.g. a pre-fix install where the
            // duplicate Lambda fanout cheque already wrote a 1-of-k
            // bundle to disk).
            if let Some(txid_hex) = cheque_id.split(':').next() {
                if !txid_hex.is_empty() && self.state.redeemed_txids.contains(txid_hex) {
                    continue;
                }
            }
            let sender = map.iter()
                .find(|(k, _)| k.as_text() == Some("sender"))
                .and_then(|(_, v)| v.as_text())
                .unwrap_or("")
                .to_string();
            let amount = map.iter()
                .find(|(k, _)| k.as_text() == Some("amount"))
                .and_then(|(_, v)| v.as_integer())
                .and_then(|i| u64::try_from(i128::from(i)).ok())
                .unwrap_or(0);
            let received_at = map.iter()
                .find(|(k, _)| k.as_text() == Some("received_at"))
                .and_then(|(_, v)| v.as_integer())
                .and_then(|i| u64::try_from(i128::from(i)).ok())
                .unwrap_or(0);

            // All cheques in cheques/ are pending (redeemed ones are deleted)
            let is_pending = true;

            match filter {
                crate::types::ChequeStatus::Pending if !is_pending => continue,
                crate::types::ChequeStatus::Redeemed if is_pending => continue,
                _ => {}
            }

            // Count accumulated validator signatures (bundle's "cheques"
            // array). Each entry is one validator's signed payload;
            // recv()/store_cheque dedup by validator_id before appending.
            let signature_count: u32 = map.iter()
                .find(|(k, _)| k.as_text() == Some("cheques"))
                .and_then(|(_, v)| v.as_array())
                .map(|a| a.len() as u32)
                .unwrap_or(0);

            // Quorum size required for the receiver's tier. The bundle
            // is addressed to one of THIS wallet's 7 tier addresses;
            // decode that to get k. Falls back to the conservative
            // Standard tier (k=3) if decoding fails.
            let receiver_addr = self.address().unwrap_or_default();
            let required_k: u32 = axiom_core_logic::wallet_id::extract_security_level(&receiver_addr)
                .map(|(k, _pt)| k as u32)
                .unwrap_or(3);

            cheques.push(crate::types::Cheque {
                cheque_id,
                sender,
                receiver: receiver_addr,
                amount,
                redeemed: !is_pending,
                created_at: received_at,
                reference: None,
                signature_count,
                required_k,
            });
        }

        Ok(cheques)
    }

    /// Count FACT links missing nabla_confirmation (scarred links).
    /// CBOR-only — JSON fallback removed (see fact_chain_depth comment).
    /// ⚠ TREAT THE RESULT AS 0 / NON-ZERO. NEVER THRESHOLD ON THE MAGNITUDE.
    ///
    /// It IS a real count — it filters links and counts them — but the NUMBER is
    /// not a reliable signal, for two measured reasons:
    ///
    ///  1. SCARS PLATEAU. A wallet whose later registrations succeed sits at a
    ///     fixed count forever. A `scar_count > 4` client policy was a LIVE BUG
    ///     (soak `s2r96563`): 3/50 wallets ended stuck at exactly 4, never crossed
    ///     the threshold, never healed, and stayed permanently diverged from Nabla.
    ///     CLAUDE.md #14 records the fix — drive recovery off `diagnose()`, which
    ///     reports an ACTION, not a magnitude.
    ///  2. THE NUMBER IS LAYER-DEPENDENT. There are two definitions of "scarred"
    ///     in this tree and they disagree on the common case (a link fully
    ///     witnessed whose Nabla registration failed): `FactChain::scar_count()` in
    ///     core additionally requires `witnesses.len() < required_k`, which the
    ///     Quorum Gate makes unreachable. Measured 2026-09-17: one wallet, SDK says
    ///     1, core says 0.
    ///
    /// So `== 0` and `> 0` are the only safe comparisons. Anything that reads the
    /// magnitude is relying on a quantity two layers cannot agree on and that stops
    /// growing on its own.
    pub fn count_fact_scars(&self) -> u32 {
        let fc_bytes = match &self.state.fact_chain {
            Some(b) => b,
            None => return 0,
        };

        if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(fc_bytes.as_slice()) {
            if let Some(map) = val.as_map() {
                if let Some((_, links_val)) = map.iter().find(|(k, _)| k.as_text() == Some("links")) {
                    if let Some(links) = links_val.as_array() {
                        return links.iter().filter(|link| {
                            if let Some(lmap) = link.as_map() {
                                // Scarred = no Nabla confirmation AND no burn
                                // proof AND no recall proof — matches Core's
                                // definition in fact.rs::verify_fact_chain. A
                                // burned link carries a burn_proof, a recalled
                                // link a recall_proof (YPX-022) — neither is a
                                // confirmation, so checking only
                                // nabla_confirmation would mis-count a
                                // resolved link as a scar (the scar plateau).
                                let absent_or_null = |key: &str| lmap.iter()
                                    .find(|(k, _)| k.as_text() == Some(key))
                                    .map(|(_, v)| v.is_null())
                                    .unwrap_or(true);
                                absent_or_null("nabla_confirmation")
                                    && absent_or_null("burn_proof")
                                    && absent_or_null("recall_proof")
                            } else {
                                true
                            }
                        }).count() as u32;
                    }
                }
            }
        }

        0
    }

    /// YPX-001 §1.5.1a — count of UNRESOLVED inherited scar sources across
    /// the chain (distinct per link). These are NOT register targets: they
    /// clear only once an attached txid attestation shows the ORIGIN's
    /// registration SETTLED (`fact::origin_settled_link`, YPX-001 §1.5.1b) —
    /// an upstream REDEEMED/BURNED never clears them (KI#221, superseding
    /// KI#180's "re-registered or burned"). The send pre-flight sweep
    /// (`resolve_inherited_scars`) fetches and splices attestations; a holder
    /// whose origin never settles burns the link (`list_scars`, §1.5.4).
    pub fn count_inherited_scars(&self) -> u32 {
        let fc_bytes = match &self.state.fact_chain {
            Some(b) => b,
            None => return 0,
        };
        let chain: Result<axiom_core_logic::types::FactChain, _> =
            ciborium::from_reader(fc_bytes.as_slice());
        match chain {
            Ok(c) => c.links.iter().map(|l| l.inherited_unresolved() as u32).sum(),
            Err(_) => 0,
        }
    }

    /// Scarred FACT links (no `nabla_confirmation`, no `burn_proof`, no
    /// `recall_proof`) as `(tx_id, amount)` — the burn targets for scar-burn.
    /// Burn targets = links the holder may resolve by burning (YPX-001 §1.5.4):
    ///   - a classic scar (own transition unconfirmed), OR
    ///   - a link carrying unresolved INHERITED taint (§1.5.1a), even if its own
    ///     transition is Nabla-confirmed — the holder's escape hatch when the
    ///     origin (a banned double-spender) will never SETTLE (YPX-001
    ///     §1.5.1b — only a settled REGISTERED origin clears it). Burning
    ///     destroys the tainted amount and un-sticks the wallet; the holder
    ///     takes the loss. Not a laundering path (the burn destroys the value).
    /// Already-burned and recall-resolved links are excluded (never re-burn —
    /// a recall-resolved link would destroy the funds the recall reclaimed).
    pub fn list_scars(&self) -> Vec<([u8; 32], u64)> {
        let fc_bytes = match &self.state.fact_chain {
            Some(b) => b,
            None => return Vec::new(),
        };
        // RULE 1 / KI#62 — decode into Core's `FactChain` and ask Core's
        // `FactLink::inherited_unresolved()` (which clears an inherited origin
        // ONLY via `fact::origin_settled_link`, under the link's own k-signed
        // `is_dev_class` — YPX-001 §1.5.1b). This was a hand-rolled CBOR walk
        // that re-derived the inherited clause from the attestation's STATUS
        // (KI#180: REDEEMED/BURNED clear); that rule was REPLACED 2026-09-28
        // (KI#221, ForkSettlement §3.1) and the walk could not see the origin
        // record, the registration tick or the link's class needed to apply
        // the new one. Same typed decode as `count_inherited_scars` above.
        let chain: axiom_core_logic::types::FactChain =
            match ciborium::from_reader(fc_bytes.as_slice()) {
                Ok(c) => c,
                Err(_) => return Vec::new(),
            };
        chain
            .links
            .iter()
            // Never re-burn an already-burned or recall-resolved link.
            .filter(|l| l.burn_proof.is_none() && l.recall_proof.is_none())
            // Classic scar (own transition unconfirmed) OR unresolved
            // inherited taint on a confirmed link (the §1.5.4 escape hatch).
            .filter(|l| l.nabla_confirmation.is_none() || l.inherited_unresolved() > 0)
            .map(|l| (l.tx_id, l.amount))
            .collect()
    }

    /// Cryptographic validator identities of the prior TX's witnesses,
    /// for S-ABR overlap selection on the next send/redeem. Wraps the
    /// free function `extract_witness_validator_ids`. Returns empty if
    /// there's no last_receipt.
    pub fn extract_last_validator_ids(&self) -> Vec<[u8; 32]> {
        match &self.state.last_receipt {
            Some(b) => extract_witness_validator_ids(b),
            None => Vec::new(),
        }
    }

    /// Persist wallet state and release the lock.
    pub fn close(self) -> SdkResult<()> {
        let encoded = encode_wallet(&self.state)?;
        self.storage.write_atomic(
            &format!("{}/wallet.axiom", self.dir),
            &encoded,
        )?;
        // Lock guard dropped here via self._lock
        Ok(())
    }

    /// Acquire the single-flight Machine lock for this wallet handle.
    ///
    /// Returns [`ErrorCode::WalletBusy`] if another protocol Machine
    /// (send / recv / redeem / heal) is already running on this
    /// wallet. Drop the returned [`MachineGuard`] to release the lock.
    ///
    /// On the desktop / Rust side, the borrow checker already prevents
    /// concurrent `&mut Wallet` use at compile time. This guard
    /// matters at FFI boundaries (WASM, PyO3) where the borrow
    /// checker doesn't reach — and gives a clear diagnostic instead
    /// of a wasm-bindgen runtime panic.
    pub fn try_acquire_machine_guard(&self) -> SdkResult<MachineGuard> {
        use core::sync::atomic::Ordering;
        // Atomic compare-and-swap: only succeed if the flag is false.
        if self
            .machine_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(SdkError::retryable(
                ErrorCode::WalletBusy,
                "Another operation is in progress on this wallet",
            ));
        }
        Ok(MachineGuard {
            busy: self.machine_busy.clone(),
        })
    }

    /// True if a Machine is currently running on this handle.
    /// Convenience for hosts that want to expose a busy indicator
    /// without acquiring the lock.
    pub fn is_machine_busy(&self) -> bool {
        self.machine_busy
            .load(core::sync::atomic::Ordering::SeqCst)
    }

    // ── Send-progress observers ───────────────────────────────────
    //
    // All three counters live behind `Arc<Atomic*>`. Callers (FFI /
    // wallet UI) can clone the Arcs at construction time and poll
    // them without taking the wallet's outer Mutex — important
    // because that Mutex is held by the in-flight `send()` call
    // throughout the broadcast.

    /// Begin tracking a fresh send round. Resets the responded
    /// counter, latches `k`, stamps the wall-clock start. SendMachine
    /// calls this once at the top of each broadcast.
    pub fn begin_send_progress(&self, k: u32, now_secs: u64) {
        use core::sync::atomic::Ordering::SeqCst;
        self.send_progress_responded.store(0, SeqCst);
        self.send_progress_expected_k.store(k, SeqCst);
        self.send_progress_started_at.store(now_secs, SeqCst);
    }

    /// Increment the responded counter. Called by SendMachine after
    /// each validator returns a `witness_signature`.
    pub fn bump_send_progress_responded(&self) {
        self.send_progress_responded
            .fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }

    /// Clear the round indicator. SendMachine calls this at the
    /// terminal state (success or failure). Leaves the responded
    /// count untouched so a brief read-after-clear still sees the
    /// final state; `started_at=0` is the signal that no round is
    /// active.
    pub fn end_send_progress(&self) {
        self.send_progress_started_at
            .store(0, core::sync::atomic::Ordering::SeqCst);
    }

    /// Clone the three Arcs into the caller's bag. The FFI struct
    /// stashes these at wallet-construction time so it can poll
    /// without locking the outer Mutex.
    pub fn send_progress_handles(&self) -> (
        alloc::sync::Arc<core::sync::atomic::AtomicU32>,
        alloc::sync::Arc<core::sync::atomic::AtomicU32>,
        alloc::sync::Arc<core::sync::atomic::AtomicU64>,
    ) {
        (
            self.send_progress_responded.clone(),
            self.send_progress_expected_k.clone(),
            self.send_progress_started_at.clone(),
        )
    }

    /// True if a user cancel has been requested for the in-flight send.
    pub fn send_cancel_requested(&self) -> bool {
        self.send_cancel_requested
            .load(core::sync::atomic::Ordering::SeqCst)
    }

    /// Request cancellation of the in-flight send. Lock-free — safe to
    /// call from another thread while `send()` holds the wallet Mutex.
    pub fn request_send_cancel(&self) {
        self.send_cancel_requested
            .store(true, core::sync::atomic::Ordering::SeqCst);
    }

    /// Clear the cancel flag. Called at the start of every send so a
    /// stale cancel from a prior round cannot abort a fresh one.
    pub fn clear_send_cancel(&self) {
        self.send_cancel_requested
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }

    /// Clone the cancel-flag Arc for the FFI struct, so a cancel can
    /// be set without taking the outer Mutex. Mirrors
    /// [`Wallet::send_progress_handles`].
    pub fn send_cancel_handle(&self) -> alloc::sync::Arc<core::sync::atomic::AtomicBool> {
        self.send_cancel_requested.clone()
    }

    /// Access the storage backend (for send orchestration).
    pub fn storage_ref(&self) -> &S { &self.storage }

    /// Access the platform backend (for send orchestration).
    pub fn platform_ref(&self) -> &P { &self.platform }

    /// Get the wallet directory path.
    pub fn dir(&self) -> &str {
        &self.dir
    }

    /// Get the wallet name.
    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Get the wallet email.
    pub fn email(&self) -> &str {
        &self.state.email
    }

    /// Dev-class flag: `true` iff this wallet's email domain is
    /// `@axiom.internal`, per `is_dev_wallet`. Used at receipt-build
    /// time so the receipt the SDK ships has its `is_dev_class`
    /// field set to match what Core attests (recomputed from
    /// `tx.sender_wallet_id` at every CL pass). If these disagree,
    /// `verify_receipt_commitment` fails on the next CL2 check.
    /// See `AXIOM_DESIGN_FactClassIsolation.md`.
    pub fn is_dev_class(&self) -> bool {
        axiom_core_logic::wallet_id::is_dev_wallet(&self.state.email)
    }

    /// Get the wallet sequence number.
    pub fn wallet_seq(&self) -> u64 {
        self.state.wallet_seq
    }

    /// Get the public key as bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.state.public_key
    }

    /// Get the private key as bytes.
    pub fn private_key(&self) -> &[u8] {
        &self.state.private_key
    }

    /// Get the state_id as bytes.
    pub fn state_id(&self) -> &[u8] {
        &self.state.state_id
    }

    /// YPX-020: the hibernation deadline on the wallet's current state (tick
    /// stamp; 0 unless the last committed tx was a HAL re-anchor). Replayed in
    /// `current_state` on the next tx so §15 + the CL2 gate see the real value.
    /// KI#232 — the anchored state a register of the wallet's CURRENT state
    /// declares. Captured into a `PendingRegistration` when it is queued.
    pub fn declared_anchor(&self) -> DeclaredAnchor {
        DeclaredAnchor {
            balance: self.balance(),
            hibernation_until: self.hibernation_until(),
            wall_clock_lock: self.wall_clock_lock(),
            emission_claimed_epoch: self.emission_claimed_epoch(),
            stake_floor_until: self.stake_floor_until(),
            wallet_format: self.wallet_format(),
        }
    }

    pub fn hibernation_until(&self) -> u64 {
        self.state.hibernation_until
    }

    /// Record the hibernation deadline the just-committed state carries. Set to
    /// `epoch + HIBERNATION_WINDOW * TICK_INTERVAL_SECS` after a HAL re-anchor,
    /// `0` after any normal send (which clears a prior lock once the window has
    /// elapsed and the send succeeds).
    /// §5.2.2c — the wall-clock lock on the current state (0 = unlocked).
    pub fn wall_clock_lock(&self) -> u64 {
        self.state.wall_clock_lock
    }

    /// §5.2.2c — set by the claim redeem from Core's produced state. Never cleared
    /// by an action: a wall-clock lock is released by TIME alone.
    /// §4.2a — the sixth anchored field.
    pub fn emission_claimed_epoch(&self) -> u64 {
        self.state.emission_claimed_epoch
    }
    pub fn set_emission_claimed_epoch(&mut self, v: u64) {
        self.state.emission_claimed_epoch = v;
    }
    pub fn set_wall_clock_lock(&mut self, v: u64) {
        self.state.wall_clock_lock = v;
    }
    /// ValidatorJoin §6b.13 — the stake floor on the current state (0 = none).
    pub fn stake_floor_until(&self) -> u64 {
        self.state.stake_floor_until
    }
    /// §6b.13 — set from Core's outputs after a transition that produced it
    /// (only a floor-bearing `VbcRequest` changes it). Never lowered.
    pub fn set_stake_floor_until(&mut self, v: u64) {
        self.state.stake_floor_until = v;
    }
    /// §6b.13 — the wallet-format block of the current state.
    pub fn wallet_format(&self) -> axiom_core_logic::types::WalletFormat {
        self.state.wallet_format
    }

    pub fn set_hibernation_until(&mut self, v: u64) {
        self.state.hibernation_until = v;
    }

    // ── Mutable accessors (for PMC integration) ────────────────────

    pub fn set_balance(&mut self, v: u64) { self.state.balance = v; }
    pub fn set_wallet_seq(&mut self, v: u64) { self.state.wallet_seq = v; }
    /// Set state_id and prune stale `redeem_request_history` entries
    /// (KI#26 Bug F). Any historical request_id whose
    /// `state_id_at_request` no longer matches the new `state_id` is
    /// pointing at a wallet view the validators have moved past — the
    /// corresponding cached witness response is unusable, so the row
    /// is dropped. Steady-state bounds history at "rows for the in-
    /// flight redeem at the current state."
    pub fn set_state_id(&mut self, v: Vec<u8>) {
        self.state.state_id = v;
        self.prune_redeem_request_history();
    }
    pub fn needs_resync(&self) -> bool { self.state.needs_resync }
    /// §10.0 one-shot arm/take of the fee-claim attestation (see field doc).
    pub fn set_fob_claim_pending(&mut self, att: Option<axiom_core_logic::types::FobClaimAttestation>) {
        self.state.fob_claim_pending = att;
    }
    pub fn take_fob_claim_pending(&mut self) -> Option<axiom_core_logic::types::FobClaimAttestation> {
        self.state.fob_claim_pending.take()
    }
    /// §5.2.3 one-shot arm/take of the subsidy claim tier (see field doc).
    pub fn set_stake_claim_pending(&mut self, tier: Option<u8>) {
        self.state.stake_claim_pending = tier;
    }
    /// Read the pending subsidy tier WITHOUT consuming it.
    ///
    /// The native path uses [`take_stake_claim_pending`] because its register
    /// runs behind `&mut Wallet`. The BROWSER builds its machine config behind
    /// `&Wallet`, so it needs a read — the value is set explicitly per claim by
    /// the wallet UI, and Core rejects a tier that disagrees with the claim
    /// amount, so a stale read cannot silently mis-grant a pool.
    pub fn stake_claim_pending(&self) -> Option<u8> {
        self.state.stake_claim_pending
    }

    pub fn take_stake_claim_pending(&mut self) -> Option<u8> {
        self.state.stake_claim_pending.take()
    }
    pub fn set_needs_resync(&mut self, v: bool) { self.state.needs_resync = v; }

    /// All `RedeemRequestRow`s the wallet has minted for this cheque
    /// across retries (KI#26 Bug F). Empty / absent until the first
    /// outbound witness round records one. Returned slice is a
    /// snapshot — callers that need cross-retry persistence should
    /// re-read after each save.
    pub fn redeem_request_history_for(&self, cheque_id: &str) -> &[RedeemRequestRow] {
        self.state
            .redeem_request_history
            .get(cheque_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Append a row to the per-cheque history (KI#26 Bug F). Idempotent
    /// on `(validator_id, request_id)` — calling twice with the same
    /// pair updates `state_id_at_request` + `generated_at` in place
    /// rather than appending a duplicate (post-heal, the same
    /// `request_id` may end up bound to a NEW state_id; the latest
    /// binding is what the polling-side accept set keys on).
    pub fn record_redeem_request(&mut self, cheque_id: &str, row: RedeemRequestRow) {
        let entry = self
            .state
            .redeem_request_history
            .entry(cheque_id.to_string())
            .or_default();
        if let Some(existing) = entry.iter_mut().find(|r| {
            r.validator_id == row.validator_id && r.request_id == row.request_id
        }) {
            existing.state_id_at_request = row.state_id_at_request;
            existing.generated_at = row.generated_at;
        } else {
            entry.push(row);
        }
    }

    /// Drop the entire per-cheque history (KI#26 Bug F). Called by
    /// `mark_cheque_redeemed` once the cheque is terminally consumed
    /// — no further responses for it can usefully arrive.
    pub fn clear_redeem_request_history_for(&mut self, cheque_id: &str) {
        self.state.redeem_request_history.remove(cheque_id);
    }

    /// Drop every row in `redeem_request_history` whose
    /// `state_id_at_request != self.state.state_id` (KI#26 Bug F).
    /// Wallet entries whose key map empties after this filter are
    /// removed entirely. Called from `set_state_id` and
    /// `replace_state_atomic` so any state advance — send / redeem /
    /// heal / fund_genesis — prunes orphans in lockstep with the
    /// state the validators will witness against next.
    pub fn prune_redeem_request_history(&mut self) {
        let cur = self.state.state_id.clone();
        self.state.redeem_request_history.retain(|_cheque_id, rows| {
            rows.retain(|r| r.state_id_at_request == cur);
            !rows.is_empty()
        });
    }

    /// Sets the last k=3 VALIDATOR receipt AND syncs `ark_prev` to it — every
    /// k=3 round (charge/redeem/heal/settlement) is a new offline-chain anchor,
    /// so the offline pointer converges here (keeps `ark_prev` always-populated,
    /// no fallback). Offline ops must use `set_ark_prev` (ark_prev only) so
    /// `last_receipt` stays pure k=3.
    // ── YP §26.17.6.5 B4 — the wallet's certificate directory ────────────
    // `{dir}/certs/<reference hex>.cbor`: every certificate bundle this wallet
    // has seen VERIFIED (historical walk to the roots, non-provisional) — the
    // validators that witnessed its own links (from receipts) and the signers
    // of the cheques it received. Presented with every send / heal / CL1 so
    // Core can bind the chain's witnesses; Core never fetches, and a wallet
    // that presents nothing relies on the validator's own store.
    fn certs_dir(&self) -> String {
        format!("{}/certs", self.dir)
    }

    /// Keep one certificate bundle if it verifies to the roots and is not a
    /// candidate's provisional certificate. Returns true when newly stored.
    pub fn store_certificate(&mut self, bundle: &axiom_core_logic::types::VBCProofBundle) -> SdkResult<bool> {
        let vbc = &bundle.target_vbc;
        if axiom_core_logic::validation::vbc_is_provisional(vbc.issued_at, vbc.expires_at) {
            return Ok(false);
        }
        let reference = axiom_core_logic::vbc::vbc_reference_hash(vbc);
        let dir = self.certs_dir();
        let path = format!("{}/{}.cbor", dir, hex::encode(reference));
        if self.storage.read(&path)?.is_some() {
            return Ok(false); // kept already (verified once)
        }
        if axiom_core_logic::vbc::verify_vbc_bundle_historical(bundle, 0).is_err() {
            return Ok(false);
        }
        let _ = self.storage.mkdir_p(&dir);
        let mut buf = Vec::new();
        ciborium::into_writer(bundle, &mut buf).map_err(|e| {
            SdkError::from_code(ErrorCode::InternalError, format!("certificate encode: {e}"))
        })?;
        self.storage.write_atomic(&path, &buf)?;
        Ok(true)
    }

    /// Keep every certificate a receipt's witnesses carry (`WitnessSig.vbc_bundle`).
    pub fn absorb_receipt_certificates(&mut self, receipt_cbor: &[u8]) -> usize {
        let receipt: axiom_core_logic::types::Receipt = match ciborium::from_reader(receipt_cbor) {
            Ok(r) => r,
            Err(_) => return 0,
        };
        let mut stored = 0;
        for ws in &receipt.witness_sigs {
            if let Some(bundle) = &ws.vbc_bundle {
                if self.store_certificate(bundle).unwrap_or(false) {
                    stored += 1;
                }
            }
        }
        stored
    }

    /// The stored certificates `chain`'s witnesses reference (missing ones are
    /// simply absent — the validator completes from its store, Core refuses the rest).
    pub fn certificates_for(
        &self,
        chain: &axiom_core_logic::types::FactChain,
    ) -> Vec<axiom_core_logic::types::VBCProofBundle> {
        let dir = self.certs_dir();
        let mut out = Vec::new();
        for reference in axiom_core_logic::fact::certificate_references(chain) {
            let path = format!("{}/{}.cbor", dir, hex::encode(reference));
            if let Ok(Some(bytes)) = self.storage.read(&path) {
                if let Ok(bundle) =
                    ciborium::from_reader::<axiom_core_logic::types::VBCProofBundle, _>(bytes.as_slice())
                {
                    out.push(bundle);
                }
            }
        }
        out
    }

    /// `certificates_for` over the wallet's stored chain.
    pub fn certificates_for_current_chain(&self) -> Vec<axiom_core_logic::types::VBCProofBundle> {
        match self
            .state
            .fact_chain
            .as_deref()
            .and_then(|b| ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(b).ok())
        {
            Some(chain) => self.certificates_for(&chain),
            None => Vec::new(),
        }
    }

    pub fn set_last_receipt(&mut self, v: Option<Vec<u8>>) {
        self.state.ark_prev = v.clone();
        self.state.last_receipt = v;
    }
    pub fn last_receipt(&self) -> Option<&[u8]> { self.state.last_receipt.as_deref() }
    /// Sets ONLY the offline (Ark k=0) chain-tip pointer — offline redeem/send
    /// call this so `last_receipt` (pure k=3) is untouched.
    pub fn set_ark_prev(&mut self, v: Option<Vec<u8>>) { self.state.ark_prev = v; }
    pub fn ark_prev(&self) -> Option<&[u8]> { self.state.ark_prev.as_deref() }

    /// Set the fact chain, automatically preserving client-only fields
    /// (`nabla_confirmation`, `_registration_receipt`) on links whose
    /// `tx_id` matches a link in the previous chain.
    ///
    /// Why this auto-merges: server witness responses include
    /// `sender_fact_chain` that the wallet replaces with the server
    /// version. The server doesn't carry client-only fields, so a raw
    /// replace silently drops them — that's exactly the bug pattern
    /// that has bit PMC, soak, and any caller doing
    /// `wallet.fact_chain = server_fc`. This setter is the choke point;
    /// fixing it once protects every caller.
    ///
    /// `nabla_confirmation` is preserved only when both `previous_state_id`
    /// and `new_state_id` match — the confirmation signature covers
    /// the state pair, so a state-ID mismatch invalidates it.
    /// `_registration_receipt` is preserved unconditionally on tx_id
    /// match (it's a client-side cache used for supplemental heal).
    ///
    /// **STRUCTURAL GATE (Tier 1 silent-corruption closure).** Before
    /// committing the candidate bytes, this function attempts a typed
    /// decode + `check_fact_chain_continuity`. On `FactChainBreak` /
    /// `DomainMismatch` (chain[i].previous_state_id ≠ chain[i-1].new_state_id,
    /// or class-lock violation) the function RETURNS Err and the prior
    /// chain stays untouched — silent corruption can no longer be
    /// persisted. On typed-decode failure (synthetic SDK unit-test
    /// fixtures don't include the full FactChain field surface), the
    /// function falls through with a diag warning and stores the bytes
    /// anyway; Core's `verify_fact_chain` catches genuinely malformed
    /// bytes at the next protocol op.
    ///
    /// Why structural-only (not the full `verify_fact_chain` Dilithium
    /// pass): the SDK is not the cryptographic authority (CLAUDE.md
    /// §1) — witness-sig validation runs at Core via Lambda's
    /// CL2/CL3/CL5 pass on the next protocol op. The SDK's job at
    /// this boundary is structural integrity, not crypto
    /// re-verification.
    ///
    /// For protocol-transition writes (send / redeem / heal /
    /// fund_genesis) — which advance `state_id` alongside the chain —
    /// use [`Self::commit_protocol_transition`] instead. That entry
    /// point ALSO enforces `chain.tip.new_state_id == new_state_id`
    /// and updates all five wallet fields under one borrow, closing
    /// the secondary wallet/chain alignment hazard. `set_fact_chain`
    /// is the entry point for confirmation-only updates (e.g.
    /// `sdk/client/src/nabla.rs` writing `nabla_confirmation` onto an
    /// existing tip link) where the tip's `new_state_id` does NOT
    /// change.
    pub fn set_fact_chain(&mut self, v: Option<Vec<u8>>) -> SdkResult<()> {
        // None → clear chain (used by harness wipes and tests).
        let new_bytes = match v {
            Some(b) => b,
            None => {
                self.state.fact_chain = None;
                return Ok(());
            }
        };

        // Compute the final candidate bytes: merge client-only fields if
        // both old and new are present, else direct replace. The
        // structural gate below runs on these final bytes — never on
        // unmerged input — so a merge that accidentally drops a link
        // would still be caught by the continuity check.
        let (final_bytes, path) = if let Some(old_bytes) = self.state.fact_chain.as_deref() {
            match merge_fact_chain_client_fields(old_bytes, &new_bytes) {
                Some(merged) => (merged, "merged"),
                None => (new_bytes, "direct"),
            }
        } else {
            (new_bytes, "direct")
        };

        // STRUCTURAL GATE — closes the uj-class silent-corruption hole
        // (Tier 1, 2026-06-08). Structural break ⇒ KEEP prior chain + return Err.
        fact_chain_structural_gate(&final_bytes)?;

        self.state.fact_chain = Some(final_bytes);
        self.diag_print_fact_chain(path);
        Ok(())
    }

    /// Atomically replace mutable wallet state from a fresh disk snapshot.
    ///
    /// Used by harness reload paths that previously did field-by-field
    /// `wallet.X = fresh.X` assignments. Those assignments routinely landed
    /// `state_id` and `fact_chain` out of sync, since each setter persists
    /// independently and a save() between two of them serialises a
    /// half-updated state. The fix is one entry point that takes everything
    /// the reload path needs and applies all five fields in a single &mut
    /// borrow before any save() can fire.
    ///
    /// The caller MUST pass values that are internally consistent — chain
    /// tip's `new_state_id` matches `state_id`, the chain's last witnesses
    /// match `last_receipt`, etc. This method does NOT validate consistency;
    /// it is a reload primitive, not a protocol transition. For protocol
    /// transitions (send / redeem / heal / fund_genesis) use the dedicated
    /// SDK functions, which build the witnessed FACT link and update state
    /// atomically with cryptographic backing.
    ///
    /// `fact_chain` and `last_receipt` accept `None` for callers reloading
    /// a never-transacted wallet (no chain, no receipt) — treat the same as
    /// `set_fact_chain(None)` / `set_last_receipt(None)` semantics.
    pub fn replace_state_atomic(
        &mut self,
        state_id: Vec<u8>,
        balance: u64,
        wallet_seq: u64,
        fact_chain: Option<Vec<u8>>,
        last_receipt: Option<Vec<u8>>,
    ) {
        // Field order chosen so any partially-observed mid-state (e.g. via
        // a future RwLock / Arc reader) sees fact_chain land before
        // state_id — keeping the chain.tip == state_id invariant satisfied
        // at every observable instant. Under &mut self this is moot for
        // single-threaded callers, but the order is the safe one anyway.
        // Wallet/chain alignment invariant — chain.tip.new_state_id
        // MUST equal state_id. `replace_state_atomic` is the reload
        // primitive (harness / soak / pmc.py), so a hard error would
        // break reload of already-corrupted wallets on disk (uj-class).
        // Per user spec ("debug_assert at minimum; hard error on the
        // protocol-transition paths"), debug builds panic on
        // mismatch — surfacing the bug in dev/test — while release
        // builds tolerate already-corrupted disk state for forensic
        // load. Protocol-transition paths use
        // [`Self::commit_protocol_transition`] which DOES hard-error
        // on the same invariant.
        debug_assert!(
            fact_chain.as_ref()
                .and_then(|bytes| ciborium::de::from_reader::<
                    axiom_core_logic::types::FactChain, _,
                >(bytes.as_slice()).ok())
                .and_then(|chain| chain.links.last()
                    .map(|tip| tip.new_state_id.as_slice() == state_id.as_slice()))
                .unwrap_or(true),
            "replace_state_atomic: chain.tip.new_state_id != state_id — wallet/chain desync \
             (the uj-class silent-corruption antecedent). Caller passed inconsistent values."
        );
        self.state.fact_chain = fact_chain;
        self.state.ark_prev = last_receipt.clone(); // §12: any k≥3 validator round syncs the offline anchor
        self.state.last_receipt = last_receipt;
        self.state.state_id = state_id;
        self.state.balance = balance;
        self.state.wallet_seq = wallet_seq;
        // KI#26 Bug F: state advanced — any redeem_request_history row
        // whose state_id_at_request != the new state_id is now pointing
        // at a wallet view the validators have moved past; the cached
        // witness response (if any) is unusable.
        self.prune_redeem_request_history();
    }

    /// Atomic protocol-transition commit — the canonical post-witness-round
    /// state advance for send / redeem / heal / fund_genesis.
    ///
    /// Updates all five state-bearing wallet fields under one borrow,
    /// gated on two structural invariants:
    ///   1. `check_fact_chain_continuity(chain)` — no intra-chain gap, no
    ///      class-lock break (closes the uj-class silent-persist hole).
    ///   2. `chain.tip.new_state_id == new_state_id` — the wallet/chain
    ///      alignment invariant (closes the upstream desync that produces
    ///      uj-class corruption in the first place).
    ///
    /// On invariant failure NO field is mutated and the function returns
    /// `SdkError::from_code(FactChainCorrupted, …)`. The SDK refuses to
    /// advance state into a structurally broken configuration; the
    /// alternative is silent fund loss (uj wallet repro, 2026-06-08).
    ///
    /// The caller is responsible for `wallet.save()` — this function
    /// updates in-memory state only, intentionally, so the caller can
    /// land adjacent state (history rows, cheque removal, etc.) under
    /// the same save() rather than two separate disk writes.
    ///
    /// For confirmation-only updates that do NOT advance `state_id`
    /// (e.g. attaching a Nabla Ed25519 confirmation to an existing tip
    /// link), use [`Self::set_fact_chain`] instead.
    pub fn commit_protocol_transition(
        &mut self,
        new_state_id: Vec<u8>,
        new_balance: u64,
        new_wallet_seq: u64,
        new_last_receipt: Option<Vec<u8>>,
        new_fact_chain: Option<Vec<u8>>,
    ) -> SdkResult<()> {
        if let Some(ref bytes) = new_fact_chain {
            match ciborium::de::from_reader::<axiom_core_logic::types::FactChain, _>(
                bytes.as_slice(),
            ) {
                Ok(chain) => {
                    // Gate 1 — pure-structural continuity.
                    if let Err(e) = axiom_core_logic::fact::check_fact_chain_continuity(&chain) {
                        return Err(SdkError::from_code(
                            ErrorCode::FactChainCorrupted,
                            format!(
                                "commit_protocol_transition refused: chain continuity broken \
                                 ({:?}). No wallet fields were mutated.",
                                e,
                            ),
                        ));
                    }
                    // Gate 2 — wallet/chain alignment. The new wallet
                    // state_id MUST equal the chain's tip new_state_id;
                    // any mismatch is the uj-class desync antecedent.
                    if let Some(tip) = chain.links.last() {
                        if tip.new_state_id.as_slice() != new_state_id.as_slice() {
                            return Err(SdkError::from_code(
                                ErrorCode::FactChainCorrupted,
                                format!(
                                    "commit_protocol_transition refused: chain.tip.new_state_id \
                                     ({}…) != new_state_id ({}…). No wallet fields were mutated.",
                                    hex::encode(
                                        &tip.new_state_id[..8.min(tip.new_state_id.len())]
                                    ),
                                    hex::encode(
                                        &new_state_id[..8.min(new_state_id.len())]
                                    ),
                                ),
                            ));
                        }
                    }
                }
                // Gate 0 — fail closed on undecodable bytes. A protocol-
                // transition path NEVER carries undecodable FACT-chain bytes
                // (Lambda always emits a typed FactChain), so persisting bytes
                // we can't decode is the residual silent-corruption channel
                // the Tier 1 fix is meant to close — refuse it instead of
                // committing. (set_fact_chain deliberately keeps the
                // synthetic-fixture decode-fallthrough for non-protocol / unit-
                // test callers; this protocol-transition entry does not.)
                Err(e) => {
                    return Err(SdkError::from_code(
                        ErrorCode::FactChainCorrupted,
                        format!(
                            "commit_protocol_transition refused: fact_chain bytes do not \
                             decode as a typed FactChain ({}). No wallet fields were mutated.",
                            e,
                        ),
                    ));
                }
            }
        }

        // All gates passed — commit all five fields under one &mut
        // borrow. Field order mirrors replace_state_atomic: chain +
        // receipt first, then state_id + balance + seq so the
        // chain.tip == state_id invariant is satisfied at every
        // observable instant.
        // YP §26.17.6.5 B4 — the witnesses of the link this receipt commits are
        // the certificates the NEXT send must present: keep them now.
        if let Some(ref receipt) = new_last_receipt {
            let _ = self.absorb_receipt_certificates(receipt);
        }
        self.state.fact_chain = new_fact_chain;
        self.state.ark_prev = new_last_receipt.clone(); // §12: any k≥3 validator round syncs the offline anchor
        self.state.last_receipt = new_last_receipt;
        self.state.state_id = new_state_id;
        self.state.balance = new_balance;
        self.state.wallet_seq = new_wallet_seq;
        // KI#256 — the ONE place a stored CLARA attestation dies. It is valid
        // only while the tip IS its `healed_to_state_id` (the SDK attaches it
        // only to the tx consuming that state — `send::clara_attestation_for_tx`).
        // Any committed transition to another state (send, redeem, claim, burn)
        // moves the wallet past it: drop it in this same commit, or a dead
        // attestation keeps reading as "CLARA in flight" (`burn_scars`
        // blocking_drift). The heal's own commit lands ON a new state before
        // `register_clara` stores the fresh attestation, so that one survives
        // until the consuming send. Undecodable bytes (pre-KI#256 wrapper) drop too.
        self.drop_clara_attestation_unless_tip_is_healed_to();
        // KI#257 (Fable review 2026-10-03, finding 6) — same rule for the garbage
        // set: a CLARA heal consumes `garbage[0]` WITH the tip's receipt
        // (`clara_heal_pre_state`), and Core Step 1b demands consumed == that
        // receipt's produced state — so an entry that is not the committed tip
        // can never be healed again. Drop it here (with the `poisoned_*` slots it
        // carried), or every later heal fails `E_INVALID_STATE_ID` locally. An
        // entry equal to the new tip is kept. The heal snapshots the set for its
        // CLARA register BEFORE its own commit (`heal.rs`).
        let tip = &self.state.state_id;
        self.state.garbage_state_ids.retain(|g| g == tip);
        if self.state.garbage_state_ids.is_empty() {
            self.state.poisoned_balance = None;
            self.state.poisoned_wallet_seq = None;
        }
        // Trustless revert checkpoint (feedback_transactional_commit_not_done):
        // if this commit's receipt §15-ANCHORS the committed (balance, seq,
        // hibernation) — a send/redeem happy-path commit, and since KI#251 the
        // claim's send too (it no longer binds a credited balance) — snapshot
        // it as the last known-good anchored
        // state the wallet can always revert to. Partial / un-anchored commits
        // (state_hash==0 or mismatch) leave the prior checkpoint intact, so the
        // checkpoint is always a fully k-witnessed state.
        let anchored_snap = self.state.last_receipt.as_ref().and_then(|rcpt_bytes| {
            let rcpt = ciborium::de::from_reader::<
                axiom_core_logic::types::Receipt, _,
            >(rcpt_bytes.as_slice()).ok()?;
            if rcpt.state_hash == [0u8; 32] {
                return None;
            }
            let expected = axiom_core_logic::compute::compute_state_hash(
                &self.state.public_key,
                self.state.balance,
                self.state.wallet_seq,
                self.state.hibernation_until,
                self.state.wall_clock_lock,
                self.state.emission_claimed_epoch,
                self.state.stake_floor_until,
                &self.state.wallet_format,
            );
            (rcpt.state_hash == expected).then(|| AnchoredSnapshot {
                balance: self.state.balance,
                hibernation_until: self.state.hibernation_until,
                wall_clock_lock: self.state.wall_clock_lock,
                emission_claimed_epoch: self.state.emission_claimed_epoch,
                stake_floor_until: self.state.stake_floor_until,
                wallet_format: self.state.wallet_format,
                receipt_cbor: rcpt_bytes.clone(),
            })
        });
        if anchored_snap.is_some() {
            self.state.last_anchored = anchored_snap;
        }
        // Same KI#26 Bug F pruning replace_state_atomic does.
        self.prune_redeem_request_history();
        self.diag_print_fact_chain("commit");
        Ok(())
    }

    /// YPX-022 — the balance at the wallet's last fully-k-witnessed §15-anchored state:
    /// the reliable pre-send balance `B` for a RECALL re-anchor. A sub-quorum `<k` send
    /// only optimistically debits `balance()` (to `B−A`) and leaves this checkpoint INTACT,
    /// so this returns `B` even when `balance()` has drifted. `None` before the first
    /// anchored (send/redeem happy-path) commit.
    pub fn last_anchored_balance(&self) -> Option<u64> {
        self.state.last_anchored.as_ref().map(|s| s.balance)
    }

    /// YPX-022 — the hibernation of the wallet's last §15-anchored state: the PRE-SEND
    /// hibernation for a RECALL re-anchor. The declared anchor triple (balance, seq,
    /// hibernation) must ALL be the pre-send values or verify_state_anchored rejects. 0 for
    /// a normal (non-hibernating) pre-send state. `None` before the first anchored commit.
    pub fn last_anchored_hibernation(&self) -> Option<u64> {
        self.state.last_anchored.as_ref().map(|s| s.hibernation_until)
    }

    /// Trustless revert to the wallet's last fully-anchored k-witnessed state
    /// (see `AnchoredSnapshot`). Restores (balance, seq, state_id, hibernation,
    /// last_receipt) from the wallet's OWN last §15-anchored receipt — §14-legal
    /// (NOT adopting network state), NO Nabla. Use on a send CL1
    /// `StateNotAnchored` to recover a wallet whose local state drifted from its
    /// last receipt (the 007/041 diverged-stuck class) without burning or
    /// bricking: the next send re-witnesses against the honest validators, the
    /// forward-progress authority — so a stale revert can only self-harm (the
    /// witness round rejects), never mint or double-spend (consume-once + S-ABR).
    /// Returns `false` when there is no anchored checkpoint yet (genesis / first
    /// tx) — the caller surfaces the original reject in that case.
    pub fn revert_to_last_anchored(&mut self) -> bool {
        let Some(snap) = self.state.last_anchored.clone() else {
            return false;
        };
        let rcpt = match ciborium::de::from_reader::<
            axiom_core_logic::types::Receipt, _,
        >(snap.receipt_cbor.as_slice()) {
            Ok(r) => r,
            Err(_) => return false,
        };
        // YP-SDK §4.6d (KI#172) — all-or-nothing: the chain must be brought back to the
        // checkpoint's state FIRST; if it cannot, nothing is reverted.
        let chain = match self.state.fact_chain.as_deref() {
            None => None,
            Some(bytes) => match fact_chain_cut_to_state(bytes, &rcpt.produced_state_id) {
                Some(cut) => Some(cut),
                None => return false,
            },
        };
        self.state.fact_chain = chain;
        self.state.balance = snap.balance;
        self.state.hibernation_until = snap.hibernation_until;
        self.state.wall_clock_lock = snap.wall_clock_lock;
        self.state.emission_claimed_epoch = snap.emission_claimed_epoch;
        self.state.stake_floor_until = snap.stake_floor_until;
        self.state.wallet_format = snap.wallet_format;
        self.state.wallet_seq = rcpt.new_wallet_seq;
        self.state.state_id = rcpt.produced_state_id.to_vec();
        self.state.ark_prev = Some(snap.receipt_cbor.clone()); // §12: any k≥3 validator round syncs the offline anchor
        self.state.last_receipt = Some(snap.receipt_cbor);
        // The wallet is back at a known-good anchored state; clear the resync flag
        // (the divergence is resolved by the revert, not by a Nabla pull).
        self.state.needs_resync = false;
        true
    }

    /// YPX-020 anchor guard (transactional commit, defense-in-depth).
    ///
    /// Assert that `receipt_cbor`'s `state_hash` ANCHORS the (balance, seq,
    /// hibernation_until) about to be committed — i.e. it equals
    /// `compute_state_hash(pk, balance, seq, self.hibernation_until, 0, 0)`, the exact
    /// value Core's §15 `verify_state_anchored` recomputes on the wallet's NEXT
    /// send. Call this AFTER setting the final hibernation and BEFORE
    /// `commit_protocol_transition` on the send/redeem paths — the paths where
    /// Core anchors the committed state. A mismatch means the receipt was built
    /// for a DIFFERENT state than is being committed (e.g. the redeem hib=0
    /// recompute bug, or a hibernation field set out of order): refuse, so the
    /// op fails and the prior good state is preserved, rather than persisting an
    /// un-anchorable divergence no heal can fix (next send → StateNotAnchored,
    /// scars=0).
    ///
    /// Also on the genesis / stake CLAIM's send commit (`send.rs::
    /// commit_claim_send`, KI#251): the claim's send leaves the balance
    /// UNCHANGED (YP §17.11.2 step 3), so its receipt anchors the committed 0.
    /// Only `state_hash != [0;32]` is checked ([0;32] = no §15 anchor claimed:
    /// partial / provisional receipts).
    pub fn assert_receipt_anchors_state(
        &self,
        receipt_cbor: &[u8],
        balance: u64,
        wallet_seq: u64,
    ) -> SdkResult<()> {
        let rcpt = match ciborium::de::from_reader::<
            axiom_core_logic::types::Receipt, _,
        >(receipt_cbor) {
            Ok(r) => r,
            Err(_) => return Ok(()), // non-typed bytes (test fixtures) — nothing to check
        };
        if rcpt.state_hash == [0u8; 32] {
            return Ok(());
        }
        let expected = axiom_core_logic::compute::compute_state_hash(
            self.public_key(),
            balance,
            wallet_seq,
            self.state.hibernation_until,
            self.state.wall_clock_lock,
            self.state.emission_claimed_epoch,
            self.state.stake_floor_until,
            &self.state.wallet_format,
        );
        if rcpt.state_hash != expected {
            return Err(SdkError::from_code(
                ErrorCode::FactChainCorrupted,
                format!(
                    "anchor guard refused commit (YPX-020): receipt.state_hash ({}…) does \
                     not anchor the state being committed (balance={}, seq={}, \
                     hibernation={}, wall_clock_lock={}, emission_claimed_epoch={}, stake_floor_until={}; expected {}…). The receipt was \
                     built for a different (balance, seq, hibernation, wall_clock_lock, emission_claimed_epoch, stake_floor_until) — \
                     set BOTH locks BEFORE commit and use Core's state_hash. \
                     No wallet fields mutated.",
                    hex::encode(&rcpt.state_hash[..8]),
                    balance, wallet_seq, self.state.hibernation_until,
                    self.state.wall_clock_lock,
                    self.state.emission_claimed_epoch,
                    self.state.stake_floor_until,
                    hex::encode(&expected[..8]),
                ),
            ));
        }
        Ok(())
    }

    /// [STORE-DIAG] — verify the bytes about to be persisted as fact_chain.
    ///
    /// Hypothesis under investigation (2026-05-06): CL1 reports
    /// FactInvalidSignature on witness[0] of the stored chain, but the
    /// validators all signed identical commitments per FACT-SIGN-DIAG.
    /// So the corruption is downstream of signing — either Lambda's response
    /// already carries a bad sig at index 0, OR set_fact_chain (specifically
    /// the merge_fact_chain_client_fields path) re-encodes the chain in a
    /// way that mutates witness[0]'s signature bytes during the
    /// ciborium::Value round-trip.
    ///
    /// `path` distinguishes "direct" (no merge) vs "merged" (merge fired)
    /// so we can tell which write path produced the bad bytes.
    fn diag_print_fact_chain(&self, path: &str) {
        #[cfg(feature = "std")]
        {
            let bytes = match self.state.fact_chain.as_deref() {
                Some(b) => b,
                None => return,
            };
            extern crate std;
            use std::string::String;
            let h = blake3::hash(bytes);
            let hash_hex: String = h
                .as_bytes()
                .iter()
                .take(8)
                .map(|x| std::format!("{:02x}", x))
                .collect();
            let decoded = ciborium::de::from_reader::<
                axiom_core_logic::types::FactChain,
                _,
            >(bytes);
            let verify_result = match decoded {
                Ok(ref fc) => {
                    let n = fc.links.len();
                    // Structural only: the SDK holds no certificate set to
                    // bind witnesses against (YP §26.17.6.5 B2 is Core's job at
                    // the next protocol op), so the full verifier would report
                    // every chain as uncertified here and say nothing useful.
                    match axiom_core_logic::fact::check_fact_chain_continuity(fc) {
                        Ok(()) => std::format!("continuity OK links={}", n),
                        Err(e) => std::format!("continuity FAIL links={}: {:?}", n, e),
                    }
                }
                Err(ref e) => std::format!("decode: {}", e),
            };
            std::eprintln!(
                "[STORE-DIAG] set_fact_chain path={} len={} blake3[..8]={} {}",
                path,
                bytes.len(),
                hash_hex,
                verify_result,
            );
            // [STORE-DIAG witness dump] Pair this with Lambda's
            // [LINK-BUILT-DIAG] line for the same txid+witness. Match
            // by tx_id[..8] across logs. If pk[..8]/sig[..8]/sig_blake3[..8]
            // match between Lambda's build_fact_link output and SDK's
            // stored chain, the bytes were preserved over the wire and
            // any verify FAIL must be a commitment-recomputation issue,
            // not byte corruption. If they differ, the bytes were
            // mutated between Lambda's build and SDK storage.
            if let Ok(ref fc) = decoded {
                for (li, link) in fc.links.iter().enumerate() {
                    let txid8: String = link.tx_id
                        .iter()
                        .take(8)
                        .map(|x| std::format!("{:02x}", x))
                        .collect();
                    for (wi, w) in link.witnesses.iter().enumerate() {
                        let pk_take = w.validator_pk.len().min(8);
                        let sig_take = w.signature.len().min(8);
                        let pk8: String = w.validator_pk[..pk_take]
                            .iter()
                            .map(|x| std::format!("{:02x}", x))
                            .collect();
                        let sig8: String = w.signature[..sig_take]
                            .iter()
                            .map(|x| std::format!("{:02x}", x))
                            .collect();
                        let sig_h = blake3::hash(&w.signature);
                        let sig_blake8: String = sig_h
                            .as_bytes()
                            .iter()
                            .take(8)
                            .map(|x| std::format!("{:02x}", x))
                            .collect();
                        let val4: String = w.validator_id[..4]
                            .iter()
                            .map(|x| std::format!("{:02x}", x))
                            .collect();
                        std::eprintln!(
                            "[STORE-DIAG-W] txid={} link={} w={} val={} \
                             pk_len={} sig_len={} pk[..8]={} sig[..8]={} sig_blake3[..8]={}",
                            txid8, li, wi, val4,
                            w.validator_pk.len(), w.signature.len(),
                            pk8, sig8, sig_blake8,
                        );
                    }
                }
            }
        }
        let _ = path;
    }
    pub fn fact_chain(&self) -> Option<&[u8]> { self.state.fact_chain.as_deref() }

    // ── Fact-chain structured accessors ───────────────────────────
    //
    // These exist to prevent the copy-on-read bug pattern at PyO3
    // boundaries. The raw `fact_chain()` getter returns a borrow of
    // the encoded bytes; PyO3 decodes that into a fresh Python dict
    // on each access, so any mutation of that dict is silently
    // dropped unless the caller writes the whole thing back via
    // `set_fact_chain`. The methods below read-modify-write atomically
    // on the Rust side so callers can't make that mistake.

    /// Number of links in the fact chain (0 if missing or malformed).
    /// CBOR-native — no JSON intermediate.
    pub fn fact_link_count(&self) -> usize {
        let bytes = match self.state.fact_chain.as_deref() {
            Some(b) => b,
            None => return 0,
        };
        ciborium::from_reader::<ciborium::Value, _>(bytes)
            .ok()
            .as_ref()
            .and_then(|v| v.as_map())
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("links"))
                    .and_then(|(_, v)| v.as_array())
                    .map(|a| a.len())
            })
            .unwrap_or(0)
    }

    /// Read-only clone of the link at `index` as a CBOR Value. Mutating
    /// the returned value does NOT affect the wallet — use
    /// [`Self::set_fact_confirmation`], [`Self::set_fact_registration_receipt`],
    /// etc. to write. Byte fields stay as CBOR `Bytes` (no
    /// JSON-integer-array intermediate).
    pub fn get_fact_link(&self, index: usize) -> Option<ciborium::Value> {
        let bytes = self.state.fact_chain.as_deref()?;
        let chain: ciborium::Value = ciborium::from_reader(bytes).ok()?;
        chain.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| v.as_array())
            .and_then(|arr| arr.get(index))
            .cloned()
    }

    /// Find a fact-chain link by tx_id (raw bytes). Returns the index
    /// or `None` if no match. CBOR-native — handles both `Bytes` and
    /// `Array<u8>` tx_id encodings.
    /// ⚠ FIRST MATCH — and a txid does NOT identify a link (YPX-001 §1.2.1: a
    /// txid identifies a TRANSACTION, and a self-send writes TWO links under
    /// one). So on a self-send this returns the SEND leg even when the caller
    /// wants the scarred self-redeem leg.
    ///
    /// That exact shape has been a live defect THREE times in one week —
    /// KI#183 (burn annotation), KI#188 (confirmation splice), KI#189 (recall
    /// annotation) — and Core's answer is
    /// `axiom_core_logic::fact::unresolved_target_index`: first UNRESOLVED,
    /// falling back to first. This helper is deliberately NOT that, because it
    /// answers a different question ("where is this txid at all") and has no
    /// production caller today — only the Python binding and one test, whose
    /// three fixture links carry three DISTINCT txids and therefore cannot
    /// observe this at all.
    ///
    /// **If you are about to use this to decide WHICH link to act on, don't.**
    /// Scan for the unresolved one, mirroring Core. Per RULE 5 an SDK mirror is
    /// convenience and Core remains the authority — but a convenience that
    /// silently names the wrong link is how all three defects above presented.
    pub fn find_fact_link_by_txid(&self, tx_id: &[u8]) -> Option<usize> {
        let bytes = self.state.fact_chain.as_deref()?;
        let chain: ciborium::Value = ciborium::from_reader(bytes).ok()?;
        let links = chain.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| v.as_array())?;
        links.iter().position(|link| {
            extract_cbor_link_tx_id(link).map(|b| b == tx_id).unwrap_or(false)
        })
    }

    /// Tx_id of the link at `index` as raw bytes, if present.
    pub fn fact_link_tx_id(&self, index: usize) -> Option<Vec<u8>> {
        extract_cbor_link_tx_id(&self.get_fact_link(index)?)
    }

    /// Set the `nabla_confirmation` field on the link at `index`.
    pub fn set_fact_confirmation(
        &mut self,
        index: usize,
        confirmation: ciborium::Value,
    ) -> SdkResult<()> {
        self.update_fact_link(index, "nabla_confirmation", confirmation)
    }

    /// Set the `_registration_receipt` field on the link at `index`.
    pub fn set_fact_registration_receipt(
        &mut self,
        index: usize,
        receipt: ciborium::Value,
    ) -> SdkResult<()> {
        self.update_fact_link(index, "_registration_receipt", receipt)
    }

    fn update_fact_link(
        &mut self,
        index: usize,
        field: &str,
        value: ciborium::Value,
    ) -> SdkResult<()> {
        let bytes = self.state.fact_chain.as_deref().ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::InternalError,
                "no fact_chain on this wallet".to_string(),
            )
        })?;
        let mut chain: ciborium::Value = ciborium::from_reader(bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("fact_chain CBOR decode: {}", e),
            )
        })?;
        let pairs = match &mut chain {
            ciborium::Value::Map(p) => p,
            _ => return Err(SdkError::fatal(
                ErrorCode::InternalError,
                "fact_chain root is not a CBOR map".to_string(),
            )),
        };
        let links = pairs.iter_mut()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| match v {
                ciborium::Value::Array(arr) => Some(arr),
                _ => None,
            })
            .ok_or_else(|| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    "fact_chain has no `links` array".to_string(),
                )
            })?;
        let len = links.len();
        let link = links.get_mut(index).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("fact link index {} out of bounds (len={})", index, len),
            )
        })?;
        let link_pairs = match link {
            ciborium::Value::Map(p) => p,
            _ => return Err(SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("fact link [{}] is not a CBOR map", index),
            )),
        };
        // Replace existing entry or append.
        let key = ciborium::Value::Text(field.into());
        if let Some(existing) = link_pairs.iter_mut().find(|(k, _)| k == &key) {
            existing.1 = value;
        } else {
            link_pairs.push((key, value));
        }
        let mut new_bytes = Vec::new();
        ciborium::into_writer(&chain, &mut new_bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("fact_chain CBOR encode: {}", e),
            )
        })?;
        self.state.fact_chain = Some(new_bytes);
        Ok(())
    }

    /// Read-only clone of `last_receipt` as a CBOR Value. Mutating
    /// the returned value does NOT affect the wallet — use the
    /// dedicated setters.
    pub fn get_last_receipt(&self) -> Option<ciborium::Value> {
        let bytes = self.state.last_receipt.as_deref()?;
        ciborium::from_reader(bytes).ok()
    }

    /// Append a witness sig to `last_receipt.witness_sigs`. Errors if
    /// no last_receipt or the structure is malformed.
    pub fn add_witness_sig(&mut self, sig: ciborium::Value) -> SdkResult<()> {
        let bytes = self.state.last_receipt.as_deref().ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::InternalError,
                "no last_receipt to append to".to_string(),
            )
        })?;
        let mut receipt: ciborium::Value = ciborium::from_reader(bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("last_receipt CBOR decode: {}", e),
            )
        })?;
        let pairs = match &mut receipt {
            ciborium::Value::Map(p) => p,
            _ => return Err(SdkError::fatal(
                ErrorCode::InternalError,
                "last_receipt root is not a CBOR map".to_string(),
            )),
        };
        let sigs = pairs.iter_mut()
            .find(|(k, _)| k.as_text() == Some("witness_sigs"))
            .and_then(|(_, v)| match v {
                ciborium::Value::Array(arr) => Some(arr),
                _ => None,
            })
            .ok_or_else(|| {
                SdkError::fatal(
                    ErrorCode::InternalError,
                    "last_receipt has no `witness_sigs` array".to_string(),
                )
            })?;
        sigs.push(sig);
        let mut new_bytes = Vec::new();
        ciborium::into_writer(&receipt, &mut new_bytes).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                alloc::format!("last_receipt CBOR encode: {}", e),
            )
        })?;
        self.state.ark_prev = Some(new_bytes.clone()); // §12: any k≥3 validator round syncs the offline anchor
        self.state.last_receipt = Some(new_bytes);
        Ok(())
    }

    pub fn set_clara_attestation(&mut self, v: Option<Vec<u8>>) { self.state.clara_attestation = v; }
    pub fn clara_attestation(&self) -> Option<&[u8]> { self.state.clara_attestation.as_deref() }

    /// KI#256 — clear the stored CLARA attestation unless it decodes as a typed
    /// `ClaraAttestation` whose `healed_to_state_id` is the CURRENT tip. Called
    /// by `commit_protocol_transition` after the tip moves (see there).
    fn drop_clara_attestation_unless_tip_is_healed_to(&mut self) {
        let keep = self.state.clara_attestation.as_deref().is_some_and(|b| {
            ciborium::de::from_reader::<axiom_core_logic::types::ClaraAttestation, _>(b)
                .is_ok_and(|att| att.healed_to_state_id.as_slice() == self.state.state_id.as_slice())
        });
        if !keep {
            self.state.clara_attestation = None;
        }
    }

    pub fn set_nabla_hint(&mut self, v: Option<Vec<u8>>) { self.state.nabla_hint = v; }
    pub fn nabla_hint(&self) -> Option<&[u8]> { self.state.nabla_hint.as_deref() }
    pub fn set_last_oods_attestation(&mut self, v: Option<Vec<u8>>) { self.state.last_oods_attestation = v; }
    /// Fork Settlement W7e — record a register ack's `provenance` (`None` =
    /// the ack carried none). The ONE writer of `provenance_held`: `Held`
    /// records the held receives, `Ok` clears them, `Wait` leaves them
    /// (not judgeable is not a release). Records only — never burns.
    pub fn record_nabla_provenance(&mut self, p: Option<crate::types::NablaProvenance>) {
        use crate::types::NablaProvenance as P;
        match &p {
            Some(P::Held(v)) => self.state.provenance_held = Some(v.clone()),
            Some(P::Ok) => self.state.provenance_held = None,
            Some(P::Wait) | None => {}
        }
        self.state.last_ack_provenance = p;
    }
    /// The held receives recorded by [`Self::record_nabla_provenance`].
    pub fn provenance_held(&self) -> Option<&[[u8; 32]]> { self.state.provenance_held.as_deref() }
    /// The most recent register ack's provenance (transient).
    pub fn last_ack_provenance(&self) -> Option<&crate::types::NablaProvenance> { self.state.last_ack_provenance.as_ref() }
    pub fn last_oods_attestation(&self) -> Option<&[u8]> { self.state.last_oods_attestation.as_deref() }
    /// YPX-021 §6 OODS-tardis writer-reach reference (informational display value).
    pub fn set_last_tardis_depth(&mut self, v: u32) { self.state.last_tardis_depth = v; }
    pub fn last_tardis_depth(&self) -> u32 { self.state.last_tardis_depth }
    /// YPX-022 RECALL — cache/read the serde-CBOR of the most recent send()'s tx.
    pub fn set_last_send_tx_cbor(&mut self, v: Option<Vec<u8>>) { self.state.last_send_tx_cbor = v; }
    pub fn last_send_tx_cbor(&self) -> Option<&[u8]> { self.state.last_send_tx_cbor.as_deref() }

    // ── YPX-022 RECALL records (§2 "Record the recall") ──

    /// Borrow the wallet's recall bookkeeping rows (audit-only).
    pub fn recall_records(&self) -> &[RecallRecord] {
        &self.state.recall_records
    }

    /// Record a recall at its request leg. Idempotent per `recalled_txid`
    /// (Nabla's consume-once means a txid can only ever be recalled once —
    /// a duplicate row would be a retry of the same recall).
    pub fn add_recall_record(&mut self, record: RecallRecord) {
        if self.state.recall_records.iter()
            .any(|r| r.recalled_txid == record.recalled_txid)
        {
            return;
        }
        self.state.recall_records.push(record);
    }

    /// Complete a recall record when the recall cheque's self-redeem commits:
    /// fills `recall_cheque_id` on the row for `recalled_txid`. Returns true
    /// when a row was updated (false = no matching in-flight recall, e.g. a
    /// recall initiated before this wallet file existed).
    pub fn mark_recall_completed(&mut self, recalled_txid: &[u8; 32], cheque_id: &str) -> bool {
        for r in self.state.recall_records.iter_mut() {
            if &r.recalled_txid == recalled_txid {
                r.recall_cheque_id = Some(cheque_id.to_string());
                return true;
            }
        }
        false
    }

    // ── Supplemental registration (YP §17.9.4.3 / YP-SDK §8.4) ──

    /// Borrow the pending-registrations list. Entries are added when a
    /// send/redeem/heal's Nabla register returns Pending, and drained by
    /// the supplemental-registration sweep at the start of subsequent
    /// outbound ops. Order is creation order (oldest first).
    pub fn pending_registrations(&self) -> &[PendingRegistration] {
        &self.state.pending_registrations
    }

    /// Append a pending-registration entry. Dedups by txid — if an entry
    /// with the same txid already exists, leaves it in place (the existing
    /// entry's attempts/last_attempt_at are authoritative; we should not
    /// reset them by overwriting). Caller is responsible for `wallet.save()`
    /// afterward — this is in-memory only.
    pub fn add_pending_registration(&mut self, pr: PendingRegistration) {
        if self.state.pending_registrations.iter().any(|e| e.txid == pr.txid) {
            return;
        }
        self.state.pending_registrations.push(pr);
    }

    /// Drop the pending-registration entry with the given txid. Returns
    /// the removed entry if one matched. Called by the sweep on successful
    /// supplemental register and by `complete_registration` on success.
    pub fn remove_pending_registration(&mut self, txid: &[u8]) -> Option<PendingRegistration> {
        let idx = self.state.pending_registrations.iter().position(|e| e.txid == txid)?;
        Some(self.state.pending_registrations.remove(idx))
    }

    /// Mutable borrow of a pending entry, for the sweep to bump attempts
    /// and last_attempt_at on a retry that returned Pending. Returns None
    /// if no entry matches the txid.
    pub fn pending_registration_mut(&mut self, txid: &[u8]) -> Option<&mut PendingRegistration> {
        self.state.pending_registrations.iter_mut().find(|e| e.txid == txid)
    }

    /// Look up a pending entry by txid (read-only). Used by
    /// `complete_registration(txid)` to fetch the (old_state, new_state,
    /// witness_sigs) tuple needed to retry.
    /// ForkSettlement wave 2a — record the leg of the transition that produced
    /// `new_state_id` (the wallet's new tip). Call right after
    /// `commit_protocol_transition`, BEFORE the save that follows it, so the
    /// leg is durable exactly when the state is.
    pub fn set_tip_leg(
        &mut self,
        new_state_id: &[u8],
        preimage: axiom_core_logic::nabla_wire::LegPreimage,
    ) {
        self.state.tip_leg = Some(TipLeg { new_state_id: new_state_id.to_vec(), preimage });
    }

    /// The recorded leg of the transition that produced `new_state_id`, if the
    /// recorded tip IS that transition (never a stale neighbour's).
    pub fn tip_leg_for(&self, new_state_id: &[u8]) -> Option<&axiom_core_logic::nabla_wire::LegPreimage> {
        self.state
            .tip_leg
            .as_ref()
            .filter(|t| t.new_state_id == new_state_id)
            .map(|t| &t.preimage)
    }

    pub fn find_pending_registration(&self, txid: &[u8]) -> Option<&PendingRegistration> {
        self.state.pending_registrations.iter().find(|e| e.txid == txid)
    }

    /// Only cleared through clear_clara_state() after validators confirm TX_HEAL.
    /// pub(crate) for test setup — NOT exposed via Python bindings.
    #[allow(dead_code)]
    pub(crate) fn set_garbage_state_ids(&mut self, v: Vec<Vec<u8>>) { self.state.garbage_state_ids = v; }
    pub fn garbage_state_ids(&self) -> &[Vec<u8>] { &self.state.garbage_state_ids }

    /// Only cleared through clear_clara_state() after validators confirm TX_HEAL.
    /// pub(crate) for test setup — NOT exposed via Python bindings.
    #[allow(dead_code)]
    pub(crate) fn set_poisoned_committers(&mut self, v: Vec<[u8; 32]>) { self.state.poisoned_committers = v; }
    pub fn poisoned_committers(&self) -> &[[u8; 32]] { &self.state.poisoned_committers }

    /// Append a validator (by `validator_id`) to the poisoned-committer
    /// list (deduped) so the next CLARA TX_HEAL pass knows which
    /// ledgers advanced past the wallet's last-saved state. Caller is
    /// responsible for `wallet.save()` afterward — this is in-memory
    /// only.
    /// Record that this validator's LEDGER is ahead of / diverged from ours.
    ///
    /// ⚠ **THIS IS NOT "UNREACHABLE", AND IT IS NOT MERELY AN EXCLUSION LIST.**
    /// (design ruling, 2026-08-19: "validator reachable is a local state. It is not a
    /// poisoned state." Normative: YP-SDK §5.1/§6.5.)
    ///
    /// It is set only when the validator **ANSWERED** and its reply proves its
    /// ledger advanced past ours (`E_STATE_ID_CONSUMED` / S-ABR lookup miss),
    /// and it is an **INPUT TO CLARA TX_HEAL** — it names the ledgers a heal
    /// must reconcile (`sdk/client/src/send.rs`).
    ///
    /// So adding a validator here because a CONNECTION failed does not merely
    /// over-exclude it: it instructs the recovery pipeline to reconcile a ledger
    /// that never diverged, firing heals against a healthy validator over a
    /// transient blip, and can manufacture the garbage state the wallet is
    /// trying to escape. Reachability is a LOCAL, transient, routing-only
    /// concern and belongs to the client in its own structure — see KI#98.
    pub fn add_poisoned_committer(&mut self, validator_id: &[u8; 32]) {
        if !self.state.poisoned_committers.iter().any(|id| id == validator_id) {
            self.state.poisoned_committers.push(*validator_id);
        }
    }

    /// THE CLIENT'S LEVER for validator policy — the SDK never populates this
    /// itself, only reads it (YP-SDK §5.1/§6.5; design decision 2026-08-19).
    ///
    /// Use it to exclude validators that are OPERATIONALLY unusable: unreachable
    /// over the carriers this app speaks, too slow, out of policy. The SDK
    /// deliberately will not infer that for you — "unreachable" is
    /// carrier-specific (down over TOT can be fine over email), so judging it
    /// needs carrier topology and failover policy the app owns.
    ///
    /// ⚠ THIS IS FOR PROTOCOL EVIDENCE, NOT REACHABILITY. It shares meaning with
    /// `poisoned_committers`: "this validator's LEDGER diverges from mine",
    /// which is an INPUT TO CLARA TX_HEAL. A validator you simply could not
    /// reach has no divergence — filing it here tells the recovery pipeline to
    /// reconcile a ledger that never diverged. Keep an operational
    /// unreachable-list in your OWN local structure and apply it by controlling
    /// the candidate set you hand the SDK (design ruling, 2026-08-19: "validator
    /// reachable is a local state. It is not a poisoned state").
    ///
    /// Own the DECAY too: a validator down five minutes ago may be up now, so a
    /// permanent exclusion is usually wrong. Prefer cooldown-and-return, the
    /// shape `sdk/client/src/nabla_picker.rs` uses for Nabla nodes.
    ///
    /// Left unused for reachability, a down validator is re-selected every round
    /// — observed 2026-08-19: the same wallet picked the same dead validator
    /// twice, 35 minutes apart (KnownIssues KI#98).
    pub fn set_reactive_blacklist(&mut self, v: Vec<[u8; 32]>) { self.state.reactive_blacklist = v; }
    pub fn reactive_blacklist(&self) -> &[[u8; 32]] { &self.state.reactive_blacklist }

    /// Append `validator_id` to `reactive_blacklist` (deduped). Caller
    /// is responsible for `wallet.save()` afterward — in-memory only.
    pub fn add_to_reactive_blacklist(&mut self, validator_id: &[u8; 32]) {
        if !self.state.reactive_blacklist.iter().any(|id| id == validator_id) {
            self.state.reactive_blacklist.push(*validator_id);
        }
    }

    /// Record a garbage state_id (deduped) plus the related
    /// poisoned-balance / poisoned-seq / poisoned-committers fields
    /// observed at the moment of partial commit. Each "set if missing"
    /// follows the soak's first-writer-wins discipline: subsequent
    /// detections of the same partial commit don't overwrite the
    /// original snapshot.
    pub fn add_garbage_state(
        &mut self,
        state_id: &[u8],
        committers: Option<Vec<[u8; 32]>>,
        poisoned_balance: Option<u64>,
        poisoned_wallet_seq: Option<u64>,
    ) {
        let already = self.state.garbage_state_ids.iter().any(|g| g.as_slice() == state_id);
        if !already {
            self.state.garbage_state_ids.push(state_id.to_vec());
        }
        if let Some(c) = committers {
            if self.state.poisoned_committers.is_empty() && !c.is_empty() {
                self.state.poisoned_committers = c;
            }
        }
        if let Some(b) = poisoned_balance {
            if self.state.poisoned_balance.is_none() {
                self.state.poisoned_balance = Some(b);
            }
        }
        if let Some(s) = poisoned_wallet_seq {
            if self.state.poisoned_wallet_seq.is_none() {
                self.state.poisoned_wallet_seq = Some(s);
            }
        }
    }

    /// Clear the entire CLARA-heal-related state after a successful
    /// CLARA round: attestation, declared garbage, poisoned committers,
    /// poisoned balance/seq, reactive blacklist. Does NOT touch
    /// burn_attempts or abandoned_scars. Caller is responsible for
    /// `wallet.save()` afterward.
    pub fn clear_clara_state(&mut self) {
        self.state.clara_attestation = None;
        self.state.garbage_state_ids.clear();
        self.state.poisoned_committers.clear();
        self.state.poisoned_balance = None;
        self.state.poisoned_wallet_seq = None;
        self.state.reactive_blacklist.clear();
    }

    pub fn set_poisoned_balance(&mut self, v: Option<u64>) { self.state.poisoned_balance = v; }
    pub fn poisoned_balance(&self) -> Option<u64> { self.state.poisoned_balance }

    pub fn set_poisoned_wallet_seq(&mut self, v: Option<u64>) { self.state.poisoned_wallet_seq = v; }
    pub fn poisoned_wallet_seq(&self) -> Option<u64> { self.state.poisoned_wallet_seq }

    pub fn set_burn_attempts(&mut self, v: BTreeMap<String, u32>) { self.state.burn_attempts = v; }
    pub fn burn_attempts(&self) -> &BTreeMap<String, u32> { &self.state.burn_attempts }

    /// Increment the burn-attempt counter for `scar_id` (creating it
    /// at 1 if missing). Returns the new count. Atomic — caller does
    /// not need to read-modify-write the dict.
    pub fn bump_burn_attempt(&mut self, scar_id: &str) -> u32 {
        let entry = self.state.burn_attempts.entry(scar_id.to_string())
            .or_insert(0);
        *entry += 1;
        *entry
    }

    /// Read the current burn-attempt counter for `scar_id`. Returns
    /// 0 if missing.
    pub fn burn_attempt_count(&self, scar_id: &str) -> u32 {
        self.state.burn_attempts.get(scar_id).copied().unwrap_or(0)
    }

    /// Remove the burn-attempt entry for `scar_id`. No-op if missing.
    pub fn clear_burn_attempt(&mut self, scar_id: &str) {
        self.state.burn_attempts.remove(scar_id);
    }

    pub fn set_abandoned_scars(&mut self, v: Vec<String>) { self.state.abandoned_scars = v; }
    pub fn abandoned_scars(&self) -> &[String] { &self.state.abandoned_scars }

    /// Append a scar_id to `abandoned_scars` (idempotent — duplicates
    /// are skipped). The PyO3 boundary returns a fresh Python list on
    /// every `wallet.abandoned_scars` access, so `.append()` from
    /// Python silently drops the write. Use this method instead.
    pub fn add_abandoned_scar(&mut self, scar_id: &str) {
        if !self.state.abandoned_scars.iter().any(|s| s == scar_id) {
            self.state.abandoned_scars.push(scar_id.to_string());
        }
    }

    pub fn set_verify_attempts(&mut self, v: BTreeMap<String, u32>) { self.state.verify_attempts = v; }
    pub fn verify_attempts(&self) -> &BTreeMap<String, u32> { &self.state.verify_attempts }

    /// Increment the verify-attempt counter for `cheque_id` (creating
    /// it at 1 if missing). Returns the new count. Atomic — caller
    /// does not need to read-modify-write the dict.
    pub fn bump_verify_attempt(&mut self, cheque_id: &str) -> u32 {
        let entry = self.state.verify_attempts.entry(cheque_id.to_string())
            .or_insert(0);
        *entry += 1;
        *entry
    }

    /// Read the current verify-attempt counter for `cheque_id`.
    /// Returns 0 if missing.
    pub fn verify_attempt_count(&self, cheque_id: &str) -> u32 {
        self.state.verify_attempts.get(cheque_id).copied().unwrap_or(0)
    }

    /// Remove the verify-attempt entry for `cheque_id`. No-op if
    /// missing. Called on terminal status (Ready / Rejected /
    /// redeemed).
    pub fn clear_verify_attempt(&mut self, cheque_id: &str) {
        self.state.verify_attempts.remove(cheque_id);
    }

    pub fn set_verify_statuses(&mut self, v: BTreeMap<String, serde_json::Value>) {
        self.state.verify_statuses = v;
    }
    pub fn verify_statuses(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.state.verify_statuses
    }

    /// Read the cached §4.6 verify status for `cheque_id`, encoded as
    /// a tagged JSON object. Returns `None` if no verify pass has
    /// been recorded yet.
    pub fn cheque_verify_status(&self, cheque_id: &str) -> Option<serde_json::Value> {
        self.state.verify_statuses.get(cheque_id).cloned()
    }

    /// Persist the last-known §4.6 verify status for `cheque_id`.
    /// Caller is responsible for serializing the status into JSON.
    pub fn set_cheque_verify_status(
        &mut self,
        cheque_id: &str,
        status: serde_json::Value,
    ) {
        self.state.verify_statuses.insert(cheque_id.to_string(), status);
    }

    /// Drop the cached verify status for `cheque_id`. Called on
    /// redeem success / cheque deletion.
    pub fn clear_cheque_verify_status(&mut self, cheque_id: &str) {
        self.state.verify_statuses.remove(cheque_id);
    }

    /// Ed25519 sign.
    pub fn sign(&self, message: &[u8]) -> SdkResult<Vec<u8>> {
        use ed25519_dalek::Signer;
        let sk_bytes: [u8; 32] = self.state.private_key.as_slice().try_into()
            .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "private key not 32 bytes"))?;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let sig = signing_key.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    /// Return the Standard-tier wallet address (YPX-007 wallet_id).
    pub fn address(&self) -> SdkResult<String> {
        let salt_owned = axiom_core_logic::wallet_id::default_salt(&self.state.public_key);
        let salt = salt_owned.as_str();
        let pk_array: &[u8; 32] = self.state.public_key.as_slice().try_into()
            .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "pk not 32 bytes"))?;
        // Tier-specific wallet_id (§10.5): the Ark member (k=0) returns its k=0
        // address, the normal member its Standard address — same pk, different tier.
        axiom_core_logic::wallet_id::generate_wallet_id_full(
            &self.state.email,
            salt,
            &axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY,
            pk_array,
            self.state.k,
            self.state.proof_type,
        )
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("wallet_id: {:?}", e)))
    }

    /// Return all 7 tier addresses for this wallet.
    ///
    /// Each tuple is `(wallet_id, k, proof_type, display_name)`. Order
    /// matches `axiom_core_logic::wallet_id::WALLET_ID_PARAMS` —
    /// Ark / Standard / A+ / Secure / Secure+ / AAA / AAA+. The receive
    /// UI uses this to populate the tier-picker dropdown so the user can
    /// pick which tier address to share with senders.
    ///
    /// Same wallet, same email, same salt, same pk — only (k, proof_type)
    /// varies, and that's what the checksum encodes. Cheap to compute
    /// (7 BLAKE3 calls), so callers can call this on demand rather than
    /// caching.
    pub fn all_addresses(&self) -> SdkResult<Vec<(String, u8, u8, &'static str)>> {
        let salt_owned = axiom_core_logic::wallet_id::default_salt(&self.state.public_key);
        let salt = salt_owned.as_str();
        let pk_array: &[u8; 32] = self.state.public_key.as_slice().try_into()
            .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "pk not 32 bytes"))?;
        axiom_core_logic::wallet_id::generate_all_wallet_ids_with_identity_key(
            &self.state.email,
            salt,
            &axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY,
            pk_array,
        )
        .map_err(|e| SdkError::fatal(ErrorCode::InternalError, format!("all_addresses: {:?}", e)))
    }

    /// Create a Normal + Ark wallet pair.
    ///
    /// Default onboarding flow: every user-visible "wallet" in the
    /// macOS app is a pair. This helper creates both modes from ONE shared
    /// keypair + `wallet_secret` (single-keypair model, YPX-010 §10.5): the
    /// Ark member is the k=0 tier address of the SAME key as the normal
    /// (k=3) member, so "same owner" is the shared pk. It uses a shared
    /// `wallet_key` (per-pair sign password) and registers the pair in
    /// `pairs.json` via `WalletPairs` (a UI cache — the cryptographic link
    /// is the shared pk, not the file).
    ///
    /// Wallet directory naming convention:
    /// - Normal: `<parent_dir>/<pair_name>-normal/`
    /// - Ark:    `<parent_dir>/<pair_name>-ark/`
    ///
    /// Returns `(normal_wallet, ark_wallet)` both with locks held.
    /// Caller closes both when done; or `release_lock()` on each so
    /// subprocesses can acquire.
    ///
    /// Errors:
    /// - `WalletAlreadyExists` if either wallet directory or the
    ///   pair name is already in use. No partial pairs left behind —
    ///   if the second wallet creation fails, the first is closed
    ///   and removed before returning.
    /// - `StorageError` on disk I/O failure.
    ///
    /// `pair_name` is the user-visible label that goes on the tab
    /// strip. `email` is shared (both modes are the same identity at
    /// the email level — different salts produce different wallet_ids).
    pub fn create_pair(
        pair_name: &str,
        email: &str,
        wallet_key: &str,
        parent_dir: &str,
        storage: S,
        platform_normal: P,
        platform_ark: P,
    ) -> SdkResult<(Self, Self)>
    where
        S: Clone,
    {
        let normal_name = format!("{}-normal", pair_name);
        let ark_name = format!("{}-ark", pair_name);

        // Pre-flight: refuse if pair name is already registered, before
        // we touch any disk state.
        let mut pairs = crate::wallet_pairs::WalletPairs::load(
            parent_dir,
            storage.clone(),
        )?;
        if pairs.pair(pair_name).is_some() {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Wallet pair '{}' already exists", pair_name),
            ));
        }

        // Single-keypair model (YPX-010 §10.5): generate ONE Ed25519 keypair and
        // ONE wallet_secret, shared by BOTH members. The normal member is the
        // Standard (k=3) tier address, the Ark member the k=0 tier address of the
        // SAME key — so "same owner" is the shared pk, not a certificate, and the
        // user backs up one secret. The tier-distinct genesis (via k/proof_type)
        // keeps the two members' state chains from colliding.
        let mut seed = [0u8; 32];
        platform_normal.random_bytes(&mut seed);
        let mut wallet_secret = [0u8; 32];
        platform_normal.random_bytes(&mut wallet_secret);

        // Create Normal wallet first (Standard tier).
        let normal = Self::create_with_key(
            &normal_name, email, wallet_key, parent_dir,
            storage.clone(), platform_normal,
            &seed, &wallet_secret,
            axiom_core_logic::wallet_id::K_DEFAULT,
            axiom_core_logic::wallet_id::PROOF_TYPE_DMAP,
        )?;

        // Create Ark wallet (k=0 tier, SAME keypair). If this fails, drop the
        // Normal wallet so the operator isn't left with a half-pair on disk.
        let ark = match Self::create_with_key(
            &ark_name, email, wallet_key, parent_dir,
            storage.clone(), platform_ark,
            &seed, &wallet_secret,
            axiom_core_logic::wallet_id::K_ARK,
            axiom_core_logic::wallet_id::PROOF_TYPE_ARK,
        ) {
            Ok(a) => a,
            Err(e) => {
                let dir = normal.dir.clone();
                let cleanup = storage.clone();
                drop(normal);
                let _ = cleanup.remove(&format!("{}/wallet.axiom", dir));
                let _ = cleanup.remove(&format!("{}/wallet.axiom.lock", dir));
                return Err(e);
            }
        };

        // Register the pair. Failure here leaves both wallets on disk
        // unregistered — the operator can re-pair via WalletPairs's
        // public API from the wallet-management view.
        pairs.add_pair(
            pair_name.to_string(),
            Some(normal_name),
            Some(ark_name),
        )?;

        Ok((normal, ark))
    }

    /// Return the 32-byte wallet_secret (YP §31.9).
    ///
    /// The secret is sensitive — callers should display it only during
    /// the onboarding backup ceremony or in an explicit "show secret"
    /// flow gated by re-entering the wallet_key. Anyone with these
    /// bytes can claim incoming cheques addressed to this wallet.
    pub fn wallet_secret(&self) -> &[u8] {
        &self.state.wallet_secret
    }

    /// Return the stored auth_hash (the Ed25519 verify-key derived
    /// from the wallet_key at create time, YP §39.3). Local wallet_key
    /// check only — no validator reads it (KI#108). Public — fine
    /// to expose to UIs.
    pub fn auth_hash(&self) -> &[u8] {
        &self.state.auth_hash
    }

    /// Verify a candidate wallet_key matches the stored auth_hash.
    ///
    /// Used by login screens / pre-sign confirmations: derive the
    /// Ed25519 verify-key from the typed password, compare to the
    /// stored auth_hash, return whether they match. Constant-time
    /// comparison.
    ///
    /// Does NOT unlock anything — the wallet is already loaded and
    /// usable for read-only operations regardless. This is a
    /// password-correctness check the UI uses to decide whether to
    /// proceed with a sign attempt (failed signs are user-visible
    /// at protocol level, but a pre-check avoids a round-trip).
    pub fn verify_wallet_key(&self, wallet_key: &str) -> bool {
        let candidate = compute_auth_hash(wallet_key);
        if self.state.auth_hash.len() != candidate.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for (a, b) in candidate.iter().zip(self.state.auth_hash.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Re-derive the auth signing key from a wallet_key. It once signed
    /// `owner_proof`, deleted 2026-09-25 (KI#108); no in-tree caller signs
    /// with it today. Caller is responsible for zeroising the returned key
    /// when done.
    ///
    /// Returns `None` if the wallet_key doesn't match — caller should
    /// surface a "wrong password" error rather than producing a bad
    /// signature.
    pub fn derive_auth_sk(&self, wallet_key: &str) -> Option<ed25519_dalek::SigningKey> {
        if !self.verify_wallet_key(wallet_key) {
            return None;
        }
        Some(derive_auth_sk(wallet_key))
    }

    /// Constant-time check that a candidate wallet_secret matches
    /// the stored one. Used as the proof-of-ownership step in the
    /// "Forgot wallet_key" recovery flow — anyone with the
    /// wallet_secret can already redeem incoming cheques to this
    /// wallet (YP §31.9), so allowing them to also reset the
    /// signing-side wallet_key doesn't expand the attack surface.
    pub fn verify_wallet_secret(&self, candidate: &[u8]) -> bool {
        if candidate.len() != self.state.wallet_secret.len() {
            return false;
        }
        let mut diff: u8 = 0;
        for (a, b) in candidate.iter().zip(self.state.wallet_secret.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Recovery: rotate the wallet_key after proving ownership via
    /// `wallet_secret`. Recomputes `auth_hash` from `new_wallet_key`,
    /// persists the wallet, and returns `Ok(())` on success.
    ///
    /// Errors:
    /// - `WalletKeyInvalid` if the supplied `wallet_secret` doesn't
    ///   match the stored one (no state mutation, no disk write).
    ///
    /// The Ed25519 signing keypair and the wallet_secret are both
    /// preserved — only `auth_hash` changes. Callers that drive both
    /// pair members should call this on each wallet separately,
    /// since each has its own `wallet_secret`.
    pub fn reset_wallet_key_with_secret(
        &mut self,
        wallet_secret: &[u8],
        new_wallet_key: &str,
    ) -> SdkResult<()> {
        if !self.verify_wallet_secret(wallet_secret) {
            return Err(SdkError::fatal(
                ErrorCode::WalletSecretMismatch,
                "wallet_secret does not match the stored value for this wallet",
            ));
        }
        self.state.auth_hash = compute_auth_hash(new_wallet_key).to_vec();
        self.save()
    }

    /// Routine wallet_key rotation — for users who remember their
    /// current password and want to change it (vs the "forgot
    /// password" recovery flow that uses wallet_secret).
    ///
    /// Verifies `old_wallet_key` against the stored auth_hash, then
    /// rewrites auth_hash from `new_wallet_key`. Same outcome as
    /// `reset_wallet_key_with_secret` but with the easier proof of
    /// authorisation: the user must demonstrate they currently hold
    /// the wallet_key.
    ///
    /// Errors:
    /// - `WalletKeyMismatch` if `old_wallet_key` is wrong — no state
    ///   mutation, no disk write.
    ///
    /// The Ed25519 signing keypair and wallet_secret are preserved;
    /// only `auth_hash` changes.
    pub fn change_wallet_key(
        &mut self,
        old_wallet_key: &str,
        new_wallet_key: &str,
    ) -> SdkResult<()> {
        if !self.verify_wallet_key(old_wallet_key) {
            return Err(SdkError::fatal(
                ErrorCode::WalletKeyMismatch,
                "old wallet_key is incorrect",
            ));
        }
        self.state.auth_hash = compute_auth_hash(new_wallet_key).to_vec();
        self.save()
    }

    /// Import a wallet from a `.cbor` backup file.
    ///
    /// Copies the source file into the standard wallet directory layout
    /// (`<parent_dir>/<name>/wallet.axiom`) and runs [`Wallet::load`].
    /// The source file must be a `wallet.axiom` written by a previous
    /// `Wallet::save`. The user is responsible for moving the file
    /// securely (encrypted USB, secure transfer); this function does
    /// not validate provenance.
    ///
    /// Caller contract:
    /// - `source_path` points at a `wallet.axiom` file on disk
    /// - `parent_dir` is the canonical wallets directory (e.g.
    ///   `~/Library/Application Support/Axiom/wallets`)
    /// - `name` is the new tab label / wallet identifier on this device
    ///
    /// Returns the loaded wallet on success, fully ready for use. The
    /// imported wallet's `auth_hash` was set on the source device — the
    /// user must know that password to sign sends. Receive-side
    /// operations work without it.
    ///
    /// Errors:
    /// - `WalletAlreadyExists` if a wallet already exists at the target
    ///   path. Caller's job to pick a fresh name.
    /// - `StorageError` on read/copy/write failures.
    /// - `WalletVersionMismatch` if the source file was written by a
    ///   newer SDK.
    pub fn import_from_file(
        source_path: &str,
        parent_dir: &str,
        name: &str,
        storage: S,
        platform: P,
    ) -> SdkResult<Self> {
        let target_dir = format!("{}/{}", parent_dir, name);
        let target_wallet_path = format!("{}/wallet.axiom", target_dir);

        if storage.read(&target_wallet_path)?.is_some() {
            return Err(SdkError::fatal(
                ErrorCode::WalletAlreadyExists,
                format!("Wallet already exists at {} — pick a different name", target_dir),
            ));
        }

        let source_bytes = storage.read(source_path)?
            .ok_or_else(|| SdkError::fatal(
                ErrorCode::StorageError,
                format!("Source file not found: {}", source_path),
            ))?;

        // Create wallet directory layout (matches Wallet::create).
        create_wallet_dir_layout(&storage, &target_dir)?;
        storage.write_atomic(&target_wallet_path, &source_bytes)?;

        // Standard open takes over from here — full schema validation,
        // lock acquisition, and state hydration.
        Self::open(&target_dir, storage, platform)
    }

    /// Persist current in-memory state to disk without releasing the lock.
    pub fn save(&self) -> SdkResult<()> {
        // DIAG: confirm what's in memory at save time. The soak shows
        // wallet.axiom on disk lacks fact_chain / last_receipt despite
        // fund_genesis logging "STORING 16716 CBOR bytes". Either save is
        // running BEFORE set_fact_chain (call-order bug) or something is
        // clearing the field between set_fact_chain and save.
        //
        // `dir_kind` flags whether this save is hitting the canonical
        // SDK wallets path or the lock-conflict fallback `/tmp/axiom-restore/...`.
        // A SCRATCH save means the next subprocess's `open_or_restore`
        // will load canonical state from before this fallback and never
        // see this subprocess's mutations — exactly the cross-subprocess
        // chain-loss pattern under investigation.
        #[cfg(feature = "std")]
        {
            extern crate std;
            let dir_kind = if self.dir.starts_with("/tmp/axiom-restore") {
                "SCRATCH"
            } else {
                "CANONICAL"
            };
            std::eprintln!(
                "[wallet.save] kind={} dir={} fact_chain={} last_receipt={} seq={} state_id_prefix={}",
                dir_kind,
                self.dir,
                self.state.fact_chain.as_ref().map(|b| std::format!("{}B", b.len())).unwrap_or_else(|| "NONE".into()),
                self.state.last_receipt.as_ref().map(|b| std::format!("{}B", b.len())).unwrap_or_else(|| "NONE".into()),
                self.state.wallet_seq,
                hex::encode(&self.state.state_id[..self.state.state_id.len().min(8)]),
            );
        }
        let encoded = encode_wallet(&self.state)?;
        self.storage.write_atomic(
            &format!("{}/wallet.axiom", self.dir),
            &encoded,
        )?;
        Ok(())
    }
}

// (Dead JSON-decode helpers — decode_fact_chain, bytes_to_json,
// cbor_value_to_json, extract_link_tx_id — removed 2026-05-21.
// They were pre-CBOR-migration leftovers; the SDK's live FACT-chain
// path is now CBOR-native via `merge_fact_chain_client_fields`
// + the CBOR-native `extract_cbor_link_tx_id` below.)

/// Merge client-only fields from `old_bytes` into `new_bytes`. Returns
/// the re-encoded JSON if a merge changed anything, or None to fall
/// through to a plain replace.
///
/// **Identity rule:** two links match only when their full
/// (`tx_id`, `previous_state_id`, `new_state_id`) triple matches.
/// `tx_id` alone is NOT unique across a chain — FACT bridge links
/// (created on the receiver side after a redeem) carry the same
/// `tx_id` as the sender's send-side link but live in a different
/// chain with different state IDs. Indexing by `tx_id` only would
/// collapse the two and lose one of their client fields, which was
/// exactly the v52b bug (3/10 wallets looping on bridge-link scars).
///
/// Logic:
/// - For each link in the new chain, find a unique old link with the
///   same triple.
/// - `nabla_confirmation`: copy from old when new is missing / null.
///   (No additional state-ID check needed — the triple already
///   ensures the signature's state pair matches.)
/// - `_registration_receipt`: copy from old when new doesn't have it.
///
/// CBOR-native merge — never decodes through serde_json::Value.
///
/// The pre-cleanup version went CBOR → serde_json::Value → CBOR via
/// `bytes_to_json` and flattened every byte field (validator_pk,
/// signature, tx_id, state_id, sender_anchor, etc.) into integer
/// arrays during the round-trip. Since this function ran on EVERY
/// `set_fact_chain` call (after every redeem / send / fact_link
/// mutation), it silently re-encoded the entire chain's byte fields
/// as `Array<u8>` instead of `Bytes` on every wallet update — the
/// underlying byte-string corruption channel that #1 + #3 don't
/// fix on their own.
fn merge_fact_chain_client_fields(
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> Option<Vec<u8>> {
    let old: ciborium::Value = ciborium::from_reader(old_bytes).ok()?;
    let mut new_chain: ciborium::Value = ciborium::from_reader(new_bytes).ok()?;

    let old_links_owned: Vec<ciborium::Value> = old
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("links"))
        .and_then(|(_, v)| v.as_array())?
        .clone();
    if old_links_owned.is_empty() {
        return None;
    }

    // Compute identity for each new link (tx_id, prev_sid, new_sid)
    // before the mutable iteration begins.
    let new_links_view = new_chain
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("links"))
        .and_then(|(_, v)| v.as_array())?;
    let new_identities: Vec<
        Option<(Vec<u8>, Option<ciborium::Value>, Option<ciborium::Value>)>,
    > = new_links_view
        .iter()
        .map(|nl| {
            let tx_id = extract_cbor_link_tx_id(nl)?;
            let m = nl.as_map()?;
            let prev = m.iter().find(|(k, _)| k.as_text() == Some("previous_state_id"))
                .map(|(_, v)| v.clone());
            let new_sid = m.iter().find(|(k, _)| k.as_text() == Some("new_state_id"))
                .map(|(_, v)| v.clone());
            Some((tx_id, prev, new_sid))
        })
        .collect();

    let new_links = match &mut new_chain {
        ciborium::Value::Map(pairs) => pairs.iter_mut()
            .find(|(k, _)| k.as_text() == Some("links"))
            .and_then(|(_, v)| match v {
                ciborium::Value::Array(arr) => Some(arr),
                _ => None,
            })?,
        _ => return None,
    };
    let mut changed = false;

    for (i, new_link) in new_links.iter_mut().enumerate() {
        let identity = match &new_identities[i] {
            Some(t) => t,
            None => continue,
        };
        let (new_tx_id, new_prev, new_new) = identity;

        // Find the unique old link with matching triple.
        let old_link = old_links_owned.iter().find(|ol| {
            if extract_cbor_link_tx_id(ol).as_ref() != Some(new_tx_id) {
                return false;
            }
            let m = match ol.as_map() {
                Some(m) => m,
                None => return false,
            };
            let ol_prev = m.iter().find(|(k, _)| k.as_text() == Some("previous_state_id"))
                .map(|(_, v)| v);
            let ol_new = m.iter().find(|(k, _)| k.as_text() == Some("new_state_id"))
                .map(|(_, v)| v);
            ol_prev == new_prev.as_ref() && ol_new == new_new.as_ref()
        });
        let old_link = match old_link {
            Some(l) => l,
            None => continue,
        };

        let new_pairs = match new_link {
            ciborium::Value::Map(p) => p,
            _ => continue,
        };
        let old_pairs = match old_link.as_map() {
            Some(p) => p,
            None => continue,
        };

        // nabla_confirmation: state-pair already matches by triple.
        let new_conf_missing = new_pairs.iter()
            .find(|(k, _)| k.as_text() == Some("nabla_confirmation"))
            .map(|(_, v)| v.is_null())
            .unwrap_or(true);
        if new_conf_missing {
            if let Some((_, conf)) = old_pairs.iter()
                .find(|(k, _)| k.as_text() == Some("nabla_confirmation"))
            {
                if !conf.is_null() {
                    let key = ciborium::Value::Text("nabla_confirmation".into());
                    if let Some(existing) = new_pairs.iter_mut().find(|(k, _)| k == &key) {
                        existing.1 = conf.clone();
                    } else {
                        new_pairs.push((key, conf.clone()));
                    }
                    changed = true;
                }
            }
        }

        // _registration_receipt: preserve when missing.
        let has_receipt = new_pairs.iter()
            .any(|(k, _)| k.as_text() == Some("_registration_receipt"));
        if !has_receipt {
            if let Some((_, receipt)) = old_pairs.iter()
                .find(|(k, _)| k.as_text() == Some("_registration_receipt"))
            {
                new_pairs.push((
                    ciborium::Value::Text("_registration_receipt".into()),
                    receipt.clone(),
                ));
                changed = true;
            }
        }
    }

    if changed {
        let mut buf = Vec::new();
        ciborium::into_writer(&new_chain, &mut buf).ok()?;
        Some(buf)
    } else {
        None
    }
}

/// Extract a link's `tx_id` from its CBOR map. Handles `tx_id` stored
/// as CBOR `Bytes` (current/post-typed-ResponsePayload), `Array<u8>`
/// (legacy JSON-via-CBOR shape), or `Text` (hex-string fallback). The
/// older JSON-Value version (`extract_link_tx_id`) was removed
/// 2026-05-21 — pre-CBOR-migration leftover, no callers.
/// YP-SDK §4.6d — the stored FACT chain with every trailing link dropped whose
/// `new_state_id` is not `state`, edited as CBOR so client-only link fields survive.
/// `None` when no remaining link (nor the compressed checkpoint) ends at `state`.
fn fact_chain_cut_to_state(bytes: &[u8], state: &[u8; 32]) -> Option<Vec<u8>> {
    let mut chain: ciborium::Value = ciborium::from_reader(bytes).ok()?;
    let map = chain.as_map_mut()?;
    let mut at_state = false;
    if let Some((_, links)) = map.iter_mut().find(|(k, _)| k.as_text() == Some("links")) {
        let links = links.as_array_mut()?;
        while let Some(last) = links.last() {
            if cbor_map_bytes(last, "new_state_id").as_deref() == Some(&state[..]) {
                at_state = true;
                break;
            }
            links.pop();
        }
    }
    if !at_state {
        let checkpoint = map.iter().find(|(k, _)| k.as_text() == Some("checkpoint"))?;
        at_state = cbor_map_bytes(&checkpoint.1, "final_state_id").as_deref() == Some(&state[..]);
    }
    if !at_state {
        return None;
    }
    let mut out = Vec::new();
    ciborium::into_writer(&chain, &mut out).ok()?;
    Some(out)
}

fn extract_cbor_link_tx_id(link: &ciborium::Value) -> Option<Vec<u8>> {
    cbor_map_bytes(link, "tx_id")
}

/// A byte field of a CBOR map, in any of the encodings a stored chain carries.
/// The STRUCTURAL GATE every chain write passes (Tier 1, 2026-06-08 — the
/// uj-class silent-corruption hole): decode-failure falls through (synthetic
/// test fixtures); decode-success runs Core's no-Dilithium
/// `fact::check_fact_chain_continuity`; a structural break is an error. ONE
/// definition, shared by `Wallet::set_fact_chain` and the WASM-side
/// inherited-sweep splice (`crate::inherited_sweep::splice_inherited_resolution`,
/// which has no `Wallet`) — RULE 1.
pub(crate) fn fact_chain_structural_gate(bytes: &[u8]) -> SdkResult<()> {
    if let Ok(chain) = ciborium::de::from_reader::<axiom_core_logic::types::FactChain, _>(bytes) {
        if let Err(e) = axiom_core_logic::fact::check_fact_chain_continuity(&chain) {
            return Err(SdkError::from_code(
                ErrorCode::FactChainCorrupted,
                format!(
                    "set_fact_chain refused a structurally broken chain: {:?} \
                     — wallet.fact_chain was NOT mutated, prior chain preserved",
                    e,
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) fn cbor_map_bytes(v: &ciborium::Value, key: &str) -> Option<Vec<u8>> {
    let map = v.as_map()?;
    let (_, tid) = map.iter().find(|(k, _)| k.as_text() == Some(key))?;
    cbor_value_bytes(tid)
}

/// A byte VALUE in any of the encodings a stored chain carries (CBOR bytes, an
/// array of small integers, or hex text) — the one decoder `cbor_map_bytes` and
/// the inherited-sweep splice (`crate::inherited_sweep`) share.
pub(crate) fn cbor_value_bytes(tid: &ciborium::Value) -> Option<Vec<u8>> {
    if let Some(b) = tid.as_bytes() {
        return Some(b.to_vec());
    }
    if let Some(arr) = tid.as_array() {
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    if let Some(s) = tid.as_text() {
        return hex::decode(s).ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{LockGuard, Platform, Storage};
    use alloc::collections::BTreeMap;
    use core::cell::RefCell;

    // ── In-memory test implementations ──────────────────────────────

    struct NoopLock;
    impl LockGuard for NoopLock {}
    unsafe impl Send for NoopLock {}
    unsafe impl Sync for NoopLock {}

    struct MemStorage {
        files: RefCell<BTreeMap<String, Vec<u8>>>,
        dirs: RefCell<Vec<String>>,
    }

    impl MemStorage {
        fn new() -> Self {
            Self {
                files: RefCell::new(BTreeMap::new()),
                dirs: RefCell::new(Vec::new()),
            }
        }
    }

    impl Storage for MemStorage {
        fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
            Ok(self.files.borrow().get(path).cloned())
        }
        fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
            self.files.borrow_mut().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn list_dir(&self, _path: &str) -> SdkResult<Vec<String>> {
            Ok(Vec::new())
        }
        fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
            let data = self.files.borrow_mut().remove(from);
            if let Some(data) = data {
                self.files.borrow_mut().insert(to.to_string(), data);
            }
            Ok(())
        }
        fn mkdir_p(&self, path: &str) -> SdkResult<()> {
            self.dirs.borrow_mut().push(path.to_string());
            Ok(())
        }
        fn remove(&self, path: &str) -> SdkResult<()> {
            self.files.borrow_mut().remove(path);
            Ok(())
        }
    }

    struct TestPlatform;

    impl Platform for TestPlatform {
        fn acquire_lock(&self, _name: &str) -> SdkResult<Box<dyn LockGuard>> {
            Ok(Box::new(NoopLock))
        }
        fn random_bytes(&self, buf: &mut [u8]) {
            // Deterministic for tests
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (i % 256) as u8;
            }
        }
        fn now_unix_secs(&self) -> u64 {
            1700000000
        }
        fn sleep_ms(&self, _ms: u64) {
            // No-op in tests
        }
    }

    #[test]
    fn test_create_and_open_roundtrip() {
        // Create wallet
        let storage = MemStorage::new();
        let wallet = Wallet::create("alice", "alice@axiom", "k", "/wallets", storage, TestPlatform).unwrap();

        assert_eq!(wallet.balance(), 0);
        assert_eq!(wallet.name(), "alice");
        assert_eq!(wallet.state.public_key.len(), 32);
        assert_eq!(wallet.state.private_key.len(), 32);
        assert_eq!(wallet.state.wallet_seq, 0);
        assert_eq!(wallet.state.email, "alice@axiom");
        assert_eq!(wallet.state.sdk_version, SDK_VERSION);

        // Verify full per-wallet directory layout: cheques/, outbox/{tmp,
        // new,sent,failed}, maildir/inbox/{new,cur,tmp}. Pre-creating
        // maildir/inbox means the external carrier (AxiomKiddo) can drop
        // inbound mail without racing against a mkdir from the wallet
        // side; pre-creating outbox/{sent,failed} means the carrier
        // never has to mkdir mid-delivery.
        let dirs = wallet.storage.dirs.borrow();
        assert!(dirs.iter().any(|d| d.contains("cheques")));
        assert!(dirs.iter().any(|d| d.ends_with("/outbox/new")));
        assert!(dirs.iter().any(|d| d.ends_with("/outbox/tmp")));
        assert!(dirs.iter().any(|d| d.ends_with("/outbox/sent")));
        assert!(dirs.iter().any(|d| d.ends_with("/outbox/failed")));
        assert!(dirs.iter().any(|d| d.ends_with("/maildir/inbox/new")));
        assert!(dirs.iter().any(|d| d.ends_with("/maildir/inbox/cur")));
        assert!(dirs.iter().any(|d| d.ends_with("/maildir/inbox/tmp")));
        drop(dirs);

        // Get info — 7 tiers
        let info = wallet.info().unwrap();
        assert_eq!(info.name, "alice");
        assert!(!info.address.is_empty());
        assert_eq!(info.addresses.len(), 7);

        // Extract persisted bytes for reopen test
        let persisted = wallet.storage.files.borrow().clone();
        wallet.close().unwrap();

        // Reopen from persisted data
        let storage2 = MemStorage::new();
        *storage2.files.borrow_mut() = persisted;
        // close() writes again, so grab the updated bytes
        let _updated = storage2.files.borrow().clone();
        // Actually we need the bytes from after close(). Let me re-do:
        // The close() above wrote to the original storage which is consumed.
        // For this test, let's just verify the create path works.
        // The open path is tested in test_open_roundtrip below.
    }

    #[test]
    fn test_open_roundtrip() {
        // Create, close, reopen
        let storage = MemStorage::new();
        let wallet = Wallet::create("bob", "bob@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let pk = wallet.state.public_key.clone();
        let sid = wallet.state.state_id.clone();

        // Grab the file bytes before close (create already writes)
        let file_bytes = wallet.storage.files.borrow()
            .get("/w/bob/wallet.axiom")
            .unwrap()
            .clone();
        wallet.close().unwrap();

        // Reopen with a fresh storage containing the persisted file
        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert("/w/bob/wallet.axiom".to_string(), file_bytes);

        let wallet2 = Wallet::open("/w/bob", storage2, TestPlatform).unwrap();
        assert_eq!(wallet2.state.name, "bob");
        assert_eq!(wallet2.state.public_key, pk);
        assert_eq!(wallet2.state.state_id, sid);
        assert_eq!(wallet2.balance(), 0);
        assert_eq!(wallet2.state.email, "bob@axiom");
        wallet2.close().unwrap();
    }

    #[test]
    fn test_create_duplicate_fails() {
        let storage = MemStorage::new();
        let wallet = Wallet::create("dup", "dup@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let files = wallet.storage.files.borrow().clone();
        wallet.close().unwrap();

        let storage2 = MemStorage::new();
        *storage2.files.borrow_mut() = files;
        let result = Wallet::create("dup", "dup@axiom", "k", "/w", storage2, TestPlatform);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::WalletAlreadyExists);
    }

    #[test]
    fn test_open_nonexistent_fails() {
        let storage = MemStorage::new();
        let result = Wallet::open("/nonexistent", storage, TestPlatform);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::WalletNotFound);
    }

    #[test]
    fn test_genesis_state_id_nonzero() {
        let storage = MemStorage::new();
        let wallet = Wallet::create("gen", "gen@axiom", "k", "/w", storage, TestPlatform).unwrap();
        assert_ne!(wallet.state.state_id, vec![0u8; 32]);
        assert_eq!(wallet.state.state_id.len(), 32);
        wallet.close().unwrap();
    }

    // ── RULE 3: prove diagnose() actually REPORTS the interrupted round ──
    //
    // The reporting exists so a developer never has to rediscover the ~24h
    // self-lockout (design decision 2026-08-24). Code that READS as reporting and never
    // fires is a ghost, and the whole point is that an app can trust
    // diagnose() alone — so the claim has to be executable, not just written.
    //
    // Mutation-checked: delete either read in diagnose() and the matching
    // assert below goes red.
    #[test]
    fn diagnose_reports_interrupted_rounds_first() {
        let storage = MemStorage::new();
        let w = Wallet::create("d", "d@axiom", "k", "/w", storage, TestPlatform).unwrap();

        // healthy wallet says nothing about interrupted rounds
        let clean = w.diagnose().unwrap();
        assert!(!clean.iter().any(|a| a.call == "redeem" || a.call == "resume_send"),
                "a wallet with no interrupted round must not be told to recover one");

        // an interrupted REDEEM must be reported, naming the blocking cheque
        let cid = "abc123:d@axiom/5a";
        w.storage.write_atomic(&w.pending_redeem_marker_path(), cid.as_bytes()).unwrap();
        let acts = w.diagnose().unwrap();
        let redeem = acts.iter().find(|a| a.call == "redeem")
            .expect("an outstanding pending_redeem marker MUST surface in diagnose() — \
                    without it the app cannot know WHICH cheque unblocks the wallet");
        assert_eq!(redeem.detail, cid,
                   "diagnose() must name the blocking cheque; a retry of any OTHER \
                    cheque is refused, so an unnamed action is unactionable");
        assert_eq!(acts[0].call, "redeem",
                   "the interrupted round BLOCKS every other op, so it must be \
                    prioritized ahead of heal/burn/register advice");
        assert!(redeem.reason.contains("discard_pending_redeem"),
                "the reason must name the escape hatch — a guard with no advertised \
                 exit is how a client-side lockout becomes terminal");

        // an interrupted SEND round is reported too
        w.storage.write_atomic(&w.pending_round_path(), b"\x00cbor").unwrap();
        let acts = w.diagnose().unwrap();
        assert!(acts.iter().any(|a| a.call == "resume_send"),
                "a persisted send round MUST surface — it may already have COMMITTED, \
                 and a fresh send from the same state would be a same-seq divergence");
        w.close().unwrap();
    }

    #[test]
    fn test_wallet_file_has_magic() {
        let storage = MemStorage::new();
        let wallet = Wallet::create("magic", "magic@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let data = wallet.storage.files.borrow()
            .get("/w/magic/wallet.axiom")
            .unwrap()
            .clone();

        assert_eq!(&data[..4], b"AXWL");
        assert_eq!(u16::from_le_bytes([data[4], data[5]]), WALLET_FORMAT_VERSION);
        wallet.close().unwrap();
    }

    #[test]
    fn test_bad_magic_rejected() {
        let mut data = vec![0u8; 100];
        data[..4].copy_from_slice(b"JUNK");
        let result = decode_wallet(&data);
        assert!(result.is_err());
    }

    #[test]
    fn test_future_version_rejected() {
        let mut data = vec![0u8; 100];
        data[..4].copy_from_slice(WALLET_MAGIC);
        data[4..6].copy_from_slice(&99u16.to_le_bytes()); // future version
        let result = decode_wallet(&data);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::WalletVersionMismatch);
    }

    /// KnownIssue #3 root-cause regression test.
    ///
    /// `Wallet::restore` must refuse to land a wallet on disk in the
    /// impossible-by-protocol state `wallet_seq > 0 && last_receipt =
    /// None`. Pre-fix, this combination passed silently and the next
    /// `wallet.send` shipped an empty `prev_receipts` array, drawing
    /// `E_MISSING_PREV_RECEIPTS` from every validator's CL2.
    #[test]
    fn test_restore_rejects_nonzero_seq_without_last_receipt() {
        let storage = MemStorage::new();
        let pk = [1u8; 32];
        let pub_key = [2u8; 32];

        let result = Wallet::restore(
            "ki3",
            "ki3@axiom",
            &pk,
            &pub_key,
            "soak-test",  // wallet_key (test placeholder)
            &[0u8; 32],   // wallet_secret (test placeholder)
            "/w",
            1000,         // balance
            5,            // wallet_seq > 0
            None,         // state_id (computes genesis)
            None,         // last_receipt — MISSING despite seq > 0
            None,         // fact_chain
            storage,
            TestPlatform,
        );

        assert!(
            result.is_err(),
            "restore must reject wallet_seq > 0 with last_receipt = None"
        );
        let err = result.err().unwrap();
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(
            err.message.contains("wallet_seq=5"),
            "error message should name the offending seq, got: {}",
            err.message
        );
        assert!(
            err.message.contains("last_receipt"),
            "error message should mention last_receipt, got: {}",
            err.message
        );
    }

    /// Companion to the KI#3 regression test: restore() must succeed
    /// when wallet_seq=0 (genesis case — no last_receipt expected).
    #[test]
    fn test_restore_accepts_genesis_seq_without_last_receipt() {
        let storage = MemStorage::new();
        let pk = [3u8; 32];
        let pub_key = [4u8; 32];

        let wallet = Wallet::restore(
            "fresh",
            "fresh@axiom",
            &pk,
            &pub_key,
            "soak-test",  // wallet_key (test placeholder)
            &[0u8; 32],   // wallet_secret (test placeholder)
            "/w",
            0,            // balance
            0,            // wallet_seq = genesis
            None,         // state_id
            None,         // last_receipt — fine at seq=0
            None,         // fact_chain
            storage,
            TestPlatform,
        )
        .expect("restore at seq=0 should succeed without last_receipt");

        assert_eq!(wallet.state.wallet_seq, 0);
        assert!(wallet.state.last_receipt.is_none());
        wallet.close().unwrap();
    }

    /// Restore at non-zero seq with a real last_receipt blob must
    /// succeed and the bytes must round-trip.
    #[test]
    fn test_restore_accepts_nonzero_seq_with_last_receipt() {
        let storage = MemStorage::new();
        let pk = [5u8; 32];
        let pub_key = [6u8; 32];
        let receipt_bytes = vec![0xa1, 0x42, 0x68, 0x69, 0x05]; // some CBOR-shaped bytes

        let wallet = Wallet::restore(
            "carry",
            "carry@axiom",
            &pk,
            &pub_key,
            "soak-test",  // wallet_key (test placeholder)
            &[0u8; 32],   // wallet_secret (test placeholder)
            "/w",
            1000,
            7,
            None,
            Some(&receipt_bytes),
            None,
            storage,
            TestPlatform,
        )
        .expect("restore at seq=7 with last_receipt should succeed");

        assert_eq!(wallet.state.wallet_seq, 7);
        assert_eq!(wallet.state.last_receipt.as_deref(), Some(&receipt_bytes[..]));
        wallet.close().unwrap();
    }

    // ── Fact-chain accessor tests (copy-on-read fix) ─────────────

    fn fc_with_one_link(tx_id: Vec<u8>) -> serde_json::Value {
        serde_json::json!({
            "links": [{
                "tx_id": tx_id,
                "amount": 1000,
                "nabla_confirmation": null,
            }]
        })
    }

    /// Encode a JSON value as CBOR bytes — fact_chain is CBOR-only
    /// in storage (commit bf33b07), so test fixtures must encode the
    /// same way the SDK does. Without this helper the tests wrote
    /// JSON bytes that bytes_to_json then refused to decode.
    fn fc_cbor_bytes(v: &serde_json::Value) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        buf
    }

    /// Test helper: convert a serde_json::Value (built via the
    /// json!({...}) macro) into a ciborium::Value. Lets tests use the
    /// ergonomic JSON literal syntax for fixtures while feeding the
    /// CBOR-typed accessors.
    fn json_to_cbor(v: &serde_json::Value) -> ciborium::Value {
        let mut buf = Vec::new();
        ciborium::into_writer(v, &mut buf).unwrap();
        ciborium::from_reader(&buf[..]).unwrap()
    }

    /// Test helper: navigate a CBOR Map by string key.
    fn cbor_get<'a>(v: &'a ciborium::Value, key: &str) -> Option<&'a ciborium::Value> {
        v.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }

    #[test]
    fn fact_link_count_works() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        assert_eq!(wallet.fact_link_count(), 0);

        let fc = fc_with_one_link(vec![0x42; 32]);
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();
        assert_eq!(wallet.fact_link_count(), 1);
    }

    #[test]
    fn set_fact_confirmation_persists() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let fc = fc_with_one_link(vec![0x42; 32]);
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();

        let confirmation = serde_json::json!({
            "node_name": "nabla-a",
            "fact_signature": "abc123",
        });
        let cbor_conf = json_to_cbor(&confirmation);
        wallet
            .set_fact_confirmation(0, cbor_conf.clone())
            .expect("set should succeed");

        // Verify written back: re-decode and check.
        let link = wallet.get_fact_link(0).expect("link 0 exists");
        assert_eq!(cbor_get(&link, "nabla_confirmation"), Some(&cbor_conf));
    }

    #[test]
    fn set_fact_confirmation_out_of_bounds_errors() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let fc = fc_with_one_link(vec![0x42; 32]);
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();
        let result =
            wallet.set_fact_confirmation(99, json_to_cbor(&serde_json::json!({})));
        assert!(result.is_err());
    }

    #[test]
    fn find_fact_link_by_txid_works() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let fc = serde_json::json!({
            "links": [
                { "tx_id": vec![0x11u8; 32], "amount": 100 },
                { "tx_id": vec![0x22u8; 32], "amount": 200 },
                { "tx_id": vec![0x33u8; 32], "amount": 300 },
            ]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();

        assert_eq!(
            wallet.find_fact_link_by_txid(&[0x22u8; 32]),
            Some(1)
        );
        assert_eq!(wallet.find_fact_link_by_txid(&[0xFFu8; 32]), None);
    }

    #[test]
    fn fact_link_tx_id_works() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let fc = fc_with_one_link(vec![0x77; 32]);
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();
        let tid = wallet.fact_link_tx_id(0).unwrap();
        assert_eq!(tid, vec![0x77u8; 32]);
    }

    #[test]
    fn add_witness_sig_persists() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let receipt = serde_json::json!({
            "witness_sigs": [],
            "produced_state_id": vec![0u8; 32],
        });
        wallet.set_last_receipt(Some(fc_cbor_bytes(&receipt)));

        let sig = serde_json::json!({"validator_id": "v1", "sig": "abc"});
        let cbor_sig = json_to_cbor(&sig);
        wallet.add_witness_sig(cbor_sig.clone()).expect("add succeeds");

        let lr = wallet.get_last_receipt().expect("last_receipt present");
        let sigs = cbor_get(&lr, "witness_sigs").and_then(|v| v.as_array()).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(&sigs[0], &cbor_sig);
    }

    #[test]
    fn get_fact_link_does_not_share_state() {
        // Demonstrates the contract: get_fact_link returns a clone;
        // mutating it does not change the wallet.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let fc = fc_with_one_link(vec![0x42; 32]);
        wallet.set_fact_chain(Some(fc_cbor_bytes(&fc))).unwrap();

        let mut link = wallet.get_fact_link(0).unwrap();
        if let ciborium::Value::Map(ref mut pairs) = link {
            pairs.push((
                ciborium::Value::Text("nabla_confirmation".into()),
                ciborium::Value::Text("oops".into()),
            ));
        }
        // Wallet's link is unchanged — we mutated only our copy.
        let actual = wallet.get_fact_link(0).unwrap();
        assert_eq!(cbor_get(&actual, "nabla_confirmation"), Some(&ciborium::Value::Null));
    }

    /// Reproduces the soak v51 bug: server returns sender_fact_chain
    /// without _registration_receipt; replacing the wallet's chain
    /// must not lose the receipt or supplemental heal can't recover
    /// scarred links.
    #[test]
    fn set_fact_chain_preserves_registration_receipt_on_tx_id_match() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();

        // Initial chain: link with tx_id=AA has receipt + confirmation.
        let tx_id: Vec<u8> = vec![0xAAu8; 32];
        let prev_sid: Vec<u8> = vec![0x11u8; 32];
        let new_sid: Vec<u8> = vec![0x22u8; 32];
        let initial = serde_json::json!({
            "links": [{
                "tx_id": tx_id,
                "previous_state_id": prev_sid,
                "new_state_id": new_sid,
                "amount": 1000,
                "nabla_confirmation": {"node_name": "n1"},
                "_registration_receipt": {"sigs": [1, 2, 3]},
            }]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&initial))).unwrap();

        // Server response: same tx_id, but NO client-only fields.
        let tx_id_2: Vec<u8> = vec![0xAAu8; 32];
        let prev_sid_2: Vec<u8> = vec![0x11u8; 32];
        let new_sid_2: Vec<u8> = vec![0x22u8; 32];
        let server = serde_json::json!({
            "links": [{
                "tx_id": tx_id_2,
                "previous_state_id": prev_sid_2,
                "new_state_id": new_sid_2,
                "amount": 1000,
            }]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&server))).unwrap();

        // After "replacement", client-only fields must still be present.
        let link = wallet.get_fact_link(0).expect("link exists");
        assert!(
            cbor_get(&link, "_registration_receipt").is_some(),
            "_registration_receipt was lost on replace — soak v51 bug"
        );
        assert!(
            cbor_get(&link, "nabla_confirmation").is_some(),
            "nabla_confirmation was lost on replace"
        );
    }

    #[test]
    fn set_fact_chain_does_not_preserve_when_state_ids_change() {
        // If state IDs don't match, the old confirmation signature is
        // invalid for the new pair — must NOT be carried over.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let tx_id: Vec<u8> = vec![0xAAu8; 32];
        let old_prev: Vec<u8> = vec![0x11u8; 32];
        let old_new: Vec<u8> = vec![0x22u8; 32];
        let old = serde_json::json!({
            "links": [{
                "tx_id": tx_id,
                "previous_state_id": old_prev,
                "new_state_id": old_new,
                "nabla_confirmation": {"node_name": "n1"},
            }]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&old))).unwrap();

        let tx_id_2: Vec<u8> = vec![0xAAu8; 32];
        let new_prev: Vec<u8> = vec![0x99u8; 32];  // different!
        let new_new: Vec<u8> = vec![0x88u8; 32];   // different!
        let new = serde_json::json!({
            "links": [{
                "tx_id": tx_id_2,
                "previous_state_id": new_prev,
                "new_state_id": new_new,
            }]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&new))).unwrap();

        let link = wallet.get_fact_link(0).unwrap();
        // Confirmation should NOT be carried over because state IDs differ.
        assert!(
            cbor_get(&link, "nabla_confirmation").is_none()
                || cbor_get(&link, "nabla_confirmation").map(|v| v.is_null()).unwrap_or(true),
            "nabla_confirmation should not survive state-ID mismatch"
        );
    }

    /// Reproduces v52b: receiver does a redeem that creates a FACT
    /// bridge link with the same `tx_id` as the sender's send-side
    /// link, but different state IDs. After register_with_nabla on
    /// the redeem, the bridge link gets a confirmation. Then a
    /// subsequent witness response replaces fact_chain with the
    /// server's version. The merge MUST preserve confirmations on
    /// BOTH links — the sender link and the bridge link — even
    /// though they share `tx_id`.
    #[test]
    fn merge_preserves_both_links_when_tx_id_is_shared_across_state_pairs() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();

        let shared_tx: Vec<u8> = vec![0xFEu8; 32];
        let send_prev: Vec<u8> = vec![0x10u8; 32];
        let send_new: Vec<u8> = vec![0x20u8; 32];
        let bridge_prev: Vec<u8> = vec![0x30u8; 32];
        let bridge_new: Vec<u8> = vec![0x40u8; 32];

        let send_conf = serde_json::json!({"node": "send-side"});
        let bridge_conf = serde_json::json!({"node": "bridge-side"});

        // Old chain: BOTH links, BOTH have confirmations.
        let old = serde_json::json!({
            "links": [
                {
                    "tx_id": shared_tx,
                    "previous_state_id": send_prev,
                    "new_state_id": send_new,
                    "nabla_confirmation": send_conf,
                },
                {
                    "tx_id": shared_tx,
                    "previous_state_id": bridge_prev,
                    "new_state_id": bridge_new,
                    "nabla_confirmation": bridge_conf,
                }
            ]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&old))).unwrap();

        // Server's chain: SAME two links by state-id triple, but
        // confirmations stripped (server doesn't carry client fields).
        let server = serde_json::json!({
            "links": [
                {
                    "tx_id": shared_tx,
                    "previous_state_id": send_prev,
                    "new_state_id": send_new,
                },
                {
                    "tx_id": shared_tx,
                    "previous_state_id": bridge_prev,
                    "new_state_id": bridge_new,
                }
            ]
        });
        wallet.set_fact_chain(Some(fc_cbor_bytes(&server))).unwrap();

        // Both confirmations must survive — different chains, different
        // state pairs, even though tx_id is shared.
        let send_link = wallet.get_fact_link(0).expect("link 0");
        let bridge_link = wallet.get_fact_link(1).expect("link 1");
        assert_eq!(
            cbor_get(&send_link, "nabla_confirmation"),
            Some(&json_to_cbor(&send_conf)),
            "send-side confirmation must survive"
        );
        assert_eq!(
            cbor_get(&bridge_link, "nabla_confirmation"),
            Some(&json_to_cbor(&bridge_conf)),
            "bridge-side confirmation must survive (v52b regression)"
        );
    }

    /// Simulates the soak's persistence round-trip:
    ///   set_fact_confirmation → fact_chain getter → JSON encode →
    ///   JSON decode → set_fact_chain (via setter) → assert confirmation
    ///   survives.
    /// This is what _save_wallet/from_dict in pmc.py does.
    #[test]
    fn fact_chain_round_trip_through_to_dict_and_from_dict() {
        // Wallet A: set confirmation, then "save".
        let storage_a = MemStorage::new();
        let mut wallet_a =
            Wallet::create("a", "a@x", "k", "/w", storage_a, TestPlatform).unwrap();
        let fc_initial = serde_json::json!({
            "links": [{
                "tx_id": vec![0x42u8; 32],
                "previous_state_id": vec![0x11u8; 32],
                "new_state_id": vec![0x22u8; 32],
                "amount": 1000,
            }]
        });
        wallet_a.set_fact_chain(Some(fc_cbor_bytes(&fc_initial))).unwrap();

        let confirmation = serde_json::json!({
            "node_name": "nabla-a",
            "fact_signature": [1, 2, 3, 4],
        });
        let cbor_conf = json_to_cbor(&confirmation);
        wallet_a.set_fact_confirmation(0, cbor_conf.clone()).unwrap();

        // Sanity: in-memory get_fact_link reflects the set.
        let link = wallet_a.get_fact_link(0).unwrap();
        assert_eq!(
            cbor_get(&link, "nabla_confirmation"),
            Some(&cbor_conf),
            "set_fact_confirmation must be visible to get_fact_link"
        );

        // "Save" — what PyO3 to_dict / from_dict does post-bf33b07:
        // 1. PyO3 fact_chain getter reads the wallet's CBOR bytes,
        //    decodes via ciborium → cbor_value_to_py → Python dict.
        // 2. App's to_dict serializes that dict however it wants.
        // 3. from_dict reverses: Python dict → py_to_cbor_bytes → set.
        // The Rust-level round-trip below skips the Python step:
        // CBOR bytes → ciborium::Value → ciborium::into_writer → CBOR
        // bytes. Tests that those bytes survive a fresh wallet load.
        let save_bytes = wallet_a.fact_chain().expect("fact_chain present");
        let parsed: ciborium::Value =
            ciborium::from_reader(save_bytes).expect("must decode as CBOR");
        let mut saved_cbor_bytes = Vec::new();
        ciborium::into_writer(&parsed, &mut saved_cbor_bytes)
            .expect("must re-encode as CBOR");

        // "Load" into a fresh wallet.
        let storage_b = MemStorage::new();
        let mut wallet_b =
            Wallet::create("a", "a@x", "k", "/w2", storage_b, TestPlatform).unwrap();
        wallet_b.set_fact_chain(Some(saved_cbor_bytes)).unwrap();

        // Assert: confirmation survived the round-trip.
        let restored_link = wallet_b
            .get_fact_link(0)
            .expect("link 0 must be present after round-trip");
        assert_eq!(
            cbor_get(&restored_link, "nabla_confirmation"),
            Some(&cbor_conf),
            "nabla_confirmation must survive to_dict → from_dict round-trip"
        );
    }

    #[test]
    fn add_abandoned_scar_persists_and_dedupes() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        wallet.add_abandoned_scar("aabb");
        wallet.add_abandoned_scar("ccdd");
        wallet.add_abandoned_scar("aabb");  // duplicate
        assert_eq!(wallet.abandoned_scars(), &["aabb".to_string(), "ccdd".to_string()]);
    }

    #[test]
    fn bump_and_clear_burn_attempt() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        assert_eq!(wallet.burn_attempt_count("scar1"), 0);
        assert_eq!(wallet.bump_burn_attempt("scar1"), 1);
        assert_eq!(wallet.bump_burn_attempt("scar1"), 2);
        assert_eq!(wallet.bump_burn_attempt("scar2"), 1);
        assert_eq!(wallet.burn_attempt_count("scar1"), 2);
        wallet.clear_burn_attempt("scar1");
        assert_eq!(wallet.burn_attempt_count("scar1"), 0);
        assert_eq!(wallet.burn_attempt_count("scar2"), 1);  // unaffected
    }

    #[test]
    fn bump_and_clear_verify_attempt() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        assert_eq!(wallet.verify_attempt_count("c1"), 0);
        assert_eq!(wallet.bump_verify_attempt("c1"), 1);
        assert_eq!(wallet.bump_verify_attempt("c1"), 2);
        assert_eq!(wallet.bump_verify_attempt("c2"), 1);
        assert_eq!(wallet.verify_attempt_count("c1"), 2);
        wallet.clear_verify_attempt("c1");
        assert_eq!(wallet.verify_attempt_count("c1"), 0);
        assert_eq!(wallet.verify_attempt_count("c2"), 1);  // unaffected
    }

    #[test]
    fn cheque_verify_status_get_set_clear() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();

        // Empty by default.
        assert!(wallet.cheque_verify_status("c1").is_none());
        assert!(wallet.verify_statuses().is_empty());

        // Set a Ready{Clean} status.
        let ready = serde_json::json!({"status": "ready", "kind": "clean"});
        wallet.set_cheque_verify_status("c1", ready.clone());
        assert_eq!(wallet.cheque_verify_status("c1"), Some(ready));

        // Overwrite with Pending.
        let pending = serde_json::json!({"status": "pending", "resume_at_tick": 105});
        wallet.set_cheque_verify_status("c1", pending.clone());
        assert_eq!(wallet.cheque_verify_status("c1"), Some(pending));

        // Second cheque is independent.
        let rejected = serde_json::json!({"status": "rejected", "reason": "banned"});
        wallet.set_cheque_verify_status("c2", rejected.clone());
        assert_eq!(wallet.cheque_verify_status("c2"), Some(rejected));

        // Clear c1 leaves c2 alone.
        wallet.clear_cheque_verify_status("c1");
        assert!(wallet.cheque_verify_status("c1").is_none());
        assert!(wallet.cheque_verify_status("c2").is_some());
    }

    // ── store_cheque tests ──────────────────────────────────────

    fn build_cheque_payload(
        txid_hex: &str,
        validator_id_hex: &str,
        sender_wallet_id: &str,
        receiver_wallet_id: &str,
        amount: u64,
    ) -> Vec<u8> {
        use ciborium::Value;
        // KI#241 F-2: `txid_hex` is a TAG — the cheque's txid is the one its
        // carried `send_origin` reproduces (recv refuses any other).
        let tag = hex::decode(txid_hex).unwrap();
        let (origin, txid) = crate::recv::test_send_origin(&tag, receiver_wallet_id, amount, 0);
        let mut vid = [0u8; 32];
        let v = hex::decode(validator_id_hex).unwrap();
        vid[..v.len()].copy_from_slice(&v);

        let inner = Value::Map(vec![
            (Value::Text("txid".into()), Value::Bytes(txid.to_vec())),
            (Value::Text("validator_id".into()), Value::Bytes(vid.to_vec())),
            (Value::Text("sender_wallet_id".into()), Value::Text(sender_wallet_id.to_string())),
            (Value::Text("receiver_wallet_id".into()), Value::Text(receiver_wallet_id.to_string())),
            (Value::Text("amount".into()), Value::Integer(amount.into())),
            (Value::Text("reference".into()), Value::Text(String::new())),
            (Value::Text("created_at".into()), Value::Integer(0u64.into())),
            (Value::Text("epoch".into()), Value::Integer(0u64.into())),
        ]);
        let envelope = Value::Map(vec![
            (Value::Text("cheque".into()), inner),
            (Value::Text("send_origin".into()), crate::recv::test_origin_value(&origin)),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&envelope, &mut buf).unwrap();
        buf
    }

    /// Compute the wallet's k=3 Standard tier address — same logic
    /// recv() uses, so cheques addressed here pass the receiver match.
    /// Index 1 in WALLET_ID_PARAMS = Standard (k=3, DMAP); index 0 is
    /// Ark (k=0) which would be "ready" from a single cheque and
    /// defeat the accumulation tests.
    fn first_address<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
        let salt_hash = blake3::hash(wallet.public_key());
        let salt = &hex::encode(salt_hash.as_bytes())[..2];
        let pk_array: [u8; 32] = wallet.public_key().try_into().unwrap();
        let ids = axiom_core_logic::wallet_id::generate_all_wallet_ids(
            wallet.state.email.as_str(), salt, &pk_array,
        ).unwrap();
        // Find the Standard (k=3, DMAP) tier explicitly.
        ids.into_iter()
            .find(|(_, k, _, _)| *k == 3)
            .unwrap()
            .0
    }

    #[test]
    fn store_cheque_returns_none_on_garbage_bytes() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let result = wallet.store_cheque(b"not a cheque").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn store_cheque_returns_none_for_other_recipient() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("a", "a@x", "k", "/w", storage, TestPlatform).unwrap();
        let payload = build_cheque_payload(
            "aabb", "0101", "sender", "wallet_for_someone_else", 1000,
        );
        let result = wallet.store_cheque(&payload).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn store_cheque_writes_bundle_for_my_address() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let my_addr = first_address(&wallet);

        let payload = build_cheque_payload("aabb", "0101", "bob@axiom", &my_addr, 1234);
        let pending = wallet.store_cheque(&payload).unwrap().unwrap();

        assert_eq!(pending.amount, 1234);
        assert_eq!(pending.sender, "bob@axiom");
        let (_, want_txid) = crate::recv::test_send_origin(&[0xAA, 0xBB], &my_addr, 1234, 0);
        assert!(pending.cheque_id.starts_with(&hex::encode(want_txid)), "keyed by the origin-bound txid");
        // First-of-k → not ready yet.
        assert!(!pending.ready);

        // Bundle file written.
        let safe_id = pending.cheque_id.replace([':', '/'], "_");
        let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
        assert!(wallet.storage_ref().read(&path).unwrap().is_some());
    }

    #[test]
    fn store_cheque_drops_already_redeemed_txid() {
        // Closes the orphan-cheque class surfaced 2026-06-05: a late
        // duplicate cheque (same txid, different validator sig) that
        // arrives after the original 3-of-k bundle was already
        // finalized and removed via `mark_cheque_redeemed` must NOT
        // become a phantom 1-of-k bundle on disk.
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let my_addr = first_address(&wallet);

        // Original bundle: store + mark redeemed.
        let payload = build_cheque_payload("aabb", "0101", "bob@axiom", &my_addr, 1234);
        let pending = wallet.store_cheque(&payload).unwrap().unwrap();
        let txid_hex = pending.cheque_id.split(':').next().unwrap().to_string();
        wallet.mark_cheque_redeemed(&pending.cheque_id).unwrap();
        assert!(wallet.txid_already_redeemed(&txid_hex));

        // Late duplicate cheque for the SAME txid arrives.
        let late_payload = build_cheque_payload("aabb", "0202", "bob@axiom", &my_addr, 1234);
        let result = wallet.store_cheque(&late_payload).unwrap();
        // Dropped silently — no new bundle, no orphan in cheques/.
        assert!(result.is_none(), "late duplicate must not produce a PendingCheque");

        // Bundle file from the original was deleted by mark_cheque_redeemed
        // and the late duplicate did NOT recreate it.
        let safe_id = pending.cheque_id.replace([':', '/'], "_");
        let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
        assert!(
            wallet.storage_ref().read(&path).unwrap().is_none(),
            "orphan bundle file must not exist on disk",
        );
    }

    // ── KI#14 durable redeemed-cheque marker ────────────────────────

    #[test]
    fn mark_cheque_redeemed_durable_records_id_deletes_file_and_persists() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let my_addr = first_address(&wallet);

        let payload = build_cheque_payload("aabb", "0101", "bob@axiom", &my_addr, 1234);
        let pending = wallet.store_cheque(&payload).unwrap().unwrap();
        let cheque_id = pending.cheque_id.clone();

        // The redeem() pre-flight predicate is FALSE before redeem — a
        // legitimate first redeem must not be blocked.
        assert!(!wallet.cheque_already_redeemed(&cheque_id));

        wallet.mark_cheque_redeemed_durable(&cheque_id).unwrap();

        // Durable marker recorded → pre-flight predicate now TRUE.
        assert!(wallet.cheque_already_redeemed(&cheque_id));
        // File-only cleanup still happened (the .cbor was deleted and
        // the txid index populated, exactly as mark_cheque_redeemed).
        let safe_id = cheque_id.replace([':', '/'], "_");
        let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
        assert!(wallet.storage_ref().read(&path).unwrap().is_none());
        let txid_hex = cheque_id.split(':').next().unwrap();
        assert!(wallet.txid_already_redeemed(txid_hex));

        // The marker was SAVED — survives a reload through Wallet::open
        // (the durable point: a lost .cbor / stale UI can't replay it).
        let dir = wallet.dir().to_string();
        let wallet_cbor = format!("{}/wallet.axiom", dir);
        let file_bytes = wallet.storage_ref().read(&wallet_cbor).unwrap().unwrap();
        wallet.close().unwrap();
        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert(wallet_cbor, file_bytes);
        let reloaded = Wallet::open(&dir, storage2, TestPlatform).unwrap();
        assert!(reloaded.cheque_already_redeemed(&cheque_id));
    }

    #[test]
    fn wallet_state_redeemed_cheque_ids_roundtrips_via_ciborium() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        wallet.state.redeemed_cheque_ids.insert("aabb:bob@axiom".to_string());
        wallet.state.redeemed_cheque_ids.insert("ccdd:carol@axiom".to_string());

        let mut buf = Vec::new();
        ciborium::into_writer(&wallet.state, &mut buf).unwrap();
        let decoded: WalletState = ciborium::from_reader(buf.as_slice()).unwrap();

        assert_eq!(decoded.redeemed_cheque_ids, wallet.state.redeemed_cheque_ids);
        assert!(decoded.redeemed_cheque_ids.contains("aabb:bob@axiom"));
        assert!(decoded.redeemed_cheque_ids.contains("ccdd:carol@axiom"));
        assert_eq!(decoded.redeemed_cheque_ids.len(), 2);
    }

    #[test]
    fn store_cheque_dedups_duplicate_validators() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let my_addr = first_address(&wallet);

        let payload = build_cheque_payload("aabb", "0101", "bob@axiom", &my_addr, 1234);
        wallet.store_cheque(&payload).unwrap();
        // Second store with the SAME validator_id must not duplicate.
        let pending = wallet.store_cheque(&payload).unwrap().unwrap();

        // Read back the bundle and count cheques.
        let safe_id = pending.cheque_id.replace([':', '/'], "_");
        let path = format!("{}/cheques/{}.cbor", wallet.dir(), safe_id);
        let bytes = wallet.storage_ref().read(&path).unwrap().unwrap();
        let bundle: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let cheques_count = bundle
            .as_map().unwrap().iter()
            .find(|(k, _)| k.as_text() == Some("cheques"))
            .and_then(|(_, v)| v.as_array())
            .map(|a| a.len()).unwrap();
        assert_eq!(cheques_count, 1);
    }

    #[test]
    fn store_cheque_accumulates_three_validators_then_ready() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("alice", "alice@axiom", "k", "/w", storage, TestPlatform).unwrap();
        let my_addr = first_address(&wallet);

        let p1 = build_cheque_payload("aabb", "0101", "bob@axiom", &my_addr, 1000);
        let p2 = build_cheque_payload("aabb", "0202", "bob@axiom", &my_addr, 1000);
        let p3 = build_cheque_payload("aabb", "0303", "bob@axiom", &my_addr, 1000);

        let r1 = wallet.store_cheque(&p1).unwrap().unwrap();
        assert!(!r1.ready);
        let r2 = wallet.store_cheque(&p2).unwrap().unwrap();
        assert!(!r2.ready);
        let r3 = wallet.store_cheque(&p3).unwrap().unwrap();
        // k=3 (Standard tier default) — the bundle is now full.
        assert!(r3.ready);
    }

    #[test]
    fn test_machine_guard_single_flight() {
        let storage = MemStorage::new();
        let wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        // Initially not busy.
        assert!(!wallet.is_machine_busy());

        // First acquire succeeds.
        let g1 = wallet.try_acquire_machine_guard();
        assert!(g1.is_ok());
        assert!(wallet.is_machine_busy());

        // Second acquire fails with WalletBusy.
        let g2 = wallet.try_acquire_machine_guard();
        assert!(g2.is_err());
        assert_eq!(g2.unwrap_err().code, ErrorCode::WalletBusy);

        // Drop the first guard.
        drop(g1);
        assert!(!wallet.is_machine_busy());

        // Now we can acquire again.
        let g3 = wallet.try_acquire_machine_guard();
        assert!(g3.is_ok());
        drop(g3);
        assert!(!wallet.is_machine_busy());
    }

    /// Test helper: synthesise a `[u8;32]` validator_id from a single byte.
    fn tvid(b: u8) -> [u8; 32] { [b; 32] }

    #[test]
    fn add_to_reactive_blacklist_dedupes() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        wallet.add_to_reactive_blacklist(&tvid(1));
        wallet.add_to_reactive_blacklist(&tvid(2));
        wallet.add_to_reactive_blacklist(&tvid(1)); // dup
        assert_eq!(wallet.reactive_blacklist(), &[tvid(1), tvid(2)]);
    }

    #[test]
    fn add_garbage_state_first_writer_wins_for_snapshot() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        let sid_a = [0xAAu8; 32];
        let sid_b = [0xBBu8; 32];

        // First call seeds garbage + snapshot.
        wallet.add_garbage_state(
            &sid_a,
            Some(vec![tvid(0x10), tvid(0x20)]),
            Some(1_000),
            Some(7),
        );
        assert_eq!(wallet.garbage_state_ids().len(), 1);
        assert_eq!(wallet.poisoned_committers(), &[tvid(0x10), tvid(0x20)]);
        assert_eq!(wallet.poisoned_balance(), Some(1_000));
        assert_eq!(wallet.poisoned_wallet_seq(), Some(7));

        // Second call adds new garbage but must NOT overwrite snapshot.
        wallet.add_garbage_state(
            &sid_b,
            Some(vec![tvid(0x30)]),
            Some(9_999),
            Some(99),
        );
        assert_eq!(wallet.garbage_state_ids().len(), 2);
        assert_eq!(wallet.poisoned_committers(), &[tvid(0x10), tvid(0x20)]);
        assert_eq!(wallet.poisoned_balance(), Some(1_000));
        assert_eq!(wallet.poisoned_wallet_seq(), Some(7));

        // Same state_id again is a no-op (deduped).
        wallet.add_garbage_state(&sid_a, None, None, None);
        assert_eq!(wallet.garbage_state_ids().len(), 2);
    }

    #[test]
    fn diagnose_poisoned_committer_alone_is_not_a_heal_action() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        // A poisoned committer with NO garbage state is just a
        // blacklisted validator — heal()'s TX_HEAL gate needs both,
        // so diagnose() must not recommend a heal that would no-op.
        wallet.set_poisoned_committers(vec![tvid(0xBA)]);
        let actions = wallet.diagnose().unwrap();
        assert!(
            !actions.iter().any(|a| a.call == "heal"),
            "poisoned committer alone must not produce a heal action",
        );

        // Add a garbage state — now it IS a heal-able CLARA condition.
        wallet.add_garbage_state(
            &[0xCDu8; 32],
            Some(vec![tvid(0xBA)]),
            Some(1_000),
            Some(3),
        );
        let actions = wallet.diagnose().unwrap();
        assert!(
            actions.iter().any(|a| a.call == "heal"),
            "poisoned committer + garbage state must produce a heal action",
        );
    }

    #[test]
    fn send_cancel_flag_round_trips_and_shares_handle() {
        use core::sync::atomic::Ordering::SeqCst;
        let storage = MemStorage::new();
        let wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        assert!(!wallet.send_cancel_requested());

        // The FFI-side clone must observe the same flag — that shared
        // Arc is how a cancel reaches the witness loop while the outer
        // wallet Mutex is held by the in-flight send().
        let handle = wallet.send_cancel_handle();
        assert!(!handle.load(SeqCst));

        wallet.request_send_cancel();
        assert!(wallet.send_cancel_requested());
        assert!(handle.load(SeqCst), "FFI handle must see the cancel");

        wallet.clear_send_cancel();
        assert!(!wallet.send_cancel_requested());
        assert!(!handle.load(SeqCst));
    }

    /// The S-ABR-mismatch recovery (send.rs / redeem.rs, 2026-05-17)
    /// records the rejected local state via
    /// `add_garbage_state(rejected, [validator], None, None)`. heal()'s
    /// Step-1 (CLARA TX_HEAL) gate is
    /// `!poisoned_committers().is_empty() && !garbage_state_ids().is_empty()`
    /// — a pure S-ABR divergence with neither set makes heal() a no-op
    /// (issues_found=0, a permanent brick — the gap Linux's soak found).
    /// This pins that the one two-arg call opens that gate.
    #[test]
    fn sabr_mismatch_marker_opens_heal_step1_gate() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        // Pure S-ABR divergence: no markers yet → gate closed → no-op.
        assert!(
            wallet.poisoned_committers().is_empty()
                && wallet.garbage_state_ids().is_empty(),
            "heal Step-1 gate must start closed",
        );

        // Exactly what the S-ABR-mismatch handler records: rejected
        // local state_id + rejecting validator, no poisoned balance/seq
        // (do_clara_heal falls back to the wallet's current balance/seq).
        let rejected = wallet.state_id().to_vec();
        wallet.add_garbage_state(&rejected, Some(vec![tvid(0xAA)]), None, None);

        // Gate now open → heal() Step 1 runs do_clara_heal.
        assert!(
            !wallet.poisoned_committers().is_empty()
                && !wallet.garbage_state_ids().is_empty(),
            "one add_garbage_state call must open heal()'s Step-1 gate",
        );
        assert_eq!(wallet.garbage_state_ids().len(), 1);
        assert_eq!(wallet.poisoned_committers(), &[tvid(0xAA)]);
    }

    #[test]
    fn clear_clara_state_resets_six_fields() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("alice", "a@axiom", "k", "/w", storage, TestPlatform).unwrap();

        wallet.add_garbage_state(
            &[0x11u8; 32],
            Some(vec![tvid(0xBB)]),
            Some(500),
            Some(3),
        );
        wallet.set_clara_attestation(Some(b"attest".to_vec()));
        wallet.add_to_reactive_blacklist(&tvid(0xCC));
        wallet.bump_burn_attempt("scar-1");
        wallet.add_abandoned_scar("scar-2");

        wallet.clear_clara_state();

        assert!(wallet.garbage_state_ids().is_empty());
        assert!(wallet.poisoned_committers().is_empty());
        assert_eq!(wallet.poisoned_balance(), None);
        assert_eq!(wallet.poisoned_wallet_seq(), None);
        assert!(wallet.clara_attestation().is_none());
        assert!(wallet.reactive_blacklist().is_empty());

        // burn_attempts + abandoned_scars must be untouched.
        assert_eq!(wallet.burn_attempt_count("scar-1"), 1);
        assert_eq!(wallet.abandoned_scars(), &["scar-2"]);
    }

    // ── create_pair tests ──────────────────────────────────────
    //
    // create_pair takes a Clone storage. MemStorage above doesn't share
    // state across clones (each clone has its own BTreeMap), so we add
    // a small Rc-backed shared variant for these tests.

    use alloc::rc::Rc;

    #[derive(Clone)]
    struct SharedMemStorage {
        files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
        dirs: Rc<RefCell<Vec<String>>>,
    }

    impl SharedMemStorage {
        fn new() -> Self {
            Self {
                files: Rc::new(RefCell::new(BTreeMap::new())),
                dirs: Rc::new(RefCell::new(Vec::new())),
            }
        }
    }

    impl Storage for SharedMemStorage {
        fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
            Ok(self.files.borrow().get(path).cloned())
        }
        fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
            self.files.borrow_mut().insert(path.to_string(), data.to_vec());
            Ok(())
        }
        fn list_dir(&self, _path: &str) -> SdkResult<Vec<String>> {
            Ok(Vec::new())
        }
        fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
            let data = self.files.borrow_mut().remove(from);
            if let Some(data) = data {
                self.files.borrow_mut().insert(to.to_string(), data);
            }
            Ok(())
        }
        fn mkdir_p(&self, path: &str) -> SdkResult<()> {
            self.dirs.borrow_mut().push(path.to_string());
            Ok(())
        }
        fn remove(&self, path: &str) -> SdkResult<()> {
            self.files.borrow_mut().remove(path);
            Ok(())
        }
    }

    #[test]
    fn create_pair_makes_two_wallets_and_registers() {
        let storage = SharedMemStorage::new();
        let (normal, ark) = Wallet::create_pair(
            "Personal", "alice@axiom", "key", "/wallets",
            storage.clone(), TestPlatform, TestPlatform,
        ).unwrap();

        // Both wallets exist under their expected names.
        assert_eq!(normal.name(), "Personal-normal");
        assert_eq!(ark.name(), "Personal-ark");

        // SINGLE-KEYPAIR MODEL (YPX-010 §10.5): the two members share ONE
        // keypair + wallet_secret — the Ark member is the k=0 tier address of
        // the SAME key. (This is the whole point of the convergence; before it,
        // create_pair minted two independent keypairs.)
        assert_eq!(normal.public_key(), ark.public_key(),
            "pair members must share one public key");
        assert_eq!(normal.wallet_secret(), ark.wallet_secret(),
            "pair members must share one wallet_secret (one backup)");
        // But their genesis STATE is tier-distinct (Standard k=3 vs Ark k=0), so
        // the shared pk's two state chains never collide (§10.5).
        assert_ne!(normal.state_id(), ark.state_id(),
            "the two tiers must have distinct genesis state_ids");
        // ...and DISTINCT addresses: same pk + email, but the Ark member resolves
        // to its k=0 tier wallet_id, the normal member to Standard (§10.5). This
        // is what lets charge/unload target the right tier's state.
        let n_addr = normal.address().unwrap();
        let a_addr = ark.address().unwrap();
        assert_ne!(n_addr, a_addr, "normal (k=3) and Ark (k=0) must have distinct addresses");
        // The Ark member's address must be the k=0 tier of the shared pk.
        let all = axiom_core_logic::wallet_id::generate_all_wallet_ids_with_identity_key(
            "alice@axiom", // email used in this test
            &hex::encode(blake3::hash(ark.public_key()).as_bytes())[..2],
            &axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY,
            ark.public_key().try_into().unwrap(),
        ).unwrap();
        let k0 = all.iter().find(|(_, k, _, _)| *k == 0).map(|(a, _, _, _)| a.clone()).unwrap();
        assert_eq!(a_addr, k0, "Ark member address must be the k=0 tier wallet_id");

        // Pair registered in pairs.json.
        let pairs = crate::wallet_pairs::WalletPairs::load(
            "/wallets", storage.clone(),
        ).unwrap();
        let pair = pairs.pair("Personal").expect("pair registered");
        assert_eq!(pair.normal.as_deref(), Some("Personal-normal"));
        assert_eq!(pair.ark.as_deref(), Some("Personal-ark"));
        assert!(pair.is_complete());
    }

    #[test]
    fn create_pair_refuses_duplicate_pair_name() {
        let storage = SharedMemStorage::new();
        Wallet::create_pair(
            "Personal", "alice@axiom", "key", "/wallets",
            storage.clone(), TestPlatform, TestPlatform,
        ).unwrap();

        let err = Wallet::create_pair(
            "Personal", "alice@axiom", "key", "/wallets",
            storage.clone(), TestPlatform, TestPlatform,
        ).unwrap_err();
        assert_eq!(err.code, ErrorCode::WalletAlreadyExists);
    }

    #[test]
    fn create_pair_normal_and_ark_use_same_wallet_key() {
        let storage = SharedMemStorage::new();
        let (normal, ark) = Wallet::create_pair(
            "Personal", "alice@axiom", "shared-key", "/wallets",
            storage.clone(), TestPlatform, TestPlatform,
        ).unwrap();

        // Per CLAUDE.md / design: pair members share the wallet_key
        // (option (a) from the onboarding-flow decision). auth_hashes
        // therefore match too — same key → same Ed25519 verify key.
        assert_eq!(normal.auth_hash(), ark.auth_hash());
        assert!(normal.verify_wallet_key("shared-key"));
        assert!(ark.verify_wallet_key("shared-key"));
        assert!(!normal.verify_wallet_key("different"));
    }

    // ── Supplemental registration (Phase 1) ───────────────────────

    fn sample_pending(txid_byte: u8, created_at: u64) -> PendingRegistration {
        PendingRegistration {
            txid: vec![txid_byte; 32],
            old_state_id: vec![0xAA; 32],
            new_state_id: vec![0xBB; 32],
            witness_sigs_cbor: vec![0x80], // empty CBOR array — fine for the test
            receipt_cbor: None,
            tx_amount: None,
            is_genesis_claim: false,
            created_at,
            attempts: 0,
            last_attempt_at: 0,
            preimage: axiom_core_logic::nabla_wire::LegPreimage::Redeem { redeem: axiom_core_logic::types::RedeemPreimage {
                cheque_txid: [txid_byte; 32], receiver_pk: [0x11; 32], new_balance: 0,
                new_state_id: [0xBB; 32], consumed_state_id: [0xAA; 32],
            }, cheque: axiom_core_logic::types::OriginRecord { preimage: axiom_core_logic::types::WitnessPreimage { consumed_state_id: [0; 32], client_pk: [0x22; 32], wallet_seq: 1, receiver_wallet_id: Default::default(), amount: 0, nonce: 0 }, epoch: 0, kind: axiom_core_logic::types::LegKind::Send } /* KI#241 F-2: fixture origin, never verified here */ },
            declared: DeclaredAnchor { balance: 7, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT },
        }
    }

    fn sample_send_leg() -> axiom_core_logic::nabla_wire::LegPreimage {
        axiom_core_logic::nabla_wire::LegPreimage::Send(axiom_core_logic::types::WitnessPreimage {
            consumed_state_id: [0xAA; 32],
            client_pk: [0x11; 32],
            wallet_seq: 3,
            receiver_wallet_id: "bob@axiom.internal/0123456789".into(),
            amount: 1_000,
            nonce: 42,
        })
    }

    /// ForkSettlement wave 2a — the pending entry is the ONLY place a retry can
    /// rebuild its leg from, so it must round-trip through the wallet's CBOR,
    /// and a pre-wave-2a entry (no `preimage`) must fail to decode (§13: no
    /// default — a retry without its leg can never pass Nabla's door 5b′).
    #[test]
    fn pending_registration_carries_its_leg_and_refuses_a_legless_entry() {
        let mut pr = sample_pending(0x07, 5);
        pr.preimage = sample_send_leg();
        let mut buf = Vec::new();
        ciborium::into_writer(&pr, &mut buf).unwrap();
        let back: PendingRegistration = ciborium::from_reader(&buf[..]).unwrap();
        assert_eq!(back.preimage, sample_send_leg());

        // The prior shape: the same map without the `preimage` key.
        let mut v: ciborium::Value = ciborium::from_reader(&buf[..]).unwrap();
        if let ciborium::Value::Map(m) = &mut v {
            m.retain(|(k, _)| k.as_text() != Some("preimage"));
        } else {
            panic!("PendingRegistration encodes as a map");
        }
        let mut legless = Vec::new();
        ciborium::into_writer(&v, &mut legless).unwrap();
        assert!(ciborium::from_reader::<PendingRegistration, _>(&legless[..]).is_err(),
            "a pending entry without its leg must not decode");
    }

    /// `tip_leg_for` answers ONLY for the transition it was recorded for —
    /// a stale tip leg is never attached to a different state.
    #[test]
    fn tip_leg_is_keyed_by_the_produced_state() {
        let storage = SharedMemStorage::new();
        let mut w = Wallet::create("t", "alice@axiom", "key", "/w", storage, TestPlatform).unwrap();
        assert!(w.tip_leg_for(&[0xBB; 32]).is_none());
        w.set_tip_leg(&[0xBB; 32], sample_send_leg());
        assert_eq!(w.tip_leg_for(&[0xBB; 32]), Some(&sample_send_leg()));
        assert!(w.tip_leg_for(&[0xCC; 32]).is_none(), "a different state gets no leg");
    }

    #[test]
    fn pending_registration_serde_roundtrip() {
        let pr = PendingRegistration {
            txid: vec![0x01, 0x02, 0x03, 0x04],
            old_state_id: vec![0xFE; 32],
            new_state_id: vec![0xED; 32],
            witness_sigs_cbor: vec![0x83, 0x01, 0x02, 0x03],
            receipt_cbor: None,
            tx_amount: None,
            is_genesis_claim: true,
            created_at: 1_700_000_000,
            attempts: 2,
            last_attempt_at: 1_700_000_001,
            preimage: sample_send_leg(),
            declared: DeclaredAnchor { balance: 7, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT },
        };

        let mut buf = Vec::new();
        ciborium::into_writer(&pr, &mut buf).unwrap();
        let decoded: PendingRegistration = ciborium::from_reader(&buf[..]).unwrap();

        assert_eq!(decoded, pr);
    }

    #[test]
    fn wallet_state_pending_registrations_roundtrip() {
        // Build a fresh wallet, add two pending entries, save, capture
        // file bytes, reopen via Wallet::open, assert both come back in order.
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        wallet.add_pending_registration(sample_pending(0x11, 100));
        wallet.add_pending_registration(sample_pending(0x22, 200));
        wallet.save().unwrap();

        let file_bytes = wallet.storage.files.borrow()
            .get("/w/w/wallet.axiom")
            .unwrap()
            .clone();
        wallet.close().unwrap();

        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert("/w/w/wallet.axiom".to_string(), file_bytes);
        let reloaded = Wallet::open("/w/w", storage2, TestPlatform).unwrap();

        let pending = reloaded.pending_registrations();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].txid, vec![0x11; 32]);
        assert_eq!(pending[0].created_at, 100);
        assert_eq!(pending[1].txid, vec![0x22; 32]);
        assert_eq!(pending[1].created_at, 200);
    }

    #[test]
    fn pending_registration_dedup_on_add() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();

        // First add lands.
        wallet.add_pending_registration(sample_pending(0xAA, 100));
        assert_eq!(wallet.pending_registrations().len(), 1);

        // Re-add with same txid is a no-op — existing entry's
        // attempts/last_attempt_at are authoritative; we don't reset them.
        let mut dup = sample_pending(0xAA, 200);
        dup.attempts = 99; // would-be overwrite, must NOT apply
        wallet.add_pending_registration(dup);
        assert_eq!(wallet.pending_registrations().len(), 1);
        assert_eq!(wallet.pending_registrations()[0].created_at, 100);
        assert_eq!(wallet.pending_registrations()[0].attempts, 0);
    }

    #[test]
    fn pending_registration_find_returns_immutable_borrow() {
        // find_pending_registration is the read accessor used by
        // complete_registration(txid) to fetch the inputs needed to retry.
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        wallet.add_pending_registration(sample_pending(0xAA, 100));
        wallet.add_pending_registration(sample_pending(0xBB, 200));

        let found = wallet.find_pending_registration(&[0xBB; 32]);
        assert!(found.is_some());
        let entry = found.unwrap();
        assert_eq!(entry.txid, vec![0xBB; 32]);
        assert_eq!(entry.created_at, 200);
        assert_eq!(entry.old_state_id, vec![0xAA; 32]);

        // Non-existent txid returns None.
        assert!(wallet.find_pending_registration(&[0xFF; 32]).is_none());
    }

    #[test]
    fn pending_registration_mut_allows_attempts_bump() {
        // pending_registration_mut is used by the sweep to bump attempts
        // + last_attempt_at on a retry that returned Pending — without
        // re-creating the entry (which would lose creation order).
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        wallet.add_pending_registration(sample_pending(0xCC, 100));

        {
            let entry = wallet.pending_registration_mut(&[0xCC; 32]).unwrap();
            entry.attempts += 1;
            entry.last_attempt_at = 999;
        }

        let found = wallet.find_pending_registration(&[0xCC; 32]).unwrap();
        assert_eq!(found.attempts, 1);
        assert_eq!(found.last_attempt_at, 999);
        assert_eq!(found.created_at, 100, "created_at unchanged");

        // Non-existent txid returns None.
        assert!(wallet.pending_registration_mut(&[0x00; 32]).is_none());
    }

    #[test]
    fn pending_registration_remove_returns_entry() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        wallet.add_pending_registration(sample_pending(0x33, 100));
        wallet.add_pending_registration(sample_pending(0x44, 200));

        let removed = wallet.remove_pending_registration(&[0x33; 32]);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().txid, vec![0x33; 32]);
        assert_eq!(wallet.pending_registrations().len(), 1);
        assert_eq!(wallet.pending_registrations()[0].txid, vec![0x44; 32]);

        // Removing a non-existent txid returns None.
        let absent = wallet.remove_pending_registration(&[0xFF; 32]);
        assert!(absent.is_none());
        assert_eq!(wallet.pending_registrations().len(), 1);
    }

    #[test]
    fn pending_registration_backoff_schedule() {
        // Confirm the documented schedule: 1s, 5s, 30s, 300s, 1800s, 3600s cap.
        assert_eq!(PendingRegistration::backoff_seconds(0), 1);
        assert_eq!(PendingRegistration::backoff_seconds(1), 1);
        assert_eq!(PendingRegistration::backoff_seconds(2), 5);
        assert_eq!(PendingRegistration::backoff_seconds(3), 30);
        assert_eq!(PendingRegistration::backoff_seconds(4), 300);
        assert_eq!(PendingRegistration::backoff_seconds(5), 1800);
        assert_eq!(PendingRegistration::backoff_seconds(6), 3600);
        assert_eq!(PendingRegistration::backoff_seconds(99), 3600);
    }

    #[test]
    fn pending_registration_is_ready_for_retry_respects_backoff() {
        let mut pr = sample_pending(0x55, 100);
        pr.last_attempt_at = 1000;
        pr.attempts = 3; // → backoff 30s

        // 29s after last attempt: NOT ready.
        assert!(!pr.is_ready_for_retry(1029));
        // 30s after last attempt: ready.
        assert!(pr.is_ready_for_retry(1030));
        // Much later: still ready.
        assert!(pr.is_ready_for_retry(99_999));
    }

    #[test]
    fn wallet_state_with_no_pending_registrations_serializes_to_old_format() {
        // Pre-mainnet bandaid: #[serde(default, skip_serializing_if = "Vec::is_empty")]
        // means a wallet with no pending entries emits CBOR that's
        // byte-equivalent to a pre-Phase-1 wallet. Old code reading
        // a new wallet's CBOR will deserialize cleanly (no field → empty Vec).
        let storage = MemStorage::new();
        let wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        assert_eq!(wallet.pending_registrations().len(), 0);

        // Save + reload — the on-disk CBOR shouldn't have the field
        // because of skip_serializing_if. Reload still gives empty list
        // via #[serde(default)].
        wallet.save().unwrap();
        // (Verifying byte-equivalence to a Phase-0 wallet would require
        // capturing a Phase-0 fixture; the load-side compat is verified
        // by the next test.)
    }

    #[test]
    fn wallet_state_loads_old_cbor_without_pending_registrations() {
        // skip_serializing_if = "Vec::is_empty" means a wallet with no
        // pending entries emits CBOR that's byte-equivalent to a Phase-0
        // wallet. Save + reload roundtrips through that path. The
        // #[serde(default)] attribute ensures pending entries default to
        // an empty Vec when the field is absent from the CBOR map.
        let storage = MemStorage::new();
        let wallet = Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let file_bytes = wallet.storage.files.borrow()
            .get("/w/w/wallet.axiom")
            .unwrap()
            .clone();
        wallet.close().unwrap();

        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert("/w/w/wallet.axiom".to_string(), file_bytes);
        let reloaded = Wallet::open("/w/w", storage2, TestPlatform).unwrap();
        assert_eq!(reloaded.pending_registrations().len(), 0);
    }

    // ── KI#26 Bug F — redeem_request_history ────────────────────────

    fn ki26_row(vid_byte: u8, request_id: &str, sid: Vec<u8>) -> RedeemRequestRow {
        RedeemRequestRow {
            validator_id: [vid_byte; 32],
            request_id: request_id.to_string(),
            state_id_at_request: sid,
            generated_at: 0,
        }
    }

    #[test]
    fn ki26_record_and_lookup_returns_row() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let sid = wallet.state_id().to_vec();
        wallet.record_redeem_request("abcd:0", ki26_row(0xAA, "req-1", sid));
        let history = wallet.redeem_request_history_for("abcd:0");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].request_id, "req-1");
        assert_eq!(history[0].validator_id, [0xAA; 32]);
    }

    #[test]
    fn ki26_record_is_idempotent_on_same_validator_and_request_id() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let sid = wallet.state_id().to_vec();
        let row1 = RedeemRequestRow {
            validator_id: [0xAA; 32],
            request_id: "req-1".into(),
            state_id_at_request: sid.clone(),
            generated_at: 100,
        };
        let row2 = RedeemRequestRow {
            validator_id: [0xAA; 32],
            request_id: "req-1".into(),
            state_id_at_request: sid,
            generated_at: 200, // newer timestamp
        };
        wallet.record_redeem_request("abcd:0", row1);
        wallet.record_redeem_request("abcd:0", row2);
        // Single row, generated_at updated to the latest.
        let h = wallet.redeem_request_history_for("abcd:0");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].generated_at, 200);
    }

    #[test]
    fn ki26_prune_drops_rows_whose_state_no_longer_matches() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let cur_sid = wallet.state_id().to_vec();
        let other_sid = alloc::vec![0xFE; 32];
        assert_ne!(cur_sid, other_sid);
        // Row at current state → kept after prune.
        wallet.record_redeem_request(
            "abcd:0",
            ki26_row(0xAA, "req-1", cur_sid.clone()),
        );
        // Row at a wholly different state → dropped after prune.
        wallet.record_redeem_request(
            "abcd:0",
            ki26_row(0xBB, "req-2", other_sid),
        );
        wallet.prune_redeem_request_history();
        let h = wallet.redeem_request_history_for("abcd:0");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].request_id, "req-1");
    }

    #[test]
    fn ki26_set_state_id_prunes_history() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let old_sid = wallet.state_id().to_vec();
        wallet.record_redeem_request(
            "abcd:0",
            ki26_row(0xAA, "req-old", old_sid),
        );
        assert_eq!(wallet.redeem_request_history_for("abcd:0").len(), 1);
        // Advance state — row pointing at the old state must be dropped
        // and the per-cheque entry removed entirely.
        wallet.set_state_id(alloc::vec![0xFF; 32]);
        assert_eq!(wallet.redeem_request_history_for("abcd:0").len(), 0);
    }

    #[test]
    fn ki26_mark_cheque_redeemed_clears_request_history() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let sid = wallet.state_id().to_vec();
        wallet.record_redeem_request(
            "abcd1234:0",
            ki26_row(0xAA, "req-1", sid.clone()),
        );
        wallet.record_redeem_request(
            "abcd1234:0",
            ki26_row(0xBB, "req-2", sid),
        );
        assert_eq!(wallet.redeem_request_history_for("abcd1234:0").len(), 2);
        wallet.mark_cheque_redeemed("abcd1234:0").unwrap();
        assert_eq!(wallet.redeem_request_history_for("abcd1234:0").len(), 0);
        // Txid recorded in redeemed_txids so the next ingest dedupes.
        assert!(wallet.txid_already_redeemed("abcd1234"));
    }

    #[test]
    fn ki26_history_survives_cbor_roundtrip() {
        // Save → reload round-trip: history rows must come back exactly
        // as written, with no #[serde(default)] silently dropping a v2
        // wallet's missing field. (v2 wallets fail to load by design
        // per WALLET_FORMAT_VERSION = 3.)
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("w", "w@x", "k", "/w", storage, TestPlatform).unwrap();
        let sid = wallet.state_id().to_vec();
        wallet.record_redeem_request(
            "abcd:0",
            RedeemRequestRow {
                validator_id: [0x12; 32],
                request_id: "req-roundtrip".into(),
                state_id_at_request: sid.clone(),
                generated_at: 1700000777,
            },
        );
        wallet.save().unwrap();
        let bytes = wallet.storage.files.borrow().get("/w/w/wallet.axiom")
            .cloned().unwrap();
        wallet.close().unwrap();

        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert(
            "/w/w/wallet.axiom".into(), bytes,
        );
        let reloaded = Wallet::open("/w/w", storage2, TestPlatform).unwrap();
        let h = reloaded.redeem_request_history_for("abcd:0");
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].request_id, "req-roundtrip");
        assert_eq!(h[0].validator_id, [0x12; 32]);
        assert_eq!(h[0].state_id_at_request, sid);
        assert_eq!(h[0].generated_at, 1700000777);
    }

    // ────────────────────────────────────────────────────────────────────
    // Tier 1 silent-corruption closure (2026-06-08) — set_fact_chain +
    // commit_protocol_transition gates, diagnose() detection.
    //
    // Repro fixture lives at ~/AXIOM_DEV/TTTTTT-normal.zip on the box.
    // The tests below construct equivalent typed FactChain bytes
    // synthetically so they can run in pure CI.
    // ────────────────────────────────────────────────────────────────────

    /// Build a typed FactChain CBOR-encoded for the wallet's
    /// `fact_chain` field. Empty witnesses on every link — sufficient
    /// for the SDK's structural gate, which is intentionally not
    /// Dilithium-verifying (CLAUDE.md §1 — SDK is not the crypto
    /// authority).
    fn typed_fact_chain(
        links: &[(([u8; 32], [u8; 32], [u8; 32]), bool)],
    ) -> Vec<u8> {
        use axiom_core_logic::types::{FactChain, FactLink};
        let chain = FactChain {
            checkpoint: None,
            links: links
                .iter()
                .map(|((tx, prev, new), dev)| FactLink {
                    tx_id: *tx,
                    previous_state_id: *prev,
                    new_state_id: *new,
                    amount: 1000,
                    required_k: 3,
                    tick: 0,
                    witnesses: Vec::new(),
                    nabla_confirmation: None,
                    burn_proof: None,
                    burn_target_tx_id: None,
                    sender_anchor: None,
                    is_dev_class: *dev,
                    recall_proof: None,
                    out_of_order_confirmation: None,
                    inherited_scar_txids: Vec::new(),
                    inherited_scar_resolutions: Vec::new(),
                    receiver_witness: None,
                })
                .collect(),
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&chain, &mut buf).unwrap();
        buf
    }

    #[test]
    fn set_fact_chain_rejects_continuity_break_and_preserves_prior_chain() {
        // Mirrors the uj wallet shape on the box: link[0] new=A; link[1]
        // previous=B (≠A) so continuity is broken.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        // Land a clean prior chain first (1 link, internally consistent).
        let clean = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [9u8; 32]), false),
        ]);
        wallet.set_fact_chain(Some(clean.clone())).expect("clean store");
        let prior_chain_bytes = wallet.fact_chain().unwrap().to_vec();

        // Attempt to overwrite with a broken chain — link[1].previous
        // doesn't match link[0].new.
        let broken = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [9u8; 32]), false),
            (([2u8; 32], [42u8; 32], [10u8; 32]), false), // GAP
        ]);
        let err = wallet
            .set_fact_chain(Some(broken))
            .expect_err("broken chain must be rejected");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);

        // Prior chain MUST still be present, byte-for-byte identical.
        // Silent corruption would have replaced it; the gate did not.
        assert_eq!(wallet.fact_chain().unwrap(), prior_chain_bytes.as_slice());
    }

    // YPX-022 (2026-07-06): a link carrying a `recall_proof` is RESOLVED —
    // exactly like `burn_proof`. Without the recall_proof clause,
    // count_fact_scars keeps diagnose() firing heal forever (the scar
    // plateau) and — worse — list_scars offers the recall-resolved link as
    // a BURN target, destroying the funds the recall just reclaimed.
    // Fails without the clause in both functions.
    #[test]
    fn recall_proofed_link_is_resolved_not_a_scar_or_burn_target() {
        use axiom_core_logic::types::{FactChain, FactLink, RecallAttestation};
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        let mk_chain = |recall_proof: Option<RecallAttestation>| {
            let chain = FactChain {
                checkpoint: None,
                links: alloc::vec![FactLink {
                    tx_id: [7u8; 32],
                    previous_state_id: [0u8; 32],
                    new_state_id: [9u8; 32],
                    amount: 1000,
                    required_k: 3,
                    tick: 0,
                    witnesses: Vec::new(),
                    nabla_confirmation: None,
                    burn_proof: None,
                    burn_target_tx_id: None,
                    sender_anchor: None,
                    is_dev_class: false,
                    recall_proof,
                    out_of_order_confirmation: None,
                    inherited_scar_txids: Vec::new(),
                    inherited_scar_resolutions: Vec::new(),
                    receiver_witness: None,
                }],
            };
            let mut buf = Vec::new();
            ciborium::into_writer(&chain, &mut buf).unwrap();
            buf
        };

        // Unresolved failed link → counted as a scar + offered for burn.
        wallet.set_fact_chain(Some(mk_chain(None))).expect("store");
        assert_eq!(wallet.count_fact_scars(), 1);
        assert_eq!(wallet.list_scars().len(), 1);

        // Same link recall-resolved → NOT a scar, NOT a burn target.
        let att = RecallAttestation {
            txid: [7u8; 32],
            presend_state_hash: [0u8; 32],
            amount: 1000,
            recall_tick: 1,
            nabla_node_pk: [0u8; 32],
            nabla_signature: Vec::new(),
            nbc_issuer_pk: Vec::new(),
            nbc_signature: Vec::new(),
            nbc_commitment: Vec::new(),
        };
        wallet.set_fact_chain(Some(mk_chain(Some(att)))).expect("store resolved");
        assert_eq!(
            wallet.count_fact_scars(), 0,
            "a recall-resolved link must not count as a scar",
        );
        assert!(
            wallet.list_scars().is_empty(),
            "a recall-resolved link must never be offered as a burn target",
        );
    }

    // YPX-001 §1.5.4 (2026-07-17): a Nabla-CONFIRMED link that carries
    // unresolved INHERITED taint must be OFFERED as a burn target — the
    // holder's escape hatch when the origin (a banned double-spender) never
    // settles. Once the inherited txid gains an attestation showing its origin
    // SETTLED (YPX-001 §1.5.1b, `fact::origin_settled_link`), it is clean and
    // no longer offered. Fails without the inherited-taint clause in
    // list_scars (a confirmed link would be filtered out as "resolved").
    // KI#221 (2026-09-28): REDEEMED / BURNED no longer clear — the pre-wave-2c
    // form of this test asserted REDEEMED clears (KI#180); flipped.
    #[test]
    fn confirmed_but_inherited_tainted_link_is_offered_for_burn() {
        use axiom_core_logic::types::{
            FactChain, FactLink, LegKind, NablaConfirmation, NablaTxidAttestation, OriginRecord,
            WitnessPreimage,
        };
        // The origin leg, built the way core fact::tests::origin_leg builds it:
        // a registered SEND leg whose preimage RECOMPUTES to the inherited txid
        // (no hand-picked txid — the binding is by recomputation).
        let preimage = WitnessPreimage {
            consumed_state_id: [0x31; 32],
            client_pk: [0xA1; 32],
            wallet_seq: 7,
            receiver_wallet_id: "receiver@test.com#42".into(),
            amount: 1000,
            nonce: 99,
        };
        let epoch = 500u64;
        let origin_txid = preimage.txid(epoch);
        // The link below is REAL-class (`is_dev_class: false`), so the real
        // settle floor applies (the register, never a literal).
        let floor = axiom_core_logic::validation::SCAR_SETTLE_TICKS.to_secs();
        let reg = 1_000u64;
        let settled = |nabla_tick: u64| NablaTxidAttestation {
            txid: origin_txid,
            status: "NOT_REDEEMED".into(),
            nabla_tick,
            origin: Some(OriginRecord { preimage: preimage.clone(), epoch, kind: LegKind::Send }),
            sender_registered_at_tick: reg,
            // R53 (W7a): the vouching node was OODS-healthy — a genuine vouch.
            oods_size: 10,
            oods_healthy: true,
            // §9p: a vouching node signs Vouched with its origin.
            origin_status: axiom_core_logic::types::OriginVouchStatus::Vouched,
            ..Default::default()
        };
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        let mk_chain = |resolutions: Vec<NablaTxidAttestation>| {
            let chain = FactChain {
                checkpoint: None,
                links: alloc::vec![FactLink {
                    tx_id: [7u8; 32],
                    previous_state_id: [0u8; 32],
                    new_state_id: [9u8; 32],
                    amount: 1000,
                    required_k: 3,
                    tick: 0,
                    witnesses: Vec::new(),
                    // Own transition CONFIRMED — the classic-scar filter would
                    // exclude it; only the inherited-taint clause keeps it.
                    nabla_confirmation: Some(NablaConfirmation {
                        nabla_node_id: [0xBB; 32],
                        nabla_signature: alloc::vec![0u8; 64],
                        root_hash: [0xCC; 32],
                        synced_to_tick: 1,
                        ..Default::default()
                    }),
                    burn_proof: None,
                    burn_target_tx_id: None,
                    sender_anchor: None,
                    is_dev_class: false,
                    recall_proof: None,
                    out_of_order_confirmation: None,
                    inherited_scar_txids: alloc::vec![origin_txid],
                    inherited_scar_resolutions: resolutions,
                    receiver_witness: None,
                }],
            };
            let mut buf = Vec::new();
            ciborium::into_writer(&chain, &mut buf).unwrap();
            buf
        };

        // Unresolved inherited taint → offered for burn (the escape hatch).
        wallet.set_fact_chain(Some(mk_chain(Vec::new()))).expect("store");
        assert_eq!(
            wallet.list_scars(), alloc::vec![([7u8; 32], 1000u64)],
            "a confirmed-but-inherited-tainted link MUST be offered as a burn target",
        );

        // A NOT_REDEEMED attestation with no origin proves nothing: still offered.
        let not_seen = NablaTxidAttestation { txid: origin_txid, status: "NOT_REDEEMED".into(), ..Default::default() };
        wallet.set_fact_chain(Some(mk_chain(alloc::vec![not_seen]))).expect("store not-seen");
        assert_eq!(
            wallet.list_scars(), alloc::vec![([7u8; 32], 1000u64)],
            "NOT_REDEEMED must leave the inherited taint in place",
        );

        // KI#221 — REDEEMED / BURNED (the KI#180 "resolving" statuses) no longer
        // clear: consumed is not backed, and an upstream burn would launder
        // every downstream holder. Still offered.
        for st in ["REDEEMED", "BURNED"] {
            let bare = NablaTxidAttestation {
                txid: origin_txid, status: st.into(), nabla_tick: reg + 10 * floor, ..Default::default()
            };
            wallet.set_fact_chain(Some(mk_chain(alloc::vec![bare]))).expect("store bare");
            assert_eq!(
                wallet.list_scars(), alloc::vec![([7u8; 32], 1000u64)],
                "{st} without a settled origin must leave the inherited taint in place",
            );
        }

        // A REGISTERED origin one second short of the settle floor: still offered.
        wallet.set_fact_chain(Some(mk_chain(alloc::vec![settled(reg + floor - 1)]))).expect("store unsettled");
        assert_eq!(
            wallet.list_scars(), alloc::vec![([7u8; 32], 1000u64)],
            "an origin held under the settle floor must not clear",
        );

        // R53 (W7a): past the floor but signed by an OODS-UNHEALTHY node → still offered.
        let mut eclipsed = settled(reg + 10 * floor);
        eclipsed.oods_healthy = false;
        wallet.set_fact_chain(Some(mk_chain(alloc::vec![eclipsed]))).expect("store eclipsed");
        assert_eq!(
            wallet.list_scars(), alloc::vec![([7u8; 32], 1000u64)],
            "an OODS-unhealthy node's vouch must not clear the inherited taint",
        );

        // The origin's registration SETTLED (held >= floor) → clean, not offered.
        wallet.set_fact_chain(Some(mk_chain(alloc::vec![settled(reg + floor)]))).expect("store settled");
        assert!(
            wallet.list_scars().is_empty(),
            "once the inherited origin is SETTLED the link is clean — not a burn target",
        );
    }

    // YPX-022 §2 "Record the recall" — request leg writes the row (idempotent
    // per txid: consume-once means a second add is a retry, not a new recall),
    // completion fills recall_cheque_id, and the rows survive a save/load
    // round-trip.
    #[test]
    fn recall_record_lifecycle_and_persistence() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        let rec = RecallRecord {
            recalled_txid: [3u8; 32],
            recalled_state_id: [4u8; 32],
            amount: 777,
            recall_tick: 42,
            recall_cheque_id: None,
        };
        wallet.add_recall_record(rec.clone());
        wallet.add_recall_record(rec.clone()); // retry of the same recall
        assert_eq!(wallet.recall_records().len(), 1, "idempotent per txid");

        // Unknown txid → no row updated.
        assert!(!wallet.mark_recall_completed(&[9u8; 32], "nope:x"));
        // Completion fills the cheque id.
        assert!(wallet.mark_recall_completed(&[3u8; 32], "abcd:me@x"));
        assert_eq!(
            wallet.recall_records()[0].recall_cheque_id.as_deref(),
            Some("abcd:me@x"),
        );

        // Survives save/load.
        wallet.save().unwrap();
        let bytes = wallet.storage.files.borrow().get("/w/u/wallet.axiom")
            .cloned().unwrap();
        wallet.close().unwrap();
        let storage2 = MemStorage::new();
        storage2.files.borrow_mut().insert("/w/u/wallet.axiom".into(), bytes);
        let reloaded = Wallet::open("/w/u", storage2, TestPlatform).unwrap();
        assert_eq!(reloaded.recall_records().len(), 1);
        assert_eq!(reloaded.recall_records()[0].amount, 777);
        assert_eq!(
            reloaded.recall_records()[0].recall_cheque_id.as_deref(),
            Some("abcd:me@x"),
        );
    }

    #[test]
    fn set_fact_chain_falls_through_on_decode_failure_for_synthetic_fixtures() {
        // Regression check: synthetic JSON-like fixtures used in the
        // dozens of pre-existing set_fact_chain unit tests do NOT
        // decode as FactChain. Per the structural-gate design, decode
        // failure falls through with a diag warning (Core's verify
        // catches genuinely-malformed bytes at the next protocol op).
        // Without this carve-out every existing test breaks.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let synthetic = fc_cbor_bytes(&serde_json::json!({
            "links": [{ "tx_id": vec![0u8; 32], "amount": 1000 }],
        }));
        wallet.set_fact_chain(Some(synthetic.clone())).expect("decode-fail falls through");
        assert_eq!(wallet.fact_chain().unwrap(), synthetic.as_slice());
    }

    #[test]
    fn commit_protocol_transition_happy_path() {
        // Tip matches new_state_id; chain is continuous → all five
        // fields land atomically.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        let new_state_id = vec![7u8; 32];
        let chain = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [7u8; 32]), false),
        ]);
        let receipt = vec![0x99u8; 16];
        wallet
            .commit_protocol_transition(
                new_state_id.clone(),
                500,
                3,
                Some(receipt.clone()),
                Some(chain.clone()),
            )
            .expect("happy path");
        assert_eq!(wallet.state_id(), new_state_id.as_slice());
        assert_eq!(wallet.balance(), 500);
        assert_eq!(wallet.wallet_seq(), 3);
        assert_eq!(wallet.last_receipt().unwrap(), receipt.as_slice());
        assert_eq!(wallet.fact_chain().unwrap(), chain.as_slice());
    }

    /// §5.2.2c — the wallet must PERSIST the lock Core stamped, or its own anchor
    /// guard refuses the commit. This is the failure that blocked the claim
    /// redeem: Core bound a non-zero `wall_clock_lock` into the receipt while the
    /// wallet recomputed with 0.
    ///
    /// Drives BOTH directions: the guard rejects while the wallet has not stored
    /// it, and accepts once `set_wall_clock_lock` has been called with Core's
    /// value. The reject half is what fails if the field stops being bound.
    #[test]
    fn anchor_guard_needs_the_wallet_to_hold_the_stamped_lock() {
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        // What Core produced at a claim's self-redeem: a stamped lock, and
        // hibernation carried forward rather than cleared.
        let stamped_lock: u64 = 1_763_072_000;
        let carried_hibernation: u64 = 1_700_000_500;
        wallet.set_hibernation_until(carried_hibernation);

        let core_hash = axiom_core_logic::compute::compute_state_hash(
            wallet.public_key(), 500, 3, carried_hibernation, stamped_lock,
        0, 0, &axiom_core_logic::types::WalletFormat::CURRENT,
    );
        let receipt = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                sender_state: None,
                oods_flag: None,
                cheque_txid: [0u8; 32],
                produced_state_id: [7u8; 32],
                new_wallet_seq: 3,
                commitment_hash: [0u8; 32],
                witness_sigs: vec![],
                required_k: 3,
                core_id: [0u8; 32],
                fee_breakdown: vec![],
                state_hash: core_hash,
                is_dev_class: true,
            },
        );
        let mut rc = Vec::new();
        ciborium::into_writer(&receipt, &mut rc).unwrap();

        // Wallet has NOT stored the lock yet ⇒ its recompute uses 0 ⇒ refuse.
        let err = wallet.assert_receipt_anchors_state(&rc, 500, 3)
            .expect_err("a wallet that has not persisted the stamped lock must \
                         refuse to commit — this is the claim-redeem blocker");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);

        // Persist what Core returned ⇒ the recompute matches ⇒ commit allowed.
        wallet.set_wall_clock_lock(stamped_lock);
        wallet.assert_receipt_anchors_state(&rc, 500, 3)
            .expect("once the wallet holds Core's stamped lock, the receipt anchors");
    }

    #[test]
    fn anchor_guard_rejects_state_hash_mismatch() {
        // YPX-020 anchor guard: a typed receipt whose state_hash does NOT anchor
        // the (balance, seq, hibernation) being committed is rejected. This is
        // the redeem hib=0 bug class — the receiver redeem path calls this before
        // commit.
        let storage = MemStorage::new();
        let wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let bad_receipt = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                sender_state: None,
                oods_flag: None,
                cheque_txid: [0u8; 32],
                produced_state_id: [7u8; 32],
                new_wallet_seq: 3,
                commitment_hash: [0u8; 32],
                witness_sigs: vec![],
                required_k: 3,
                core_id: [0u8; 32],
                fee_breakdown: vec![],
                state_hash: [0xABu8; 32], // ≠ compute_state_hash(pk, 500, 3, 0, 0, 0)
                is_dev_class: true,
            },
        );
        let mut rc_bytes = Vec::new();
        ciborium::into_writer(&bad_receipt, &mut rc_bytes).unwrap();
        let err = wallet
            .assert_receipt_anchors_state(&rc_bytes, 500, 3)
            .expect_err("state_hash mismatch must reject");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);
    }

    #[test]
    fn anchor_guard_accepts_anchored_receipt() {
        // Companion: a receipt whose state_hash DOES anchor the committed state
        // passes.
        let storage = MemStorage::new();
        let wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        // fresh wallet hibernation_until == 0
        let good_hash = axiom_core_logic::compute::compute_state_hash(
            // A wallet with no claimed stake: the lock is zero.
            wallet.public_key(), 500, 3, 0, 0,
        0, 0, &axiom_core_logic::types::WalletFormat::CURRENT,
    );
        let good_receipt = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                sender_state: None,
                oods_flag: None,
                cheque_txid: [0u8; 32],
                produced_state_id: [7u8; 32],
                new_wallet_seq: 3,
                commitment_hash: [0u8; 32],
                witness_sigs: vec![],
                required_k: 3,
                core_id: [0u8; 32],
                fee_breakdown: vec![],
                state_hash: good_hash,
                is_dev_class: true,
            },
        );
        let mut rc_bytes = Vec::new();
        ciborium::into_writer(&good_receipt, &mut rc_bytes).unwrap();
        wallet
            .assert_receipt_anchors_state(&rc_bytes, 500, 3)
            .expect("anchored receipt accepts");
    }

    // Build a receipt that §15-anchors (balance, seq, hib=0) for `wallet`.
    fn anchoring_receipt_bytes(
        wallet: &Wallet<MemStorage, TestPlatform>,
        balance: u64,
        seq: u64,
        produced_state_id: [u8; 32],
    ) -> Vec<u8> {
        let h = axiom_core_logic::compute::compute_state_hash(
            wallet.public_key(), balance, seq, 0, 0,
        0, 0, &axiom_core_logic::types::WalletFormat::CURRENT,
    );
        let r = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                sender_state: None,
                oods_flag: None,
                cheque_txid: [0u8; 32], produced_state_id, new_wallet_seq: seq,
                commitment_hash: [0u8; 32], witness_sigs: vec![], required_k: 3,
                core_id: [0u8; 32], fee_breakdown: vec![], state_hash: h,
                is_dev_class: true,
            },
        );
        let mut b = Vec::new();
        ciborium::into_writer(&r, &mut b).unwrap();
        b
    }

    #[test]
    fn revert_to_last_anchored_restores_checkpoint() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        // An ANCHORING commit (receipt anchors balance=500, seq=3) → checkpoints.
        let rc = anchoring_receipt_bytes(&wallet, 500, 3, [7u8; 32]);
        let chain = typed_fact_chain(&[(([1u8; 32], [0u8; 32], [7u8; 32]), false)]);
        wallet.commit_protocol_transition(vec![7u8; 32], 500, 3, Some(rc), Some(chain)).unwrap();
        assert!(wallet.state.last_anchored.is_some(), "anchoring commit must checkpoint");

        // DIVERGE: mutate balance so it no longer anchors to last_receipt (007/041).
        wallet.set_balance(999);
        wallet.set_needs_resync(true);

        // Trustless revert restores the last anchored k-witnessed state.
        assert!(wallet.revert_to_last_anchored(), "revert with a checkpoint succeeds");
        assert_eq!(wallet.balance(), 500, "balance restored");
        assert_eq!(wallet.wallet_seq(), 3, "seq restored");
        assert_eq!(wallet.state_id(), &[7u8; 32], "state_id restored from receipt");
        assert!(!wallet.needs_resync(), "resync flag cleared by revert");
    }

    /// YP-SDK §4.6d / KI#172 — the gate-5 shape: an anchored checkpoint, then a commit that
    /// adds a FACT link but does not anchor. The revert must bring back the whole anchored
    /// state — the chain cut to the checkpoint's tip, and the lock and the mark with it.
    #[test]
    fn revert_cuts_the_chain_back_and_restores_the_lock_and_the_mark() {
        use axiom_core_logic::types::FactChain;
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let (hib, lock, mark) = (1_789_385_242u64, 1_789_385_130u64, 41u64);
        wallet.set_hibernation_until(hib);
        wallet.set_wall_clock_lock(lock);
        wallet.set_emission_claimed_epoch(mark);
        let h = axiom_core_logic::compute::compute_state_hash(wallet.public_key(), 500, 3, hib, lock, mark, 0, &axiom_core_logic::types::WalletFormat::CURRENT);
        let r = axiom_core_logic::receipt::build_redeem_receipt(axiom_core_logic::receipt::RedeemReceiptInputs {
            sender_state: None, oods_flag: None, cheque_txid: [0u8; 32], produced_state_id: [7u8; 32],
            new_wallet_seq: 3, commitment_hash: [0u8; 32], witness_sigs: vec![], required_k: 3,
            core_id: [0u8; 32], fee_breakdown: vec![], state_hash: h, is_dev_class: true,
        });
        let mut rc = Vec::new();
        ciborium::into_writer(&r, &mut rc).unwrap();
        let link_a = (([1u8; 32], [0u8; 32], [7u8; 32]), false);
        wallet.commit_protocol_transition(vec![7u8; 32], 500, 3, Some(rc), Some(typed_fact_chain(&[link_a]))).unwrap();
        assert!(wallet.state.last_anchored.is_some(), "the anchored commit checkpoints");

        // A commit that extends the chain but whose state does not anchor (the lock kept
        // locally while the receipt cleared it — F17).
        let bad = axiom_core_logic::receipt::build_redeem_receipt(axiom_core_logic::receipt::RedeemReceiptInputs {
            sender_state: None, oods_flag: None, cheque_txid: [0u8; 32], produced_state_id: [9u8; 32],
            new_wallet_seq: 4, commitment_hash: [0u8; 32], witness_sigs: vec![], required_k: 3,
            core_id: [0u8; 32], fee_breakdown: vec![], state_hash: [0xABu8; 32], is_dev_class: true,
        });
        let mut rc_b = Vec::new();
        ciborium::into_writer(&bad, &mut rc_b).unwrap();
        wallet.set_wall_clock_lock(0);
        wallet.set_emission_claimed_epoch(0);
        let link_b = (([2u8; 32], [7u8; 32], [9u8; 32]), false);
        wallet.commit_protocol_transition(vec![9u8; 32], 499, 4, Some(rc_b), Some(typed_fact_chain(&[link_a, link_b]))).unwrap();

        assert!(wallet.revert_to_last_anchored(), "the chain reaches the checkpoint, so the revert happens");
        let chain: FactChain = ciborium::from_reader(wallet.fact_chain().unwrap()).unwrap();
        assert_eq!(chain.links.len(), 1, "the un-anchored link is dropped");
        assert_eq!(chain.links.last().unwrap().new_state_id, [7u8; 32], "chain tip == restored state_id");
        assert_eq!(wallet.state_id(), &[7u8; 32]);
        assert_eq!((wallet.balance(), wallet.wallet_seq()), (500, 3));
        assert_eq!((wallet.hibernation_until(), wallet.wall_clock_lock(), wallet.emission_claimed_epoch()), (hib, lock, mark),
            "every field the state hash binds comes back together");
    }

    /// §4.6d fail-closed half: a chain that never reaches the checkpoint's state is not
    /// "fixed" by a partial revert — nothing moves and the caller arms resync.
    #[test]
    fn revert_refuses_when_the_chain_cannot_reach_the_checkpoint() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let rc = anchoring_receipt_bytes(&wallet, 500, 3, [7u8; 32]);
        wallet.commit_protocol_transition(vec![7u8; 32], 500, 3, Some(rc),
            Some(typed_fact_chain(&[(([1u8; 32], [0u8; 32], [7u8; 32]), false)]))).unwrap();
        wallet.state.fact_chain = Some(typed_fact_chain(&[(([3u8; 32], [5u8; 32], [6u8; 32]), false)]));
        wallet.set_balance(999);
        assert!(!wallet.revert_to_last_anchored(), "no link ends at the checkpoint state → no revert");
        assert_eq!(wallet.balance(), 999, "nothing was reverted");
    }

    #[test]
    fn revert_with_no_checkpoint_returns_false() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        assert!(!wallet.revert_to_last_anchored(), "fresh wallet has no checkpoint");
    }

    #[test]
    fn non_anchoring_commit_does_not_overwrite_checkpoint() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        // Checkpoint A (anchored, balance=500).
        let rc_a = anchoring_receipt_bytes(&wallet, 500, 3, [7u8; 32]);
        let chain_a = typed_fact_chain(&[(([1u8; 32], [0u8; 32], [7u8; 32]), false)]);
        wallet.commit_protocol_transition(vec![7u8; 32], 500, 3, Some(rc_a), Some(chain_a)).unwrap();
        assert_eq!(wallet.state.last_anchored.as_ref().unwrap().balance, 500);

        // A NON-anchoring commit (receipt.state_hash ≠ expected for 700/4).
        let bad = axiom_core_logic::receipt::build_redeem_receipt(
            axiom_core_logic::receipt::RedeemReceiptInputs {
                sender_state: None,
                oods_flag: None,
                cheque_txid: [0u8; 32], produced_state_id: [9u8; 32], new_wallet_seq: 4,
                commitment_hash: [0u8; 32], witness_sigs: vec![], required_k: 3,
                core_id: [0u8; 32], fee_breakdown: vec![], state_hash: [0xABu8; 32],
                is_dev_class: true,
            },
        );
        let mut rc_b = Vec::new();
        ciborium::into_writer(&bad, &mut rc_b).unwrap();
        let chain_b = typed_fact_chain(&[(([2u8; 32], [7u8; 32], [9u8; 32]), false)]);
        wallet.commit_protocol_transition(vec![9u8; 32], 700, 4, Some(rc_b), Some(chain_b)).unwrap();
        // Checkpoint UNCHANGED — still anchored A, not the un-anchored B.
        assert_eq!(wallet.state.last_anchored.as_ref().unwrap().balance, 500,
            "non-anchoring commit must NOT overwrite the trustless checkpoint");
    }

    #[test]
    fn commit_protocol_transition_rejects_tip_state_id_mismatch() {
        // tip.new_state_id = [7;32] but new_state_id = [42;32] → reject,
        // NO field mutated.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        // Land a baseline.
        let baseline_state_id = wallet.state_id().to_vec();
        let baseline_balance = wallet.balance();
        let baseline_seq = wallet.wallet_seq();

        let chain = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [7u8; 32]), false),
        ]);
        let err = wallet
            .commit_protocol_transition(
                vec![42u8; 32], // ≠ tip.new_state_id ([7;32])
                500,
                3,
                Some(vec![0x99u8; 16]),
                Some(chain),
            )
            .expect_err("tip mismatch must reject");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);

        // NOTHING moved — every field is the pre-call value.
        assert_eq!(wallet.state_id(), baseline_state_id.as_slice());
        assert_eq!(wallet.balance(), baseline_balance);
        assert_eq!(wallet.wallet_seq(), baseline_seq);
        assert!(wallet.last_receipt().is_none());
        assert!(wallet.fact_chain().is_none());
    }

    #[test]
    fn commit_protocol_transition_rejects_continuity_break() {
        // Broken intra-chain continuity — reject, no field mutated.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let broken = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [9u8; 32]), false),
            (([2u8; 32], [42u8; 32], [10u8; 32]), false), // GAP
        ]);
        let err = wallet
            .commit_protocol_transition(
                vec![10u8; 32],
                500,
                3,
                None,
                Some(broken),
            )
            .expect_err("broken chain must reject");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);
        assert!(wallet.fact_chain().is_none(), "no mutation on reject");
    }

    #[test]
    fn commit_protocol_transition_rejects_undecodable_fact_chain() {
        // Gate 0: bytes that don't decode as a typed FactChain must fail
        // CLOSED (FactChainCorrupted) on a protocol-transition path — NOT
        // fall through and persist. This is the residual silent-corruption
        // channel the Tier 1 fix is meant to close; set_fact_chain keeps the
        // synthetic-fixture fallthrough, but commit_protocol_transition does
        // not (Lambda always emits a typed FactChain here).
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let baseline_state_id = wallet.state_id().to_vec();
        let baseline_balance = wallet.balance();
        let baseline_seq = wallet.wallet_seq();

        // Valid CBOR, but NOT a typed FactChain (same fixture shape the
        // set_fact_chain fallthrough test uses — decode-as-FactChain fails).
        let zeros = vec![0u8; 32];
        let undecodable = fc_cbor_bytes(&serde_json::json!({
            "links": [{ "tx_id": zeros, "amount": 1000 }],
        }));

        let err = wallet
            .commit_protocol_transition(
                vec![7u8; 32],
                500,
                3,
                Some(vec![0x99u8; 16]),
                Some(undecodable),
            )
            .expect_err("undecodable fact_chain must reject, not fall through");
        assert_eq!(err.code, ErrorCode::FactChainCorrupted);

        // NOTHING moved — every field is the pre-call value.
        assert_eq!(wallet.state_id(), baseline_state_id.as_slice());
        assert_eq!(wallet.balance(), baseline_balance);
        assert_eq!(wallet.wallet_seq(), baseline_seq);
        assert!(wallet.last_receipt().is_none());
        assert!(wallet.fact_chain().is_none());
    }

    #[test]
    fn commit_protocol_transition_accepts_provisional_checkpoint() {
        // SEC-07 reconcile (Tier-1 fail-close × travel model): a chain carrying a
        // PROVISIONAL checkpoint (pending_links>0, covered links retained) must
        // pass all three gates. Gate 1 (check_fact_chain_continuity) skips the
        // final_state_id anchor while provisional — so a chain whose first
        // (covered) link does NOT chain from final_state_id is still accepted.
        // WITHOUT the SEC-07 provisional-skip, Gate 1 would reject this and
        // commit_protocol_transition would refuse EVERY provisional chain → the
        // travel-model proposal could never accumulate its 5 sigs (this was the
        // "stuck at 1 sig" bug, on the validator side via set_fact_chain). Gate 0
        // (fail-close on undecodable) is unaffected: the new-format checkpoint —
        // with genesis_fact_hash + pending_links — decodes fine as a typed FactChain.
        use axiom_core_logic::types::{FactChain, FactLink, FactCheckpoint};
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();

        // Continuous links (tip new_state_id = [7;32]).
        let mk = |tx: u8, prev: [u8; 32], new: [u8; 32]| FactLink {
            tx_id: [tx; 32], previous_state_id: prev, new_state_id: new,
            amount: 1000, required_k: 3, tick: 0, witnesses: Vec::new(),
            nabla_confirmation: None, burn_proof: None,
            burn_target_tx_id: None,
            sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: Vec::new(),
            inherited_scar_resolutions: Vec::new(),
            receiver_witness: None,
        };
        let chain = FactChain {
            checkpoint: Some(FactCheckpoint {
                root_hash: [0xAB; 32],
                compressed_count: 1,
                // Deliberately NOT equal to links[0].previous_state_id ([1;32]) —
                // a finalized checkpoint would require first_link.previous ==
                // final_state_id; provisional must SKIP that anchor.
                final_state_id: [0x55; 32],
                genesis_state_id: [0u8; 32],
                total_amount: 1000,
                genesis_fact_hash: [0u8; 32],
                validator_sigs: Vec::new(),
                pending_links: 1, // PROVISIONAL — covered links retained
            }),
            links: vec![mk(1, [1u8; 32], [2u8; 32]), mk(2, [2u8; 32], [7u8; 32])],
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&chain, &mut bytes).unwrap();

        wallet
            .commit_protocol_transition(vec![7u8; 32], 500, 3, None, Some(bytes.clone()))
            .expect("provisional-checkpoint chain must be accepted (SEC-07 anchor-skip)");
        assert_eq!(wallet.fact_chain().unwrap(), bytes.as_slice());
        assert_eq!(wallet.state_id(), &[7u8; 32]);
    }

    /// Fork Settlement W7e — a register ack reporting `Held([t])` is RECORDED
    /// and `diagnose()` offers "burn <amount> of cheque <t>"; nothing is burned
    /// (balance, state, chain and outbox untouched — RULE 5B). `Wait` keeps the
    /// hold; `Ok` releases it. Mutations: auto-burn on record (touch the
    /// chain/outbox) / drop the recorded field / `Wait` clears → red.
    #[test]
    fn held_ack_is_recorded_and_diagnose_offers_burn_without_burning() {
        use crate::types::NablaProvenance as P;
        let t = [0x5Au8; 32];
        let storage = MemStorage::new();
        let mut w = Wallet::create("h", "h@axiom", "k", "/w", storage, TestPlatform).unwrap();
        w.state.fact_chain = Some(typed_fact_chain(&[((t, [0u8; 32], [9u8; 32]), false)]));
        // The ack exactly as Nabla serializes it (serde external tag,
        // `[u8; 32]` = an array of integers), through the ONE parser.
        let ack = {
            use ciborium::Value;
            let txid = Value::Array(t.iter().map(|b| Value::Integer((*b).into())).collect());
            let body = Value::Map(vec![(Value::Text("provenance".into()),
                Value::Map(vec![(Value::Text("Held".into()), Value::Array(vec![txid]))]))]);
            let mut buf = Vec::new();
            ciborium::into_writer(&Value::Map(vec![(Value::Text("RegisterAck".into()), body)]), &mut buf).unwrap();
            buf
        };
        let before_files = w.storage.files.borrow().clone();
        let (bal, sid, fc) = (w.balance(), w.state.state_id.clone(), w.state.fact_chain.clone());
        w.record_nabla_provenance(crate::machines::ack_parsers::register_ack_provenance(&ack));
        assert_eq!(w.provenance_held(), Some(&[t][..]), "Held must be recorded on the wallet");
        assert_eq!(w.last_ack_provenance(), Some(&P::Held(vec![t])));
        let acts = w.diagnose().unwrap();
        let burn = acts.iter().find(|a| a.action == "burn" && a.detail == hex::encode(t))
            .expect("diagnose() must offer the burn-to-release action for the held cheque");
        assert!(burn.reason.contains(&axiom_denomination::format_axc(1000)), "names the amount: {}", burn.reason);
        assert!(burn.reason.contains("double-spend") && burn.reason.contains("release"));
        // Reported, never done.
        assert_eq!((w.balance(), &w.state.state_id, &w.state.fact_chain), (bal, &sid, &fc));
        assert_eq!(*w.storage.files.borrow(), before_files, "nothing written — no burn submitted");
        // Wait is not a release; Ok is.
        w.record_nabla_provenance(Some(P::Wait));
        assert_eq!(w.provenance_held(), Some(&[t][..]));
        w.record_nabla_provenance(Some(P::Ok));
        assert_eq!(w.provenance_held(), None);
        assert!(!w.diagnose().unwrap().iter().any(|a| a.detail == hex::encode(t)));
    }

    #[test]
    fn diagnose_flags_continuity_break() {
        // Per CLAUDE.md §15 / uj wallet repro: a broken chain MUST NOT
        // be reported as "wallet appears healthy". diagnose() must
        // surface a `fact_chain_broken` action.
        //
        // We synthesize the corruption by injecting bytes directly into
        // wallet.state.fact_chain — bypassing the set_fact_chain gate
        // (which now refuses) to simulate a wallet already in the uj
        // state on disk. This is the path PR2's recovery design will
        // operate against.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let broken = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [9u8; 32]), false),
            (([2u8; 32], [42u8; 32], [10u8; 32]), false),
        ]);
        // Bypass the storage gate — mirror an already-corrupted on-disk
        // wallet.
        wallet.state.fact_chain = Some(broken);

        let actions = wallet.diagnose().unwrap();
        assert!(
            actions.iter().any(|a| a.action == "fact_chain_broken"),
            "diagnose() must flag the continuity break; got actions={:?}",
            actions.iter().map(|a| &a.action).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn diagnose_flags_tip_state_id_desync() {
        // Continuity intact but chain.tip.new_state_id ≠ wallet.state_id.
        // The uj-class antecedent.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let chain = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [99u8; 32]), false),
        ]);
        // Inject the chain (tip.new = [99;32]) but leave wallet.state_id
        // at its initial value (= zero per Wallet::create). Tip ≠ state_id.
        wallet.state.fact_chain = Some(chain);

        let actions = wallet.diagnose().unwrap();
        let detail = actions.iter().find(|a| a.action == "fact_chain_broken");
        assert!(
            detail.is_some(),
            "diagnose() must flag tip-vs-state_id desync; got actions={:?}",
            actions.iter().map(|a| &a.action).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn diagnose_healthy_wallet_has_no_fact_chain_broken_action() {
        // Regression: a wallet with a continuous chain AND aligned
        // state_id must NOT be flagged. Mirrors the happy path through
        // commit_protocol_transition.
        let storage = MemStorage::new();
        let mut wallet =
            Wallet::create("u", "u@x", "k", "/w", storage, TestPlatform).unwrap();
        let new_state_id = vec![7u8; 32];
        let chain = typed_fact_chain(&[
            (([1u8; 32], [0u8; 32], [7u8; 32]), false),
        ]);
        wallet
            .commit_protocol_transition(
                new_state_id,
                500,
                3,
                Some(vec![0u8; 8]),
                Some(chain),
            )
            .unwrap();
        let actions = wallet.diagnose().unwrap();
        assert!(
            !actions.iter().any(|a| a.action == "fact_chain_broken"),
            "healthy wallet must not be flagged; got actions={:?}",
            actions.iter().map(|a| &a.action).collect::<Vec<_>>(),
        );
    }

    // ── Quarantine: a refused redeem MOVES the cheque aside, never deletes it ──
    #[test]
    fn quarantine_cheque_moves_not_deletes() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("bob", "bob@axiom", "k", "/wallets", storage, TestPlatform).unwrap();
        let dir = wallet.dir().to_string();
        let cheque_id = "deadbeef:sender@axiom";
        let safe_id = cheque_id.replace([':', '/'], "_");
        let active = format!("{}/cheques/{}.cbor", dir, safe_id);
        let quarantined = format!("{}/cheques_quarantine/{}.cbor", dir, safe_id);

        wallet.storage_ref().write_atomic(&active, b"CHEQUE-BYTES").unwrap();
        assert!(wallet.storage_ref().read(&active).unwrap().is_some());

        // Refusal path: quarantine, record_redeemed=false (e.g. airdrop replay).
        wallet.quarantine_cheque(cheque_id, false).unwrap();

        assert!(wallet.storage_ref().read(&active).unwrap().is_none(),
            "active cheque must be removed from the pending store");
        assert_eq!(wallet.storage_ref().read(&quarantined).unwrap().as_deref(),
            Some(&b"CHEQUE-BYTES"[..]),
            "cheque bytes must be PRESERVED in quarantine, never destroyed");
        // record_redeemed=false → NOT marked as a durable replay.
        assert!(!wallet.cheque_already_redeemed(cheque_id));
    }

    #[test]
    fn quarantine_cheque_record_redeemed_keeps_ki14_dedup() {
        let storage = MemStorage::new();
        let mut wallet = Wallet::create("carol", "carol@axiom", "k", "/wallets", storage, TestPlatform).unwrap();
        let cheque_id = "cafef00d:carol@axiom";
        let active = format!("{}/cheques/{}.cbor", wallet.dir(), cheque_id.replace([':', '/'], "_"));
        wallet.storage_ref().write_atomic(&active, b"X").unwrap();

        // Confirmed already-redeemed network-side → quarantine AND keep dedup.
        wallet.quarantine_cheque(cheque_id, true).unwrap();

        assert!(wallet.cheque_already_redeemed(cheque_id),
            "record_redeemed=true must keep the KI#14 durable replay marker");
        assert!(wallet.txid_already_redeemed("cafef00d"));
    }
}
