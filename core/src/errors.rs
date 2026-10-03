//! SDK error types — every error carries a code, message, and recovery action.
//!
//! Design principle: the developer never needs to understand AXIOM protocol
//! internals to handle an error. See YP SDK §8.

use alloc::string::String;
use core::fmt;

/// Every public SDK function returns `Result<T, SdkError>`.
#[derive(Debug)]
pub struct SdkError {
    /// Stable error code. Safe to match on. Never changes across SDK versions.
    pub code: ErrorCode,

    /// Human-readable message. One sentence. Suitable for UI display.
    pub message: String,

    /// What the developer should do next.
    pub recovery: Recovery,

    /// If this error originated from a network rejection, the raw network
    /// error code is preserved here for diagnostics/logging.
    /// Developers should NOT match on this — match on `code` instead.
    pub network_code: Option<String>,
}

/// Stable error codes. Once assigned, a code never changes meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // ── Send ────────────────────────────────────────────────────────────
    /// Amount + fee exceeds wallet balance.
    InsufficientBalance,
    /// Recipient address is malformed or invalid.
    InvalidRecipient,
    /// Transaction succeeded but post-transaction registration incomplete.
    SendSuccessRegistrationPending,
    /// All validators unreachable after retries.
    NetworkTimeout,
    /// A validator ANSWERED and rejected — a protocol verdict, not a
    /// network condition. KI#103: this used to be reported as
    /// `NetworkTimeout`, which sent every diagnosis chasing the network
    /// when a validator had already said exactly what was wrong.
    ValidatorRejected,
    /// Validators are temporarily overloaded.
    NetworkCongested,
    /// Wallet state diverged from network — heal required.
    WalletDrifted,
    /// Amount is below the dust threshold.
    DustAmount,
    /// At least one validator from the previous send attempt accepted
    /// (advanced its ledger past the wallet's current state) but the
    /// run failed before reaching k=3 finalize. Subsequent sends from
    /// the wallet's last-saved state will see "S-ABR LOOKUP MISS" /
    /// E_STATE_ID_CONSUMED from those validators, because their stored
    /// state is ahead of the wallet's. Caller must invoke CLARA TX_HEAL
    /// (Recovery::Heal) — the SDK has populated wallet.poisoned_committers
    /// with the validator(s) that already accepted, so the heal path
    /// knows which ledgers to reconcile.
    PartialCommit,
    /// The user cancelled the send before the final witness request
    /// was dispatched. If no validator had witnessed yet, no funds
    /// moved and the wallet is untouched (`Recovery::Fatal`). If one
    /// or more validators had already witnessed, the partial-commit
    /// accounting ran instead and the error surfaces as
    /// [`ErrorCode::PartialCommit`], not this code.
    SendCancelled,
    /// YPX-001 §1.5.1: the sender's FACT chain carries unresolved
    /// scar(s) and the overlapped validator PAUSED the send pending
    /// receiver consent. Nothing was witnessed; no funds moved. The
    /// receiver has been notified (out-of-band mailbox message) with
    /// a 6-digit passcode. The SDK persisted the paused send's
    /// parameters; once the receiver shares the passcode, re-initiate
    /// with `send_with_scar_passcode` — same txid, so the validator
    /// matches the stored passcode. If the receiver declines, do
    /// nothing (the paused send simply never happens) or start a
    /// fresh send to a different receiver (which invalidates the
    /// pending record automatically once the wallet moves).
    ScarConsentRequired,
    /// ForkSettlement §4 / R3, Q4 (KI#221, SDK wave 5): the wallet's FACT
    /// chain carries an INHERITED origin (money it received) whose sender
    /// REGISTERED it at Nabla but whose registration has not yet SETTLED
    /// (`axiom_core_logic::fact::origin_settle_ready_at` — Core's ONE
    /// ready-time definition; settle floor 200 s real / 40 s dev on the
    /// vouching node's clock). The SDK REFUSED the send before any witness
    /// request: nothing was witnessed, no funds moved. `recovery` is
    /// `RetryAfter(N)` — N seconds on the vouching node's clock until the
    /// origin settles; retrying then clears the inherited scar by itself (the
    /// sweep splices the settled attestation) and the send proceeds without
    /// ever meeting the receiver-consent gate (`ScarConsentRequired`).
    ///
    /// Operational / WaitAndRetry — the same classification as Core's
    /// `E_TX_VELOCITY_TOO_FAST`: the network is healthy and nobody is at
    /// fault; this is NOT consent and NOT a heal/burn trigger. If it recurs
    /// PAST the settle floor, the origin is contested (a fork was registered)
    /// and the scar is real — `diagnose()` then offers burn.
    ///
    /// ⚠ RULE 5: this is SDK convenience (it spares the honest user a consent
    /// round on a transient scar). The load-bearing rule is Core's
    /// `origin_settled_link` / `origin_settled_cl5` — an SDK that skips this
    /// wait just walks into the consent gate; it cannot clear anything.
    ScarSettling,
    /// §23.15 TVL (KI#227, 2026-09-29): the send's OODS reading cannot clear
    /// Core's Transaction Velocity Limit — the attested tick is fewer than
    /// `TX_VELOCITY_MIN_TICKS` (dev twin for a dev-class account) after the
    /// previous receipt's `oods_flag.tick`. The SDK already fetched ONE fresh
    /// reading (the cached one is refreshed only by a register ack, so a failed
    /// register left it stale) and it is still inside the floor — or no Nabla
    /// node answered. REFUSED before any witness request: nothing was witnessed,
    /// no funds moved. `recovery` is `RetryAfter(N)` (N = seconds until the
    /// floor clears on the fresh reading's clock), or `Retry` when no node
    /// answered.
    ///
    /// Operational / WaitAndRetry — the SDK-side twin of Core's
    /// `E_TX_VELOCITY_TOO_FAST`, raised locally so the wallet does not spend a
    /// witness round on a guaranteed refusal. NOT a heal/burn trigger.
    ///
    /// ⚠ RULE 5: convenience only. The load-bearing rule is Core's
    /// `validation.rs::verify_tx_velocity`; a patched SDK that skips this gets
    /// `E_TX_VELOCITY_TOO_FAST` from every validator instead.
    TxVelocityWait,
    /// KI#101 (2026-09-12): validator selection could not seat the S-ABR
    /// overlap the previous round requires — too few of the previous
    /// witnesses are reachable (blacklisted / cooled down). The round was
    /// NOT started. Retry when they are back, or HAL if they are gone.
    InsufficientOverlap,

    // ── Recv ────────────────────────────────────────────────────────────
    // recv() is lenient — malformed cheques are skipped, not errors.
    // An empty inbox returns Ok(vec![]), not an error.

    // ── Redeem ──────────────────────────────────────────────────────────
    /// Cheque ID not found in pending store.
    ChequeNotFound,
    /// Cheque not yet mature — retry after the given delay.
    ChequeNotReady,
    /// Cheque rejected — sender flagged or double-spend detected.
    ChequeRejected,
    /// §4.6 verification did not converge in this pass — the
    /// caller's [`crate::types::ChequeAcceptance::RequireConfirmed`]
    /// policy refused to redeem an unconfirmed cheque. Caller
    /// retries the verify pass later before redeeming again.
    ChequeVerifyPending,
    /// The redeem round finalized at the validators but the finalizer's
    /// chain-bearing reply has NOT ARRIVED YET. NOT a failure.
    ///
    /// ⚠ AXIOM IS ASYNC AND HAS NO DEADLINE. Only the finalizer's reply
    /// carries `receiver_fact_chain`, and over a real mail carrier it can land
    /// minutes after the other k-1 replies. Measured 2026-08-25: a chain was
    /// built correctly by beta, delivered correctly by Purelymail, and was
    /// still sitting UNREAD in the wallet's own `inbox/new` — while the redeem
    /// had already returned a FATAL error because it stopped waiting at k
    /// signatures. Two such chains were recovered from disk after the fact.
    ///
    /// The wallet is untouched and the round is resumable: the caller simply
    /// has not received the chain yet and cannot finalize until it does. That
    /// is the ONE genuinely serial point in the protocol — a wallet without its
    /// chain must not trade — so the correct response is to WAIT, not to fail.
    ///
    /// ⚠ POLICY LIVES IN THE APPLICATION (RULE 5(B) / §14). The SDK reports
    /// this and stops; how long to wait is the app's decision, never the SDK's.
    /// Do NOT turn this back into a fatal error to make a counter look tidy —
    /// that is what made a waiting wallet read as a broken one.
    ChainNotYetReceived,
    /// Cheque was already redeemed.
    ChequeAlreadyRedeemed,
    /// YPX-022 §2.1.2a (KI#205): Nabla's `register_recall` answered
    /// `CLAIMED` — the addressed receiver has registered an AUTHENTICATED
    /// cheque claim (signed by the key the cheque is addressed to), so the
    /// send was DELIVERED and there is nothing to recall. The claim is the
    /// delivery terminal for as long as a recall is possible at all; a
    /// receiver who claimed and never redeemed still holds a cheque that is
    /// theirs. Sibling of `ChequeAlreadyRedeemed` (the post-redeem terminal).
    RecallRefusedClaimed,
    /// Redeem succeeded but post-transaction registration incomplete.
    RedeemSuccessRegistrationPending,
    /// Local Core CL5 could not produce a valid redeem execution proof
    /// (Core rejected the redeem, or accepted but emitted no DMAP trace).
    /// §15 makes `cl5_execution_proof` mandatory and local CL5 is
    /// deterministic over the receiver's own inputs, so the redeem is
    /// aborted client-side BEFORE any witness request instead of shipping
    /// an empty proof and waiting for the validator quorum to reject it
    /// with `E_LAMBDA_CL5_PROOF_MISSING`. See `/tmp/axiom-cl5.log` for the
    /// rejection reason.
    RedeemLocalCl5Failed,
    /// Fork Settlement W7e-a (spec R52c): the redeem's leg preimage, built by
    /// Core's ONE constructor from the local CL5 run + the receiver's DECLARED
    /// state, does not reproduce the redeem commitment the k validators
    /// signed. The redeem itself is k-signed and committed, but the SDK
    /// REFUSES to register an unverifiable leg at Nabla (its door would
    /// refuse it anyway, RULE 5) — the link stays unregistered. Not
    /// retryable: the same inputs rebuild the same leg.
    RedeemLegUnverifiable,

    // ── Heal ────────────────────────────────────────────────────────────
    /// Wallet is healthy — nothing to heal.
    HealNotNeeded,
    /// Some issues fixed, some remain — retry.
    HealPartial,
    /// Heal failed — network unreachable during recovery.
    HealFailed,
    /// KI#43: CLARA refused the heal because the healed-from state HIT the
    /// monotonic consumed-state check (`consumed_already_txid_registered` /
    /// `consumed_already_garbage`). Either the wallet genuinely already
    /// advanced past this state (already healed / double-spent — nothing to
    /// recover), or this is a consumed-bloom FALSE POSITIVE — which today is
    /// NOT adjudicable (no exact record predates KI#43a) and permanently
    /// blocks this wallet's heal. Distinct code so wallets/dashboards can
    /// identify a KI#43-stranded wallet instead of seeing a generic heal
    /// failure; when KI#43b (propagation-time rejection) lands, this is the
    /// signal that routes into adjudication. Design:
    /// `AXIOM_DESIGN_NablaAntiEntropy.md` §12.4.1.
    HealConsumedCheckHit,
    /// KI#43b: the consumed-check hit is being ADJUDICATED — the serving
    /// hashmap node opened the §12.4.4 barrier (querying every recording
    /// peer's exact record) and has no verdict yet. Retry shortly: the
    /// verdict is cached node-side, so the retry gets either a clean heal
    /// (bloom false positive proven) or the terminal
    /// [`ErrorCode::HealConsumedCheckHit`].
    HealAdjudicationPending,

    // ── Wallet lifecycle ────────────────────────────────────────────────
    /// Directory already exists at the given path.
    WalletAlreadyExists,
    /// No wallet found at the given path.
    WalletNotFound,
    /// Wallet is locked by another process.
    WalletLocked,
    /// In-memory wallet state diverged from the on-disk file — another
    /// process advanced state under us. Caller MUST reload the wallet
    /// from disk before retrying. Surfaces the concurrent-fork race
    /// where a redeem subprocess writes state while a send subprocess
    /// is still building its witness payload off the pre-redeem state.
    /// `Recovery::Retry` — drop the stale handle, load fresh, retry.
    WalletStateStale,
    /// A protocol Machine (send / recv / redeem / heal) is already
    /// running on this wallet handle. The operation is single-flight
    /// per Q3 of the StateMachine design — wait for the current
    /// Machine to finish before starting another.
    WalletBusy,
    /// A resumable witness round is outstanding for this wallet. Building a
    /// NEW transaction now would consume state the mesh may already have
    /// spent (the saved round may have COMMITTED at the validators — YPX-016
    /// replays their responses on resume). KI#112: proceeding here is what
    /// stranded wallets. Call `resume_send()` (or let the round be discarded
    /// by a verdict / WalletStateStale) before sending again.
    PendingRoundOutstanding,
    /// Wallet was created by a newer SDK version.
    WalletVersionMismatch,
    /// KI#216 INITIAL-ANCHOR: `initial_anchor()` was called on a wallet that
    /// already has history (a state, a receipt, a balance). The anchor is the
    /// wallet's self-made FIRST state and nothing else — a used wallet is
    /// already key-anchored; use `heal()` for recovery.
    WalletAlreadyAnchored,
    /// Recovery: provided wallet_secret does not match the stored
    /// one, so the caller cannot prove ownership of this wallet
    /// (and therefore cannot rotate its wallet_key). No state
    /// mutation occurred; surface a "wrong backup secret" error.
    WalletSecretMismatch,
    /// Routine password change: caller supplied an `old_wallet_key`
    /// that doesn't match the stored auth_hash, so the rotation is
    /// refused. No state mutation occurred; surface "wrong current
    /// password" to the user.
    WalletKeyMismatch,
    /// Storage read/write error.
    StorageError,
    /// Internal SDK invariant violation — please report.
    InternalError,
    /// FACT chain continuity is structurally broken — either an internal
    /// `link[i].previous_state_id != link[i-1].new_state_id` gap, a
    /// class-lock violation, a checkpoint-anchor mismatch, OR the chain's
    /// tip `new_state_id` does not equal `wallet.state_id`. Surfaces at
    /// `set_fact_chain` / `commit_protocol_transition` / `diagnose()`.
    ///
    /// The wallet REFUSES to persist the broken chain (set_fact_chain
    /// keeps the prior chain on rejection), so this code at the protocol-
    /// transition boundary means the silent-corruption hole is closing as
    /// designed — surface the bug, do not paper over it.
    ///
    /// `Recovery::Fatal` until the dedicated continuity-recovery path
    /// (PR2) lands. A wallet already in this state cannot send; receive
    /// still works (redeem path doesn't re-verify the source chain).
    FactChainCorrupted,
    /// `axiom_sdk::setup()` was not called before the SDK was used.
    /// setup() verifies the Core ELF is reachable and caches it for
    /// CL1 execution-proof generation. Without setup, every broadcast
    /// op would silently degrade to an empty proof and Lambda would
    /// reject with "CL1: missing execution proof".
    SdkNotInitialized,

    // ── Phase A pool refusals (genesis claim) ───────────────────────────
    /// Every Nabla in the mesh refused the genesis-claim register with
    /// the per-Nabla cycle cap. The mesh isn't permanently saturated —
    /// each Nabla's cycle counter rolls over independently — so the
    /// caller should prompt the user to retry after the latest
    /// observed reset_tick (carried in the error message as
    /// `reset_tick=NNN`). `Recovery::RetryAfter`.
    AirdropPerNablaCapsExhausted,
    /// The mesh-wide cycle cap is reached. No Nabla in the mesh can
    /// grant a claim until the mesh-cycle resets at the reset_tick
    /// embedded in the message. `Recovery::RetryAfter`.
    AirdropMeshCapReached,
    /// The pool is permanently drained (Airdrop hit its 600,000 AXC
    /// cap, or DevTreasury hit its 1M dev-AXC cap). No future cycle
    /// will refill — the protocol provides no refill mechanism for
    /// these pools. `Recovery::Fatal` from the wallet's perspective.
    AirdropPoolExhausted,

    // ── Version skew ────────────────────────────────────────────────────
    /// The server (Nabla) reported a wire-protocol version newer than
    /// this SDK was built against. The wallet binary is out of date and
    /// MAY misinterpret newer error codes or wire-format additions.
    /// Mac/desktop wallets should surface an "Update required" prompt
    /// instead of letting the user keep operating with a stale SDK.
    /// `Recovery::Fatal`.
    SdkVersionTooOld,
}

impl ErrorCode {
    /// The canonical recovery action for this code, **independent of
    /// the call site**. This is the authoritative spec — every SDK
    /// call site that surfaces this code should construct an
    /// `SdkError` whose `recovery` field matches this method's
    /// return value (or use `SdkError::from_code` which derives from
    /// this method by default).
    ///
    /// Before this method existed, recovery disposition was decided
    /// per call site, and the same code could surface as `Retry` at
    /// one site and `Fatal` at another. The bug pattern:
    /// `AirdropPerNablaCapsExhausted` shipped as
    /// `SdkError::retry_after(...)` from `fund_genesis`'s register
    /// loop while the Mac UI surfaced a "Try again" button — but
    /// `fund_genesis` didn't save a `PendingRegistration` for resume,
    /// so the next call hit a fresh witness round and failed with
    /// `StateMismatch`. The misclassification was structural: the
    /// SDK said "retryable" without actually wiring the retry.
    /// Closed by [the recoverable-cap-rejection commit] (af4f4932).
    /// Code-anchored canonical recovery makes the next such drift
    /// surface in code review instead of in a soak.
    ///
    /// Disposition reasoning anchors:
    ///   - YP §17.11.7.1   — failure-mode table (genesis claim)
    ///   - YP SDK §8       — every error carries a recovery hint
    ///   - CLAUDE.md §14   — HEAL is the recovery mechanism;
    ///                       client-side state sync is forbidden
    pub fn canonical_recovery(self) -> Recovery {
        use ErrorCode::*;
        match self {
            // ── Send ─────────────────────────────────────────────
            // Insufficient balance is a user-input issue, not a
            // wallet-state problem. The same op with a smaller amount
            // succeeds. Surface as Fatal (show message) — there's no
            // programmatic retry that helps.
            InsufficientBalance => Recovery::Fatal,
            // Address typo / wrong format — same logic.
            InvalidRecipient => Recovery::Fatal,
            // Witness round succeeded but the post-TX Nabla register
            // didn't confirm. The wallet saved a `PendingRegistration`;
            // calling `complete_registration` resumes from there.
            SendSuccessRegistrationPending => Recovery::CompleteRegistration,
            // No validator reachable. Transient network issue — try
            // again. If still failing after several retries, the user
            // surfaces network-down to the user, but the SDK's
            // recovery hint stays "retry" because the eventual fix is
            // to retry once connectivity returns.
            NetworkTimeout => Recovery::Retry,
            // Validators overloaded — back off and retry. Same hint
            // as NetworkTimeout from the SDK's perspective.
            NetworkCongested => Recovery::Retry,
            // A validator answered with a verdict. Retrying the identical
            // round replays the identical rejection, so the recovery hint
            // is Heal (re-anchor), same family as WalletDrifted.
            ValidatorRejected => Recovery::Heal,
            // S-ABR drift / mismatch — wallet is out of step with
            // validators' stored state. Heal is the canonical
            // recovery (self-send re-anchors the wallet). CLAUDE.md
            // §14 — never resync from validators directly.
            WalletDrifted => Recovery::Heal,
            // User input issue.
            DustAmount => Recovery::Fatal,
            // ≥2 validators committed without full k-quorum. The SDK
            // recorded poisoned_committers + garbage_state_ids; heal
            // converges every validator on the debited state. This is
            // YP §17.11 partial-commit territory — sender debited,
            // recipient gets nothing, but wallet stays operational
            // post-heal. See `project_partial_commit_sender_loss`.
            PartialCommit => Recovery::Heal,
            // User-initiated abort. If no validator witnessed yet, no
            // state moved → nothing to recover, surface to user as
            // "you cancelled". If a witness slipped through, the SDK
            // emits PartialCommit instead, not this code.
            SendCancelled => Recovery::Fatal,
            // Receiver consent pending — not retryable by the SDK
            // (the passcode must arrive out-of-band from the receiver)
            // and not fatal to the wallet (nothing moved). Fatal is
            // the honest hint: the CALLER decides to re-initiate via
            // send_with_scar_passcode once consent arrives.
            ScarConsentRequired => Recovery::Fatal,
            // Inherited origin registered but not yet settled — waits itself
            // out (ForkSettlement §4, Q4). The canonical hint is Retry; the
            // refusal site uses `inherited_sweep::scar_settling_error`, which
            // carries the real seconds as `RetryAfter(N)`.
            ScarSettling => Recovery::Retry,
            // TVL (KI#227) — waits itself out. Canonical hint Retry; the refusal
            // site (`send::tvl_wait_error`) carries RetryAfter(N) when it knows N.
            TxVelocityWait => Recovery::Retry,
            InsufficientOverlap => Recovery::Retry,

            // ── Redeem ───────────────────────────────────────────
            // Cheque ID not in store — user-input issue or stale
            // reference. Show to user.
            ChequeNotFound => Recovery::Fatal,
            // Cheque needs maturity (§4.6 verify hasn't converged
            // yet). Caller waits for the §4.6 verify pass and
            // retries — Retry is the right hint; the maturity wait
            // is a property of the bundle, not a fixed
            // RetryAfter(secs) value the SDK knows up front.
            ChequeNotReady => Recovery::Retry,
            // Sender flagged / double-spend detected at Nabla.
            // Cheque is dead; no recovery exists.
            ChequeRejected => Recovery::Fatal,
            // §4.6 verify didn't converge under `RequireConfirmed`.
            // Caller retries after a network round-trip.
            ChequeVerifyPending => Recovery::Retry,
            // The round finalized at the validators; only the finalizer's
            // chain-bearing reply is outstanding. Retryable BY DEFINITION —
            // AXIOM has no deadline, the wallet is untouched, and the reply
            // may already be in the inbox. Never Fatal: a waiting wallet is
            // not a broken one (measured 2026-08-25, see the variant's doc).
            ChainNotYetReceived => Recovery::Retry,
            // Cheque is already redeemed — show to user.
            ChequeAlreadyRedeemed => Recovery::Fatal,
            // The cheque was CLAIMED by its addressed receiver — delivered;
            // the recall can never succeed for this txid. Same class as
            // ChequeAlreadyRedeemed: show the user, nothing to retry.
            RecallRefusedClaimed => Recovery::Fatal,
            // Same shape as SendSuccessRegistrationPending: the
            // redeem TX succeeded at validators but the Nabla
            // register didn't confirm. complete_registration
            // finishes it.
            RedeemSuccessRegistrationPending => Recovery::CompleteRegistration,
            // Local CL5 is deterministic over the receiver's own inputs —
            // retrying or picking another validator can't change the
            // outcome. Fatal: the user must resolve the cheque/state
            // problem (see /tmp/axiom-cl5.log), not retry.
            RedeemLocalCl5Failed => Recovery::Fatal,
            // Deterministic rebuild — a retry produces the same leg.
            RedeemLegUnverifiable => Recovery::Fatal,

            // ── Heal ─────────────────────────────────────────────
            // Wallet is healthy — no error to recover from. Show
            // to user (this surfaces when the caller asked for a
            // heal that isn't needed).
            HealNotNeeded => Recovery::Fatal,
            // Heal made progress but some issues remain — retrying
            // the heal call clears the rest.
            HealPartial => Recovery::Retry,
            // Network unreachable during heal — same shape as
            // NetworkTimeout. Retry once network is back.
            HealFailed => Recovery::Retry,
            // KI#43: the consumed-check hit is FINAL — the barrier either
            // refused (real consumption / unclean recorder) or does not
            // exist on this mesh. Fatal is the honest hint.
            HealConsumedCheckHit => Recovery::Fatal,
            // KI#43b: barrier in flight — the verdict lands within a tick
            // or two; retry gets the answer.
            HealAdjudicationPending => Recovery::Retry,

            // ── Wallet lifecycle ─────────────────────────────────
            // Directory collision — user picks a different path.
            WalletAlreadyExists => Recovery::Fatal,
            // Path doesn't exist — user picks a valid path.
            WalletNotFound => Recovery::Fatal,
            // Another process holds the lock. Caller retries once
            // the other process releases.
            WalletLocked => Recovery::Retry,
            // Concurrent fork advanced state under the in-memory
            // handle. Caller reloads from disk and retries.
            WalletStateStale => Recovery::Retry,
            // Single-flight enforcement — wait for the in-flight
            // Machine to finish.
            WalletBusy => Recovery::Retry,
            // The recovery IS resume — surface that, not a blind retry.
            PendingRoundOutstanding => Recovery::Retry,
            // Wallet file was written by a newer SDK. Show to user
            // — they need a newer SDK build.
            WalletVersionMismatch => Recovery::Fatal,
            WalletAlreadyAnchored => Recovery::Fatal,
            // Wrong wallet_secret — show to user.
            WalletSecretMismatch => Recovery::Fatal,
            // Wrong current password — show to user.
            WalletKeyMismatch => Recovery::Fatal,
            // Filesystem error — usually user / sysadmin
            // intervention needed.
            StorageError => Recovery::Fatal,
            // Internal SDK invariant violation. Bug.
            InternalError => Recovery::Fatal,
            // FACT chain continuity broken. No automatic recovery path
            // yet (PR2). Surface to the user with a clear "wallet
            // cannot send" message + the broken-link diagnostic.
            FactChainCorrupted => Recovery::Fatal,
            // setup() not called at process startup — caller must
            // fix application code. Fatal at this run, but the next
            // run with setup() fixes it.
            SdkNotInitialized => Recovery::Fatal,

            // ── Phase A pool refusals (genesis claim) ────────────
            // YP §17.11.7.1 — per-Nabla cycle cap. RECOVERABLE: the
            // SDK saves PendingRegistration in fund_genesis; a
            // future claim_genesis_full call resumes via
            // complete_registration (which is what the canonical
            // recovery surfaces). Cycle reset ≈ 10 min per node.
            AirdropPerNablaCapsExhausted => Recovery::CompleteRegistration,
            // YP §17.11.7.1 — mesh-wide cycle cap. Same recovery
            // path as PerNablaCap — pending registration awaits
            // cycle reset (~12 h). Same canonical recovery; the UI
            // copy differs (the SDK error message carries the
            // distinguishing context).
            AirdropMeshCapReached => Recovery::CompleteRegistration,
            // YP §17.11.7.1 — pool permanently drained. No refill
            // mechanism exists at the protocol layer. Genuinely
            // terminal for the claim (but not for the wallet
            // identity — claim simply isn't available).
            AirdropPoolExhausted => Recovery::Fatal,

            // ── Version skew ─────────────────────────────────────
            // Server reports a wire-protocol version newer than
            // this SDK was built against. Show to user — they need
            // a newer SDK build.
            SdkVersionTooOld => Recovery::Fatal,
        }
    }

    /// Convenience: true iff the canonical recovery is `Fatal` AND
    /// the code represents a wallet-identity-terminal state (vs an
    /// internal-bug fatal). YP §17.11.7.2-style "wallet is dead,
    /// create new keypair" cases. Used by UI to discriminate the
    /// "create new pair" button vs the "show stack trace" button —
    /// both are `Fatal` recoveries but the user-facing action
    /// differs.
    ///
    /// Currently: PartialCommit and AirdropPoolExhausted are the
    /// only two terminals at SDK level. Note PartialCommit's
    /// canonical recovery is `Heal` — when heal succeeds, the
    /// wallet is operational again (just with the partial-commit
    /// debit applied per project_partial_commit_sender_loss).
    /// AirdropPoolExhausted is the only purely-terminal SDK code;
    /// it doesn't bring down the wallet — it just removes the
    /// claim-AXC affordance forever.
    pub fn is_wallet_terminal(self) -> bool {
        matches!(self, ErrorCode::AirdropPoolExhausted)
    }
}

/// What the developer should do to recover from this error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    /// Just call the same function again. Transient failure.
    Retry,

    /// Wait this many seconds, then retry.
    RetryAfter(u64),

    /// Call `wallet.heal()` first, then retry the original operation.
    Heal,

    /// Call `wallet.recv()` first — needed data hasn't arrived yet.
    CheckInbox,

    /// Call `wallet.complete_registration(txid)` to finish interrupted registration.
    CompleteRegistration,

    /// Nothing to do programmatically. Show the message to the user.
    Fatal,
}

// ── Display / Error impls ───────────────────────────────────────────────

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}", self.code, self.message)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SdkError {}

impl SdkError {
    /// Create a fatal error with no network code.
    pub fn fatal(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            recovery: Recovery::Fatal,
            network_code: None,
        }
    }

    /// Create a retryable error.
    pub fn retryable(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            recovery: Recovery::Retry,
            network_code: None,
        }
    }

    /// Create an error that requires heal() before retry.
    pub fn needs_heal(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            recovery: Recovery::Heal,
            network_code: None,
        }
    }

    /// Create an error the caller should retry only after a specific
    /// timestamp/tick. Used for Phase A pool-cap refusals where the
    /// mesh-cycle has saturated; retrying immediately is wasted work
    /// and the SDK has the precise reset_tick from the Nabla.
    pub fn retry_after(code: ErrorCode, retry_after_secs: u64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            recovery: Recovery::RetryAfter(retry_after_secs),
            network_code: None,
        }
    }

    /// Attach a raw network error code for diagnostics.
    pub fn with_network_code(mut self, code: impl Into<String>) -> Self {
        self.network_code = Some(code.into());
        self
    }

    /// Build an `SdkError` whose `recovery` field is the canonical
    /// disposition for the code (per `ErrorCode::canonical_recovery`).
    /// Preferred constructor for call sites that don't have a
    /// code-specific reason to override the canonical recovery.
    ///
    /// Use the explicit constructors (`retryable`, `retry_after`,
    /// `needs_heal`, `fatal`) only when the call site genuinely
    /// needs a non-canonical disposition (e.g. `retry_after` with a
    /// specific reset_tick that the canonical `Retry` doesn't
    /// convey). In every other case, prefer this constructor — it's
    /// structurally impossible for a call site to misclassify the
    /// recovery if the disposition is derived from the code.
    pub fn from_code(code: ErrorCode, message: impl Into<String>) -> Self {
        let recovery = code.canonical_recovery();
        Self {
            code,
            message: message.into(),
            recovery,
            network_code: None,
        }
    }
}

pub type SdkResult<T> = Result<T, SdkError>;

#[cfg(test)]
mod tests {
    use super::*;

    /// ForkSettlement wave 5 test 12 — `ScarSettling` is a wait, never a
    /// consent/heal/terminal state. Mutation: map it to `Fatal` → red.
    #[test]
    fn scar_settling_is_retry_after_and_not_terminal() {
        let e = crate::inherited_sweep::scar_settling_error(42, 1);
        assert_eq!(e.code, ErrorCode::ScarSettling);
        assert_eq!(e.recovery, Recovery::RetryAfter(42));
        assert!(e.message.contains("retry_after=42"), "Python sees only the message (A6): {}", e.message);
        assert_eq!(ErrorCode::ScarSettling.canonical_recovery(), Recovery::Retry);
        assert!(!ErrorCode::ScarSettling.is_wallet_terminal());
    }
}
