//! Wallet heal orchestration — resync, CLARA TX_HEAL, burn.
//!
//! `wallet.heal()` analyzes wallet state and performs the appropriate
//! recovery operation. Developers never need to understand the protocol
//! details — they call `heal()` and the SDK figures out what to do.

use std::time::{SystemTime, UNIX_EPOCH};

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::types::{HealSummary, TxRecord, TxType};
use axiom_sdk_core::Wallet;

use crate::outbox::write_outbox_eml;

/// Clone `cfg` and fill in empty validator / Nabla fields from the SDK
/// runtime (hint files loaded by `axiom_sdk::setup()`). Caller-supplied
/// values win.
fn fill_heal_config_defaults(cfg: &HealConfig) -> HealConfig {
    let mut out = cfg.clone();
    let rt = crate::runtime::runtime();
    if out.validators.is_empty() {
        out.validators = rt.validator_triples();
    }
    if out.nabla_tcp_addresses.is_empty() {
        out.nabla_tcp_addresses = rt.nabla_tcp.clone();
    }
    if out.nabla_http_addresses.is_empty() {
        out.nabla_http_addresses = rt.nabla_http.clone();
    }
    out
}

/// Configuration for heal operations.
#[derive(Clone)]
pub struct HealConfig {
    /// Wallet's email address.
    pub from_email: String,
    /// Maildir root path.
    pub maildir_path: String,
    /// Validator entries: (validator_id, UMP email, fee_rate_bps).
    /// `validator_id = blake3(sphincs_pk)`.
    pub validators: Vec<([u8; 32], String, u32)>,
    /// Nabla node TCP addresses (e.g. "127.0.0.1:7300").
    pub nabla_tcp_addresses: Vec<String>,
    /// Nabla node HTTP addresses (e.g. "127.0.0.1:6226").
    pub nabla_http_addresses: Vec<String>,
}

/// Perform automatic wallet recovery.
///
/// Analyzes wallet state and runs the appropriate recovery:
/// 1. If `poisoned_committers` + `garbage_state_ids`: TX_HEAL + CLARA
/// 2. If scarred FACT links: attempt supplemental registration or burn
///
/// There is NO Nabla-resync step — CLAUDE.md §14 forbids a client
/// adopting wallet state from Nabla (a rollback/replay vector). The
/// `needs_resync` flag is only a Step-2 burn guard; divergence recovery
/// is always the key-proved, validator-witnessed TX_HEAL of Step 1.
///
/// Returns a summary of what was found and fixed.
pub fn heal<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<HealSummary> {
    // Gate: SDK must be set up. See sdk::runtime::ensure_setup for why.
    crate::runtime::ensure_setup()?;

    // Fill in defaults from runtime — see send.rs for the rationale.
    let config = fill_heal_config_defaults(config);
    let config = &config;

    // ── Supplemental-registration auto-sweep (YP §17.9.4.3) ─────
    //
    // Drain any pending Nabla registers from prior failed sends/redeems
    // BEFORE running heal. If pending registers succeed via the sweep,
    // their scars clear in-place and heal may have less work to do
    // (fewer scars trigger scar-burn). Mirrors send.rs / redeem.rs.
    let mut permanent_conflicts: Vec<String> = Vec::new();
    let mut awaiting_backfill: Vec<String> = Vec::new(); // KI#204
    // A scar the entry sweep CLEARS is an issue found and fixed — by this heal.
    // It used to be credited to nobody: the sweep ran before the counters existed,
    // so a heal whose sweep registered the wallet's only scar returned
    // `issues_fixed: 0` (and `healthy: false` whenever a cheque was waiting).
    // MEASURED soak s2r89750690: 17 of the run's 27 "validator_reject" failures
    // were exactly this — `supplemental-sweep: attempted=1 succeeded=1`, the next
    // fork read `scars=0`, and the harness had logged `TX_HEAL failed`. Counted the
    // KI#183 way: by what actually CLEARED, never by what was attempted.
    let scars_before_sweep = count_scars(wallet);
    if !wallet.pending_registrations().is_empty() {
        let summary = crate::registration::drain_before_state_advance( // KI#204: an explicit recovery op retries NOW
            
            wallet, nabla, &config.nabla_http_addresses,
        );
        permanent_conflicts = summary.permanent_conflicts.clone();
        awaiting_backfill = summary.awaiting_backfill.clone();
        if summary.succeeded > 0 || summary.still_pending > 0 {
            eprintln!(
                "[heal] supplemental-sweep: attempted={} succeeded={} still_pending={} skipped_throttled={} skipped_no_nabla={}",
                summary.attempted, summary.succeeded, summary.still_pending,
                summary.skipped_throttled, summary.skipped_no_nabla,
            );
        }
    }

    let swept_clear = scars_before_sweep.saturating_sub(count_scars(wallet));
    let mut issues_found = swept_clear;
    let mut issues_fixed = swept_clear;

    // ── Step 1: CLARA TX_HEAL if state is poisoned ──────────
    // No resync — adopting Nabla state is a replay attack vector.
    // Mismatch recovery is ALWAYS through CLARA TX_HEAL: prove you
    // hold the key, heal forward from the poisoned state, let Core
    // verify the chain cryptographically.
    //
    // Gate on garbage_state_ids alone. `garbage_state_ids` is the
    // signal "the wallet's own state diverged — re-anchor it";
    // `poisoned_committers` is a separate concern (which validators to
    // route around) and can legitimately be empty — e.g. an S-ABR
    // "insufficient overlap" rejection records garbage with no
    // committer. `do_clara_heal` handles an empty committer set: it
    // routes the heal to fresh validators (see the routing block).
    if !wallet.garbage_state_ids().is_empty() {
        issues_found += 1;
        match do_clara_heal(wallet, nabla, config, axiom_core_logic::types::TxKind::Heal, None, None, false) {
            Ok(true) => { issues_fixed += 1; }
            Ok(false) => {} // Not enough to heal (soft: insufficient witnesses / balance)
            // KI#45: hard failures are SURFACED, not swallowed. This includes
            // a failed CLARA leg (the wallet is committed + registered, but
            // the heal is not complete) and genuine pre-commit faults
            // (receipt verify, commit, save). The pre-fix `Err(_) => {}` is
            // the discard pattern that hid a dead CLARA path for 2.5 months.
            Err(e) => return Err(e),
        }
    }

    // ── Step 1.5: RE-REGISTER a scarred tip BEFORE burning it (safety) ──
    // A scar is an UN-CONFIRMED register, not necessarily an orphan: the killed-
    // mid-round-HAL case leaves the wallet's k-witnessed tip transition
    // un-registered (Nabla's SMT fell behind). The right FIRST resort is to
    // RE-SUBMIT that transition (the fact-chain tip, whose sigs last_receipt
    // holds), NOT to burn it. Burning is irreversible, destroys funds, and can
    // NEVER re-align a state divergence — auto-burning here is the §1 treadmill
    // bug. So: whenever there's a scar (and Step 1's CLARA path didn't apply),
    // try the re-register first. Outcomes:
    //   • Confirmed → Nabla re-aligned, the scar gains its confirmation, no burn
    //     (register_with_nabla clears needs_resync).
    //   • "does not match receipt" → Nabla is behind by >1 (a deeper divergence,
    //     e.g. a wallet that burned itself further pre-fix). register_with_nabla
    //     SETS needs_resync, which BLOCKS Step 2's burn below — the wallet stops
    //     bleeding and is surfaced for a re-anchor / manual chain re-register.
    //   • genuinely un-registerable scar → falls through to Step 2 burn as before.
    if wallet.needs_resync()
        // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus (CLAUDE.md #14) and core/SDK disagree.
        || (count_scars(wallet) > 0 && wallet.garbage_state_ids().is_empty())
    {
        issues_found += 1;
        // ── P2 (KI#52). Do NOT fire an out-of-order tip register while the
        // ordered queue still holds older links.
        //
        // Nabla keeps ONE head per bucket and accepts a register only when
        // `old_state == smt.current`. If any older link is still unregistered
        // the tip's `old_state` cannot match, so this attempt is doomed BY
        // CONSTRUCTION -- and it does not fail harmlessly:
        // `register_with_nabla`'s divergence branch sets `needs_resync`, which
        // BLOCKS the Step 2 burn below. A doomed attempt therefore destroys the
        // wallet's own escape route.
        //
        // The queue is the correct mechanism and already ran at heal entry:
        // oldest-first, each entry carrying its OWN k=3 witness sigs from the
        // send/redeem that queued it. Let it drain.
        // KI#204: an adopted-over ANCESTOR stays in the queue on purpose (it waits
        // for Nabla's Backfill) and is BEHIND the head Nabla already holds — it
        // cannot make the tip's `old_state` mismatch, so it must not re-create the
        // KI#124 head-of-line jam by blocking the tip re-register forever.
        let queued = wallet.pending_registrations().iter()
            .filter(|e| !awaiting_backfill.contains(&hex::encode(&e.txid)))
            .count();
        let scars_before = count_scars(wallet);
        if queued > 0 {
            eprintln!(
                "[heal] {} older registration(s) still queued — SKIPPING the tip \
                 re-register: Nabla holds ONE head, so the tip cannot match while \
                 older links are unregistered. The ordered sweep drains them \
                 oldest-first; attempting the tip here would only set needs_resync \
                 and block the burn escape.",
                queued,
            );
        } else if reregister_diverged_tip(wallet, nabla, config) {
            // KI#183 (2026-09-16) — count a fix only when a scar actually CLEARED.
            // An already-aligned Nabla answers Confirmed to the same tip register
            // every time, and counting that as progress let a wallet whose real
            // scar is an older link report "fixed" on every fork forever (soak_r15:
            // `issues_found=9, issues_fixed=1`, 86 failures, zero sends). A check
            // that cannot fail is no check. Honesty of the client's own report —
            // never a gate; Core decides what is scarred.
            let scars_after = count_scars(wallet);
            if scars_after < scars_before {
                issues_fixed += 1;
                eprintln!("[heal] tip re-register: Nabla re-aligned — scar confirmed, NO burn.");
            } else if scars_before == 0 && !wallet.needs_resync() {
                // Entered for `needs_resync` ALONE (no scar anywhere), and the Ack
                // cleared the flag: the issue this step found IS fixed. The branch
                // below used to report "fixed NOTHING … the scar is an older link"
                // about a wallet with no scar at all, and `healthy: false` for a
                // heal that had just succeeded (KI#200 gate, 2026-09-18). Still
                // KI#183-honest: credited only because the flag is observably gone.
                issues_fixed += 1;
                eprintln!("[heal] tip re-register: Nabla re-aligned — divergence flag \
                           cleared (no scar was involved).");
            } else if !awaiting_backfill.is_empty() {
                // KI#204: the surviving scar is an adopted-over ANCESTOR. Telling the
                // client "the escape is the burn" here is what cost six wallets
                // their money. It is real history awaiting Nabla's Backfill.
                eprintln!(
                    "[heal] tip re-register: Nabla answered Confirmed; the remaining scar(s) \
                     {:?} are ANCESTOR link(s) Nabla adopted over (KI#204). NOT burn-eligible — \
                     they await Nabla's Backfill; the wallet keeps its money and stays \
                     consent-gated meanwhile.",
                    awaiting_backfill.iter().map(|t| &t[..t.len().min(8)]).collect::<Vec<_>>(),
                );
            } else {
                eprintln!(
                    "[heal] tip re-register: Nabla answered Confirmed but the scar count did \
                     not move ({} before, {} after) — this heal fixed NOTHING. The scar is an \
                     older link; the escape is the burn (or, when the burn is unaffordable, \
                     receiving more balance first — a scarred wallet may still be paid).",
                    scars_before, scars_after,
                );
            }
        } else if wallet.needs_resync() {
            eprintln!(
                "[heal] state DIVERGENCE: Nabla behind by >1 link — re-register could not \
                 re-align. needs_resync set → Step 2 burn BLOCKED (burning cannot fix a \
                 divergence). Needs a re-anchor / manual chain re-register; will NOT bleed dust.",
            );
        }
        // else: re-register failed for a non-divergence reason — fall through;
        // Step 2 may legitimately burn a genuinely-orphaned scar.
    }

    // ── Step 2: Resolve scarred FACT links via burn ────────────
    // Burn a scarred TX with burn_target_tx_id — normal heal path.
    //
    // Genesis claim scars (wallet_seq=1, no successful Nabla index)
    // are deliberately NOT recovered here. The protocol design is now:
    // fund_genesis pre-flights Nabla TCP reachability before any
    // state change (see send.rs::fund_genesis), so a "partial genesis"
    // (validators committed but Nabla unaware) can only happen if
    // Nabla goes down mid-flight — a tiny window. If that does happen,
    // the wallet is terminally broken (Core CL5 refuses to burn a
    // genesis claim, and a second genesis claim is rejected for the
    // same key). The right user response is to create a new wallet.
    // The SDK does not attempt to repair this state via supplemental
    // register, because the previous attempt to do so (2026-05-12) had
    // a subtle correctness gap — the local balance credit desynced
    // from validator-committed state_id and bricked the wallet on the
    // next send.
    //
    // `poisoned_committers` alone does NOT block burn: when
    // garbage_state_ids has been cleared but poisoned_committers is
    // stale (e.g. partial committers from a prior TX that the wallet
    // never explicitly cleared), the only forward path is scar burn —
    // TX_HEAL has nothing to heal without garbage states.
    // ── Step 2: REPORT scars — do NOT auto-burn ──────────────────
    // Self-tx de-orchestration (docs/AXIOM_DESIGN_SelfTransactions.md): BURN is a
    // deliberate, user-decided, fund-DESTROYING self-send. heal() no longer
    // auto-burns — that autonomous Step-2 burn was the burn-treadmill source. heal
    // reports the unresolved scars (so the wallet reads "not fully healthy"); the
    // app/user calls `burn_scars()` explicitly to resolve them when they choose.
    let scar_count = count_scars(wallet);
    // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus (CLAUDE.md #14) and core/SDK disagree.
    if scar_count > 0 {
        issues_found += scar_count;
    }

    // ── Step 4: Check pending cheques ─────────────────────────
    let cheques_dir = format!("{}/cheques", wallet.dir());
    let pending = wallet.storage_ref().list_dir(&cheques_dir)
        .unwrap_or_default().len() as u32;
    if pending > 0 {
        issues_found += pending;
    }

    let healthy = issues_found == 0 || issues_found == issues_fixed;

    Ok(HealSummary {
        issues_found,
        issues_fixed,
        healthy,
        permanent_conflicts,
        awaiting_backfill,
    })
}

/// `burn_scars`' blocking-drift rule (see the comment at its use): declared
/// garbage (CLARA TX_HEAL owed) or a live CLARA attestation (heal mid-flight).
pub(crate) fn burn_blocked_by_drift<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> bool {
    !wallet.garbage_state_ids().is_empty() || wallet.clara_attestation().is_some()
}

/// Burn (DESTROY) all currently-scarred FACT links — explicit, user-decided.
///
/// Self-tx de-orchestration (`docs/AXIOM_DESIGN_SelfTransactions.md`): a scar burn
/// permanently DESTROYS the scarred link's value (KI#241 F-2b: a send to
/// `BURN_ADDRESS` carrying `burn_target_tx_id` — YPX-001 §1.5.4 — with the
/// self-send heal burn only as the depth-refused fallback; see `ScarBurnShape`). It is NEVER auto-fired by `heal()` — that autonomous
/// Step-2 burn was the burn-treadmill source. The host application calls this when
/// the user explicitly chooses to resolve scars. Client-initiated only (§14).
///
/// Returns the number of scars burned. Bounded by `MAX_FACT_DEPTH + 1` per call
/// (Core's chain-depth limit is the real backpressure); re-call to drain more. A
/// `blocking_drift` (garbage_state_ids / clara_attestation / needs_resync) is NOT
/// burnable — heal/re-anchor that first; returns `Ok(0)` in that case.
pub fn burn_scars<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<usize> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);
    // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus (CLAUDE.md #14) and core/SDK disagree.
    if count_scars(wallet) == 0 {
        return Ok(0);
    }
    // KI#52 (2026-08-02, design decision): `needs_resync` is NOT blocking drift.
    //
    // Every transaction is SCARRED UNTIL REGISTRATION — registration is what
    // clears the scar (`FactLink.nabla_confirmation`), it is not what makes a
    // transition valid; k=3 witness does that. So an unregistered tx is BY
    // DEFINITION a legal burn target, and Core agrees: `validate_burn_target`
    // accepts a link on `own_scarred = nabla_confirmation.is_none()`.
    //
    // Lumping `needs_resync` in here refused the user's burn at exactly the
    // moment it was the only remaining option — a wallet ahead of Nabla could
    // neither re-register (heal re-registers the TIP only) nor write the tx
    // off. The old message ("burning cannot fix a divergence") is true but
    // beside the point: a burn is not meant to re-align the chain, it resolves
    // the scarred tx. The burn's own link will itself be scarred until it
    // registers — normal, not a failure.
    //
    // The other two flags still block: `garbage_state_ids` means a partial
    // commit needs CLARA TX_HEAL first, and a live `clara_attestation` means a
    // heal is mid-flight — its consuming send (the next send, which carries
    // it — KI#256, `send::clara_attestation_for_tx`) has not run yet — burning
    // under either would race a recovery that is already running. ANY committed
    // transition off `healed_to` (send, redeem, claim) drops the attestation
    // (`Wallet::commit_protocol_transition`), so it cannot outlive the heal and
    // block burns forever; the same commit drops every garbage entry that is not
    // the new tip (Fable review 2026-10-03, finding 6).
    if burn_blocked_by_drift(wallet) {
        eprintln!(
            "[burn_scars] refused: wallet has blocking drift \
             (garbage_state_ids / clara_attestation) — CLARA TX_HEAL first; a \
             burn would race an in-flight recovery. NOTE: needs_resync does NOT \
             block a burn (KI#52) — an unregistered tx is scarred by definition \
             and is a legal burn target."
        );
        return Ok(0);
    }
    // Snapshot up front: each burn appends its own freshly-registered FACT link,
    // and a Pending burn-register looks scarred — re-scanning mid-loop could
    // re-burn it. Only burn the scars present at entry.
    const MAX_BURNS_PER_CALL: usize = axiom_core_logic::fact::MAX_FACT_DEPTH + 1;
    let mut scars = find_all_scars(wallet);
    // KI#204 — never burn an adopted-over ANCESTOR whose register is still queued.
    // Such a link is real history (the chain continues through it) that Nabla's
    // KI#68 register door jumped over; its retry is KEPT in the queue for Nabla's
    // Backfill (YP §17.9.4.7). MEASURED soak s2r89750690: six of these were burned
    // — 3,000,000 atoms of k-witnessed, delivered money — because nothing here
    // could tell them from a wedged scar. "Still queued with a retryable receipt"
    // + "the chain continues through it" is that tell. RULE 5: an accident guard
    // for the honest client (burning is a wallet-initiated act either way); the
    // wallet stays consent-gated until the link is confirmed.
    if let Some(chain) = typed_fact_chain(wallet) {
        let before = scars.len();
        scars.retain(|scar| {
            let queued_retryable = wallet.pending_registrations().iter().any(|e| {
                e.txid == scar.tx_id && e.receipt_cbor.is_some() && e.tx_amount.is_some()
            });
            let new_state = chain.links.iter()
                .find(|l| l.tx_id.as_slice() == scar.tx_id.as_slice())
                .map(|l| l.new_state_id);
            !(queued_retryable && new_state.is_some_and(|ns| {
                crate::registration::is_adopted_over_ancestor(&chain, &scar.tx_id, &ns)
            }))
        });
        if scars.len() < before {
            eprintln!(
                "[burn_scars] SKIPPED {} scar(s): adopted-over ANCESTOR(s) with a register \
                 still queued (KI#204) — awaiting Nabla's Backfill; funds NOT destroyed.",
                before - scars.len(),
            );
        }
    }
    if scars.len() > MAX_BURNS_PER_CALL {
        eprintln!(
            "[burn_scars] WARN: {} scars exceeds cap {} (MAX_FACT_DEPTH={}) — an upstream \
             invariant failed. Burning up to the cap; needs operator/Core investigation.",
            scars.len(), MAX_BURNS_PER_CALL, axiom_core_logic::fact::MAX_FACT_DEPTH,
        );
        scars.truncate(MAX_BURNS_PER_CALL);
    }
    let mut burned = 0usize;
    for scar in &scars {
        // KI#241 F-2b — the YPX-001 §1.5.4 shape first (`BURN_ADDRESS` + target:
        // the only shape Nabla's provenance burn exit can see). ONLY if the
        // validators refuse it as FACT-chain-too-deep (a Core without the
        // F-9.4 depth exemption) fall back to the self-send heal burn — which
        // resolves the link in Core but leaves the Nabla exit CLOSED.
        let outcome = match do_burn_scar(wallet, nabla, &config, scar, ScarBurnShape::BurnAddress) {
            Ok(BurnRound::DepthRefused) => {
                eprintln!(
                    "[burn_scars] {}…: the BURN_ADDRESS burn was refused E_FACT_CHAIN_TOO_DEEP — \
                     falling back to the self-send heal burn (Core-only resolution; the Nabla \
                     provenance exit stays CLOSED for this receive — KI#241 F-2b).",
                    hex::encode(&scar.tx_id[..scar.tx_id.len().min(4)]),
                );
                do_burn_scar(wallet, nabla, &config, scar, ScarBurnShape::SelfSendHeal)
            }
            other => other,
        };
        match outcome.map(|r| matches!(r, BurnRound::Done(true))) {
            Ok(true) => burned += 1,
            Ok(false) => {
                eprintln!(
                    "[burn_scars] halted: a burn did not complete (unaffordable / witness \
                     incomplete) — {}/{} burned; re-call to retry.",
                    burned, scars.len(),
                );
                break;
            }
            Err(e) => {
                eprintln!("[burn_scars] halted on error: {} — {}/{} burned",
                    e.message, burned, scars.len());
                break;
            }
        }
    }
    // Closing supplemental-sweep: each burn appended a FACT link + ran its own
    // Nabla register; a Pending register leaves that burn link itself scarred.
    // Confirm in-op so count_fact_scars() reaches 0.
    if burned > 0 && !wallet.pending_registrations().is_empty() {
        let summary = crate::registration::drain_before_state_advance( // KI#204: an explicit recovery op retries NOW
            
            wallet, nabla, &config.nabla_http_addresses,
        );
        if summary.succeeded > 0 || summary.still_pending > 0 {
            eprintln!("[burn_scars] closing-sweep: attempted={} succeeded={} still_pending={}",
                summary.attempted, summary.succeeded, summary.still_pending);
        }
    }
    Ok(burned)
}

/// YPX-020 HAL — re-anchor a dead-overlap wallet (`docs/AXIOM_YPX-020_HAL.md`).
///
/// A HEALTHY wallet whose prior witnesses are all unreachable can no longer
/// meet the k-1 S-ABR overlap on an ordinary send, so it is stuck (a liveness
/// failure, never a double-spend). `heal()` does NOT fix this — heal still
/// needs overlap. This is the invocation side of HAL: a key-proved,
/// validator-witnessed self-send (`X → X'`) carrying `TxKind::HalReanchor`,
/// which Core CL2 accepts WITHOUT the overlap requirement (modes.rs). The
/// double-spend gate the relaxation gives up moves to the Hibernation lock
/// (Core sets `hibernation_until = epoch + HIBERNATION_WINDOW` on the produced
/// state) + the monotonic consumed-state bloom at Nabla (A12 anti-rollback).
///
/// This is client-initiated and explicit — the SDK NEVER fires it
/// autonomously (same posture as `heal()`, CLAUDE.md §14). The host
/// application decides when to invoke it (e.g. after repeated
/// `SABRInsufficientOverlap` rejections on a healthy wallet).
///
/// Returns `Ok(true)` when the re-anchor was k-witnessed and committed,
/// `Ok(false)` when not enough fresh validators witnessed it (retryable).
/// KI#216 INITIAL-ANCHOR (`docs/AXIOM_DESIGN_FirstAnchor.md`, RULED 2026-09-25):
/// a wallet creates its OWN first, key-anchored state before it ever receives,
/// so a cheque intercepted on the way to this never-used address cannot be
/// redeemed by a colliding key (the validator otherwise binds ONE BYTE of the
/// receiver key). It is `heal()`'s re-anchor run from the empty state —
/// amount 0, seq 0→1, fee-exempt, k-witnessed, Nabla-registered — and the ONLY
/// entry allowed to do that: a wallet with ANY history is refused
/// (`WalletAlreadyAnchored`); `heal()` keeps refusing a fresh wallet.
///
/// User-initiated, never at creation, never by the SDK on its own (CLAUDE.md
/// §14). Anchor BEFORE sharing the address — an address shared first is as safe
/// as its mail path, and anyone who learns it can anchor it first (design §3).
/// Returns `Ok(true)` when the first state was k-witnessed and registered.
pub fn initial_anchor<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let has_history = wallet.wallet_seq() != 0
        || wallet.balance() != 0
        || wallet.last_receipt().is_some()
        || !wallet.garbage_state_ids().is_empty()
        || wallet.poisoned_wallet_seq().is_some();
    if has_history {
        return Err(SdkError::fatal(
            ErrorCode::WalletAlreadyAnchored,
            format!(
                "initial_anchor: this wallet already has history (seq={}, balance={}) — it is \
                 key-anchored; use heal() for recovery",
                wallet.wallet_seq(), wallet.balance(),
            ),
        ));
    }
    let config = fill_heal_config_defaults(config);
    do_clara_heal(wallet, nabla, &config, axiom_core_logic::types::TxKind::Heal, None, None, true)
}

pub fn hal_reanchor<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);
    do_clara_heal(wallet, nabla, &config, axiom_core_logic::types::TxKind::HalReanchor, None, None, false)
}

/// YPX-022 RECALL (standard-flow redesign, 2026-07-06 — see the doc's §2 DESIGN
/// REVISION) — reclaim a failed (sub-quorum, `< k`) send whose cheque the
/// receiver can never redeem, via the standard tx → cheque → redeem shape
/// (HAL-flow, forward-only). This call is the REQUEST leg only:
///
///   1. Consume-once at Nabla FIRST: `register_recall` REFUSES a
///      completion-registered txid (no retract), else marks the target
///      recalled (blocks the receiver's redeem) and returns the txid-bound
///      attestation that pins the reclaim amount to the failed send's.
///   2. The witnessed recall self-send (shared engine below) — NORMAL S-ABR
///      overlap, consuming the wallet's CURRENT state like heal/HAL, advancing
///      seq forward. Nabla stamps the RECALL hibernation window on the produced
///      state. There is NO pre-send re-anchor: the send leg never raises the
///      balance (that was the retired Option-B design, which wrote a balance
///      increase on the CL2 path and left the wallet ahead of Nabla's SMT).
///   3. Lambda builds + k-signs the recall cheque server-side from the VERIFIED
///      failed send (payable to the sender for exactly the failed amount, value
///      sourced from the stuck cheque — genesis-claim shape, no fresh debit)
///      and delivers it to the sender's own inbox like any self-send cheque.
///   4. Completion = the sender REDEEMS the recall cheque after the hibernation
///      window via the EXISTING redeem path — the self-redeem is the ONLY step
///      that writes balance (CL5: B−A + A = B) and it clears hibernation
///      (`redeem.rs` self-redeem clear), exactly like HAL completion.
///
/// `failed_send_tx` is the sender's own failed send. Returns `Ok(true)` when
/// the recall self-send was k-witnessed (cheque delivery + redeem follow);
/// a refused recall ("COMPLETED"/"CONFLICT") errors, wallet untouched.
pub fn recall<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
    failed_send_tx: &axiom_core_logic::types::Transaction,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);

    let txid = axiom_core_logic::compute::compute_txid(failed_send_tx);

    // 0. Enquire before recall (§2.1 — "like redeem"): a read-only query-txid
    //    surfaces the legible terminal answer BEFORE the consume-once
    //    reservation is spent. Advisory only — the Nabla-side gate re-checks
    //    under lock and stays the authority; a None (network) falls through.
    if let Some(q) = crate::nabla::query_txid(nabla, &[], &hex::encode(txid)) {
        if q.status == "REDEEMED" {
            let retracted = q.claim_status == "RETRACTED";
            return Err(axiom_sdk_core::errors::SdkError::fatal(
                axiom_sdk_core::errors::ErrorCode::ChequeAlreadyRedeemed,
                if retracted {
                    "This send has already been recalled — the retract is committed and final."
                        .to_string()
                } else {
                    "This cheque has already been redeemed by the receiver — it cannot be recalled."
                        .to_string()
                },
            ));
        }
    }

    // 1. Consume-once at Nabla (§2.2.1 RESERVATION): Ed25519 over BLAKE3("AXIOM_RECALL" || txid)
    //    — the ONE SDK builder (KI#55), shared with the browser HealMachine.
    let sender_sig = wallet.sign(&axiom_sdk_core::send::recall_reservation_digest(&txid))?;
    let attestation = crate::nabla::register_recall(
        nabla, failed_send_tx, wallet.public_key(), &sender_sig,
    )?;

    // 2. The witnessed recall self-send via the shared engine — standard
    //    heal/HAL state model (current state, forward seq). The attestation +
    //    target thread to WitnessRequest.recall_attestation /
    //    tx.recall_target_tx_id; the amount is the failed send's (the
    //    attestation pins it — a substituted amount wouldn't hash to txid).
    let record = axiom_sdk_core::wallet::RecallRecord {
        recalled_txid: txid,
        recalled_state_id: attestation.presend_state_hash,
        amount: attestation.amount,
        recall_tick: attestation.recall_tick,
        recall_cheque_id: None, // filled at the recall cheque's self-redeem
    };
    let witnessed = do_clara_heal(
        wallet, nabla, &config,
        axiom_core_logic::types::TxKind::Recall,
        Some((attestation, txid, failed_send_tx.amount)),
        None,
        false,
    )?;

    // 3. §2 "Record the recall" (REQUIRED): persist the bookkeeping row once
    //    the request leg is k-witnessed. Idempotent per txid (consume-once).
    //    Completion (`recall_cheque_id` fill) lands at the recall cheque's
    //    self-redeem in redeem.rs.
    if witnessed {
        wallet.add_recall_record(record);
        wallet.save()?;
    }
    Ok(witnessed)
}

/// §10.0 FOB fee-claim — the stake wallet collects its validator's swept
/// fees (KI#83 flow: wallet-initiated, validators never contact validators).
///
/// 1. Fetch the Nabla `FobClaimAttestation` (pool FULL at `amount`,
///    claimant = this wallet) — refuse locally if the linkage or class
///    doesn't match, BEFORE spending a witness round.
/// 2. Witnessed self-send, `TxKind::ValidatorWithdrawalMint`, amount = the
///    FULL pool (no balance debit — Core CL2 pins tx to attestation).
///    The claim tx's Nabla register carries the attestation (verify #1:
///    each node re-checks against its OWN pool, then sweeps + PoolSync(0)).
/// 3. Completion = the standard redeem of the k-signed claim cheque
///    (verify #2 fires at cheque-claim) — same as every other receive;
///    no auto-complete here (§14).
///
/// Witness fees/DEED apply as usual — you pay for the fee of your fees.
pub fn claim_validator_fees<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
    validator_id: [u8; 32],
    is_dev: bool,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);

    // 1. Attestation first — a mismatch here is a config error, not a tx.
    let att = crate::nabla::fetch_fob_claim_attestation(nabla, validator_id, is_dev)?;
    let own_address = wallet.address()?;
    if att.linked_wallet_id != own_address {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!(
                "fee claim refused: pool claimant is {} but this wallet is {} — \
                 only the registered stake wallet can claim (§10.0)",
                att.linked_wallet_id, own_address
            ),
        ));
    }
    if att.is_dev != is_dev || att.validator_id != validator_id {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "fee claim refused: attestation validator/class does not match the request".to_string(),
        ));
    }
    if att.amount == 0 {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "fee claim refused: pool is empty (nothing to claim)".to_string(),
        ));
    }

    // 2. Witnessed claim self-send via the shared engine (same state model
    //    as heal/HAL/recall); the fob ctx threads the attestation to the
    //    WitnessRequest (CL2 pins) and to the register (Nabla verify #1).
    do_clara_heal(
        wallet, nabla, &config,
        axiom_core_logic::types::TxKind::ValidatorWithdrawalMint,
        None,
        Some(att),
        false,
    )
}

/// YPX-022 RECALL (forward model) — COMPLETE the reclaim and END hibernation.
/// The witnessed recall self-send set the hibernation lock and Lambda delivered
/// the recall cheque (payable to this wallet for exactly the failed send's
/// amount) to our own inbox; completion is the REDEEM of that cheque — the
/// ONLY step that raises the balance (CL5: B−A + A = B) — and Core CL5 clears
/// hibernation on the self-redeem, the SAME shared completion as HAL
/// (dual-use, not clone). The redeem also fills the wallet's recall record
/// (`recall_cheque_id`) via the cheque's k-signed `recall_target_tx_id`.
/// Call after the convergence window (client self-timed). Returns `Ok(false)`
/// if the recall cheque hasn't arrived yet (retryable).
/// Contribution emission claim (YP §25.2.4, design §4.2a) — sent BY the wallet
/// of the certificate's own key (a validator's stake wallet, a Nabla node's
/// node-key wallet) and PAID TO `operational_wallet_id`. Fetches this epoch's
/// attestation (eligibility and amount decided by the Nabla writer, the
/// request signed with this wallet's key as proof of possession), then runs an
/// ordinary witnessed send stamped `TxKind::EmissionClaim`: no debit here, the
/// pool pays the receiver's cheque; Core admits it only if
/// `attestation.epoch > state.emission_claimed_epoch` and the register moves
/// this wallet's mark to the attested epoch. `pool` = `FOB_CLAIM_POOL_EMISSION`
/// (validator) / `FOB_CLAIM_POOL_EMISSION_NABLA` (Nabla node); `identity_cert`
/// the `VBCProofBundle` CBOR (`emission_identity_bundle` / `nabla-node
/// --emission-bundle`). Returns the witnessed send's result; the receiver
/// redeems the cheque as for any send.
pub fn claim_emission<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &crate::send::SendConfig,
    pool: u8,
    identity_cert: Vec<u8>,
    epoch: u64,
    operational_wallet_id: &str,
) -> SdkResult<axiom_sdk_core::types::SendResult> {
    crate::runtime::ensure_setup()?;
    let own_address = wallet.address()?;
    let claimant_pk: [u8; 32] = wallet.public_key().try_into().map_err(|_| {
        axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            "emission claim: wallet public key is not 32 bytes".to_string(),
        )
    })?;
    let payload = axiom_core_logic::compute::compute_emission_voucher_payload(&claimant_pk, epoch);
    let possession_sig = wallet.sign(&payload)?;
    let req = axiom_core_logic::wire_client::EmissionClaimAttestationRequest {
        pool, identity_cert, claimant_wallet_id: own_address.clone(), claimant_pk, epoch, possession_sig,
    };
    let att = crate::nabla::fetch_emission_claim_attestation(nabla, req)?;
    if att.linked_wallet_id != own_address || att.pool != pool || att.amount == 0 || att.epoch != epoch {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("emission claim refused: attestation claimant={} pool={} amount={} epoch={} (this wallet {}, pool {}, epoch {})",
                att.linked_wallet_id, att.pool, att.amount, att.epoch, own_address, pool, epoch),
        ));
    }
    if att.epoch <= wallet.emission_claimed_epoch() {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("emission claim refused locally: this wallet already claimed epoch {} (attested {})",
                wallet.emission_claimed_epoch(), att.epoch),
        ));
    }
    let amount = att.amount;
    crate::send::send_imperative(
        wallet, operational_wallet_id, amount, nabla, config,
        None, None, None, None, None, Some(&att),
    )
}

/// The `identity_cert` bytes for a validator's emission claim: its stamped certificate
/// bundle (`config/vbc-bundle.cbor`, ValidatorJoin §6b.12), which the writer verifies with
/// `verify_vbc_bundle`. A certificate of chain depth ≥ 1 verifies only with its issuers'
/// certificates in `supporting_vbcs` (Core §5.3), and the bundle `request_vbc` produced
/// already carries them — so a depth ≥ 1 bundle with fewer than three is refused here.
pub fn emission_identity_bundle(bundle_cbor: &[u8]) -> SdkResult<Vec<u8>> {
    let bundle = axiom_sdk_core::validator_join::vbc_bundle_from_cbor(bundle_cbor)?;
    if bundle.target_vbc.chain_depth > 0 && bundle.supporting_vbcs.len() < axiom_core_logic::vbc::VBC_REQUIRED_ISSUERS {
        return Err(axiom_sdk_core::errors::SdkError::fatal(
            axiom_sdk_core::errors::ErrorCode::InternalError,
            format!("emission_identity_bundle: a chain_depth {} certificate needs its {} issuer certificates in the bundle, got {}",
                bundle.target_vbc.chain_depth, axiom_core_logic::vbc::VBC_REQUIRED_ISSUERS, bundle.supporting_vbcs.len())));
    }
    axiom_sdk_core::validator_join::vbc_bundle_to_cbor(&bundle)
}

pub fn recall_complete<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<bool> {
    hal_complete(wallet, nabla, config)
}

/// YPX-020 §2 HAL — COMPLETE the re-anchor and END hibernation.
///
/// Completion IS the **redeem of the re-anchor's distress cheque** (the dust
/// self-send `X→X'` the re-anchor minted, delivered back to our own inbox).
/// There is no separate completion self-send: Core's CL5 clears
/// `hibernation_until` on a wallet's own self-redeem (`execute_cl5`), and Nabla
/// drops its informational hibernation entry on the advance. So this just runs
/// the normal redeem of that distress cheque. Client-initiated only; call after
/// the convergence window (the client self-times it — the lock is clockless).
///
/// Returns `Ok(true)` when the distress cheque was redeemed (hibernation now
/// cleared), `Ok(false)` if it hadn't arrived yet (retryable — or re-enter HAL
/// via `hal_reanchor`).
pub fn hal_complete<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);
    let n = crate::redeem::redeem_pending_self_cheques(
        wallet, nabla,
        &config.from_email,
        &config.maildir_path,
        &config.nabla_tcp_addresses,
        &config.nabla_http_addresses,
    );
    if n > 0 {
        // §2: Core's CL5 cleared `hibernation_until` on the self-redeem's produced
        // state (the witnessed receipt now carries hibernation=0). The generic
        // redeem commit doesn't touch the local flag, so sync it here — otherwise
        // the wallet's local state still says "hibernating" and the NEXT send's §15
        // anchor recomputes a state_hash that won't match the hibernation=0 receipt
        // (E_STATE_NOT_ANCHORED). This is the local mirror of the CL5 clear.
        wallet.set_hibernation_until(0);
        let _ = wallet.save();
        eprintln!("[HAL] completion: redeemed {} distress self-cheque(s) — hibernation cleared", n);
    }
    Ok(n > 0)
}

// ── Burn scarred FACT links ─────────────────────────────────────

/// Info about a scarred FACT link for burning.
struct ScarInfo {
    tx_id: Vec<u8>,
    amount: u64,
    /// KI#183 — WHICH link this scar is. A self-send writes two links under one
    /// txid, so the txid alone does not name one; the burn's outcome is checked
    /// against this. CONVENIENCE ONLY: Core (`fact::unresolved_target_index`) decides
    /// which link a burn resolves — this cannot gate anything (RULE 5).
    new_state_id: Vec<u8>,
}

/// Deserialize the wallet's stored FACT chain into the typed `FactChain`.
///
/// ONE place — `count_scars` and `find_all_scars` both go through here, so
/// neither hand-walks CBOR and neither can drift from the other. The crate
/// already does this in `redeem.rs`, `ark_finalize.rs` and above, so the
/// stored bytes are known to deserialize.
fn typed_fact_chain<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Option<axiom_core_logic::types::FactChain> {
    let fc_bytes = wallet.fact_chain()?;
    match ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(fc_bytes) {
        Ok(fc) => Some(fc),
        Err(e) => {
            // Loud, never silent: a chain we cannot parse cannot be assessed
            // for scars, and the callers below can only answer "0". That is a
            // real problem with the wallet file, not a healthy wallet.
            eprintln!(
                "[scar] FATAL-ish: FACT chain did not deserialize ({e}). Scar \
                 state CANNOT be assessed — callers will report 0, which is an \
                 absence of information, NOT a clean wallet."
            );
            None
        }
    }
}

/// Thin call-through to the ONE Core-owned definition,
/// `axiom_core_logic::fact::link_is_scarred`. Kept as a named local only so
/// call sites read naturally — it adds no rule of its own, and it must never
/// grow one.
///
/// ⚠ MISREADING GUARD (KI#62, 2026-08-04) — this used to be a hand-rolled CBOR
/// walk that re-derived the rule, and the copy silently omitted the
/// inherited-taint clause. A link that is REGISTERED but carries unresolved
/// inherited taint (YPX-001 §1.5.1a) is a scar to Core; it was invisible here,
/// so `count_scars` read 0, the heal trigger never fired, and `burn_scars`
/// returned early — leaving the ONLY escape from inherited taint unreachable
/// while Core counted the link toward `MAX_UNRESOLVED_SCARS`.
///
/// Do not reintroduce a local derivation "to avoid deserializing". The chain is
/// already deserialized into the typed `FactChain` in several places in this
/// crate; reuse that, add a flag if a caller needs different behaviour, and
/// leave the rule in Core.
fn link_is_scarred(link: &axiom_core_logic::types::FactLink) -> bool {
    axiom_core_logic::fact::link_is_scarred(link)
}

/// Every burnable scarred FACT link, in chain order.
///
/// A link qualifies when it is scarred (`link_is_scarred`) and carries the
/// `tx_id` + `amount` that `do_burn_scar` needs as the burn target.
/// `heal()` snapshots this before the burn loop: each burn appends its own
/// freshly-registered link, and re-scanning mid-loop could pick those up
/// and re-burn them.
fn find_all_scars<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Vec<ScarInfo> {
    let Some(fc) = typed_fact_chain(wallet) else { return Vec::new() };
    scars_from_links(&fc.links)
}

/// The burnable scars of a chain, in chain order (pure — testable without a wallet).
fn scars_from_links(links: &[axiom_core_logic::types::FactLink]) -> Vec<ScarInfo> {
    links
        .iter()
        .filter(|link| link_is_scarred(link))
        // A burn needs a target: the txid it retires and the amount it
        // destroys. A link with neither is not burnable, so it is not offered.
        .filter(|link| link.amount > 0)
        .map(|link| ScarInfo {
            tx_id: link.tx_id.to_vec(),
            amount: link.amount,
            new_state_id: link.new_state_id.to_vec(),
        })
        .collect()
}

/// KI#183 — did the burn resolve THE link the caller meant (txid + state id),
/// rather than a sibling sharing its txid? Reporting only: Core decides.
fn intended_link_resolved(links: &[axiom_core_logic::types::FactLink], scar: &ScarInfo) -> bool {
    links.iter().any(|l| {
        l.tx_id.as_slice() == scar.tx_id.as_slice()
            && l.new_state_id.as_slice() == scar.new_state_id.as_slice()
            && !link_is_scarred(l)
    })
}

/// The heal-burn's supplemental-registration retry entry (ForkSettlement wave 5).
///
/// RULE 0 §4 — WRONG (until 2026-09-28): the entry was queued under the SCAR's
/// txid (`scar.tx_id` — the burn tx's `burn_target_tx_id`). `add_pending_registration`
/// de-duplicates by txid and the KI#52 block below the call drops `scar.tx_id`'s
/// entry right after, so EITHER the burn's entry was removed at once (scar not
/// queued) OR the add was a no-op and the old scar entry was removed (the usual
/// KI#52 case) — no retry for the burn ever survived, leaving the wallet one link
/// ahead of Nabla with no queued repair. Had it survived, Nabla's door 5b′
/// (ForkSettlement wave 2a) would have refused it anyway: it recomputes the txid
/// from the carried preimage and compares it with the carried tx hash
/// (`E_NABLA_LEG_UNVERIFIABLE`).
/// CORRECT: key on the BURN tx's own txid — derived HERE from the burn tx's leg
/// with Core's ONE builder (`WitnessPreimage::txid`), so the key and the carried
/// preimage cannot disagree and no caller can pass the scar's txid. Every other
/// `PendingRegistration` site (heal tip, send, redeem) keys on its own txid too.
/// `None` only if the tx has no send leg or the witness sigs do not encode.
fn heal_burn_pending_entry(
    burn_tx: &axiom_core_logic::types::Transaction,
    receipt_cbor: Option<Vec<u8>>,
    old_state: &[u8],
    produced_state_id: &[u8],
    accumulated_sigs: &[ciborium::Value],
    now: u64,
    // KI#232 — the anchor the first register declared (`Wallet::declared_anchor`).
    declared: axiom_sdk_core::wallet::DeclaredAnchor,
) -> Option<axiom_sdk_core::wallet::PendingRegistration> {
    let leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(burn_tx).ok()?;
    let burn_txid = match &leg {
        axiom_core_logic::nabla_wire::LegPreimage::Send(p) => p.txid(burn_tx.epoch),
        axiom_core_logic::nabla_wire::LegPreimage::Redeem { .. } => return None,
    };
    let mut sigs_buf = Vec::new();
    ciborium::into_writer(&ciborium::Value::Array(accumulated_sigs.to_vec()), &mut sigs_buf).ok()?;
    Some(axiom_sdk_core::wallet::PendingRegistration {
        txid: burn_txid.to_vec(),
        old_state_id: old_state.to_vec(),
        new_state_id: produced_state_id.to_vec(),
        witness_sigs_cbor: sigs_buf,
        // KI#185 — the retry must ship the SAME receipt the k sigs signed.
        receipt_cbor,
        // KI#185 follow-on — a heal register declares amount 0, like its
        // first attempt (`register_with_nabla(.., 0, ..)`).
        tx_amount: Some(0),
        is_genesis_claim: false,
        created_at: now,
        attempts: 1,
        last_attempt_at: now,
        preimage: leg, // ForkSettlement wave 2a — recomputes to `txid` by construction
        declared, // KI#232
    })
}


/// Burn a single scarred FACT link.
/// KI#130 — a witnessed heal (burn / re-anchor / RECALL / HAL) rides CL2/CL3, which
/// now judge VBC expiry on the ATTESTED tick and FAIL CLOSED (`VBCNoAttestedTick`)
/// without a Nabla OODS reading. Guarantee one is cached before the round: keep the
/// cached reading if present, else fetch a fresh one and cache it. Best-effort — if
/// no Nabla answers and none is cached, the round surfaces the missing tick loudly
/// rather than proceeding on the forgeable tx.epoch. Mirrors send.rs's fetch (RULE 1).
fn ensure_oods_cached<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
) {
    if wallet.last_oods_attestation().is_some() {
        return;
    }
    if let Some(fresh) = crate::nabla::fetch_oods_attestation(nabla, nabla_addresses) {
        let mut buf = Vec::new();
        if ciborium::into_writer(&fresh, &mut buf).is_ok() {
            wallet.set_last_oods_attestation(Some(buf));
        }
    }
}

/// KI#241 F-2b (Fable review 2026-10-01) — which transaction shape a scar burn
/// takes. Both are k-witnessed, debited, exact-amount burns Core resolves the
/// link on (`fact::burn_target_is_authorized`); they differ in what NABLA sees,
/// since only `receiver_wallet_id` is k-bound there (WITNESS_V2):
/// * `BurnAddress` — YPX-001 §1.5.4: `receiver = BURN_ADDRESS`, `kind = Normal`,
///   `burn_target_tx_id = Some(link)`. Nabla's provenance M4 exit recognises it.
///   PRIMARY. Depth-exempt in Core since F-9.4 (`validation.rs` Step 0b').
/// * `SelfSendHeal` — `receiver = sender`, `kind = Heal`: Core-only resolution;
///   Nabla cannot tell it from a HAL re-anchor, so the M4 exit stays CLOSED.
///   FALLBACK only, when validators refuse the primary as too deep (a Core
///   without F-9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScarBurnShape {
    BurnAddress,
    SelfSendHeal,
}

/// The result of one scar-burn round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BurnRound {
    /// Completed (`true` = the intended link is resolved) or halted (`false`).
    Done(bool),
    /// The k-witness round failed and at least one validator refused the tx
    /// `E_FACT_CHAIN_TOO_DEEP` — the caller may retry in the fallback shape.
    DepthRefused,
}

fn do_burn_scar<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
    scar: &ScarInfo,
    shape: ScarBurnShape,
) -> SdkResult<BurnRound> {
    if wallet.balance() < scar.amount {
        eprintln!(
            "[HEAL-BURN-FAIL-BALANCE] wallet={} balance={} need={} (can't afford burn)",
            wallet.name(), wallet.balance(), scar.amount,
        );
        return Ok(BurnRound::Done(false));
    }

    // KI#130: this heal-burn rides CL2/CL3 — cache an attested OODS reading first.
    ensure_oods_cached(wallet, nabla, &config.nabla_tcp_addresses);

    let wallet_seq = wallet.wallet_seq() + 1;
    let sender_addr = wallet.address()?;
    // YP §17.3.1.4 v2.19.0 (KI#150): a heal round is judged at the wallet's
    // OWN tier, floor 3 — derived once, never a literal.
    let heal_k = axiom_sdk_core::own_round_k(&sender_addr);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // KI#241 F-2b — the burn's receiver/kind follow `shape` (see
    // `ScarBurnShape`): YPX-001 §1.5.4 `BURN_ADDRESS` (primary) or the
    // self-send heal (depth fallback). burn_target_tx_id carries the scarred
    // link to annotate with BurnProof in both.
    // ⚠ Corrected 2026-10-01: this said the burn is "self-send heal so Lambda's
    // depth-gate exemption lets the TX through" — the self-send is now only the
    // fallback; the BURN_ADDRESS burn is depth-exempt in Core since F-9.4.
    // Build burn TX — typed `axiom_core_logic::types::Transaction` (no
    // round-trip through `ciborium::Value`). Typed UMP eliminates the
    // hand-rolled-Map drift class that produced this site's 2026-06-09
    // CBOR-decode regression. See [[project_heal_burn_wire_drift_resolved]]
    // + CLAUDE.md §12.
    // KI#55 (2026-10-02): the client signs CORE'S message over THIS typed tx
    // (`compute_signing_message_public`) — the receiver / kind / burn target it
    // binds are the ones the tx carries, by construction. It used to re-derive
    // them for a hand-assembled SDK builder (`build_burn_signing_message`).
    let tx_typed = build_signed_burn_tx(
        wallet.state_id(), wallet.public_key(), wallet_seq,
        &sender_addr, scar.amount, nonce, epoch,
        &scar.tx_id, shape, |m| wallet.sign(m),
    )?;
    // ForkSettlement wave 2a — the burn register's leg, derived BEFORE the
    // witness round (a leg that cannot be formed must fail with no funds moved).
    let burn_leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(&tx_typed)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("heal-burn: no register leg for the burn transaction ({e:?})"),
        ))?;

    // CL1 execution proof — mirror send.rs. Lambda has required this on every
    // TX since beta33; pre-fix do_burn_scar shipped no proof and Lambda rejected
    // every witness request with "CL1: missing execution proof — client must
    // run Core locally". Same as the prev_receipts story: heal-burn was missing
    // a piece of the broadcast contract that normal sends already had.
    let cl1_proof = {
        // KI#242 — the typed burn transaction + the ONE declared-state builder
        // (was a canonical-CBOR → JSON hop + a `json!` map).
        let declared = crate::cl1::wallet_declared_state(wallet)?;
        let prev_receipt_bytes: Vec<&[u8]> = wallet.last_receipt().into_iter().collect();
        match crate::cl1::run_cl1(
            None, &tx_typed, Some(&declared),
            &prev_receipt_bytes,
            wallet.fact_chain(),
            &wallet.certificates_for_current_chain(), // YP §26.17.6.5 B4
            Some(wallet.private_key()), None,
        ) {
            Ok(result) if result.accepted => result.execution_proof,
            Ok(rejected) => {
                eprintln!(
                    "[HEAL-BURN-FAIL-CL1-REJECTED] wallet={} reason={:?} (local CL1 refused burn TX)",
                    wallet.name(), rejected.rejection_reason,
                );
                return Ok(BurnRound::Done(false));
            }
            Err(e) => {
                eprintln!(
                    "[HEAL-BURN-FAIL-CL1-RUN-ERR] wallet={} err={}",
                    wallet.name(), e.message,
                );
                return Ok(BurnRound::Done(false));
            }
        }
    };

    // Build typed WitnessRequest — no hand-rolled `Value::Map`. Every
    // field below has the type declared on
    // `axiom_core_logic::types::WitnessRequest`; ciborium serialises
    // straight into the canonical wire encoding via
    // `ciborium::into_writer(&request, ...)`. The drift class that
    // produced the 2026-06-09 CBOR-decode regression
    // (`Value::Text(hex::encode(...))` mismatching Lambda's typed
    // `cl1_execution_proof: Vec<u8>`) is now structurally impossible at
    // this site — if a field gets the wrong type, it's a compile error.
    let overlapped_typed = extract_witness_sigs_from_receipt_typed(wallet.last_receipt());
    for (i, ws) in overlapped_typed.iter().enumerate() {
        eprintln!(
            "[HEAL-VBC-DIAG] overlapped[{}]: has_vbc_bundle={}, is_null=false",
            i, ws.vbc_bundle.is_some(),
        );
    }
    // prev_receipts: mirror send.rs — Lambda CL2 requires the previous
    // receipt for any TX with wallet_seq > 1 (S-ABR overlap verification).
    // Pre-fix shipped Vec::new() and Lambda rejected every burn with
    // E_MISSING_PREV_RECEIPTS → 0/3 witness sigs → issues_fixed=0 →
    // harness retried forever. See project_scar_burn_silent_failure.md.
    let mut prev_receipts_typed: Vec<axiom_core_logic::types::Receipt> = Vec::new();
    if let Some(lr_bytes) = wallet.last_receipt() {
        if let Ok(r) = ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(lr_bytes) {
            prev_receipts_typed.push(r);
        } else {
            // Per CLAUDE.md §13 (no backward compat pre-mainnet): an
            // un-decodable receipt is a real problem, not a graceful
            // degradation. Surface it loudly instead of silently shipping
            // an empty `prev_receipts` and letting Lambda's
            // `E_MISSING_PREV_RECEIPTS` mask the real cause.
            eprintln!(
                "[HEAL-BURN-FAIL-RECEIPT-DECODE] wallet={} last_receipt bytes did not deserialize \
                 as axiom_core_logic::types::Receipt — wallet format drift, refusing to burn.",
                wallet.name(),
            );
            return Ok(BurnRound::Done(false));
        }
    }
    let sender_fact_chain_typed: Option<axiom_core_logic::types::FactChain> =
        match wallet.fact_chain() {
            Some(fc_bytes) => {
                match ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(fc_bytes) {
                    Ok(fc) => Some(fc),
                    Err(e) => {
                        eprintln!(
                            "[HEAL-BURN-FAIL-CHAIN-DECODE] wallet={} fact_chain bytes did not \
                             deserialize as FactChain ({}) — wallet format drift, refusing to burn.",
                            wallet.name(), e,
                        );
                        return Ok(BurnRound::Done(false));
                    }
                }
            }
            None => None,
        };

    // Canonical typed-UMP construction — single site in sdk-core::ump.
    // The struct literal lived here for the heal-burn refactor session;
    // consolidated 2026-06-10 into ump::build_witness_request so all
    // typed-WitnessRequest construction goes through one chokepoint.
    // See [[feedback_typed_ump_consolidation_no_drift]] + the drift
    // gate at scripts/check_typed_wire_drift.sh.
    // YP §26.17.6.5 B4 — the certificates for the chain this request carries.
    let heal_certificates = sender_fact_chain_typed.as_ref()
        .map(|c| wallet.certificates_for(c))
        .unwrap_or_default();
    let mut request = axiom_sdk_core::ump::build_witness_request(
        tx_typed.clone(), // kept: the Pending retry entry derives its txid from it (wave 5)
        Vec::new(),            // overlapped_signatures — filled per-validator below
        prev_receipts_typed,
        wallet.balance(),      // claimed_balance_for_sabr
        wallet.hibernation_until(), // claimed_hibernation_until — §15 anchor
        wallet.wall_clock_lock(),   // claimed_wall_clock_lock — §15 anchor binds BOTH
        wallet.emission_claimed_epoch(),
        wallet.stake_floor_until(), // §6b.13
        wallet.wallet_format(), // §6b.13
        0,                     // offered_fee — burn is no-fee
        Vec::new(),            // validator_hints — heal-burn doesn't relay
        sender_fact_chain_typed,
        cl1_proof.clone(),
        None,                  // nabla_hint
        None,                  // clara_attestation
    
        // YPX-021 §8.4 — carry the wallet's last Nabla OODS attestation so Core can
        // TAG this recovery receipt (Safe/Unsafe/scar); absent → Core scars it.
        wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok()),
        None, // recall_attestation — heal-burn is never a recall (YPX-022)
        None, // fob_claim_attestation — not a fee claim (§10.0)
        None, // claimant_vbc — not a subsidy claim (§5.2.2b)
        None, // vbc_request — heal is not a certificate request,
        heal_certificates,
    );

    // Serial k-witness (k = `heal_k`). `accumulated_sigs_typed` is the CURRENT round's
    // sigs (starts empty, grows as each validator signs); each iteration
    // seeds `request.overlapped_signatures` with those for the next
    // validator's S-ABR verify. The historical `overlapped_typed` extracted
    // above is diagnostic-only — the protocol path for heal-burn carries
    // current-round sigs in overlapped_signatures, NOT prior-receipt sigs.
    let _ = overlapped_typed; // retained for the [HEAL-VBC-DIAG] above
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    let mut accumulated_sigs_typed: Vec<axiom_core_logic::types::WitnessSig> = Vec::new();
    let mut responses: Vec<std::collections::HashMap<String, ciborium::Value>> = Vec::new();
    // KI#241 F-2b — did a validator refuse the burn as too deep? (fallback trigger)
    let mut saw_depth_refusal = false;

    for (_vid, validator_email, _fee_rate_bps) in &config.validators {
        if accumulated_sigs_typed.len() >= heal_k { break; }

        // Mutate overlapped_signatures with whatever we've accumulated so
        // far; serialise the typed `WitnessRequest` directly — no Map
        // round-trip, no field-by-field rebuild.
        request.overlapped_signatures = accumulated_sigs_typed.clone();
        let mut buf = Vec::new();
        ciborium::into_writer(&request, &mut buf).expect("CBOR encode WitnessRequest");

        let request_id = uuid::Uuid::new_v4().to_string();
        let email = crate::redeem::build_email(
            &config.from_email, validator_email, "witness", &request_id, &buf,
        );
        write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;

        let response = match crate::send::poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur,
            std::slice::from_ref(&request_id), 200, 30,
            None, // heal keeps its existing no-poll-cancel behaviour
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "[HEAL-BURN-FAIL-WITNESS-POLL] wallet={} validator={} err={} (skipping)",
                    wallet.name(), validator_email, e,
                );
                continue;
            }
        };

        if let Some(ws_value) = extract_witness_sig(&response) {
            // validator_id is on the WitnessSig in the response. Round-trip
            // through bytes into typed WitnessSig so future field
            // additions/removals are compiler-checked, not silent.
            let mut ws_buf = Vec::new();
            match ciborium::into_writer(ws_value, &mut ws_buf)
                .ok()
                .and_then(|_| ciborium::from_reader::<axiom_core_logic::types::WitnessSig, _>(&ws_buf[..]).ok())
            {
                Some(ws_typed) => accumulated_sigs_typed.push(ws_typed),
                None => {
                    eprintln!(
                        "[HEAL-BURN-FAIL-SIG-DECODE] wallet={} validator={} (response \
                         witness_signature did not deserialize as WitnessSig)",
                        wallet.name(), validator_email,
                    );
                    continue;
                }
            }
            let mut resp_map = std::collections::HashMap::new();
            if let ciborium::Value::Map(pairs) = &response {
                for (k, v) in pairs {
                    if let Some(key_str) = k.as_text() {
                        resp_map.insert(key_str.to_string(), v.clone());
                    }
                }
            }
            responses.push(resp_map);
        } else {
            // Extract the actual error from the response. ANTIE wraps every
            // Lambda `Err(LambdaError::*)` into a ResponsePayload with
            // witness_signature: None (skipped by serde due to
            // skip_serializing_if), error: Some("..."), rejection_code:
            // Some("..."). Pre-fix this branch logged only "no
            // witness_signature" and threw the diagnostic information
            // away — making the heal-burn failure mode structurally
            // undiagnosable without enabling Lambda RUST_LOG=debug, which
            // (a) we usually can't do mid-soak, and (b) wouldn't surface
            // the per-validator rejection code anyway because most of
            // Lambda's reject paths return Err silently without logging.
            // The error info is in the response — read it.
            let map = response.as_map();
            let error_msg = map
                .and_then(|m| {
                    m.iter()
                        .find(|(k, _)| k.as_text() == Some("error"))
                        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
                })
                .unwrap_or_else(|| "(no 'error' field in response)".to_string());
            let rejection_code = map
                .and_then(|m| {
                    m.iter()
                        .find(|(k, _)| k.as_text() == Some("rejection_code"))
                        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
                })
                .unwrap_or_else(|| "(none)".to_string());
            if rejection_code == "E_FACT_CHAIN_TOO_DEEP" || error_msg.contains("E_FACT_CHAIN_TOO_DEEP") {
                saw_depth_refusal = true;
            }
            eprintln!(
                "[HEAL-BURN-FAIL-NO-WITNESS-SIG] wallet={} validator={} rejection_code={} error=\"{}\"",
                wallet.name(),
                validator_email,
                rejection_code,
                error_msg,
            );
        }
    }

    if accumulated_sigs_typed.len() < heal_k {
        eprintln!(
            "[HEAL-BURN-FAIL-K3] wallet={} accumulated={}/{} validators_tried={} (k-witness loop incomplete)",
            wallet.name(), accumulated_sigs_typed.len(), heal_k, config.validators.len(),
        );
        if saw_depth_refusal && shape == ScarBurnShape::BurnAddress {
            return Ok(BurnRound::DepthRefused);
        }
        return Ok(BurnRound::Done(false));
    }

    // Downstream `register_with_nabla` + `PendingRegistration` still expect
    // `&[ciborium::Value]` sigs (their Nabla wire path hasn't been migrated
    // yet — separate scope). Convert the typed sigs back to Value for those
    // call sites only. Doing it here, after the typed loop has finished,
    // keeps the witness-request path fully typed-UMP while the Nabla path
    // stays on its existing Value-shape API. When Nabla side is migrated,
    // delete this conversion.
    let accumulated_sigs: Vec<ciborium::Value> = accumulated_sigs_typed
        .iter()
        .map(|ws| {
            let mut buf = Vec::new();
            ciborium::into_writer(ws, &mut buf).expect("WitnessSig serialise");
            ciborium::from_reader::<ciborium::Value, _>(&buf[..])
                .expect("WitnessSig CBOR re-decode")
        })
        .collect();

    let old_state = wallet.state_id().to_vec();

    // CLAUDE.md #1 rule: wallet state mutation requires a Core-witnessed
    // FACT link in the response. Without it, the new state_id is just a
    // claim with no proof — refuse to mutate.
    //
    // The `produced_state_id` and the chain's tip MUST come from the SAME
    // response — `commit_protocol_transition` enforces
    // `chain.tip.new_state_id == produced_state_id`, and under mesh lag two
    // responses can carry slightly different produced states (soak 10 burn
    // tip-mismatch). The finalizing response (last one carrying a non-null
    // sender_fact_chain) is authoritative; take BOTH from it. (The send path
    // already does this — `chain_src_idx` picks one response for both.)
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    let mut produced_state_id: Vec<u8> = Vec::new();
    for r in responses.iter().rev() {
        if let Some(fc) = r.get("sender_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    new_chain_bytes = Some(fc_buf);
                }
                produced_state_id = r.get("produced_state_id")
                    .and_then(cbor_to_bytes_local)
                    .unwrap_or_default();
                break;
            }
        }
    }

    if produced_state_id.is_empty() {
        eprintln!(
            "[HEAL-BURN-FAIL-NO-STATE-ID] wallet={} (finalizing response lacked produced_state_id)",
            wallet.name(),
        );
        return Ok(BurnRound::Done(false));
    }
    let new_chain_bytes = match new_chain_bytes {
        Some(b) => b,
        None => {
            eprintln!(
                "[HEAL-BURN-FAIL-NO-FACT-CHAIN] wallet={} responses={} (no response carried a non-null sender_fact_chain)",
                wallet.name(), responses.len(),
            );
            return Ok(BurnRound::Done(false));
        }
    };

    // 2026-05-10 — UMP consolidation: take the typed Receipt straight
    // from the k=3 finalize response. Heal-burn is CL3-shaped (a send
    // with is_heal=true) so the same rule as fund_genesis /
    // finalize_send_post_witness applies.
    let finalize_resp = responses.iter().find(|r| {
        r.get("sender_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
            && r.get("receipt").map(|v| !v.is_null()).unwrap_or(false)
    }).or_else(|| responses.first());

    let response_receipt: axiom_core_logic::types::Receipt = finalize_resp
        .and_then(|r| r.get("receipt"))
        .and_then(|v| {
            if v.is_null() { return None; }
            let mut buf = Vec::new();
            ciborium::into_writer(v, &mut buf).ok()?;
            ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(&buf[..]).ok()
        })
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "Heal-burn witness response missing the typed `receipt` field — \
             the k=3 finalize did not produce a Receipt struct.",
        ))?;

    if !axiom_core_logic::receipt::verify_receipt_commitment(&response_receipt) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Heal-burn: validator's receipt_commitment doesn't match \
             a recompute from its field values.",
        ));
    }

    // No SDK-side tagging needed: WitnessSig.validator_id is the
    // consensus identity, already present from the responder.
    let mut receipt = Vec::new();
    ciborium::into_writer(&response_receipt, &mut receipt).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("serialize heal-burn receipt: {}", e),
    ))?;

    // All-or-nothing mutation now that the FACT link is in hand.
    // `commit_protocol_transition` enforces continuity + tip-vs-state_id
    // alignment before any field mutates; closes the uj-class Tier 1
    // silent-corruption hole at the heal-burn path. (2026-06-08.)
    let new_balance = wallet.balance() - scar.amount;
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        new_balance,
        wallet_seq,
        Some(receipt),
        Some(new_chain_bytes),
    )?;
    wallet.set_tip_leg(&produced_state_id, burn_leg.clone()); // ForkSettlement wave 2a
    wallet.save()?;

    // Register with Nabla
    // YPX-001 §1.5.1a: the BURN_ADDRESS burn's register names its target so
    // Nabla records it BURNED (unsigned hygiene at the door); the self-send
    // fallback keeps the heal register's `None` (unchanged behaviour).
    let register_burn_target: Option<[u8; 32]> = match shape {
        ScarBurnShape::BurnAddress => scar.tx_id.as_slice().try_into().ok(),
        ScarBurnShape::SelfSendHeal => None,
    };
    let reg_status = crate::nabla::register_with_nabla(
        wallet, nabla, &config.nabla_http_addresses,
        &response_receipt.txid, &old_state, &produced_state_id, &accumulated_sigs,
        0, &response_receipt, &burn_leg,
        register_burn_target,
    );

    // Persist the post-confirmation FACT chain — see send.rs for the
    // equivalent fix. Without this re-save, the in-memory
    // nabla_confirmation update from update_fact_chain_confirmation
    // is silently discarded when the subprocess exits.
    //
    // On Pending: save a `PendingRegistration` carrying the cached
    // witness sigs so the auto-sweep at the start of any future op
    // (or an explicit `complete_registration(txid)` call) retries
    // just the Nabla register step — no fresh witness round needed
    // for the heal. Bullet (3) of the SDK finalisation: heal had
    // saved on Confirmed only, so a Nabla-pending heal left the
    // wallet locally-advanced but with no resume path.
    match &reg_status {
        crate::nabla::RegistrationStatus::Confirmed => {
            let _ = wallet.save();
        }
        crate::nabla::RegistrationStatus::Pending(_) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let receipt_cbor = { let mut b = Vec::new();
                ciborium::into_writer(&response_receipt, &mut b).ok().map(|_| b) };
            if let Some(entry) = heal_burn_pending_entry(
                &tx_typed, receipt_cbor, &old_state, &produced_state_id,
                &accumulated_sigs, now, wallet.declared_anchor(),
            ) {
                if entry.txid.as_slice() != response_receipt.txid.as_slice() {
                    // Cannot happen for an honest round (the witnesses computed the
                    // receipt's txid from this tx); say so loudly if it ever does.
                    eprintln!("[burn] retry entry txid {} != receipt txid {} — queued under the tx's own txid",
                        hex::encode(&entry.txid[..4]), hex::encode(&response_receipt.txid[..4]));
                }
                wallet.add_pending_registration(entry);
                let _ = wallet.save();
            }
        }
        crate::nabla::RegistrationStatus::Skipped => {}
        // A HARD state-conflict refusal (§12.3 fork loser). The burn already
        // committed locally; a refused register is not retried. No retry entry.
        crate::nabla::RegistrationStatus::Refused(_) => {}
    }

    // KI#52: a burned tx must not leave a DEAD ENTRY at the head of the
    // supplemental-registration queue. The sweep drains strictly oldest-first
    // and "stops on first transient failure" (Nabla's SMT advances
    // monotonically, so later entries cannot drain before earlier ones) — so
    // one permanently-unregisterable entry blocks every entry behind it
    // forever. Measured live: `supplemental-sweep: attempted=1 succeeded=0
    // still_pending=1` repeating indefinitely.
    //
    // Burning IS the sanctioned resolution for a tx that can never register
    // (an unregistered tx is scarred by definition and a legal burn target).
    // Once burned, its queue entry is meaningless — the value is destroyed and
    // Nabla records the target as BURNED via `burn_target_tx_id` — so drop it
    // and let the queue move on.
    if wallet.remove_pending_registration(&scar.tx_id).is_some() {
        eprintln!(
            "[burn] dropped the burned tx's supplemental-registration entry \
             ({}…) — it can never register, and leaving it would block every \
             queued entry behind it.",
            hex::encode(&scar.tx_id[..scar.tx_id.len().min(4)]),
        );
    }

    // KI#183 — did the proof actually land on the link we meant to retire?
    // Core chooses the target (`fact::unresolved_target_index`); this only reports
    // what happened, so a burn that resolved nothing is never counted as one.
    let resolved_intended = typed_fact_chain(wallet)
        .is_some_and(|fc| intended_link_resolved(&fc.links, scar));
    if !resolved_intended {
        eprintln!(
            "[burn] scar {}… (state {}…) is STILL scarred after its burn — the proof \
             did not land on this link. Funds were destroyed; the scar was not resolved. \
             KI#183.",
            hex::encode(&scar.tx_id[..scar.tx_id.len().min(4)]),
            hex::encode(&scar.new_state_id[..scar.new_state_id.len().min(4)]),
        );
    }

    let _ = wallet.append_history(TxRecord {
        txid: hex::encode(&scar.tx_id),
        tx_type: TxType::Burn,
        amount: scar.amount,
        counterparty: "BURN/00000000".to_string(),
        timestamp: epoch,
        reference: Some("scar_burn".to_string()),
        // Heal/burn are receiver-pays-zero paths (no witness slots
        // charged) per the cashier's-cheque model — empty breakdown.
        fee_breakdown: Vec::new(),
    });

    Ok(BurnRound::Done(resolved_intended))
}

/// Build the SDK ↔ validator wire transaction for a scar-burn TX in `shape`
/// (KI#241 F-2b — [`ScarBurnShape`]: the YPX-001 §1.5.4 `BURN_ADDRESS` burn,
/// or the self-send heal fallback; ⚠ corrected 2026-10-01: this said the burn
/// is always the self-send "leveraging Lambda's depth-gate exemption"). Returns the typed
/// `Transaction` — callers serialize via the typed `WitnessRequest`
/// wire path (NOT via `to_canonical_cbor_value` Map round-trip; see
/// CLAUDE.md §12 / [[project_heal_burn_wire_drift_resolved]]).
/// `burn_target` is the tx_id of the scarred link being burned;
/// Core's `build_fact_link` annotates the resulting link with BurnProof.
/// KI#55 — the burn tx `do_burn_scar` sends, SIGNED: `build_burn_tx` with no
/// signature, then `sign` over Core's `compute_signing_message_public` of that
/// exact tx (so the receiver / kind / burn target the signature binds are the
/// ones the tx carries — no second assembly of the bytes). One function so the
/// test signs the way production signs (RULE 6 §3a).
#[allow(clippy::too_many_arguments)]
fn build_signed_burn_tx(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, amount: u64, nonce: u64, epoch: u64,
    burn_target: &[u8], shape: ScarBurnShape,
    sign: impl FnOnce(&[u8]) -> SdkResult<Vec<u8>>,
) -> SdkResult<axiom_core_logic::types::Transaction> {
    let mut tx = build_burn_tx(consumed_state_id, client_pk, wallet_seq, sender_wallet_id,
        amount, nonce, epoch, &[], burn_target, shape);
    tx.client_sig = sign(&axiom_core_logic::validation::compute_signing_message_public(&tx))?;
    Ok(tx)
}

fn build_burn_tx(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, amount: u64, nonce: u64, epoch: u64,
    client_sig: &[u8], burn_target: &[u8], shape: ScarBurnShape,
) -> axiom_core_logic::types::Transaction {
    use axiom_core_logic::types::{Transaction, TxKind};

    let consumed_state_arr: [u8; 32] = consumed_state_id
        .try_into()
        .expect("consumed_state_id must be exactly 32 bytes");
    let burn_target_arr: [u8; 32] = burn_target
        .try_into()
        .expect("burn_target must be exactly 32 bytes");

    // Wire-label proof_type from the wallet's own tier (YPX-007). Default to
    // DMAP for unknown/legacy wallet_id shapes.
    let proof_type = axiom_sdk_core::wallet_id_decode_tier(sender_wallet_id)
        .map(|(_, pt, _)| pt)
        .unwrap_or(axiom_sdk_core::PROOF_TYPE_DMAP);

    Transaction {
        consumed_state_id: consumed_state_arr,
        client_pk: client_pk.to_vec(),
        sender_wallet_id: sender_wallet_id.to_string(),
        wallet_seq,
        receiver_wallet_id: match shape {
            ScarBurnShape::BurnAddress => axiom_core_logic::types::BURN_ADDRESS.to_string(),
            ScarBurnShape::SelfSendHeal => sender_wallet_id.to_string(), // self-send
        },
        receiver_address: None,
        amount,
        reference: "scar_burn".to_string(),
        nonce,
        epoch,
        client_sig: client_sig.to_vec(),
        scar_passcode: None,
        burn_target_tx_id: Some(burn_target_arr),
        recall_target_tx_id: None,
        oracle_claim: None,
        required_k: 0,
        proof_type,
        core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
        core_id: crate::runtime::local_core_id_or_zero(),
        kind: match shape {
            ScarBurnShape::BurnAddress => TxKind::Normal,
            ScarBurnShape::SelfSendHeal => TxKind::Heal,
        },
    }
}

/// Re-align a Nabla state DIVERGENCE by re-registering the transition Nabla
/// missed — the recovery for the §1/§2 heal-burn-treadmill bug. The wallet's
/// fact-chain TIP IS that transition (`old = tip.previous_state_id`,
/// `new = tip.new_state_id` = `wallet.state_id()`), and its k-witness sigs are
/// still in `last_receipt`. If Nabla's SMT is behind by exactly this one link
/// (the common fresh-divergence / killed-mid-round-HAL case), the register
/// matches `smt.current == old` → Nabla advances → re-aligned, and
/// `register_with_nabla` clears `needs_resync` on the Ack. A deeper divergence
/// (>1 link behind) still mismatches → returns false, `needs_resync` stays set,
/// Step 2 burn stays blocked. NEVER burns. Returns true iff Nabla re-aligned.
fn reregister_diverged_tip<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> bool {
    let chain_bytes = match wallet.fact_chain() {
        Some(b) => b.to_vec(),
        None => {
            eprintln!("[heal] divergence recovery: no fact_chain — cannot re-register");
            return false;
        }
    };
    let chain: axiom_core_logic::types::FactChain =
        match ciborium::from_reader(chain_bytes.as_slice()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("[heal] divergence recovery: fact_chain decode failed: {}", e);
                return false;
            }
        };
    let tip = match chain.links.last() {
        Some(l) => l,
        None => return false,
    };
    let old_state = tip.previous_state_id.to_vec();
    let new_state = tip.new_state_id.to_vec();
    let sigs = crate::redeem::extract_witness_sigs_from_receipt(wallet.last_receipt());
    if sigs.is_empty() {
        eprintln!("[heal] divergence recovery: last_receipt has no witness sigs — cannot re-register");
        return false;
    }
    // KI#122 — the canonical Receipt IS handy: `last_receipt()` is the CBOR of
    // exactly that Receipt (the sigs above were just extracted from it). This
    // call used to pass `None`, which drops register_with_nabla to the
    // SKELETON K3Receipt whose literal hard-codes `new_wallet_seq: 0`
    // (nabla_wire.rs). One node (epsilon) accepted such a register and stored
    // seq=0 over a seq=17 head; every other node then AE-rejected it as
    // not-superseding while epsilon refused to roll back a consumed state —
    // a permanent 10-vs-1 mesh fork that §32 could not resolve (evidence:
    // ~/axiom/evidence-epsilon-fork-20260827). Parse the Receipt and ship the
    // FAITHFUL builder; if the bytes do not parse, FAIL CLOSED — an
    // unattested re-register is worse than a deferred one.
    let canonical: axiom_core_logic::types::Receipt = match wallet
        .last_receipt()
        .and_then(|b| ciborium::de::from_reader(b).ok())
    {
        Some(r) => r,
        None => {
            eprintln!(
                "[heal] divergence recovery: last_receipt does not parse as a canonical \
                 Receipt — REFUSING skeleton re-register (KI#122: seq=0 poisons the mesh)"
            );
            return false;
        }
    };
    eprintln!(
        "[heal] divergence recovery: re-registering the tip transition Nabla missed \
         (old={}… new={}…, {} sigs, seq={}) — re-align, NOT burn",
        hex::encode(&old_state[..old_state.len().min(8)]),
        hex::encode(&new_state[..new_state.len().min(8)]),
        sigs.len(),
        canonical.new_wallet_seq,
    );
    // Copy what the enqueue below needs BEFORE the &mut wallet borrow.
    let tip_txid = tip.tx_id;

    // ForkSettlement wave 2a — the tip transition's LEG. Nabla's door step 5b′
    // refuses a register whose leg does not reproduce the k-signed receipt, and
    // neither `last_receipt` nor the FACT link holds `receiver_wallet_id` /
    // `nonce`. Sources, in order: the leg recorded in the SAME save as the
    // tip's commit (`Wallet::tip_leg_for`, keyed by the produced state), then
    // a queued retry of this very txid. Neither → FAIL CLOSED (like the KI#122
    // refusal above): a leg-less re-register is refused by every node anyway.
    let leg = match wallet.tip_leg_for(&new_state).cloned().or_else(|| {
        wallet.find_pending_registration(&tip_txid).map(|pr| pr.preimage.clone())
    }) {
        Some(l) => l,
        None => {
            eprintln!(
                "[heal] divergence recovery: no recorded leg for the tip transition \
                 (txid={}…) — REFUSING a leg-less re-register (ForkSettlement wave 2a: \
                 Nabla door 5b′ would refuse it). A tip committed by a pre-wave-2a SDK \
                 cannot be re-aligned this way.",
                hex::encode(&tip_txid[..4]),
            );
            return false;
        }
    };

    let status = crate::nabla::register_with_nabla(
        wallet, nabla, &config.nabla_http_addresses, &tip_txid, &old_state, &new_state, &sigs,
        0, &canonical, // KI#122: FAITHFUL receipt — never the seq=0 skeleton
        &leg,
        None, // never a burn
    );
    if matches!(status, crate::nabla::RegistrationStatus::Confirmed) {
        return true;
    }

    // ── P2 (KI#52), populate half. ENQUEUE the failure instead of dropping it.
    //
    // This path used to fire-and-forget: it called register_with_nabla and
    // returned a bool. When the wallet is already behind Nabla — the one
    // situation this function exists for — the attempt is out of order by
    // construction and fails, and the failure vanished. Live: 884
    // StateMismatch events produced ZERO queue entries, so the ordered sweep
    // had nothing to retry and the backlog could never shrink.
    //
    // It also made the guard added alongside it (skip the tip attempt while
    // older work is queued) unable to fire at all: nothing on this path ever
    // put anything in the queue for it to see. A check that cannot fire.
    //
    // Enqueuing costs nothing when the register succeeds (we returned above)
    // and is the only way a wallet that is behind can ever catch up: the sweep
    // drains oldest-first at the top of the next heal/send/redeem, carrying
    // each entry's OWN witness sigs.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut sigs_buf = Vec::new();
    if ciborium::into_writer(&ciborium::Value::Array(sigs.to_vec()), &mut sigs_buf).is_ok() {
        let already_queued = wallet
            .pending_registrations()
            .iter()
            .any(|pr| pr.txid == tip_txid.to_vec());
        if already_queued {
            eprintln!(
                "[heal] tip re-register failed; already queued (txid={}…) — leaving the \
                 existing entry so its attempt count and backoff are preserved",
                hex::encode(&tip_txid[..4]),
            );
        } else {
            wallet.add_pending_registration(axiom_sdk_core::wallet::PendingRegistration {
                txid: tip_txid.to_vec(),
                old_state_id: old_state.clone(),
                new_state_id: new_state.clone(),
                witness_sigs_cbor: sigs_buf,
                // KI#185 — the retry must ship the SAME receipt the k sigs signed.
                receipt_cbor: { let mut b = Vec::new();
                    ciborium::into_writer(&canonical, &mut b).ok().map(|_| b) },
                // KI#185 follow-on — the tip re-register declares amount 0.
                tx_amount: Some(0),
                is_genesis_claim: false,
                created_at: now,
                attempts: 1,
                last_attempt_at: now,
                preimage: leg.clone(), // ForkSettlement wave 2a
                declared: wallet.declared_anchor(), // KI#232 — the state this register declares

            });
            let _ = wallet.save();
            eprintln!(
                "[heal] tip re-register failed — ENQUEUED for the ordered sweep (txid={}… \
                 old={}… new={}…). Without this the failure is dropped and a wallet that \
                 is behind can never catch up.",
                hex::encode(&tip_txid[..4]),
                hex::encode(&old_state[..old_state.len().min(4)]),
                hex::encode(&new_state[..new_state.len().min(4)]),
            );
        }
    }
    false
}

/// Typed-UMP variant of the legacy receipt-witness extractor.
/// Deserializes the stored receipt as a typed `Receipt` and returns its
/// `witness_sigs: Vec<WitnessSig>` directly — no Value round-trip, no
/// per-field hand-pluck. Field additions / type changes on `WitnessSig`
/// become compiler errors here instead of runtime mismatches.
fn extract_witness_sigs_from_receipt_typed(
    data: Option<&[u8]>,
) -> Vec<axiom_core_logic::types::WitnessSig> {
    let data = match data {
        Some(d) if !d.is_empty() => d,
        _ => return Vec::new(),
    };
    match ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(data) {
        Ok(r) => r.witness_sigs,
        Err(_) => Vec::new(),
    }
}

fn cbor_to_bytes_local(v: &ciborium::Value) -> Option<Vec<u8>> {
    if let Some(bytes) = v.as_bytes() { return Some(bytes.to_vec()); }
    if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr.iter()
            .filter_map(|v| v.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
            .collect();
        if !bytes.is_empty() { return Some(bytes); }
    }
    None
}

// ── CLARA TX_HEAL ──────────────────────────────────────────────

/// Order the witness-dispatch validators for the shared heal/recall engine.
/// Returns `(ordered_indices, committer_count, fresh_count)`.
///
/// - **RECALL** (`is_recall`): the wallet is HEALTHY, so its PRIOR witnesses hold the
///   correct current state and ARE the required S-ABR overlap set → they go FIRST and
///   NONE are dropped (fresh validators backfill in case an overlap witness is offline;
///   Core CL2 still enforces the real overlap floor).
/// - **HEAL/HAL**: on a poisoned/diverged wallet the prior witnesses that didn't commit
///   hold a stale state and reject with `SabrStateChainMismatch`, so the poisoned
///   `committers` go first and the stale prior witnesses are EXCLUDED entirely.
///
/// The recall bug this fixes: applying the heal "exclude prior witnesses" routing to a
/// recall fanned it out to the non-witness complement, which never witnessed the send
/// and can't service it → 0 usable responses, never reaching k.
fn order_witness_validators(
    validators: &[([u8; 32], String, u32)],
    committer_set: &std::collections::HashSet<[u8; 32]>,
    prev_witness_set: &std::collections::HashSet<[u8; 32]>,
    is_recall: bool,
) -> (Vec<usize>, usize, usize) {
    let mut order: Vec<usize> = Vec::with_capacity(validators.len());
    // (a) overlap set first — RECALL: prior witnesses; HEAL/HAL: poisoned committers.
    for (i, v) in validators.iter().enumerate() {
        let in_overlap = if is_recall {
            prev_witness_set.contains(&v.0)
        } else {
            committer_set.contains(&v.0)
        };
        if in_overlap {
            order.push(i);
        }
    }
    let committer_count = order.len();
    // (b) fresh backfill. HEAL/HAL still exclude the stale prior witnesses.
    let mut fresh_count = 0usize;
    for (i, v) in validators.iter().enumerate() {
        let already = if is_recall {
            prev_witness_set.contains(&v.0)
        } else {
            committer_set.contains(&v.0)
        };
        let stale = !is_recall && prev_witness_set.contains(&v.0);
        if !already && !stale {
            order.push(i);
            fresh_count += 1;
        }
    }
    (order, committer_count, fresh_count)
}

/// How long the heal's send leg waits for Lambda's validator-delivered k=3
/// heal cheques to land in the wallet's own maildir before the CLARA
/// register (YPX-018 §2.1 step 5; `AXIOM_DESIGN_NablaAntiEntropy.md`
/// §12.4.6). Delivery depends only on the witness round that just
/// succeeded, so seconds is the norm. A missed window surfaces as a loud
/// `HealFailed` AFTER the SMT register runs (funds first) — the CLARA leg
/// cannot be retried post-register, so the attestation is then stranded
/// (documented residual, §12.4.6).
const HEAL_CHEQUE_DELIVERY_TIMEOUT_SECS: u64 = 30;
const HEAL_CHEQUE_DELIVERY_POLL_MS: u64 = 500;

/// How long the CLARA leg retries while a §12.4.4 adjudication barrier is
/// open (`consumed_check_adjudicating` → `HealAdjudicationPending`,
/// retryable by design: the barrier pump gathers recorder answers within
/// seconds).
const CLARA_ADJUDICATION_RETRY_WINDOW_SECS: u64 = 90;
/// KI#202: was 3 s, which sits INSIDE the barrier. MEASURED on the live dev mesh,
/// three runs, both local recorders: OPENED -> acquitted in 2 s, 3 s and 4 s. A
/// retry at 3 s is a coin-flip against that, and every miss costs one of the three
/// attempts Nabla allows this wallet per hour at that recorder. 6 s clears the
/// slowest barrier measured with margin, so the SECOND attempt is the one that
/// collects the verdict; a remote recorder over a WAN may still need the third.
const CLARA_ADJUDICATION_RETRY_INTERVAL_SECS: u64 = 6;

/// Source the heal's `ChequeBundle` from the wallet's own cheque store,
/// keyed by the heal txid (KI#45 fix — design decision 2026-07-29). The k=3
/// `ValidatorCheque`s are Lambda-minted and validator-delivered to the
/// healing wallet's maildir (a heal is a self-send, so the receiver IS
/// this wallet); they are NEVER in the witness responses — those carry
/// `WitnessSig`s, the unrelated struct the deleted
/// `build_heal_cheque_from_sigs` tried to decode as cheques for 2.5
/// months. Reuses the ONE bundle assembler
/// (`axiom_sdk_core::recv::assemble_redeem_bundle`) — no parallel builder
/// (CLAUDE.md §12).
fn find_heal_cheque_bundle<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    heal_txid: &[u8; 32],
) -> Option<axiom_core_logic::types::ChequeBundle> {
    let cheques_dir = format!("{}/cheques", wallet.dir());
    let files = wallet.storage_ref().list_dir(&cheques_dir).unwrap_or_default();
    for f in files {
        let id = match f.strip_suffix(".cbor") { Some(s) => s, None => continue };
        let path = format!("{}/cheques/{}.cbor", wallet.dir(), id);
        let bytes = match wallet.storage_ref().read(&path) {
            Ok(Some(b)) => b,
            _ => continue,
        };
        if let Some(bundle) = heal_bundle_from_stored_bytes(&bytes, heal_txid) {
            return Some(bundle);
        }
    }
    None
}

/// Pure core of [`find_heal_cheque_bundle`]: one stored cheque-bundle
/// file's bytes → the typed `ChequeBundle`, iff its top-level txid is the
/// heal's. Split out so the KI#45 sourcing is unit-testable without a
/// wallet fixture.
fn heal_bundle_from_stored_bytes(
    bytes: &[u8],
    heal_txid: &[u8; 32],
) -> Option<axiom_core_logic::types::ChequeBundle> {
    let (bundle_cbor, txid, _amount) =
        axiom_sdk_core::recv::assemble_redeem_bundle(bytes)?;
    if &txid != heal_txid {
        return None;
    }
    match ciborium::from_reader::<axiom_core_logic::types::ChequeBundle, _>(
        bundle_cbor.as_slice(),
    ) {
        Ok(bundle) => Some(bundle),
        Err(e) => {
            // Typed decode of our own assembler's output failing is a real
            // bug, not a skip case — surface it loudly.
            eprintln!(
                "[CLARA] cheque store bundle matched heal txid but failed \
                 typed ChequeBundle decode: {}", e,
            );
            None
        }
    }
}

// ════════════════════════════════════════════════════════════════════════
// Persistent heal/HAL witness round (KI#124 close-out, 2026-08-30).
//
// The recovery round previously minted a fresh request_id per hop per
// ATTEMPT and polled only that id — a reply landing after the hop's poll
// window was unreadable forever, and a retry rebuilt the tx (new nonce/
// epoch ⇒ new txid), invalidating every sig already granted. Measured on
// wallet005's HAL loop: 13/13 replies arrived (10 approvals) and sat
// unread in the inbox while the wallet re-asked from scratch 9 times.
//
// Same design as send's PendingRound (send.rs — resume is a different
// ENTRY into the one pipeline, never a second pipeline): persist the tx
// and issued request_ids; a retry with an unmoved wallet resumes the SAME
// tx, sweeps the inbox for late replies to ANY issued id, and only then
// spends network hops. The FINALIZER rule still holds (YP-SDK §4.5a):
// swept sigs are non-final by construction — the k-th sig must come from
// a fresh dispatch carrying the collected sigs, so Lambda finalizes and
// the response carries receipt + fact chain.
// ════════════════════════════════════════════════════════════════════════

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingHealRound {
    format_version: u16,
    /// TxKind tag (heal=1 / hal=2 / recall=3 / fee-claim=4) — a resumed
    /// round must be the SAME kind of recovery.
    kind_tag: u8,
    /// serde-CBOR of the typed `Transaction` — decoding reproduces the
    /// round's tx byte-identically (same txid; SPHINCS+/owner-proof sigs
    /// are inside, so no re-sign — a re-sign is not guaranteed to be
    /// byte-stable and would orphan the granted sigs).
    tx_cbor: Vec<u8>,
    /// Resume guards — valid only while the wallet hasn't moved.
    consumed_state_id: Vec<u8>,
    wallet_seq: u64,
    /// Every request_id issued for THIS tx (all attempts) — the
    /// late-response sweep keys.
    request_ids: Vec<String>,
    /// ciborium CBOR of `Vec<ciborium::Value>` sigs / `Vec<HashMap>`
    /// responses exactly as the loop accumulated them (send's shape).
    accumulated_sigs_cbor: Vec<u8>,
    responses_cbor: Vec<u8>,
    created_at_secs: u64,
}

const PENDING_HEAL_ROUND_FORMAT_VERSION: u16 = 1;

fn heal_round_kind_tag(kind: &axiom_core_logic::types::TxKind) -> u8 {
    use axiom_core_logic::types::TxKind;
    match kind {
        TxKind::Heal => 1,
        TxKind::HalReanchor => 2,
        TxKind::Recall => 3,
        TxKind::ValidatorWithdrawalMint => 4,
        TxKind::EmissionClaim => 5,
        _ => 0,
    }
}

fn pending_heal_round_path<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> String {
    // Separate file from send's `current.cbor` — resume_send must never
    // decode a heal tx into the send pipeline.
    format!("{}/pending_round/heal.cbor", wallet.dir())
}

fn persist_pending_heal_round<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
    pr: &PendingHealRound,
) {
    // Best-effort like send's persist: a persist failure must never mask
    // the error the caller is about to surface.
    let dir = format!("{}/pending_round", wallet.dir());
    if wallet.storage_ref().mkdir_p(&dir).is_err() {
        return;
    }
    let mut buf = Vec::new();
    if ciborium::into_writer(pr, &mut buf).is_ok() {
        if let Err(e) = wallet.storage_ref()
            .write_atomic(&pending_heal_round_path(wallet), &buf)
        {
            eprintln!("[HEAL-DIAG] heal-round persist failed (not resumable): {}",
                e.message);
        }
    }
}

fn load_pending_heal_round<S: Storage, P: Platform>(
    wallet: &Wallet<S, P>,
) -> Option<PendingHealRound> {
    let bytes = wallet.storage_ref().read(&pending_heal_round_path(wallet)).ok()??;
    let pr: PendingHealRound = ciborium::from_reader(bytes.as_slice()).ok()?;
    if pr.format_version != PENDING_HEAL_ROUND_FORMAT_VERSION {
        // Pre-mainnet: format drift = discard, never migrate (CLAUDE.md §13).
        let _ = wallet.storage_ref().remove(&pending_heal_round_path(wallet));
        return None;
    }
    Some(pr)
}

fn discard_pending_heal_round<S: Storage, P: Platform>(wallet: &Wallet<S, P>) {
    let _ = wallet.storage_ref().remove(&pending_heal_round_path(wallet));
}

/// The state a CLARA heal round CONSUMES and DECLARES — `(consumed, seq, balance)`.
/// One builder, read by `do_clara_heal` and pinned by
/// `tests::ki257_clara_heal_consumes_the_anchored_state_in_every_production_shape`.
///
/// ⚠ KI#257 (MEASURED 2026-10-02) — read before "fixing" either branch. Every
/// production writer of the garbage set records the wallet's OWN state with
/// `poisoned_balance = poisoned_wallet_seq = None` (`send.rs` insufficient-overlap
/// and S-ABR-mismatch arms, `redeem.rs` `clara_heal_next_send`); the send quorum
/// gate records nothing (KI#153). So in every SDK-built heal `consumed` is the
/// wallet's anchored tip and `balance` its anchored balance — a half-signed
/// state P carrying a send's debit is never consumed. The `garbage[0] ≠ tip` /
/// `poisoned_*` branches are reachable ONLY through the app-facing setters
/// (`set_poisoned_balance`, `add_garbage_state(.., Some(balance), ..)` — Python /
/// FFI). Since the KI#257 fix Core REFUSES such a heal: a heal with
/// prev_receipts runs the state-id chain check (Step 1b, `consumed` must be the
/// receipt's produced state) and the §15 anchor (Step 1d, the declared (seq,
/// balance) must re-derive the receipt's `state_hash`). A `garbage[0]` the
/// wallet committed past is dropped at the commit (`commit_protocol_transition`).
pub(crate) struct ClaraHealPreState {
    pub(crate) consumed: Vec<u8>,
    pub(crate) wallet_seq: u64,
    pub(crate) balance: u64,
}

pub(crate) fn clara_heal_pre_state<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> ClaraHealPreState {
    let consumed = if !wallet.garbage_state_ids().is_empty() {
        // The state the validators hold (in production: the wallet's own tip — KI#257).
        wallet.garbage_state_ids()[0].clone()
    } else {
        wallet.state_id().to_vec()
    };
    ClaraHealPreState {
        consumed,
        wallet_seq: wallet.poisoned_wallet_seq().unwrap_or(wallet.wallet_seq()) + 1,
        balance: wallet.poisoned_balance().unwrap_or(wallet.balance()),
    }
}

fn do_clara_heal<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
    // YPX-020: the witnessed self-send re-anchor is shared between two
    // kinds. `TxKind::Heal` is the CLARA poisoned-recovery path (overlap
    // still required); `TxKind::HalReanchor` is the dead-overlap re-anchor
    // for a HEALTHY wallet whose prior witnesses are unreachable (Core
    // CL2 relaxes overlap, sets a Hibernation lock on the produced state).
    // Everything else — fresh-validator routing, CL1, the k-witness loop,
    // commit, plain Nabla register — is identical, so one body serves both.
    kind: axiom_core_logic::types::TxKind,
    // YPX-022 (standard flow): RECALL carries the Nabla recall attestation, the
    // recalled target txid, and the reclaim amount (the failed send's — the
    // txid-bound attestation pins it); `None` for heal / HAL. Threads to
    // tx.recall_target_tx_id + WitnessRequest.recall_attestation. The recall
    // uses the SAME state model as heal/HAL (consume current state, forward
    // seq) — no pre-send declarations.
    recall_ctx: Option<(axiom_core_logic::types::RecallAttestation, [u8; 32], u64)>,
    // §10.0 FOB fee-claim: `TxKind::ValidatorWithdrawalMint` carries the Nabla
    // FobClaimAttestation (amount = the FULL pool — the sweep is all-or-
    // nothing). Threads to WitnessRequest.fob_claim_attestation (CL2 pins) and,
    // via `wallet.fob_claim_pending`, to the claim tx's Registration (Nabla
    // verify #1 + sweep). `None` for heal / HAL / recall.
    fob_ctx: Option<axiom_core_logic::types::FobClaimAttestation>,
    // KI#216 INITIAL-ANCHOR (`docs/AXIOM_DESIGN_FirstAnchor.md`): run this SAME
    // re-anchor from the EMPTY state — amount 0, no balance gate, no CLARA leg.
    // Only `initial_anchor()` passes `true`, after proving the wallet has no
    // history; `heal()` / `hal_reanchor()` / `recall()` always pass `false`.
    // Core admits exactly this shape (`validation::is_initial_anchor`).
    anchor_from_empty: bool,
) -> SdkResult<bool> {
    use axiom_sdk_core::constants::DUST_THRESHOLD;

    let is_hal_reanchor = matches!(kind, axiom_core_logic::types::TxKind::HalReanchor);
    let is_recall = matches!(kind, axiom_core_logic::types::TxKind::Recall);
    // Both POOL claims (fee sweep, contribution emission) take the fee-claim
    // branches below: no debit, amount from the attestation, no CLARA leg.
    // Only the signing bind differs (Core `compute_signing_message` mirror).
    let is_emission_claim = matches!(kind, axiom_core_logic::types::TxKind::EmissionClaim);
    let is_fee_claim = matches!(kind, axiom_core_logic::types::TxKind::ValidatorWithdrawalMint)
        || is_emission_claim;
    // KI#45: the CLARA leg fires for the plain heal ONLY (HAL skips per
    // YPX-020 §6; RECALL has `register_recall`).
    // An initial anchor is a plain heal on the wire (kind Heal) but has no
    // poisoned state to re-announce — no CLARA leg (KI#216).
    let is_plain_heal = matches!(kind, axiom_core_logic::types::TxKind::Heal) && !anchor_from_empty;
    let reference = match kind {
        axiom_core_logic::types::TxKind::HalReanchor => "hal-reanchor",
        axiom_core_logic::types::TxKind::Recall => "recall",
        axiom_core_logic::types::TxKind::ValidatorWithdrawalMint => "fee-claim",
        axiom_core_logic::types::TxKind::EmissionClaim => "emission-claim",
        _ => if anchor_from_empty { "initial-anchor" } else { "heal" },
    };

    // heal/HAL round-trip dust; a recall's tx carries the failed send's amount
    // (the value the Lambda-built recall cheque pays back).
    let heal_amount = if anchor_from_empty { 0 } else {
        fob_ctx.as_ref().map(|att| att.amount)
            .or_else(|| recall_ctx.as_ref().map(|(_, _, amount)| *amount))
            .unwrap_or(DUST_THRESHOLD)
    };

    let ClaraHealPreState { consumed, wallet_seq, balance } = clara_heal_pre_state(wallet);
    // A recall's value is sourced from the stuck cheque server-side (no fresh
    // debit — genesis-claim shape), so the current balance need not cover the
    // reclaim amount: a wallet drained to ~0 by the failed send must still be
    // able to recall it.
    // A POOL claim (fee sweep, contribution emission) is credited FROM the
    // Nabla pool with no debit — Core's `verify_balance` skips it
    // (`is_pool_claim`) — so the balance need not cover the amount either
    // (live gate 2026-09-14: a 0.997 AXC Operational wallet claiming 1.07).
    if !is_recall && !is_fee_claim && !anchor_from_empty && balance < heal_amount + 100 {
        eprintln!("[HEAL-DIAG] insufficient balance: have={}, need={}",
            balance, heal_amount + 100);
        return Ok(false); // can't afford heal
    }

    let declared_hibernation = wallet.hibernation_until();
    let declared_wall_clock_lock = wallet.wall_clock_lock();
    let declared_seq = wallet_seq.saturating_sub(1);

    let sender_addr = wallet.address()?;
    // YP §17.3.1.4 v2.19.0 (KI#150): a heal round is judged at the wallet's
    // OWN tier, floor 3 — derived once, never a literal.
    let heal_k = axiom_sdk_core::own_round_k(&sender_addr);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // ── Resume guard (KI#124): a persisted round for the SAME kind over
    // the SAME (consumed, seq) means a prior attempt's tx is still the
    // valid one — reuse it so late replies to its request_ids stay
    // combinable. Any mismatch = the wallet moved: discard, build fresh.
    let kind_tag = heal_round_kind_tag(&kind);
    let mut resumed_round: Option<PendingHealRound> = load_pending_heal_round(wallet)
        .filter(|r| {
            let ok = r.kind_tag == kind_tag
                && r.consumed_state_id == consumed
                && r.wallet_seq == wallet_seq;
            if !ok {
                discard_pending_heal_round(wallet);
            }
            ok
        });
    let resumed_tx: Option<axiom_core_logic::types::Transaction> = resumed_round
        .as_ref()
        .and_then(|r| ciborium::from_reader(r.tx_cbor.as_slice()).ok());
    if resumed_round.is_some() && resumed_tx.is_none() {
        // Undecodable persisted tx — treat as absent.
        discard_pending_heal_round(wallet);
        resumed_round = None;
    }

    // The self-send's signing message is Core's own over the typed tx (below):
    // a heal binds AXIOM_HEAL_BIND, a HAL re-anchor AXIOM_HAL_REANCHOR_BIND, …
    // — the bind makes the kind unflippable by an intermediary after signing
    // (it gates the overlap relaxation / no-debit / attestation pins).
    let heal_transaction = if let Some(t) = resumed_tx {
        eprintln!(
            "[HEAL-DIAG] RESUMING persisted {} round: {} issued request_ids, \
             tx nonce={} epoch={} (late replies stay combinable)",
            reference,
            resumed_round.as_ref().map(|r| r.request_ids.len()).unwrap_or(0),
            t.nonce, t.epoch,
        );
        t
    } else {
    // KI#55 (2026-10-02): the client signs CORE'S message over THIS typed tx
    // (`compute_signing_message_public`) — the kind bind (HEAL / HAL_REANCHOR /
    // RECALL / FOB_CLAIM / EMISSION_CLAIM) is the kind the tx carries, by
    // construction. This site used to append five `*_BIND` literals of its own
    // after a separate SDK builder — a fourth copy of Core's bytes.
    let mut heal_transaction = crate::send::build_heal_transaction(
        &consumed, wallet.public_key(), wallet_seq,
        &sender_addr, heal_amount, nonce, epoch,
        &[],
        kind, reference,
    );
    // YPX-022 RECALL: stamp the recalled target — Core CL2 requires att.txid == this
    // (bound via the Nabla attestation's CL2 equality, not the signing message).
    if let Some((_, target, _)) = &recall_ctx {
        heal_transaction.recall_target_tx_id = Some(*target);
    }
    heal_transaction.client_sig = wallet.sign(
        &axiom_core_logic::validation::compute_signing_message_public(&heal_transaction))?;
    heal_transaction
    };
    // A heal / HAL re-anchor / scar-burn is a SELF-TRANSACTION, so it writes two
    // FACT links under one txid (YPX-001 §1.2.1) and is recallable like any other
    // completed, un-redeemed transaction (the owner 2026-09-17: "recall should work
    // for self-transaction"). Retaining it here is what makes
    // `recall(failed_send_tx)` reachable for these kinds at all — before this,
    // only `send_imperative` retained, so every self-transaction was
    // un-recallable and KI#189's case could not be driven.
    crate::send::retain_recallable_tx(wallet, &heal_transaction);
    // ForkSettlement wave 2a — the heal register's leg, derived BEFORE the
    // witness round (a leg that cannot be formed must fail with no funds moved).
    let heal_leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(&heal_transaction)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("heal: no register leg for the heal transaction ({e:?})"),
        ))?;
    let tx = heal_transaction.to_canonical_cbor_value();

    // Persist the round the moment the tx exists — from here on every
    // issued request_id keys a reply worth keeping, across process death.
    let mut heal_round = resumed_round.take().unwrap_or_else(|| {
        let mut tx_buf = Vec::new();
        let _ = ciborium::into_writer(&heal_transaction, &mut tx_buf);
        PendingHealRound {
            format_version: PENDING_HEAL_ROUND_FORMAT_VERSION,
            kind_tag,
            tx_cbor: tx_buf,
            consumed_state_id: consumed.clone(),
            wallet_seq,
            request_ids: Vec::new(),
            accumulated_sigs_cbor: Vec::new(),
            responses_cbor: Vec::new(),
            created_at_secs: epoch,
        }
    });

    // ── Build prev_receipts from wallet state ─────────────────
    // Mirror the normal-send path (sdk/src/send.rs:213-225). Without
    // this, Core's CL2 rejects every heal with MissingPrevReceipts
    // (validation.rs:215-216) because `inputs.prev_receipts.is_empty()`
    // is true and tx.wallet_seq != 1. The pre-fix code passed an empty
    // Vec to build_witness_payload_for_heal, hardcoding the rejection.
    // wallet.last_receipt is the receipt from the wallet's last
    // successful TX; for a poisoned wallet it's the pre-partial state's
    // receipt, which is what Core wants for the seq=N → seq=N+1
    // transition.
    let mut prev_receipts_cbor: Vec<ciborium::Value> = Vec::new();
    if let Some(lr_bytes) = wallet.last_receipt() {
        // Pre-flight: try to decode last_receipt as the canonical Receipt
        // struct that ANTIE/Lambda will deserialize. If THIS fails, we
        // know the receipt structure is malformed and ANTIE's
        // filter_map (gateway.rs:964) will silently drop it → empty
        // prev_receipts → CL2_PREFILTER rejects with E_MISSING_PREV_RECEIPTS.
        match ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(lr_bytes) {
            Ok(r) => {
                eprintln!(
                    "[HEAL-DIAG] last_receipt parses as Receipt: seq={}, witness_sigs={}, fact_proof={}",
                    r.new_wallet_seq, r.witness_sigs.len(),
                    if r.fact_proof.is_some() { "present" } else { "None" },
                );
            }
            Err(e) => {
                eprintln!(
                    "[HEAL-DIAG] last_receipt FAILS to parse as Receipt: {} ({} bytes). \
                     This is the root cause of E_MISSING_PREV_RECEIPTS — ANTIE's \
                     filter_map silently drops it.",
                    e, lr_bytes.len(),
                );
            }
        }
        if let Some(lr_val) = crate::send::receipt_bytes_to_cbor_value(lr_bytes) {
            prev_receipts_cbor.push(lr_val);
        } else {
            eprintln!("[HEAL-DIAG] wallet.last_receipt present ({} bytes) but failed to decode as CBOR Value — heal will hit MissingPrevReceipts", lr_bytes.len());
        }
    } else {
        eprintln!("[HEAL-DIAG] wallet.last_receipt is None — heal at wseq={} will fail MissingPrevReceipts (genesis case requires wseq==1)", wallet_seq);
    }

    // CL1: client-side Core validation, mirrors sdk/src/send.rs:227-265.
    // Lambda's CL1 check rejects payloads without an execution proof
    // ("CL1: missing execution proof — client must run Core locally").
    // For heal, the state inputs are the POISONED state — the validators
    // that committed the partial stored balance=poisoned_balance,
    // state_id=consumed (X_pending), wallet_seq=poisoned_seq. Running
    // CL1 with the live wallet state would simulate the wrong transition
    // (X_real → X_healed at the wrong seq) and produce a proof that
    // matches no validator's stored state.
    let cl1_proof = {
        // KI#242 — typed. The POISONED pre-state: the wallet's declared state
        // (the ONE builder supplies every other §15 term) with the fields this
        // heal declares to its witnesses overridden.
        let consumed_id: [u8; 32] = consumed.as_slice().try_into().map_err(|_| SdkError::fatal(
            ErrorCode::InternalError,
            format!("heal CL1: consumed state id is {} bytes, not 32", consumed.len()),
        ))?;
        let declared = axiom_core_logic::types::WalletState {
            balance,
            state_id: consumed_id,
            wallet_seq: declared_seq,
            // YPX-020: replay the prior hibernation deadline (0 on a first
            // re-anchor; the stored lock on a second re-anchor in-window → the
            // CL2 gate rejects WalletHibernating).
            hibernation_until: declared_hibernation,
            // §5.2.2c — the same anchored lock this heal declares to its witnesses.
            wall_clock_lock: declared_wall_clock_lock,
            ..crate::cl1::wallet_declared_state(wallet)?
        };
        let prev_receipt_bytes: Vec<&[u8]> = wallet.last_receipt().into_iter().collect();
        match crate::cl1::run_cl1(
            None, &heal_transaction, Some(&declared),
            &prev_receipt_bytes,
            wallet.fact_chain(),
            &wallet.certificates_for_current_chain(), // YP §26.17.6.5 B4
            Some(wallet.private_key()), None,
        ) {
            Ok(result) if result.accepted => result.execution_proof,
            Ok(rejected) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    crate::cl_common::cl_rejection_message("heal", &rejected.rejection_reason),
                ));
            }
            Err(e) => {
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!(
                        "Local CL1 failed to run (Core ELF unavailable or AVM error: {}). \
                         Refusing to heal without a Core-signed execution proof. \
                         Set AXIOM_CORE_ELF env var or place the ELF at \
                         `~/axiom/src/core/avm-guest/target/axiom-core.elf`.",
                        e.message,
                    ),
                ));
            }
        }
    };

    // YPX-018 heal-forward routing — TX_HEAL with consumed=X_pending only
    // makes sense to:
    //   (a) committers of the partial (their stored state IS X_pending —
    //       Lambda's lookup_previous_tx_record finds it)
    //   (b) truly-fresh validators (their PK is NOT in prev_receipts, so
    //       Lambda's is_overlapped_validator returns false — they go
    //       through validate_sabr_new and accept via overlap_signatures)
    //
    // It DOES NOT make sense to route to STALE validators — those whose PK
    // IS in prev_receipts (Lambda flags them as overlapped → calls
    // lookup_previous_tx_record) but who DIDN'T commit the partial (no
    // record of X_pending → SabrStateChainMismatch). Those validators
    // CANNOT pass S-ABR for this heal, no matter what overlap we provide.
    //
    // Pre-fix the SDK iterated `committers + everything-else`. For a 1/3
    // chaos: 1 committer + 2 stale (other prev_receipts witnesses) + 7
    // truly-fresh. The 2 stale always rejected, fresh ran out of slots.
    // Now: committers + truly-fresh (skip stale entirely).
    //
    // Source for the "stale" insight: tests/soak_test_v2.py:727-740 —
    // the Python heal had this routing built in; the SDK migration
    // missed it.
    let committer_set: std::collections::HashSet<[u8; 32]> =
        wallet.poisoned_committers().iter().copied().collect();
    let prev_witness_ids: Vec<[u8; 32]> = wallet.last_receipt()
        .map(axiom_sdk_core::extract_witness_validator_ids)
        .unwrap_or_default();
    let prev_witness_set: std::collections::HashSet<[u8; 32]> = prev_witness_ids.iter().copied().collect();
    // `is_recall` computed at the top of the fn (before `kind` is moved).
    let (order, committer_count, fresh_count) =
        order_witness_validators(&config.validators, &committer_set, &prev_witness_set, is_recall);
    let ordered_validators: Vec<&([u8; 32], String, u32)> =
        order.iter().map(|&i| &config.validators[i]).collect();
    let stale_skipped = config.validators.len() - committer_count - fresh_count;

    // Native fact_chain pre-flight check. Run core_logic's verify_fact_chain
    // directly (NOT through AVM) so when verification fails the
    // `[verify_fact_link FAIL]` eprintln in core/logic/src/fact.rs:290
    // surfaces to the subprocess's stderr — visible in soak logs. Through
    // AVM the eprintln is swallowed (no host stdio in the RISC-V guest),
    // which is why we couldn't see WHICH link/witness/byte was bad.
    if let Some(fc_bytes) = wallet.fact_chain() {
        match ciborium::from_reader::<axiom_core_logic::types::FactChain, _>(fc_bytes) {
            Ok(parsed) => {
                let link_count = parsed.links.len();
                // Structural only since YP §26.17.6.5: witness binding needs the
                // certificate set Core is handed at execution; the SDK holds none here.
                match axiom_core_logic::fact::check_fact_chain_continuity(&parsed) {
                    Ok(()) => {
                        eprintln!(
                            "[HEAL-DIAG] native fact_chain pre-flight (continuity) OK: links={}",
                            link_count,
                        );
                    }
                    Err(e) => {
                        eprintln!(
                            "[HEAL-DIAG] native fact_chain pre-flight FAILED: {:?} (links={}). \
                             The [verify_fact_link FAIL] line above (if present) shows the \
                             failing link's commitment / pk[..8] / sig[..8].",
                            e, link_count,
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[HEAL-DIAG] wallet.fact_chain() bytes don't decode as FactChain: {} ({} bytes). \
                     This means wallet.set_fact_chain stored invalid CBOR — earlier corruption.",
                    e, fc_bytes.len(),
                );
            }
        }
    } else {
        eprintln!("[HEAL-DIAG] wallet.fact_chain() is None — heal at wseq>1 will fail at validator");
    }

    // DIAG: check VBC bundles in prev_receipts before sending
    for (ri, pr) in prev_receipts_cbor.iter().enumerate() {
        let mut pr_buf = Vec::new();
        if ciborium::into_writer(pr, &mut pr_buf).is_ok() {
            if let Ok(receipt) = ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(pr_buf.as_slice()) {
                for (wi, ws) in receipt.witness_sigs.iter().enumerate() {
                    match &ws.vbc_bundle {
                        Some(b) => {
                            let issuers = b.target_vbc.issuer_set.len();
                            let sigs = b.target_vbc.signatures.len();
                            eprintln!("[HEAL-VBC-DIAG] prev_receipts[{}].witness_sigs[{}]: vbc_bundle PRESENT, issuer_set={}, signatures={}", ri, wi, issuers, sigs);
                        }
                        None => eprintln!("[HEAL-VBC-DIAG] prev_receipts[{}].witness_sigs[{}]: vbc_bundle=NONE", ri, wi),
                    }
                }
            } else {
                eprintln!("[HEAL-VBC-DIAG] prev_receipts[{}]: failed to deserialize as Receipt", ri);
            }
        }
    }

    eprintln!(
        "[HEAL-DIAG] starting heal: consumed={}, wallet_seq={}, balance={}, prev_receipts={}, cl1_proof_bytes={}, validators_available={}, committers={}, fresh={}, stale_skipped={}, garbage_count={}, poisoned_committers={:?}",
        hex::encode(&consumed[..consumed.len().min(8)]),
        wallet_seq, balance,
        prev_receipts_cbor.len(),
        cl1_proof.len(),
        config.validators.len(),
        committer_count, fresh_count, stale_skipped,
        wallet.garbage_state_ids().len(),
        wallet.poisoned_committers(),
    );

    // Send heal TX through validators in heal-forward order
    let inbox_new = format!("{}/inbox/new", config.maildir_path);
    let inbox_cur = format!("{}/inbox/cur", config.maildir_path);
    // Restore what earlier attempts already banked (empty on a fresh round).
    let mut accumulated_sigs: Vec<ciborium::Value> =
        ciborium::from_reader(heal_round.accumulated_sigs_cbor.as_slice())
            .unwrap_or_default();
    let mut responses: Vec<std::collections::HashMap<String, ciborium::Value>> =
        ciborium::from_reader(heal_round.responses_cbor.as_slice())
            .unwrap_or_default();
    let mut all_request_ids: Vec<String> = heal_round.request_ids.clone();

    // E_DUPLICATE_VALIDATOR guard (redeem's push_sig_deduped pattern): the
    // sweep matches ANY issued id, so a validator's cached reply can arrive
    // twice — a receipt holding the same validator twice is rejected by
    // Core's anchor check on every subsequent op.
    let push_sig_deduped = |acc: &mut Vec<ciborium::Value>,
                            ws: &ciborium::Value| -> bool {
        let vid = crate::send::sig_value_validator_id(ws);
        let dup = vid.map(|v| acc.iter()
                .filter_map(crate::send::sig_value_validator_id)
                .any(|h| h == v))
            .unwrap_or(false);
        if !dup {
            acc.push(ws.clone());
        }
        !dup
    };
    // FINALIZER rule (YP-SDK §4.5a): swept sigs are non-final — the round
    // is complete only when some response carries the finalize artifacts
    // (receipt + fact chain), which only a fresh dispatch that CARRIED the
    // collected sigs can produce.
    let have_finalize = |resps: &Vec<std::collections::HashMap<String, ciborium::Value>>| {
        resps.iter().any(|r| {
            r.get("sender_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
                && r.get("receipt").map(|v| !v.is_null()).unwrap_or(false)
        })
    };

    // ── Late-response sweep (KI#124): replies keyed by ANY previously
    // issued id may already sit in the inbox — bank them before spending
    // a single network hop. 1s budget per pass; stops on first dry poll.
    if !all_request_ids.is_empty() {
        let mut swept = 0usize;
        loop {
            let resp = match crate::send::poll_inbox_for_response(
                wallet, &inbox_new, &inbox_cur, &all_request_ids, 200, 1, None,
            ) {
                Ok(r) => r,
                Err(_) => break, // dry — nothing (more) waiting
            };
            if let Some(ws) = extract_witness_sig(&resp) {
                let sig_is_new = push_sig_deduped(&mut accumulated_sigs, ws);
                // Keep the response map when the sig is NEW — or when the
                // reply carries the FINALIZE artifacts: a late finalize
                // response's sig is typically a duplicate (that validator
                // already granted a non-final sig), but its receipt+chain
                // IS the completion evidence the round is waiting for.
                let is_finalize = resp.as_map().map(|m| {
                    let get = |key: &str| m.iter()
                        .find(|(k, _)| k.as_text() == Some(key))
                        .map(|(_, v)| !v.is_null()).unwrap_or(false);
                    get("sender_fact_chain") && get("receipt")
                }).unwrap_or(false);
                if sig_is_new || is_finalize {
                    let mut resp_map = std::collections::HashMap::new();
                    if let ciborium::Value::Map(pairs) = &resp {
                        for (k, v) in pairs {
                            if let Some(key_str) = k.as_text() {
                                resp_map.insert(key_str.to_string(), v.clone());
                            }
                        }
                    }
                    responses.push(resp_map);
                    swept += 1;
                }
            } else {
                eprintln!("[HEAL-DIAG] sweep: late REJECTION reply consumed \
                           (kept out of the sig pool)");
            }
        }
        if swept > 0 {
            eprintln!(
                "[HEAL-DIAG] late-response sweep banked {} sig(s) from prior \
                 attempts ({} total held) — mesh had already answered",
                swept, accumulated_sigs.len(),
            );
            heal_round.accumulated_sigs_cbor.clear();
            let _ = ciborium::into_writer(&accumulated_sigs,
                &mut heal_round.accumulated_sigs_cbor);
            heal_round.responses_cbor.clear();
            let _ = ciborium::into_writer(&responses,
                &mut heal_round.responses_cbor);
            persist_pending_heal_round(wallet, &heal_round);
        }
    }

    // KI#130: cache an attested OODS reading ONCE before the witness loop — this
    // re-anchor/RECALL/HAL round rides CL2/CL3, which fail closed without one.
    ensure_oods_cached(wallet, nabla, &config.nabla_tcp_addresses);
    for (vid, validator_email, fee_rate_bps) in &ordered_validators {
        if accumulated_sigs.len() >= heal_k && have_finalize(&responses) {
            break;
        }
        // A validator whose sig we already hold must not be asked again —
        // its second sig would be the duplicate the guard above drops, and
        // the hop would be a wasted 30s window. EXCEPT when the pool is
        // already ≥ k and only the FINALIZER is missing (a sweep can bank
        // every validator's non-final sig — measured live: sigs=5/3,
        // finalize=false, all hops skipped, round wedged): then SOMEONE
        // must be asked, and a held validator is safe — the carried set
        // below never includes the dispatchee's own sig, so it finalizes
        // over k-1 OTHERS' sigs plus its own fresh one.
        let need_finalizer_only =
            accumulated_sigs.len() >= heal_k && !have_finalize(&responses);
        if !need_finalizer_only
            && accumulated_sigs.iter()
                .filter_map(crate::send::sig_value_validator_id)
                .any(|h| h == *vid)
        {
            continue;
        }
        // Heal self-send: per-validator offered_fee based on the heal
        // amount (DUST_THRESHOLD-scale). MIN_OFFERED_FEE floor matches
        // send's witness-payload builder.
        const MIN_OFFERED_FEE: u64 = 100;
        let offered_fee = core::cmp::max(
            MIN_OFFERED_FEE,
            (balance as u128 * *fee_rate_bps as u128 / 10_000u128) as u64,
        );

        // YPX-022 PIECE 1: `declared_hibernation` (pre-send for a recall) computed above —
        // used for BOTH the local CL1 current_state and this witness payload.
        // YPX-022 PIECE 2 (Q2): recovery re-anchors (HAL/RECALL/HEAL) now carry a fresh Nabla
        // OODS reading (the wallet's last register-ACK attestation) — Core CL3 requires a
        // verified-healthy view for a recovery, else E_OODS_UNHEALTHY_RETRY (retryable).
        // KI#130: cached above by `ensure_oods_cached` (this re-anchor rides CL2/CL3).
        let recovery_oods: Option<axiom_core_logic::types::NablaOodsAttestation> =
            wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok());
        // Carry at most k-1 sigs, never the dispatchee's own (its own sig
        // echoed back would duplicate in the receipt it finalizes). In the
        // plain sequential flow this slice is identical to the pre-KI#124
        // behaviour; it only differs when the sweep over-collected.
        let carried_sigs: Vec<ciborium::Value> = accumulated_sigs.iter()
            .filter(|ws| crate::send::sig_value_validator_id(ws)
                .map(|h| h != *vid).unwrap_or(true))
            .take(heal_k - 1)
            .cloned()
            .collect();
        let payload = crate::send::build_witness_payload_for_heal(
            &tx, &carried_sigs,
            balance, declared_hibernation,
            // §5.2.2c — the §15 anchor re-derives over BOTH deadlines.
            declared_wall_clock_lock,
            wallet.emission_claimed_epoch(), // §4.2a — the sixth anchored field
            wallet.stake_floor_until(), // §6b.13
            wallet.wallet_format(), // §6b.13
            offered_fee,
            wallet.fact_chain(),
            wallet.clara_attestation(),
            &prev_receipts_cbor,
            Some(&cl1_proof),
            recall_ctx.as_ref().map(|(att, _, _)| att.clone()),
            fob_ctx.clone(),
            recovery_oods,
                    wallet.certificates_for_current_chain(),
);

        let request_id = uuid::Uuid::new_v4().to_string();
        let email = crate::redeem::build_email(
            &config.from_email, validator_email,
            "witness", &request_id, &payload,
        );
        // Record the id BEFORE the wire write: once the request can exist,
        // its reply must stay claimable by every future attempt.
        all_request_ids.push(request_id.clone());
        heal_round.request_ids = all_request_ids.clone();
        persist_pending_heal_round(wallet, &heal_round);
        write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;

        let response = match crate::send::poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur,
            // ALL ids issued for this tx — a hop's window doubles as the
            // catch-window for every earlier hop's late reply.
            &all_request_ids, 200, 30,
            None, // heal keeps its existing no-poll-cancel behaviour
        ) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[HEAL-DIAG] {}: poll error after outbox write: {}",
                    validator_email, e.message);
                continue;
            }
        };

        if let Some(ws) = extract_witness_sig(&response) {
            // validator_id is already on the WitnessSig in the response;
            // dedup because the all-ids poll can surface a cached copy.
            let sig_is_new = push_sig_deduped(&mut accumulated_sigs, ws);
            // Keep the response even on a duplicate sig when it carries the
            // FINALIZE artifacts — in finalizer-only mode the dispatchee is
            // a validator we already hold, so its finalize reply's sig is a
            // duplicate BY DESIGN; dropping the whole response would wedge
            // the round one step from completion.
            let is_finalize = response.as_map().map(|m| {
                let get = |key: &str| m.iter()
                    .find(|(k, _)| k.as_text() == Some(key))
                    .map(|(_, v)| !v.is_null()).unwrap_or(false);
                get("sender_fact_chain") && get("receipt")
            }).unwrap_or(false);
            if sig_is_new || is_finalize {
                // Mirror do_burn_scar's pattern: keep the full response so we
                // can extract produced_state_id below. Without this, the heal
                // got 3 witnesses but the wallet never advanced past the
                // poisoned state.
                let mut resp_map = std::collections::HashMap::new();
                if let ciborium::Value::Map(pairs) = &response {
                    for (k, v) in pairs {
                        if let Some(key_str) = k.as_text() {
                            resp_map.insert(key_str.to_string(), v.clone());
                        }
                    }
                }
                responses.push(resp_map);
                heal_round.accumulated_sigs_cbor.clear();
                let _ = ciborium::into_writer(&accumulated_sigs,
                    &mut heal_round.accumulated_sigs_cbor);
                heal_round.responses_cbor.clear();
                let _ = ciborium::into_writer(&responses,
                    &mut heal_round.responses_cbor);
                persist_pending_heal_round(wallet, &heal_round);
            }
            eprintln!("[HEAL-DIAG] {}: witness sig accepted ({}/{}, finalize={})",
                validator_email, accumulated_sigs.len(), 3, is_finalize);
        } else {
            // Surface the validator's rejection so we can see WHICH
            // validator-side check is firing on heal TXs. Try every
            // known wire shape for the error code AND dump top-level
            // keys so we can spot a shape we don't recognize.
            let map = response.as_map();
            let rejection_code = map.and_then(|m| m.iter()
                .find(|(k, _)| k.as_text() == Some("rejection_code"))
                .and_then(|(_, v)| v.as_text())
                .map(str::to_string))
                .unwrap_or_else(|| "?".into());
            // Search for E_xxx anywhere in any string-valued field.
            // The actual wire shape is just {error: String, rejection_code: String,
            // request_id, success} with the `error` string sometimes carrying the
            // E_ code as a prefix ("E_FOO_BAR") and sometimes embedded
            // ("Lambda error: <something>: code=E_FOO_BAR" or "S-ABR state chain
            // mismatch" with no E_ at all). The earlier "starts_with E_" check
            // matched only the prefix shape; this scan picks up E_ tokens
            // wherever they appear, and falls through to "?" only when the
            // response has no E_ identifier at all (e.g. INTERNAL_ERROR).
            fn find_e_token(s: &str) -> Option<String> {
                let bytes = s.as_bytes();
                let mut i = 0;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'E' && bytes[i + 1] == b'_' {
                        let start = i;
                        let mut end = start + 2;
                        while end < bytes.len()
                            && (bytes[end].is_ascii_uppercase() || bytes[end] == b'_')
                        {
                            end += 1;
                        }
                        // Require at least E_X (3 chars) and a meaningful tail.
                        if end - start >= 3 {
                            return Some(s[start..end].to_string());
                        }
                    }
                    i += 1;
                }
                None
            }
            let err_code = map.and_then(|m| {
                // 1. error_response.code (Phase 2 canonical, when present)
                if let Some(c) = m.iter()
                    .find(|(k, _)| k.as_text() == Some("error_response"))
                    .and_then(|(_, v)| v.as_map())
                    .and_then(|er| er.iter()
                        .find(|(k, _)| k.as_text() == Some("code"))
                        .and_then(|(_, v)| v.as_text())
                        .map(str::to_string))
                { return Some(c); }
                // 2. Scan `error` string for an E_xxx token anywhere
                if let Some(c) = m.iter()
                    .find(|(k, _)| k.as_text() == Some("error"))
                    .and_then(|(_, v)| v.as_text())
                    .and_then(find_e_token)
                { return Some(c); }
                // 3. Scan error_response.message for E_xxx token
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("error_response"))
                    .and_then(|(_, v)| v.as_map())
                    .and_then(|er| er.iter()
                        .find(|(k, _)| k.as_text() == Some("message"))
                        .and_then(|(_, v)| v.as_text())
                        .and_then(find_e_token))
            }).unwrap_or_else(|| "?".into());
            // Pull a snippet of the human message for context.
            let err_msg = map.and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("error_response"))
                    .and_then(|(_, v)| v.as_map())
                    .and_then(|er| er.iter()
                        .find(|(k, _)| k.as_text() == Some("message"))
                        .and_then(|(_, v)| v.as_text())
                        .map(str::to_string))
                    .or_else(|| m.iter()
                        .find(|(k, _)| k.as_text() == Some("error"))
                        .and_then(|(_, v)| v.as_text())
                        .map(str::to_string))
            }).unwrap_or_else(|| "(no message)".into());
            // Dump top-level keys so we can spot shapes we don't yet handle.
            let keys: Vec<&str> = map
                .map(|m| m.iter().filter_map(|(k, _)| k.as_text()).collect())
                .unwrap_or_default();
            eprintln!(
                "[HEAL-DIAG] {}: REJECTED — rejection={}, error_code={}, msg={:.120}, response_keys={:?}",
                validator_email, rejection_code, err_code, err_msg, keys,
            );
        }
    }

    if accumulated_sigs.len() < heal_k || !have_finalize(&responses) {
        // The round file stays on disk: every issued id keeps its reply
        // claimable, and the next attempt resumes THIS tx instead of
        // re-asking the mesh from scratch (KI#124).
        eprintln!(
            "[HEAL-DIAG] round incomplete this attempt: sigs={}/{}, finalize={} \
             — persisted for resume ({} ids issued)",
            accumulated_sigs.len(), heal_k, have_finalize(&responses),
            all_request_ids.len(),
        );
        return Ok(false); // not enough witnesses for heal
    }

    // Update wallet state from heal. produced_state_id comes from the
    // validator's response (it's what the heal TX produced when applied
    // to the poisoned state); each validator returns the same value.
    let produced_state_id = responses.first()
        .and_then(|r| r.get("produced_state_id"))
        .and_then(cbor_to_bytes_local)
        .unwrap_or_default();

    if produced_state_id.is_empty() {
        return Ok(false);
    }

    // CLAUDE.md #1 rule: wallet state mutation requires a Core-witnessed
    // FACT link. Heal-forward links are signed by Core's k=3 finalizer
    // (the validator who reaches required_k); Lambda forwards the chain
    // in the response. Without the chain there's no proof of the heal
    // transition — refuse to mutate. Take the LAST validator's response
    // (most up-to-date chain — earlier responses don't yet see their
    // own signatures aggregated) and re-encode as raw CBOR bytes so
    // byte string types survive (Vec<u8>, [u8;32]) — Rule #13.
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    for r in responses.iter().rev() {
        if let Some(fc) = r.get("sender_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    eprintln!(
                        "[HEAL-DIAG] saved server fact_chain ({} bytes) from validator response",
                        fc_buf.len(),
                    );
                    new_chain_bytes = Some(fc_buf);
                }
                break;
            }
        }
    }
    let new_chain_bytes = match new_chain_bytes {
        Some(b) => b,
        None => return Ok(false),
    };

    // 2026-05-10 — UMP consolidation: take the typed Receipt from the
    // k=3 finalize response. Heal-forward CL3 follows the send rule.
    let finalize_resp = responses.iter().find(|r| {
        r.get("sender_fact_chain").map(|v| !v.is_null()).unwrap_or(false)
            && r.get("receipt").map(|v| !v.is_null()).unwrap_or(false)
    }).or_else(|| responses.first());

    let response_receipt: axiom_core_logic::types::Receipt = finalize_resp
        .and_then(|r| r.get("receipt"))
        .and_then(|v| {
            if v.is_null() { return None; }
            let mut buf = Vec::new();
            ciborium::into_writer(v, &mut buf).ok()?;
            ciborium::from_reader::<axiom_core_logic::types::Receipt, _>(&buf[..]).ok()
        })
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            "Heal-forward witness response missing the typed `receipt` field.",
        ))?;

    if !axiom_core_logic::receipt::verify_receipt_commitment(&response_receipt) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "Heal-forward: validator's receipt_commitment doesn't match \
             a recompute from its field values.",
        ));
    }

    // No SDK-side tagging needed — validator_id is on every WitnessSig.
    let mut receipt = Vec::new();
    ciborium::into_writer(&response_receipt, &mut receipt).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("serialize heal-forward receipt: {}", e),
    ))?;

    // YPX-020: record the hibernation deadline the produced state carries BEFORE
    // commit, so the anchor guard (commit_protocol_transition Gate 3) sees the
    // final hibernation atomically with the rest of the state. A HAL re-anchor
    // stamps `epoch + HIBERNATION_WINDOW * TICK_INTERVAL_SECS` — the SAME value
    // Core's `Transaction::produced_hibernation_until()` bound into the witnessed
    // state_hash on `response_receipt` above; a plain heal clears it. The next
    // send replays this in `current_state`, so §15 re-derives the witnessed hash
    // and the CL2 gate rejects WalletHibernating until `tx.epoch` reaches the
    // deadline. (Setting it after commit would make Gate 3 see a stale
    // hibernation and refuse the re-anchor.)
    // SAME §15 local-hibernation set as HAL — only the window value differs by kind; it
    // MUST match Core's produced_hibernation_until or the §15 anchor re-derivation rejects
    // the recall — so it uses the SAME kind→window mapper + projection as Core.
    wallet.set_hibernation_until(
        // wallet.is_dev_class() = the local mirror of Core's is_dev_wallet(sender);
        // gates the dev-wallet short window, and MUST match Core for the §15 anchor.
        axiom_core_logic::types::hibernation_until_for(
            // The TX's epoch, not this attempt's clock — a resumed round
            // (KI#124) commits the ORIGINAL tx, and Core bound the window
            // to that epoch when it witnessed the state hash.
            heal_transaction.epoch, is_hal_reanchor, is_recall, wallet.is_dev_class(),
            heal_transaction.is_validator_foundation_stake_claim(),
            heal_transaction.is_validator_community_stake_claim(),
        ),
    );
    // §5.2.2c — the heal clears the stake lock with the hibernation, as Core does:
    // `compute_new_state_hash` binds `wall_clock_lock = 0` for every kind except the two
    // no-value kinds, and a heal/HAL/recall of a locked wallet only passes Core's stake
    // block once the lock has released — so this round IS the release. Keeping the old
    // lock here left a state the receipt does not anchor; the checkpoint stayed one round
    // behind and the next send's CL1 reverted the heal locally (measured 2026-09-14, gate 5).
    wallet.set_wall_clock_lock(0);

    // All-or-nothing mutation now that the FACT link is in hand.
    // `commit_protocol_transition` enforces continuity + tip-vs-state_id
    // alignment before any field mutates; closes the uj-class Tier 1
    // silent-corruption hole at the heal-forward path. (2026-06-08.)
    // RULE 1: the SAME balance rule Core uses (no fifth copy). heal_amount is
    // this tx's amount, so post_tx_balance debits it for heal/HAL and leaves it
    // for recall/mint — identical to Core's committed balance.
    let committed_balance =
        axiom_core_logic::validation::compute_post_tx_balance(&heal_transaction, balance)
            .unwrap_or(balance);
    // The CLARA register declares the healed garbage: snapshot it BEFORE the
    // commit, which drops every garbage entry that is not the new tip.
    let garbage_for_clara: Vec<Vec<u8>> = wallet.garbage_state_ids().to_vec();
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        committed_balance,
        wallet_seq,
        Some(receipt),
        Some(new_chain_bytes),
    )?;
    wallet.set_tip_leg(&produced_state_id, heal_leg.clone()); // ForkSettlement wave 2a

    // Heal succeeded at protocol level (k=3 witnesses signed, Lambda
    // finalized). Clear poisoned-state markers and persist the healed
    // wallet to disk BEFORE attempting Nabla registration. Nabla TCP
    // /register and HTTP /clara are best-effort: if either times out
    // (e.g. socket exhaustion under concurrent heal load), the wallet
    // is still in the correct healed state and the next normal send
    // works. The previous order did Nabla first then save; a Nabla
    // failure left garbage_state_ids populated, so the next subprocess
    // fork's CLARA pre-hook re-fired the heal — but Lambda had already
    // finalized, so committers rejected with S-ABR mismatch and fresh
    // validators rejected with witness-sig-failed. That retry storm was
    // the source of every "Witness sig failed" error in soak (518/518
    // were retries of already-healed wallets).
    wallet.clear_clara_state();
    wallet.save()?;
    // The round is committed — its file must not outlive it (a stale round
    // can never pass the consumed/seq guard again, but leaving it invites
    // one wasted load-and-discard per future heal).
    discard_pending_heal_round(wallet);

    // ── CLARA leg (TxKind::Heal only) — POST-DELIVERY, PRE-REGISTER ──
    // KI#45 fix (design decisions 2026-07-29): the k=3 heal cheques arrive by
    // validator→maildir delivery as a consequence of the witness round that
    // just succeeded; the CLARA register consumes them from the wallet's own
    // cheque store and MUST run BEFORE the standard SMT register below — the
    // register marks `consumed` consumed (bloom bit + KI#43a exact mark,
    // atomically per node, mesh-wide via the flood), after which CLARA's
    // freshness check would hit the heal's OWN mark and the §12.4.4 barrier
    // would — correctly — refuse a genuinely-consumed state. Design:
    // AXIOM_DESIGN_NablaAntiEntropy.md §12.4.6; spec YPX-018 §2.1 step 5.
    // HAL kinds skip (YPX-020 §6 — a re-anchor is not a heal-from-partial,
    // the CLARA attestation is a wrong fit); RECALL has its own consume-once
    // leg (`register_recall`) — the pre-fix code also fired the (dead) CLARA
    // call on the recall path, which was never designed behavior.
    //
    // A CLARA failure is SURFACED, not discarded — but only after the SMT
    // register + bookkeeping below complete (funds first). The pre-fix
    // `let _ = register_clara(...)` discard is what hid KI#45 for 2.5 months.
    let mut clara_result: SdkResult<()> = Ok(());
    if is_plain_heal {
        let heal_txid: [u8; 32] = response_receipt.txid;
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(HEAL_CHEQUE_DELIVERY_TIMEOUT_SECS);
        let mut bundle: Option<axiom_core_logic::types::ChequeBundle> = None;
        loop {
            // maildir → cheques/ store; without recv() the delivered bundle
            // is never listed (same pattern as redeem_pending_self_cheques).
            let _ = wallet.recv(&config.maildir_path);
            if let Some(b) = find_heal_cheque_bundle(wallet, &heal_txid) {
                bundle = Some(b);
                break;
            }
            if std::time::Instant::now() >= deadline { break; }
            std::thread::sleep(std::time::Duration::from_millis(
                HEAL_CHEQUE_DELIVERY_POLL_MS,
            ));
        }
        clara_result = match bundle {
            None => Err(SdkError::retryable(
                ErrorCode::HealFailed,
                format!(
                    "CLARA: the k=3 heal cheques for txid {} did not reach the \
                     cheque store within {}s — the SMT register proceeds (funds \
                     are safe) but the heal is NOT CLARA-registered, and the \
                     attestation cannot be retried post-register (§12.4.6).",
                    hex::encode(heal_txid), HEAL_CHEQUE_DELIVERY_TIMEOUT_SECS,
                ),
            )),
            Some(heal_cheque) => {
                let retry_deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(CLARA_ADJUDICATION_RETRY_WINDOW_SECS);
                let mut clara_recorder: Option<String> = None; // KI#202 — see register_clara
                loop {
                    match register_clara(
                        wallet, nabla,
                        &heal_cheque, &heal_transaction,
                        balance - heal_amount,
                        wallet.emission_claimed_epoch(), // §4.2a — carried by the heal
                        wallet.stake_floor_until(), // §6b.13
                        wallet.wallet_format(), // §6b.13
                        &garbage_for_clara,
                        &mut clara_recorder,
                    ) {
                        Ok(()) => {
                            // Persist the attestation BEFORE the network
                            // register below (save-before-network).
                            let _ = wallet.save();
                            break Ok(());
                        }
                        Err(e) if e.code == ErrorCode::HealAdjudicationPending
                            && std::time::Instant::now() < retry_deadline =>
                        {
                            eprintln!(
                                "[CLARA] §12.4.4 adjudication barrier open — \
                                 retrying in {}s",
                                CLARA_ADJUDICATION_RETRY_INTERVAL_SECS,
                            );
                            std::thread::sleep(std::time::Duration::from_secs(
                                CLARA_ADJUDICATION_RETRY_INTERVAL_SECS,
                            ));
                        }
                        Err(e) => break Err(e),
                    }
                }
            }
        };
    }

    // Best-effort Nabla TCP /register — non-fatal if it fails.
    //
    // The register is always plain: the KI#5 advance-on-proof `partial_bridge`
    // was RETIRED and DELETED 2026-10-02. When Nabla's held head is behind
    // this heal's old_state, the KI#68 register-door adopt takes it (YP §17.9.4.7).
    // §10.0: arm the claim tx's register with the attestation (ONE-SHOT —
    // the Registration builder `take()`s it, so exactly the register built
    // below carries it; every Nabla node in the fan-out sees the same
    // Registration). Verify #1 on each node: refuse the register outright
    // unless the attestation is valid AND amount == its own pool; the
    // full-pool sweep + PoolSync(0) fire only on ACCEPT.
    if let Some(att) = fob_ctx {
        wallet.set_fob_claim_pending(Some(att));
    }
    let heal_reg_status = crate::nabla::register_with_nabla_heal(
        wallet, nabla, &config.nabla_http_addresses,
        &response_receipt.txid, &consumed, &produced_state_id, &accumulated_sigs,
        0, &response_receipt, &heal_leg,
        is_hal_reanchor, is_recall, // YPX-020/022: re-anchor → Nabla stamps the hibernation lock
    );

    // Bullet (3) — heal-forward resume infrastructure. If the
    // heal register returned Pending (cap, timeout, transient
    // Nabla outage), persist the cached witness round so a future
    // `complete_registration(txid)` call retries just the Nabla
    // step. Validators already advanced; cheques can't be replayed.
    // The wallet's healed state is already saved (above) — this
    // just adds the resume hook for the Nabla side.
    if let crate::nabla::RegistrationStatus::Pending(_) = &heal_reg_status {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut sigs_buf = Vec::new();
        if ciborium::into_writer(
            &ciborium::Value::Array(accumulated_sigs.to_vec()),
            &mut sigs_buf,
        ).is_ok() {
            wallet.add_pending_registration(
                axiom_sdk_core::wallet::PendingRegistration {
                    txid: response_receipt.txid.to_vec(),
                    old_state_id: consumed.clone(),
                    new_state_id: produced_state_id.clone(),
                    witness_sigs_cbor: sigs_buf,
                    // KI#185 — the retry must ship the SAME receipt the k sigs signed.
                    receipt_cbor: { let mut b = Vec::new();
                        ciborium::into_writer(&response_receipt, &mut b).ok().map(|_| b) },
                    // KI#185 follow-on — the heal register declares amount 0.
                    tx_amount: Some(0),
                    is_genesis_claim: false,
                    created_at: now,
                    attempts: 1,
                    last_attempt_at: now,
                    preimage: heal_leg.clone(), // ForkSettlement wave 2a
                    declared: wallet.declared_anchor(), // KI#232 — the state this register declares
                },
            );
            let _ = wallet.save();
        }
    }

    // (The CLARA register ran ABOVE, before the SMT register — §12.4.6.)

    // Persist any state Nabla calls added (e.g. clara_attestation,
    // nabla_confirmation on the new fact link). Best-effort.
    let _ = wallet.save();

    // YPX-020: record the actual kind so Activity shows HAL re-anchor
    // distinctly, not "Heal" (do_clara_heal is shared). §2: completion is a
    // redeem, recorded by the redeem path — not here.
    let (hist_txid, hist_type, hist_ref) = if is_hal_reanchor {
        ("hal-reanchor", TxType::HalReanchor, "HAL re-anchor")
    } else {
        ("heal", TxType::Heal, "CLARA TX_HEAL")
    };
    let _ = wallet.append_history(TxRecord {
        txid: hist_txid.to_string(),
        tx_type: hist_type,
        amount: heal_amount,
        counterparty: sender_addr,
        timestamp: epoch,
        reference: Some(hist_ref.to_string()),
        // Heal/HAL is a self-send recovery; no receiver-side fees.
        fee_breakdown: Vec::new(),
    });

    // KI#45: surface a failed CLARA leg. The wallet is committed,
    // registered, and saved — but a heal whose CLARA registration failed
    // is NOT a completed heal.
    clara_result?;

    Ok(true)
}

// `build_heal_cheque_from_sigs` was DELETED here (KI#45, 2026-07-29). It
// decoded `accumulated_sigs` — which are ALWAYS `WitnessSig`s — as
// `ValidatorCheque`s, so every decode failed and every bundle was empty:
// zero CLARA registrations reached any node from 2026-05-13 to 2026-07-29.
// The real cheques are validator-DELIVERED to the healing wallet's maildir;
// `find_heal_cheque_bundle` above sources them from the cheque store. Do
// not rebuild a witness-response-sourced bundle builder: the cheques are
// not in the responses, and synthesizing them client-side is the CLAUDE.md
// §12 pattern (broken five times pre-mainnet).

fn register_clara<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    heal_cheque: &axiom_core_logic::types::ChequeBundle,
    heal_transaction: &axiom_core_logic::types::Transaction,
    healed_balance: u64,
    declared_emission_claimed_epoch: u64, // §4.2a — carried, never cleared by a heal
    declared_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
    declared_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
    garbage_snapshot: &[Vec<u8>],
    // KI#202: the recorder that last answered `adjudicating` — asked first on the
    // retry, because it is the one holding the barrier and its verdict.
    clara_recorder: &mut Option<String>,
) -> SdkResult<()> {
    // Wallet pk must be exactly 32 bytes — Ed25519 invariant. Would only
    // fail on a corrupted wallet; surfaced, not skipped (KI#45).
    let wallet_pk: [u8; 32] = match wallet.public_key().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                "CLARA: wallet.public_key() is not 32 bytes — corrupted wallet".to_string(),
            ));
        }
    };

    // Same shape constraint on each declared-garbage entry. Anything
    // else is malformed wallet state; drop it rather than fail the
    // whole register.
    let declared_garbage: Vec<[u8; 32]> = garbage_snapshot.iter()
        .filter_map(|g| <[u8; 32]>::try_from(g.as_slice()).ok())
        .collect();

    // UMP Phase 2b: construct the typed `WireMessage::RegisterClaraRequest`
    // directly — no layer-local mirror struct. The real
    // `RegisterClaraRequest` takes `heal_cheque` / `heal_transaction`
    // by value, so we clone the borrowed inputs.
    let request = axiom_core_logic::nabla_wire::WireMessage::RegisterClaraRequest(
        axiom_core_logic::wire_client::RegisterClaraRequest {
            wallet_pk,
            declared_garbage,
            heal_cheque: heal_cheque.clone(),
            heal_transaction: heal_transaction.clone(),
            healed_balance,
            declared_emission_claimed_epoch,
            declared_stake_floor_until, // §6b.13
            declared_wallet_format, // §6b.13
        },
    );

    let mut req_bytes = Vec::new();
    if let Err(e) = ciborium::into_writer(&request, &mut req_bytes) {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!("CLARA: RegisterClaraRequest CBOR encode failed: {}", e),
        ));
    }

    // Fan-out to 3 random Nabla nodes via the unified picker. Per the
    // user's stated rule: every register should push to 3, lose 1-2
    // is OK. We take the FIRST OK attestation and store it (multiple
    // attestations are equivalent — gossip will reconcile them).
    // ── KI#202 (FIXED 2026-09-19, the owner: "Fix sdk") ─────────────────────────────
    // ⚠ RULE 0 §4 MARKER — the misreading, recorded at the site.
    // WRONG reading (mine, 2026-09-18): "the §12.4.4 barrier is slow — it needs
    //   >=3 retries, so the retry loop burns Nabla's 3-per-hour CLARA budget."
    //   Invented to fit two data points; never measured.
    // CORRECT reading (recorder logs, three runs): the barrier acquits in 2-4 s on
    //   BOTH recorders. This call was the spender: it used `fan_out_nabla(.., 3,
    //   ..)`, which runs the op on all three shuffled picks with NO early exit (it
    //   kept going after an Ok — measured `clara_registered=2` from ONE call); a
    //   bloom node answers REDIRECT before any limiter, and the redirect lists
    //   mostly name the same recorder first. ONE register_clara call was up to
    //   THREE RegisterClara requests against `clara.rs`'s 3 ATTEMPTS / hour /
    //   wallet / node, so no budget was left to collect the verdict and the
    //   ACQUITTED heal was refused `rate_limited` for an hour.
    // THE RULE NOW (`clara_walk`): a CLARA register is NOT a "push to 3" write —
    //   exactly one recorder's attestation is kept — so ONE budget-charging request
    //   per call; `adjudicating` pins THAT recorder (it holds the barrier and the
    //   verdict) and the retry re-asks it FIRST; a node is marked dead only on a
    //   TRANSPORT failure, never for a protocol answer (the old path wrote off a
    //   node for correctly answering "adjudicating", because that error is
    //   `retryable` and fan_out_nabla keys dead-marking off the recovery hint).
    // RULE 5: this only stops the SDK WASTING Nabla's budget. The cap is Nabla's
    //   and stays authoritative; a patched SDK gains nothing by ignoring this.
    let picker = &crate::runtime::runtime().nabla_picker;
    let candidates = picker.pick_n(picker.alive_snapshot().len().max(3));
    let walk = clara_walk(&candidates, clara_recorder, |addr: &str| -> ClaraAnswer {
        let resp_bytes = match nabla.send_recv(addr, &req_bytes) {
            Ok(b) => b,
            Err(e) => return ClaraAnswer::Transport(e),
        };
        let env: ciborium::Value = match ciborium::from_reader(resp_bytes.as_slice()) {
            Ok(v) => v,
            Err(e) => return ClaraAnswer::Transport(SdkError::retryable(
                ErrorCode::InternalError,
                format!("RegisterClaraResponse CBOR decode: {}", e),
            )),
        };
        let body = match env.as_map().and_then(|m| m.iter().find(|(k, _)| {
            k.as_text() == Some("RegisterClaraResponse")
        })).map(|(_, v)| v.clone()) {
            Some(b) => b,
            None => return ClaraAnswer::Transport(SdkError::retryable(
                ErrorCode::InternalError,
                "Nabla returned non-RegisterClaraResponse envelope".to_string(),
            )),
        };
        let field = |k: &str| -> Option<String> {
            body.as_map()?.iter().find(|(kk, _)| kk.as_text() == Some(k))
                .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
        };
        let status = field("status").unwrap_or_default();
        let reason = field("error_reason").unwrap_or_default();
        match status.as_str() {
            "REGISTERED" => match stored_clara_attestation_from_registered(&body) {
                Ok(att_bytes) => ClaraAnswer::Registered(att_bytes),
                // A REGISTERED answer without a decodable attestation is a
                // verdict, not a transport fault: the recorder has already
                // inserted the heal txid (§2.4 step 16), so asking another
                // recorder would hit the idempotency refusal. Terminal.
                Err(detail) => ClaraAnswer::Refused { status, detail },
            },
            // Not a recording node (KI#43b) or a reader-only node: it names the
            // recorders it knows. Charged nothing — the limiter is on recorders.
            "REDIRECT" => ClaraAnswer::Redirect(
                reason.strip_prefix("not_recording_node:")
                    .map(|list| list.split(',').map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()).collect())
                    .unwrap_or_default(),
            ),
            _ => {
                let detail = if reason.is_empty() {
                    field("error_code").unwrap_or_default()
                } else { reason };
                match detail.as_str() {
                    "consumed_check_adjudicating" => ClaraAnswer::Adjudicating,
                    "rate_limited" => ClaraAnswer::RateLimited,
                    _ => ClaraAnswer::Refused { status, detail },
                }
            }
        }
    });
    for a in &walk.alive { picker.mark_alive(a); }
    for a in &walk.dead { picker.mark_dead(a); }
    picker.maybe_persist();
    match walk.result {
        Ok(att_bytes) => {
            wallet.set_clara_attestation(Some(att_bytes));
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// KI#256 — the bytes a REGISTERED CLARA answer leaves in the wallet: the typed
/// `RegisterClaraResponse.attestation` through the ONE writer
/// (`send::encode_stored_clara_attestation`), so the ONE reader
/// (`send::decode_stored_clara_attestation`) decodes it into the witness
/// request. ~~`ciborium::into_writer(&body)`~~ — storing the whole response body
/// is the KI#256 defect: the reader got `None` on every stored attestation.
pub(crate) fn stored_clara_attestation_from_registered(
    body: &ciborium::Value,
) -> Result<Vec<u8>, String> {
    let resp: axiom_core_logic::wire_client::RegisterClaraResponse = body
        .deserialized()
        .map_err(|e| format!("RegisterClaraResponse typed decode: {e}"))?;
    let att = resp
        .attestation
        .ok_or_else(|| "REGISTERED without an attestation".to_string())?;
    Ok(crate::send::encode_stored_clara_attestation(&att))
}

/// One Nabla node's answer to a RegisterClara request, reduced to what the walk
/// decides on. Built by `register_clara`'s transport closure; scripted in tests.
pub(crate) enum ClaraAnswer {
    /// The node never answered at the protocol level (connect/IO/decode). The ONLY
    /// answer that says anything about node health.
    Transport(SdkError),
    /// Not a recorder — here are the recorders it knows (may be empty). Free.
    Redirect(Vec<String>),
    Registered(Vec<u8>),
    /// `consumed_check_adjudicating` — this recorder opened (or holds) the §12.4.4
    /// barrier. Charged one attempt. Ask THIS node again.
    Adjudicating,
    /// The recorder's per-wallet budget is spent. Not charged. Try another recorder.
    RateLimited,
    /// Any other refusal — a verdict (consumed hit, malformed, …). Terminal.
    Refused { status: String, detail: String },
}

pub(crate) struct ClaraWalk {
    pub result: SdkResult<Vec<u8>>,
    /// Nodes that answered at the protocol level / failed at the transport level.
    pub alive: Vec<String>,
    pub dead: Vec<String>,
}

/// KI#202 — decide which nodes to ask, in what order, and WHEN TO STOP.
///
/// `pinned` is the recorder that last answered `Adjudicating`; it is asked first
/// and updated here. At most ONE budget-charging answer (Registered / Adjudicating
/// / Refused) is drawn per call: Nabla allows 3 CLARA attempts per hour per wallet
/// per node, and a call that spends three of them cannot collect its own verdict.
/// Pure: every IO is the `ask` closure, so the request count is testable.
pub(crate) fn clara_walk<F>(
    candidates: &[String],
    pinned: &mut Option<String>,
    mut ask: F,
) -> ClaraWalk
where
    F: FnMut(&str) -> ClaraAnswer,
{
    let mut alive: Vec<String> = Vec::new();
    let mut dead: Vec<String> = Vec::new();
    let mut tried: Vec<String> = Vec::new();
    let mut rate_limited_at: Vec<String> = Vec::new();
    let mut last_transport: Option<SdkError> = None;

    // The pinned recorder leads; the picker's order follows, minus duplicates.
    let mut queue: std::collections::VecDeque<String> = pinned.iter().cloned().collect();
    for c in candidates {
        if !queue.contains(c) { queue.push_back(c.clone()); }
    }

    while let Some(addr) = queue.pop_front() {
        if tried.contains(&addr) { continue; }
        tried.push(addr.clone());
        match ask(&addr) {
            ClaraAnswer::Transport(e) => {
                dead.push(addr);
                last_transport = Some(e);
            }
            ClaraAnswer::Redirect(recorders) => {
                alive.push(addr);
                // Follow to the recorders it named, AHEAD of the remaining picks:
                // they are the only nodes that can answer this at all.
                for r in recorders.into_iter().rev() {
                    if !tried.contains(&r) && !queue.contains(&r) { queue.push_front(r); }
                }
            }
            ClaraAnswer::Registered(att) => {
                alive.push(addr);
                *pinned = None;
                return ClaraWalk { result: Ok(att), alive, dead };
            }
            ClaraAnswer::Adjudicating => {
                alive.push(addr.clone());
                *pinned = Some(addr);
                return ClaraWalk {
                    result: Err(SdkError::retryable(
                        ErrorCode::HealAdjudicationPending,
                        "RegisterClara status=ERROR reason=consumed_check_adjudicating".to_string(),
                    )),
                    alive, dead,
                };
            }
            ClaraAnswer::RateLimited => {
                alive.push(addr.clone());
                // This recorder is out of budget for the hour; pinning it would
                // only repeat the refusal. Another recorder may still have room.
                if pinned.as_deref() == Some(addr.as_str()) { *pinned = None; }
                rate_limited_at.push(addr);
            }
            ClaraAnswer::Refused { status, detail } => {
                alive.push(addr);
                let code = match detail.as_str() {
                    "consumed_already_txid_registered"
                    | "consumed_already_garbage" => ErrorCode::HealConsumedCheckHit,
                    _ => ErrorCode::InternalError,
                };
                return ClaraWalk {
                    result: Err(SdkError::fatal(
                        code, format!("RegisterClara status={} reason={}", status, detail),
                    )),
                    alive, dead,
                };
            }
        }
    }

    let result = if !rate_limited_at.is_empty() {
        Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!("RegisterClara status=ERROR reason=rate_limited (every recorder reached \
                     is out of CLARA budget for this wallet: {})", rate_limited_at.join(",")),
        ))
    } else if let Some(e) = last_transport {
        Err(e)
    } else {
        Err(SdkError::retryable(
            ErrorCode::HealFailed,
            "CLARA: no Nabla node reachable (picker returned zero addresses, or no \
             recorder was named by any redirect)".to_string(),
        ))
    };
    ClaraWalk { result, alive, dead }
}

// ── Helpers ────────────────────────────────────────────────────

/// Count FACT-chain links missing a `nabla_confirmation` (i.e. scars).
///
/// Public so wallet clients can decide when to invoke [`heal`] — scars
/// accumulate over time when Nabla register fails (network blips, register
/// rejections under sustained load); they don't auto-clear. Recommended
/// client policy: invoke `wallet.heal()` whenever this exceeds a small
/// threshold (e.g. 4) — each `heal()` call burns one scar via Step 2.
///
/// The SDK does NOT auto-trigger heal on scar accumulation — that's a
/// client-policy decision per CLAUDE.md (wallet state mutation only on
/// validator-witnessed authority, never SDK-initiated).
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
pub fn count_scars<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> u32 {
    match typed_fact_chain(wallet) {
        Some(fc) => fc.links.iter().filter(|link| link_is_scarred(link)).count() as u32,
        // No chain (a fresh wallet) genuinely has no scars. An UNPARSEABLE
        // chain also lands here and is NOT clean — `typed_fact_chain` shouts
        // about it, because this signature cannot express "unknown".
        None => 0,
    }
}

#[cfg(test)]
mod ki183_burn_target_tests {
    use super::*;
    use axiom_core_logic::types::{BurnProof, FactLink, NablaConfirmation};

    fn link(tx: u8, state: u8) -> FactLink {
        FactLink {
            tx_id: [tx; 32], previous_state_id: [0u8; 32], new_state_id: [state; 32],
            amount: 500, required_k: 3, tick: 0, witnesses: Vec::new(),
            nabla_confirmation: None, burn_proof: None, burn_target_tx_id: None,
            sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: Vec::new(), inherited_scar_resolutions: Vec::new(),
            receiver_witness: None,
        }
    }

    /// A self-send writes two links under ONE txid. The scar list must say WHICH
    /// link it offers, so the caller can tell whether the burn resolved that one.
    #[test]
    fn a_scar_carries_the_link_identity_not_just_its_txid() {
        let mut sent = link(0xA5, 0x11);
        sent.nabla_confirmation = Some(NablaConfirmation::default()); // registered
        let redeemed = link(0xA5, 0x22);                              // the scar
        let scars = scars_from_links(&[sent, redeemed]);
        assert_eq!(scars.len(), 1, "only the unregistered link is burnable");
        assert_eq!(scars[0].tx_id, vec![0xA5u8; 32]);
        assert_eq!(scars[0].new_state_id, vec![0x22u8; 32], "the scar names the LINK, not only the tx");
    }

    /// KI#183 — a proof that landed on the confirmed twin resolves nothing for
    /// this scar, and the client must say so instead of counting a burn.
    #[test]
    fn a_proof_on_the_sibling_link_does_not_count_as_resolving_this_scar() {
        let mut sent = link(0xA5, 0x11);
        sent.nabla_confirmation = Some(NablaConfirmation::default());
        let redeemed = link(0xA5, 0x22);
        let scar = scars_from_links(&[sent.clone(), redeemed.clone()]).remove(0);

        // The burn's proof lands on the SEND link (the pre-KI#183 Core behaviour).
        let mut sent_burned = sent.clone();
        sent_burned.burn_proof = Some(BurnProof { burn_tx_id: [9u8; 32], validator_sigs: Vec::new() });
        assert!(!intended_link_resolved(&[sent_burned, redeemed.clone()], &scar),
            "the scar is still scarred — the burn resolved the wrong link");

        // The proof lands on the scarred redeem link (post-KI#183).
        let mut redeemed_burned = redeemed.clone();
        redeemed_burned.burn_proof = Some(BurnProof { burn_tx_id: [9u8; 32], validator_sigs: Vec::new() });
        assert!(intended_link_resolved(&[sent, redeemed_burned], &scar));
    }
}

#[cfg(test)]
mod scar_detection_tests {
    // The scar RULE is Core's (`axiom_core_logic::fact::link_is_resolved`) and
    // is tested there, beside its definition — see `unregistered_link_is_a_scar`,
    // `registered_link_with_unresolved_inherited_taint_is_STILL_a_scar` and
    // `a_burn_resolves_inherited_taint_too` in core/logic/src/fact.rs.
    //
    // The CBOR-walking tests that used to live here were deleted with the
    // CBOR-walking predicate they covered (KI#62). Re-adding local rule tests
    // would re-create the second definition this consolidation removed: a copy
    // of the rule in test form drifts exactly like a copy in production form,
    // and passes while production is wrong — which is what happened.
    //
    // What is still worth pinning HERE is the SDK-specific plumbing: that the
    // typed chain is what gets walked, and that an unparseable chain is loud
    // rather than silently "clean".
    use super::*;

    #[test]
    fn scar_predicate_is_core_owned_not_redefined_here() {
        // Compile-time proof that the local helper is a pass-through: it takes
        // Core's type and defers to Core's function. If someone reintroduces a
        // local derivation, this stops type-checking against FactLink.
        let mut link = axiom_core_logic::types::FactLink {
            tx_id: [1u8; 32],
            previous_state_id: [0u8; 32],
            new_state_id: [2u8; 32],
            amount: 10,
            required_k: 3,
            tick: 0,
            witnesses: Vec::new(),
            nabla_confirmation: None,
            burn_proof: None,
            burn_target_tx_id: None,
            sender_anchor: None,
            is_dev_class: false,
            recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: Vec::new(),
            inherited_scar_resolutions: Vec::new(),
            receiver_witness: None,
        };
        assert_eq!(link_is_scarred(&link),
                   axiom_core_logic::fact::link_is_scarred(&link));

        link.nabla_confirmation = Some(Default::default());
        link.inherited_scar_txids = vec![[0xAB; 32]];
        assert!(link_is_scarred(&link),
            "registered-but-inherited-tainted is a scar, and this crate must \
             agree with Core about it (KI#62)");
        assert_eq!(link_is_scarred(&link),
                   axiom_core_logic::fact::link_is_scarred(&link));
    }
}

fn extract_witness_sig(response: &ciborium::Value) -> Option<&ciborium::Value> {
    let map = response.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some("witness_signature"))
        .map(|(_, v)| v)
}

/// Scar-burn TX shape validation (KI#241 F-2b, 2026-10-01).
///
/// `do_burn_scar` builds the YPX-001 §1.5.4 burn (`receiver = BURN_ADDRESS`,
/// `kind = Normal`, `burn_target_tx_id = Some(link)`) and falls back to the
/// self-send heal burn ONLY when validators refuse the primary as too deep.
/// ⚠ Corrected 2026-10-01: this module pinned the self-send as THE shape and
/// called the `BURN_ADDRESS` burn a "pre-fix" regression — that made every
/// real burn invisible to Nabla's provenance exit (Fable F-2b, RULE 3 ghost).
/// These tests pin the contract between `build_burn_tx` and Core's signature
/// verification for BOTH shapes, and what Nabla's M4 predicate sees.
#[cfg(test)]
mod scar_burn_tx_tests {
    use super::{build_signed_burn_tx, ScarBurnShape};
    use axiom_core_logic::types::{Transaction, TxKind, BURN_ADDRESS};
    use axiom_core_logic::validation::{
        compute_signing_message_public, verify_client_signature_public,
    };
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

    const SENDER: &str = "alice@test.com/abcdef0042";

    /// The tx `do_burn_scar` produces in `shape`, signed exactly as it signs
    /// (KI#55: Core's `compute_signing_message_public` over the typed tx → Ed25519).
    fn signed_burn(shape: ScarBurnShape, target: [u8; 32], amount: u64) -> Transaction {
        let sk = SigningKey::from_bytes(&[0xAB; 32]);
        let vk: VerifyingKey = (&sk).into();
        build_signed_burn_tx(&[0x11; 32], &vk.to_bytes(), 7, SENDER, amount, 1_234_567_890, 1_700_000_000,
            &target, shape, |m| Ok(sk.sign(m).to_bytes().to_vec())).unwrap()
    }

    /// Both burn shapes, signed the way `do_burn_scar` signs, verify under Core —
    /// and the HEAL bind is present exactly on the self-send fallback (the kind
    /// the tx carries), never on the BURN_ADDRESS burn. Drift = Lambda silently
    /// rejects every burn.
    /// MUTATION (run 2026-10-02): `build_signed_burn_tx` signs Core's message
    /// of a copy with `kind = Normal` ⇒ red (the self-send's HEAL bind is lost).
    #[test]
    fn burn_signed_over_cores_message_verifies_for_both_burn_shapes() {
        for shape in [ScarBurnShape::BurnAddress, ScarBurnShape::SelfSendHeal] {
            let tx = signed_burn(shape, [0x42; 32], 1);
            verify_client_signature_public(&tx)
                .unwrap_or_else(|e| panic!("{shape:?}: the burn must verify under Core: {e:?}"));
            let msg = compute_signing_message_public(&tx);
            assert_eq!(msg.ends_with(b"AXIOM_HEAL_BIND\x01"), matches!(shape, ScarBurnShape::SelfSendHeal),
                "{shape:?}: HEAL bind iff the self-send fallback");
        }
    }

    /// KI#241 F-2b (Fable test 6) — the PRIMARY scar burn is the YPX-001
    /// §1.5.4 shape: receiver `BURN_ADDRESS`, kind `Normal`, target = the
    /// link, amount = the link's amount; Core authorises its target and treats
    /// it as a burn; and the leg Nabla records (`LegPreimage::send_of`, whose
    /// k-bound `receiver_wallet_id` is all `provenance.rs` M4 can see) names
    /// `BURN_ADDRESS` — the exit can fire.
    /// MUTATION (run 2026-10-01): make `build_burn_tx` emit the self-send for
    /// `BurnAddress` ⇒ the Nabla-recognition assertion is RED.
    #[test]
    fn primary_scar_burn_is_the_burn_address_shape_nabla_recognises() {
        let link = [0x42u8; 32];
        let tx = signed_burn(ScarBurnShape::BurnAddress, link, 777);
        assert_eq!(tx.receiver_wallet_id, BURN_ADDRESS);
        assert_eq!(tx.kind, TxKind::Normal);
        assert_eq!(tx.burn_target_tx_id, Some(link));
        assert_eq!(tx.amount, 777);
        assert!(axiom_core_logic::fact::burn_target_is_authorized(&tx), "Core authorises the target");
        let leg = axiom_core_logic::nabla_wire::LegPreimage::send_of(&tx).unwrap();
        assert_eq!(leg.send_preimage().unwrap().receiver_wallet_id, BURN_ADDRESS,
            "the k-bound leg Nabla records must name BURN_ADDRESS (provenance M4)");
        assert_eq!(leg.send_preimage().unwrap().amount, 777, "…for the link's exact amount");
    }

    /// The depth FALLBACK keeps the heal-burn shape Core exempts on its own
    /// (`is_heal && sender == receiver`) — and is NOT what Nabla recognises.
    #[test]
    fn fallback_scar_burn_is_the_self_send_heal_shape() {
        let tx = signed_burn(ScarBurnShape::SelfSendHeal, [0x42u8; 32], 5);
        assert!(tx.is_heal());
        assert_eq!(tx.sender_wallet_id, tx.receiver_wallet_id);
        assert!(axiom_core_logic::fact::burn_target_is_authorized(&tx));
        assert_ne!(tx.receiver_wallet_id, BURN_ADDRESS, "the fallback is invisible to Nabla's exit (stated residual)");
    }
}

#[cfg(test)]
mod recall_overlap_tests {
    use super::order_witness_validators;
    use std::collections::HashSet;

    fn vid(b: u8) -> [u8; 32] { [b; 32] }

    // RECALL must contact the PRIOR WITNESSES first and drop NONE of them.
    // Pre-fix, recall reused the heal routing that EXCLUDES prior witnesses as
    // "stale" — this asserts the opposite and fails against that code.
    #[test]
    fn recall_orders_prior_witnesses_first_heal_excludes_them() {
        // alpha..epsilon = 1..5; the completed send was witnessed by gamma(3) + delta(4).
        let validators: Vec<([u8; 32], String, u32)> =
            (1u8..=5).map(|b| (vid(b), format!("v{b}@x"), 0u32)).collect();
        let prev_witnesses: HashSet<[u8; 32]> = [vid(3), vid(4)].into_iter().collect();
        let no_committers: HashSet<[u8; 32]> = HashSet::new(); // healthy recall wallet

        // RECALL: prior witnesses first, nothing dropped.
        let (order, cc, _fc) =
            order_witness_validators(&validators, &no_committers, &prev_witnesses, true);
        let ids: Vec<u8> = order.iter().map(|&i| validators[i].0[0]).collect();
        assert_eq!(&ids[..2], &[3, 4], "recall must contact the prior witnesses FIRST");
        assert_eq!(ids.len(), 5, "recall must not drop any validator");
        assert_eq!(cc, 2, "both prior witnesses counted as the overlap set");

        // HEAL (unchanged): stale prior witnesses excluded, only fresh {1,2,5}.
        let (order_h, cc_h, _) =
            order_witness_validators(&validators, &no_committers, &prev_witnesses, false);
        let ids_h: HashSet<u8> = order_h.iter().map(|&i| validators[i].0[0]).collect();
        assert!(!ids_h.contains(&3) && !ids_h.contains(&4), "heal excludes stale prior witnesses");
        assert_eq!(ids_h.len(), 3, "heal keeps only the 3 fresh validators");
        assert_eq!(cc_h, 0, "healthy wallet has no poisoned committers");
    }
}

#[cfg(test)]
mod clara_bundle_sourcing_tests {
    use super::heal_bundle_from_stored_bytes;
    use axiom_core_logic::types::ValidatorCheque;
    use ciborium::Value;

    fn make_cheque(seed: u8, txid: [u8; 32]) -> ValidatorCheque {
        ValidatorCheque {
            fact_certificates: Vec::new(),
            recall_target_tx_id: None,
            txid,
            validator_id: { let mut id = [0u8; 32]; id[0] = seed; id },
            validator_pk: vec![seed; 32],
            signature: vec![seed; 64],
            execution_proof: vec![],
            vbc_bundle: None,
            carrier_type: "test".into(),
            carrier_address: "test@axiom".into(),
            sender_wallet_id: "w@axiom/0001".into(),
            receiver_wallet_id: "w@axiom/0001".into(), // self-send (heal)
            amount: 100,
            rate_bps: 10,
            reference: "heal".into(),
            epoch: 1,
            created_at: 0,
            state_hash: [0x51; 32],
            produced_state_id: [0x52; 32],
            sender_fact_chain: None,
            zkp_nonce: None,
            proof_type: 1,
            dmap_input_hash: [0; 32],
            dmap_output_hash: [0; 32],
            oracle_claim: None,
            nabla_hint: None,
            sender_wallet_pk: None,
        }
    }

    fn to_value<T: serde::Serialize>(t: &T) -> Value {
        let mut buf = Vec::new();
        ciborium::into_writer(t, &mut buf).unwrap();
        ciborium::from_reader(buf.as_slice()).unwrap()
    }

    /// The stored bundle format `recv()` writes: top-level txid (hex) +
    /// amount + `cheques: [{cheque: ValidatorCheque}]` payload array.
    fn stored_bundle_bytes(txid: [u8; 32], cheques: Vec<Value>) -> Vec<u8> {
        let map = Value::Map(vec![
            // The STORED bundle's top-level txid is genuinely hex TEXT on disk —
            // `axiom_sdk_core::recv::assemble_redeem_bundle` reads it with
            // `get("txid")?.as_text()?` + hex::decode. No typed Vec<u8> field is
            // involved (local disk format, never a wire struct), so Rule 4's
            // Bytes-mismatch class does not apply; encoding it as Value::Bytes
            // would make this fixture disagree with the real producer/reader.
            (Value::Text("txid".into()), Value::Text(hex::encode(txid))), // drift-check-ok: stored-format hex, not a wire Vec<u8>

            (Value::Text("amount".into()), Value::Integer(100.into())),
            (Value::Text("cheques".into()), Value::Array(cheques)),
        ]);
        let mut buf = Vec::new();
        ciborium::into_writer(&map, &mut buf).unwrap();
        buf
    }

    /// KI#45 fix shape: the k=3 validator-DELIVERED cheques in the wallet's
    /// cheque store, keyed by the heal txid, yield a typed ChequeBundle.
    #[test]
    fn stored_heal_bundle_yields_typed_k3_cheque_bundle() {
        let txid = [0xAB; 32];
        let payloads = (1..=3u8).map(|s| Value::Map(vec![
            (Value::Text("cheque".into()), to_value(&make_cheque(s, txid))),
        ])).collect();
        let bytes = stored_bundle_bytes(txid, payloads);

        let bundle = heal_bundle_from_stored_bytes(&bytes, &txid)
            .expect("delivered heal cheques must assemble into a typed bundle");
        assert_eq!(bundle.cheques.len(), 3, "k=3 cheques survive typed assembly");
        assert!(bundle.cheques.iter().all(|c| c.txid == txid));
        assert_eq!(
            bundle.cheques[0].sender_wallet_id, bundle.cheques[0].receiver_wallet_id,
            "heal cheque is a self-send",
        );
    }

    /// The store may hold OTHER pending cheques (real inbound payments) —
    /// only the bundle whose txid is the heal's may be used for CLARA.
    #[test]
    fn stored_bundle_with_other_txid_is_not_the_heal_bundle() {
        let heal_txid = [0xAB; 32];
        let other_txid = [0xCD; 32];
        let payloads = vec![Value::Map(vec![
            (Value::Text("cheque".into()), to_value(&make_cheque(1, other_txid))),
        ])];
        let bytes = stored_bundle_bytes(other_txid, payloads);
        assert!(
            heal_bundle_from_stored_bytes(&bytes, &heal_txid).is_none(),
            "a bundle keyed by a different txid must never source the CLARA register",
        );
    }

    /// KI#45 regression: WitnessSig-shaped payloads (what the deleted
    /// `build_heal_cheque_from_sigs` consumed) must NEVER produce a bundle.
    /// The pre-fix path silently produced an EMPTY bundle from exactly this
    /// input and shipped it (CLARA rejected at k<3, `let _ =` discarded the
    /// rejection). The fixed sourcing refuses to produce a bundle at all.
    #[test]
    fn witness_sig_shaped_payloads_produce_no_bundle() {
        let txid = [0xAB; 32];
        // A witness-response-ish map: has witness_signature, no `cheque` key.
        let payloads = vec![Value::Map(vec![
            (Value::Text("witness_signature".into()), Value::Bytes(vec![0xAA; 64])),
            (Value::Text("produced_state_id".into()), Value::Bytes(vec![0x52; 32])),
        ])];
        let bytes = stored_bundle_bytes(txid, payloads);
        assert!(
            heal_bundle_from_stored_bytes(&bytes, &txid).is_none(),
            "WitnessSig-shaped input must yield NO bundle — never an empty one",
        );
    }
}

#[cfg(test)]
mod heal_extraction_tests {
    use super::*;
    use ciborium::Value;
    use std::collections::HashMap;

    /// Regression: do_clara_heal used to call a stub
    /// `extract_produced_state_id(&accumulated_sigs)` that always
    /// returned None, so every CLARA heal silently failed even after
    /// 3/3 witnesses signed. The fix is to mirror do_burn_scar's
    /// extraction — collect the *full* responses (not just sigs)
    /// and pull `produced_state_id` from `responses.first()`.
    /// This test asserts the extraction wire format is correct so a
    /// future refactor can't break it again silently.
    #[test]
    fn extract_produced_state_id_from_validator_response_cbor_bytes() {
        // Validator wire format: produced_state_id is CBOR Bytes (32).
        let psid: Vec<u8> = (0..32).collect();
        let response = Value::Map(vec![
            (Value::Text("witness_signature".into()), Value::Bytes(vec![0xAA; 64])),
            (Value::Text("produced_state_id".into()), Value::Bytes(psid.clone())),
        ]);

        // Mirror do_clara_heal's extraction (post-fix shape).
        let mut resp_map: HashMap<String, Value> = HashMap::new();
        if let Value::Map(pairs) = &response {
            for (k, v) in pairs {
                if let Some(s) = k.as_text() { resp_map.insert(s.to_string(), v.clone()); }
            }
        }
        let responses = [resp_map];

        let extracted = responses.first()
            .and_then(|r| r.get("produced_state_id"))
            .and_then(cbor_to_bytes_local)
            .unwrap_or_default();

        assert_eq!(extracted, psid, "produced_state_id round-trip via response map must yield original 32 bytes");
    }

    /// Some validators historically encoded byte fields as CBOR
    /// arrays of small integers rather than CBOR Bytes. The
    /// extraction must accept both shapes (cbor_to_bytes_local
    /// already handles it; this pins the contract).
    #[test]
    fn extract_produced_state_id_accepts_integer_array_encoding() {
        let psid_arr: Vec<Value> = (0u8..32).map(|b| Value::Integer(b.into())).collect();
        let response = Value::Map(vec![
            (Value::Text("produced_state_id".into()), Value::Array(psid_arr)),
        ]);
        let mut resp_map: HashMap<String, Value> = HashMap::new();
        if let Value::Map(pairs) = &response {
            for (k, v) in pairs {
                if let Some(s) = k.as_text() { resp_map.insert(s.to_string(), v.clone()); }
            }
        }
        let extracted = [resp_map].first()
            .and_then(|r| r.get("produced_state_id"))
            .and_then(cbor_to_bytes_local)
            .unwrap_or_default();
        assert_eq!(extracted.len(), 32);
        assert_eq!(extracted, (0u8..32).collect::<Vec<u8>>());
    }

    /// If the response is missing produced_state_id (validator bug
    /// or pre-fix wire format), extraction must yield empty so the
    /// caller's `if produced_state_id.is_empty() { return Ok(false); }`
    /// guard fires — heal aborts cleanly rather than corrupting state
    /// with a zero-bytes state_id.
    #[test]
    fn extract_produced_state_id_missing_field_yields_empty() {
        let response = Value::Map(vec![
            (Value::Text("witness_signature".into()), Value::Bytes(vec![0xAA; 64])),
        ]);
        let mut resp_map: HashMap<String, Value> = HashMap::new();
        if let Value::Map(pairs) = &response {
            for (k, v) in pairs {
                if let Some(s) = k.as_text() { resp_map.insert(s.to_string(), v.clone()); }
            }
        }
        let extracted = [resp_map].first()
            .and_then(|r| r.get("produced_state_id"))
            .and_then(cbor_to_bytes_local)
            .unwrap_or_default();
        assert!(extracted.is_empty(), "missing produced_state_id must yield empty, not zeros");
    }
}

#[cfg(test)]
mod ki202_clara_walk_tests {
    //! KI#202 — one RegisterClara per attempt. Nabla charges every attempt that
    //! reaches a recorder against 3 / hour / wallet / node, so the property under
    //! test is a COUNT: how many budget-charging requests does one call make, and
    //! to whom. `ask` is scripted; every call is recorded.
    use super::*;
    use std::cell::RefCell;

    const BLOOM: [&str; 3] = ["bloom1:1", "bloom2:1", "bloom3:1"];
    const REC_A: &str = "recA:1";
    const REC_B: &str = "recB:1";

    fn addrs(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }
    fn is_recorder(a: &str) -> bool { a == REC_A || a == REC_B }
    fn redirect() -> ClaraAnswer { ClaraAnswer::Redirect(addrs(&[REC_A, REC_B])) }

    /// THE DEFECT: three bloom picks, each redirecting to the same recorders. The
    /// old fan-out drew THREE charged answers from recA in one call. One is the rule.
    #[test]
    fn one_call_draws_exactly_one_charged_answer_and_pins_that_recorder() {
        let log = RefCell::new(Vec::<String>::new());
        let mut pinned = None;
        let w = clara_walk(&addrs(&BLOOM), &mut pinned, |a| {
            log.borrow_mut().push(a.to_string());
            if is_recorder(a) { ClaraAnswer::Adjudicating } else { redirect() }
        });
        let charged: Vec<String> = log.borrow().iter().filter(|a| is_recorder(a)).cloned().collect();
        assert_eq!(charged, vec![REC_A.to_string()],
            "exactly ONE recorder request per call; got {:?}", log.borrow());
        assert_eq!(pinned.as_deref(), Some(REC_A), "the recorder holding the barrier is pinned");
        assert_eq!(w.result.unwrap_err().code, ErrorCode::HealAdjudicationPending);
        // (C) a node that ANSWERED — "adjudicating" included — is never marked dead.
        assert!(w.dead.is_empty(), "protocol answers must not mark nodes dead: {:?}", w.dead);
        assert!(w.alive.contains(&REC_A.to_string()));
    }

    /// The retry asks the PINNED recorder first and directly — and the whole
    /// adjudication costs two of the three attempts Nabla allows, not six.
    #[test]
    fn the_retry_goes_straight_to_the_pinned_recorder_and_the_pair_costs_two_attempts() {
        let log = RefCell::new(Vec::<String>::new());
        let acquitted = RefCell::new(false);
        let mut pinned = None;
        let mut ask = |a: &str| {
            log.borrow_mut().push(a.to_string());
            if !is_recorder(a) { return redirect(); }
            if *acquitted.borrow() { ClaraAnswer::Registered(vec![7]) } else { ClaraAnswer::Adjudicating }
        };
        assert!(clara_walk(&addrs(&BLOOM), &mut pinned, &mut ask).result.is_err());
        *acquitted.borrow_mut() = true;
        let before = log.borrow().len();
        let w2 = clara_walk(&addrs(&BLOOM), &mut pinned, &mut ask);
        assert_eq!(w2.result.unwrap(), vec![7]);
        assert_eq!(log.borrow()[before], REC_A, "the retry's FIRST request is the pinned recorder");
        assert_eq!(log.borrow().len() - before, 1, "and it is the ONLY request of the retry");
        let charged = log.borrow().iter().filter(|a| *a == REC_A).count();
        assert_eq!(charged, 2, "open + collect = 2 attempts at recA (budget 3)");
        assert_eq!(log.borrow().iter().filter(|a| *a == REC_B).count(), 0, "recB never touched");
        assert_eq!(pinned, None, "a registered heal clears the pin");
    }

    /// No fan-out after success (the old path kept going: `clara_registered=2`).
    #[test]
    fn a_registered_answer_ends_the_walk() {
        let log = RefCell::new(Vec::<String>::new());
        let mut pinned = None;
        let w = clara_walk(&addrs(&[REC_A, REC_B, "bloom1:1"]), &mut pinned, |a| {
            log.borrow_mut().push(a.to_string());
            ClaraAnswer::Registered(vec![1])
        });
        assert!(w.result.is_ok());
        assert_eq!(*log.borrow(), vec![REC_A.to_string()]);
    }

    /// A spent recorder is not a verdict: move to one that still has budget, and
    /// do not stay pinned to the one that just refused.
    #[test]
    fn rate_limited_moves_on_to_another_recorder_and_unpins() {
        let log = RefCell::new(Vec::<String>::new());
        let mut pinned = Some(REC_A.to_string());
        let w = clara_walk(&addrs(&BLOOM), &mut pinned, |a| {
            log.borrow_mut().push(a.to_string());
            match a {
                x if x == REC_A => ClaraAnswer::RateLimited,
                x if x == REC_B => ClaraAnswer::Registered(vec![9]),
                _ => redirect(),
            }
        });
        assert_eq!(w.result.unwrap(), vec![9]);
        assert_eq!(log.borrow().iter().filter(|a| *a == REC_A).count(), 1, "recA asked once, not re-asked");
        assert_eq!(pinned, None);
    }

    /// Every recorder spent => the historical wire text, fatal, naming them.
    #[test]
    fn all_recorders_rate_limited_is_fatal_and_says_so() {
        let mut pinned = None;
        let w = clara_walk(&addrs(&BLOOM), &mut pinned, |a| {
            if is_recorder(a) { ClaraAnswer::RateLimited } else { redirect() }
        });
        let e = w.result.unwrap_err();
        assert!(e.message.contains("reason=rate_limited"), "{}", e.message);
        assert!(e.message.contains(REC_A) && e.message.contains(REC_B));
        assert!(w.dead.is_empty());
    }

    /// A verdict is terminal: no second opinion is shopped for.
    #[test]
    fn a_refusal_is_terminal_and_keeps_its_code() {
        let log = RefCell::new(0u32);
        let mut pinned = None;
        let w = clara_walk(&addrs(&[REC_A, REC_B]), &mut pinned, |_| {
            *log.borrow_mut() += 1;
            ClaraAnswer::Refused { status: "ERROR".into(), detail: "consumed_already_garbage".into() }
        });
        assert_eq!(w.result.unwrap_err().code, ErrorCode::HealConsumedCheckHit);
        assert_eq!(*log.borrow(), 1);
    }

    /// (C) ONLY a transport failure marks a node dead — and the walk goes on.
    #[test]
    fn only_a_transport_failure_marks_a_node_dead() {
        let mut pinned = None;
        let w = clara_walk(&addrs(&["down:1", "bloom1:1"]), &mut pinned, |a| match a {
            "down:1" => ClaraAnswer::Transport(SdkError::retryable(ErrorCode::NetworkTimeout, "timed out".to_string())),
            x if is_recorder(x) => ClaraAnswer::Adjudicating,
            _ => redirect(),
        });
        assert_eq!(w.dead, vec!["down:1".to_string()]);
        assert_eq!(w.result.unwrap_err().code, ErrorCode::HealAdjudicationPending);
    }

    /// Nothing reachable / no recorder named => retryable, never a fabricated Ok.
    #[test]
    fn no_recorder_reachable_is_a_retryable_failure() {
        let mut pinned = None;
        let w = clara_walk(&addrs(&BLOOM), &mut pinned, |_| ClaraAnswer::Redirect(vec![]));
        assert_eq!(w.result.unwrap_err().code, ErrorCode::HealFailed);
        let w = clara_walk(&[], &mut pinned, |_| ClaraAnswer::Adjudicating);
        assert_eq!(w.result.unwrap_err().code, ErrorCode::HealFailed);
    }
}

#[cfg(test)]
mod wave5_heal_burn_tests {
    const TEST_ANCHOR: axiom_sdk_core::wallet::DeclaredAnchor = axiom_sdk_core::wallet::DeclaredAnchor { balance: 0, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT };
    /// Test 23 — the heal-burn's retry entry is keyed on the BURN tx's own txid
    /// (Core's builder over the tx's leg), so it survives the KI#52 drop of the
    /// scar's entry, and its preimage recomputes to the txid it is filed under
    /// (what Nabla's door 5b′ checks). Mutation: key by the scar's txid
    /// (`burn_tx.burn_target_tx_id`, the pre-wave-5 value) → red.
    #[test]
    fn heal_burn_pending_entry_keys_on_burn_txid_and_survives_ki52_drop() {
        let base = std::env::temp_dir().join(format!("axm-wave5h-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create(
            "w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform,
        ).unwrap();
        let scar_txid = [0x5C; 32];
        let epoch = 777;
        let pk = w.public_key().to_vec();
        let sender = w.address().unwrap();
        let burn_tx = super::build_burn_tx(&[0x22; 32], &pk, 9, &sender, 50, 3, epoch, &[0u8; 64], &scar_txid,
            super::ScarBurnShape::BurnAddress);
        // The scar being burned is ALREADY queued (the usual KI#52 case).
        let mut scar_entry = super::heal_burn_pending_entry(&burn_tx, None, &[1; 32], &[2; 32], &[], 1, TEST_ANCHOR).unwrap();
        scar_entry.txid = scar_txid.to_vec();
        w.add_pending_registration(scar_entry);

        let entry = super::heal_burn_pending_entry(&burn_tx, None, &[0x22; 32], &[0x33; 32], &[], 2, TEST_ANCHOR).unwrap();
        assert_ne!(entry.txid, scar_txid.to_vec(), "never keyed on the scar's txid");
        match &entry.preimage {
            axiom_core_logic::nabla_wire::LegPreimage::Send(p) => assert_eq!(p.txid(epoch).to_vec(), entry.txid,
                "the carried preimage must recompute to the filed txid (door 5b′)"),
            _ => panic!("a heal-burn leg is send-shaped"),
        }
        let burn_txid = entry.txid.clone();
        w.add_pending_registration(entry);
        // The KI#52 block: drop the burned scar's entry.
        assert!(w.remove_pending_registration(&scar_txid).is_some());
        assert!(w.pending_registrations().iter().any(|e| e.txid == burn_txid),
            "the burn's retry entry must SURVIVE the KI#52 drop");
    }
}

#[cfg(test)]
mod ki257_clara_heal_sender_loss_tests {
    fn wallet(tag: &str) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let base = std::env::temp_dir().join(format!("axm-ki257-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create("w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform).unwrap();
        // An anchored tip X: seq 4, balance 10_000.
        w.set_wallet_seq(4);
        w.set_balance(10_000);
        w.set_state_id(vec![0x0A; 32]);
        w
    }

    /// KI#257 (MEASURED 2026-10-02) — can a CLARA heal consume a half-signed
    /// state P that already carries a send's debit? Through the SDK: NO. The
    /// three production garbage writers (`send.rs` insufficient-overlap,
    /// `send.rs` S-ABR chain mismatch, `redeem.rs` `clara_heal_next_send`) all
    /// call `add_garbage_state(wallet.state_id(), committers, None, None)` —
    /// reproduced verbatim here — and in that shape the heal consumes the
    /// anchored tip X at seq+1 with the ANCHORED balance. The app-facing setter
    /// shape (P + a debited `poisoned_balance`) is reachable only from Python /
    /// FFI, and is pinned as such so a future production writer of it is a
    /// visible decision. MUTATION: make the builder read `garbage[0]` balance
    /// from a hypothetical debit (`balance - 2_500`) ⇒ RED on the first block.
    #[test]
    fn ki257_clara_heal_consumes_the_anchored_state_in_every_production_shape() {
        // Production shapes (the three writers' exact call).
        for committers in [None, Some(vec![[0xC1u8; 32]])] {
            let mut w = wallet("prod");
            let own = w.state_id().to_vec();
            w.add_garbage_state(&own, committers.clone(), None, None);
            let pre = super::clara_heal_pre_state(&w);
            assert_eq!(pre.consumed, own, "consumes the anchored tip X, never a partial P");
            assert_eq!(pre.wallet_seq, 5);
            assert_eq!(pre.balance, 10_000, "declares the anchored balance — no partial debit");
        }
        // The setter-only shape: P (a sub-quorum state carrying a 2_500 debit).
        let mut w = wallet("setter");
        w.add_garbage_state(&[0x0B; 32], None, Some(7_500), Some(5));
        let pre = super::clara_heal_pre_state(&w);
        assert_eq!(pre.consumed, vec![0x0B; 32]);
        assert_eq!((pre.wallet_seq, pre.balance), (6, 7_500),
            "reachable only via the app-facing setters: consumes P with P's debit (KI#257)");
    }

    /// Fable review 2026-10-03 finding 6 — garbage recorded at X0, then a
    /// full-quorum commit to X1 before healing: the stale `garbage[0] = X0`
    /// (consumed with X1's receipt) could never pass Core Step 1b again. The
    /// commit drops it with its `poisoned_*` slots, so the next heal consumes the
    /// committed tip X1 at its own (seq, balance). A commit that stays ON the
    /// recorded state keeps it (the heal still owes it).
    /// MUTATION: delete the `retain` in `commit_protocol_transition` ⇒ RED
    /// (consumes X0); make it `retain(|_| false)` ⇒ RED (second block).
    #[test]
    fn ki257_commit_off_the_garbage_state_drops_it_next_heal_consumes_the_tip() {
        let mut w = wallet("stale-garbage");
        let x0 = w.state_id().to_vec();
        w.add_garbage_state(&x0, Some(vec![[0xC1u8; 32]]), Some(10_000), Some(4));
        w.commit_protocol_transition(vec![0x0B; 32], 7_500, 5, None, None).unwrap();
        assert!(w.garbage_state_ids().is_empty(), "stale garbage X0 dropped on the move to X1");
        assert_eq!((w.poisoned_balance(), w.poisoned_wallet_seq()), (None, None));
        let pre = super::clara_heal_pre_state(&w);
        assert_eq!(pre.consumed, vec![0x0B; 32], "next heal consumes the committed tip X1");
        assert_eq!((pre.wallet_seq, pre.balance), (6, 7_500));

        let mut w = wallet("tip-garbage");
        let x0 = w.state_id().to_vec();
        w.add_garbage_state(&x0, None, None, None);
        w.commit_protocol_transition(x0.clone(), 10_000, 4, None, None).unwrap();
        assert_eq!(w.garbage_state_ids(), &[x0][..], "garbage == committed tip is kept");
    }
}

// KI#256 F3 — the stored CLARA attestation dies on ANY committed transition off
// `healed_to` (`Wallet::commit_protocol_transition`), not only the send's commit.
// MUTATION (2026-10-02): remove the `drop_clara_attestation_unless_tip_is_healed_to`
// call from `commit_protocol_transition` ⇒ RED (attestation survives the redeem
// commit, burn stays blocked "CLARA in flight"); make the drop unconditional
// (`if true || !keep`) ⇒ `ki256_attestation_survives_while_tip_is_healed_to` RED.
#[cfg(test)]
mod ki256_attestation_dies_off_healed_to_tests {
    fn att(healed_to: [u8; 32]) -> Vec<u8> {
        crate::send::encode_stored_clara_attestation(&axiom_core_logic::types::ClaraAttestation {
            wallet_pk: [0x11; 32],
            healed_from_state_id: [0x33; 32],
            healed_to_state_id: healed_to,
            healed_at_seq: 4,
            healed_balance: 10_000,
            heal_txid: [0x44; 32],
            garbage_state_ids: vec![[0x55; 32]],
            bloom_era_id: 1,
            bloom_era_root: [0x66; 32],
            nabla_tick: 1_777_000_000,
            nabla_node_pk: [0x77; 32],
            nabla_signature: vec![0x88; 64],
            nbc_issuer_pk: vec![0x99; 32],
            nbc_signature: vec![0xAA; 16],
            nbc_commitment: vec![0xBB; 40],
        })
    }

    fn healed_wallet(tag: &str) -> crate::Wallet<crate::FsStorage, crate::DesktopPlatform> {
        let base = std::env::temp_dir().join(format!("axm-ki256f3-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut w = crate::Wallet::create("w", "w@axiom.internal", "k", &base.to_string_lossy(),
            crate::FsStorage::new(), crate::DesktopPlatform).unwrap();
        // Post-heal: tip IS healed_to (0x0A), the attestation is stored.
        w.set_wallet_seq(4);
        w.set_balance(10_000);
        w.set_state_id(vec![0x0A; 32]);
        w.set_clara_attestation(Some(att([0x0A; 32])));
        w
    }

    /// A REDEEM after the heal (the receiver credits first, before any send): its
    /// commit — the same `commit_protocol_transition` call `redeem.rs` makes —
    /// moves the tip off healed_to. The attestation must go with it, or
    /// `burn_scars` refuses "CLARA in flight" forever (it can never ride again:
    /// `clara_attestation_for_tx` needs consumed == healed_to).
    #[test]
    fn ki256_redeem_commit_past_healed_to_drops_attestation_and_unblocks_burn() {
        let mut w = healed_wallet("redeem");
        assert!(super::burn_blocked_by_drift(&w), "precondition: heal in flight blocks burns");
        w.commit_protocol_transition(vec![0x0B; 32], 12_000, 5, None, None).unwrap();
        assert!(w.clara_attestation().is_none(), "attestation must die with the tip move");
        assert!(!super::burn_blocked_by_drift(&w), "burn no longer refused as CLARA in flight");
    }

    /// The heal's own bookkeeping: its commit lands ON healed_to, then
    /// `register_clara` stores the fresh attestation — a commit that stays ON
    /// healed_to keeps it (only leaving healed_to drops it).
    #[test]
    fn ki256_attestation_survives_while_tip_is_healed_to() {
        let mut w = healed_wallet("keep");
        w.commit_protocol_transition(vec![0x0A; 32], 10_000, 4, None, None).unwrap();
        assert!(w.clara_attestation().is_some(), "tip still healed_to: attestation kept");
    }
}
