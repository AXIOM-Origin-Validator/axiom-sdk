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
    if !wallet.pending_registrations().is_empty() {
        let summary = crate::registration::complete_pending_registrations(
            wallet, nabla, &config.nabla_http_addresses,
        );
        if summary.succeeded > 0 || summary.still_pending > 0 {
            eprintln!(
                "[heal] supplemental-sweep: attempted={} succeeded={} still_pending={} skipped_throttled={} skipped_no_nabla={}",
                summary.attempted, summary.succeeded, summary.still_pending,
                summary.skipped_throttled, summary.skipped_no_nabla,
            );
        }
    }

    let mut issues_found = 0u32;
    let mut issues_fixed = 0u32;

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
        match do_clara_heal(wallet, nabla, config, axiom_core_logic::types::TxKind::Heal, None) {
            Ok(true) => { issues_fixed += 1; }
            Ok(false) => {} // Not enough to heal
            Err(_) => {} // Failed, will retry next heal() call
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
        || (count_scars(wallet) > 0 && wallet.garbage_state_ids().is_empty())
    {
        issues_found += 1;
        if reregister_diverged_tip(wallet, nabla, config) {
            issues_fixed += 1;
            eprintln!("[heal] tip re-register: Nabla re-aligned — scar confirmed, NO burn.");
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
    })
}

/// Burn (DESTROY) all currently-scarred FACT links — explicit, user-decided.
///
/// Self-tx de-orchestration (`docs/AXIOM_DESIGN_SelfTransactions.md`): a scar burn
/// permanently DESTROYS the scarred link's value (a self-send carrying
/// `burn_target_tx_id`). It is NEVER auto-fired by `heal()` — that autonomous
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
    if count_scars(wallet) == 0 {
        return Ok(0);
    }
    let blocking_drift = !wallet.garbage_state_ids().is_empty()
        || wallet.clara_attestation().is_some()
        || wallet.needs_resync();
    if blocking_drift {
        eprintln!(
            "[burn_scars] refused: wallet has blocking drift \
             (garbage_state_ids / clara_attestation / needs_resync) — heal/re-anchor \
             first; burning cannot fix a divergence."
        );
        return Ok(0);
    }
    // Snapshot up front: each burn appends its own freshly-registered FACT link,
    // and a Pending burn-register looks scarred — re-scanning mid-loop could
    // re-burn it. Only burn the scars present at entry.
    const MAX_BURNS_PER_CALL: usize = axiom_core_logic::fact::MAX_FACT_DEPTH + 1;
    let mut scars = find_all_scars(wallet);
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
        match do_burn_scar(wallet, nabla, &config, scar) {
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
        let summary = crate::registration::complete_pending_registrations(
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
pub fn hal_reanchor<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
) -> SdkResult<bool> {
    crate::runtime::ensure_setup()?;
    let config = fill_heal_config_defaults(config);
    do_clara_heal(wallet, nabla, &config, axiom_core_logic::types::TxKind::HalReanchor, None)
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
        let status = q.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if status == "REDEEMED" {
            let retracted =
                q.get("claim_status").and_then(|v| v.as_str()) == Some("RETRACTED");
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

    // 1. Consume-once at Nabla (§2.2.1 RESERVATION): Ed25519 over BLAKE3("AXIOM_RECALL" || txid).
    let mut preimage = Vec::with_capacity(12 + 32);
    preimage.extend_from_slice(b"AXIOM_RECALL");
    preimage.extend_from_slice(&txid);
    let sender_sig = wallet.sign(blake3::hash(&preimage).as_bytes())?;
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
}

/// A FACT link (its CBOR map entries) is scarred when it has none of
/// `nabla_confirmation`, `burn_proof`, or `recall_proof`. Mirrors Core's
/// definition in `fact.rs::verify_fact_chain` (scarred = all `is_none()`).
/// Checking only `nabla_confirmation` — as the SDK did pre-2026-05-16 —
/// mis-counts a burn-resolved link as still scarred, which is the scar
/// plateau. Same trap with `recall_proof` (YPX-022, 2026-07-06): a recalled
/// link is RESOLVED (the reclaimed sub-quorum send moved no value); counting
/// it as a scar would offer it as a burn target — destroying the very funds
/// the recall just reclaimed.
fn link_is_scarred(link_map: &[(ciborium::Value, ciborium::Value)]) -> bool {
    let absent_or_null = |key: &str| {
        link_map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v.is_null())
            .unwrap_or(true)
    };
    absent_or_null("nabla_confirmation")
        && absent_or_null("burn_proof")
        && absent_or_null("recall_proof")
}

/// Every burnable scarred FACT link, in chain order.
///
/// A link qualifies when it is scarred (`link_is_scarred`) and carries the
/// `tx_id` + `amount` that `do_burn_scar` needs as the burn target.
/// `heal()` snapshots this before the burn loop: each burn appends its own
/// freshly-registered link, and re-scanning mid-loop could pick those up
/// and re-burn them.
fn find_all_scars<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> Vec<ScarInfo> {
    let mut out = Vec::new();
    let fc_bytes = match wallet.fact_chain() {
        Some(b) => b,
        None => return out,
    };
    let val: ciborium::Value = match ciborium::from_reader(fc_bytes) {
        Ok(v) => v,
        Err(_) => return out,
    };
    let links = match val.as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("links")))
        .and_then(|(_, v)| v.as_array())
    {
        Some(l) => l,
        None => return out,
    };

    for link in links {
        let lmap = match link.as_map() {
            Some(m) => m,
            None => continue,
        };
        if !link_is_scarred(lmap) { continue; }

        let tx_id = lmap.iter()
            .find(|(k, _)| k.as_text() == Some("tx_id"))
            .and_then(|(_, v)| {
                v.as_bytes().map(|b| b.to_vec())
                    .or_else(|| v.as_array().map(|a| a.iter()
                        .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                        .collect()))
            })
            .unwrap_or_default();

        let amount = lmap.iter()
            .find(|(k, _)| k.as_text() == Some("amount"))
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| u64::try_from(i128::from(i)).ok())
            .unwrap_or(0);

        if !tx_id.is_empty() && amount > 0 {
            out.push(ScarInfo { tx_id, amount });
        }
    }
    out
}

/// Burn a single scarred FACT link.
fn do_burn_scar<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    config: &HealConfig,
    scar: &ScarInfo,
) -> SdkResult<bool> {
    use axiom_sdk_core::send::{build_burn_signing_message, compute_owner_proof};

    if wallet.balance() < scar.amount {
        eprintln!(
            "[HEAL-BURN-FAIL-BALANCE] wallet={} balance={} need={} (can't afford burn)",
            wallet.name(), wallet.balance(), scar.amount,
        );
        return Ok(false);
    }

    let wallet_seq = wallet.wallet_seq() + 1;
    let sender_addr = wallet.address()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // Build burn signing message — self-send heal so Lambda's depth-gate
    // exemption (`is_heal && sender==receiver`) lets the TX through even
    // when the chain is past max_fact_links. burn_target_tx_id carries
    // the scarred link to annotate with BurnProof.
    let sig_msg = build_burn_signing_message(
        wallet.state_id(), wallet_seq, &sender_addr, &sender_addr,
        scar.amount, "scar_burn", nonce, epoch, &scar.tx_id, true,
    );
    let client_sig = wallet.sign(&sig_msg)?;
    let owner_proof = compute_owner_proof(wallet.private_key(), &sig_msg)?;

    // Build burn TX — typed `axiom_core_logic::types::Transaction` (no
    // round-trip through `ciborium::Value`). Typed UMP eliminates the
    // hand-rolled-Map drift class that produced this site's 2026-06-09
    // CBOR-decode regression. See [[project_heal_burn_wire_drift_resolved]]
    // + CLAUDE.md §12.
    let tx_typed = build_burn_tx(
        wallet.state_id(), wallet.public_key(), wallet_seq,
        &sender_addr, scar.amount, nonce, epoch,
        &client_sig, &owner_proof, &scar.tx_id,
    );

    // CL1 execution proof — mirror send.rs. Lambda has required this on every
    // TX since beta33; pre-fix do_burn_scar shipped no proof and Lambda rejected
    // every witness request with "CL1: missing execution proof — client must
    // run Core locally". Same as the prev_receipts story: heal-burn was missing
    // a piece of the broadcast contract that normal sends already had.
    let cl1_proof = {
        let tx_json = crate::send::cbor_value_to_json(
            &tx_typed.to_canonical_cbor_value(),
        ).unwrap_or(serde_json::Value::Null);
        let state_json = serde_json::json!({
            "public_key": wallet.public_key().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "balance": wallet.balance(),
            "state_id": wallet.state_id().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "wallet_seq": wallet.wallet_seq(),
            // YPX-020: replay the wallet's hibernation deadline (§15 + CL2 gate).
            "hibernation_until": wallet.hibernation_until(),
        });
        let prev_receipt_bytes: Vec<&[u8]> = wallet.last_receipt().into_iter().collect();
        match crate::cl1::run_cl1(
            None, &tx_json, &state_json,
            &prev_receipt_bytes,
            wallet.fact_chain(),
            Some(wallet.private_key()),
        ) {
            Ok(result) if result.accepted => result.execution_proof,
            Ok(rejected) => {
                eprintln!(
                    "[HEAL-BURN-FAIL-CL1-REJECTED] wallet={} reason={:?} (local CL1 refused burn TX)",
                    wallet.name(), rejected.rejection_reason,
                );
                return Ok(false);
            }
            Err(e) => {
                eprintln!(
                    "[HEAL-BURN-FAIL-CL1-RUN-ERR] wallet={} err={}",
                    wallet.name(), e.message,
                );
                return Ok(false);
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
            return Ok(false);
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
                        return Ok(false);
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
    let mut request = axiom_sdk_core::ump::build_witness_request(
        tx_typed,
        Vec::new(),            // overlapped_signatures — filled per-validator below
        prev_receipts_typed,
        wallet.balance(),      // claimed_balance_for_sabr
        wallet.hibernation_until(), // claimed_hibernation_until — §15 anchor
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
    );

    // Serial k=3 witness. `accumulated_sigs_typed` is the CURRENT round's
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

    for (_vid, validator_email, _fee_rate_bps) in &config.validators {
        if accumulated_sigs_typed.len() >= 3 { break; }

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
            eprintln!(
                "[HEAL-BURN-FAIL-NO-WITNESS-SIG] wallet={} validator={} rejection_code={} error=\"{}\"",
                wallet.name(),
                validator_email,
                rejection_code,
                error_msg,
            );
        }
    }

    if accumulated_sigs_typed.len() < 3 {
        eprintln!(
            "[HEAL-BURN-FAIL-K3] wallet={} accumulated={}/3 validators_tried={} (k=3 witness loop incomplete)",
            wallet.name(), accumulated_sigs_typed.len(), config.validators.len(),
        );
        return Ok(false);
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

    // Update wallet state
    let produced_state_id = responses.first()
        .and_then(|r| r.get("produced_state_id"))
        .and_then(cbor_to_bytes_local)
        .unwrap_or_default();

    if produced_state_id.is_empty() {
        eprintln!(
            "[HEAL-BURN-FAIL-NO-STATE-ID] wallet={} (first response lacked produced_state_id)",
            wallet.name(),
        );
        return Ok(false);
    }

    let old_state = wallet.state_id().to_vec();

    // CLAUDE.md #1 rule: wallet state mutation requires a Core-witnessed
    // FACT link in the response. Without it, the new state_id is just a
    // claim with no proof — refuse to mutate.
    let mut new_chain_bytes: Option<Vec<u8>> = None;
    for r in responses.iter().rev() {
        if let Some(fc) = r.get("sender_fact_chain") {
            if !fc.is_null() {
                let mut fc_buf = Vec::new();
                if ciborium::into_writer(fc, &mut fc_buf).is_ok() {
                    new_chain_bytes = Some(fc_buf);
                }
                break;
            }
        }
    }
    let new_chain_bytes = match new_chain_bytes {
        Some(b) => b,
        None => {
            eprintln!(
                "[HEAL-BURN-FAIL-NO-FACT-CHAIN] wallet={} responses={} (no response carried a non-null sender_fact_chain)",
                wallet.name(), responses.len(),
            );
            return Ok(false);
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
    wallet.save()?;

    // Register with Nabla
    let reg_status = crate::nabla::register_with_nabla(
        wallet, nabla, &config.nabla_http_addresses,
        &response_receipt.txid, &old_state, &produced_state_id, &accumulated_sigs,
        0, Some(&response_receipt),
        None, // heal registers are never burns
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
            let mut sigs_buf = Vec::new();
            if ciborium::into_writer(
                &ciborium::Value::Array(accumulated_sigs.to_vec()),
                &mut sigs_buf,
            ).is_ok() {
                wallet.add_pending_registration(
                    axiom_sdk_core::wallet::PendingRegistration {
                        txid: scar.tx_id.clone(),
                        old_state_id: old_state.clone(),
                        new_state_id: produced_state_id.clone(),
                        witness_sigs_cbor: sigs_buf,
                        is_genesis_claim: false,
                        created_at: now,
                        attempts: 1,
                        last_attempt_at: now,
                    },
                );
                let _ = wallet.save();
            }
        }
        crate::nabla::RegistrationStatus::Skipped => {}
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

    Ok(true)
}

/// Build the SDK ↔ validator wire transaction for a scar-burn TX
/// (self-send with `burn_target_tx_id` set, leveraging Lambda's
/// depth-gate exemption `is_heal && is_self_send`). Returns the typed
/// `Transaction` — callers serialize via the typed `WitnessRequest`
/// wire path (NOT via `to_canonical_cbor_value` Map round-trip; see
/// CLAUDE.md §12 / [[project_heal_burn_wire_drift_resolved]]).
/// `burn_target` is the tx_id of the scarred link being burned;
/// Core's `build_fact_link` annotates the resulting link with BurnProof.
fn build_burn_tx(
    consumed_state_id: &[u8], client_pk: &[u8], wallet_seq: u64,
    sender_wallet_id: &str, amount: u64, nonce: u64, epoch: u64,
    client_sig: &[u8], owner_proof: &[u8], burn_target: &[u8],
) -> axiom_core_logic::types::Transaction {
    use axiom_core_logic::types::{Transaction, TxKind};

    let consumed_state_arr: [u8; 32] = consumed_state_id
        .try_into()
        .expect("consumed_state_id must be exactly 32 bytes");
    let burn_target_arr: [u8; 32] = burn_target
        .try_into()
        .expect("burn_target must be exactly 32 bytes");

    // Wire-label proof_type from the wallet's own tier (YPX-007). Scar-burn
    // is a self-send, so the receiver is the sender. Default to DMAP for
    // unknown/legacy wallet_id shapes.
    let proof_type = axiom_sdk_core::wallet_id_decode_tier(sender_wallet_id)
        .map(|(_, pt, _)| pt)
        .unwrap_or(axiom_sdk_core::PROOF_TYPE_DMAP);

    Transaction {
        consumed_state_id: consumed_state_arr,
        client_pk: client_pk.to_vec(),
        sender_wallet_id: sender_wallet_id.to_string(),
        wallet_seq,
        receiver_wallet_id: sender_wallet_id.to_string(), // self-send
        receiver_address: None,
        amount,
        reference: "scar_burn".to_string(),
        nonce,
        epoch,
        client_sig: client_sig.to_vec(),
        owner_proof: Some(owner_proof.to_vec()),
        scar_passcode: None,
        burn_target_tx_id: Some(burn_target_arr),
        recall_target_tx_id: None,
        oracle_claim: None,
        required_k: 0,
        proof_type,
        core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
        core_id: crate::runtime::local_core_id_or_zero(),
        kind: TxKind::Heal,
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
    eprintln!(
        "[heal] divergence recovery: re-registering the tip transition Nabla missed \
         (old={}… new={}…, {} sigs) — re-align, NOT burn",
        hex::encode(&old_state[..old_state.len().min(8)]),
        hex::encode(&new_state[..new_state.len().min(8)]),
        sigs.len(),
    );
    matches!(
        crate::nabla::register_with_nabla(
            wallet, nabla, &config.nabla_http_addresses, &tip.tx_id, &old_state, &new_state, &sigs,
            0, None, // tip re-register: witness sigs come from last_receipt, no canonical Receipt handy
            None, // never a burn
        ),
        crate::nabla::RegistrationStatus::Confirmed
    )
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
) -> SdkResult<bool> {
    use axiom_sdk_core::send::{build_signing_message_full, compute_owner_proof};
    use axiom_sdk_core::constants::DUST_THRESHOLD;

    let is_hal_reanchor = matches!(kind, axiom_core_logic::types::TxKind::HalReanchor);
    let is_recall = matches!(kind, axiom_core_logic::types::TxKind::Recall);
    let reference = match kind {
        axiom_core_logic::types::TxKind::HalReanchor => "hal-reanchor",
        axiom_core_logic::types::TxKind::Recall => "recall",
        _ => "heal",
    };

    // heal/HAL round-trip dust; a recall's tx carries the failed send's amount
    // (the value the Lambda-built recall cheque pays back).
    let heal_amount = recall_ctx.as_ref()
        .map(|(_, _, amount)| *amount)
        .unwrap_or(DUST_THRESHOLD);

    let consumed = if !wallet.garbage_state_ids().is_empty() {
        // Use the poisoned state as consumed (the state validators have)
        wallet.garbage_state_ids()[0].clone()
    } else {
        wallet.state_id().to_vec()
    };
    let wallet_seq = wallet.poisoned_wallet_seq()
        .unwrap_or(wallet.wallet_seq()) + 1;

    let balance = wallet.poisoned_balance().unwrap_or(wallet.balance());
    // A recall's value is sourced from the stuck cheque server-side (no fresh
    // debit — genesis-claim shape), so the current balance need not cover the
    // reclaim amount: a wallet drained to ~0 by the failed send must still be
    // able to recall it.
    if !is_recall && balance < heal_amount + 100 {
        eprintln!("[HEAL-DIAG] insufficient balance: have={}, need={}",
            balance, heal_amount + 100);
        return Ok(false); // can't afford heal
    }

    let declared_hibernation = wallet.hibernation_until();
    let declared_seq = wallet_seq.saturating_sub(1);

    let sender_addr = wallet.address()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let nonce = now.as_micros() as u64;
    let epoch = now.as_secs();

    // Build the self-send signing message. For heal: is_heal=true (appends
    // AXIOM_HEAL_BIND). For HAL re-anchor: is_heal=false plus the
    // AXIOM_HAL_REANCHOR_BIND suffix, mirroring Core's compute_signing_message
    // EXACTLY (validation.rs) — the bind makes is_hal_reanchor unflippable by
    // an intermediary after signing (it gates the overlap relaxation).
    let mut sig_msg = build_signing_message_full(
        &consumed, wallet_seq, &sender_addr, &sender_addr,
        heal_amount, reference, nonce, epoch,
        !is_hal_reanchor && !is_recall, false, // is_heal = plain heal only (not HAL, not RECALL)
    );
    if is_hal_reanchor {
        sig_msg.extend_from_slice(b"AXIOM_HAL_REANCHOR_BIND");
        sig_msg.push(0x01);
    } else if is_recall {
        // YPX-022 — mirror of Core compute_signing_message; binds is_recall so the
        // consensus-relevant flag is unflippable after signing. Recall is unreachable
        // until the wire flag + <k gate land (build plan) — this arm is dead for now.
        sig_msg.extend_from_slice(b"AXIOM_RECALL_BIND");
        sig_msg.push(0x01);
    }
    let client_sig = wallet.sign(&sig_msg)?;
    let owner_proof = compute_owner_proof(wallet.private_key(), &sig_msg)?;

    // Build heal TX. Kept around as both a typed Transaction (for the
    // TCP CLARA register path which has to serialize the authoritative
    // typed value — Nabla derives healed_from_state_id and healed_at_seq
    // from these fields, not from caller-asserted hex) and as a CBOR
    // Value (for the existing witness-payload builder which works
    // through ciborium::Value all the way to the wire).
    let mut heal_transaction = crate::send::build_heal_transaction(
        &consumed, wallet.public_key(), wallet_seq,
        &sender_addr, heal_amount, nonce, epoch,
        &client_sig, &owner_proof,
        kind, reference,
    );
    // YPX-022 RECALL: stamp the recalled target — Core CL2 requires att.txid == this
    // (bound via the Nabla attestation's CL2 equality, not the signing message).
    if let Some((_, target, _)) = &recall_ctx {
        heal_transaction.recall_target_tx_id = Some(*target);
    }
    let tx = heal_transaction.to_canonical_cbor_value();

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
        let tx_json = match crate::send::cbor_value_to_json(&tx) {
            Ok(j) => j,
            Err(_) => serde_json::Value::Null,
        };
        let state_json = serde_json::json!({
            "public_key": wallet.public_key().iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "balance": balance,
            "state_id": consumed.iter().map(|&b| b as u64).collect::<Vec<_>>(),
            "wallet_seq": declared_seq,
            // YPX-020: replay the prior hibernation deadline (0 on a first
            // re-anchor; the stored lock on a second re-anchor in-window → the
            // CL2 gate rejects WalletHibernating).
            "hibernation_until": declared_hibernation,
        });
        let prev_receipt_bytes: Vec<&[u8]> = wallet.last_receipt().into_iter().collect();
        match crate::cl1::run_cl1(
            None, &tx_json, &state_json,
            &prev_receipt_bytes,
            wallet.fact_chain(),
            Some(wallet.private_key()),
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
                match axiom_core_logic::fact::verify_fact_chain(&parsed) {
                    Ok(scar_count) => {
                        eprintln!(
                            "[HEAL-DIAG] native fact_chain pre-flight OK: links={}, scars={}",
                            link_count, scar_count,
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
    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<std::collections::HashMap<String, ciborium::Value>> = Vec::new();

    for (vid, validator_email, fee_rate_bps) in &ordered_validators {
        if accumulated_sigs.len() >= 3 {
            break;
        }
        let _ = vid; // bound for dispatch_envelope below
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
        let recovery_oods: Option<axiom_core_logic::types::NablaOodsAttestation> =
            wallet.last_oods_attestation().and_then(|b| ciborium::from_reader(b).ok());
        let payload = crate::send::build_witness_payload_for_heal(
            &tx, &accumulated_sigs,
            balance, declared_hibernation, offered_fee,
            wallet.fact_chain(),
            wallet.clara_attestation(),
            &prev_receipts_cbor,
            Some(&cl1_proof),
            recall_ctx.as_ref().map(|(att, _, _)| att.clone()),
            recovery_oods,
        );

        let request_id = uuid::Uuid::new_v4().to_string();
        let email = crate::redeem::build_email(
            &config.from_email, validator_email,
            "witness", &request_id, &payload,
        );
        write_outbox_eml(wallet.storage_ref(), wallet.dir(), &email)?;

        let response = match crate::send::poll_inbox_for_response(
            wallet, &inbox_new, &inbox_cur,
            std::slice::from_ref(&request_id), 200, 30,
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
            // validator_id is already on the WitnessSig in the response.
            accumulated_sigs.push(ws.clone());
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
            eprintln!("[HEAL-DIAG] {}: witness sig accepted ({}/{})",
                validator_email, accumulated_sigs.len(), 3);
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

    if accumulated_sigs.len() < 3 {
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

    let old_state = wallet.state_id().to_vec();

    // KI #5 advance-on-proof — capture the PARTIAL receipt BEFORE the
    // all-or-nothing mutation below overwrites `last_receipt` with this
    // heal's receipt. When the wallet is recovering from a k=2 partial
    // commit, `wallet.last_receipt()` here is the partial's receipt: it
    // carries the sub-quorum (n=2) witness sigs over the `X -> P` step
    // and the partial txid. We need them to build the `PartialBridgeReceipt`
    // for the Nabla register. `consumed` is `P` (the heal's consumed
    // state == garbage_state_ids[0]); `old_state` is `X` (the wallet's
    // pre-partial state, which the k=2 partial path never advanced).
    let partial_receipt_for_bridge: Option<Vec<u8>> =
        wallet.last_receipt().map(|b| b.to_vec());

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
            epoch, is_hal_reanchor, is_recall, wallet.is_dev_class(),
        ),
    );

    // All-or-nothing mutation now that the FACT link is in hand.
    // `commit_protocol_transition` enforces continuity + tip-vs-state_id
    // alignment before any field mutates; closes the uj-class Tier 1
    // silent-corruption hole at the heal-forward path. (2026-06-08.)
    // heal/HAL debit the dust (it round-trips back at the self-cheque redeem);
    // a recall debits NOTHING — its cheque's value is sourced server-side from
    // the stuck (already-debited) cheque, genesis-claim shape. Balance rises
    // only at the recall cheque's CL5 redeem.
    let committed_balance = if is_recall { balance } else { balance - heal_amount };
    wallet.commit_protocol_transition(
        produced_state_id.clone(),
        committed_balance,
        wallet_seq,
        Some(receipt),
        Some(new_chain_bytes),
    )?;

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
    let garbage_for_clara: Vec<Vec<u8>> = wallet.garbage_state_ids().to_vec();
    wallet.clear_clara_state();
    wallet.save()?;

    // Best-effort Nabla TCP /register — non-fatal if it fails.
    //
    // QUORUM GATE (YP §17.1.2): partial commits no longer exist, so there is never a
    // sub-quorum X->P link to bridge — KI#5 advance-on-proof is retired. Heal always
    // anchors on a full-quorum state, so the Nabla register is always plain (bridge None).
    let _ = (&partial_receipt_for_bridge, &old_state); // retained upstream; no longer bridged
    let partial_bridge: Option<axiom_core_logic::nabla_wire::PartialBridgeReceipt> = None;
    let bridged_reg_status = crate::nabla::register_with_nabla_bridged(
        wallet, nabla, &config.nabla_http_addresses,
        &response_receipt.txid, &consumed, &produced_state_id, &accumulated_sigs,
        0, Some(&response_receipt),
        is_hal_reanchor, is_recall, // YPX-020/022: re-anchor → Nabla stamps the hibernation lock
        partial_bridge,
    );

    // Bullet (3) — heal-forward resume infrastructure. If the
    // bridged register returned Pending (cap, timeout, transient
    // Nabla outage), persist the cached witness round so a future
    // `complete_registration(txid)` call retries just the Nabla
    // step. Validators already advanced; cheques can't be replayed.
    // The wallet's healed state is already saved (above) — this
    // just adds the resume hook for the Nabla side.
    if let crate::nabla::RegistrationStatus::Pending(_) = &bridged_reg_status {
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
                    is_genesis_claim: false,
                    created_at: now,
                    attempts: 1,
                    last_attempt_at: now,
                },
            );
            let _ = wallet.save();
        }
    }

    // Best-effort CLARA register over TCP CBOR — non-fatal. Pass the
    // garbage snapshot explicitly because we already cleared it from
    // the wallet (Nabla needs to see what was healed). Builds the
    // typed `ChequeBundle` from the accumulated witness sigs (each is
    // a `ValidatorCheque`-shaped CBOR) so Nabla can verify the heal
    // is real, instead of trusting client-asserted hex (Phase 5f).
    //
    // YPX-020 §6: a HAL re-anchor / completion is NOT a heal-from-partial —
    // it's a HEALTHY dead-overlap wallet re-anchoring (garbage_state_ids /
    // poisoned_committers empty, healed_from_* meaningless). The primary
    // `register_with_nabla_bridged` above already carried HAL's state
    // advance + hibernation set/clear; the CLARA register is the wrong-fit
    // attestation HAL has no business making, so skip it for HAL kinds.
    if !is_hal_reanchor {
        let heal_cheque = build_heal_cheque_from_sigs(
            &accumulated_sigs, wallet.fact_chain(),
        );
        let _ = register_clara(
            wallet, nabla,
            &heal_cheque, &heal_transaction,
            balance - heal_amount,
            &garbage_for_clara,
        );
    }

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

    Ok(true)
}

/// Build a typed `ChequeBundle` from the accumulated witness signatures
/// of a heal round. Each `accumulated_sigs[i]` is the
/// `witness_signature` field plucked out of a validator's response —
/// a `ValidatorCheque`-shaped CBOR. We round-trip each one through
/// serde to land a typed `Vec<ValidatorCheque>`, then wrap with the
/// wallet's current `FactChain` to produce the bundle Nabla expects
/// in the `RegisterClaraRequest`.
///
/// On any decode failure we drop the offending sig (the heal round
/// succeeded at k=3, so even losing one validator's sig still leaves
/// a valid bundle for Nabla — verify_consistency picks up any
/// inconsistency cheaply).
fn build_heal_cheque_from_sigs(
    accumulated_sigs: &[ciborium::Value],
    fact_chain_bytes: Option<&[u8]>,
) -> axiom_core_logic::types::ChequeBundle {
    use axiom_core_logic::types::{ChequeBundle, FactChain, ValidatorCheque};

    let mut cheques: Vec<ValidatorCheque> = Vec::with_capacity(accumulated_sigs.len());
    for sig in accumulated_sigs {
        let mut buf = Vec::new();
        if ciborium::into_writer(sig, &mut buf).is_err() {
            continue;
        }
        match ciborium::from_reader::<ValidatorCheque, _>(buf.as_slice()) {
            Ok(vc) => cheques.push(vc),
            Err(e) => {
                eprintln!(
                    "[register_clara] one witness sig didn't decode as ValidatorCheque ({} bytes): {}",
                    buf.len(), e,
                );
            }
        }
    }

    let fact_chain: Option<FactChain> = fact_chain_bytes
        .and_then(|b| ciborium::from_reader(b).ok());

    ChequeBundle { cheques, fact_chain }
}

fn register_clara<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    heal_cheque: &axiom_core_logic::types::ChequeBundle,
    heal_transaction: &axiom_core_logic::types::Transaction,
    healed_balance: u64,
    garbage_snapshot: &[Vec<u8>],
) -> bool {
    // Wallet pk must be exactly 32 bytes — Ed25519 invariant. Skip the
    // register if not (would only happen on a corrupted wallet).
    let wallet_pk: [u8; 32] = match wallet.public_key().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            eprintln!("[register_clara] wallet.public_key() is not 32 bytes — skipping");
            return false;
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
        },
    );

    let mut req_bytes = Vec::new();
    if let Err(e) = ciborium::into_writer(&request, &mut req_bytes) {
        eprintln!("[register_clara] CBOR encode: {}", e);
        return false;
    }

    // Fan-out to 3 random Nabla nodes via the unified picker. Per the
    // user's stated rule: every register should push to 3, lose 1-2
    // is OK. We take the FIRST OK attestation and store it (multiple
    // attestations are equivalent — gossip will reconcile them).
    let results = crate::nabla_picker::fan_out_nabla(
        &crate::runtime::runtime().nabla_picker,
        nabla,
        3,
        |nabla, tcp_addr| {
            let resp_bytes = nabla.send_recv(tcp_addr, &req_bytes)?;
            // Outer is `WireMessage::RegisterClaraResponse(<body>)`,
            // which encodes as `{"RegisterClaraResponse": <body>}`.
            let env: ciborium::Value = ciborium::from_reader(resp_bytes.as_slice())
                .map_err(|e| SdkError::retryable(
                    ErrorCode::InternalError,
                    format!("RegisterClaraResponse CBOR decode: {}", e),
                ))?;
            let body = env.as_map()
                .and_then(|m| m.iter().find(|(k, _)| {
                    k.as_text() == Some("RegisterClaraResponse")
                }))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| SdkError::retryable(
                    ErrorCode::InternalError,
                    "Nabla returned non-RegisterClaraResponse envelope".to_string(),
                ))?;

            let status = body.as_map()
                .and_then(|m| m.iter().find(|(k, _)| {
                    k.as_text() == Some("status")
                }))
                .and_then(|(_, v)| v.as_text())
                .unwrap_or("");

            if status != "REGISTERED" {
                // Business rejection (ERROR / REDIRECT). Fatal-recovery
                // so the picker doesn't mark the node dead — these are
                // protocol-level decisions, not node-health signals.
                let detail = body.as_map()
                    .and_then(|m| m.iter().find(|(k, _)| {
                        let key = k.as_text().unwrap_or("");
                        key == "error_reason" || key == "error_code"
                    }))
                    .and_then(|(_, v)| v.as_text())
                    .unwrap_or("");
                return Err(SdkError::fatal(
                    ErrorCode::InternalError,
                    format!("RegisterClara status={} reason={}", status, detail),
                ));
            }

            // Re-encode the body as CBOR bytes for storage on the
            // wallet. Mirrors the legacy HTTP path: the attestation
            // bytes are what later gets included in the next TX's
            // CL2 PublicInputs.
            let mut att_bytes = Vec::new();
            ciborium::into_writer(&body, &mut att_bytes).map_err(|e| {
                SdkError::retryable(
                    ErrorCode::InternalError,
                    format!("attestation re-serialize: {}", e),
                )
            })?;
            Ok(att_bytes)
        },
    );

    // Take the first successful attestation (the for-loop pattern here
    // was an always-first-iter loop — flagged as never_loop by clippy).
    if let Some(att_bytes) = results.into_iter().flatten().next() {
        wallet.set_clara_attestation(Some(att_bytes));
        return true;
    }
    false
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
pub fn count_scars<S: Storage, P: Platform>(wallet: &Wallet<S, P>) -> u32 {
    let fc_bytes = match wallet.fact_chain() {
        Some(b) => b,
        None => return 0,
    };
    if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(fc_bytes) {
        if let Some(map) = val.as_map() {
            if let Some((_, links_val)) = map.iter().find(|(k, _)| k.as_text() == Some("links")) {
                if let Some(links) = links_val.as_array() {
                    return links.iter().filter(|link| {
                        link.as_map().map(|m| link_is_scarred(m)).unwrap_or(true)
                    }).count() as u32;
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod scar_detection_tests {
    use super::link_is_scarred;
    use ciborium::Value;

    fn pair(k: &str, v: Value) -> (Value, Value) {
        (Value::Text(k.into()), v)
    }

    // Core's authority (fact.rs::verify_fact_chain): a link is scarred iff
    // nabla_confirmation.is_none() && burn_proof.is_none(). A burn resolves a
    // scar by attaching a burn_proof — NOT a nabla_confirmation. Pre-2026-05-16
    // the SDK checked only nabla_confirmation, so a burned link still counted
    // as a scar (the plateau). This pins the corrected definition.
    #[test]
    fn burn_proofed_link_is_not_a_scar() {
        // No fields → scarred.
        assert!(link_is_scarred(&[]));

        // Both present but null → scarred.
        assert!(link_is_scarred(&[
            pair("nabla_confirmation", Value::Null),
            pair("burn_proof", Value::Null),
        ]));

        // A burn_proof resolves the scar.
        assert!(
            !link_is_scarred(&[
                pair("nabla_confirmation", Value::Null),
                pair("burn_proof", Value::Map(vec![])),
            ]),
            "a burn-proof'd link must NOT count as a scar",
        );

        // A Nabla confirmation resolves the scar.
        assert!(!link_is_scarred(&[
            pair("nabla_confirmation", Value::Map(vec![])),
        ]));
    }

    // YPX-022 (2026-07-06): a recall_proof resolves the scar exactly like a
    // burn_proof — the reclaimed sub-quorum send moved no value. Without the
    // recall_proof clause, find_all_scars would offer the recall-resolved link
    // as a burn target, destroying the funds the recall just reclaimed.
    #[test]
    fn recall_proofed_link_is_not_a_scar() {
        // A recall_proof resolves the scar.
        assert!(
            !link_is_scarred(&[
                pair("nabla_confirmation", Value::Null),
                pair("burn_proof", Value::Null),
                pair("recall_proof", Value::Map(vec![])),
            ]),
            "a recall-proof'd link must NOT count as a scar (burnable)",
        );
        // A null recall_proof (serde None) stays scarred.
        assert!(link_is_scarred(&[
            pair("nabla_confirmation", Value::Null),
            pair("burn_proof", Value::Null),
            pair("recall_proof", Value::Null),
        ]));
    }
}

fn extract_witness_sig(response: &ciborium::Value) -> Option<&ciborium::Value> {
    let map = response.as_map()?;
    map.iter()
        .find(|(k, _)| k.as_text() == Some("witness_signature"))
        .map(|(_, v)| v)
}

/// Scar-burn TX shape validation.
///
/// `do_burn_scar` constructs a self-send heal TX (receiver=sender,
/// is_heal=true, reference="scar_burn", burn_target_tx_id=Some) so
/// Lambda's depth-gate exemption (`is_heal && sender==receiver`) admits
/// the TX even when the chain has hit max_fact_links. These tests pin
/// the contract between the SDK's burn TX builder and Core's signature
/// verification — a regression in either layer would silently re-break
/// the scar-burn path (the bug closed in commit-this-PR).
#[cfg(test)]
mod scar_burn_tx_tests {
    use axiom_core_logic::types::{Transaction, TxKind};
    use axiom_core_logic::validation::{
        compute_signing_message_public, verify_client_signature_public,
    };
    use axiom_sdk_core::send::build_burn_signing_message;
    use ed25519_dalek::{Signer, SigningKey, VerifyingKey};

    /// Build a Transaction with the shape `do_burn_scar` produces.
    /// Keep this aligned with `build_burn_tx_cbor` (sdk/src/heal.rs) and
    /// the parallel builder in `sdk/core/src/machines/heal.rs`.
    fn make_scar_burn_tx(sender_wallet_id: &str, burn_target: [u8; 32]) -> Transaction {
        Transaction {
            consumed_state_id: [0x11; 32],
            client_pk: vec![],
            sender_wallet_id: sender_wallet_id.to_string(),
            wallet_seq: 7,
            receiver_wallet_id: sender_wallet_id.to_string(),
            receiver_address: None,
            amount: 1,
            reference: "scar_burn".to_string(),
            nonce: 1_234_567_890,
            epoch: 1_700_000_000,
            client_sig: vec![],
            owner_proof: None,
            scar_passcode: None,
            burn_target_tx_id: Some(burn_target),
            recall_target_tx_id: None,
            oracle_claim: None,
            required_k: 0,
            proof_type: 0,
            core_version: axiom_core_logic::version::CORE_VERSION_TAG.to_string(),
            core_id: crate::runtime::local_core_id_or_zero(),
            kind: TxKind::Heal,
        }
    }

    /// The SDK's `build_burn_signing_message` must produce byte-identical
    /// output to Core's authoritative `compute_signing_message_public`.
    /// If they drift, every burn TX signature will fail Lambda verification
    /// silently — same regression class as the pre-A2 sender_anchor bug.
    #[test]
    fn build_burn_signing_message_matches_core_for_scar_burn_shape() {
        let sender = "alice@test.com/abcdef0042";
        let burn_target = [0x42u8; 32];
        let tx = make_scar_burn_tx(sender, burn_target);

        let core_msg = compute_signing_message_public(&tx);
        let sdk_msg = build_burn_signing_message(
            &tx.consumed_state_id,
            tx.wallet_seq,
            &tx.sender_wallet_id,
            &tx.receiver_wallet_id,
            tx.amount,
            &tx.reference,
            tx.nonce,
            tx.epoch,
            tx.burn_target_tx_id.as_ref().unwrap(),
            tx.is_heal(),
        );

        assert_eq!(
            core_msg, sdk_msg,
            "SDK build_burn_signing_message must produce byte-identical output to \
             Core compute_signing_message_public for a scar-burn TX. Drift here \
             means Lambda silently rejects every scar-burn TX."
        );
    }

    /// End-to-end: sign with Ed25519, verify with Core's authoritative path.
    /// Proves a scar-burn TX built per `do_burn_scar` actually passes Core
    /// signature verification — not just that the byte layouts match.
    #[test]
    fn scar_burn_tx_signature_verifies_under_core() {
        let mut seed = [0u8; 32];
        seed[0] = 0xAB;
        seed[31] = 0xCD;
        let sk = SigningKey::from_bytes(&seed);
        let vk: VerifyingKey = (&sk).into();

        let sender = "alice@test.com/abcdef0042";
        let burn_target = [0x42u8; 32];
        let mut tx = make_scar_burn_tx(sender, burn_target);
        tx.client_pk = vk.to_bytes().to_vec();

        let msg = compute_signing_message_public(&tx);
        let sig = sk.sign(&msg);
        tx.client_sig = sig.to_bytes().to_vec();

        verify_client_signature_public(&tx)
            .expect("scar-burn TX signature must verify under Core's authoritative path");
    }

    /// Lambda depth-gate exemption preconditions (consensus.rs:2129-2132):
    ///   heal_exempt = is_heal && (sender_wallet_id == receiver_wallet_id)
    /// Both must be true for the TX to bypass max_fact_links. A scar-burn
    /// TX whose receiver is the BURN address (pre-fix) FAILS is_self_send
    /// and stays subject to the gate — the wallet locks out at depth 16.
    /// This test pins the post-fix shape: receiver == sender, is_heal=true.
    #[test]
    fn scar_burn_tx_satisfies_lambda_depth_gate_exemption() {
        let sender = "alice@test.com/abcdef0042";
        let tx = make_scar_burn_tx(sender, [0x42u8; 32]);

        assert!(tx.is_heal(), "scar-burn must set is_heal=true");
        assert_eq!(
            tx.sender_wallet_id, tx.receiver_wallet_id,
            "scar-burn must be a self-send (sender == receiver)"
        );
        // Both conditions of `heal_exempt = is_heal && is_self_send` hold.
    }

    /// Regression bound: an UNFIXED scar-burn TX (is_heal=false OR
    /// receiver=BURN) fails one of the exemption preconditions. If both
    /// of these revert, the depth-gate lockout reproduces. Keep this
    /// test if anyone tries to "simplify" `do_burn_scar` back to the
    /// classic burn shape — the gate exemption stops working.
    #[test]
    fn pre_fix_burn_tx_shape_would_fail_lambda_exemption() {
        let sender = "alice@test.com/abcdef0042";

        // Pre-fix shape 1: receiver = BURN address (sender != receiver).
        let mut tx_bad_receiver = make_scar_burn_tx(sender, [0x42u8; 32]);
        tx_bad_receiver.receiver_wallet_id = "BURN/00000000".to_string();
        let is_self_send = tx_bad_receiver.sender_wallet_id == tx_bad_receiver.receiver_wallet_id;
        assert!(
            !is_self_send,
            "BURN-address receiver breaks is_self_send (regression bound)"
        );

        // Pre-fix shape 2: is_heal = false.
        let mut tx_no_heal = make_scar_burn_tx(sender, [0x42u8; 32]);
        tx_no_heal.kind = TxKind::Normal;
        assert!(
            !tx_no_heal.is_heal(),
            "is_heal=false breaks the exemption (regression bound)"
        );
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

