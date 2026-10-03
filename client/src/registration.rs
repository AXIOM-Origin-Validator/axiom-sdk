// AXIOM SDK — Supplemental Registration
//
// Public API for retrying Nabla registers that returned Pending after
// validator-layer commit. Spec'd in:
//   - YP §17.9.4.3 Supplemental Registration — Lost-ACK Recovery (NORMATIVE)
//   - YP-SDK §8.4 Supplemental registration (developer-facing semantics)
//
// Two entry points:
//   - `complete_registration(wallet, nabla, addresses, txid_hex)` — explicit
//     client-initiated retry of a single pending entry. Used by front-ends
//     that detect a scarred link and want to retry immediately.
//   - `complete_pending_registrations(wallet, nabla, addresses)` — sweep
//     all pending entries in chronological order. Called automatically at
//     the start of `send()` / `redeem()` / `heal()` (Phase 3).
//
// On a successful supplemental register the entry is dropped from
// `wallet.pending_registrations` and the corresponding FACT chain link's
// `nabla_confirmation` is populated (via
// `nabla::apply_nabla_confirmation_to_link_by_txid`). The wallet's
// scar is cleared without requiring a heal-burn.
//
// Idempotency at the Nabla layer (`nabla/src/registration.rs` step 5d)
// guarantees the retry succeeds even when the original register's ACK
// was lost in transit (Nabla already committed; retry returns
// idempotent ACK with the same fact_confirm_signature).

use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};
use axiom_sdk_core::wallet::Wallet;
use axiom_sdk_core::SdkError;
use axiom_sdk_core::errors::ErrorCode;
use ciborium::Value;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::nabla::{register_with_nabla_supplemental, RegistrationStatus};

/// Summary of a `complete_pending_registrations` sweep. Returned so the
/// caller (auto-sweep at start of send/redeem/heal) can decide whether
/// to surface telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RegistrationSweepSummary {
    /// Number of pending entries the sweep attempted (skipped throttled
    /// entries do NOT count here).
    pub attempted: u32,
    /// Number of entries that returned `Confirmed` and were dropped from
    /// the pending list.
    pub succeeded: u32,
    /// Number of entries that returned `Pending` (transient network
    /// error). Entry stays on the list with bumped attempts/last_attempt_at.
    pub still_pending: u32,
    /// KI#124: tx hexes whose supplemental register drew the mesh's explicit
    /// "conflicting state transition" verdict — the entry's state was consumed
    /// by a DIFFERENT tx, so it can NEVER register. The entry is DROPPED
    /// (head-of-line unblock, mirroring the KI#52 burned-entry drop) and the
    /// caller's burn policy may treat the matching scar as proven-permanent.
    pub permanent_conflicts: Vec<String>,
    /// Number of entries skipped because their backoff window hadn't
    /// elapsed. Reconsidered on the next sweep.
    pub skipped_throttled: u32,
    /// Number of entries the sweep abandoned because the underlying
    /// register call returned `Skipped` (no Nabla addresses configured —
    /// rare; happens in dev environments without Nabla).
    pub skipped_no_nabla: u32,
    /// KI#204: tx hexes whose register drew "conflicting state transition" but
    /// which are ANCESTORS in this wallet's own chain (the chain continues
    /// through them), i.e. links Nabla's KI#68 register-door ADOPT jumped over.
    /// NOT dead siblings: the entry is KEPT (the spec's Backfill, YP §17.9.4.7,
    /// is what confirms it — not built on the Nabla side yet) and the caller's
    /// burn policy must NOT treat the scar as burn-eligible.
    pub awaiting_backfill: Vec<String>,
}

/// Retry the Nabla register for a single pending entry, identified by
/// `txid_hex` (the hex-encoded 32-byte txid stored on the entry).
///
/// Public API — surfaced as `wallet.complete_registration(txid)` per
/// YP-SDK §8.4. Front-ends call this when they detect a scarred link
/// and want to retry immediately rather than waiting for the next
/// outbound op's auto-sweep.
///
/// Returns:
/// - `Ok(RegistrationStatus::Confirmed)` — retry succeeded. Entry
///   dropped from pending list; FACT chain link's `nabla_confirmation`
///   populated. Wallet saved.
/// - `Ok(RegistrationStatus::Pending)` — retry failed transiently.
///   Entry's attempts/last_attempt_at bumped. Caller may retry later
///   (or the next auto-sweep will).
/// - `Ok(RegistrationStatus::Skipped)` — no Nabla addresses available.
///   Entry left untouched.
/// - `Err(SdkError)` — txid not in pending list, or wallet save failed.
pub fn complete_registration<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid_hex: &str,
) -> Result<RegistrationStatus, SdkError> {
    let txid_bytes = hex::decode(txid_hex).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("complete_registration: txid_hex is not valid hex: {}", e),
    ))?;

    // Look up the entry and clone what we need. Drop the immutable
    // borrow before re-entering the wallet to bump attempts / drop the
    // entry on success.
    let (old_state, new_state, sigs_cbor, is_genesis_claim, receipt_cbor, tx_amount, preimage, declared) = {
        let entry = wallet.find_pending_registration(&txid_bytes).ok_or_else(|| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("complete_registration: no pending registration for txid={}", txid_hex),
            )
        })?;
        (
            entry.old_state_id.clone(),
            entry.new_state_id.clone(),
            entry.witness_sigs_cbor.clone(),
            entry.is_genesis_claim,
            entry.receipt_cbor.clone(),
            entry.tx_amount,
            entry.preimage.clone(),
            entry.declared,
        )
    };

    let witness_sigs = decode_witness_sigs(&sigs_cbor)?;

    // KI#185 — ship the receipt the k=3 sigs signed. ForkSettlement wave 2a:
    // an entry without one is an ERROR, not a skeleton register — the skeleton
    // (zeroed commitment inputs) can never pass Nabla's door step 5b′ and no
    // longer even decodes there.
    let receipt = match receipt_cbor.as_ref().map(|b| decode_receipt(b)) {
        Some(Ok(r)) => r,
        _ => {
            return Err(SdkError::fatal(
                ErrorCode::InternalError,
                format!(
                    "complete_registration: entry {} carries no readable canonical receipt — a \
                     skeleton register cannot be verified by Nabla (ForkSettlement wave 2a, door \
                     step 5b′). This transition cannot be re-registered; the escape is the burn.",
                    txid_hex,
                ),
            ));
        }
    };
    retry_one_entry(
        wallet, nabla, nabla_addresses,
        &txid_bytes, &old_state, &new_state, &witness_sigs, is_genesis_claim,
        &receipt,
        // KI#185 follow-on — an entry with no stored amount is unrecoverable by
        // sweep for the same reason a receipt-less one is; the sweep below says
        // so and stops. This public entry point has no "say so once" channel, so
        // it errors rather than sending a register it knows Nabla will refuse.
        tx_amount.ok_or_else(|| SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "complete_registration: entry {} carries no tx_amount (queued before KI#185's                  follow-on fix) — Nabla validates the receipt's fee_breakdown against the                  register's amount, so this retry cannot pass. The escape is the burn.",
                txid_hex,
            ),
        ))?,
        &preimage,
        declared,
    )
}

/// Sweep all pending registrations on the wallet, retrying each in
/// chronological order. Stop on the first entry that returns Pending —
/// later entries cannot register before earlier ones (Nabla's SMT
/// advances monotonically).
///
/// Called by the auto-sweep at the start of `send()` / `redeem()` /
/// `heal()` (Phase 3). Returns a summary so the caller can log or
/// surface telemetry without inspecting wallet state directly.
///
/// Saves the wallet at most once at the end (avoid one save per entry).
/// On a successful retry, the entry is removed and the corresponding
/// FACT link is updated in-memory; the persisted save captures both.
pub fn complete_pending_registrations<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
) -> RegistrationSweepSummary {
    sweep_pending_registrations(wallet, nabla, nabla_addresses, false)
}

/// KI#204 — the sweep a STATE-ADVANCING operation runs first (send, redeem, heal,
/// a burn's closing sweep). Same sweep, one difference: an ordinary entry's retry
/// BACKOFF IS IGNORED.
///
/// Why. Nabla holds ONE head per wallet (KI#52). If this operation advances the
/// wallet while an OLDER transition is still unregistered, the LATER transition
/// registers first, Nabla's register door ADOPTS it (KI#68) and jumps its head
/// OVER the older link — whose own retry is then refused `conflicting state
/// transition` and can never be confirmed. MEASURED, soak `s2r89750690`
/// 2026-09-19: a register failed, the entry was stamped `attempts=1,
/// last_attempt_at=now`, the wallet sent again LESS THAN A SECOND later, the
/// pre-send sweep skipped the entry as throttled (`backoff_seconds(1) == 1`), and
/// six wallets ended by BURNING 500,000 atoms each of legitimately k-witnessed
/// money. The backoff exists so a BACKGROUND sweep does not hammer a failing
/// node; an explicit wallet operation is a natural retry point and the cost of
/// skipping it here is a leapfrog.
///
/// This does NOT refuse the operation if the entry still cannot drain — sending
/// with an unresolved link is a designed path (YPX-001 §1.5.1 scar consent). It
/// only guarantees the retry was actually ATTEMPTED before the wallet moves.
/// RULE 5: convenience for an honest client, nothing more — a client that skips
/// this gains nothing; the ancestor's confirmation is Nabla's to give (Backfill).
pub fn drain_before_state_advance<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
) -> RegistrationSweepSummary {
    sweep_pending_registrations(wallet, nabla, nabla_addresses, true)
}

/// Is this queue entry skipped by its retry backoff on THIS sweep?
///
/// `before_advance` sweeps ignore the backoff for ordinary entries (see
/// `drain_before_state_advance`). An adopted-over ANCESTOR keeps its backoff even
/// then: today's Nabla answers it `conflicting state transition` every time, and
/// retrying it on every single operation would only hammer.
pub(crate) fn sweep_skips_entry(
    now: u64, attempts: u32, last_attempt_at: u64, before_advance: bool, is_ancestor: bool,
) -> bool {
    let throttled = now.saturating_sub(last_attempt_at)
        < axiom_sdk_core::wallet::PendingRegistration::backoff_seconds(attempts);
    throttled && (!before_advance || is_ancestor)
}

/// Does an entry that did NOT confirm stop the sweep for the entries behind it?
///
/// Ordinary entry: YES — Nabla's head advances monotonically, so a later link
/// cannot register before an earlier one; trying would only draw mismatches.
/// Adopted-over ANCESTOR: NO — it is BEHIND a head Nabla already holds, so nothing
/// queued after it is waiting on it, and letting it block them is the head-of-line
/// jam KI#124 had to cure. One stuck item must never render the wallet useless.
pub(crate) fn unconfirmed_entry_blocks_queue(is_ancestor: bool) -> bool {
    !is_ancestor
}

/// KI#204 — is the link `(txid, new_state)` an ANCESTOR in this wallet's own
/// chain, i.e. does the chain CONTINUE through it?
///
/// A FACT chain is linear and k-witnessed link by link: a following link whose
/// `previous_state_id` is this link's `new_state_id` means validators witnessed a
/// LATER transaction consuming that state — Core anchored it to this link's
/// k-signed receipt (`verify_state_anchored`). Such a link is the wallet's real
/// history. When Nabla answers its register with `conflicting state transition`,
/// the cause is that the register door ADOPTED a later head over it (KI#68), NOT
/// that "another tx consumed its state" (KI#124's dead sibling, whose chain does
/// not continue through it). The tip is never an ancestor.
pub(crate) fn is_adopted_over_ancestor(
    chain: &axiom_core_logic::types::FactChain, txid: &[u8], new_state: &[u8],
) -> bool {
    chain.links.iter().enumerate().any(|(i, l)| {
        l.tx_id.as_slice() == txid
            && l.new_state_id.as_slice() == new_state
            && chain.links.get(i + 1)
                .is_some_and(|next| next.previous_state_id.as_slice() == new_state)
    })
}

fn sweep_pending_registrations<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    before_advance: bool,
) -> RegistrationSweepSummary {
    let mut summary = RegistrationSweepSummary::default();
    // Parsed once; `None` (no chain / unparseable) means "no link is a known
    // ancestor", which leaves KI#124's behaviour exactly as it was.
    let chain: Option<axiom_core_logic::types::FactChain> = wallet
        .fact_chain()
        .and_then(|b| ciborium::from_reader(b).ok());

    // Snapshot the pending list — sorted by created_at, oldest first.
    // We need to iterate without holding a borrow on wallet (the retry
    // mutates wallet), so collect the inputs upfront.
    let now = now_unix();
    let mut entries: Vec<(
        Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, bool, u64, u32, u64, Option<Vec<u8>>, Option<u64>,
        axiom_core_logic::nabla_wire::LegPreimage, axiom_sdk_core::wallet::DeclaredAnchor,
    )> = wallet
        .pending_registrations()
        .iter()
        .map(|e| (
            e.txid.clone(),
            e.old_state_id.clone(),
            e.new_state_id.clone(),
            e.witness_sigs_cbor.clone(),
            e.is_genesis_claim,
            e.created_at,
            e.attempts,
            e.last_attempt_at,
            e.receipt_cbor.clone(),
            e.tx_amount,
            e.preimage.clone(),
            e.declared,
        ))
        .collect();
    entries.sort_by_key(|t| t.5); // by created_at, ascending

    for (txid, old_state, new_state, sigs_cbor, is_genesis_claim, _created_at, attempts,
         last_attempt_at, receipt_cbor, tx_amount, preimage, declared) in entries {
        let is_ancestor = chain.as_ref()
            .is_some_and(|c| is_adopted_over_ancestor(c, &txid, &new_state));
        if sweep_skips_entry(now, attempts, last_attempt_at, before_advance, is_ancestor) {
            summary.skipped_throttled += 1;
            if is_ancestor {
                // Still report it: the caller's burn policy reads this list, and a
                // throttled round must not make the scar look burn-eligible.
                summary.awaiting_backfill.push(hex::encode(&txid));
            }
            continue;
        }

        summary.attempted += 1;

        let witness_sigs = match decode_witness_sigs(&sigs_cbor) {
            Ok(v) => v,
            Err(_) => {
                // Corrupt entry — leave it on the list so a human can
                // notice via dump. Don't count as attempted (well, we
                // already did, but mark as still pending).
                summary.still_pending += 1;
                continue;
            }
        };

        // KI#185 — an entry queued before the receipt was stored (or with an
        // unreadable one) can never satisfy Nabla's k=3 receipt verify: its
        // round is over and nothing can rebuild it. Say so once and move on
        // instead of retrying it forever.
        let receipt = match receipt_cbor.as_ref().map(|b| decode_receipt(b)) {
            Some(Ok(r)) => r,
            Some(Err(e)) => {
                eprintln!(
                    "[sweep] entry {}… carries an unreadable receipt ({}) — unrecoverable by sweep (KI#185); \
                     the escape is the burn.",
                    hex::encode(&txid[..txid.len().min(4)]), e.message,
                );
                summary.still_pending += 1;
                break;
            }
            None => {
                eprintln!(
                    "[sweep] entry {}… has NO stored receipt (queued before KI#185) — unrecoverable by \
                     sweep: Nabla verifies the k=3 receipt, and the skeleton cannot pass. The escape is the burn.",
                    hex::encode(&txid[..txid.len().min(4)]),
                );
                summary.still_pending += 1;
                break;
            }
        };

        // KI#185 follow-on — the receipt alone is not enough: Nabla checks the
        // receipt's fee_breakdown AGAINST the register's declared amount, so an
        // entry that does not remember its amount cannot be retried either.
        let tx_amount = match tx_amount {
            Some(a) => a,
            None => {
                eprintln!(
                    "[sweep] entry {}… has a receipt but NO stored tx_amount (queued before the \
                     KI#185 follow-on fix) — Nabla validates the receipt's fee_breakdown against \
                     the register's amount, so this retry cannot pass. The escape is the burn.",
                    hex::encode(&txid[..txid.len().min(4)]),
                );
                summary.still_pending += 1;
                break;
            }
        };

        match retry_one_entry(
            wallet, nabla, nabla_addresses,
            &txid, &old_state, &new_state, &witness_sigs, is_genesis_claim,
            &receipt, tx_amount, &preimage, declared,
        ) {
            Ok(RegistrationStatus::Confirmed) => {
                summary.succeeded += 1;
            }
            Ok(RegistrationStatus::Pending(_)) => {
                summary.still_pending += 1;
                // KI#204: nodes answer an adopted-over link in TWO ways — some
                // `conflicting state transition`, some a plain state mismatch,
                // which arrives here as Pending (MEASURED in the KI#204 gate's first
                // run: `attempted=1 succeeded=0 still_pending=1`, and the scar then
                // looked burn-eligible for that round). An ANCESTOR whose retry did
                // not confirm is reported whichever answer it drew.
                if is_ancestor {
                    summary.awaiting_backfill.push(hex::encode(&txid));
                    // ⚠ DO NOT `break` for an ancestor (the owner, 2026-09-19: "forcing
                    // the user to register in order is wrong" — one stuck item must
                    // never render the wallet useless). The stop-on-first-failure
                    // rule below exists because Nabla's head advances monotonically,
                    // so a LATER entry cannot register before an EARLIER one — but an
                    // adopted-over ancestor is BEHIND a head Nabla already holds: the
                    // entries after it are not waiting on it. Breaking here was a
                    // head-of-line jam (KI#124's shape) I shipped the same morning.
                }
                if !unconfirmed_entry_blocks_queue(is_ancestor) {
                    continue;
                }
                // Stop sweeping — later entries cannot succeed before
                // this one drains (monotonic SMT). The next sweep cycle
                // (or explicit retry) picks up where we left off.
                break;
            }
            Ok(RegistrationStatus::Skipped) => {
                summary.skipped_no_nabla += 1;
                break;
            }
            // KI#124 (2026-08-28): the supplemental path NOW emits Refused
            // for the mesh's explicit conflicting-transition verdict — a
            // PERMANENT no. Drop the entry (it can never register; keeping it
            // blocks every entry behind it) and surface the txid. Any other
            // Refused stays terminal-conservative.
            Ok(RegistrationStatus::Refused(r)) => {
                if r.starts_with("PERMANENT_CONFLICT") && is_ancestor {
                    // KI#204 — NOT a dead sibling. The chain continues through this
                    // link, so "conflicting state transition" here means Nabla's
                    // register door adopted a LATER head over it. Dropping the
                    // entry (KI#124) is what left six wallets with no exit but the
                    // burn. Keep it: Backfill (YP §17.9.4.7) is what confirms it.
                    // Bump the backoff by hand — `retry_one_entry` only does that
                    // for Pending — and move on; the entries behind it are LATER
                    // links and are not blocked by a head that already moved past.
                    let at = now_unix();
                    if let Some(e) = wallet.pending_registration_mut(&txid) {
                        e.attempts = e.attempts.saturating_add(1);
                        e.last_attempt_at = at;
                    }
                    let _ = wallet.save();
                    summary.awaiting_backfill.push(hex::encode(&txid));
                    eprintln!(
                        "[sweep] entry {}… is an ANCESTOR of this wallet's own chain — Nabla \
                         adopted a later head over it (KI#68) and now answers 'conflicting \
                         state transition'. NOT a dead sibling: KEPT, NOT burn-eligible; it \
                         needs Nabla's Backfill (KI#204).",
                        hex::encode(&txid[..txid.len().min(4)]),
                    );
                    continue;
                }
                if r.starts_with("PERMANENT_CONFLICT") {
                    summary.permanent_conflicts.push(hex::encode(&txid));
                    wallet.remove_pending_registration(&txid);
                    let _ = wallet.save();
                    eprintln!(
                        "[sweep] dropped PERMANENTLY-CONFLICTED entry {}… — mesh \
                         verdict says its state was consumed by another tx; the \
                         scar is burn-eligible and the queue is unblocked (KI#124).",
                        hex::encode(&txid[..txid.len().min(4)]),
                    );
                    continue;
                }
                summary.still_pending += 1;
                break;
            }
            Err(_) => {
                summary.still_pending += 1;
                break;
            }
        }
    }

    summary
}

// ── Internals ─────────────────────────────────────────────────────

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// KI#185 — the entry's stored canonical `Receipt`.
fn decode_receipt(cbor: &[u8]) -> Result<axiom_core_logic::types::Receipt, SdkError> {
    ciborium::from_reader(cbor).map_err(|e| SdkError::fatal(
        ErrorCode::InternalError,
        format!("pending registration: stored receipt is not a Receipt: {e}"),
    ))
}

fn decode_witness_sigs(cbor: &[u8]) -> Result<Vec<Value>, SdkError> {
    ciborium::from_reader::<Value, _>(cbor)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("decode pending witness_sigs_cbor: {}", e),
        ))
        .and_then(|v| match v {
            Value::Array(arr) => Ok(arr),
            other => Err(SdkError::fatal(
                ErrorCode::InternalError,
                format!("pending witness_sigs_cbor is not Array: {:?}", other),
            )),
        })
}

/// Call register_with_nabla(_genesis), update pending list + FACT link
/// based on result. Internal helper shared by `complete_registration`
/// and the sweep loop. Saves the wallet on Confirmed.
fn retry_one_entry<S: Storage, P: Platform, N: NablaTransport>(
    wallet: &mut Wallet<S, P>,
    nabla: &N,
    nabla_addresses: &[String],
    txid: &[u8],
    old_state: &[u8],
    new_state: &[u8],
    witness_sigs: &[Value],
    is_genesis_claim: bool,
    // KI#185 — the canonical Receipt stored with the entry: the retry must ship
    // the same receipt the k=3 signatures signed, or Nabla refuses it.
    canonical_receipt: &axiom_core_logic::types::Receipt,
    // KI#185 follow-on — the amount stored with the entry, matching the receipt.
    tx_amount: u64,
    // ForkSettlement wave 2a — the leg stored with the entry.
    preimage: &axiom_core_logic::nabla_wire::LegPreimage,
    // KI#232 — the anchor stored with the entry.
    declared: axiom_sdk_core::wallet::DeclaredAnchor,
) -> Result<RegistrationStatus, SdkError> {
    // Supplemental register: the fetched conf attaches DIRECTLY to the
    // link matching `txid` inside `register_with_nabla_supplemental`
    // (binding-verified splice) — the chain tip is never touched, and
    // Confirmed is returned ONLY once the conf actually landed on that
    // link. The previous tip-write-then-relocate dance here either LOST
    // the conf (the tip splice refused a non-binding conf, rejecting the
    // whole set_fact_chain — and the conf existed nowhere else) or
    // clobbered a newer tip conf on restore, while still dropping the
    // pending entry → permanently unresolvable link. See
    // project_supplemental_conf_sig_failure (2026-07-11).
    let status = register_with_nabla_supplemental(
        wallet, nabla, nabla_addresses, txid, old_state, new_state,
        witness_sigs, is_genesis_claim, canonical_receipt, tx_amount, preimage, declared,
    );

    match status {
        RegistrationStatus::Confirmed => {
            // Conf verified + attached to the entry's link. Drop the entry.
            wallet.remove_pending_registration(txid);

            wallet.save().map_err(|e| SdkError::fatal(
                ErrorCode::InternalError,
                format!("complete_registration: wallet.save failed after Confirmed: {}",
                        e.message),
            ))?;
            Ok(RegistrationStatus::Confirmed)
        }
        RegistrationStatus::Pending(reason) => {
            // Bump attempts + last_attempt_at on the entry. Find by txid
            // and mutate in place (pending_registration_mut returns
            // Option<&mut PendingRegistration>).
            let now = now_unix();
            if let Some(entry) = wallet.pending_registration_mut(txid) {
                entry.attempts = entry.attempts.saturating_add(1);
                entry.last_attempt_at = now;
            }
            wallet.save().map_err(|e| SdkError::fatal(
                ErrorCode::InternalError,
                format!("complete_registration: wallet.save failed after Pending: {}",
                        e.message),
            ))?;
            Ok(RegistrationStatus::Pending(reason))
        }
        RegistrationStatus::Skipped => {
            // No Nabla addresses available — leave entry untouched, don't
            // bump attempts (the failure isn't the entry's fault).
            Ok(RegistrationStatus::Skipped)
        }
        // Does not fire on the supplemental path (a state-conflict keeps the
        // needs_resync + Pending behavior). Surface it verbatim if it ever does.
        RegistrationStatus::Refused(reason) => Ok(RegistrationStatus::Refused(reason)),
    }
}


// ── Tests ─────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axiom_sdk_core::wallet::PendingRegistration;

    #[test]
    fn sweep_summary_default_is_all_zero() {
        let s = RegistrationSweepSummary::default();
        assert_eq!(s.attempted, 0);
        assert_eq!(s.succeeded, 0);
        assert_eq!(s.still_pending, 0);
        assert_eq!(s.skipped_throttled, 0);
        assert_eq!(s.skipped_no_nabla, 0);
    }

    #[test]
    fn decode_witness_sigs_roundtrip() {
        // The pending entry stores Vec<ciborium::Value> CBOR-encoded as
        // a single byte blob. decode_witness_sigs MUST roundtrip cleanly
        // for the retry path to work.
        let original: Vec<Value> = vec![
            Value::Map(vec![
                (Value::Text("signature".into()), Value::Bytes(vec![0x01; 64])),
            ]),
            Value::Map(vec![
                (Value::Text("signature".into()), Value::Bytes(vec![0x02; 64])),
            ]),
        ];

        let mut buf = Vec::new();
        ciborium::into_writer(&Value::Array(original.clone()), &mut buf).unwrap();

        let decoded = decode_witness_sigs(&buf).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_witness_sigs_rejects_non_array() {
        // Defensive: if the stored CBOR is corrupt (single Map instead
        // of Array), decode_witness_sigs returns Err rather than silently
        // proceeding with empty sigs.
        let mut buf = Vec::new();
        ciborium::into_writer(&Value::Map(vec![]), &mut buf).unwrap();
        let err = decode_witness_sigs(&buf).unwrap_err();
        assert!(err.message.contains("not Array"), "got: {}", err.message);
    }

    /// KI#185 — the entry must carry the canonical Receipt, and it must survive
    /// the round trip the wallet file makes. Without it the retry ships the
    /// skeleton K3Receipt and Nabla refuses: "invalid k=3 receipt: signature
    /// verification failed" (every sweep of soak_r15 and soak_r16).
    #[test]
    fn a_queued_entry_carries_the_receipt_the_signatures_signed() {
        let receipt = axiom_core_logic::types::Receipt {
            txid: [7u8; 32],
            state_hash: [8u8; 32],
            produced_state_id: [9u8; 32],
            new_wallet_seq: 17,
            commitment_hash: [10u8; 32],
            sdid: [0u8; 32],
            lineage_hash: [0u8; 32],
            core_version: "test".into(),
            core_id: [0u8; 32],
            witness_sigs: Vec::new(),
            epoch: 42,
            fact_proof: None,
            required_k: 3,
            receipt_commitment: [11u8; 32],
            fee_breakdown: Vec::new(),
            is_dev_class: false,
            oods_flag: None,
            confidence_index: None,
            sender_state: None,
        };
        let mut receipt_cbor = Vec::new();
        ciborium::into_writer(&receipt, &mut receipt_cbor).unwrap();

        let entry = PendingRegistration {
            txid: vec![0xAA; 32],
            old_state_id: vec![0; 32],
            new_state_id: vec![1; 32],
            witness_sigs_cbor: vec![0x80],
            receipt_cbor: Some(receipt_cbor),
            tx_amount: Some(4_200),
            is_genesis_claim: false,
            created_at: 100,
            attempts: 1,
            last_attempt_at: 100,
            // W7e-a: a redeem leg carries its RedeemPreimage (fixture values
            // mirroring the entry; this test checks the receipt round trip).
            preimage: axiom_core_logic::nabla_wire::LegPreimage::Redeem { redeem: axiom_core_logic::types::RedeemPreimage {
                cheque_txid: [0xAA; 32], receiver_pk: [0x11; 32], new_balance: 4_200,
                new_state_id: [1; 32], consumed_state_id: [0; 32],
            }, cheque: axiom_core_logic::types::OriginRecord { preimage: axiom_core_logic::types::WitnessPreimage { consumed_state_id: [0; 32], client_pk: [0x22; 32], wallet_seq: 1, receiver_wallet_id: Default::default(), amount: 0, nonce: 0 }, epoch: 0, kind: axiom_core_logic::types::LegKind::Send } /* KI#241 F-2: fixture origin, never verified here */ },
            declared: axiom_sdk_core::wallet::DeclaredAnchor { balance: 0, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT },
        };
        // Survives the wallet file's own CBOR round trip.
        let mut buf = Vec::new();
        ciborium::into_writer(&entry, &mut buf).unwrap();
        let back: PendingRegistration = ciborium::from_reader(buf.as_slice()).unwrap();
        let stored = decode_receipt(back.receipt_cbor.as_ref().expect("receipt kept")).unwrap();
        assert_eq!(stored.new_wallet_seq, 17, "the retry ships the REAL wallet_seq, not the skeleton's 0");
        assert_eq!(stored.commitment_hash, [10u8; 32]);
        assert_eq!(stored.state_hash, [8u8; 32]);
        // KI#185 follow-on: the amount rides with the receipt. Nabla checks the
        // receipt's fee_breakdown AGAINST the register's amount, so a retry that
        // remembers one and not the other is refused — as a signature failure.
        assert_eq!(back.tx_amount, Some(4_200), "the retry declares the SAME amount as the first attempt");

        // An entry from before this field decodes as None — the sweep reports it
        // as unrecoverable instead of retrying a receipt it cannot rebuild.
        let older = r#"{}"#; // shape-independent: the field is serde(default)
        let _ = older;
        assert!(decode_receipt(&[0xFF, 0x00]).is_err(), "garbage receipt bytes are refused, not shipped");
    }

    #[test]
    fn pending_registration_backoff_drives_sweep_throttling() {
        // Confirm the sweep's throttling logic matches
        // PendingRegistration::backoff_seconds. Build a synthetic entry
        // with attempts=3 (→ 30s backoff). At now = last+29s, throttled.
        // At now = last+30s, ready.
        let entry = PendingRegistration {
            txid: vec![0xAA; 32],
            old_state_id: vec![0; 32],
            new_state_id: vec![1; 32],
            witness_sigs_cbor: vec![0x80], // empty Array
            receipt_cbor: None,
            tx_amount: None,
            is_genesis_claim: false,
            created_at: 100,
            attempts: 3,
            last_attempt_at: 1000,
            preimage: axiom_core_logic::nabla_wire::LegPreimage::Redeem { redeem: axiom_core_logic::types::RedeemPreimage {
                cheque_txid: [0xAA; 32], receiver_pk: [0x11; 32], new_balance: 0,
                new_state_id: [1; 32], consumed_state_id: [0; 32],
            }, cheque: axiom_core_logic::types::OriginRecord { preimage: axiom_core_logic::types::WitnessPreimage { consumed_state_id: [0; 32], client_pk: [0x22; 32], wallet_seq: 1, receiver_wallet_id: Default::default(), amount: 0, nonce: 0 }, epoch: 0, kind: axiom_core_logic::types::LegKind::Send } /* KI#241 F-2: fixture origin, never verified here */ },
            declared: axiom_sdk_core::wallet::DeclaredAnchor { balance: 0, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT },
        };
        // 30s threshold per the backoff table.
        assert!(!entry.is_ready_for_retry(1029));
        assert!(entry.is_ready_for_retry(1030));
    }
}

#[cfg(test)]
mod ki204_tests {
    //! KI#204 — never leapfrog a queued registration, and never call an ANCESTOR
    //! of the wallet's own chain a dead sibling.
    use super::*;
    use axiom_core_logic::types::{FactChain, FactLink};

    fn link(tx: u8, prev: u8, new: u8) -> FactLink {
        FactLink {
            tx_id: [tx; 32], previous_state_id: [prev; 32], new_state_id: [new; 32],
            amount: 500_000, required_k: 3, tick: 0, witnesses: Vec::new(),
            nabla_confirmation: None, burn_proof: None, burn_target_tx_id: None,
            sender_anchor: None, is_dev_class: false, recall_proof: None,
            out_of_order_confirmation: None,
            inherited_scar_txids: Vec::new(), inherited_scar_resolutions: Vec::new(),
            receiver_witness: None,
        }
    }
    fn chain(links: Vec<FactLink>) -> FactChain {
        let mut c = FactChain::new();
        c.links = links;
        c
    }

    /// THE MEASURED TRAP: `attempts=1, last_attempt_at=now`, the wallet sends again
    /// inside the 1 s backoff. A BACKGROUND sweep skips it; the sweep a
    /// state-advancing op runs must NOT.
    #[test]
    fn a_state_advancing_sweep_ignores_the_backoff_a_background_sweep_honours() {
        let (now, attempts, last) = (1_000, 1, 1_000); // same second => throttled
        assert!(sweep_skips_entry(now, attempts, last, false, false), "background: throttled");
        assert!(!sweep_skips_entry(now, attempts, last, true, false),
            "before a state advance the retry MUST be attempted — skipping it is the leapfrog");
        // …and once the backoff has elapsed nobody skips.
        assert!(!sweep_skips_entry(now + 1, attempts, last, false, false));
    }

    /// An adopted-over ancestor keeps its backoff even on a forced sweep: today's
    /// Nabla refuses it every time, so retrying per-operation only hammers.
    #[test]
    fn an_ancestor_keeps_its_backoff_even_before_a_state_advance() {
        assert!(sweep_skips_entry(1_000, 4, 900, true, true), "attempts=4 => 300 s, 100 s elapsed");
        assert!(!sweep_skips_entry(1_300, 4, 900, true, true), "elapsed => retried");
    }

    /// One stuck ancestor must not jam the queue behind it; an ordinary entry
    /// still does (monotonic head).
    #[test]
    fn an_unconfirmed_ancestor_does_not_block_the_entries_behind_it() {
        assert!(!unconfirmed_entry_blocks_queue(true), "an ancestor must NOT block the queue");
        assert!(unconfirmed_entry_blocks_queue(false), "an ordinary entry still does");
    }

    /// The chain CONTINUES through the link => real history Nabla adopted over.
    #[test]
    fn the_chain_continuing_through_a_link_makes_it_an_ancestor() {
        // db28(0x05) -> 3004(0x06) [tx A] -> f791(0x07) [tx B]   (the soak's _028)
        let c = chain(vec![link(0x01, 0x04, 0x05), link(0xA0, 0x05, 0x06), link(0xB0, 0x06, 0x07)]);
        assert!(is_adopted_over_ancestor(&c, &[0xA0; 32], &[0x06; 32]));
    }

    /// The TIP is never an ancestor — nothing was built on it. KI#124's
    /// dead-sibling handling must stay exactly as it was for it.
    #[test]
    fn the_tip_is_not_an_ancestor() {
        let c = chain(vec![link(0x01, 0x04, 0x05), link(0xA0, 0x05, 0x06)]);
        assert!(!is_adopted_over_ancestor(&c, &[0xA0; 32], &[0x06; 32]));
    }

    /// The queue entry must MATCH the chain's link: same txid AND same produced
    /// state. A sibling that consumed the same old state but produced a DIFFERENT
    /// state is not the link the chain continues through.
    #[test]
    fn a_sibling_producing_a_different_state_is_not_an_ancestor() {
        let c = chain(vec![link(0x01, 0x04, 0x05), link(0xA0, 0x05, 0x06), link(0xB0, 0x06, 0x07)]);
        assert!(!is_adopted_over_ancestor(&c, &[0xA0; 32], &[0x66; 32]), "same txid, other state");
        assert!(!is_adopted_over_ancestor(&c, &[0xEE; 32], &[0x06; 32]), "other txid, same state");
        assert!(!is_adopted_over_ancestor(&chain(vec![]), &[0xA0; 32], &[0x06; 32]), "empty chain");
    }
}
