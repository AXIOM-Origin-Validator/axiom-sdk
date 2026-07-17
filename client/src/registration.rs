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
    /// Number of entries skipped because their backoff window hadn't
    /// elapsed. Reconsidered on the next sweep.
    pub skipped_throttled: u32,
    /// Number of entries the sweep abandoned because the underlying
    /// register call returned `Skipped` (no Nabla addresses configured —
    /// rare; happens in dev environments without Nabla).
    pub skipped_no_nabla: u32,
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
    let (old_state, new_state, sigs_cbor, is_genesis_claim) = {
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
        )
    };

    let witness_sigs = decode_witness_sigs(&sigs_cbor)?;

    retry_one_entry(
        wallet, nabla, nabla_addresses,
        &txid_bytes, &old_state, &new_state, &witness_sigs, is_genesis_claim,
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
    let mut summary = RegistrationSweepSummary::default();

    // Snapshot the pending list — sorted by created_at, oldest first.
    // We need to iterate without holding a borrow on wallet (the retry
    // mutates wallet), so collect the inputs upfront.
    let now = now_unix();
    let mut entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, bool, u64, u32, u64)> = wallet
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
        ))
        .collect();
    entries.sort_by_key(|t| t.5); // by created_at, ascending

    for (txid, old_state, new_state, sigs_cbor, is_genesis_claim, _created_at, attempts, last_attempt_at) in entries {
        let backoff = axiom_sdk_core::wallet::PendingRegistration::backoff_seconds(attempts);
        if now.saturating_sub(last_attempt_at) < backoff {
            summary.skipped_throttled += 1;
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

        match retry_one_entry(
            wallet, nabla, nabla_addresses,
            &txid, &old_state, &new_state, &witness_sigs, is_genesis_claim,
        ) {
            Ok(RegistrationStatus::Confirmed) => {
                summary.succeeded += 1;
            }
            Ok(RegistrationStatus::Pending(_)) => {
                summary.still_pending += 1;
                // Stop sweeping — later entries cannot succeed before
                // this one drains (monotonic SMT). The next sweep cycle
                // (or explicit retry) picks up where we left off.
                break;
            }
            Ok(RegistrationStatus::Skipped) => {
                summary.skipped_no_nabla += 1;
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
        witness_sigs, is_genesis_claim,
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
            is_genesis_claim: false,
            created_at: 100,
            attempts: 3,
            last_attempt_at: 1000,
        };
        // 30s threshold per the backoff table.
        assert!(!entry.is_ready_for_retry(1029));
        assert!(entry.is_ready_for_retry(1030));
    }
}
