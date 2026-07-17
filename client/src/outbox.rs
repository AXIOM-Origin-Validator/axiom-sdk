//! Outbox file format — the SDK ↔ transport contract.
//!
//! The SDK writes a complete RFC 5321 email (including To/From headers
//! and a CBOR-encoded UMP payload as the body) to
//! `<wallet.dir()>/outbox/new/<unix_micros>.<uuid>.eml`. The atomic
//! tmp+rename guarantees a transport carrier never reads a partially-
//! written file. After the file appears in `new/`, it's the carrier's
//! to ship — see `axiom-sdk-transports::kiddo::Carrier` for the
//! reference SMTP shipper.
//!
//! The SDK never opens a network connection to ship these files; that
//! belongs to the transport layer (see
//! `docs/AXIOM_DESIGN_TransportLayer.md`).
//!
//! Filename grammar:
//!
//! ```text
//! <unix_micros>.<uuid_v4>.eml
//! ──┬─────────  ──┬─────  ──┬──
//!   │             │         └ extension — RFC 5321 email
//!   │             └ uniqueness within microsecond
//!   └ ordering — name-sorted scan = oldest first
//! ```
//!
//! Carriers process in name order by default. Sorting in lexical
//! order = sorting by emission time = standard FIFO behavior.

use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use axiom_sdk_core::traits::Storage;
use axiom_sdk_core::{ErrorCode, SdkError, SdkResult};

/// Write an RFC 5321 email atomically to the wallet's outbox.
///
/// `wallet_dir`: the wallet's working directory (the same one returned
/// by `Wallet::dir()`). Must exist; we create the `outbox/new/` and
/// `outbox/tmp/` subdirectories lazily.
///
/// `email_bytes`: a complete RFC 5321 message including To: and From:
/// headers. The carrier parses the envelope from the headers when it
/// ships, so the SDK does NOT pass envelope addresses separately — the
/// truth is in the email body.
///
/// Returns the filename (without path prefix) so callers that want
/// to log or correlate know what just landed in the outbox.
pub fn write_outbox_eml<S: Storage>(
    storage: &S,
    wallet_dir: &str,
    email_bytes: &[u8],
) -> SdkResult<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("system clock before epoch: {}", e),
        ))?
        .as_micros();

    let filename = format!("{}.{}.eml", now, Uuid::new_v4());

    storage.mkdir_p(&format!("{}/outbox/new", wallet_dir))?;
    storage.mkdir_p(&format!("{}/outbox/tmp", wallet_dir))?;

    // CRITICAL: write to outbox/tmp/ FIRST, then rename to outbox/new/.
    // The previous write_atomic-direct-to-new path put the `*.tmp.<pid>`
    // file inside `outbox/new/` (same parent as the rename target),
    // which raced with the Carrier (kiddo.rs) — Carrier scans
    // `outbox/new/`, reads the partial tmp file (or fails parse_envelope),
    // deletes it on success/quarantine, and then the SDK's rename hits
    // "No such file or directory". Maildir tmp/new separation exists
    // exactly to avoid this race; we have to use it.
    let tmp_path = format!("{}/outbox/tmp/{}", wallet_dir, filename);
    let final_path = format!("{}/outbox/new/{}", wallet_dir, filename);
    storage.write_atomic(&tmp_path, email_bytes)?;
    storage.rename(&tmp_path, &final_path)?;

    Ok(filename)
}
