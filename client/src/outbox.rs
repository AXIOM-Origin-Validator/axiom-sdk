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
//!
//! **The carrier sidecar (2026-09-13, `AXIOM_DESIGN_CarrierHandoff.md` §9.3).**
//! For an envelope addressed to a known validator, `write_outbox_eml_for`
//! also writes `<same stem>.carriers` — JSON `{"validator_id": "<hex>",
//! "carriers": ["email:…", "tot:…"]}`, the validator's advertised carriers
//! from the SDK's table — so a transport can choose HOW to move the
//! envelope without linking the SDK (`AXIOM_DESIGN_CarrierBoundary.md`
//! §4.4). It is a SIDECAR, never a header: a header ships, and YPX-023
//! rule 1 forbids client-facing traffic that identifies the protocol; the
//! sidecar never leaves the disk. Written BEFORE the `.eml` so any transport
//! that sees the envelope can rely on it. A transport must skip it in the
//! scan (it is not an envelope) and move it with its `.eml`.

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

/// `write_outbox_eml` plus the carrier sidecar (module doc). `carriers` are
/// the target validator's advertised URIs; an empty list writes no sidecar,
/// which a transport reads as "email, as before".
pub fn write_outbox_eml_for<S: Storage>(
    storage: &S,
    wallet_dir: &str,
    validator_id: &[u8; 32],
    carriers: &[String],
    email_bytes: &[u8],
) -> SdkResult<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| SdkError::fatal(
            ErrorCode::InternalError,
            format!("system clock before epoch: {}", e),
        ))?
        .as_micros();
    let stem = format!("{}.{}", now, Uuid::new_v4());

    storage.mkdir_p(&format!("{}/outbox/new", wallet_dir))?;
    storage.mkdir_p(&format!("{}/outbox/tmp", wallet_dir))?;

    if !carriers.is_empty() {
        let sidecar = format!(
            "{{\"validator_id\":\"{}\",\"carriers\":[{}]}}\n",
            hex::encode(validator_id),
            carriers.iter()
                .map(|c| format!("\"{}\"", c.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect::<Vec<_>>().join(","),
        );
        let tmp = format!("{}/outbox/tmp/{}.carriers", wallet_dir, stem);
        let fin = format!("{}/outbox/new/{}.carriers", wallet_dir, stem);
        storage.write_atomic(&tmp, sidecar.as_bytes())?;
        storage.rename(&tmp, &fin)?;
    }
    let filename = format!("{}.eml", stem);
    let tmp_path = format!("{}/outbox/tmp/{}", wallet_dir, filename);
    let final_path = format!("{}/outbox/new/{}", wallet_dir, filename);
    storage.write_atomic(&tmp_path, email_bytes)?;
    storage.rename(&tmp_path, &final_path)?;
    Ok(filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_lands_beside_the_envelope_and_only_when_carriers_are_known() {
        let dir = std::env::temp_dir().join(format!("axiom_outbox_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.to_str().unwrap();
        let st = crate::FsStorage::new();
        let vid = [0xABu8; 32];
        let name = write_outbox_eml_for(&st, d, &vid,
            &["email:alpha@trustmesh.org".to_string(), "tot:h:7400".to_string()],
            b"From: a\r\nTo: b\r\n\r\nx\r\n").unwrap();
        let stem = name.strip_suffix(".eml").unwrap();
        let side = std::fs::read_to_string(format!("{}/outbox/new/{}.carriers", d, stem)).unwrap();
        assert!(side.contains(&hex::encode(vid)) && side.contains("tot:h:7400"), "{side}");
        assert!(std::path::Path::new(&format!("{}/outbox/new/{}", d, name)).exists());
        // no carriers known -> no sidecar
        let name2 = write_outbox_eml_for(&st, d, &vid, &[], b"x").unwrap();
        let stem2 = name2.strip_suffix(".eml").unwrap();
        assert!(!std::path::Path::new(&format!("{}/outbox/new/{}.carriers", d, stem2)).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
