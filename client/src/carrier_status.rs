//! Carrier status — the SDK half of `docs/AXIOM_DESIGN_CarrierHandoff.md`.
//!
//! **What it is for.** The SDK consumes an inbound message and then deletes the
//! file (`poll_inbox_for_response`, `send.rs`). The agent that delivered that
//! file — AxiomKiddo, the soak's KIDDO, a `tests/` drainer — cannot tell
//! "consumed" from "crashed" from "wiped by another tool", because all three
//! look like *gone*. So it can never know whether dropping its server-side copy
//! is safe, and today's answer is to delete unconditionally. This module is the
//! missing fact: one append-only line per consumed message.
//!
//! **The contract (design §2, §4).** The arrow is one-way. The SDK publishes a
//! file in the wallet dir and knows nothing about Kiddo, POP3, UIDLs or SMTP;
//! the agent reads it and never writes it. That is why this is a file and not an
//! IPC call — every agent reads the same artifact and none of them links the SDK.
//!
//! **Keyed on the AGENT's filename**, which the agent chose when it wrote
//! `inbox/new/<name>`, and which it maps back to its own UIDL privately. So the
//! SDK never learns the word UIDL and the agent never parses a protocol byte.
//! Deliberately NOT keyed on the `request_id` in the Subject: that would publish
//! protocol identifiers the agent has no business holding.
//!
//! **Never put txids, cheque ids, wallet ids, amounts or addresses in here.** The
//! filename is sufficient and leaks nothing the agent did not itself write.
//!
//! **Fail-closed (design §7).** Every write is best-effort and never fails the
//! caller's operation. A missing, truncated or unreadable status file means the
//! agent treats each message as unknown and KEEPS it: lost status costs disk,
//! never mail.
//!
//! Protocol surface: none. No validator ever sees this file.

use axiom_sdk_core::errors::SdkResult;
use axiom_sdk_core::traits::Storage;

/// Size cap for the status file. Past this, the OLDEST whole lines are dropped.
///
/// Bounded on purpose: maildir-spec `cur/` retention was removed from the poll
/// path precisely because it "accumulated unbounded under load (~280 MB/hr at
/// 50-wallet soak)" (`send.rs`), and an append-only status file is the same
/// mistake waiting to happen. 64 KiB is ~700 entries — far more history than an
/// agent polling every few seconds needs, since it only asks about messages it
/// delivered and has not yet resolved.
///
/// Rotation is the SDK's job ALONE. The agent must never be required to ack an
/// entry so it can be pruned — the moment pruning waits on the agent, the
/// dependency arrow points both ways.
const MAX_BYTES: usize = 64 * 1024;

/// `<walletDir>/carrier/status.jsonl`.
pub(crate) fn status_path(wallet_dir: &str) -> String {
    format!("{}/carrier/status.jsonl", wallet_dir)
}

/// Consume one inbound maildir file: delete it, then record `consumed`.
///
/// **Order is deliberate.** Remove first: if the process dies between the two
/// steps the entry is ABSENT, the agent keeps its server copy, and the only cost
/// is a redundant copy on the server. Recording first would claim "consumed" for
/// a file that might still be sitting in `inbox/new`.
///
/// The removal is the caller's contract and propagates; the record does not —
/// a status write must never fail an operation that already succeeded.
pub(crate) fn consume_inbound<S: Storage>(
    storage: &S,
    wallet_dir: &str,
    file_path: &str,
    file_name: &str,
) -> SdkResult<()> {
    storage.remove(file_path)?;
    record_consumed(storage, wallet_dir, file_name);
    Ok(())
}

/// Append `{"file":…,"verdict":"consumed","at":…}`. Best-effort by design.
pub(crate) fn record_consumed<S: Storage>(storage: &S, wallet_dir: &str, file_name: &str) {
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // serde_json, not format!, so a filename containing a quote or a backslash
    // cannot produce a line the agent's parser splits differently than we meant.
    let line = serde_json::json!({
        "file": file_name,
        "verdict": "consumed",
        "at": at,
    })
    .to_string();
    let _ = append_bounded(storage, wallet_dir, &line);
}

/// Append one line, trimming whole lines off the FRONT to stay under the cap.
///
/// `Storage` has no append (`read` + `write_atomic` is the whole surface), and
/// adding one would mean changing every platform implementation — FFI, wasm,
/// python, soak — for a file that is capped at 64 KiB. Read-modify-write is the
/// right trade here, not a trait change.
fn append_bounded<S: Storage>(storage: &S, wallet_dir: &str, line: &str) -> SdkResult<()> {
    let path = status_path(wallet_dir);
    let mut buf = storage.read(&path)?.unwrap_or_default();
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');

    if buf.len() > MAX_BYTES {
        // Drop from the front at a line boundary — never leave a half line, or
        // the agent's first parse of the file fails on a fragment.
        let cut = buf.len() - MAX_BYTES / 2;
        let start = buf[cut..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| cut + i + 1)
            .unwrap_or(buf.len());
        buf = buf[start..].to_vec();
    }

    // The parent dir may not exist yet (wallets created before this module).
    storage.mkdir_p(&format!("{}/carrier", wallet_dir))?;
    storage.write_atomic(&path, &buf)
}

/// Read back `(file, verdict)` pairs, oldest first.
///
/// For tests and diagnostics only — the real consumers are agents, which are not
/// Rust and read the file directly. Unparseable lines are SKIPPED, not an error:
/// a torn tail must never make the whole file unreadable.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn read_entries<S: Storage>(storage: &S, wallet_dir: &str) -> Vec<(String, String)> {
    let raw = match storage.read(&status_path(wallet_dir)) {
        Ok(Some(b)) => b,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&raw)
        .lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).ok()?;
            Some((
                v.get("file")?.as_str()?.to_string(),
                v.get("verdict")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_storage::FsStorage;

    fn tmp_wallet(tag: &str) -> (FsStorage, String) {
        let dir = std::env::temp_dir().join(format!(
            "axiom_carrier_status_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("maildir/inbox/new")).unwrap();
        (FsStorage::new(), dir.to_str().unwrap().to_string())
    }

    /// The agent asks one question — "may I delete MY file?" — so the entry must
    /// name the file the AGENT wrote and say what happened to it. Asserting the
    /// VALUES, not merely that a file appeared: a recorder that wrote the wrong
    /// name, or no verdict, would pass a file-exists check and strand every
    /// message as unknown.
    #[test]
    fn records_the_agents_filename_and_the_verdict() {
        let (s, dir) = tmp_wallet("records");
        record_consumed(&s, &dir, "1757568000.42.kiddo");
        assert_eq!(
            read_entries(&s, &dir),
            vec![("1757568000.42.kiddo".to_string(), "consumed".to_string())],
        );
    }

    /// The check must be capable of FAILING: a message that was never recorded
    /// must be absent. Without this, a `read_entries` that returned every file in
    /// the maildir would satisfy the test above.
    #[test]
    fn a_message_that_was_never_consumed_has_no_entry() {
        let (s, dir) = tmp_wallet("absent");
        record_consumed(&s, &dir, "delivered-and-consumed");
        let files: Vec<String> = read_entries(&s, &dir).into_iter().map(|(f, _)| f).collect();
        assert!(files.contains(&"delivered-and-consumed".to_string()));
        assert!(
            !files.contains(&"delivered-but-still-needed".to_string()),
            "only consumed messages may appear — anything else tells an agent to \
             delete a server copy the wallet never used",
        );
    }

    /// Design §7: a wallet with no status file reads as "nothing is known", which
    /// is what makes the agent KEEP. If this ever returned an error or panicked,
    /// fail-closed would become fail-noisy on every fresh wallet.
    #[test]
    fn absent_status_file_reads_as_no_entries() {
        let (s, dir) = tmp_wallet("fresh");
        assert!(read_entries(&s, &dir).is_empty());
    }

    /// The cap must hold and must cut at line boundaries — the newest entry
    /// survives, the oldest is gone, and every surviving line still parses.
    /// A trim that left a fragment would break the agent's first parse.
    #[test]
    fn rotation_bounds_the_file_and_keeps_whole_lines() {
        let (s, dir) = tmp_wallet("rotate");
        for i in 0..4000 {
            record_consumed(&s, &dir, &format!("msg-{:06}", i));
        }
        let raw = s.read(&status_path(&dir)).unwrap().unwrap();
        assert!(
            raw.len() <= MAX_BYTES,
            "status file must stay bounded, got {} bytes",
            raw.len()
        );

        let entries = read_entries(&s, &dir);
        let parsed_lines = entries.len();
        let total_lines = String::from_utf8_lossy(&raw).lines().count();
        assert_eq!(
            parsed_lines, total_lines,
            "every surviving line must parse — a trim left a fragment",
        );
        assert_eq!(entries.last().unwrap().0, "msg-003999", "newest must survive");
        assert!(
            !entries.iter().any(|(f, _)| f == "msg-000000"),
            "oldest must have been dropped",
        );
    }

    /// `consume_inbound` is the unit the poll path actually runs: the file is
    /// gone AND the agent is told. Testing the two halves separately would let a
    /// call site that deletes without recording pass.
    #[test]
    fn consume_inbound_removes_the_file_and_records_it() {
        let (s, dir) = tmp_wallet("consume");
        let name = "1757568000.7.kiddo";
        let path = format!("{}/maildir/inbox/new/{}", dir, name);
        s.write_atomic(&path, b"Subject: AXIOM/cheque/x\r\n\r\nbody").unwrap();

        consume_inbound(&s, &dir, &path, name).unwrap();

        assert!(s.read(&path).unwrap().is_none(), "the local file must be gone");
        assert_eq!(
            read_entries(&s, &dir),
            vec![(name.to_string(), "consumed".to_string())],
        );
    }
}
