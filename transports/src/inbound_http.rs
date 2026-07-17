//! Cross-machine inbound transport via FATMAMA's `/pop` HTTP endpoint.
//!
//! When the wallet runs on a different machine from the env, FATMAMA
//! writes inbound cheques to a maildir on the env's local filesystem.
//! That maildir is unreachable from the wallet's host, so the wallet
//! can't see the cheques.
//!
//! This module bridges the gap: pull pending mail from FATMAMA over
//! HTTP, write it into the wallet's local maildir. Once landed there,
//! the existing inbox-reader code (`Wallet::list_pending_cheque_bundles`,
//! `Wallet::store_cheque`, etc.) sees the messages just like a local-
//! delivery setup.
//!
//! Wire format mirrors `scripts/fatmama.py::_handle_http_client`:
//!   GET <base>/pop?wallet=<email>[&max=<N>]
//!   → JSON {"count": N, "messages": [{"filename": "...", "data_b64": "..."}]}
//!
//! Solo-developer setups (env + wallet on same host) don't need this;
//! the existing maildir reads work directly. The Mac wallet is the
//! primary consumer.
//!
//! Per the integration rule: this is the SDK transport for inbound,
//! the only HTTP/SMTP code allowed in the SDK. The wallet UI never
//! opens its own connection to FATMAMA.

use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;

use axiom_sdk_core::errors::{ErrorCode, SdkError};
use axiom_sdk_core::SdkResult;

const POP_TIMEOUT_SECS: u64 = 10;
const READ_BUFFER: usize = 8 * 1024 * 1024;  // 8 MiB — matches fatmama buffer

/// One pulled message as returned by FATMAMA's /pop response.
#[derive(Debug, Deserialize)]
struct PopMessage {
    filename: String,
    data_b64: String,
}

#[derive(Debug, Deserialize)]
struct PopResponse {
    count: u64,
    messages: Vec<PopMessage>,
}

/// Pull pending inbound messages from FATMAMA and deposit them into the
/// wallet's local maildir.
///
/// `fatmama_http_url` is the base URL (e.g. `http://axiom-dev.mooo.com:2526`).
/// `wallet_email` is the routing key registered in fatmama-routes.json.
/// `local_maildir_inbox` is the directory we'll write `new/<filename>`
/// files into. Caller is responsible for creating the directory tree
/// (FATMAMA-side delivery does this lazily; we mirror that behavior).
///
/// Returns the number of messages written. Each successful pull
/// removes the message from FATMAMA's disk — they're owned by us now.
///
/// Idempotent in the sense that re-calling never picks up a message
/// twice (FATMAMA deletes on pop). Calling concurrently from two
/// hosts pointed at the same FATMAMA would race over which host gets
/// each message; the dev env is single-tenant so this isn't a concern.
pub fn pull_inbound(
    fatmama_http_url: &str,
    wallet_email: &str,
    local_maildir_inbox: &str,
    max: Option<u64>,
) -> SdkResult<u64> {
    let url = parse_url(fatmama_http_url)?;
    let path = match max {
        Some(n) => format!("/pop?wallet={}&max={}", urlencode(wallet_email), n),
        None    => format!("/pop?wallet={}",        urlencode(wallet_email)),
    };

    let body = http_get(&url.host, url.port, &path)?;
    let resp: PopResponse = serde_json::from_slice(&body).map_err(|e| {
        SdkError::fatal(
            ErrorCode::InternalError,
            format!("FATMAMA /pop returned malformed JSON: {}", e),
        )
    })?;

    if resp.count == 0 {
        return Ok(0);
    }

    // Land each message in <maildir_inbox>/new/<filename>. Atomic via
    // tmp+rename so partial reads on the consumer side don't see a
    // half-written file.
    let new_dir = format!("{}/new", local_maildir_inbox);
    let tmp_dir = format!("{}/tmp", local_maildir_inbox);
    fs::create_dir_all(&new_dir).map_err(|e| storage_err("create new/", e))?;
    fs::create_dir_all(&tmp_dir).map_err(|e| storage_err("create tmp/", e))?;

    let mut landed = 0u64;
    for msg in resp.messages {
        let bytes = B64.decode(msg.data_b64.as_bytes()).map_err(|e| {
            SdkError::fatal(
                ErrorCode::InternalError,
                format!("FATMAMA returned invalid base64 for {}: {}", msg.filename, e),
            )
        })?;
        let safe_name = sanitize_filename(&msg.filename);
        let tmp_path = format!("{}/{}", tmp_dir, safe_name);
        let new_path = format!("{}/{}", new_dir, safe_name);
        fs::write(&tmp_path, &bytes).map_err(|e| storage_err(&format!("write {}", tmp_path), e))?;
        fs::rename(&tmp_path, &new_path).map_err(|e| storage_err(&format!("rename {}→new/", safe_name), e))?;
        landed += 1;
    }
    Ok(landed)
}

/// Lightweight `GET /peek?wallet=...` — returns the count of pending
/// messages without draining. UI uses this to decide whether to
/// kick the spinner before doing a full pull.
pub fn peek_inbound(fatmama_http_url: &str, wallet_email: &str) -> SdkResult<u64> {
    let url = parse_url(fatmama_http_url)?;
    let path = format!("/peek?wallet={}", urlencode(wallet_email));
    let body = http_get(&url.host, url.port, &path)?;

    #[derive(Deserialize)]
    struct PeekResponse { count: u64 }

    let resp: PeekResponse = serde_json::from_slice(&body).map_err(|e| {
        SdkError::fatal(
            ErrorCode::InternalError,
            format!("FATMAMA /peek returned malformed JSON: {}", e),
        )
    })?;
    Ok(resp.count)
}

// ── Internals ──────────────────────────────────────────────────────

struct ParsedUrl {
    host: String,
    port: u16,
}

fn parse_url(url: &str) -> SdkResult<ParsedUrl> {
    // Tiny URL parser — only supports `http://host[:port]`. We don't
    // pull in `url` crate just for this; the input is always our own
    // FATMAMA address constructed by the caller.
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| SdkError::fatal(
            ErrorCode::InvalidRecipient,
            format!("FATMAMA URL must start with http:// — got {}", url),
        ))?;
    // strip path if present
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    let (host, port) = if let Some(idx) = host_port.find(':') {
        let h = &host_port[..idx];
        let p: u16 = host_port[idx + 1..].parse().map_err(|_| SdkError::fatal(
            ErrorCode::InvalidRecipient,
            format!("FATMAMA URL has invalid port: {}", url),
        ))?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), 80u16)
    };
    Ok(ParsedUrl { host, port })
}

fn http_get(host: &str, port: u16, path: &str) -> SdkResult<Vec<u8>> {
    let mut stream = TcpStream::connect((host, port))
        .map_err(|e| SdkError::fatal(
            ErrorCode::NetworkTimeout,
            format!("FATMAMA HTTP connect {}:{} failed: {}", host, port, e),
        ))?;
    stream.set_read_timeout(Some(Duration::from_secs(POP_TIMEOUT_SECS))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(POP_TIMEOUT_SECS))).ok();

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: axiom-sdk-inbound/1\r\n\r\n",
        path, host, port,
    );
    stream.write_all(req.as_bytes())
        .map_err(|e| net_err("write request", e))?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).map_err(|e| net_err("read response", e))?;
        if n == 0 { break; }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > READ_BUFFER {
            return Err(SdkError::fatal(
                ErrorCode::NetworkCongested,
                format!("FATMAMA response exceeds {}B", READ_BUFFER),
            ));
        }
    }

    // Parse status line + skip headers, return body. Minimal HTTP/1.1
    // parser — FATMAMA's responses are simple and well-formed.
    let header_end = find_subslice(&buf, b"\r\n\r\n").ok_or_else(|| SdkError::fatal(
        ErrorCode::InternalError,
        "FATMAMA response had no header terminator".to_string(),
    ))?;
    let status_end = find_subslice(&buf[..header_end], b"\r\n").unwrap_or(header_end);
    let status_line = std::str::from_utf8(&buf[..status_end])
        .map_err(|_| SdkError::fatal(ErrorCode::InternalError, "non-UTF8 status".to_string()))?;
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!("FATMAMA returned non-200: {}", status_line),
        ));
    }
    Ok(buf[header_end + 4..].to_vec())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn urlencode(s: &str) -> String {
    // Just enough to handle '@' and '+' in email-shaped wallet IDs.
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn sanitize_filename(name: &str) -> String {
    // FATMAMA filenames are well-formed (timestamp + pid + hostname +
    // uuid), but we belt-and-braces strip path separators just in case
    // a malicious server tried to write outside the maildir.
    name.replace(['/', '\\'], "_").replace("..", "_")
}

fn net_err(op: &str, e: io::Error) -> SdkError {
    SdkError::fatal(ErrorCode::NetworkTimeout, format!("FATMAMA HTTP {}: {}", op, e))
}

fn storage_err(op: &str, e: io::Error) -> SdkError {
    SdkError::fatal(ErrorCode::StorageError, format!("inbound_http {}: {}", op, e))
}
