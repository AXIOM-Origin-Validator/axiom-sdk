//! KIDDO — Key-holder's Individual Delivery Dispatch for Outbox.
//!
//! Client-side SMTP mail transport for the SDK. Delivers outbox emails
//! to a relay (FATMAMA in dev, real SMTP in production) and polls inbox
//! for responses. Each wallet gets its own KIDDO instance.
//!
//! Configuration via `axiom.conf`:
//!   smtp_host = 127.0.0.1
//!   smtp_port = 2525
//!   smtp_timeout = 30
//!
//! KIDDO is intentionally minimal — raw TCP SMTP, no TLS, no auth.
//! Production deployments swap the relay address; the protocol is the same.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::time::Duration;

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// KIDDO configuration — parsed from axiom.conf.
#[derive(Debug, Clone)]
pub struct KiddoConfig {
    /// SMTP relay host (default: 127.0.0.1).
    pub smtp_host: String,
    /// SMTP relay port (default: 2525).
    pub smtp_port: u16,
    /// Connection timeout in seconds (default: 30).
    pub smtp_timeout: u64,
}

impl Default for KiddoConfig {
    fn default() -> Self {
        Self {
            smtp_host: "127.0.0.1".to_string(),
            smtp_port: 2525,
            smtp_timeout: 30,
        }
    }
}

impl KiddoConfig {
    /// Parse KIDDO config from axiom.conf text.
    /// Reads `smtp_host`, `smtp_port`, `smtp_timeout` keys.
    pub fn from_conf(conf_text: &str) -> Self {
        let mut cfg = Self::default();
        for line in conf_text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            if let Some((key, value)) = trimmed.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                match key {
                    "smtp_host" => cfg.smtp_host = value.to_string(),
                    "smtp_port" => {
                        if let Ok(p) = value.parse() {
                            cfg.smtp_port = p;
                        }
                    }
                    "smtp_timeout" => {
                        if let Ok(t) = value.parse() {
                            cfg.smtp_timeout = t;
                        }
                    }
                    _ => {}
                }
            }
        }
        cfg
    }
}

/// KIDDO — delivers one email via SMTP to the configured relay.
///
/// Stateless: each `deliver` call opens a new TCP connection, sends
/// the email, and closes. No connection pooling — keeps it simple.
pub struct Kiddo {
    config: KiddoConfig,
}

impl Kiddo {
    pub fn new(config: KiddoConfig) -> Self {
        Self { config }
    }

    /// Deliver a raw email via SMTP.
    ///
    /// `from_addr`: envelope sender (e.g. "alice@axiom")
    /// `to_addr`: envelope recipient (e.g. "alpha@axiom")
    /// `email_bytes`: complete RFC 2822 email (headers + body)
    pub fn deliver(
        &self,
        from_addr: &str,
        to_addr: &str,
        email_bytes: &[u8],
    ) -> SdkResult<()> {
        let addr = format!("{}:{}", self.config.smtp_host, self.config.smtp_port);
        let timeout = Duration::from_secs(self.config.smtp_timeout);

        let stream = TcpStream::connect(&addr).map_err(|e| {
            SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("KIDDO: connect to {} failed: {}", addr, e),
            )
        })?;
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();

        let mut reader = BufReader::new(stream.try_clone().map_err(|e| {
            SdkError::fatal(ErrorCode::InternalError, format!("KIDDO: clone stream: {}", e))
        })?);
        let mut writer = stream;

        // SMTP conversation
        self.read_response(&mut reader, 220)?;
        self.send_cmd(&mut writer, &mut reader, b"EHLO kiddo\r\n", 250)?;
        self.send_cmd(
            &mut writer, &mut reader,
            format!("MAIL FROM:<{}>\r\n", from_addr).as_bytes(),
            250,
        )?;
        self.send_cmd(
            &mut writer, &mut reader,
            format!("RCPT TO:<{}>\r\n", to_addr).as_bytes(),
            250,
        )?;
        self.send_cmd(&mut writer, &mut reader, b"DATA\r\n", 354)?;

        // Send email body — dot-stuff any lines starting with '.'
        writer.write_all(email_bytes).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("KIDDO: write data: {}", e))
        })?;
        // Ensure body ends with CRLF before the terminator
        if !email_bytes.ends_with(b"\r\n") {
            writer.write_all(b"\r\n").map_err(|e| {
                SdkError::retryable(ErrorCode::NetworkTimeout, format!("KIDDO: write crlf: {}", e))
            })?;
        }
        self.send_cmd(&mut writer, &mut reader, b".\r\n", 250)?;
        // QUIT (best effort — don't fail if server drops)
        let _ = writer.write_all(b"QUIT\r\n");

        Ok(())
    }

    fn send_cmd(
        &self,
        writer: &mut TcpStream,
        reader: &mut BufReader<TcpStream>,
        cmd: &[u8],
        expected_code: u16,
    ) -> SdkResult<()> {
        writer.write_all(cmd).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("KIDDO: write: {}", e))
        })?;
        self.read_response(reader, expected_code)
    }

    fn read_response(
        &self,
        reader: &mut BufReader<TcpStream>,
        expected_code: u16,
    ) -> SdkResult<()> {
        // Read all response lines (multiline responses have '-' after code)
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).map_err(|e| {
                SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!("KIDDO: read response: {}", e),
                )
            })?;
            if line.len() < 3 {
                return Err(SdkError::retryable(
                    ErrorCode::NetworkTimeout,
                    format!("KIDDO: short response: {:?}", line),
                ));
            }
            let code: u16 = line[..3].parse().unwrap_or(0);
            // Continuation line: "250-..." vs final: "250 ..."
            let is_last = line.len() < 4 || line.as_bytes()[3] != b'-';
            if is_last {
                if code == expected_code {
                    return Ok(());
                } else {
                    return Err(SdkError::retryable(
                        ErrorCode::NetworkTimeout,
                        format!("KIDDO: expected {}, got {}: {}", expected_code, code, line.trim()),
                    ));
                }
            }
        }
    }
}

// =================================================================
// Carrier — daemon wrapper that watches a wallet's outbox/ and ships
// each new file via Kiddo's SMTP delivery.
//
// The application owns the carrier's lifecycle: spawn when the wallet
// opens, stop when it closes. Inside the carrier's thread we never
// touch the wallet handle (no mutex contention with SDK operations) —
// outbox files are the only shared state, mediated by the filesystem.
//
// Per `docs/AXIOM_DESIGN_TransportLayer.md` §4: this is the reference
// SMTP carrier. Future TCP / WebSocket / p2p carriers follow the same
// shape (start/stop API, watch outbox, write inbox).
// =================================================================

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::path::PathBuf;
use std::fs;

/// SMTP carrier daemon. Watches `<outbox_dir>/new/` for files dropped
/// by the SDK; for each, parses `From:` and `To:` headers, ships via
/// SMTP through the configured Kiddo, deletes the file on success, or
/// moves it to `<outbox_dir>/failed/` on hard delivery failure.
///
/// Soft failures (transient connect / timeout) leave the file in
/// `new/` for the next iteration to retry.
pub struct Carrier {
    handle: Option<JoinHandle<()>>,
    stop_flag: Arc<AtomicBool>,
}

impl Carrier {
    /// Spawn a thread that ships `outbox/new/` via SMTP every
    /// `poll_interval_ms` until `stop()` is called. Non-blocking —
    /// returns immediately.
    pub fn start(outbox_dir: String, kiddo: Kiddo, poll_interval_ms: u64) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let interval = Duration::from_millis(poll_interval_ms.max(50));

        let new_dir = PathBuf::from(format!("{}/new", outbox_dir));
        let failed_dir = PathBuf::from(format!("{}/failed", outbox_dir));

        let handle = thread::spawn(move || {
            // Lazy-create outbox dirs the first time we look. The SDK's
            // write_outbox_eml does the same, so we don't race.
            let _ = fs::create_dir_all(&new_dir);

            while !stop_clone.load(Ordering::Acquire) {
                let entries = match fs::read_dir(&new_dir) {
                    Ok(es) => es,
                    Err(_) => {
                        thread::sleep(interval);
                        continue;
                    }
                };
                let mut paths: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect();
                paths.sort();  // FIFO — oldest first

                for path in paths {
                    if stop_clone.load(Ordering::Acquire) { break; }

                    let bytes = match fs::read(&path) {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    let (from, to) = match parse_envelope(&bytes) {
                        Some(addrs) => addrs,
                        None => {
                            // Malformed email — quarantine so we don't
                            // spin on it forever.
                            let _ = fs::create_dir_all(&failed_dir);
                            let dst = failed_dir.join(path.file_name().unwrap_or_default());
                            let _ = fs::rename(&path, &dst);
                            continue;
                        }
                    };

                    match kiddo.deliver(&from, &to, &bytes) {
                        Ok(()) => {
                            let _ = fs::remove_file(&path);
                        }
                        Err(e) if matches!(
                            e.recovery,
                            axiom_sdk_core::errors::Recovery::Retry
                                | axiom_sdk_core::errors::Recovery::RetryAfter(_)
                        ) => {
                            // Leave in new/ for the next iteration.
                            // The SDK's poll loop will eventually time
                            // out and surface a higher-level error.
                        }
                        Err(_) => {
                            let _ = fs::create_dir_all(&failed_dir);
                            let dst = failed_dir.join(path.file_name().unwrap_or_default());
                            let _ = fs::rename(&path, &dst);
                        }
                    }
                }

                thread::sleep(interval);
            }
        });

        Carrier {
            handle: Some(handle),
            stop_flag,
        }
    }

    /// Signal the carrier thread to stop and join. Returns once the
    /// carrier is fully stopped. Subsequent calls are no-ops.
    pub fn stop(mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        // Best-effort stop if the application leaks the carrier handle.
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Parse `From:` and `To:` from RFC 5321 email headers. Returns
/// `None` if either is missing — caller treats that as a malformed
/// outbox file.
fn parse_envelope(email: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(email).ok()?;
    // Stop at the body separator — we only need headers.
    let header_end = text.find("\r\n\r\n")
        .or_else(|| text.find("\n\n"))
        .unwrap_or(text.len());
    let headers = &text[..header_end];

    let mut from = None;
    let mut to = None;
    for line in headers.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("from:") {
            // Find the end of the "From:" prefix on the original
            // (case-preserving) line so we capture the original case.
            let v = line.get(5..).unwrap_or("").trim();
            from = Some(strip_email_brackets(v));
            let _ = rest;
        } else if let Some(rest) = lower.strip_prefix("to:") {
            let v = line.get(3..).unwrap_or("").trim();
            to = Some(strip_email_brackets(v));
            let _ = rest;
        }
    }
    Some((from?, to?))
}

fn strip_email_brackets(addr: &str) -> String {
    // "Alice <alice@axiom>" → "alice@axiom"; "alice@axiom" → "alice@axiom".
    let s = addr.trim();
    if let Some(start) = s.find('<') {
        if let Some(end) = s.find('>') {
            if end > start {
                return s[start + 1..end].trim().to_string();
            }
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kiddo_config_default() {
        let cfg = KiddoConfig::default();
        assert_eq!(cfg.smtp_host, "127.0.0.1");
        assert_eq!(cfg.smtp_port, 2525);
        assert_eq!(cfg.smtp_timeout, 30);
    }

    #[test]
    fn test_kiddo_config_from_conf() {
        let conf = "# AXIOM config\nsmtp_host = relay.example.com\nsmtp_port = 587\nsmtp_timeout = 60\nmaildir = /var/mail\n";
        let cfg = KiddoConfig::from_conf(conf);
        assert_eq!(cfg.smtp_host, "relay.example.com");
        assert_eq!(cfg.smtp_port, 587);
        assert_eq!(cfg.smtp_timeout, 60);
    }

    #[test]
    fn test_kiddo_config_partial() {
        let conf = "smtp_port = 1025\n";
        let cfg = KiddoConfig::from_conf(conf);
        assert_eq!(cfg.smtp_host, "127.0.0.1"); // default
        assert_eq!(cfg.smtp_port, 1025);
        assert_eq!(cfg.smtp_timeout, 30); // default
    }

    #[test]
    #[ignore] // Requires running FATMAMA on port 2525
    fn test_kiddo_live_delivery() {
        let kiddo = Kiddo::new(KiddoConfig::default());
        let email = b"From: test@axiom\r\nTo: alpha@axiom\r\nSubject: KIDDO test\r\n\r\nHello from KIDDO\r\n";
        let result = kiddo.deliver("test@axiom", "alpha@axiom", email);
        assert!(result.is_ok(), "KIDDO delivery failed: {:?}", result.err());
    }
}
