//! TCP-based NablaTransport for desktop platforms.
//!
//! Wire format: [4-byte big-endian length][CBOR payload].
//! HTTP for supplemental registration (/register, /clara).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::NablaTransport;

// 15s (was 5s, 2026-07-07): the register path legitimately grew — faithful
// receipts turned ON Nabla's commitment-chain verify + the fee/DEED path for
// fee-carrying registers, and seq proofs now actually verify mesh-wide. The
// old budget was calibrated to the skeleton-receipt world and produced
// os-error-11 read timeouts that cascaded (Pending → sweep retries as
// skeleton → no seq-proof weight → completion marks stuck at the writer).
// Register is best-effort/async to the send; a longer wait is correct.
// The >1s register WARN in nabla_node measures the real distribution.
const TIMEOUT_SECS: u64 = 15;
const MAX_MSG_BYTES: usize = 1_048_576;

/// Desktop NablaTransport using std::net::TcpStream.
pub struct TcpNablaTransport;

impl Default for TcpNablaTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpNablaTransport {
    pub fn new() -> Self {
        TcpNablaTransport
    }
}

impl NablaTransport for TcpNablaTransport {
    fn send_recv(&self, address: &str, payload: &[u8]) -> SdkResult<Vec<u8>> {
        if payload.len() > MAX_MSG_BYTES {
            return Err(SdkError::fatal(
                ErrorCode::NetworkTimeout,
                format!("Message too large: {} bytes", payload.len()),
            ));
        }

        let mut stream = TcpStream::connect(address).map_err(|e| {
            SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("Nabla TCP connect failed ({}): {}", address, e),
            )
        })?;

        stream.set_read_timeout(Some(Duration::from_secs(TIMEOUT_SECS))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(TIMEOUT_SECS))).ok();

        // Send: [4-byte BE length][payload]
        let len_bytes = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len_bytes).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("Nabla write len: {}", e))
        })?;
        stream.write_all(payload).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("Nabla write payload: {}", e))
        })?;

        // Read: [4-byte BE length][response]
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("Nabla read len: {}", e))
        })?;
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len > MAX_MSG_BYTES {
            return Err(SdkError::fatal(
                ErrorCode::NetworkTimeout,
                format!("Nabla response too large: {}", resp_len),
            ));
        }

        let mut resp_buf = vec![0u8; resp_len];
        stream.read_exact(&mut resp_buf).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("Nabla read payload: {}", e))
        })?;

        Ok(resp_buf)
    }

    fn http_request(
        &self,
        address: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> SdkResult<Vec<u8>> {
        // Minimal HTTP/1.1 client — no external deps.
        let mut stream = TcpStream::connect(address).map_err(|e| {
            SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("Nabla HTTP connect failed ({}): {}", address, e),
            )
        })?;

        stream.set_read_timeout(Some(Duration::from_secs(TIMEOUT_SECS))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(TIMEOUT_SECS))).ok();

        // Build HTTP request.  Nabla flipped its HTTP wire to CBOR
        // (server-side commit ba169cf1, 2026-05-14) — the body bytes
        // passed in by callers MUST already be CBOR-encoded.
        let req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            method, path, address, body.len()
        );

        stream.write_all(req.as_bytes()).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("HTTP write: {}", e))
        })?;
        stream.write_all(body).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("HTTP write body: {}", e))
        })?;

        // Read entire response
        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|e| {
            SdkError::retryable(ErrorCode::NetworkTimeout, format!("HTTP read: {}", e))
        })?;

        // Extract body after \r\n\r\n
        if let Some(pos) = response.windows(4).position(|w| w == b"\r\n\r\n") {
            Ok(response[pos + 4..].to_vec())
        } else {
            Ok(response)
        }
    }
}
