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
//
// KI#92 note (2026-08-15): a 45s experiment was REVERTED. The theory was that a
// longer wait avoids failover thrash when a recorder is slow-but-responding.
// In practice the KI#92-contended nodes TIME OUT (never answer in-window) rather
// than answer slowly, so a longer timeout just wastes 45s per miss on the
// failure path (measured: a genesis claim went 75s → 301s). The real fix is
// KI#92 #2 (unserialize the recorder's single global lock), not timeout tuning;
// keep the baseline here.
const TIMEOUT_SECS: u64 = 15;
// Client wire cap. MUST be >= the Nabla node's `WIRE_MAX_MSG_BYTES`
// (nabla/src/transport.rs = 20 MiB), or a legitimate message the server
// would accept is rejected client-side before it is ever sent. This was
// left stale at 1 MiB when the server cap was raised for the KI#79 era
// transfer; a TX_HEAL register whose fact chain + receipts + witness sigs
// exceeded 1 MiB then failed fatally with "Message too large", so CLARA
// recovery could not complete (KI: multi-host 24h soak 2026-08-13, 0/4
// heals). Keep this in lockstep with `WIRE_MAX_MSG_BYTES`.
const MAX_MSG_BYTES: usize = 20_971_520; // 20 MiB — matches nabla WIRE_MAX_MSG_BYTES

/// Connect with the SAME 15s deadline the read/write sides already have.
///
/// `TcpStream::connect` alone has NO deadline — the OS SYN-retry default is
/// ~130s on Linux. That was invisible while every dial target answered or
/// RST'd, but the §5.6a-bis picker pool now carries peer-composed WAN
/// addresses, and dialing OUR OWN public address from inside the same NAT
/// black-holes the SYN (no hairpin, no RST): measured 2026-08-27, a genesis
/// claim wedged 16+ min in SYN-SENT retry cycles against 60.56.119.36:7302
/// while seven loopback nodes sat idle. This is NOT timeout tuning (the KI#92
/// 45s experiment above stays reverted) — it is the missing deadline that
/// lets the attempt FAIL so the picker can rotate and avoid.
///
/// Addresses may be domains (discovery hints relay verbatim; resolve at dial
/// time), so resolve first and give each candidate the bounded attempt.
fn connect_bounded(address: &str) -> std::io::Result<TcpStream> {
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = address.to_socket_addrs()?.collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(TIMEOUT_SECS)) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "no addresses resolved")
    }))
}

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

        let mut stream = connect_bounded(address).map_err(|e| {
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
        let mut stream = connect_bounded(address).map_err(|e| {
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
