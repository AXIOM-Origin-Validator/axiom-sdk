//! TOT outbound transport — direct TCP submission of a UMP envelope
//! to a TOT instance's raw-TCP intake leg.
//!
//! ⚠ RELOCATED 2026-09-13 from `sdk/client/src/tot_outbound.rs`
//! (`AXIOM_DESIGN_CarrierBoundary.md` §4.7, KI#154). The SDK provides no
//! connection method; a transport does. The code is unchanged. A transport
//! that uses it reads the wallet's `outbox/`, resolves the `To:` validator to
//! its `tot:` address from `axiom_sdk::validator_table()`, and submits the
//! `.eml` bytes — TOT stores them verbatim in the validator's maildir, so the
//! envelope is the same one Kiddo would SMTP (§4.4).
//!
//! Wire shape is YPX-019 §4 (matches the FATMAMA legacy receiver):
//! `u32-LE length || CBOR UMP bytes`, one envelope per connection,
//! sender closes the connection after the body is written. TOT
//! receives, atomically writes to its validator's `maildir/inbox/`,
//! and ANTIE picks up from there. TOT terminates no protocol and
//! decodes no bytes (`docs/AXIOM_DESIGN_TOT.md` §5.1).

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};

/// Maximum frame size accepted by the protocol per YPX-019 §4.
/// Individual TOT instances may enforce a tighter operator cap; if so,
/// they reset the connection — that's surfaced to the caller as a
/// retryable network error, not silent truncation.
const YPX_019_MAX_FRAME: usize = 1 << 24; // 16 MiB

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Submit one UMP envelope to a TOT instance's TCP intake leg.
///
/// `addr` is `<host>:<port>` (the value side of a `TOT:host:port`
/// carrier). `ump_bytes` is the CBOR-encoded UMP envelope, exactly as
/// it would be written to a maildir file. TOT writes those bytes
/// verbatim to the validator's `maildir/inbox/`; ANTIE picks them up
/// next scan.
///
/// One envelope per connection — the stream is closed by the sender
/// after the body finishes writing.
/// Submit a UMP envelope to ONE validator's TOT endpoint.
///
/// ⚠ **There is deliberately no rotation or alternate here.** A connect failure
/// means "this validator was unreachable over TOT, right now" — and acting on
/// that is the CLIENT's job, not the SDK's (YP-SDK §5.1/§6.5; decided
/// 2026-08-19). The same validator may be perfectly reachable over another
/// carrier it advertises, so the SDK cannot conclude it is "bad" without owning
/// carrier topology and failover policy, which belong to the app.
///
/// If you are here because a down validator keeps being re-picked: record the
/// failure on the wallet's REACHABILITY list (`axiom_sdk::validator_avoid::
/// record_failure`, or `sdk_mark_validator_failed` over the FFI) — a decaying
/// penalty that orders selection. NOT `add_to_reactive_blacklist`: that list
/// means "diverged ledger" and feeds TX_HEAL (YP-SDK §5.1). KI#98, KI#154.
pub fn submit_via_tot(addr: &str, ump_bytes: &[u8]) -> SdkResult<()> {
    if ump_bytes.is_empty() {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            "submit_via_tot: empty UMP envelope".to_string(),
        ));
    }
    if ump_bytes.len() > YPX_019_MAX_FRAME {
        return Err(SdkError::fatal(
            ErrorCode::InternalError,
            format!(
                "submit_via_tot: envelope {} bytes exceeds YPX-019 cap {}",
                ump_bytes.len(),
                YPX_019_MAX_FRAME,
            ),
        ));
    }

    // Resolve once, then connect with an explicit timeout. The seed
    // list typically carries IP:port, but accept hostnames too.
    let resolved = addr
        .to_socket_addrs()
        .map_err(|e| {
            SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("submit_via_tot: resolve {}: {}", addr, e),
            )
        })?
        .next()
        .ok_or_else(|| {
            SdkError::retryable(
                ErrorCode::NetworkTimeout,
                format!("submit_via_tot: {} resolved to zero addresses", addr),
            )
        })?;

    let mut stream = TcpStream::connect_timeout(&resolved, CONNECT_TIMEOUT).map_err(|e| {
        SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("submit_via_tot: connect {}: {}", addr, e),
        )
    })?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT)).map_err(|e| {
        SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("submit_via_tot: set_write_timeout: {}", e),
        )
    })?;

    let len = (ump_bytes.len() as u32).to_le_bytes();
    stream.write_all(&len).map_err(|e| {
        SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("submit_via_tot: write length to {}: {}", addr, e),
        )
    })?;
    stream.write_all(ump_bytes).map_err(|e| {
        SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("submit_via_tot: write body to {}: {}", addr, e),
        )
    })?;
    stream.flush().map_err(|e| {
        SdkError::retryable(
            ErrorCode::NetworkTimeout,
            format!("submit_via_tot: flush to {}: {}", addr, e),
        )
    })?;
    // Drop closes the connection; TOT reads len + body, writes maildir.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    /// End-to-end: connect to a mock TOT and assert the framed envelope
    /// arrives byte-identical.
    #[test]
    fn submits_a_length_prefixed_ump_envelope() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr").to_string();

        let server = thread::spawn(move || -> Vec<u8> {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut len = [0u8; 4];
            sock.read_exact(&mut len).expect("read len");
            let n = u32::from_le_bytes(len) as usize;
            let mut body = vec![0u8; n];
            sock.read_exact(&mut body).expect("read body");
            body
        });

        let payload = b"ump-cbor-bytes-here-pretend-this-is-a-real-envelope";
        submit_via_tot(&addr, payload).expect("submit");

        let got = server.join().expect("join");
        assert_eq!(got, payload);
    }

    #[test]
    fn rejects_empty_envelope() {
        assert!(submit_via_tot("127.0.0.1:1", &[]).is_err());
    }

    #[test]
    fn rejects_over_cap_envelope() {
        // 16 MiB + 1 — caller-side cap so we never write a frame TOT
        // would have to reject mid-stream.
        let huge = vec![0u8; YPX_019_MAX_FRAME + 1];
        assert!(submit_via_tot("127.0.0.1:1", &huge).is_err());
    }
}
