//! VSP (Validator Status Protocol) — browser-side validator discovery.
//!
//! YPX-008: free, unauthenticated query for validator status + peer
//! discovery. The web wallet uses this to find validators before
//! transacting; it has no native-imperative equivalent because the
//! browser is the only environment that needs to discover the network
//! cold (desktop SDK gets validators from
//! `<app-dir>/validators.list` at `axiom_sdk::setup()` time; the
//! browser has to ask).
//!
//! Ported into `axiom-sdk-wasm` 2026-06-11 from the deleted
//! `axiom-webclient` crate (the old crate's
//! `cbor_codec::{frame_message, strip_frame}` framing helpers are
//! inlined below — they're 8 lines total and only used here, so a
//! standalone module isn't warranted).
//!
//! Wire shape: `[length: u32 big-endian | CBOR body]`. Same framing
//! the desktop `NablaTcp` transport uses; this module ships the
//! browser-side codec for it.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

/// Maximum permitted VSP frame size (10 MiB). The validator side
/// caps emitted responses well below this — the limit exists to
/// defend the browser parser against an adversarial / corrupted
/// response, not to constrain a protocol-honest one.
const MAX_FRAME_SIZE: usize = 10 * 1024 * 1024;

/// VSP request payload.
#[derive(Debug, Serialize, Deserialize)]
pub struct VspRequest {
    pub message_type: String,
    pub request_id: String,
}

/// VSP response from a validator.
#[derive(Debug, Serialize, Deserialize)]
pub struct VspResponse {
    pub name: Option<String>,
    pub validator_id: Option<String>,
    pub proof_cap: Option<String>,
    pub carriers: Option<Vec<String>>,
    pub core_version: Option<String>,
    pub uptime_secs: Option<u64>,
    pub witness_count: Option<u64>,
    pub redeem_count: Option<u64>,
    pub zkp_qualified: Option<bool>,
    pub known_validators: Option<Vec<KnownValidator>>,
    /// L$ digit_version (White Paper §J.14-J.18). 0 = 1 AXC = 1 L$.
    #[serde(default)]
    pub digit_version: Option<u8>,
}

/// A known validator (peer discovery payload).
#[derive(Debug, Serialize, Deserialize)]
pub struct KnownValidator {
    pub name: Option<String>,
    pub address: Option<String>,
    pub validator_id: Option<String>,
    pub proof_cap: Option<String>,
}

/// Frame a CBOR body with a u32 big-endian length prefix.
fn frame_message(cbor_body: &[u8]) -> Vec<u8> {
    debug_assert!(cbor_body.len() <= u32::MAX as usize, "payload too large for framing");
    let len = cbor_body.len() as u32;
    let mut framed = Vec::with_capacity(4 + cbor_body.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(cbor_body);
    framed
}

/// Strip the u32-big-endian length prefix. Tolerates frame-less
/// input (returns the bytes as-is) — some validator-side paths emit
/// raw CBOR without the frame.
fn strip_frame(data: &[u8]) -> Result<&[u8], String> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(format!("Payload too large: {} bytes", data.len()));
    }
    if data.len() > 4 {
        let len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if len + 4 == data.len() {
            return Ok(&data[4..]);
        }
    }
    Ok(data)
}

/// Generate a 128-bit request ID, hex-encoded. Browser CSPRNG via
/// Web Crypto (the `js` feature of `getrandom`).
fn new_request_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("CSPRNG failed");
    hex::encode(bytes)
}

/// Build a framed VSP request ready to ship to a validator's VSP
/// endpoint. Returns the wire bytes (length prefix + CBOR body).
pub fn build_request() -> Result<Vec<u8>, String> {
    let payload = VspRequest {
        message_type: "validator_status".to_string(),
        request_id: new_request_id(),
    };
    let mut cbor_body = Vec::new();
    ciborium::ser::into_writer(&payload, &mut cbor_body)
        .map_err(|e| format!("CBOR encode failed: {}", e))?;
    Ok(frame_message(&cbor_body))
}

/// Parse a framed VSP response. Returns the response as a JSON
/// string for the browser to hand off to JS. (The browser side
/// re-parses the JSON; CBOR-to-typed-struct round-tripping then
/// re-emitting JSON keeps the FFI surface stable across builds.)
pub fn parse_response(data: &[u8]) -> Result<String, String> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(format!("VSP response too large: {} bytes", data.len()));
    }
    let cbor_data = strip_frame(data)?;
    let response: VspResponse = ciborium::de::from_reader(cbor_data)
        .map_err(|e| format!("CBOR decode failed: {}", e))?;
    serde_json::to_string(&response)
        .map_err(|e| format!("JSON encode failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trips() {
        let body = b"hello vsp";
        let framed = frame_message(body);
        // 4-byte big-endian length + body
        assert_eq!(framed.len(), 4 + body.len());
        assert_eq!(&framed[0..4], &(body.len() as u32).to_be_bytes());
        assert_eq!(&framed[4..], body);
        let stripped = strip_frame(&framed).expect("strip");
        assert_eq!(stripped, body);
    }

    #[test]
    fn strip_tolerates_unframed_input() {
        // Tail-end length mismatch means "not framed, pass through".
        let raw = b"\x00\x00\x00\x99not actually 0x99 bytes";
        let out = strip_frame(raw).expect("pass-through");
        assert_eq!(out, raw);
    }

    #[test]
    fn strip_rejects_oversize() {
        // Build a 10 MiB + 1 byte input to confirm the cap fires
        // before any other parsing. Avoid allocating an actual 10 MiB
        // here — synthesise a length-prefix value that would fail.
        let oversize = vec![0u8; MAX_FRAME_SIZE + 1];
        assert!(strip_frame(&oversize).is_err());
    }

    #[test]
    fn response_decodes_full_payload() {
        let resp = VspResponse {
            name: Some("alpha".to_string()),
            validator_id: Some("aa".repeat(32)),
            proof_cap: Some("dmap".to_string()),
            carriers: Some(vec!["email:alpha@axiom".to_string()]),
            core_version: Some("Kyoto/1.1/GENESIS".to_string()),
            uptime_secs: Some(3600),
            witness_count: Some(100),
            redeem_count: Some(50),
            zkp_qualified: Some(false),
            known_validators: Some(vec![KnownValidator {
                name: Some("beta".to_string()),
                address: Some("beta@axiom".to_string()),
                validator_id: Some("bb".repeat(32)),
                proof_cap: Some("dmap".to_string()),
            }]),
            digit_version: Some(0),
        };
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(&resp, &mut cbor).expect("encode");
        let framed = frame_message(&cbor);
        let json = parse_response(&framed).expect("parse");
        // Just verify it round-trips into JSON with the field name.
        assert!(json.contains("\"name\":\"alpha\""));
        assert!(json.contains("\"known_validators\""));
    }
}
