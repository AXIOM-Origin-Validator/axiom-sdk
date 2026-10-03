//! Machine for `nabla_query_txid` — fetch a transaction's Nabla
//! attestation. Read-only, idempotent, no wallet writes.
//!
//! Yields one [`IoRequest::NablaTcp`] per Nabla address, carrying the typed
//! `WireMessage::QueryTxidRequest` — the same request the native
//! `axiom_sdk::nabla::query_txid` sends and the one `RedeemMachine`'s
//! pre-flight sends (YP "Transport — functional endpoints": TCP-CBOR only).
//! Nabla refuses functional HTTP (`/query-txid` answers `410 Gone`). In the
//! browser, the driver carries the frame through TOT's `/nabla/<n>`
//! WebSocket tunnel, which hands it to Nabla over TCP.
//!
//! The first response that decodes as a `QueryTxidResponse` wins. A node
//! that is unreachable, or answers with anything else (a rejection, another
//! variant, garbage), is skipped and the next address is tried. `None` means
//! no node produced a `QueryTxidResponse`.
//!
//! The response is returned UNVERIFIED. Anything that acts on it must verify
//! the Nabla signature — Core does, when the attestation rides a CL5 input.

use alloc::string::String;
use alloc::vec::Vec;

use axiom_core_logic::wire_client::QueryTxidResponse;

use crate::errors::{ErrorCode, SdkError};
use crate::machine::{IoRequest, IoResult, Machine, StepResult};
use crate::machines::redeem::{build_query_txid_request, parse_query_txid_response};

/// Iterates over a list of Nabla TCP addresses, sends `QueryTxidRequest`
/// to each, and returns the first `QueryTxidResponse`.
pub struct NablaQueryTxidMachine {
    addresses: Vec<String>,
    txid: [u8; 32],
    next_idx: usize,
    request_in_flight: bool,
}

impl NablaQueryTxidMachine {
    pub fn new(addresses: Vec<String>, txid: [u8; 32]) -> Self {
        Self {
            addresses,
            txid,
            next_idx: 0,
            request_in_flight: false,
        }
    }
}

impl Machine for NablaQueryTxidMachine {
    /// `Some(response)` from the first node that answered with a
    /// `QueryTxidResponse`; `None` if no node did.
    type Output = Option<QueryTxidResponse>;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        if self.request_in_flight {
            let result = match input {
                Some(IoResult::NablaTcp(r)) => r,
                Some(_) => {
                    return StepResult::Err(SdkError::fatal(
                        ErrorCode::InternalError,
                        "NablaQueryTxidMachine: driver returned wrong IoResult variant",
                    ));
                }
                None => {
                    return StepResult::Err(SdkError::fatal(
                        ErrorCode::InternalError,
                        "NablaQueryTxidMachine: driver did not provide IoResult after Yield",
                    ));
                }
            };
            self.request_in_flight = false;
            self.next_idx += 1;
            if let Some(resp) = result.ok().as_deref().and_then(parse_query_txid_response) {
                return StepResult::Done(Some(resp));
            }
            // Fallthrough: unreachable or not a QueryTxidResponse — try the next address.
        } else if input.is_some() {
            return StepResult::Err(SdkError::fatal(
                ErrorCode::InternalError,
                "NablaQueryTxidMachine: driver provided IoResult before any Yield",
            ));
        }

        if self.next_idx >= self.addresses.len() {
            return StepResult::Done(None);
        }

        let payload = match build_query_txid_request(self.txid) {
            Ok(p) => p,
            Err(e) => return StepResult::Err(e),
        };
        let address = self.addresses[self.next_idx].clone();
        self.request_in_flight = true;
        StepResult::Yield(IoRequest::NablaTcp { address, payload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;
    use axiom_core_logic::nabla_wire::WireMessage;
    use axiom_core_logic::wire_client::QueryTxidRequest;
    use ciborium::Value;

    const TXID: [u8; 32] = [7u8; 32];

    fn addrs() -> Vec<String> {
        vec!["nabla-a:7300".to_string(), "nabla-b:7300".to_string()]
    }

    /// The externally-tagged `{"QueryTxidResponse": {…}}` envelope a real
    /// Nabla emits (the client-side `WireMessage` carries requests only).
    fn response_envelope(status: &str) -> Vec<u8> {
        let body = Value::Map(vec![
            (Value::Text("txid".into()), Value::Bytes(TXID.to_vec())),
            (Value::Text("status".into()), Value::Text(status.into())),
            (Value::Text("registered_by".into()), Value::Bytes(vec![])),
            (Value::Text("nabla_node_pk".into()), Value::Bytes(vec![1u8; 32])),
            (Value::Text("nabla_signature".into()), Value::Bytes(vec![2u8; 64])),
            (Value::Text("nabla_tick".into()), Value::Integer(42u64.into())),
            // YPX-001 §1.5.1b — signed, mandatory (§13). Honest transitional
            // values until Nabla signs origins (wave 3): no origin vouched for.
            (Value::Text("origin".into()), Value::Null),
            (Value::Text("sender_registered_at_tick".into()), Value::Integer(0u64.into())),
            (Value::Text("txid_service".into()), Value::Text("hashmap".into())),
            (Value::Text("nbc_issuer_pk".into()), Value::Bytes(vec![])),
            (Value::Text("nbc_signature".into()), Value::Bytes(vec![])),
            (Value::Text("nbc_commitment".into()), Value::Bytes(vec![])),
            // ForkSettlement §9h [R53] (W7a) — signed, mandatory (§13). Unsigned
            // fixture: no healthy vouch claimed.
            (Value::Text("oods_size".into()), Value::Integer(0u64.into())),
            (Value::Text("oods_healthy".into()), Value::Bool(false)),
            // ForkSettlement §9p — signed, mandatory (§13). No origin ⇒ Unknown.
            (Value::Text("origin_status".into()), Value::Text("Unknown".into())),
            (Value::Text("claim_status".into()), Value::Text("UNCLAIMED".into())),
        ]);
        let env = Value::Map(vec![(Value::Text("QueryTxidResponse".into()), body)]);
        let mut buf = Vec::new();
        ciborium::into_writer(&env, &mut buf).unwrap();
        buf
    }

    #[test]
    fn yields_typed_query_txid_request_over_tcp() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        match m.step(None) {
            StepResult::Yield(IoRequest::NablaTcp { address, payload }) => {
                assert_eq!(address, "nabla-a:7300");
                let req: WireMessage = ciborium::from_reader(payload.as_slice()).expect("decode");
                match req {
                    WireMessage::QueryTxidRequest(QueryTxidRequest { txid }) => assert_eq!(txid, TXID),
                    other => panic!("expected QueryTxidRequest, got {other:?}"),
                }
            }
            other => panic!("expected NablaTcp yield, got {:?}", other),
        }
    }

    #[test]
    fn first_node_responds() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        let _ = m.step(None);
        match m.step(Some(IoResult::NablaTcp(Ok(response_envelope("NOT_REDEEMED"))))) {
            StepResult::Done(Some(r)) => {
                assert_eq!(r.txid, TXID);
                assert_eq!(r.status, "NOT_REDEEMED");
                assert_eq!(r.nabla_tick, 42);
            }
            other => panic!("expected Done(Some), got {:?}", other),
        }
    }

    #[test]
    fn first_fails_second_succeeds() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        let _ = m.step(None);
        match m.step(Some(IoResult::NablaTcp(Err("connection refused".to_string())))) {
            StepResult::Yield(IoRequest::NablaTcp { address, .. }) => {
                assert_eq!(address, "nabla-b:7300");
            }
            other => panic!("expected fallthrough yield, got {:?}", other),
        }
        match m.step(Some(IoResult::NablaTcp(Ok(response_envelope("REDEEMED"))))) {
            StepResult::Done(Some(r)) => assert_eq!(r.status, "REDEEMED"),
            other => panic!("expected Done(Some), got {:?}", other),
        }
    }

    /// Bytes that are not a `QueryTxidResponse` (e.g. a rejection) must not
    /// win — the old HTTP machine returned any body, so a `410 Gone` page
    /// would have read as an answer.
    #[test]
    fn non_response_bytes_fall_through() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        let _ = m.step(None);
        match m.step(Some(IoResult::NablaTcp(Ok(b"410 Gone".to_vec())))) {
            StepResult::Yield(IoRequest::NablaTcp { address, .. }) => {
                assert_eq!(address, "nabla-b:7300");
            }
            other => panic!("expected fallthrough yield, got {:?}", other),
        }
        match m.step(Some(IoResult::NablaTcp(Ok(b"garbage".to_vec())))) {
            StepResult::Done(None) => {}
            other => panic!("expected Done(None), got {:?}", other),
        }
    }

    #[test]
    fn all_fail_returns_none() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaTcp(Err("a".to_string()))));
        match m.step(Some(IoResult::NablaTcp(Err("b".to_string())))) {
            StepResult::Done(None) => {}
            other => panic!("expected Done(None), got {:?}", other),
        }
    }

    #[test]
    fn empty_address_list_returns_none_immediately() {
        let mut m = NablaQueryTxidMachine::new(Vec::new(), TXID);
        match m.step(None) {
            StepResult::Done(None) => {}
            other => panic!("expected Done(None), got {:?}", other),
        }
    }

    #[test]
    fn wrong_io_result_variant_yields_err() {
        let mut m = NablaQueryTxidMachine::new(addrs(), TXID);
        let _ = m.step(None);
        match m.step(Some(IoResult::Now(0))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err, got {:?}", other),
        }
    }
}
