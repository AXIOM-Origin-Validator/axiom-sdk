//! Machine for `nabla_query_txid` — fetch a transaction's attestation
//! from Nabla. Read-only, idempotent, no wallet writes.
//!
//! This is the proof-of-concept Machine that exercises the architecture
//! end-to-end on every supported platform (desktop sync + browser
//! async) before the larger send / redeem / heal Machines follow.
//!
//! The Machine yields one [`IoRequest::NablaHttp`] per Nabla address in
//! the input list. The first response that parses as JSON wins; the
//! Machine returns the **raw response body** on success and `None` if
//! every node was unreachable or returned malformed bytes.
//!
//! JSON parsing is left to the caller so that `axiom-sdk-core` does not
//! impose `serde_json` on Machine consumers that only need the bytes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::errors::{ErrorCode, SdkError};
use crate::machine::{HttpMethod, IoRequest, IoResult, Machine, StepResult};

/// Iterates over a list of Nabla addresses, GETs `/query-txid?txid=X`
/// from each, and returns the body of the first successful response.
pub struct NablaQueryTxidMachine {
    addresses: Vec<String>,
    txid_hex: String,
    next_idx: usize,
    request_in_flight: bool,
}

impl NablaQueryTxidMachine {
    pub fn new(addresses: Vec<String>, txid_hex: String) -> Self {
        Self {
            addresses,
            txid_hex,
            next_idx: 0,
            request_in_flight: false,
        }
    }
}

impl Machine for NablaQueryTxidMachine {
    /// `Some(body)` on the first node that responds with bytes;
    /// `None` if every node failed.
    type Output = Option<Vec<u8>>;

    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output> {
        if self.request_in_flight {
            let result = match input {
                Some(IoResult::NablaHttp(r)) => r,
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
            if let Ok(body) = result {
                return StepResult::Done(Some(body));
            }
            // Fallthrough: try the next address.
        } else if input.is_some() {
            return StepResult::Err(SdkError::fatal(
                ErrorCode::InternalError,
                "NablaQueryTxidMachine: driver provided IoResult before any Yield",
            ));
        }

        if self.next_idx >= self.addresses.len() {
            return StepResult::Done(None);
        }

        let address = self.addresses[self.next_idx].clone();
        self.request_in_flight = true;
        StepResult::Yield(IoRequest::NablaHttp {
            address,
            method: HttpMethod::Get,
            path: format!("/query-txid?txid={}", self.txid_hex),
            body: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    fn addrs() -> Vec<String> {
        vec!["nabla-a:9100".to_string(), "nabla-b:9100".to_string()]
    }

    #[test]
    fn first_node_responds() {
        let mut m = NablaQueryTxidMachine::new(addrs(), "abc".to_string());

        match m.step(None) {
            StepResult::Yield(IoRequest::NablaHttp { address, method, path, body }) => {
                assert_eq!(address, "nabla-a:9100");
                assert_eq!(method, HttpMethod::Get);
                assert_eq!(path, "/query-txid?txid=abc");
                assert!(body.is_empty());
            }
            other => panic!("expected NablaHttp yield, got {:?}", other),
        }

        match m.step(Some(IoResult::NablaHttp(Ok(b"{\"x\":1}".to_vec())))) {
            StepResult::Done(Some(body)) => assert_eq!(body, b"{\"x\":1}"),
            other => panic!("expected Done(Some), got {:?}", other),
        }
    }

    #[test]
    fn first_fails_second_succeeds() {
        let mut m = NablaQueryTxidMachine::new(addrs(), "abc".to_string());

        let _ = m.step(None);
        match m.step(Some(IoResult::NablaHttp(Err("connection refused".to_string())))) {
            StepResult::Yield(IoRequest::NablaHttp { address, .. }) => {
                assert_eq!(address, "nabla-b:9100");
            }
            other => panic!("expected fallthrough yield, got {:?}", other),
        }

        match m.step(Some(IoResult::NablaHttp(Ok(b"ok".to_vec())))) {
            StepResult::Done(Some(body)) => assert_eq!(body, b"ok"),
            other => panic!("expected Done(Some), got {:?}", other),
        }
    }

    #[test]
    fn all_fail_returns_none() {
        let mut m = NablaQueryTxidMachine::new(addrs(), "abc".to_string());
        let _ = m.step(None);
        let _ = m.step(Some(IoResult::NablaHttp(Err("a".to_string()))));
        match m.step(Some(IoResult::NablaHttp(Err("b".to_string())))) {
            StepResult::Done(None) => {}
            other => panic!("expected Done(None), got {:?}", other),
        }
    }

    #[test]
    fn empty_address_list_returns_none_immediately() {
        let mut m = NablaQueryTxidMachine::new(Vec::new(), "abc".to_string());
        match m.step(None) {
            StepResult::Done(None) => {}
            other => panic!("expected Done(None), got {:?}", other),
        }
    }

    #[test]
    fn wrong_io_result_variant_yields_err() {
        let mut m = NablaQueryTxidMachine::new(addrs(), "abc".to_string());
        let _ = m.step(None);
        match m.step(Some(IoResult::Now(0))) {
            StepResult::Err(_) => {}
            other => panic!("expected Err, got {:?}", other),
        }
    }
}
