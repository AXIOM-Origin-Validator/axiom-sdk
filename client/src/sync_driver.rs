//! Desktop synchronous driver for `axiom_sdk_core::Machine`.
//!
//! Two entry points:
//!
//! - [`run_sync`] — minimal driver for read-only / network-only Machines
//!   (today: `NablaQueryTxidMachine`). Knows how to fulfil `NablaTcp`
//!   and `Now`. Any other variant the Machine yields is rejected with a
//!   fatal `InternalError` so drift between Machine yields and driver
//!   capability surfaces immediately rather than silently.
//!
//! - [`run_sync_full`] — driver for action Machines. NOTE: no desktop
//!   production path drives any Machine today (the 2c SendMachine cutover
//!   was reverted; the live machines are the WASM generation driven by
//!   sdk/wasm's run_async_full). This driver survives for tests/future use.
//!   Adds the storage, deliver, sleep, NablaTcp, and Random arms by
//!   taking the host environment bundle (storage, transport, platform,
//!   deliver callback) explicitly.

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::machine::{IoRequest, IoResult, Machine, StepResult};
use axiom_sdk_core::traits::{NablaTransport, Platform, Storage};

/// Drive a network-only [`Machine`] to completion. See module docs.
pub fn run_sync<M, N, P>(machine: &mut M, transport: &N, platform: &P) -> SdkResult<M::Output>
where
    M: Machine,
    N: NablaTransport,
    P: Platform,
{
    let mut input: Option<IoResult> = None;
    loop {
        match machine.step(input.take()) {
            StepResult::Yield(req) => {
                input = Some(execute_query(req, transport, platform)?);
            }
            StepResult::Done(out) => return Ok(out),
            StepResult::Err(e) => return Err(e),
        }
    }
}

/// Drive a full-IO [`Machine`] to completion. (No desktop production
/// caller today — the 2c SendMachine cutover was reverted; see
/// AXIOM_DESIGN_SDK_Machines.md preamble.)
///
/// `deliver` is the validator delivery callback — desktop callers pass
/// a closure that hands off to KIDDO; alternative transports
/// (HTTP relay, mock for tests) plug in by changing the closure.
pub fn run_sync_full<M, S, N, P, D>(
    machine: &mut M,
    storage: &S,
    transport: &N,
    platform: &P,
    deliver: &D,
) -> SdkResult<M::Output>
where
    M: Machine,
    S: Storage,
    N: NablaTransport,
    P: Platform,
    D: Fn(&str, &[u8]) -> SdkResult<()>,
{
    let mut input: Option<IoResult> = None;
    loop {
        match machine.step(input.take()) {
            StepResult::Yield(req) => {
                input = Some(execute_full(req, storage, transport, platform, deliver)?);
            }
            StepResult::Done(out) => return Ok(out),
            StepResult::Err(e) => return Err(e),
        }
    }
}

// ── execute_* ──────────────────────────────────────────────────────────

fn execute_query<N: NablaTransport, P: Platform>(
    req: IoRequest,
    transport: &N,
    platform: &P,
) -> SdkResult<IoResult> {
    match req {
        IoRequest::NablaTcp { address, payload } => {
            let resp = transport
                .send_recv(&address, &payload)
                .map_err(|e| e.message);
            Ok(IoResult::NablaTcp(resp))
        }
        IoRequest::Now => Ok(IoResult::Now(platform.now_unix_secs())),
        other => Err(unsupported("run_sync", &other)),
    }
}

fn execute_full<S, N, P, D>(
    req: IoRequest,
    storage: &S,
    transport: &N,
    platform: &P,
    deliver: &D,
) -> SdkResult<IoResult>
where
    S: Storage,
    N: NablaTransport,
    P: Platform,
    D: Fn(&str, &[u8]) -> SdkResult<()>,
{
    Ok(match req {
        IoRequest::NablaTcp { address, payload } => {
            let resp = transport
                .send_recv(&address, &payload)
                .map_err(|e| e.message);
            IoResult::NablaTcp(resp)
        }
        IoRequest::DeliverToValidator { validator_email, payload } => {
            IoResult::Delivered(deliver(&validator_email, &payload).map_err(|e| e.message))
        }
        IoRequest::StorageList { path } => {
            IoResult::StorageList(storage.list_dir(&path).map_err(|e| e.message))
        }
        IoRequest::StorageRead { path } => {
            IoResult::StorageRead(storage.read(&path).map_err(|e| e.message))
        }
        IoRequest::StorageRename { from, to } => {
            IoResult::StorageRename(storage.rename(&from, &to).map_err(|e| e.message))
        }
        IoRequest::StorageWrite { path, data } => {
            IoResult::StorageWrite(storage.write_atomic(&path, &data).map_err(|e| e.message))
        }
        IoRequest::Sleep { ms } => {
            platform.sleep_ms(ms);
            IoResult::SleepDone
        }
        IoRequest::Random { len } => {
            let mut buf = vec![0u8; len];
            platform.random_bytes(&mut buf);
            IoResult::Random(buf)
        }
        IoRequest::RunCl1 {
            transaction,
            current_state,
            prev_receipts_cbor,
            fact_chain_cbor,
            fact_certificates,
            client_private_key,
        } => {
            // KI#242 — the Core types arrive as-is. ⚠ WAS `tx_json` /
            // `current_state_json` bytes re-parsed through `serde_json::Value`
            // with a `Null` fallback on ANY parse error, so a malformed state
            // ran CL1 on no state at all. prev_receipts / fact_chain are the
            // wallet's stored CBOR blobs (one Receipt; one FactChain).
            let prev_receipt_bytes: Vec<&[u8]> = prev_receipts_cbor
                .as_deref()
                .map(|b| vec![b])
                .unwrap_or_default();
            let fact_chain_bytes: Option<&[u8]> = fact_chain_cbor.as_deref();

            eprintln!(
                "[DRIVER-CL1-INPUT] prev_receipt_bytes.len={} (entries) fact_chain.len={}",
                prev_receipt_bytes.len(),
                fact_chain_bytes.map(|b| b.len()).unwrap_or(0),
            );
            let proof = match crate::cl1::run_cl1(
                None,
                &transaction,
                current_state.as_ref(),
                &prev_receipt_bytes,
                fact_chain_bytes,
                &fact_certificates,
                Some(&client_private_key), None,
            ) {
                Ok(r) if r.accepted => {
                    eprintln!("[DRIVER-CL1-RESULT] accepted, proof.len={}", r.execution_proof.len());
                    r.execution_proof
                }
                Ok(_) => {
                    eprintln!("[DRIVER-CL1-RESULT] REJECTED");
                    Vec::new()
                }
                Err(e) => {
                    eprintln!("[DRIVER-CL1-RESULT] ERROR: {:?}", e);
                    Vec::new()
                }
            };
            IoResult::Cl1Done(Ok(proof))
        }
        IoRequest::Now => IoResult::Now(platform.now_unix_secs()),
        other => return Err(unsupported("run_sync_full", &other)),
    })
}

fn unsupported(driver: &str, req: &IoRequest) -> SdkError {
    SdkError::fatal(
        ErrorCode::InternalError,
        format!("{}: unsupported IoRequest variant {:?}", driver, req),
    )
}
