//! Browser-side async driver for [`axiom_sdk_core::Machine`].
//!
//! Mirrors `axiom_sdk::sync_driver` (desktop) but yields control across
//! `await` points so the browser event loop / worker stays responsive.
//!
//! Two entry points, matching desktop:
//!
//! - [`run_async`] — network-only Machines (`NablaQueryTxidMachine`).
//!   Fulfils `NablaHttp` + `Now` only.
//! - [`run_async_full`] — action Machines (Send/Redeem). Adds storage,
//!   sleep, random, `NablaTcp`, `DeliverToValidator`, and `RunCl5`.
//!   `RunCl1` is wired in P5 (the SendMachine cutover); until then it
//!   surfaces a clear error so drift is loud, not silent.
//!
//! All off-device IO funnels through [`JsAsyncTransport`], which the JS
//! side backs with TOT (`/intake` for deliver, `/nabla/<n>` tunnel for
//! `NablaTcp`) — the WASM client never opens raw TCP.

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::machine::{IoRequest, IoResult, Machine, StepResult};
use axiom_sdk_core::traits::{Platform, Storage};

use crate::avm;
use crate::platform::WebPlatform;
use crate::transport::JsAsyncTransport;

/// Drive a network-only [`Machine`] to completion (see module docs).
pub async fn run_async<M>(
    machine: &mut M,
    transport: &JsAsyncTransport,
    platform: &WebPlatform,
) -> SdkResult<M::Output>
where
    M: Machine,
{
    let mut input: Option<IoResult> = None;
    loop {
        match machine.step(input.take()) {
            StepResult::Yield(IoRequest::NablaHttp { address, method, path, body }) => {
                let resp = transport
                    .http_request(&address, method.as_str(), &path, &body)
                    .await;
                input = Some(IoResult::NablaHttp(resp));
            }
            StepResult::Yield(IoRequest::Now) => {
                input = Some(IoResult::Now(platform.now_unix_secs()));
            }
            StepResult::Yield(other) => {
                return Err(unsupported("run_async", &other));
            }
            StepResult::Done(out) => return Ok(out),
            StepResult::Err(e) => return Err(e),
        }
    }
}

/// Drive a full-IO [`Machine`] (Send/Redeem) to completion.
///
/// `storage` is the wallet's own [`Storage`] (the Machine persists receipts
/// / FACT chain / cheques through it). `transport` is the TOT-backed JS
/// capability bundle. CL5 runs in-process through the WASM AVM; the
/// timestamp it stamps into the attestation comes from `platform`.
pub async fn run_async_full<M, S>(
    machine: &mut M,
    storage: &S,
    transport: &JsAsyncTransport,
    platform: &WebPlatform,
    on_step: Option<js_sys::Function>,
) -> SdkResult<M::Output>
where
    M: Machine,
    S: Storage,
{
    let mut input: Option<IoResult> = None;
    loop {
        match machine.step(input.take()) {
            StepResult::Yield(req) => {
                // Emit a coarse progress label for the meaningful steps so a
                // UI can show "signing / witness / registering / redeeming"
                // instead of a frozen spinner. Poll/storage/sleep are noise
                // and don't fire.
                if let (Some(cb), Some(label)) = (&on_step, io_label(&req)) {
                    let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(label));
                }
                input = Some(fulfill(req, storage, transport, platform).await?);
            }
            StepResult::Done(out) => return Ok(out),
            StepResult::Err(e) => return Err(e),
        }
    }
}

/// Coarse progress label for an `IoRequest`, or `None` for the noisy
/// poll/storage/sleep steps that shouldn't surface to the UI.
fn io_label(req: &IoRequest) -> Option<&'static str> {
    match req {
        IoRequest::RunCl1 { .. } => Some("cl1"),
        IoRequest::RunCl5 { .. } => Some("cl5"),
        IoRequest::DeliverToValidator { .. } => Some("deliver"),
        IoRequest::NablaTcp { .. } => Some("nabla"),
        _ => None,
    }
}

async fn fulfill<S: Storage>(
    req: IoRequest,
    storage: &S,
    transport: &JsAsyncTransport,
    platform: &WebPlatform,
) -> SdkResult<IoResult> {
    Ok(match req {
        IoRequest::NablaHttp { address, method, path, body } => {
            IoResult::NablaHttp(transport.http_request(&address, method.as_str(), &path, &body).await)
        }
        // TOT `/nabla/<n>` WS↔TCP tunnel — the browser speaks the same
        // CBOR WireMessage native clients send over raw TCP.
        IoRequest::NablaTcp { address, payload } => {
            IoResult::NablaTcp(transport.nabla_tcp(&address, &payload).await)
        }
        // TOT `/intake` WS — one binary UMP frame per submission.
        IoRequest::DeliverToValidator { validator_email, payload } => {
            IoResult::Delivered(transport.deliver(&validator_email, &payload).await)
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
        // Real async sleep — NOT WebPlatform::sleep_ms (which panics: there
        // is no synchronous sleep in a browser). Works in window + worker.
        IoRequest::Sleep { ms } => {
            sleep_ms(ms).await;
            IoResult::SleepDone
        }
        IoRequest::Random { len } => {
            let mut buf = vec![0u8; len];
            platform.random_bytes(&mut buf);
            IoResult::Random(buf)
        }
        IoRequest::RunCl5 {
            receiver_pk,
            cheque_bundle_cbor,
            current_balance,
            wallet_seq,
            current_hibernation,
            state_id,
            cheque_claim_proof_cbor,
            txid_attestation_cbor,
            oods_attestation_cbor,
            client_private_key,
        } => {
            let now = platform.now_unix_secs();
            // Prefer the JS-side worker (keeps the UI thread free); fall back
            // to in-process AVM if the transport exposes no `cl5`.
            let res = match transport
                .run_cl5(
                    &receiver_pk,
                    &cheque_bundle_cbor,
                    current_balance,
                    wallet_seq,
                    &state_id,
                    cheque_claim_proof_cbor.as_deref(),
                    txid_attestation_cbor.as_deref(),
                    &client_private_key,
                    now,
                    current_hibernation,
                    oods_attestation_cbor.as_deref(),
                )
                .await
            {
                Ok(Some(proof)) => Ok(proof),
                // No worker, OR the worker errored/timed out → run in-process.
                // The offload is purely best-effort; it must never fail the op.
                _ => avm::run_cl5(
                    &receiver_pk,
                    &cheque_bundle_cbor,
                    current_balance,
                    wallet_seq,
                    current_hibernation,
                    state_id,
                    cheque_claim_proof_cbor.as_deref(),
                    txid_attestation_cbor.as_deref(),
                    oods_attestation_cbor.as_deref(),
                    &client_private_key,
                    now,
                ),
            };
            IoResult::Cl5Done(res)
        }
        IoRequest::RunCl1 {
            tx_json,
            current_state_json,
            prev_receipts_json,
            fact_chain_json,
            client_private_key,
        } => {
            let now = platform.now_unix_secs();
            // `*_json` for prev_receipts / fact_chain are actually CBOR
            // bytes (raw byte-strings would corrupt through JSON) — mirrors
            // the desktop driver. The Machine sends a single prev-receipt
            // blob (or None) today.
            // Prefer the JS-side worker (no UI freeze); fall back to
            // in-process AVM if the transport exposes no `cl1`.
            let res = match transport
                .run_cl1(
                    &tx_json,
                    &current_state_json,
                    prev_receipts_json.as_deref(),
                    fact_chain_json.as_deref(),
                    &client_private_key,
                    now,
                )
                .await
            {
                Ok(Some(proof)) => Ok(proof),
                // No worker, OR the worker errored/timed out → run in-process.
                _ => {
                    let prev: Vec<&[u8]> = prev_receipts_json
                        .as_deref()
                        .map(|b| vec![b])
                        .unwrap_or_default();
                    avm::run_cl1(
                        &tx_json,
                        &current_state_json,
                        &prev,
                        fact_chain_json.as_deref(),
                        &client_private_key,
                        now,
                    )
                }
            };
            IoResult::Cl1Done(res)
        }
        IoRequest::Now => IoResult::Now(platform.now_unix_secs()),
        // IoRequest is #[non_exhaustive]; a future variant surfaces loudly.
        other => return Err(unsupported("run_async_full", &other)),
    })
}

/// Async millisecond sleep via the global `setTimeout` (present in both a
/// Window and a WorkerGlobalScope). Degrades to immediate-resolve if the
/// host exposes no `setTimeout`.
async fn sleep_ms(ms: u64) {
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let global = js_sys::global();
        let set_timeout = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok());
        match set_timeout {
            Some(st) => {
                let _ = st.call2(&global, &resolve, &JsValue::from_f64(ms as f64));
            }
            None => {
                let _ = resolve.call0(&JsValue::NULL);
            }
        }
    });
    let _ = JsFuture::from(promise).await;
}

fn unsupported(driver: &str, req: &IoRequest) -> SdkError {
    SdkError::fatal(
        ErrorCode::InternalError,
        format!("{}: unsupported IoRequest variant {:?}", driver, req),
    )
}
