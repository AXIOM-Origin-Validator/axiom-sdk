//! Browser-side async transport for [`axiom_sdk_core::Machine`] drivers.
//!
//! Browsers expose only async networking (fetch). The async driver in
//! [`crate::async_driver`] turns each [`axiom_sdk_core::IoRequest::NablaHttp`]
//! yielded by a Machine into a call on a JS-supplied transport object.
//!
//! The JS side must provide an object with this shape:
//!
//! ```js
//! const transport = {
//!   async httpRequest(address, method, path, body) {
//!     // address: string (e.g. "nabla-a:9100")
//!     // method:  "GET" | "POST" | "PUT" | "DELETE"
//!     // path:    string starting with "/"
//!     // body:    Uint8Array (possibly empty)
//!     // → resolve with Uint8Array (response body)
//!     // → reject with Error / string (treated as transport failure)
//!   },
//! };
//! ```
//!
//! Implementations typically wrap `fetch()` and translate AXIOM's
//! `address:port` form into a real URL using whatever host-side mapping
//! the application chooses (proxy, WS gateway, …).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Wraps a JS object exposing an async `httpRequest` method.
pub struct JsAsyncTransport {
    obj: JsValue,
}

impl JsAsyncTransport {
    pub fn new(obj: JsValue) -> Self {
        Self { obj }
    }

    /// Call the JS-side `httpRequest` and await the Promise.
    pub async fn http_request(
        &self,
        address: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let func = js_sys::Reflect::get(&self.obj, &JsValue::from_str("httpRequest"))
            .map_err(|_| "transport: missing httpRequest".to_string())?;
        let func: js_sys::Function = func
            .dyn_into()
            .map_err(|_| "transport.httpRequest is not a function".to_string())?;

        let body_arr = js_sys::Uint8Array::new_with_length(body.len() as u32);
        body_arr.copy_from(body);

        let promise_val = func
            .call4(
                &self.obj,
                &JsValue::from_str(address),
                &JsValue::from_str(method),
                &JsValue::from_str(path),
                &body_arr,
            )
            .map_err(|e| js_err_msg(&e))?;

        let promise: js_sys::Promise = promise_val
            .dyn_into()
            .map_err(|_| "transport.httpRequest must return a Promise".to_string())?;

        let resolved = JsFuture::from(promise).await.map_err(|e| js_err_msg(&e))?;

        let bytes: js_sys::Uint8Array = resolved
            .dyn_into()
            .map_err(|_| "transport.httpRequest must resolve to Uint8Array".to_string())?;

        Ok(bytes.to_vec())
    }

    /// CBOR-over-TCP to a Nabla node, tunnelled through TOT's `/nabla/<n>`
    /// WS↔TCP leg. The JS side resolves with the response bytes.
    ///
    /// JS shape: `async nablaTcp(address, payload) -> Uint8Array`.
    pub async fn nabla_tcp(&self, address: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let resolved = self
            .call_promise("nablaTcp", &JsValue::from_str(address), payload)
            .await?;
        let bytes: js_sys::Uint8Array = resolved
            .dyn_into()
            .map_err(|_| "transport.nablaTcp must resolve to Uint8Array".to_string())?;
        Ok(bytes.to_vec())
    }

    /// Deliver one outbound UMP envelope to a validator via TOT's `/intake`
    /// WS leg. The JS side resolves (any value) on success.
    ///
    /// JS shape: `async deliver(validatorEmail, payload) -> any`.
    pub async fn deliver(&self, validator_email: &str, payload: &[u8]) -> Result<(), String> {
        self.call_promise("deliver", &JsValue::from_str(validator_email), payload)
            .await?;
        Ok(())
    }

    /// Offload CL1 proof generation to a JS-side `cl1(...)` (a Web Worker, so
    /// the heavy AVM run doesn't freeze the UI thread). Returns `Ok(None)` if
    /// the transport doesn't expose `cl1` — the caller then runs it in-process.
    ///
    /// JS shape: `async cl1(txJson, stateJson, prevReceipts|null, factChain|null,
    /// privateKey, now) -> Uint8Array` (the signed DMAP attestation bytes).
    pub async fn run_cl1(
        &self,
        tx_json: &[u8],
        current_state_json: &[u8],
        prev_receipts: Option<&[u8]>,
        fact_chain: Option<&[u8]>,
        client_private_key: &[u8],
        now: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let func = match self.method("cl1") {
            Some(f) => f,
            None => return Ok(None),
        };
        let args = js_sys::Array::new();
        args.push(&u8arr(tx_json));
        args.push(&u8arr(current_state_json));
        args.push(&opt_u8arr(prev_receipts));
        args.push(&opt_u8arr(fact_chain));
        args.push(&u8arr(client_private_key));
        args.push(&JsValue::from_f64(now as f64));
        let bytes = self.apply_promise(&func, &args, "cl1").await?;
        Ok(Some(bytes))
    }

    /// Offload CL5 proof generation to a JS-side `cl5(...)`. Same fallback
    /// contract as [`Self::run_cl1`].
    ///
    /// JS shape: `async cl5(receiverPk, chequeBundle, balance, walletSeq,
    /// stateId, chequeClaimProof|null, txidAttestation|null, privateKey, now)
    /// -> Uint8Array`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_cl5(
        &self,
        receiver_pk: &[u8],
        cheque_bundle: &[u8],
        current_balance: u64,
        wallet_seq: u64,
        state_id: &[u8; 32],
        cheque_claim_proof: Option<&[u8]>,
        txid_attestation: Option<&[u8]>,
        client_private_key: &[u8],
        now: u64,
        // YPX-020: receiver's current hibernation_until. Pushed as the LAST
        // JS arg so an un-updated `cl5` worker safely ignores it (a trailing
        // arg) — for the common non-hibernating case (0) the worker result is
        // identical to before; the in-process avm::run_cl5 fallback always
        // gets the value positionally. The JS worker (cl-worker.js) should be
        // updated to read arg[9] when a hibernating-wallet redeem matters.
        current_hibernation: u64,
        // YPX-022 §2.2.2: the wallet's cached OODS reading (CBOR), trailing
        // like `current_hibernation` above. When `Some`, the envelope carries
        // it too — an un-updated worker that drops it would produce a proof
        // whose input_hash mismatches Lambda's recompute. The arity guard
        // below refuses to offload in that case (returns `Ok(None)` → the
        // async driver runs avm::run_cl5 in-process with the reading).
        // Webclient ships worker + wasm as one bundle so no skew in practice;
        // this guards a stale cached cl-worker.js.
        oods_attestation: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, String> {
        let func = match self.method("cl5") {
            Some(f) => f,
            None => return Ok(None),
        };
        // Stale-worker guard: the current CL5 closure declares 11 params
        // (…, currentHibernation, oodsAttestation). A cached pre-YPX-022
        // bundle declares fewer and would silently drop the reading — when a
        // reading MUST be carried, fall back to the in-process AVM instead.
        // JS `Function.length` is the declared-parameter count.
        if oods_attestation.is_some() && func.length() < 11 {
            return Ok(None);
        }
        let args = js_sys::Array::new();
        args.push(&u8arr(receiver_pk));
        args.push(&u8arr(cheque_bundle));
        args.push(&JsValue::from_f64(current_balance as f64));
        args.push(&JsValue::from_f64(wallet_seq as f64));
        args.push(&u8arr(state_id));
        args.push(&opt_u8arr(cheque_claim_proof));
        args.push(&opt_u8arr(txid_attestation));
        args.push(&u8arr(client_private_key));
        args.push(&JsValue::from_f64(now as f64));
        args.push(&JsValue::from_f64(current_hibernation as f64));
        args.push(&opt_u8arr(oods_attestation));
        let bytes = self.apply_promise(&func, &args, "cl5").await?;
        Ok(Some(bytes))
    }

    /// `self.obj[name]` as a Function, or `None` if absent / not a function.
    fn method(&self, name: &str) -> Option<js_sys::Function> {
        js_sys::Reflect::get(&self.obj, &JsValue::from_str(name))
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
    }

    /// Apply `func` with `args`, require a Promise → Uint8Array, await it.
    async fn apply_promise(
        &self,
        func: &js_sys::Function,
        args: &js_sys::Array,
        name: &str,
    ) -> Result<Vec<u8>, String> {
        let promise_val = func.apply(&self.obj, args).map_err(|e| js_err_msg(&e))?;
        let promise: js_sys::Promise = promise_val
            .dyn_into()
            .map_err(|_| alloc::format!("transport.{} must return a Promise", name))?;
        let resolved = JsFuture::from(promise).await.map_err(|e| js_err_msg(&e))?;
        let bytes: js_sys::Uint8Array = resolved
            .dyn_into()
            .map_err(|_| alloc::format!("transport.{} must resolve to Uint8Array", name))?;
        Ok(bytes.to_vec())
    }

    /// Shared helper: call `self.obj[method](arg0, Uint8Array(payload))`,
    /// require a Promise back, and await it.
    async fn call_promise(
        &self,
        method: &str,
        arg0: &JsValue,
        payload: &[u8],
    ) -> Result<JsValue, String> {
        let func = js_sys::Reflect::get(&self.obj, &JsValue::from_str(method))
            .map_err(|_| alloc::format!("transport: missing {}", method))?;
        let func: js_sys::Function = func
            .dyn_into()
            .map_err(|_| alloc::format!("transport.{} is not a function", method))?;

        let body_arr = js_sys::Uint8Array::new_with_length(payload.len() as u32);
        body_arr.copy_from(payload);

        let promise_val = func
            .call2(&self.obj, arg0, &body_arr)
            .map_err(|e| js_err_msg(&e))?;
        let promise: js_sys::Promise = promise_val
            .dyn_into()
            .map_err(|_| alloc::format!("transport.{} must return a Promise", method))?;
        JsFuture::from(promise).await.map_err(|e| js_err_msg(&e))
    }
}

fn u8arr(bytes: &[u8]) -> JsValue {
    let a = js_sys::Uint8Array::new_with_length(bytes.len() as u32);
    a.copy_from(bytes);
    a.into()
}

fn opt_u8arr(bytes: Option<&[u8]>) -> JsValue {
    match bytes {
        Some(b) => u8arr(b),
        None => JsValue::NULL,
    }
}

fn js_err_msg(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| {
            js_sys::Reflect::get(e, &JsValue::from_str("message"))
                .ok()
                .and_then(|v| v.as_string())
        })
        .unwrap_or_else(|| "unknown JS error".to_string())
}
