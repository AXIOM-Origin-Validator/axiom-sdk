//! Browser-side async transport for [`axiom_sdk_core::Machine`] drivers.
//!
//! A browser can only speak HTTP/WebSocket, and Nabla refuses functional
//! HTTP. So every off-device IO goes to TOT, never to Nabla directly: the
//! async driver in [`crate::async_driver`] turns each `NablaTcp` request
//! into a call on a JS-supplied transport object, which carries the CBOR
//! frame over TOT's `/nabla/<n>` WebSocket tunnel to Nabla's TCP port
//! (`apps/webclient/web/transport.js`).
//!
//! The JS side must provide an object with this shape:
//!
//! ```js
//! const transport = {
//!   async nablaTcp(address, payload) {},        // → Uint8Array (response frame)
//!   async deliver(validatorEmail, payload) {},  // → any (TOT /intake)
//!   // optional: cl1(...), cl5(...) worker offload (cl5 resolves to Cl5Run CBOR)
//! };
//! ```

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Wraps the JS transport object (`nablaTcp`, `deliver`, optional `cl1`/`cl5`).
pub struct JsAsyncTransport {
    obj: JsValue,
}

impl JsAsyncTransport {
    pub fn new(obj: JsValue) -> Self {
        Self { obj }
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
    /// privateKey, now, factCertificates) -> Uint8Array` (the signed DMAP
    /// attestation bytes; 7 declared params, the order of lib.rs `cl1Run`).
    /// KI#242: `txJson` / `stateJson` are historical JS names — they carry the
    /// CBOR of `axiom_sdk_core::machine::cl1_worker_inputs_to_cbor` (opaque
    /// bytes to the page). A stale worker that still expects JSON fails to
    /// decode, errors, and the driver runs CL1 in-process.
    /// `factCertificates` is the CBOR `Vec<VBCProofBundle>` the in-process
    /// `avm::run_cl1` gets (YP §26.17.6.5 B4) — a worker proof must run on the
    /// SAME inputs, or its input_hash differs from what Lambda recomputes.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_cl1(
        &self,
        tx: &axiom_core_logic::types::Transaction,
        current_state: Option<&axiom_core_logic::types::WalletState>,
        prev_receipts: Option<&[u8]>,
        fact_chain: Option<&[u8]>,
        client_private_key: &[u8],
        now: u64,
        fact_certificates: &[axiom_core_logic::types::VBCProofBundle],
    ) -> Result<Option<Vec<u8>>, String> {
        let func = match self.method("cl1") {
            Some(f) => f,
            None => return Ok(None),
        };
        // Stale-page guard: the current CL1 closure declares 7 params. An older
        // closure drops `factCertificates` and its worker would prove different
        // inputs than the in-process path — never offload to it; run in-process.
        // JS `Function.length` is the declared-parameter count.
        if func.length() < 7 {
            return Ok(None);
        }
        let mut certs = Vec::new();
        ciborium::ser::into_writer(&fact_certificates, &mut certs)
            .map_err(|e| alloc::format!("cl1: CBOR encode fact_certificates: {e}"))?;
        let (tx_cbor, state_cbor) =
            axiom_sdk_core::machine::cl1_worker_inputs_to_cbor(tx, current_state)?;
        let args = js_sys::Array::new();
        args.push(&u8arr(&tx_cbor));
        args.push(&u8arr(&state_cbor));
        args.push(&opt_u8arr(prev_receipts));
        args.push(&opt_u8arr(fact_chain));
        args.push(&u8arr(client_private_key));
        args.push(&JsValue::from_f64(now as f64));
        args.push(&u8arr(&certs));
        let bytes = self.apply_promise(&func, &args, "cl1").await?;
        Ok(Some(bytes))
    }

    /// Offload the CL5 run to a JS-side `cl5(...)` (the Web Worker). Same
    /// fallback contract as [`Self::run_cl1`]: `Ok(None)` = no worker, run
    /// in-process.
    ///
    /// The worker returns the WHOLE run as `Cl5Run::to_cbor` bytes (lib.rs
    /// `cl5Run`) — the redeem machine builds its Nabla leg from the run's own
    /// `PublicInputs` / `PublicOutputs` (Fork Settlement W7e-a), so a bare
    /// attestation is not enough. Bytes that do not decode as a run (a stale
    /// cached worker returning the pre-W7e attestation) are an `Err`, and the
    /// async driver then runs CL5 in-process — never a partial run.
    ///
    /// JS shape: `async cl5(receiverPk, chequeBundle, balance, walletSeq,
    /// stateId, chequeClaimProof|null, txidAttestation|null, privateKey, now,
    /// currentHibernation, oodsAttestation|null, currentWallClockLock,
    /// currentEmissionClaimedEpoch, currentStakeFloorUntil, currentWalletFormat,
    /// prevReceipts) -> Uint8Array` (16 declared params; `prevReceipts` = CBOR
    /// `Vec<Receipt>`, the receiver's last receipt — Fable review 2026-10-01
    /// F-1(b)). The
    /// u64 wallet-state fields go over as BigInt (lossless; a Number would
    /// round above 2^53 and move the proof's input hash).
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
        // YPX-020: receiver's current hibernation_until.
        current_hibernation: u64,
        // YPX-022 §2.2.2: the wallet's cached OODS reading (CBOR).
        oods_attestation: Option<&[u8]>,
        // §5.2.2c: the stake lock (slot 6) — CL5 refuses a redeem while held.
        current_wall_clock_lock: u64,
        // §4.2a: the sixth §15 field.
        current_emission_claimed_epoch: u64,
        current_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
        current_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
        // Fable review 2026-10-01 F-1(b) — the receiver's last k-signed receipt.
        prev_receipts: &[axiom_core_logic::types::Receipt],
    ) -> Result<Option<axiom_sdk_core::Cl5Run>, String> {
        let func = match self.method("cl5") {
            Some(f) => f,
            None => return Ok(None),
        };
        // Stale-page guard: the current CL5 closure declares 16 params (the two
        // ValidatorJoin §6b.13 fields, then the F-1(b) `prevReceipts`, last). An
        // older closure drops trailing fields and its worker would run CL5 on
        // inputs that differ from the envelope Lambda recomputes — never offload
        // to it; run in-process.
        // JS `Function.length` is the declared-parameter count.
        if func.length() < 16 {
            return Ok(None);
        }
        let args = js_sys::Array::new();
        args.push(&u8arr(receiver_pk));
        args.push(&u8arr(cheque_bundle));
        args.push(&JsValue::from(current_balance));
        args.push(&JsValue::from(wallet_seq));
        args.push(&u8arr(state_id));
        args.push(&opt_u8arr(cheque_claim_proof));
        args.push(&opt_u8arr(txid_attestation));
        args.push(&u8arr(client_private_key));
        args.push(&JsValue::from_f64(now as f64));
        args.push(&JsValue::from(current_hibernation));
        args.push(&opt_u8arr(oods_attestation));
        args.push(&JsValue::from(current_wall_clock_lock));
        args.push(&JsValue::from(current_emission_claimed_epoch));
        // §6b.13 — the floor (u64 → BigInt) and the format block as CBOR bytes.
        args.push(&JsValue::from(current_stake_floor_until));
        let mut fmt_cbor = alloc::vec::Vec::new();
        ciborium::into_writer(&current_wallet_format, &mut fmt_cbor)
            .map_err(|e| alloc::format!("cl5: wallet_format encode: {e}"))?;
        args.push(&u8arr(&fmt_cbor));
        // F-1(b) — the receiver's last receipt as CBOR `Vec<Receipt>`.
        let mut prev_cbor = alloc::vec::Vec::new();
        ciborium::into_writer(&prev_receipts, &mut prev_cbor)
            .map_err(|e| alloc::format!("cl5: prev_receipts encode: {e}"))?;
        args.push(&u8arr(&prev_cbor));
        let bytes = self.apply_promise(&func, &args, "cl5").await?;
        axiom_sdk_core::Cl5Run::from_cbor(&bytes).map(Some)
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
