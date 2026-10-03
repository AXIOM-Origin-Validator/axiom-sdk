//! Real-browser smoke for the wallet create/info/status path — the exact
//! flow the web Onboarding screen runs. Run with:
//!   wasm-pack test --headless --safari        (or --chrome)
//!
//! Isolates "create wallet does nothing" between the SDK/bindgen/getrandom
//! layer (createInMemory) and the JS storage shim (create_with_js_storage).

#![cfg(target_arch = "wasm32")]

use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

use axiom_sdk_wasm::Wallet;

wasm_bindgen_test_configure!(run_in_browser);

// An in-memory JS storage object with the same shape the web app's shim
// uses (read / writeAtomic / listDir / rename / mkdirP / remove).
#[wasm_bindgen(inline_js = r#"
export function makeMemStorage() {
  const m = new Map();
  return {
    read(p){ return m.has(p) ? m.get(p) : null; },
    writeAtomic(p, d){ m.set(p, d.slice()); },
    listDir(p){ const pre = p.endsWith('/') ? p : p + '/'; const o = new Set();
      for (const k of m.keys()) if (k.startsWith(pre)) { const r = k.slice(pre.length); if (r && !r.includes('/')) o.add(r); }
      return [...o]; },
    rename(a, b){ const v = m.get(a); if (v === undefined) throw new Error('rename missing ' + a); m.set(b, v); m.delete(a); },
    mkdirP(_){}, remove(p){ m.delete(p); },
  };
}
"#)]
extern "C" {
    fn makeMemStorage() -> JsValue;
}

#[wasm_bindgen_test]
fn create_in_memory_then_info_status() {
    // SDK + wasm-bindgen + browser getrandom, no JS storage involved.
    let w = Wallet::create_in_memory("alice", "alice@axiom", "pw", "/wallets")
        .expect("createInMemory");
    let info = w.info().expect("info");
    assert!(!info.is_undefined() && !info.is_null(), "info() returned nothing");
    let status = w.status().expect("status");
    assert!(!status.is_undefined() && !status.is_null(), "status() returned nothing");
}

#[wasm_bindgen_test]
fn create_with_js_storage_exact_app_path() {
    // The exact path the web Onboarding screen runs.
    let storage = makeMemStorage();
    let w = Wallet::create_with_js_storage("bob", "bob@axiom", "pw", "/wallets", storage)
        .expect("createWithJsStorage");
    w.save().expect("save");
    let info = w.info().expect("info");
    assert!(!info.is_undefined() && !info.is_null());
    let status = w.status().expect("status");
    assert!(!status.is_undefined() && !status.is_null());
}

// CL1 worker offload boundary (KI: the worker path dropped fact_certificates).
// A page `cl1` declaring 7 params is offloaded to and receives the CBOR
// `Vec<VBCProofBundle>` as its 7th argument; one declaring fewer (a stale page
// that would drop the certificates) is never called — the driver then runs
// CL1 in-process on the full inputs.
#[wasm_bindgen(inline_js = r#"
export function makeCl1Transport(arity) {
  const t = { called: 0 };
  // Echo [arguments.length, ...7th argument] so the test sees both.
  const echo = function () {
    t.called++;
    const certs = arguments[6] || new Uint8Array(0);
    return Promise.resolve(new Uint8Array([arguments.length, ...certs]));
  };
  t.cl1 = arity >= 7
    ? function (a, b, c, d, e, f, g) { return echo.apply(null, arguments); }
    : function (a, b, c, d, e, f) { return echo.apply(null, arguments); };
  return t;
}
export function cl1Called(t) { return t.called; }
"#)]
extern "C" {
    fn makeCl1Transport(arity: u32) -> JsValue;
    fn cl1Called(t: &JsValue) -> u32;
}

#[wasm_bindgen_test]
async fn cl1_offload_carries_fact_certificates_as_the_seventh_arg() {
    let obj = makeCl1Transport(7);
    let t = axiom_sdk_wasm::JsAsyncTransport::new(obj.clone());
    let certs: Vec<axiom_core_logic::types::VBCProofBundle> = Vec::new();
    let out = t
        .run_cl1(b"tx", b"state", None, None, &[7u8; 32], 1, &certs)
        .await
        .expect("offload")
        .expect("a 7-param cl1 is offloaded to");
    assert_eq!(cl1Called(&obj), 1);
    assert_eq!(out[0], 7, "cl1 receives all 7 arguments");
    let mut want = Vec::new();
    ciborium::ser::into_writer(&certs, &mut want).unwrap();
    assert_eq!(&out[1..], &want[..], "7th argument = CBOR fact_certificates");
    let back: Vec<axiom_core_logic::types::VBCProofBundle> =
        ciborium::de::from_reader(&out[1..]).expect("decodes as cl1Run decodes it");
    assert!(back.is_empty());
}

#[wasm_bindgen_test]
async fn cl1_offload_refuses_a_page_closure_that_drops_fact_certificates() {
    let obj = makeCl1Transport(6);
    let t = axiom_sdk_wasm::JsAsyncTransport::new(obj.clone());
    let r = t.run_cl1(b"tx", b"state", None, None, &[7u8; 32], 1, &[]).await.expect("no error");
    assert!(r.is_none(), "a 6-param cl1 must not be offloaded to (in-process fallback)");
    assert_eq!(cl1Called(&obj), 0, "the stale closure is never called");
}
