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
