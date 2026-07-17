//! Browser implementation of the SDK [`Platform`] trait.
//!
//! - `random_bytes` — Web Crypto (`crypto.getRandomValues`) via the
//!   `getrandom` crate's `js` feature.
//! - `now_unix_secs` — `Date.now()` divided by 1000.
//! - `acquire_lock` — no-op. Browsers run a single thread per origin per
//!   document; the SDK's lock model is for concurrent OS processes, which
//!   does not apply.
//! - `sleep_ms` — panics. There is no synchronous sleep in JS. The polling
//!   paths inside `axiom-sdk-core::send`/`recv` rely on this and are
//!   therefore not yet exposed by `axiom-sdk-wasm`. Wallet lifecycle, sign,
//!   address, status, and denomination paths never call `sleep_ms`.

use alloc::boxed::Box;

use axiom_sdk_core::traits::{LockGuard, Platform};
use axiom_sdk_core::SdkResult;

pub struct WebPlatform;

impl WebPlatform {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WebPlatform {
    fn default() -> Self {
        Self::new()
    }
}

struct NoopGuard;
impl LockGuard for NoopGuard {}

impl Platform for WebPlatform {
    fn acquire_lock(&self, _name: &str) -> SdkResult<Box<dyn LockGuard>> {
        Ok(Box::new(NoopGuard))
    }

    fn random_bytes(&self, buf: &mut [u8]) {
        getrandom::getrandom(buf).expect("Web Crypto getRandomValues failed");
    }

    fn now_unix_secs(&self) -> u64 {
        (js_sys::Date::now() / 1000.0) as u64
    }

    fn sleep_ms(&self, _ms: u64) {
        panic!(
            "WebPlatform::sleep_ms called — synchronous sleep is not available in browsers. \
             This usually means a send/recv path was invoked; those are not exposed in \
             axiom-sdk-wasm yet (they require an async wrapper). Use the wallet lifecycle, \
             sign, address, status, and denomination APIs instead."
        );
    }
}
