//! Tiny bin that generates Swift bindings for the Mac wallet app.
//!
//! Run via `cargo run -p axiom-sdk-ffi --bin uniffi-bindgen -- generate
//!     --library target/release/libaxiom_sdk_ffi.dylib --language swift
//!     --out-dir apps/macos/AxiomWallet/Generated/`
//! after building the library, to regenerate Swift bindings whenever
//! the FFI surface changes.

fn main() {
    uniffi::uniffi_bindgen_main()
}
