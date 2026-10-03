//! AXIOM SDK — official client library with desktop defaults.
//!
//! Re-exports `axiom-sdk-core` and provides platform-specific implementations:
//! - [`FsStorage`] — filesystem storage with atomic writes
//! - [`DesktopPlatform`] — flock, getrandom, std::time
//! - [`TcpNablaTransport`] — direct TCP CBOR to Nabla nodes (the
//!   one allowed direct network protocol for the SDK)
//!
//! **Architectural invariant**: the SDK speaks UMP and writes to a
//! maildir; transports (KIDDO/SMTP, future TCP-ANTIE etc.)
//! live in the sibling crate `axiom-sdk-transports` and run as
//! application-owned daemons. The only direct network call from this
//! crate is to Nabla via [`TcpNablaTransport`]. See
//! `docs/AXIOM_DESIGN_TransportLayer.md` for the full contract.

// SDK-wide clippy allows:
// * too_many_arguments: wire-boundary functions (send / redeem / heal /
//   register / FFI bindings) naturally take >7 args (consumed_state_id,
//   wallet_seq, sender, receiver, amount, ref, nonce, epoch, is_heal,
//   ...). Splitting them into "Config" structs is a real refactor and
//   a net loss for callers; the wire shape is what it is.
// * type_complexity: nested `Vec<(Vec<u8>, Option<...>, ...)>` shapes
//   appear in CBOR/wire-mutation code where the structure mirrors the
//   protocol payload; a type alias buys readability but doesn't
//   simplify the actual shape.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

// Re-export everything from core.
pub use axiom_sdk_core::*;

mod fs_storage;
mod desktop_platform;
mod tcp_nabla;
// ⚠ VALIDATOR OPERATORS ONLY — see the module banner.
pub mod validator_join;
pub mod send;
// Native-only producers stay in axiom-sdk (need Wallet + Nabla + Storage).
pub use send::{send_retained, send_retained_pq, export_send_proof};
// Core-attested CL12 verifier (native-only — runs the Core ELF via the DMAP-VM).
pub mod send_proof_core;
pub use send_proof_core::{verify_send_proof_core, CoreSendProofVerdict};
// The pure verifier + renderers + types live in axiom-sdk-core (WASM-safe) and
// are re-exported here so the public `axiom_sdk::` API is unchanged.
pub use axiom_sdk_core::send_proof::{
    minimal_receipt_for_proof, minimal_receipt_for_proof_keep_vbc, render_send_certificate,
    render_send_certificate_pdf, verify_send_proof, verify_send_proof_pq, RetainedSend,
    SendProofVerdict, AXIOM_VERIFICATION_ANCHOR_REF, SEND_PROOF_FORMAT_VERSION,
};
pub mod redeem;
pub mod nabla;
pub mod nabla_picker;
pub mod registration;
pub mod carrier_status;
pub mod heal;
pub mod cl1;
pub mod cl5;
pub mod ark_finalize;
pub mod ark_trade;
mod cl_common;
pub mod runtime;
pub mod validator_avoid;
pub use runtime::{setup, ensure_setup, is_initialized, warm_jit, is_jit_warm,
    declare_carriers, declared_carriers, validator_table, ValidatorSource};
pub mod discovery;
pub mod sync_driver;
pub mod fact_dump;
pub mod outbox;

pub use fs_storage::FsStorage;
pub use desktop_platform::DesktopPlatform;
pub use tcp_nabla::TcpNablaTransport;
