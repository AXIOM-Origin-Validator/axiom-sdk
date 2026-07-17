//! Asynchronous-friendly state-machine API for SDK protocol operations.
//!
//! Multi-step protocol operations (send, recv, redeem, heal,
//! `nabla_query_txid`) are expressed as types that implement [`Machine`].
//! A driver loops on `step()`, fulfilling each yielded [`IoRequest`]
//! against the host environment (storage, transport, clock) and feeding
//! the [`IoResult`] back into the next call.
//!
//! Two drivers exist outside this crate:
//! - **Desktop / sync** — `axiom_sdk::sync_driver::run_sync`. Fulfils
//!   IoRequests against [`crate::Storage`] / [`crate::NablaTransport`] /
//!   [`crate::Platform`].
//! - **Browser / async** — `axiom_sdk_wasm::async_driver::run_async`.
//!   Fulfils via fetch-friendly `AsyncTransport` and JS-side storage.
//!
//! The split lets the same Machine logic run on every supported
//! platform without touching protocol code in the platform layer.
//!
//! # Adding new IO variants
//!
//! [`IoRequest`] and [`IoResult`] are `#[non_exhaustive]`. Adding
//! variants is non-breaking for third-party drivers, which must keep
//! a wildcard arm and reject unknown IO with a fatal error.

use alloc::string::String;
use alloc::vec::Vec;

use crate::errors::SdkError;

/// HTTP method for a Nabla request yielded by a Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl HttpMethod {
    /// Wire-format string ("GET", "POST", ...).
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
        }
    }
}

/// Every IO action a Machine can request from its driver.
///
/// The set of variants grows as more protocol operations are converted
/// to the Machine model. The enum is `#[non_exhaustive]` so adding
/// variants is non-breaking — third-party drivers must handle a
/// wildcard arm and surface unknown variants as a fatal error.
#[non_exhaustive]
#[derive(Debug)]
pub enum IoRequest {
    /// HTTP request to a Nabla node. Available on every platform.
    NablaHttp {
        address: String,
        method: HttpMethod,
        path: String,
        body: Vec<u8>,
    },

    /// CBOR-over-TCP request to a Nabla node. Wire format:
    /// `[4-byte BE length][CBOR payload]`. Used for register / ack
    /// flows that don't have an HTTP equivalent. Browser drivers
    /// without a TCP shim must surface this as `unsupported`.
    NablaTcp { address: String, payload: Vec<u8> },

    /// Deliver an outbound payload to a validator (KIDDO replacement
    /// on desktop; arbitrary HTTP relay or email gateway on
    /// browser/mobile). The payload bytes are an opaque envelope —
    /// the Machine builds them, the driver only transports.
    DeliverToValidator { validator_email: String, payload: Vec<u8> },

    /// List filenames in a directory. Empty vec for missing dirs.
    StorageList { path: String },

    /// Read a file. `None` for missing files.
    StorageRead { path: String },

    /// Rename / move a file (e.g. maildir new/ → cur/).
    StorageRename { from: String, to: String },

    /// Write a file atomically (write-to-tmp + rename where supported).
    StorageWrite { path: String, data: Vec<u8> },

    /// Sleep for `ms` milliseconds — used for poll backoff.
    Sleep { ms: u64 },

    /// Cryptographically secure random bytes. Yielded rather than
    /// pulled via [`crate::Platform::random_bytes`] so unit tests can
    /// replay a deterministic sequence.
    Random { len: usize },

    /// Run CL1 (client-side Core validation via embedded AVM) and
    /// produce the signed DMAP attestation that validators verify.
    ///
    /// All inputs are JSON-encoded byte blobs so the driver can
    /// fulfil this however it likes — desktop runs the embedded AVM
    /// in-process; browser drivers can call out to a server-side
    /// prover or a WASM-compiled AVM; mobile drivers can use a
    /// platform-native binding.
    ///
    /// **Security note:** `client_private_key` crosses the driver
    /// boundary because the DMAP attestation must be signed and the
    /// signing happens inside `run_cl1`. Drivers must not persist,
    /// log, or transmit this value. Browser / remote-prover drivers
    /// that want to keep the key local should ignore this field and
    /// either run a local AVM or use a service that does its own
    /// signing.
    RunCl1 {
        tx_json: Vec<u8>,
        current_state_json: Vec<u8>,
        prev_receipts_json: Option<Vec<u8>>,
        fact_chain_json: Option<Vec<u8>>,
        client_private_key: Vec<u8>,
    },

    /// Run CL5 (client-side redeem Core validation via embedded AVM) and
    /// produce the signed DMAP attestation validators verify — the redeem
    /// analog of [`IoRequest::RunCl1`].
    ///
    /// The struct payloads (`cheque_bundle`, `cheque_claim_proof`,
    /// `txid_attestation`) cross the boundary as CBOR blobs so any driver
    /// can deserialize them and run whatever AVM it has. The driver builds
    /// the canonical attestation inputs via
    /// `axiom_core_logic::cl5_inputs::build_cl5_attestation_inputs` — the
    /// single source of truth Lambda *also* recomputes against (CLAUDE.md
    /// §12) — so the `input_hash` is byte-identical across client + Lambda.
    ///
    /// Same `client_private_key` caveat as [`IoRequest::RunCl1`].
    RunCl5 {
        receiver_pk: Vec<u8>,
        cheque_bundle_cbor: Vec<u8>,
        current_balance: u64,
        wallet_seq: u64,
        /// YPX-020: the receiver's current `hibernation_until`. CL5 re-derives
        /// the §15 state anchor including this, and Core rejects a redeem on a
        /// hibernating wallet — so the value must travel with the request.
        current_hibernation: u64,
        state_id: [u8; 32],
        cheque_claim_proof_cbor: Option<Vec<u8>>,
        txid_attestation_cbor: Option<Vec<u8>>,
        /// YPX-021/§2.2.2: the wallet's cached Nabla OODS reading (CBOR).
        /// Core CL5 gates the hibernation-EXIT self-redeem (HAL/RECALL
        /// completion) on a verified-healthy reading — a completion redeem
        /// without one is refused retryable (E_OODS_UNHEALTHY_RETRY), so
        /// the value must travel into `build_cl5_attestation_inputs`.
        oods_attestation_cbor: Option<Vec<u8>>,
        client_private_key: Vec<u8>,
    },

    /// Current Unix time, seconds since epoch. Yielded (rather than
    /// pulled directly via [`crate::Platform::now_unix_secs`]) so unit
    /// tests can replay a deterministic time sequence.
    Now,
}

/// Result of fulfilling one [`IoRequest`].
///
/// Variants pair 1:1 with [`IoRequest`] variants. A mismatched pairing
/// is a driver bug — the Machine will return [`StepResult::Err`] with a
/// fatal `InternalError`.
///
/// IO outcomes that can fail use `Result<_, String>` rather than the
/// structured `SdkError` to keep driver→Machine plumbing simple. The
/// Machine wraps failures into structured errors when surfacing them
/// through `StepResult::Err`.
#[non_exhaustive]
#[derive(Debug)]
pub enum IoResult {
    /// HTTP response body (`Ok`) or transport error message (`Err`).
    NablaHttp(Result<Vec<u8>, String>),

    /// CBOR-over-TCP response (`Ok`) or transport error (`Err`).
    NablaTcp(Result<Vec<u8>, String>),

    /// Validator delivery outcome (`Ok` = handed off to transport;
    /// `Err` = transport failure).
    Delivered(Result<(), String>),

    /// Directory listing (`Ok`) or storage error (`Err`).
    StorageList(Result<Vec<String>, String>),

    /// File read — `Ok(Some)` for existing files, `Ok(None)` for
    /// missing files, `Err` for storage failures.
    StorageRead(Result<Option<Vec<u8>>, String>),

    /// Rename outcome.
    StorageRename(Result<(), String>),

    /// Atomic write outcome.
    StorageWrite(Result<(), String>),

    /// Sleep finished — drivers always succeed, so no Result wrapper.
    SleepDone,

    /// Random bytes filled to the requested length.
    Random(Vec<u8>),

    /// CL1 outcome — bytes are the *signed* DMAP attestation
    /// (Lambda-verifiable). Empty `Ok(vec![])` is the graceful-
    /// degradation case (Core ELF unavailable / CL1 rejected) — the
    /// Machine still proceeds and the validator will reject the TX
    /// for missing CL1 proof, surfacing as a normal protocol error
    /// rather than an SDK failure.
    Cl1Done(Result<Vec<u8>, String>),

    /// CL5 outcome — bytes are the *signed* DMAP attestation. Same
    /// graceful-degradation semantics as [`IoResult::Cl1Done`]: an empty
    /// `Ok(vec![])` means Core rejected / the ELF was unavailable; the
    /// Machine proceeds and the validator rejects for missing proof.
    Cl5Done(Result<Vec<u8>, String>),

    /// Unix time the driver observed.
    Now(u64),
}

/// Outcome of a single [`Machine::step`] call.
#[derive(Debug)]
pub enum StepResult<T> {
    /// IO required. Driver fulfils, then calls `step(Some(result))`.
    Yield(IoRequest),

    /// Machine finished. `T` is the public-API return value.
    Done(T),

    /// Unrecoverable error. The Machine cannot be resumed.
    Err(SdkError),
}

/// A multi-step protocol operation.
///
/// Implementations carry their own state across `step()` calls.
pub trait Machine {
    /// Final result on `Done`.
    type Output;

    /// Drive the machine one step forward.
    ///
    /// On the very first call, pass `None`. On every subsequent call,
    /// pass the [`IoResult`] that fulfils the [`IoRequest`] yielded by
    /// the previous call.
    fn step(&mut self, input: Option<IoResult>) -> StepResult<Self::Output>;
}
