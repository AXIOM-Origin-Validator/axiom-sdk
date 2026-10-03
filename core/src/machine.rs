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

/// Every IO action a Machine can request from its driver.
///
/// The set of variants grows as more protocol operations are converted
/// to the Machine model. The enum is `#[non_exhaustive]` so adding
/// variants is non-breaking — third-party drivers must handle a
/// wildcard arm and surface unknown variants as a fatal error.
#[non_exhaustive]
#[derive(Debug)]
pub enum IoRequest {
    /// CBOR-over-TCP request to a Nabla node — the ONLY way a Machine
    /// reaches Nabla. Wire format: `[4-byte BE length][CBOR payload]`.
    /// Nabla refuses functional HTTP (`410 Gone`), so there is no HTTP
    /// variant. A browser can only speak HTTP/WebSocket, so the browser
    /// driver carries this frame through TOT's `/nabla/<n>` tunnel, which
    /// hands it to Nabla over TCP.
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
    /// The inputs are the CORE TYPES Core runs on — the driver puts them into
    /// `PublicInputs` as they are (desktop: the embedded AVM in-process;
    /// browser: a WASM AVM, in-process or in a Web Worker, which receives them
    /// as CBOR). `prev_receipts_cbor` / `fact_chain_cbor` are the wallet's
    /// stored CBOR blobs (one `Receipt`; one `FactChain`), decoded by the
    /// driver with ciborium.
    ///
    /// ⚠ KI#242 (2026-10-02) — this variant carried `tx_json` /
    /// `current_state_json`: the machines serialised the `Transaction` and a
    /// hand-written `json!` state map to JSON bytes, and both drivers
    /// re-parsed them through `serde_json::Value`. A field missing from the
    /// `json!` map silently defaulted (`#[serde(default)]`) — the class that
    /// cost the 2026-09-06 lock and 2026-09-14 emission-epoch StateNotAnchored
    /// failures — and a `WalletState` that failed to decode became `None`
    /// (`.ok()`), i.e. CL1 ran on NO state. Typed fields make every §15 field
    /// a compile-time obligation of the builder. The two `*_json` blob names
    /// were already CBOR and are renamed for what they carry.
    ///
    /// **Security note:** `client_private_key` crosses the driver
    /// boundary because the DMAP attestation must be signed and the
    /// signing happens inside `run_cl1`. Drivers must not persist,
    /// log, or transmit this value. Browser / remote-prover drivers
    /// that want to keep the key local should ignore this field and
    /// either run a local AVM or use a service that does its own
    /// signing.
    RunCl1 {
        transaction: alloc::boxed::Box<axiom_core_logic::types::Transaction>,
        /// The declared pre-state Core anchors (§15). `None` only where Core
        /// itself takes no prior state.
        current_state: Option<axiom_core_logic::types::WalletState>,
        prev_receipts_cbor: Option<Vec<u8>>,
        fact_chain_cbor: Option<Vec<u8>>,
        /// YP §26.17.6.5 B4 — the certificates the chain's witnesses resolve to.
        fact_certificates: Vec<axiom_core_logic::types::VBCProofBundle>,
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
        /// §5.2.2c — the receiver's current stake lock. CL5 refuses a redeem
        /// while it is held (KI#133); the driver must carry it or the browser's
        /// local pre-check runs as though no lock existed.
        current_wall_clock_lock: u64,
        /// §4.2a — the receiver's current `emission_claimed_epoch`; the sixth §15 field.
        current_emission_claimed_epoch: u64,
        current_stake_floor_until: u64, // ValidatorJoin §6b.13 — the seventh §15 field, same rule
        current_wallet_format: axiom_core_logic::types::WalletFormat, // §6b.13 — the format block
        state_id: [u8; 32],
        /// Fable review 2026-10-01 F-1(b) — the receiver's last k-signed
        /// receipt (empty for a first-time receiver); the envelope ships the
        /// same value, and `build_cl5_attestation_inputs` hashes it.
        prev_receipts: alloc::vec::Vec<axiom_core_logic::types::Receipt>,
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

    /// CL5 outcome — the local run ([`Cl5Run`]): `proof` is the *signed*
    /// DMAP attestation (empty = Core rejected / no trace — the redeem
    /// machine fails fast on it), plus the run's own `PublicInputs` /
    /// `PublicOutputs`, which the redeem machine needs for its leg
    /// (Fork Settlement W7e-a, `redeem::redeem_leg_of_local_cl5`).
    Cl5Done(Result<Cl5Run, String>),

    /// Unix time the driver observed.
    Now(u64),
}

/// One local CL5 run, as the driver executed it (Fork Settlement W7e-a).
/// `inputs` are exactly what the AVM ran (the attestation-context inputs from
/// `cl5_inputs::build_cl5_attestation_inputs`), `outputs` exactly what Core
/// returned — never re-derived by the driver.
///
/// Serde: the WASM CL5 worker (`cl5Run` in `sdk/wasm/src/lib.rs`, run in
/// `apps/webclient/web/cl-worker.js`) hands the WHOLE run back to the page as
/// [`Cl5Run::to_cbor`] bytes, decoded by [`Cl5Run::from_cbor`] — the offload
/// stays off the UI thread and the redeem leg is built from the run the worker
/// actually executed. Browser-local handoff between two instances of the same
/// wasm build, not a protocol wire.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Cl5Run {
    pub proof: Vec<u8>,
    pub inputs: alloc::boxed::Box<axiom_core_logic::types::PublicInputs>,
    pub outputs: alloc::boxed::Box<axiom_core_logic::types::PublicOutputs>,
}

impl Cl5Run {
    /// CBOR bytes of the whole run (the CL5 worker's reply).
    pub fn to_cbor(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out)
            .map_err(|e| alloc::format!("Cl5Run CBOR encode: {e}"))?;
        Ok(out)
    }

    /// Decode [`Self::to_cbor`] bytes. Anything else — e.g. the bare
    /// attestation a stale cached worker returns — is an error, never a
    /// partial run.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, String> {
        ciborium::de::from_reader(bytes).map_err(|e| alloc::format!("Cl5Run CBOR decode: {e}"))
    }
}

/// The CL1 worker handoff (KI#242): `IoRequest::RunCl1`'s transaction and
/// declared state as the CBOR the WASM CL1 Web Worker receives (`cl1Run` in
/// `sdk/wasm/src/lib.rs`, called by `apps/webclient/web/cl-worker.js`, whose
/// argument names `txJson`/`stateJson` predate this and now carry CBOR —
/// opaque `Uint8Array`s to the page). Browser-local handoff between two
/// instances of the same wasm build, not a protocol wire. ONE encoder + ONE
/// decoder, so the worker and the in-process run cannot read different
/// inputs. `current_state` encodes `None` as CBOR null.
pub fn cl1_worker_inputs_to_cbor(
    transaction: &axiom_core_logic::types::Transaction,
    current_state: Option<&axiom_core_logic::types::WalletState>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut tx = Vec::new();
    ciborium::ser::into_writer(transaction, &mut tx)
        .map_err(|e| alloc::format!("CL1 worker: CBOR encode transaction: {e}"))?;
    let mut st = Vec::new();
    ciborium::ser::into_writer(&current_state, &mut st)
        .map_err(|e| alloc::format!("CL1 worker: CBOR encode current_state: {e}"))?;
    Ok((tx, st))
}

/// Decode [`cl1_worker_inputs_to_cbor`]. Anything else — e.g. the JSON a
/// stale cached page still sends — is an error (the transport then runs CL1
/// in-process), never a partially-read state.
pub fn cl1_worker_inputs_from_cbor(
    tx_cbor: &[u8],
    current_state_cbor: &[u8],
) -> Result<(axiom_core_logic::types::Transaction, Option<axiom_core_logic::types::WalletState>), String> {
    let tx = ciborium::de::from_reader(tx_cbor)
        .map_err(|e| alloc::format!("CL1 worker: bad transaction CBOR: {e}"))?;
    let st = ciborium::de::from_reader(current_state_cbor)
        .map_err(|e| alloc::format!("CL1 worker: bad current_state CBOR: {e}"))?;
    Ok((tx, st))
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

#[cfg(test)]
mod ki242_cl1_worker_tests {
    use super::{cl1_worker_inputs_from_cbor, cl1_worker_inputs_to_cbor};
    use axiom_core_logic::types::{TxKind, WalletFormat, WalletState};

    /// KI#242 — the CL1 worker handoff is lossless for a REAL signed claim
    /// transaction and a non-trivial state (every §15 term non-zero), `None`
    /// survives as `None`, and the JSON a stale cached page would still send is
    /// refused (the driver then runs CL1 in-process) — never read as a state.
    /// MUTATION: decode the state with `.ok().flatten()` semantics (a bad
    /// state → `None`) ⇒ the stale-JSON assertion goes RED.
    #[test]
    fn cl1_worker_cbor_handoff_is_lossless_and_refuses_json() {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let addr = axiom_core_logic::wallet_id::generate_wallet_id("dev@axiom.internal", "42", &pk).unwrap();
        let tx = crate::ump::build_genesis_claim_transaction(
            &sk.to_bytes(), &pk, &addr, 1, "r", 1, 1, [0u8; 32], 3).unwrap();
        assert_eq!(tx.kind, TxKind::ValidatorCommunityStakeClaim);
        let st = WalletState {
            public_key: pk.to_vec(), balance: 5, wallet_seq: 9, state_id: [0xAB; 32],
            auth_hash: Some([1; 32]), wallet_id: Some(addr.clone()), group_members: None,
            hibernation_until: 11, wall_clock_lock: 12, emission_claimed_epoch: 13,
            stake_floor_until: 14, wallet_format: WalletFormat::CURRENT,
        };
        let enc = |t: &axiom_core_logic::types::Transaction| {
            let mut b = alloc::vec::Vec::new();
            ciborium::ser::into_writer(t, &mut b).unwrap();
            b
        };
        let encs = |s: &Option<WalletState>| {
            let mut b = alloc::vec::Vec::new();
            ciborium::ser::into_writer(s, &mut b).unwrap();
            b
        };
        let (tb, sb) = cl1_worker_inputs_to_cbor(&tx, Some(&st)).unwrap();
        let (tx2, st2) = cl1_worker_inputs_from_cbor(&tb, &sb).unwrap();
        assert_eq!(enc(&tx2), enc(&tx), "transaction survives the handoff");
        assert_eq!(encs(&st2), encs(&Some(st.clone())), "state survives the handoff");
        let (tb, sb) = cl1_worker_inputs_to_cbor(&tx, None).unwrap();
        assert!(cl1_worker_inputs_from_cbor(&tb, &sb).unwrap().1.is_none());
        // A stale page's JSON: never a (partial / defaulted) state.
        let json_tx = serde_json::to_vec(&tx).unwrap();
        let json_st = serde_json::to_vec(&st).unwrap();
        assert!(cl1_worker_inputs_from_cbor(&json_tx, &sb).is_err(), "JSON tx refused");
        assert!(cl1_worker_inputs_from_cbor(&tb, &json_st).is_err(), "JSON state refused");
    }
}

#[cfg(test)]
mod tests {
    use super::Cl5Run;

    /// The CL5 worker's CBOR handoff is lossless: a REAL Core CL5 run (the
    /// sdk-core fixture) round-trips byte-identically and its redeem leg still
    /// verifies against the commitment the k validators signed. A stale
    /// worker's bare-attestation reply does not decode as a run.
    #[test]
    fn cl5_run_cbor_handoff_is_lossless_and_the_leg_still_verifies() {
        use crate::redeem::test_fixture::{local_cl5_run_with_origin, prior_state};
        let prior = prior_state([0x5A; 32]);
        let (inputs, outputs, k_signed, origin) = local_cl5_run_with_origin(Some(&prior));
        let run = Cl5Run {
            proof: alloc::vec![0xEE; 40],
            inputs: alloc::boxed::Box::new(inputs),
            outputs: alloc::boxed::Box::new(outputs),
        };
        let bytes = run.to_cbor().unwrap();
        let back = Cl5Run::from_cbor(&bytes).unwrap();
        assert_eq!(back.proof, run.proof);
        assert_eq!(back.to_cbor().unwrap(), bytes, "re-encode is byte-identical");
        let mut ib = alloc::vec::Vec::new();
        ciborium::ser::into_writer(&*run.inputs, &mut ib).unwrap();
        let mut ib2 = alloc::vec::Vec::new();
        ciborium::ser::into_writer(&*back.inputs, &mut ib2).unwrap();
        assert_eq!(ib, ib2, "the inputs the AVM ran survive the handoff");

        let leg = crate::redeem::redeem_leg_of_local_cl5(&back.inputs, &back.outputs, &prior, &origin);
        crate::redeem::verify_redeem_leg(leg.as_ref(), &k_signed)
            .expect("the handed-off run's leg reproduces the k-signed commitment");

        // A stale worker returns the bare proof bytes: never a run.
        assert!(Cl5Run::from_cbor(&run.proof).is_err());
        assert!(Cl5Run::from_cbor(&[]).is_err());
    }
}
