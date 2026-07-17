//! AXIOM SDK Python binding (PyO3).
//!
//! Exposes the SDK's public API to Python. PMC imports this module
//! and delegates to it internally. The soak test never changes.
//!
//! Usage:
//!   from axiom_sdk_py import App, Wallet
//!   app = App.init("/home/user/axiom")
//!   wallet = Wallet.create("alice", "alice@axiom", app.wallets_dir)

// Every PyO3 binding mirrors a multi-arg Rust SDK function — argc is
// driven by the underlying API, not by Python ergonomics. Allow.
#![allow(clippy::too_many_arguments)]

use pyo3::prelude::*;
use pyo3::exceptions::PyRuntimeError;
use pyo3::types::{PyBytes, PyDict, PyList};

use ::axiom_sdk::FsStorage;
use ::axiom_sdk::DesktopPlatform;
use axiom_sdk_core::errors::SdkError;

/// Message types that ship raw CBOR (no UmpEnvelope wrap).  Keep in
/// lockstep with `antie/src/email.rs::RAW_CBOR_MESSAGE_TYPES` and
/// `scripts/pmc.py::_RAW_CBOR_MESSAGE_TYPES`.
const RAW_CBOR_MESSAGE_TYPES: &[&str] = &[
    "peer_audit_request",
    "peer_audit_response",
    "fanout_relay",
];

/// Wrap an inner CBOR-UMP body in a wire-format envelope per
/// `docs/AXIOM_DESIGN_PublicMailCarriers.md` §3:
///   * V↔V message types → raw CBOR (no wrap)
///   * everything else (client→validator) → `UmpEnvelope::Plain`
///
/// ANTIE hard-errors on mismatch (CLAUDE.md §13); the inner CBOR
/// returned here goes straight to base64.
fn wire_body_for_msg_type(msg_type: &str, inner_cbor: &[u8]) -> Vec<u8> {
    if RAW_CBOR_MESSAGE_TYPES.contains(&msg_type) {
        return inner_cbor.to_vec();
    }
    let env = axiom_core_logic::envelope::UmpEnvelope::Plain {
        ump_bytes: inner_cbor.to_vec(),
    };
    env.to_cbor()
        .expect("UmpEnvelope CBOR encode (infallible on Vec)")
}

fn to_py_err(e: SdkError) -> PyErr {
    PyRuntimeError::new_err(format!("[{:?}] {}", e.code, e.message))
}

// ── JSON ↔ Python helpers ───────────────────────────────────────
// Protocol-opaque fields (last_receipt, fact_chain, nabla_hint,
// clara_attestation) are stored as JSON bytes in the SDK but
// exposed as native Python dicts/lists to PMC.

fn py_to_json_bytes(py: Python<'_>, obj: &Bound<'_, pyo3::PyAny>) -> PyResult<Vec<u8>> {
    let json_mod = py.import("json")?;
    let s: String = json_mod
        .call_method1("dumps", (obj,))?
        .extract()?;
    Ok(s.into_bytes())
}

/// Coerce a Python value (bytes, bytearray, list of ints, or hex
/// string) into Vec<u8>. Used by tx_id-shaped accessors so callers
/// can pass whichever form they have on hand.
fn py_to_bytes_loose(_py: Python<'_>, obj: &Bound<'_, pyo3::PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.downcast::<pyo3::types::PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(b) = obj.downcast::<pyo3::types::PyByteArray>() {
        return Ok(unsafe { b.as_bytes().to_vec() });
    }
    if let Ok(s) = obj.extract::<String>() {
        return hex::decode(&s).map_err(|e| {
            PyRuntimeError::new_err(format!("tx_id hex decode: {}", e))
        });
    }
    if let Ok(v) = obj.extract::<Vec<u8>>() {
        return Ok(v);
    }
    Err(PyRuntimeError::new_err(
        "tx_id must be bytes, bytearray, hex string, or list of int 0..255",
    ))
}

fn json_bytes_to_py(py: Python<'_>, data: &[u8]) -> PyResult<PyObject> {
    let s = std::str::from_utf8(data)
        .map_err(|e| PyRuntimeError::new_err(format!("invalid utf8: {}", e)))?;
    let json_mod = py.import("json")?;
    let obj = json_mod.call_method1("loads", (s,))?;
    Ok(obj.into())
}

// ── CBOR ↔ Python helpers ─────────────────────────────────────
// fact_chain / last_receipt are stored as raw CBOR — preserves
// byte string types for Dilithium signatures and state IDs.
// JSON intermediate is forbidden (commit 2f68e4d cleanup).

/// Convert a Python object to CBOR bytes.
/// Lists of 0-255 integers are encoded as CBOR Bytes (not integer arrays)
/// to preserve the correct wire format for validators.
fn py_to_cbor_bytes(py: Python<'_>, obj: &Bound<'_, pyo3::PyAny>) -> PyResult<Vec<u8>> {
    let val = py_to_cbor_value(py, obj)?;
    let mut buf = Vec::new();
    ciborium::into_writer(&val, &mut buf)
        .map_err(|e| PyRuntimeError::new_err(format!("CBOR encode: {}", e)))?;
    Ok(buf)
}

fn cbor_value_to_py(py: Python<'_>, val: &ciborium::Value) -> PyResult<PyObject> {
    use ciborium::Value;
    match val {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok(pyo3::types::PyBool::new(py, *b).to_owned().into_any().unbind()),
        Value::Integer(i) => {
            let n = i128::from(*i);
            Ok(n.into_pyobject(py).unwrap().into_any().unbind())
        }
        Value::Text(s) => Ok(s.as_str().into_pyobject(py).unwrap().into_any().unbind()),
        Value::Bytes(b) => {
            // Convert CBOR Bytes to Python list[int] (matches soak test expectations)
            let list = PyList::empty(py);
            for byte in b {
                list.append(*byte)?;
            }
            Ok(list.into())
        }
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(cbor_value_to_py(py, item)?)?;
            }
            Ok(list.into())
        }
        Value::Map(pairs) => {
            let dict = PyDict::new(py);
            for (k, v) in pairs {
                if let Some(key) = k.as_text() {
                    dict.set_item(key, cbor_value_to_py(py, v)?)?;
                }
            }
            Ok(dict.into())
        }
        _ => Ok(py.None()),
    }
}

// `py` is only consumed by the recursive calls — kept on the signature
// because PyO3 idioms thread `Python<'_>` through every recursion step
// and changing it would noisily reach every internal caller.
#[allow(clippy::only_used_in_recursion)]
fn py_to_cbor_value(py: Python<'_>, obj: &Bound<'_, pyo3::PyAny>) -> PyResult<ciborium::Value> {
    use ciborium::Value;

    if obj.is_none() {
        return Ok(Value::Null);
    }
    if let Ok(b) = obj.extract::<bool>() {
        return Ok(Value::Bool(b));
    }
    if let Ok(i) = obj.extract::<i64>() {
        return Ok(Value::Integer(i.into()));
    }
    if let Ok(s) = obj.extract::<String>() {
        return Ok(Value::Text(s));
    }
    if let Ok(b) = obj.extract::<Vec<u8>>() {
        // Python bytes → CBOR Bytes
        return Ok(Value::Bytes(b));
    }
    // Check if it's a list
    if let Ok(list) = obj.downcast::<PyList>() {
        // Encode as CBOR Array — never as CBOR Bytes.  serde+ciborium
        // deserializes `[u8; 32]` (tx_id, state_id, sender_anchor, …) via
        // visit_seq, which expects a CBOR Array.  The old heuristic
        // ("all elements are ints 0-255 → CBOR Bytes") silently changed
        // the CBOR major type from Array to Bytes, causing Dilithium
        // signature verification failures on every round-tripped fact
        // chain: the commitment was recomputed with sender_anchor = None
        // (deserialization of Bytes into Option<[u8;32]> produced None)
        // instead of the real anchor the validator signed.
        //
        // Python `bytes` objects still become CBOR Bytes (line 136-138
        // above) — that path is type-safe because Python `bytes` only
        // appears when the caller explicitly constructed one.
        let items: Vec<Bound<'_, pyo3::PyAny>> = list.iter().collect();
        let vals: Result<Vec<Value>, _> = items.iter()
            .map(|item| py_to_cbor_value(py, item))
            .collect();
        return Ok(Value::Array(vals?));
    }
    // Check if it's a dict
    if let Ok(dict) = obj.downcast::<PyDict>() {
        let mut pairs = Vec::new();
        for (k, v) in dict.iter() {
            if let Ok(key) = k.extract::<String>() {
                pairs.push((Value::Text(key), py_to_cbor_value(py, &v)?));
            }
        }
        return Ok(Value::Map(pairs));
    }
    // Fallback: try as generic list-like
    if let Ok(iter) = obj.try_iter() {
        let mut vals = Vec::new();
        for item in iter {
            vals.push(py_to_cbor_value(py, &item?)?);
        }
        return Ok(Value::Array(vals));
    }
    Ok(Value::Null)
}

#[pyclass]
struct App {
    dir: String,
    #[pyo3(get)]
    maildir: String,
}

#[pymethods]
impl App {
    #[staticmethod]
    fn init(dir: &str) -> PyResult<App> {
        let storage = FsStorage::new();
        let app = axiom_sdk_core::App::init(dir, &storage).map_err(to_py_err)?;
        Ok(App { dir: app.dir, maildir: app.maildir })
    }

    #[staticmethod]
    fn open(dir: &str) -> PyResult<App> {
        let storage = FsStorage::new();
        let app = axiom_sdk_core::App::open(dir, &storage).map_err(to_py_err)?;
        Ok(App { dir: app.dir, maildir: app.maildir })
    }

    #[getter]
    fn wallets_dir(&self) -> String {
        format!("{}/wallets", self.dir)
    }
}

// `dict` enables arbitrary Python attributes (_receipt_store, _test_address, etc.)
#[pyclass(dict)]
struct Wallet {
    inner: Option<axiom_sdk_core::Wallet<FsStorage, DesktopPlatform>>,
}

#[pymethods]
impl Wallet {
    #[staticmethod]
    fn create(name: &str, email: &str, wallet_key: &str, wallets_dir: &str) -> PyResult<Wallet> {
        let storage = FsStorage::new();
        let platform = DesktopPlatform::new();
        let inner = axiom_sdk_core::Wallet::create(name, email, wallet_key, wallets_dir, storage, platform)
            .map_err(to_py_err)?;
        Ok(Wallet { inner: Some(inner) })
    }

    /// Create a Normal + Ark wallet PAIR from ONE shared keypair (YPX-010 §10.5).
    /// Returns `(normal, ark)` — the normal member is the Standard (k=3) tier
    /// address, the Ark member the k=0 tier address of the SAME key. Their
    /// `address()`es differ (distinct tiers); charge/unload move value between
    /// them. Used by the charge/unload env smoke.
    #[staticmethod]
    fn create_pair(pair_name: &str, email: &str, wallet_key: &str, wallets_dir: &str) -> PyResult<(Wallet, Wallet)> {
        let storage = FsStorage::new();
        let (normal, ark) = axiom_sdk_core::Wallet::create_pair(
            pair_name, email, wallet_key, wallets_dir,
            storage, DesktopPlatform::new(), DesktopPlatform::new(),
        )
        .map_err(to_py_err)?;
        Ok((Wallet { inner: Some(normal) }, Wallet { inner: Some(ark) }))
    }

    /// Restore a wallet from existing state. Creates the CBOR file from
    /// the provided fields and opens it. Used by PMC's Wallet.from_dict()
    /// to import JSON wallet data into the SDK.
    ///
    /// **Invariant:** `wallet_seq > 0` requires `last_receipt` to be
    /// non-None — see `axiom_sdk_core::Wallet::restore`. Passing CBOR
    /// bytes for `last_receipt` (and optionally `fact_chain`) is the
    /// canonical way to import a wallet that already transacted.
    #[staticmethod]
    #[pyo3(signature = (name, email, private_key, public_key, wallet_key, wallet_secret, wallets_dir, balance=0, wallet_seq=0, state_id=None, last_receipt=None, fact_chain=None))]
    fn restore(
        py: Python<'_>,
        name: &str,
        email: &str,
        private_key: &[u8],
        public_key: &[u8],
        wallet_key: &str,
        wallet_secret: &[u8],
        wallets_dir: &str,
        balance: u64,
        wallet_seq: u64,
        state_id: Option<&[u8]>,
        last_receipt: Option<Bound<'_, pyo3::PyAny>>,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
    ) -> PyResult<Wallet> {
        let lr_bytes = match last_receipt {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let storage = FsStorage::new();
        let platform = DesktopPlatform::new();
        let inner = axiom_sdk_core::Wallet::restore(
            name, email, private_key, public_key, wallet_key, wallet_secret, wallets_dir,
            balance, wallet_seq, state_id,
            lr_bytes.as_deref(), fc_bytes.as_deref(),
            storage, platform,
        ).map_err(to_py_err)?;
        Ok(Wallet { inner: Some(inner) })
    }

    #[staticmethod]
    fn open(dir: &str) -> PyResult<Wallet> {
        let storage = FsStorage::new();
        let platform = DesktopPlatform::new();
        let inner = axiom_sdk_core::Wallet::open(dir, storage, platform)
            .map_err(to_py_err)?;
        Ok(Wallet { inner: Some(inner) })
    }

    /// Open an existing wallet, or restore one from caller-supplied state.
    ///
    /// **Invariant:** `wallet_seq > 0` requires `last_receipt` to be
    /// non-None on the restore branch. See `Wallet::restore` for details.
    #[staticmethod]
    #[pyo3(signature = (name, email, private_key, public_key, wallet_key, wallet_secret, wallets_dir, balance=0, wallet_seq=0, state_id=None, last_receipt=None, fact_chain=None))]
    fn open_or_restore(
        py: Python<'_>,
        name: &str,
        email: &str,
        private_key: &[u8],
        public_key: &[u8],
        wallet_key: &str,
        wallet_secret: &[u8],
        wallets_dir: &str,
        balance: u64,
        wallet_seq: u64,
        state_id: Option<&[u8]>,
        last_receipt: Option<Bound<'_, pyo3::PyAny>>,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
    ) -> PyResult<Wallet> {
        let lr_bytes = match last_receipt {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let storage = FsStorage::new();
        let platform = DesktopPlatform::new();
        let inner = axiom_sdk_core::Wallet::open_or_restore(
            name, email, private_key, public_key, wallet_key, wallet_secret, wallets_dir,
            balance, wallet_seq, state_id,
            lr_bytes.as_deref(), fc_bytes.as_deref(),
            storage, platform,
        ).map_err(to_py_err)?;
        Ok(Wallet { inner: Some(inner) })
    }

    fn save_to(&self, target_dir: &str) -> PyResult<()> {
        self.get_inner()?.save_to(target_dir).map_err(to_py_err)
    }

    /// Release the file lock without dropping the wallet handle.
    /// Reads continue to work from cached state; subsequent .save()
    /// calls write without lock protection. Used by the soak-harness
    /// parent to load metadata for scheduling, then free the lock so
    /// subprocesses can acquire (see CLAUDE.md soak-harness fix).
    fn release_lock(&mut self) -> PyResult<()> {
        self.get_inner_mut()?.release_lock();
        Ok(())
    }

    // ── Immutable getters ───────────────────────────────────────

    #[getter]
    fn name(&self) -> PyResult<String> {
        Ok(self.get_inner()?.name().to_string())
    }

    #[getter]
    fn dir(&self) -> PyResult<String> {
        Ok(self.get_inner()?.dir().to_string())
    }

    #[getter]
    fn email(&self) -> PyResult<String> {
        Ok(self.get_inner()?.email().to_string())
    }

    // Return bytes (not hex) — soak test expects bytes.
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.get_inner()?.public_key()))
    }

    #[getter]
    fn private_key<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.get_inner()?.private_key()))
    }

    // ── Scalar getters + setters ────────────────────────────────

    #[getter]
    fn balance(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.balance())
    }

    /// Number of FACT-chain links missing a `nabla_confirmation` (scars).
    ///
    /// Wallet clients (including the soak harness) use this to decide when
    /// to invoke `wallet.heal()` proactively. Scars don't auto-heal — the
    /// SDK refuses to mutate wallet state without a client decision (per
    /// CLAUDE.md #1 rule). Recommended client policy: trigger `wallet.heal()`
    /// when `scar_count > 4` to keep the chain compressible (CLAUDE.md §9 —
    /// FACT compression is blocked while any link is scarred).
    #[getter]
    fn scar_count(&self) -> PyResult<u32> {
        Ok(axiom_sdk::heal::count_scars(self.get_inner()?))
    }

    // SETTER LOCKED DOWN — see CLAUDE.md #1 rule. Wallet state mutation
    // requires Core's k=3 witnessed FACT link. Direct Python-side
    // `wallet.balance = X` bypasses the atomicity guarantee that
    // sdk::send / sdk::redeem / sdk::heal / sdk::fund_genesis enforce
    // (state_id, balance, wallet_seq, fact_chain advance together with
    // the witnessed link). Use those SDK functions instead. Same
    // treatment as set_poisoned_committers / set_garbage_state_ids
    // (commit 0dbe0b9). Removed setters: balance, wallet_seq, state_id.

    #[getter]
    fn wallet_seq(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.wallet_seq())
    }

    // state_id: returns bytes, accepts bytes (soak test uses bytes)
    #[getter]
    fn state_id<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        Ok(PyBytes::new(py, self.get_inner()?.state_id()))
    }

    #[getter]
    fn needs_resync(&self) -> PyResult<bool> {
        Ok(self.get_inner()?.needs_resync())
    }

    #[setter]
    fn set_needs_resync(&mut self, v: bool) -> PyResult<()> {
        self.get_inner_mut()?.set_needs_resync(v);
        Ok(())
    }

    /// DEV/TEST ONLY — corrupt the wallet balance so it no longer §15-anchors to
    /// its last receipt, inducing the `StateNotAnchored` divergence (the 007/041
    /// diverged-stuck class) DETERMINISTICALLY so a test can validate that the
    /// next send's `revert_to_last_anchored` self-heals. NEVER call from a real
    /// wallet. Saves so the divergence persists.
    fn dev_force_diverge_balance(&mut self, new_balance: u64) -> PyResult<()> {
        let w = self.get_inner_mut()?;
        w.set_balance(new_balance);
        w.save().map_err(to_py_err)?;
        Ok(())
    }

    /// DEV/TEST ONLY — register the §4.6 cheque-claim at Nabla WITHOUT redeeming,
    /// inducing the "claim-registered-but-no-receipt" redeem limbo deterministically
    /// so a test can validate the redeem re-run self-heals. NEVER call from a real
    /// wallet. Returns true if the claim registered (status != REJECT).
    #[pyo3(signature = (cheque_id, nabla_http_addresses))]
    fn dev_register_cheque_claim(
        &mut self,
        cheque_id: &str,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        ::axiom_sdk::redeem::dev_register_cheque_claim(
            self.get_inner_mut()?, cheque_id, &nabla, &nabla_http_addresses,
        ).map_err(to_py_err)
    }

    // ── Optional<u64> getters + setters ─────────────────────────

    #[getter]
    fn poisoned_balance(&self) -> PyResult<Option<u64>> {
        Ok(self.get_inner()?.poisoned_balance())
    }

    #[setter]
    fn set_poisoned_balance(&mut self, v: Option<u64>) -> PyResult<()> {
        self.get_inner_mut()?.set_poisoned_balance(v);
        Ok(())
    }

    #[getter]
    fn poisoned_wallet_seq(&self) -> PyResult<Option<u64>> {
        Ok(self.get_inner()?.poisoned_wallet_seq())
    }

    #[setter]
    fn set_poisoned_wallet_seq(&mut self, v: Option<u64>) -> PyResult<()> {
        self.get_inner_mut()?.set_poisoned_wallet_seq(v);
        Ok(())
    }

    // ── Vec<String> getters + setters ───────────────────────────

    #[getter]
    fn poisoned_committers(&self) -> PyResult<Vec<String>> {
        // Wire-side: Vec<[u8;32]>. Hex-encode for Python display.
        Ok(self.get_inner()?.poisoned_committers().iter()
            .map(hex::encode).collect())
    }

    // set_poisoned_committers intentionally NOT exposed to Python.
    // Poisoned state can only be cleared through CLARA recovery
    // (clear_clara_state) after validators confirm TX_HEAL.

    /// Append a validator_id (hex) to the poisoned-committer list (deduped).
    /// Used by the soak harness when it detects a partial-commit
    /// scenario from outside the SDK send loop. Caller must
    /// `wallet.save()` afterward.
    fn add_poisoned_committer(&mut self, validator_id_hex: &str) -> PyResult<()> {
        let bytes: [u8; 32] = hex::decode(validator_id_hex)
            .ok().and_then(|v| v.try_into().ok())
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err(
                "validator_id must be 64-char hex"))?;
        self.get_inner_mut()?.add_poisoned_committer(&bytes);
        Ok(())
    }

    #[getter]
    fn reactive_blacklist(&self) -> PyResult<Vec<String>> {
        Ok(self.get_inner()?.reactive_blacklist().iter()
            .map(hex::encode).collect())
    }

    #[setter]
    fn set_reactive_blacklist(&mut self, v: Vec<String>) -> PyResult<()> {
        let bytes: Vec<[u8; 32]> = v.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();
        self.get_inner_mut()?.set_reactive_blacklist(bytes);
        Ok(())
    }

    /// Append `validator_id_hex` to reactive_blacklist (deduped).
    fn add_to_reactive_blacklist(&mut self, validator_id_hex: &str) -> PyResult<()> {
        let bytes: [u8; 32] = hex::decode(validator_id_hex)
            .ok().and_then(|v| v.try_into().ok())
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err(
                "validator_id must be 64-char hex"))?;
        self.get_inner_mut()?.add_to_reactive_blacklist(&bytes);
        Ok(())
    }

    /// Record a garbage state_id plus the partial-commit snapshot.
    /// `committers` is Vec<hex-string>; converted to Vec<[u8;32]>.
    #[pyo3(signature = (state_id, committers=None, poisoned_balance=None, poisoned_wallet_seq=None))]
    fn add_garbage_state(
        &mut self,
        state_id: &[u8],
        committers: Option<Vec<String>>,
        poisoned_balance: Option<u64>,
        poisoned_wallet_seq: Option<u64>,
    ) -> PyResult<()> {
        let committer_bytes: Option<Vec<[u8; 32]>> = committers.map(|cs| {
            cs.iter()
                .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
                .collect()
        });
        self.get_inner_mut()?.add_garbage_state(
            state_id, committer_bytes, poisoned_balance, poisoned_wallet_seq,
        );
        Ok(())
    }

    /// Clear all CLARA-heal-related state in one call. Use after a
    /// successful CLARA TX_HEAL has been confirmed by the network.
    /// Burn-attempt / abandoned-scar bookkeeping is preserved.
    fn clear_clara_state(&mut self) -> PyResult<()> {
        self.get_inner_mut()?.clear_clara_state();
        Ok(())
    }

    #[getter]
    fn abandoned_scars(&self) -> PyResult<Vec<String>> {
        Ok(self.get_inner()?.abandoned_scars().to_vec())
    }

    #[setter]
    fn set_abandoned_scars(&mut self, v: Vec<String>) -> PyResult<()> {
        self.get_inner_mut()?.set_abandoned_scars(v);
        Ok(())
    }

    /// Append `scar_id` to abandoned_scars (idempotent — duplicate
    /// adds are no-ops). Use this instead of
    /// `wallet.abandoned_scars.append(...)`, which mutates a copy
    /// returned by the getter and silently drops the write.
    fn add_abandoned_scar(&mut self, scar_id: &str) -> PyResult<()> {
        self.get_inner_mut()?.add_abandoned_scar(scar_id);
        Ok(())
    }

    // ── garbage_state_ids: list of hex strings ──────────────────

    #[getter]
    fn garbage_state_ids(&self, py: Python<'_>) -> PyResult<PyObject> {
        let ids = self.get_inner()?.garbage_state_ids();
        let list = PyList::empty(py);
        for id_bytes in ids {
            list.append(hex::encode(id_bytes))?;
        }
        Ok(list.into())
    }

    // set_garbage_state_ids intentionally NOT exposed to Python.
    // Garbage state can only be cleared through CLARA recovery
    // after validators confirm TX_HEAL.

    // ── burn_attempts: dict[str, int] ───────────────────────────

    #[getter]
    fn burn_attempts(&self, py: Python<'_>) -> PyResult<PyObject> {
        let map = self.get_inner()?.burn_attempts();
        let dict = PyDict::new(py);
        for (k, v) in map {
            dict.set_item(k, v)?;
        }
        Ok(dict.into())
    }

    #[setter]
    fn set_burn_attempts(&mut self, v: std::collections::HashMap<String, u32>) -> PyResult<()> {
        let btree: std::collections::BTreeMap<String, u32> = v.into_iter().collect();
        self.get_inner_mut()?.set_burn_attempts(btree);
        Ok(())
    }

    /// Increment the burn-attempt counter for `scar_id` atomically.
    /// Returns the new count. Use this instead of
    /// `wallet.burn_attempts[k] = wallet.burn_attempts.get(k, 0) + 1`,
    /// which mutates a copy returned by the getter.
    fn bump_burn_attempt(&mut self, scar_id: &str) -> PyResult<u32> {
        Ok(self.get_inner_mut()?.bump_burn_attempt(scar_id))
    }

    /// Read the current burn-attempt count for `scar_id`. Returns 0
    /// if no attempt has been recorded.
    fn burn_attempt_count(&self, scar_id: &str) -> PyResult<u32> {
        Ok(self.get_inner()?.burn_attempt_count(scar_id))
    }

    /// Remove the burn-attempt entry for `scar_id`. No-op if missing.
    /// Replaces `wallet.burn_attempts.pop(scar_id, None)`, which
    /// mutates a copy.
    fn clear_burn_attempt(&mut self, scar_id: &str) -> PyResult<()> {
        self.get_inner_mut()?.clear_burn_attempt(scar_id);
        Ok(())
    }

    // ── JSON-opaque fields: last_receipt, fact_chain, nabla_hint,
    //    clara_attestation — Python dict ↔ JSON bytes ────────────

    #[getter]
    fn last_receipt(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        // CBOR-only. last_receipt is always written as CBOR by the
        // SDK; decode failure means a corrupt wallet file, not a
        // legacy format to silently rescue.
        let data = match self.get_inner()?.last_receipt() {
            Some(d) => d,
            None => return Ok(None),
        };
        let val = ciborium::from_reader::<ciborium::Value, _>(data)
            .map_err(|e| PyRuntimeError::new_err(
                format!("last_receipt CBOR decode: {}", e),
            ))?;
        Ok(Some(cbor_value_to_py(py, &val)?))
    }

    #[setter]
    fn set_last_receipt(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?.set_last_receipt(bytes);
        Ok(())
    }

    #[getter]
    fn fact_chain(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        // CBOR-only. fact_chain is always written as CBOR by the SDK
        // (commit bf33b07). If decode fails here, the wallet file is
        // corrupt — surface it as an error rather than silently
        // falling back to JSON, which is exactly the bandaid pattern
        // that hid the Dilithium-signature byte-string corruption.
        let data = match self.get_inner()?.fact_chain() {
            Some(d) => d,
            None => return Ok(None),
        };
        let val = ciborium::from_reader::<ciborium::Value, _>(data)
            .map_err(|e| PyRuntimeError::new_err(
                format!("fact_chain CBOR decode: {}", e),
            ))?;
        Ok(Some(cbor_value_to_py(py, &val)?))
    }

    #[setter]
    fn set_fact_chain(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        // Always store CBOR. py_to_cbor_bytes preserves byte strings as
        // CBOR Bytes (not integer arrays) so Dilithium witness signatures
        // round-trip cleanly to validators.
        //
        // set_fact_chain returns SdkResult since 2026-06-08 (Tier 1
        // silent-corruption gate). Propagate the SdkError as a
        // PyRuntimeError so Python callers see the rejection instead
        // of silently mutating to a broken chain.
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?
            .set_fact_chain(bytes)
            .map_err(|e| PyRuntimeError::new_err(format!("set_fact_chain: {}", e)))?;
        Ok(())
    }

    /// Atomically replace mutable wallet state from a fresh disk snapshot.
    ///
    /// Companion to the locked-down field setters. Use this from harness
    /// reload paths that previously did
    ///
    ///     wallet.state_id = fresh.state_id
    ///     wallet.balance  = fresh.balance
    ///     wallet.wallet_seq = fresh.wallet_seq
    ///     wallet.fact_chain = fresh.fact_chain
    ///     wallet.last_receipt = fresh.last_receipt
    ///
    /// The four-line block ran the risk of an intervening save() landing
    /// state_id ahead of fact_chain (or vice versa), creating the
    /// chain.tip ≠ state_id desync that drove FactChainBreak rejections.
    /// This single call lands all five fields under one &mut borrow, so
    /// no save() can fire mid-update.
    ///
    /// Caller MUST pass values that are internally consistent — chain
    /// tip's new_state_id matches state_id, last_receipt's witnesses
    /// match the chain's last link, etc. The Rust core does NOT validate
    /// consistency here; this is a reload primitive, not a protocol
    /// transition. For protocol transitions use `wallet.send()`,
    /// `wallet.redeem()`, `wallet.heal()`, `wallet.fund_genesis()`.
    ///
    /// `fact_chain` and `last_receipt` accept `None` for never-transacted
    /// wallets. CBOR-aware encoding via `py_to_cbor_bytes` preserves byte
    /// strings (Dilithium signatures round-trip cleanly).
    fn replace_state_atomic(
        &mut self,
        py: Python<'_>,
        state_id: &[u8],
        balance: u64,
        wallet_seq: u64,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
        last_receipt: Option<Bound<'_, pyo3::PyAny>>,
    ) -> PyResult<()> {
        let fact_chain_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let last_receipt_bytes = match last_receipt {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?.replace_state_atomic(
            state_id.to_vec(),
            balance,
            wallet_seq,
            fact_chain_bytes,
            last_receipt_bytes,
        );
        Ok(())
    }

    // ── Fact-chain structured accessors (read-modify-write atomic) ──
    //
    // These avoid the copy-on-read pattern that bit PMC/soak (commit
    // abce00c). Use these instead of `wallet.fact_chain` mutation +
    // write-back. See SDK API handoff (commit c343e1d).

    /// Number of links in the fact chain (0 if missing/malformed).
    fn fact_link_count(&self) -> PyResult<usize> {
        Ok(self.get_inner()?.fact_link_count())
    }

    /// Read-only Python dict for the link at `index`, or None.
    /// Mutating the returned dict does NOT affect the wallet — use
    /// `set_fact_confirmation` / `set_fact_registration_receipt`.
    ///
    /// CBOR-aware: byte fields (validator_pk, signature, tx_id,
    /// previous_state_id, new_state_id, sender_anchor, etc.) come back
    /// as Python `bytes`, not `list[int]`. The lossy wallet.get_fact_link
    /// path that round-tripped through serde_json::Value (and flattened
    /// CBOR Bytes to integer arrays) is bypassed here — read raw CBOR
    /// bytes from wallet.fact_chain() and navigate directly.
    fn get_fact_link(
        &self,
        py: Python<'_>,
        index: usize,
    ) -> PyResult<Option<PyObject>> {
        let fc_bytes = match self.get_inner()?.fact_chain() {
            Some(b) => b,
            None => return Ok(None),
        };
        let chain: ciborium::Value = ciborium::from_reader(fc_bytes)
            .map_err(|e| PyRuntimeError::new_err(
                format!("fact_chain CBOR decode: {}", e),
            ))?;
        let link = chain.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("links")))
            .and_then(|(_, v)| v.as_array())
            .and_then(|arr| arr.get(index))
            .cloned();
        match link {
            Some(v) => Ok(Some(cbor_value_to_py(py, &v)?)),
            None => Ok(None),
        }
    }

    /// Set `nabla_confirmation` on the link at `index`.
    fn set_fact_confirmation(
        &mut self,
        py: Python<'_>,
        index: usize,
        confirmation: Bound<'_, pyo3::PyAny>,
    ) -> PyResult<()> {
        // CBOR-native: Python `bytes` flow into CBOR `Bytes` directly,
        // no JSON int-array intermediate.
        let val = py_to_cbor_value(py, &confirmation)?;
        self.get_inner_mut()?
            .set_fact_confirmation(index, val)
            .map_err(|e| PyRuntimeError::new_err(e.message))
    }

    /// Set `_registration_receipt` on the link at `index`. CBOR-native.
    fn set_fact_registration_receipt(
        &mut self,
        py: Python<'_>,
        index: usize,
        receipt: Bound<'_, pyo3::PyAny>,
    ) -> PyResult<()> {
        let val = py_to_cbor_value(py, &receipt)?;
        self.get_inner_mut()?
            .set_fact_registration_receipt(index, val)
            .map_err(|e| PyRuntimeError::new_err(e.message))
    }

    /// Find a link by tx_id (bytes or list-of-int). Returns the
    /// index, or None.
    fn find_fact_link_by_txid(
        &self,
        py: Python<'_>,
        tx_id: Bound<'_, pyo3::PyAny>,
    ) -> PyResult<Option<usize>> {
        let bytes = py_to_bytes_loose(py, &tx_id)?;
        Ok(self.get_inner()?.find_fact_link_by_txid(&bytes))
    }

    /// Tx_id of the link at `index` as bytes, if present.
    fn fact_link_tx_id<'py>(
        &self,
        py: Python<'py>,
        index: usize,
    ) -> PyResult<Option<Bound<'py, pyo3::types::PyBytes>>> {
        Ok(self
            .get_inner()?
            .fact_link_tx_id(index)
            .map(|b| pyo3::types::PyBytes::new(py, &b)))
    }

    /// Read-only Python dict for last_receipt, or None.
    /// Distinct from the `last_receipt` property: same payload, but
    /// expressed as a method to make read-only intent explicit.
    ///
    /// CBOR-aware: byte fields (txid, state_hash, witness_sigs[].
    /// signature/validator_pk/etc.) come back as Python `bytes`, not
    /// `list[int]`. Bypasses the lossy wallet.get_last_receipt path
    /// that flattened through serde_json::Value.
    fn last_receipt_view(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        let lr_bytes = match self.get_inner()?.last_receipt() {
            Some(b) => b,
            None => return Ok(None),
        };
        let val: ciborium::Value = ciborium::from_reader(lr_bytes)
            .map_err(|e| PyRuntimeError::new_err(
                format!("last_receipt CBOR decode: {}", e),
            ))?;
        Ok(Some(cbor_value_to_py(py, &val)?))
    }

    /// Append a witness sig to last_receipt.witness_sigs. CBOR-native.
    fn add_witness_sig(
        &mut self,
        py: Python<'_>,
        sig: Bound<'_, pyo3::PyAny>,
    ) -> PyResult<()> {
        let val = py_to_cbor_value(py, &sig)?;
        self.get_inner_mut()?
            .add_witness_sig(val)
            .map_err(|e| PyRuntimeError::new_err(e.message))
    }

    #[getter]
    fn nabla_hint(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        match self.get_inner()?.nabla_hint() {
            Some(data) => Ok(Some(json_bytes_to_py(py, data)?)),
            None => Ok(None),
        }
    }

    #[setter]
    fn set_nabla_hint(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?.set_nabla_hint(bytes);
        Ok(())
    }

    #[getter]
    fn active_clara_attestation(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        match self.get_inner()?.clara_attestation() {
            Some(data) => Ok(Some(json_bytes_to_py(py, data)?)),
            None => Ok(None),
        }
    }

    #[setter]
    fn set_active_clara_attestation(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?.set_clara_attestation(bytes);
        Ok(())
    }

    // ── Methods ─────────────────────────────────────────────────

    fn sign(&self, py: Python<'_>, message: &[u8]) -> PyResult<PyObject> {
        let sig = self.get_inner()?.sign(message).map_err(to_py_err)?;
        Ok(PyBytes::new(py, &sig).into())
    }

    fn address(&self) -> PyResult<String> {
        self.get_inner()?.address().map_err(to_py_err)
    }

    fn info(&self) -> PyResult<PyObject> {
        let w = self.get_inner()?;
        let info = w.info().map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = pyo3::types::PyDict::new(py);
            dict.set_item("name", &info.name)?;
            dict.set_item("address", &info.address)?;
            dict.set_item("email", &info.email)?;
            dict.set_item("balance", info.balance)?;
            dict.set_item("sdk_version", &info.sdk_version)?;

            let addrs = pyo3::types::PyList::empty(py);
            for (tier, addr) in &info.addresses {
                let pair = pyo3::types::PyTuple::new(py, [tier.as_str(), addr.as_str()])?;
                addrs.append(pair)?;
            }
            dict.set_item("addresses", addrs)?;
            Ok(dict.into())
        })
    }

    /// Full wallet status snapshot — pure local read, no network.
    ///
    /// Returns dict with: balance, balance_axc, health, scar_count,
    /// wallet_seq, state_id, address, pending_cheques, last_validator_ids,
    /// has_receipt, has_fact_chain, poisoned_committers, garbage_states,
    /// name, email.
    fn status(&self) -> PyResult<PyObject> {
        let s = self.get_inner()?.status().map_err(to_py_err)?;
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("balance", s.balance)?;
            dict.set_item("balance_axc", &s.balance_axc)?;
            dict.set_item("health", &s.health)?;
            dict.set_item("scar_count", s.scar_count)?;
            dict.set_item("wallet_seq", s.wallet_seq)?;
            dict.set_item("state_id", &s.state_id)?;
            dict.set_item("address", &s.address)?;
            dict.set_item("pending_cheques", s.pending_cheques)?;
            dict.set_item("last_validator_ids", &s.last_validator_ids)?;
            dict.set_item("has_receipt", s.has_receipt)?;
            dict.set_item("has_fact_chain", s.has_fact_chain)?;
            dict.set_item("poisoned_committers", &s.poisoned_committers)?;
            dict.set_item("garbage_states", s.garbage_states)?;
            dict.set_item("name", &s.name)?;
            dict.set_item("email", &s.email)?;
            Ok(dict.into())
        })
    }

    /// Analyze wallet state and return prioritized recovery actions.
    ///
    /// Returns list of dicts, each with: action, reason, call, detail.
    /// Empty list = wallet is healthy. Production function — embed in
    /// your app UI or use for automated recovery.
    fn diagnose(&self) -> PyResult<PyObject> {
        let actions = self.get_inner()?.diagnose().map_err(to_py_err)?;
        Python::with_gil(|py| {
            let list = PyList::empty(py);
            for a in &actions {
                let dict = PyDict::new(py);
                dict.set_item("action", &a.action)?;
                dict.set_item("reason", &a.reason)?;
                dict.set_item("call", &a.call)?;
                dict.set_item("detail", &a.detail)?;
                list.append(dict)?;
            }
            Ok(list.into())
        })
    }

    /// Get transaction history.
    ///
    /// Returns list of dicts with: txid, tx_type, amount, counterparty,
    /// timestamp, reference. Newest first. Optional filter by type and limit.
    #[pyo3(signature = (tx_type=None, limit=None))]
    fn history(&self, tx_type: Option<&str>, limit: Option<u32>) -> PyResult<PyObject> {
        let filter = axiom_sdk_core::types::HistoryFilter {
            tx_type: tx_type.and_then(|t| match t {
                "send" => Some(axiom_sdk_core::types::TxType::Send),
                "receive" => Some(axiom_sdk_core::types::TxType::Receive),
                "redeem" => Some(axiom_sdk_core::types::TxType::Redeem),
                "heal" => Some(axiom_sdk_core::types::TxType::Heal),
                "burn" => Some(axiom_sdk_core::types::TxType::Burn),
                "genesis" => Some(axiom_sdk_core::types::TxType::Genesis),
                "hal_reanchor" => Some(axiom_sdk_core::types::TxType::HalReanchor),
                _ => None,
            }),
            limit,
        };
        let records = self.get_inner()?.history(filter).map_err(to_py_err)?;
        Python::with_gil(|py| {
            let list = PyList::empty(py);
            for r in &records {
                let dict = PyDict::new(py);
                dict.set_item("txid", &r.txid)?;
                dict.set_item("tx_type", match r.tx_type {
                    axiom_sdk_core::types::TxType::Send => "send",
                    axiom_sdk_core::types::TxType::Receive => "receive",
                    axiom_sdk_core::types::TxType::Redeem => "redeem",
                    axiom_sdk_core::types::TxType::Heal => "heal",
                    axiom_sdk_core::types::TxType::Burn => "burn",
                    axiom_sdk_core::types::TxType::Genesis => "genesis",
                    axiom_sdk_core::types::TxType::HalReanchor => "hal_reanchor",
                })?;
                dict.set_item("amount", r.amount)?;
                dict.set_item("counterparty", &r.counterparty)?;
                dict.set_item("timestamp", r.timestamp)?;
                dict.set_item("reference", &r.reference)?;
                list.append(dict)?;
            }
            Ok(list.into())
        })
    }

    /// List cheques stored in this wallet.
    ///
    /// Returns list of dicts with: cheque_id, sender, receiver, amount,
    /// redeemed, created_at, reference. Filter: "pending", "redeemed", "all".
    #[pyo3(signature = (filter="pending"))]
    fn list_cheques(&self, filter: &str) -> PyResult<PyObject> {
        let status = match filter {
            "redeemed" => axiom_sdk_core::types::ChequeStatus::Redeemed,
            "all" => axiom_sdk_core::types::ChequeStatus::All,
            _ => axiom_sdk_core::types::ChequeStatus::Pending,
        };
        let cheques = self.get_inner()?.list_cheques(status).map_err(to_py_err)?;
        Python::with_gil(|py| {
            let list = PyList::empty(py);
            for c in &cheques {
                let dict = PyDict::new(py);
                dict.set_item("cheque_id", &c.cheque_id)?;
                dict.set_item("sender", &c.sender)?;
                dict.set_item("receiver", &c.receiver)?;
                dict.set_item("amount", c.amount)?;
                dict.set_item("redeemed", c.redeemed)?;
                dict.set_item("created_at", c.created_at)?;
                dict.set_item("reference", &c.reference)?;
                list.append(dict)?;
            }
            Ok(list.into())
        })
    }

    /// Scan maildir inbox for cheques addressed to this wallet.
    ///
    /// Returns a list of dicts, each with:
    ///   cheque_id, sender, amount, received_at, ready
    ///
    /// Only this wallet's cheques are consumed (moved to inbox/cur/).
    /// Other wallets' cheques are left in inbox/new/.
    fn recv(&mut self, maildir_path: &str) -> PyResult<PyObject> {
        let cheques = self.get_inner_mut()?.recv(maildir_path).map_err(to_py_err)?;
        Python::with_gil(|py| {
            let list = PyList::empty(py);
            for c in &cheques {
                let dict = PyDict::new(py);
                dict.set_item("cheque_id", &c.cheque_id)?;
                dict.set_item("sender", &c.sender)?;
                dict.set_item("amount", c.amount)?;
                dict.set_item("received_at", c.received_at)?;
                dict.set_item("ready", c.ready)?;
                list.append(dict)?;
            }
            Ok(list.into())
        })
    }

    /// Complete ONE pending Nabla registration by txid (targeted drain —
    /// unlike the send pre-flight sweep, which drains in order and stops
    /// on the first failure). Returns "confirmed" / "pending" / "skipped".
    fn complete_registration(
        &mut self,
        txid_hex: &str,
        nabla_addresses: Vec<String>,
    ) -> PyResult<String> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let status = ::axiom_sdk::registration::complete_registration(
            self.get_inner_mut()?, &nabla, &nabla_addresses, txid_hex,
        ).map_err(to_py_err)?;
        Ok(match status {
            ::axiom_sdk::nabla::RegistrationStatus::Confirmed => "confirmed".to_string(),
            ::axiom_sdk::nabla::RegistrationStatus::Pending(_) => "pending".to_string(),
            ::axiom_sdk::nabla::RegistrationStatus::Skipped => "skipped".to_string(),
        })
    }

    /// Scan the maildir inbox for scar-consent notifications addressed
    /// to this wallet (YPX-001 §1.5.1). Returns a list of dicts:
    /// {txid (hex), sender, receiver, amount, scar_count, passcode}.
    ///
    /// A notification means an incoming payment is PAUSED because the
    /// sender's money carries unresolved scar(s). ACCEPT = give the
    /// sender the passcode out-of-band; REJECT = do nothing.
    fn recv_scar_consents(&mut self, maildir_path: &str) -> PyResult<PyObject> {
        let consents = self.get_inner_mut()?
            .recv_scar_consents(maildir_path)
            .map_err(to_py_err)?;
        Python::with_gil(|py| {
            let list = PyList::empty(py);
            for n in &consents {
                let dict = PyDict::new(py);
                dict.set_item("txid", hex::encode(n.txid))?;
                dict.set_item("sender", &n.sender_wallet_id)?;
                dict.set_item("receiver", &n.receiver_wallet_id)?;
                dict.set_item("amount", n.amount)?;
                dict.set_item("scar_count", n.scar_count)?;
                dict.set_item("passcode", n.passcode)?;
                list.append(dict)?;
            }
            Ok(list.into())
        })
    }

    /// The wallet's scar-consent-paused send, if any (YPX-001 §1.5.1).
    /// Returns {txid (hex), to, amount, reference, created_at, current}
    /// or None. `current=False` means the wallet moved since the pause
    /// and the record can no longer be re-initiated.
    fn pending_scar_send(&mut self) -> PyResult<PyObject> {
        let inner = self.get_inner_mut()?;
        let ps = ::axiom_sdk::send::load_pending_scar_send(inner);
        Python::with_gil(|py| match ps {
            Some(ps) => {
                let current = ::axiom_sdk::send::pending_scar_send_is_current(inner, &ps);
                let dict = PyDict::new(py);
                dict.set_item("txid", hex::encode(ps.txid))?;
                dict.set_item("to", &ps.to)?;
                dict.set_item("amount", ps.amount)?;
                dict.set_item("reference", &ps.reference)?;
                dict.set_item("created_at", ps.created_at_secs)?;
                dict.set_item("current", current)?;
                Ok(dict.into())
            }
            None => Ok(py.None()),
        })
    }

    /// Store a single cheque payload into the wallet's `cheques/`
    /// directory in the bundle format `redeem()` expects.
    ///
    /// Bridge for callers that already extracted a cheque payload
    /// from a transport channel (email, HTTP push, soak harness)
    /// without going through `recv()`'s maildir scan.
    ///
    /// `raw_cbor` is the raw cheque payload — either direct CBOR
    /// or an SMTP/base64-CBOR email body. Returns:
    /// - dict matching `recv()`'s shape if the cheque is for this
    ///   wallet and was stored (or merged into an existing bundle);
    /// - `None` if the bytes don't parse as a cheque, or the
    ///   cheque is addressed to a different wallet.
    ///
    /// Subsequent calls for the same `(txid, sender_wallet_id)`
    /// dedup by `validator_id` and accumulate into one bundle. The
    /// returned `ready` flag flips to `True` once the bundle holds
    /// `required_k` distinct validator cheques.
    fn store_cheque(&mut self, raw_cbor: &[u8]) -> PyResult<PyObject> {
        let pending = self.get_inner_mut()?.store_cheque(raw_cbor).map_err(to_py_err)?;
        Python::with_gil(|py| match pending {
            Some(c) => {
                let dict = PyDict::new(py);
                dict.set_item("cheque_id", &c.cheque_id)?;
                dict.set_item("sender", &c.sender)?;
                dict.set_item("amount", c.amount)?;
                dict.set_item("received_at", c.received_at)?;
                dict.set_item("ready", c.ready)?;
                Ok(dict.into())
            }
            None => Ok(py.None()),
        })
    }

    /// Update wallet state after a successful k-witness send.
    #[pyo3(signature = (produced_state_id, new_balance, new_wallet_seq, last_receipt=None, fact_chain=None))]
    fn finalize_send(
        &mut self,
        py: Python<'_>,
        produced_state_id: &[u8],
        new_balance: u64,
        new_wallet_seq: u64,
        last_receipt: Option<Bound<'_, pyo3::PyAny>>,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
    ) -> PyResult<()> {
        let lr_bytes = match last_receipt {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        axiom_sdk_core::send::finalize_send(
            self.get_inner_mut()?,
            produced_state_id, new_balance, new_wallet_seq,
            lr_bytes.as_deref(), fc_bytes.as_deref(),
        ).map_err(to_py_err)
    }

    /// Send a transaction. Full orchestration: build TX → KIDDO deliver →
    /// serial witness → finalize.
    ///
    /// `validators`: list of (id, email) tuples
    /// `prev_validator_ids`: list of validator IDs from last receipt (empty for genesis)
    /// Returns dict with {txid, new_balance}
    #[pyo3(signature = (to, amount, maildir_path, from_email, validators, prev_validator_ids=vec![], blacklist=vec![], overlapped_signatures=vec![], declared_balance=0, prev_receipts=vec![], fact_chain=None, nabla_hint=None, clara_attestation=None, reference="sdk".to_string(), smtp_host="127.0.0.1".to_string(), smtp_port=2525, k=3, nabla_addresses=vec![], allow_undersized=false, message=None, retain=false, pq=false, poll_timeout_secs=60))]
    #[allow(clippy::too_many_arguments)]
    fn send(
        &mut self,
        py: Python<'_>,
        to: &str,
        amount: u64,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        prev_validator_ids: Vec<String>,
        blacklist: Vec<String>,
        overlapped_signatures: Vec<Vec<u8>>,
        declared_balance: u64,
        prev_receipts: Vec<Vec<u8>>,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
        nabla_hint: Option<Bound<'_, pyo3::PyAny>>,
        clara_attestation: Option<Bound<'_, pyo3::PyAny>>,
        reference: String,
        smtp_host: String,
        smtp_port: u16,
        k: usize,
        nabla_addresses: Vec<String>,
        allow_undersized: bool,
        message: Option<Vec<u8>>,
        retain: bool,
        pq: bool,
        poll_timeout_secs: u64,
    ) -> PyResult<PyObject> {
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        let nh_bytes = match nabla_hint {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        let ca_bytes = match clara_attestation {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };

        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);

        // Convert Python-passed hex strings to [u8;32] for the
        // validator_id-keyed S-ABR overlap selection. Validators
        // tuple acquires a default fee_rate_bps=0 (Python harness
        // doesn't surface fee yet; soak doesn't pay fees).
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();
        let prev_validator_ids: Vec<[u8; 32]> = prev_validator_ids.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();
        let blacklist: Vec<[u8; 32]> = blacklist.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();

        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids,
            blacklist,
            overlapped_signatures,
            declared_balance,
            prev_receipts,
            fact_chain: fc_bytes,
            nabla_hint: nh_bytes,
            clara_attestation: ca_bytes,
            reference,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs,
            nabla_addresses,
            // YP §16.14.11 delivery override — Python binding doesn't
            // expose this yet (PMC + soak don't use the contact-routing
            // path). Add as a pyo3 arg + thread through if needed.
            receiver_address: None,
            allow_undersized,
        };

        // Per the SDK ↔ transport contract: SDK writes outbox; the
        // KIDDO carrier ships SMTP. We wrap the call: spawn the carrier,
        // run the protocol op (which writes outbox + polls inbox),
        // then stop the carrier.
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        // `retain` => bank-grade send_retained (persists the Send Proof bundle to
        // {wallet_dir}/send_proofs/{txid}.cbor); `pq` upgrades that to the
        // PQ-durable variant that keeps each witness VBC (verify with pq=True).
        // else the ordinary send(). All three run the identical send path.
        let result = if retain && pq {
            ::axiom_sdk::send::send_retained_pq(
                self.get_inner_mut()?, to, amount, message.as_deref(), &nabla, &config,
            )
        } else if retain {
            ::axiom_sdk::send::send_retained(
                self.get_inner_mut()?, to, amount, message.as_deref(), &nabla, &config,
            )
        } else {
            ::axiom_sdk::send::send(
                self.get_inner_mut()?, to, amount, &nabla, &config,
            )
        };
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        let dict = PyDict::new(py);
        dict.set_item("txid", &result.txid)?;
        dict.set_item("new_balance", result.new_balance)?;
        dict.set_item("cheques_written", result.cheques_written)?;
        dict.set_item("registration", &result.registration)?;
        Ok(dict.into())
    }

    /// Re-initiate a scar-consent-paused send with the receiver's
    /// passcode (YPX-001 §1.5.1 step 6). `to`/`amount`/`reference`
    /// come from the persisted pending record (see pending_scar_send);
    /// the wallet-context args mirror send()'s.
    /// Returns dict with {txid, new_balance, cheques_written, registration}.
    #[pyo3(signature = (passcode, maildir_path, from_email, validators, prev_validator_ids=vec![], blacklist=vec![], overlapped_signatures=vec![], declared_balance=0, prev_receipts=vec![], fact_chain=None, nabla_hint=None, clara_attestation=None, smtp_host="127.0.0.1".to_string(), smtp_port=2525, k=3, nabla_addresses=vec![], allow_undersized=false, poll_timeout_secs=60))]
    #[allow(clippy::too_many_arguments)]
    fn send_with_scar_passcode(
        &mut self,
        py: Python<'_>,
        passcode: u32,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        prev_validator_ids: Vec<String>,
        blacklist: Vec<String>,
        overlapped_signatures: Vec<Vec<u8>>,
        declared_balance: u64,
        prev_receipts: Vec<Vec<u8>>,
        fact_chain: Option<Bound<'_, pyo3::PyAny>>,
        nabla_hint: Option<Bound<'_, pyo3::PyAny>>,
        clara_attestation: Option<Bound<'_, pyo3::PyAny>>,
        smtp_host: String,
        smtp_port: u16,
        k: usize,
        nabla_addresses: Vec<String>,
        allow_undersized: bool,
        poll_timeout_secs: u64,
    ) -> PyResult<PyObject> {
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        let nh_bytes = match nabla_hint {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };
        let ca_bytes = match clara_attestation {
            Some(ref obj) if !obj.is_none() => Some(py_to_json_bytes(py, obj)?),
            _ => None,
        };

        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();
        let prev_validator_ids: Vec<[u8; 32]> = prev_validator_ids.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();
        let blacklist: Vec<[u8; 32]> = blacklist.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();

        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids,
            blacklist,
            overlapped_signatures,
            declared_balance,
            prev_receipts,
            fact_chain: fc_bytes,
            nabla_hint: nh_bytes,
            clara_attestation: ca_bytes,
            // Overridden from the pending record inside
            // send_with_scar_passcode — placeholders here.
            reference: String::new(),
            k,
            poll_interval_ms: 200,
            poll_timeout_secs,
            nabla_addresses,
            receiver_address: None,
            allow_undersized,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let result = ::axiom_sdk::send::send_with_scar_passcode(
            self.get_inner_mut()?, &nabla, &config, passcode,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        let dict = PyDict::new(py);
        dict.set_item("txid", &result.txid)?;
        dict.set_item("new_balance", result.new_balance)?;
        dict.set_item("cheques_written", result.cheques_written)?;
        dict.set_item("registration", &result.registration)?;
        Ok(dict.into())
    }

    /// Genesis claim — fund wallet from the genesis pool.
    ///
    /// §17.11: self-send TX with is_genesis_claim=true. Wallet gets
    /// a receipt + fact_chain but balance=0 (balance comes from redeem).
    /// Returns dict with {txid, new_balance, registration}.
    ///
    /// `nabla_tcp_addresses` (TCP CBOR ports, e.g. "127.0.0.1:7300")
    /// is required so the genesis txid registers with Nabla
    /// post-witness. Without it, the wallet's subsequent self-redeem
    /// fails with E_TXID_ATTESTATION_MISSING because query_nabla_txid
    /// finds no record. Note: TCP ports — distinct from Nabla's HTTP
    /// listener ports.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], amount=10_000_000_000, reference="sdk".to_string(), smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn fund(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        amount: u64,
        reference: String,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<PyObject> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::send::FundConfig {
            from_email,
            maildir_path,
            validators,
            amount,
            reference,
            nabla_tcp_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::send::fund_genesis(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("txid", &result.txid)?;
            dict.set_item("new_balance", result.new_balance)?;
            dict.set_item("registration", &result.registration)?;
            Ok(dict.into())
        })
    }

    /// Full fund flow: genesis claim → recv cheques → redeem → auth_hash.
    ///
    /// One call: wallet comes out with balance > 0, receipt, fact_chain.
    /// Returns dict with {txid, new_balance}.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_addresses=vec![], amount=10_000_000_000, smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn fund_full(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_addresses: Vec<String>,
        amount: u64,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<PyObject> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::send::FundFullConfig {
            from_email,
            maildir_path,
            validators,
            amount,
            nabla_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::send::fund_full(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("txid", &result.txid)?;
            dict.set_item("new_balance", result.new_balance)?;
            Ok(dict.into())
        })
    }

    /// Real-protocol genesis claim REQUEST leg. Mirrors the FFI
    /// `claim_genesis_full` for Python callers.
    ///
    /// Distinct from `fund_full`: this is the §17.11 RealAirdrop path
    /// (genesis self-send → Nabla register → wait for the k validator
    /// cheques to land in pending), not the dev-mode `init_genesis_dev`
    /// shortcut. **It does NOT redeem** — the returned dict carries
    /// `pending_cheque_id`; credit the balance with a separate
    /// `redeem(pending_cheque_id, …)` call (2-step), exactly like any
    /// inbound payment. De-orchestrated 2026-06-25 so the SDK has no
    /// genesis special case (see docs/AXIOM_DESIGN_SelfTransactions.md).
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], amount=10_000_000_000, reference="GENESIS".to_string(), smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn claim_genesis_full(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        amount: u64,
        reference: String,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<PyObject> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::send::FundConfig {
            from_email,
            maildir_path,
            validators,
            amount,
            reference,
            nabla_tcp_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::send::claim_genesis_full(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("txid", &result.txid)?;
            dict.set_item("pending_cheque_id", result.pending_cheque_id.clone())?;
            dict.set_item("registration", format!("{:?}", result.registration))?;
            Ok(dict.into())
        })
    }

    /// Redeem a pending cheque. Full orchestration: load cheque → query Nabla →
    /// sign redeem hash → serial k=3 witness → update state + FACT bridge.
    ///
    /// `cheque_id`: ID from recv() (format: "txid:sender_wallet_id")
    /// `validators`: list of (id, email) tuples
    /// `nabla_addresses`: list of Nabla HTTP addresses (e.g. "127.0.0.1:7100")
    /// Returns dict with {txid, new_balance}.
    ///
    /// `nabla_tcp_addresses` (e.g. "127.0.0.1:7300") used for the
    /// post-redeem state-pair register via CBOR/TCP. Required for
    /// the redeem link to be Nabla-confirmed.
    /// `nabla_http_addresses` (e.g. "127.0.0.1:6226") used for
    /// /query-txid + /register-cheque-claim + §4.6 verify + the
    /// /register confirmation. Required so the SDK can find the
    /// txid attestation Lambda demands at CL5.
    #[pyo3(signature = (cheque_id, maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], prev_validator_ids=vec![], cheque_signer_ids=vec![], blacklist=vec![], receiver_fact_chain=None, k=3, smtp_host="127.0.0.1".to_string(), smtp_port=2525, poll_timeout_secs=60))]
    #[allow(clippy::too_many_arguments)]
    fn redeem(
        &mut self,
        py: Python<'_>,
        cheque_id: &str,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        prev_validator_ids: Vec<String>,
        cheque_signer_ids: Vec<String>,
        blacklist: Vec<String>,
        receiver_fact_chain: Option<Bound<'_, pyo3::PyAny>>,
        k: usize,
        smtp_host: String,
        smtp_port: u16,
        poll_timeout_secs: u64,
    ) -> PyResult<PyObject> {
        let rfc_bytes = match receiver_fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };

        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();
        let prev_validator_ids: Vec<[u8; 32]> = prev_validator_ids.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();
        let cheque_signer_ids: Vec<[u8; 32]> = cheque_signer_ids.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();
        let blacklist: Vec<[u8; 32]> = blacklist.iter()
            .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
            .collect();

        let config = ::axiom_sdk::redeem::RedeemConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids,
            cheque_signer_ids,
            blacklist,
            nabla_tcp_addresses,
            nabla_http_addresses,
            receiver_fact_chain: rfc_bytes,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs,
            acceptance: ::axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::redeem::redeem(
            self.get_inner_mut()?, cheque_id, &nabla, &config,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        let dict = PyDict::new(py);
        dict.set_item("txid", &result.txid)?;
        dict.set_item("new_balance", result.new_balance)?;
        dict.set_item("registration", &result.registration)?;
        let fact_state_str = match result.fact_state {
            ::axiom_sdk_core::types::FactState::Confirmed => "confirmed",
            ::axiom_sdk_core::types::FactState::Scarred => "scarred",
        };
        dict.set_item("fact_state", fact_state_str)?;
        Ok(dict.into())
    }

    /// Automatic wallet recovery — analyzes state, runs appropriate fix.
    ///
    /// Handles: CLARA TX_HEAL (poisoned committers), burn (scarred FACT),
    /// supplemental Nabla registration. Returns dict with
    /// {issues_found, issues_fixed, healthy}.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn heal(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<PyObject> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::heal::heal(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        let result = result.map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("issues_found", result.issues_found)?;
            dict.set_item("issues_fixed", result.issues_fixed)?;
            dict.set_item("healthy", result.healthy)?;
            Ok(dict.into())
        })
    }

    /// YPX-020 HAL — re-anchor a dead-overlap (healthy) wallet whose prior
    /// witnesses are unreachable, so it can resume sending. Explicit,
    /// client-initiated; mirrors `heal()`'s carrier/transport setup.
    /// Returns `True` when the re-anchor was k-witnessed and committed.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn hal_reanchor(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<bool> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::heal::hal_reanchor(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        result.map_err(to_py_err)
    }

    /// YPX-022 RECALL — serde-CBOR of the most recent send()'s tx, for feeding recall().
    fn last_send_tx_cbor(&self) -> PyResult<Option<Vec<u8>>> {
        Ok(self.get_inner()?.last_send_tx_cbor().map(|b| b.to_vec()))
    }

    /// YPX-022 RECALL — reclaim a failed (sub-quorum) send. `failed_send_tx_cbor` is the
    /// serde-CBOR of the sender's own failed send. Mirrors `hal_reanchor`.
    fn recall(
        &mut self,
        failed_send_tx_cbor: Vec<u8>,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<bool> {
        let failed_send_tx: ::axiom_core_logic::types::Transaction =
            ciborium::from_reader(failed_send_tx_cbor.as_slice()).map_err(|e|
                to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                    ::axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("recall: bad failed_send_tx CBOR: {}", e))))?;
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();
        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::heal::recall(
            self.get_inner_mut()?, &nabla, &config, &failed_send_tx,
        );
        carrier.stop();
        result.map_err(to_py_err)
    }

    /// YPX-020 HAL — COMPLETE the distress session: a self-send that ENDS the
    /// wallet's hibernation. Core accepts it while hibernating (the binary gate
    /// exempts `HalComplete`), its produced state clears `hibernation_until`, and
    /// the Nabla register clears the cheque-claim lock + gossips the clear
    /// mesh-wide. Call after the re-anchor's k-witness round converges (success),
    /// the completion window lapses (fail), or to retry. Mirrors `hal_reanchor`.
    /// Returns `True` when the completion was k-witnessed and committed.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn hal_complete(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<bool> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::heal::hal_complete(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        result.map_err(to_py_err)
    }

    /// Explicit, user-decided scar BURN — DESTROYS the scarred links' value.
    /// Self-tx de-orchestration: `heal()` no longer auto-burns (that was the
    /// treadmill source); the app/user calls this deliberately. Returns the count
    /// of scars burned. See docs/AXIOM_DESIGN_SelfTransactions.md.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
    fn burn_scars(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        smtp_host: String,
        smtp_port: u16,
    ) -> PyResult<usize> {
        let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
            smtp_host,
            smtp_port,
            smtp_timeout: 30,
        };
        let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(&id_hex).ok()?.try_into().ok()?;
                Some((bytes, email, 0u32))
            })
            .collect();

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
        let result = ::axiom_sdk::heal::burn_scars(
            self.get_inner_mut()?, &nabla, &config,
        );
        carrier.stop();
        result.map_err(to_py_err)
    }

    // ── Layer 2: Advanced Nabla functions ────────────────────

    /// Query Nabla for a txid's status (Layer 2 — advanced).
    ///
    /// Returns dict with {txid, status, nabla_node_pk, nabla_signature, ...}
    /// or None if all Nabla nodes are unreachable.
    #[pyo3(signature = (txid_hex, nabla_addresses))]
    fn nabla_query_txid(
        &self,
        py: Python<'_>,
        txid_hex: &str,
        nabla_addresses: Vec<String>,
    ) -> PyResult<Option<PyObject>> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        match ::axiom_sdk::nabla::query_txid(&nabla, &nabla_addresses, txid_hex) {
            Some(val) => {
                let json_mod = py.import("json")?;
                let s = serde_json::to_string(&val)
                    .map_err(|e| PyRuntimeError::new_err(format!("json: {}", e)))?;
                let obj = json_mod.call_method1("loads", (s,))?;
                Ok(Some(obj.into()))
            }
            None => Ok(None),
        }
    }

    /// Register a cheque claim on Nabla nodes (Layer 2 — advanced).
    ///
    /// §4.6 pre-redeem step. Tells Nabla that this receiver intends
    /// to redeem this cheque. Returns True if at least one node
    /// accepted and emitted a complete `ChequeClaimProof` (False
    /// otherwise — partition path, the next redeem will ship without
    /// a proof and the resulting FACT link will be scarred per the
    /// existing supplemental-register flow).
    #[pyo3(signature = (txid_hex, nabla_addresses))]
    fn nabla_register_cheque_claim(
        &self,
        txid_hex: &str,
        nabla_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let pk = self.get_inner()?.public_key();
        Ok(::axiom_sdk::nabla::register_cheque_claim(
            &nabla, &nabla_addresses, txid_hex, pk,
        ).is_some())
    }

    /// §4.6 Pre-redeem cheque verification (Layer 2 — advanced).
    ///
    /// Queries Nabla for sender ban status, registers cheque claim,
    /// waits Timer A (5s), re-checks, evaluates maturity (Timer B).
    /// Returns dict: {status, scar_count, reason}.
    #[pyo3(signature = (sender_wallet_pk, cheque_txid_hex, nabla_addresses, scar_count=0))]
    fn nabla_verify_cheque(
        &self,
        py: Python<'_>,
        sender_wallet_pk: &[u8],
        cheque_txid_hex: &str,
        nabla_addresses: Vec<String>,
        scar_count: u32,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        // Python harness doesn't surface cheque.nabla_hint at this
        // call site — pass None.  KI#7 v2 fast-path is engaged only
        // when the SDK has a typed ValidatorCheque to read from
        // (redeem.rs); this lower-level verify entrypoint is for
        // raw txid checks and falls through to the picker.
        let result = ::axiom_sdk::nabla::verify_cheque(
            &nabla, &nabla_addresses, sender_wallet_pk, cheque_txid_hex, scar_count, None,
        );
        let json_mod = py.import("json")?;
        let s = serde_json::to_string(&result)
            .map_err(|e| PyRuntimeError::new_err(format!("json: {}", e)))?;
        let obj = json_mod.call_method1("loads", (s,))?;
        Ok(obj.into())
    }

    /// Persist current state to disk without releasing the lock.
    fn save(&self) -> PyResult<()> {
        self.get_inner()?.save().map_err(to_py_err)
    }

    fn close(&mut self) -> PyResult<()> {
        let w = self.inner.take()
            .ok_or_else(|| PyRuntimeError::new_err("Wallet already closed"))?;
        w.close().map_err(to_py_err)?;
        Ok(())
    }
}

impl Wallet {
    fn get_inner(&self) -> PyResult<&axiom_sdk_core::Wallet<FsStorage, DesktopPlatform>> {
        self.inner.as_ref()
            .ok_or_else(|| PyRuntimeError::new_err("Wallet is closed"))
    }

    fn get_inner_mut(&mut self) -> PyResult<&mut axiom_sdk_core::Wallet<FsStorage, DesktopPlatform>> {
        self.inner.as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("Wallet is closed"))
    }
}

// ── Module-level send protocol functions ────────────────────────

// ── SDK runtime setup ──────────────────────────────────────────────

/// Initialise the SDK. MUST be called once at process start before
/// opening any wallet or running any broadcast operation (send,
/// redeem, heal, fund). Verifies the Core ELF is reachable (CL1
/// needs it for Lambda's mandatory execution-proof check since
/// beta33) and caches the bytes process-wide.
///
/// Idempotent — safe to call multiple times; subsequent calls are
/// no-ops.
///
/// Raises an exception with the searched paths if the ELF can't be
/// located. To fix: set the AXIOM_CORE_ELF env var, or place the ELF
/// at ~/axiom/src/core/avm-guest/target/axiom-core.elf.
///
/// **Subprocess note** (relevant for soak_test_v2.py's fork model):
/// each subprocess MUST call setup() in its own __main__ — the
/// caching is process-global via `OnceLock`, not shared across forks.
///
/// `app_dir` is the application root containing `axiom.conf`,
/// `validators.list`, `nabla-nodes.list`, and `wallets/`. setup()
/// reads the two hint files; if either is empty it raises a clear
/// error rather than letting broadcast ops fail far downstream.
#[pyfunction]
fn setup(app_dir: &str) -> PyResult<()> {
    ::axiom_sdk::setup(app_dir).map_err(to_py_err)
}

/// Offline-verify a Send Proof CBOR bundle (e.g. read from
/// {wallet_dir}/send_proofs/{txid}.cbor). `expected_core_id_hex` pins the
/// protocol anchor (None to skip). `pq=True` runs the PQ-durable verifier
/// (`verify_send_proof_pq`): in addition to the classical Ed25519 checks it
/// requires + walks each witness's retained VBC chain to the genesis roots and
/// binds the signing key to its certified identity — only works on a bundle
/// produced with `send(retain=True, pq=True)`. Returns a dict with the verdict +
/// attested facts: valid, reason, txid_hex, sender_wallet_id, receiver_wallet_id,
/// amount, reference, message (bytes|None), core_id_hex, sdid_hex, witness_count.
#[pyfunction]
#[pyo3(signature = (proof_bytes, expected_core_id_hex=None, pq=false))]
fn verify_send_proof(
    py: Python<'_>,
    proof_bytes: Vec<u8>,
    expected_core_id_hex: Option<String>,
    pq: bool,
) -> PyResult<PyObject> {
    let core_id = match expected_core_id_hex {
        Some(h) => {
            let bytes = hex::decode(&h)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(format!("bad core_id hex: {e}")))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| pyo3::exceptions::PyValueError::new_err("core_id must be 32 bytes"))?;
            Some(arr)
        }
        None => None,
    };
    let v = if pq {
        ::axiom_sdk::verify_send_proof_pq(&proof_bytes, core_id, None)
    } else {
        ::axiom_sdk::verify_send_proof(&proof_bytes, core_id, None)
    }
    .map_err(to_py_err)?;
    let d = PyDict::new(py);
    d.set_item("valid", v.valid)?;
    d.set_item("reason", v.reason)?;
    d.set_item("txid_hex", v.txid_hex)?;
    d.set_item("sender_wallet_id", v.sender_wallet_id)?;
    d.set_item("receiver_wallet_id", v.receiver_wallet_id)?;
    d.set_item("amount", v.amount)?;
    d.set_item("reference", v.reference)?;
    d.set_item("message", v.message)?;
    d.set_item("core_id_hex", v.core_id_hex)?;
    d.set_item("sdid_hex", v.sdid_hex)?;
    d.set_item("witness_count", v.witness_count)?;
    Ok(d.into())
}

/// Core-attested Send Proof verification (mode CL12) — the AUTHORITATIVE path.
/// Runs the SAME checks INSIDE the canonical Core ELF via the DMAP-VM, so the
/// verdict is Core's (reproducible against the published CoreID), not the SDK's.
/// Core verifies every witness's VBC chains to the genesis roots and judges VBC
/// expiry at the receipt's epoch. `elf_path=None` uses the runtime's cached
/// canonical ELF (call setup() first). Returns: valid, reason, txid_hex,
/// core_id_hex.
#[pyfunction]
#[pyo3(signature = (proof_bytes, elf_path=None))]
fn verify_send_proof_core(
    py: Python<'_>,
    proof_bytes: Vec<u8>,
    elf_path: Option<String>,
) -> PyResult<PyObject> {
    let v = ::axiom_sdk::verify_send_proof_core(&proof_bytes, elf_path.as_deref())
        .map_err(to_py_err)?;
    let d = PyDict::new(py);
    d.set_item("valid", v.valid)?;
    d.set_item("reason", v.reason)?;
    d.set_item("txid_hex", v.txid_hex)?;
    d.set_item("core_id_hex", v.core_id_hex)?;
    Ok(d.into())
}

/// Set the carrier preference for future witness rounds.
/// `prefs` is an ordered list of scheme names (lowercase),
/// highest priority first. Accepted: "tot", "fatmama", "email".
/// Empty list = default (email-only). Raises on unknown scheme.
/// Takes effect on the next witness round.
#[pyfunction]
fn set_carrier_preference(prefs: Vec<String>) -> PyResult<()> {
    ::axiom_sdk::runtime::set_carrier_preference(prefs).map_err(to_py_err)
}

/// Snapshot the current carrier preference. Returns an empty list
/// if no preference has been set (default: email-only).
#[pyfunction]
fn get_carrier_preference() -> Vec<String> {
    ::axiom_sdk::runtime::get_carrier_preference()
}

/// Read-only check — returns True after a successful setup() call.
/// Useful for tooling that wants to know whether the SDK is ready
/// without raising. Use setup() instead in code paths that should
/// initialise on first use.
#[pyfunction]
fn is_initialized() -> bool {
    ::axiom_sdk::is_initialized()
}

/// Pre-compile the Cranelift JIT cache. The Mac wallet calls this on
/// a background thread shortly after `setup()` to avoid an 8s lag on
/// the user's first Send. Python tooling can call it before the first
/// wallet.send / wallet.redeem / wallet.heal for the same effect (it
/// blocks for ~8s on the first invocation; subsequent calls are
/// no-ops).
///
/// Useful for the soak harness's parent process — pre-warm once and
/// every fork that calls setup() in __main__ still needs its own
/// warm_jit() call (the JIT cache is per-process, not shared across
/// forks).
#[pyfunction]
fn warm_jit() -> PyResult<()> {
    ::axiom_sdk::warm_jit().map_err(to_py_err)
}

/// True once warm_jit() has finished. Polled by tooling that wants
/// to gate first-broadcast on a warm cache.
#[pyfunction]
fn is_jit_warm() -> bool {
    ::axiom_sdk::is_jit_warm()
}

#[pyfunction]
fn compute_owner_proof(py: Python<'_>, private_key: &[u8], signing_message: &[u8]) -> PyResult<PyObject> {
    let proof = axiom_sdk_core::send::compute_owner_proof(private_key, signing_message)
        .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &proof).into())
}

#[pyfunction]
fn derive_owner_auth_hash(py: Python<'_>, private_key: &[u8]) -> PyResult<PyObject> {
    let hash = axiom_sdk_core::send::derive_owner_auth_hash(private_key)
        .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &hash).into())
}

#[pyfunction]
fn compute_genesis_state_id(py: Python<'_>, public_key: &[u8], k: u8, proof_type: u8) -> PyResult<PyObject> {
    // Genesis state_id is per-tier (§10.5): pass the wallet's (k, proof_type).
    let sid = axiom_sdk_core::send::compute_genesis_state_id(public_key, k, proof_type);
    Ok(PyBytes::new(py, &sid).into())
}

#[pyfunction]
#[pyo3(signature = (available_ids, k, prev_validator_ids=vec![], blacklist=vec![], random_seed=vec![0u8; 32]))]
fn select_validators(
    available_ids: Vec<String>,
    k: usize,
    prev_validator_ids: Vec<String>,
    blacklist: Vec<String>,
    random_seed: Vec<u8>,
) -> PyResult<Vec<usize>> {
    let available: Vec<[u8; 32]> = available_ids.iter()
        .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
        .collect();
    let prev: Vec<[u8; 32]> = prev_validator_ids.iter()
        .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
        .collect();
    let bl: Vec<[u8; 32]> = blacklist.iter()
        .filter_map(|s| hex::decode(s).ok().and_then(|b| b.try_into().ok()))
        .collect();
    // Python helper exposes the legacy identity-only selector
    // shape (no tier filter, no ZKP preference). Pre-mainnet
    // soak / pmc helpers use this; production code paths go
    // through the Rust SDK callers which pass `proof_caps` +
    // `requires_zkp` from the receiver tier.
    Ok(axiom_sdk_core::send::select_validators(
        &available, None, false, k, &prev, &bl, &random_seed,
    ))
}

#[pyfunction]
#[pyo3(signature = (consumed_state_id, wallet_seq, sender_wallet_id, receiver_wallet_id, amount, reference, nonce, epoch, is_heal=false))]
fn build_signing_message(
    py: Python<'_>,
    consumed_state_id: &[u8],
    wallet_seq: u64,
    sender_wallet_id: &str,
    receiver_wallet_id: &str,
    amount: u64,
    reference: &str,
    nonce: u64,
    epoch: u64,
    is_heal: bool,
) -> PyResult<PyObject> {
    let msg = axiom_sdk_core::send::build_signing_message(
        consumed_state_id, wallet_seq, sender_wallet_id, receiver_wallet_id,
        amount, reference, nonce, epoch, is_heal,
    );
    Ok(PyBytes::new(py, &msg).into())
}

#[pyfunction]
fn compute_redeem_hash(py: Python<'_>, txid_hex: &str, receiver_pk: &[u8]) -> PyResult<PyObject> {
    let hash = axiom_sdk_core::redeem::compute_redeem_hash(txid_hex, receiver_pk)
        .map_err(to_py_err)?;
    Ok(PyBytes::new(py, &hash).into())
}

// ── Denomination functions ─────────────────────────────────────

/// Convert whole AXC to atoms: axc(1) → 10,000,000,000
#[pyfunction]
fn axc(whole_axc: u64) -> u64 {
    axiom_sdk_core::denomination::axc(whole_axc)
}

/// Convert fractional AXC to atoms: axc_f(0.5) → 5,000,000,000
#[pyfunction]
fn axc_f(axc_amount: f64) -> u64 {
    axiom_sdk_core::denomination::axc_f(axc_amount)
}

/// Convert atoms to AXC: to_axc(10_000_000_000) → 1.0
#[pyfunction]
fn to_axc(atoms: u64) -> f64 {
    axiom_sdk_core::denomination::to_axc(atoms)
}

/// Format atoms as "1.5 AXC" string.
#[pyfunction]
fn format_axc(atoms: u64) -> String {
    axiom_sdk_core::denomination::format_axc(atoms)
}

/// Parse "1.5 AXC" string to atoms.
#[pyfunction]
fn parse_axc(s: &str) -> PyResult<u64> {
    axiom_sdk_core::denomination::parse_axc(s)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Convert L$ to atoms using digit_version: ldollar(1000, 3) → 10,000,000,000
#[pyfunction]
fn ldollar(ldollar_amount: u64, dv: u32) -> u64 {
    axiom_sdk_core::denomination::ldollar(ldollar_amount, dv)
}

/// Convert atoms to L$: to_ldollar(10_000_000_000, 3) → 1000.0
#[pyfunction]
fn to_ldollar(atoms: u64, dv: u32) -> f64 {
    axiom_sdk_core::denomination::to_ldollar(atoms, dv)
}

/// Format atoms as L$ string: format_ldollar(10_000_000_000, 3) → "1,000 L$"
#[pyfunction]
fn format_ldollar(atoms: u64, dv: u32) -> String {
    axiom_sdk_core::denomination::format_ldollar(atoms, dv)
}

/// Parse L$ string to atoms: parse_ldollar("1,500 L$", 3) → 15,000,000,000
#[pyfunction]
fn parse_ldollar(s: &str, dv: u32) -> PyResult<u64> {
    axiom_sdk_core::denomination::parse_ldollar(s, dv)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Send a raw payload to a validator via KIDDO SMTP and poll for response.
///
/// This is the transport layer — builds email, delivers via SMTP,
/// polls inbox for matching response, returns decoded dict.
/// Used by PMC/soak to replace send_email_smtp + poll loop.
#[pyfunction]
#[pyo3(signature = (from_email, to_email, msg_type, payload, maildir_inbox, smtp_host="127.0.0.1".to_string(), smtp_port=2525, timeout_secs=120))]
fn send_to_validator(
    py: Python<'_>,
    from_email: &str,
    to_email: &str,
    msg_type: &str,
    payload: Bound<'_, pyo3::PyAny>,
    maildir_inbox: &str,
    smtp_host: String,
    smtp_port: u16,
    timeout_secs: u64,
) -> PyResult<PyObject> {
    // Encode Python dict → CBOR bytes
    let cbor_bytes = py_to_cbor_bytes(py, &payload)?;

    // Build email
    let request_id = uuid::Uuid::new_v4().to_string();
    let email = {
        use base64::Engine;
        // Forward-direction envelope (AXIOM_DESIGN_PublicMailCarriers.md §3):
        // client→validator UMP bodies are wrapped in UmpEnvelope::Plain
        // (or Encrypted via the SDK send.rs path); V↔V types stay raw.
        // ANTIE hard-errors on format mismatch (Stream B).
        let body_cbor = wire_body_for_msg_type(msg_type, &cbor_bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&body_cbor);
        let wrapped: String = b64.as_bytes()
            .chunks(76)
            .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        format!(
            "From: {}\r\nTo: {}\r\nSubject: AXIOM/{}/{}\r\nMessage-ID: <{}.{}@sdk>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
            from_email, to_email, msg_type, request_id,
            uuid::Uuid::new_v4(), epoch, wrapped
        )
    };

    // Deliver via KIDDO SMTP
    let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
        smtp_host, smtp_port, smtp_timeout: 30,
    };
    let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
    kiddo.deliver(from_email, to_email, email.as_bytes())
        .map_err(to_py_err)?;

    // Poll inbox for response matching request_id
    let inbox_new = format!("{}/new", maildir_inbox);
    let inbox_cur = format!("{}/cur", maildir_inbox);
    let deadline = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + timeout_secs;

    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        if now > deadline {
            return Err(PyRuntimeError::new_err(
                format!("Timeout waiting for response to {}", request_id)
            ));
        }

        if let Ok(entries) = std::fs::read_dir(&inbox_new) {
            for entry in entries.flatten() {
                let path = entry.path();
                let content = match std::fs::read_to_string(&path) {
                    Ok(c) => c,
                    Err(_) => continue,
                };

                if !content.contains(&request_id) {
                    continue;
                }
                if content.contains("AXIOM/cheque/") {
                    continue;
                }

                // Parse email body
                let normalized = content.replace("\r\n", "\n");
                let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
                if parts.len() < 2 {
                    continue;
                }

                let mut body = parts[1].trim().to_string();

                // Handle quoted-printable
                if parts[0].to_lowercase().contains("quoted-printable") {
                    body = decode_qp(&body);
                }

                // Handle SMTP double-wrap
                if body.starts_with("From:") || body.starts_with("Subject: AXIOM/") {
                    let inner_parts: Vec<&str> = body.splitn(2, "\n\n").collect();
                    if inner_parts.len() >= 2 {
                        let inner_headers = inner_parts[0].to_string();
                        body = inner_parts[1].trim().to_string();
                        if inner_headers.to_lowercase().contains("quoted-printable") {
                            body = decode_qp(&body);
                        }
                    }
                }

                // Decode base64 → CBOR → Python
                use base64::Engine;
                let raw = match base64::engine::general_purpose::STANDARD.decode(body.trim()) {
                    Ok(b) => b,
                    Err(_) => continue,
                };

                let val: ciborium::Value = match ciborium::from_reader(raw.as_slice()) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                // Consume: move to cur/
                let filename = entry.file_name();
                let dest = format!("{}/{}:2,S", inbox_cur, filename.to_string_lossy());
                let _ = std::fs::rename(&path, &dest);

                return cbor_value_to_py(py, &val);
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Send a payload to selected validators with serial S-ABR accumulation.
///
/// Two-pass retry: Pass 1 iterates selected validators collecting sigs.
/// Pass 2 retries failed slots with backups when overlap count is sufficient.
/// Reactive blacklist: SABR_HASH_MISMATCH → swap validator from backup pool.
/// Same-validator retry on transient errors (YPX-016 cache).
///
/// Returns list of dicts: [{validator, response}, ...]
#[pyfunction]
#[pyo3(signature = (from_email, maildir_inbox, msg_type, payload, selected_validators, all_validators, prev_validator_ids=vec![], timeout_secs=120, smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
#[allow(clippy::too_many_arguments)]
fn send_witness_to_selected(
    py: Python<'_>,
    from_email: &str,
    maildir_inbox: &str,
    msg_type: &str,
    payload: Bound<'_, pyo3::PyAny>,
    selected_validators: Vec<(String, String)>, // [(id, email)]
    all_validators: Vec<(String, String)>,       // full pool for backups
    prev_validator_ids: Vec<String>,
    timeout_secs: u64,
    smtp_host: String,
    smtp_port: u16,
) -> PyResult<PyObject> {
    let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
        smtp_host, smtp_port, smtp_timeout: 30,
    };
    let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);

    // Encode base payload to CBOR once
    let base_cbor = py_to_cbor_bytes(py, &payload)?;

    // Build backup pool (all_validators minus selected)
    let selected_ids: std::collections::HashSet<String> = selected_validators.iter()
        .map(|(id, _)| id.clone()).collect();
    let mut backup_pool: Vec<(String, String)> = all_validators.iter()
        .filter(|(id, _)| !selected_ids.contains(id))
        .cloned()
        .collect();

    let prev_set: std::collections::HashSet<&str> = prev_validator_ids.iter()
        .map(|s| s.as_str()).collect();

    let k = selected_validators.len();
    let sabr_overlap = if !prev_validator_ids.is_empty() {
        let n = prev_validator_ids.len();
        if n >= 3 { (n / 2) + 1 } else { 0 }
    } else if k >= 3 { (k / 2) + 1 } else { 0 };

    let mut accumulated_sigs: Vec<ciborium::Value> = Vec::new();
    let mut responses: Vec<(String, PyObject)> = Vec::new();
    let mut failed_slots: Vec<usize> = Vec::new();
    let mut reactive_poisoned: Vec<String> = Vec::new();

    let inbox_new = format!("{}/new", maildir_inbox);
    let inbox_cur = format!("{}/cur", maildir_inbox);

    // Helper: send to one validator and get response
    let do_send = |vid: &str, vemail: &str, acc_sigs: &[ciborium::Value]| -> Option<ciborium::Value> {
        // Rebuild payload with accumulated sigs
        let mut payload_val: ciborium::Value = ciborium::from_reader(base_cbor.as_slice()).ok()?;
        if let ciborium::Value::Map(ref mut pairs) = payload_val {
            // Replace overlapped_signatures with accumulated
            for (k, v) in pairs.iter_mut() {
                if k.as_text() == Some("overlapped_signatures") {
                    *v = ciborium::Value::Array(acc_sigs.to_vec());
                }
            }
            // Set request_id
            let rid = format!("sdk-{}-v{}", uuid::Uuid::new_v4(), vid);
            pairs.push((
                ciborium::Value::Text("request_id".into()),
                ciborium::Value::Text(rid.clone()),
            ));
        }

        let mut buf = Vec::new();
        ciborium::into_writer(&payload_val, &mut buf).ok()?;

        // Build and deliver email — wrap in UmpEnvelope::Plain for
        // client→validator types (Stream B §13 enforcement); leaves
        // V↔V (peer_audit_*, fanout_relay) raw per `wire_body_for_msg_type`.
        let body_cbor = wire_body_for_msg_type(msg_type, &buf);
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&body_cbor);
        let wrapped: String = b64.as_bytes().chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>().join("\n");
        let request_id = if let ciborium::Value::Map(ref pairs) = payload_val {
            pairs.iter()
                .find(|(k, _)| k.as_text() == Some("request_id"))
                .and_then(|(_, v)| v.as_text())
                .unwrap_or("unknown")
                .to_string()
        } else { "unknown".to_string() };

        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let email = format!(
            "From: {}\r\nTo: {}\r\nSubject: AXIOM/{}/{}\r\nMessage-ID: <{}.{}@sdk>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
            from_email, vemail, msg_type, request_id,
            uuid::Uuid::new_v4(), epoch, wrapped
        );

        kiddo.deliver(from_email, vemail, email.as_bytes()).ok()?;

        // Poll for response
        let deadline = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + timeout_secs;
        loop {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            if now > deadline { return None; }

            if let Ok(entries) = std::fs::read_dir(&inbox_new) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let content = match std::fs::read_to_string(&path) { Ok(c) => c, Err(_) => continue };
                    if !content.contains(&request_id) { continue; }
                    if content.contains("AXIOM/cheque/") { continue; }

                    let normalized = content.replace("\r\n", "\n");
                    let parts: Vec<&str> = normalized.splitn(2, "\n\n").collect();
                    if parts.len() < 2 { continue; }
                    let mut body = parts[1].trim().to_string();
                    if parts[0].to_lowercase().contains("quoted-printable") {
                        body = decode_qp_inner(&body);
                    }
                    if body.starts_with("From:") || body.starts_with("Subject: AXIOM/") {
                        let inner: Vec<&str> = body.splitn(2, "\n\n").collect();
                        if inner.len() >= 2 {
                            let ih = inner[0].to_string();
                            body = inner[1].trim().to_string();
                            if ih.to_lowercase().contains("quoted-printable") {
                                body = decode_qp_inner(&body);
                            }
                        }
                    }

                    let raw = base64::engine::general_purpose::STANDARD.decode(body.trim()).ok()?;
                    let val: ciborium::Value = ciborium::from_reader(raw.as_slice()).ok()?;
                    let dest = format!("{}/{}:2,S", inbox_cur, entry.file_name().to_string_lossy());
                    let _ = std::fs::rename(&path, &dest);
                    return Some(val);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    };

    // ── Pass 1: iterate selected validators ──
    for (i, (vid, vemail)) in selected_validators.iter().enumerate() {
        let response = do_send(vid, vemail, &accumulated_sigs);

        let (success, resp_py) = match &response {
            Some(val) => {
                let success = val.as_map()
                    .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("success")))
                    .and_then(|(_, v)| v.as_bool())
                    .unwrap_or(false);

                // Check for SABR mismatch → reactive blacklist
                if !success {
                    let is_sabr = val.as_map()
                        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("error")))
                        .and_then(|(_, v)| v.as_text())
                        .map(|e| e.contains("SABR_HASH_MISMATCH"))
                        .unwrap_or(false);
                    if is_sabr {
                        reactive_poisoned.push(vid.clone());
                        // Try backup
                        let replacement = if !prev_set.is_empty() {
                            backup_pool.iter().position(|(id, _)| prev_set.contains(id.as_str()))
                                .map(|i| backup_pool.remove(i))
                        } else {
                            None
                        }.or_else(|| if !backup_pool.is_empty() { Some(backup_pool.remove(0)) } else { None });

                        if let Some((bid, bemail)) = replacement {
                            eprintln!("    [SDK] {} SABR mismatch → retrying on {}", vid, bid);
                            if let Some(retry_val) = do_send(&bid, &bemail, &accumulated_sigs) {
                                let retry_ok = retry_val.as_map()
                                    .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("success")))
                                    .and_then(|(_, v)| v.as_bool())
                                    .unwrap_or(false);
                                if retry_ok {
                                    // Extract witness_sig
                                    if let Some(ws) = retry_val.as_map()
                                        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("witness_signature")))
                                        .map(|(_, v)| v) {
                                        accumulated_sigs.push(ws.clone());
                                    }
                                    let py_resp = cbor_value_to_py(py, &retry_val)?;
                                    responses.push((bid, py_resp));
                                    continue;
                                }
                            }
                        }
                    }
                }

                if success {
                    if let Some(ws) = val.as_map()
                        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("witness_signature")))
                        .map(|(_, v)| v) {
                        accumulated_sigs.push(ws.clone());
                    }
                }

                let py_resp = cbor_value_to_py(py, val)?;
                (success, py_resp)
            }
            None => {
                let err_dict = PyDict::new(py);
                err_dict.set_item("error", "Timeout")?;
                err_dict.set_item("success", false)?;
                (false, err_dict.into())
            }
        };

        responses.push((vid.clone(), resp_py));
        if !success {
            failed_slots.push(i);
        }
    }

    // ── Pass 2: retry failed slots with backups (gated on overlap) ──
    for &slot in &failed_slots {
        if accumulated_sigs.len() < sabr_overlap { continue; }
        if backup_pool.is_empty() { continue; }

        let (bid, bemail) = backup_pool.remove(0);
        if let Some(val) = do_send(&bid, &bemail, &accumulated_sigs) {
            let success = val.as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("success")))
                .and_then(|(_, v)| v.as_bool())
                .unwrap_or(false);
            if success {
                if let Some(ws) = val.as_map()
                    .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("witness_signature")))
                    .map(|(_, v)| v) {
                    accumulated_sigs.push(ws.clone());
                }
            }
            let py_resp = cbor_value_to_py(py, &val)?;
            if slot < responses.len() {
                responses[slot] = (bid, py_resp);
            }
        }
    }

    // Build return list
    let result_list = PyList::empty(py);
    for (vid, resp) in &responses {
        let entry = PyDict::new(py);
        entry.set_item("validator", vid)?;
        entry.set_item("response", resp)?;
        result_list.append(entry)?;
    }

    // Attach reactive_poisoned as attribute (caller reads it)
    // Return as a tuple: (responses, reactive_poisoned)
    let poisoned_list = PyList::empty(py);
    for p in &reactive_poisoned {
        poisoned_list.append(p)?;
    }

    let result_tuple = pyo3::types::PyTuple::new(py, [
        result_list.as_any(),
        poisoned_list.as_any(),
    ])?;
    Ok(result_tuple.into())
}

fn decode_qp_inner(input: &str) -> String {
    decode_qp(input)
}

fn decode_qp(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '=' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                continue;
            }
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(a), Some(b)) = (h1, h2) {
                if let Ok(byte) = u8::from_str_radix(&format!("{}{}", a, b), 16) {
                    result.push(byte as char);
                    continue;
                }
            }
            result.push(c);
        } else {
            result.push(c);
        }
    }
    result
}

/// Discover validators from axiom-env.json (dev/test).
/// Returns list of (name, email) tuples ready for wallet.send().
#[pyfunction]
fn discover_validators(env_path: &str) -> PyResult<Vec<(String, String)>> {
    let infos = ::axiom_sdk::discovery::discover_from_env(env_path)
        .map_err(to_py_err)?;
    Ok(infos.into_iter().map(|v| v.id_tuple).collect())
}

/// Discover Nabla HTTP addresses from axiom-env.json (dev/test).
#[pyfunction]
fn discover_nabla(env_path: &str) -> PyResult<Vec<String>> {
    ::axiom_sdk::discovery::discover_nabla_from_env(env_path)
        .map_err(to_py_err)
}

/// Discover validators via VSP from a seed validator (production).
/// Queries one validator → gets its status + known peers → full list.
/// Returns list of (name, email) tuples.
///
/// Post-transport-refactor (2026-05-10): this is a wallet-bound
/// function now, since the SDK no longer opens SMTP itself — the
/// caller must provide a wallet whose outbox/ a KIDDO carrier (or
/// equivalent) is shipping. Pass the wallet's dir + the configured
/// SMTP carrier; the discovery email lands in outbox and ships once
/// the carrier picks it up.
#[pyfunction]
#[pyo3(signature = (wallet, seed_email, from_email, maildir_inbox, smtp_host="127.0.0.1".to_string(), smtp_port=2525))]
fn discover_validators_from_vsp(
    wallet: &mut Wallet,
    seed_email: &str,
    from_email: &str,
    maildir_inbox: &str,
    smtp_host: String,
    smtp_port: u16,
) -> PyResult<Vec<(String, String)>> {
    let kiddo_cfg = ::axiom_sdk_transports::kiddo::KiddoConfig {
        smtp_host,
        smtp_port,
        smtp_timeout: 30,
    };
    let kiddo = ::axiom_sdk_transports::kiddo::Kiddo::new(kiddo_cfg);
    let inner = wallet.get_inner_mut()?;
    let outbox_dir = format!("{}/outbox", inner.dir());
    let wallet_dir = inner.dir().to_string();
    let storage = inner.storage_ref();
    let carrier = ::axiom_sdk_transports::kiddo::Carrier::start(outbox_dir, kiddo, 100);
    let infos = ::axiom_sdk::discovery::discover_from_validator(
        storage, &wallet_dir, seed_email, from_email, maildir_inbox,
    );
    carrier.stop();
    let infos = infos.map_err(to_py_err)?;
    Ok(infos.into_iter().map(|v| v.id_tuple).collect())
}

// ── wallet_id helpers (Tier 0b — bind core_logic, drop PMC parallel impls) ──

fn pk_or_zero(pk: Option<&[u8]>) -> PyResult<[u8; 32]> {
    match pk {
        None => Ok([0u8; 32]),
        Some(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            Ok(arr)
        }
        Some(b) => Err(PyRuntimeError::new_err(format!(
            "pk must be 32 bytes (got {})", b.len()
        ))),
    }
}

#[pyfunction]
fn genesis_sdid(py: Python<'_>) -> PyObject {
    let sid = axiom_core_logic::types::genesis_sdid();
    PyBytes::new(py, &sid).into()
}

#[pyfunction]
fn genesis_lineage_hash(py: Python<'_>) -> PyObject {
    let h = axiom_core_logic::types::genesis_lineage_hash();
    PyBytes::new(py, &h).into()
}

#[pyfunction]
#[pyo3(signature = (email, salt="00", k_byte=3, proof_type_byte=1, pk=None))]
fn generate_wallet_id(
    email: &str,
    salt: &str,
    k_byte: u8,
    proof_type_byte: u8,
    pk: Option<&[u8]>,
) -> PyResult<String> {
    let pk_arr = pk_or_zero(pk)?;
    axiom_core_logic::wallet_id::generate_wallet_id_full(
        email, salt,
        &axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY,
        &pk_arr, k_byte, proof_type_byte,
    ).map_err(|e| PyRuntimeError::new_err(format!("{:?}", e)))
}

#[pyfunction]
#[pyo3(signature = (email, salt="00", pk=None))]
fn generate_all_wallet_ids(
    email: &str,
    salt: &str,
    pk: Option<&[u8]>,
) -> PyResult<Vec<(String, u8, u8, String)>> {
    let pk_arr = pk_or_zero(pk)?;
    let result = axiom_core_logic::wallet_id::generate_all_wallet_ids_with_identity_key(
        email, salt,
        &axiom_core_logic::wallet_id::WALLET_IDENTITY_KEY,
        &pk_arr,
    ).map_err(|e| PyRuntimeError::new_err(format!("{:?}", e)))?;
    Ok(result.into_iter().map(|(w, k, pt, name)| (w, k, pt, name.to_string())).collect())
}

#[pyfunction]
fn extract_security_level(wallet_id: &str) -> Option<(u8, u8, String)> {
    let (k, pt) = axiom_core_logic::wallet_id::extract_security_level(wallet_id).ok()?;
    let name = axiom_core_logic::wallet_id::WALLET_ID_PARAMS
        .iter()
        .find(|(kk, ptt, _)| *kk == k && *ptt == pt)
        .map(|(_, _, n)| n.to_string())
        .unwrap_or_default();
    Some((k, pt, name))
}

#[pyfunction]
fn extract_k_from_wallet_id(wallet_id: &str) -> u8 {
    axiom_core_logic::wallet_id::extract_security_level(wallet_id)
        .map(|(k, _)| k)
        .unwrap_or(3)
}

#[pymodule]
fn axiom_sdk_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<App>()?;
    m.add_class::<Wallet>()?;
    // SDK runtime — mandatory process-start initialisation.
    // Soak harness / Python tooling MUST call setup() in __main__
    // (and again in each forked subprocess; OnceLock is per-process).
    m.add_function(wrap_pyfunction!(setup, m)?)?;
    m.add_function(wrap_pyfunction!(verify_send_proof, m)?)?;
    m.add_function(wrap_pyfunction!(verify_send_proof_core, m)?)?;
    m.add_function(wrap_pyfunction!(is_initialized, m)?)?;
    m.add_function(wrap_pyfunction!(warm_jit, m)?)?;
    m.add_function(wrap_pyfunction!(is_jit_warm, m)?)?;
    m.add_function(wrap_pyfunction!(set_carrier_preference, m)?)?;
    m.add_function(wrap_pyfunction!(get_carrier_preference, m)?)?;
    // Crypto primitives
    m.add_function(wrap_pyfunction!(compute_owner_proof, m)?)?;
    m.add_function(wrap_pyfunction!(derive_owner_auth_hash, m)?)?;
    m.add_function(wrap_pyfunction!(build_signing_message, m)?)?;
    m.add_function(wrap_pyfunction!(compute_genesis_state_id, m)?)?;
    m.add_function(wrap_pyfunction!(select_validators, m)?)?;
    m.add_function(wrap_pyfunction!(compute_redeem_hash, m)?)?;
    m.add_function(wrap_pyfunction!(send_to_validator, m)?)?;
    m.add_function(wrap_pyfunction!(send_witness_to_selected, m)?)?;
    m.add_function(wrap_pyfunction!(discover_validators, m)?)?;
    m.add_function(wrap_pyfunction!(discover_nabla, m)?)?;
    m.add_function(wrap_pyfunction!(discover_validators_from_vsp, m)?)?;
    // wallet_id helpers
    m.add_function(wrap_pyfunction!(genesis_sdid, m)?)?;
    m.add_function(wrap_pyfunction!(genesis_lineage_hash, m)?)?;
    m.add_function(wrap_pyfunction!(generate_wallet_id, m)?)?;
    m.add_function(wrap_pyfunction!(generate_all_wallet_ids, m)?)?;
    m.add_function(wrap_pyfunction!(extract_security_level, m)?)?;
    m.add_function(wrap_pyfunction!(extract_k_from_wallet_id, m)?)?;
    // Denomination
    m.add_function(wrap_pyfunction!(axc, m)?)?;
    m.add_function(wrap_pyfunction!(axc_f, m)?)?;
    m.add_function(wrap_pyfunction!(to_axc, m)?)?;
    m.add_function(wrap_pyfunction!(format_axc, m)?)?;
    m.add_function(wrap_pyfunction!(parse_axc, m)?)?;
    m.add_function(wrap_pyfunction!(ldollar, m)?)?;
    m.add_function(wrap_pyfunction!(to_ldollar, m)?)?;
    m.add_function(wrap_pyfunction!(format_ldollar, m)?)?;
    m.add_function(wrap_pyfunction!(parse_ldollar, m)?)?;
    // Constants
    m.add("SDK_VERSION", axiom_sdk_core::constants::SDK_VERSION)?;
    m.add("ATOMS_PER_AXC", axiom_sdk_core::constants::ATOMS_PER_AXC)?;
    m.add("DUST_THRESHOLD", axiom_sdk_core::constants::DUST_THRESHOLD)?;
    m.add("DUST_LIMIT", axiom_sdk_core::constants::DUST_THRESHOLD)?;
    Ok(())
}
