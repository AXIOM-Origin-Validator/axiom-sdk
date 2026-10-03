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
/// Wait (bounded) for the wallet's outbox to drain before stopping a Kiddo
/// carrier. The blocking ops (send/redeem/heal) never needed this — they poll
/// for responses for minutes, giving the carrier ample ticks. The STEPWISE
/// Ark legs (initiate/respond/finalize) write their .eml and return
/// immediately, so `carrier.stop()` raced the carrier's first poll and the
/// leg sat unshipped in outbox/new forever (live: the S1 WitnessRequest never
/// reached the peer). 10s bound: a leg email to localhost FATMAMA ships in
/// one tick; if SMTP is down we surface by timeout rather than hanging.
fn drain_outbox_before_stop(outbox_dir: &str) {
    let new_dir = format!("{}/new", outbox_dir);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let remaining = std::fs::read_dir(&new_dir)
            .map(|d| d.count())
            .unwrap_or(0);
        if remaining == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    eprintln!("[ark] WARNING: outbox {} did not drain within 10s — leg may be unshipped", new_dir);
}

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

/// `OriginSettlement` → (`state`, `settles_in_secs`) for the Python dicts.
fn origin_settlement_py(o: ::axiom_sdk_core::types::OriginSettlement) -> (&'static str, Option<u64>) {
    ::axiom_sdk_core::types::origin_settlement_parts(o)
}

/// `"[<code>] <message>"` — the harness regexes key on it. `recovery` is NOT
/// carried (plan A6): a `ScarSettling` refusal embeds its seconds in the
/// message as `retry_after=<secs>` (`inherited_sweep::scar_settling_error`).
fn to_py_err(e: SdkError) -> PyErr {
    PyRuntimeError::new_err(format!("[{:?}] {}", e.code, e.message))
}

// ── JSON ↔ Python helpers ───────────────────────────────────────
// ~~Protocol-opaque fields (last_receipt, fact_chain, nabla_hint,
// clara_attestation) are stored as JSON bytes in the SDK~~ — all four are
// CBOR (KI#242 moved nabla_hint, 2026-10-02); they are exposed as native
// Python dicts/lists to PMC. `py_to_json_bytes` remains only for
// `finalize_send`'s legacy inputs (see there).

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

// (json_bytes_to_py — deleted 2026-10-02, KI#242: its last reader, the
// `nabla_hint` getter, reads the CBOR `NablaHint` the SDK now stores.)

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


/// KI#151 (2026-09-12): a validator/signer id argument that is not a 64-hex
/// 32-byte id is REFUSED with a ValueError naming the argument and the entry —
/// it used to be silently dropped, so a caller passing names got an empty set
/// and never knew (the soak's redeem-side avoid/overlap arguments were inert).
fn ids_from_hex(field: &str, items: &[String]) -> PyResult<Vec<[u8; 32]>> {
    items.iter().map(|s| {
        hex::decode(s).ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| pyo3::exceptions::PyValueError::new_err(format!(
                "{field}: {s:?} is not a 64-hex 32-byte validator id (names are not ids)")))
    }).collect()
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
    /// §6c — create a wallet whose Ed25519 key is a GIVEN 32-byte seed: the
    /// validator's `config/ed25519.key`, so the stake wallet IS the certificate
    /// key ("Nabla Ed25519 = Validator Ed25519 = Wallet PK"). A genesis-bonded
    /// key opens at the ceremony-minted 1,000,000 AXC by derivation.
    #[pyo3(signature = (name, email, wallet_key, wallets_dir, seed))]
    fn create_from_seed(name: &str, email: &str, wallet_key: &str, wallets_dir: &str, seed: Vec<u8>) -> PyResult<Wallet> {
        let seed_arr: [u8; 32] = seed.as_slice().try_into().map_err(|_| {
            PyRuntimeError::new_err("create_from_seed: seed must be exactly 32 bytes")
        })?;
        let platform = DesktopPlatform::new();
        let mut wallet_secret = [0u8; 32];
        ::axiom_sdk_core::traits::Platform::random_bytes(&platform, &mut wallet_secret);
        let w = ::axiom_sdk_core::Wallet::create_with_key(
            name, email, wallet_key, wallets_dir, FsStorage::new(), platform,
            &seed_arr, &wallet_secret,
            ::axiom_core_logic::wallet_id::K_DEFAULT,
            ::axiom_core_logic::wallet_id::PROOF_TYPE_DMAP,
        ).map_err(to_py_err)?;
        Ok(Wallet { inner: Some(w) })
    }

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

    /// §5.2.2c — the wall-clock lock deadline (unix seconds), `0` when unlocked.
    ///
    /// The SECOND of the two deadlines a stake wallet carries; `hibernation_until`
    /// is the first. Release needs NO notification and no protocol event: the
    /// holder reads both off their own wallet, sees when each expires, and simply
    /// attempts a transaction (the owner, 2026-09-05). Exposed here because the Rust
    /// getter existed while no binding did, so a client could read the tick half
    /// and not this one.
    #[getter]
    fn wall_clock_lock(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.wall_clock_lock())
    }

    /// §4.2a — the emission epoch this wallet last claimed its contribution share
    /// for (0 = never); the sixth §15-anchored field.
    fn emission_claimed_epoch(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.emission_claimed_epoch())
    }

    /// ValidatorJoin §6b.13 — the STAKE FLOOR on the wallet's current state (tick
    /// value, unix-second encoding; 0 = none). While live, a debit may not take
    /// the wallet below 500 AXC (`E_STAKE_FLOOR`). Display/harness only — the
    /// control is Core's.
    #[getter]
    fn stake_floor_until(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.stake_floor_until())
    }

    /// §5.2.2c — the wallet's own hibernation deadline (unix seconds), `0` when
    /// not hibernating. Pair it with `wall_clock_lock`: the wallet may send once
    /// BOTH have passed.
    #[getter]
    fn hibernation_until(&self) -> PyResult<u64> {
        Ok(self.get_inner()?.hibernation_until())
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
        // ⚠ scar count: use 0 / NON-0 only. Never threshold — it plateaus
        // (CLAUDE.md #14) and core/SDK disagree on fully-witnessed-but-
        // unregistered links, so the same wallet reads 1 here and 0 from
        // FactChain::scar_count(). Drive recovery off diagnose().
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
        let bytes: Vec<[u8; 32]> = ids_from_hex("v", &v)?;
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
        let committer_bytes: Option<Vec<[u8; 32]>> = match committers {
            Some(cs) => Some(ids_from_hex("committers", &cs)?),
            None => None,
        };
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

    // ── Protocol-opaque fields: last_receipt, fact_chain, nabla_hint,
    //    clara_attestation — Python dict ↔ CBOR bytes (~~JSON bytes~~, KI#242) ──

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

    // CBOR of the Core `NablaHint` (KI#242, 2026-10-02) — the format the SDK's
    // register writes and `send.rs::build_witness_payload_cbor_v3` reads. Was
    // JSON on both sides here while the payload reader moved to CBOR.
    #[getter]
    fn nabla_hint(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        match self.get_inner()?.nabla_hint() {
            Some(data) => {
                let val: ciborium::Value = ciborium::from_reader(data).map_err(|e| {
                    PyRuntimeError::new_err(format!("nabla_hint cbor decode: {e}"))
                })?;
                Ok(Some(cbor_value_to_py(py, &val)?))
            }
            None => Ok(None),
        }
    }

    #[setter]
    fn set_nabla_hint(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        self.get_inner_mut()?.set_nabla_hint(bytes);
        Ok(())
    }

    // CBOR, not JSON (2026-08-02): the KI#45 CLARA rebuild (`6a613301`,
    // heal.rs "Re-encode the body as CBOR bytes for storage") stores the
    // attestation as CBOR — the JSON decode here then crashed
    // `invalid utf8` on EVERY wallet-open after a wallet's first CLARA
    // heal (first full soak post-rebuild found it: 636 harness failures
    // in 2h). CBOR end-to-end is the rule; no JSON fallback — a decode
    // failure is an error, not a compatibility case.
    // KI#256 (2026-10-02): the stored value is the typed `ClaraAttestation`
    // (no longer the whole `RegisterClaraResponse` body), so this dict has the
    // attestation's own keys (`wallet_pk`, `healed_to_state_id`, …). A dict set
    // through the setter below must keep that shape, or the SDK's ONE reader
    // (`send::decode_stored_clara_attestation`) reads it as `None`.
    #[getter]
    fn active_clara_attestation(&self, py: Python<'_>) -> PyResult<Option<PyObject>> {
        match self.get_inner()?.clara_attestation() {
            Some(data) => {
                let val: ciborium::Value = ciborium::from_reader(data).map_err(|e| {
                    PyRuntimeError::new_err(format!("clara_attestation cbor decode: {e}"))
                })?;
                Ok(Some(cbor_value_to_py(py, &val)?))
            }
            None => Ok(None),
        }
    }

    #[setter]
    fn set_active_clara_attestation(&mut self, py: Python<'_>, v: Option<Bound<'_, pyo3::PyAny>>) -> PyResult<()> {
        let bytes = match v {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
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
            ::axiom_sdk::nabla::RegistrationStatus::Refused(_) => "refused".to_string(),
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
    ///
    /// ⚠ NOT moved by KI#242 (2026-10-02, out of W3 scope — sdk-core
    /// `finalize_send`'s owner): `last_receipt` / `fact_chain` arrive as dicts
    /// and are stored as JSON bytes, while every reader of those two wallet
    /// fields decodes CBOR. A caller that passes them would store values no
    /// reader can decode.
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
    #[pyo3(signature = (to, amount, maildir_path, from_email, validators, prev_validator_ids=vec![], blacklist=vec![], overlapped_signatures=vec![], declared_balance=0, prev_receipts=vec![], fact_chain=None, nabla_hint=None, clara_attestation=None, reference="sdk".to_string(), k=3, nabla_addresses=vec![], allow_undersized=false, message=None, retain=false, pq=false, poll_timeout_secs=None, receiver_address=None))]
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
        k: usize,
        nabla_addresses: Vec<String>,
        allow_undersized: bool,
        message: Option<Vec<u8>>,
        retain: bool,
        pq: bool,
        poll_timeout_secs: Option<u64>,
        // YP §16.14.11 delivery override — the RECEIVER's published delivery
        // address, used verbatim when present. Added so the soak harness can
        // exercise cross-site delivery (AXIOM_YPX-019 §5.2): without it every
        // transaction falls back to the email inside receiver_wallet_id, so the
        // cross-site branch can never be reached from a test.
        // None keeps the pre-existing fallback exactly — existing callers are
        // unaffected.
        receiver_address: Option<String>,
    ) -> PyResult<PyObject> {
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let nh_bytes = match nabla_hint {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let ca_bytes = match clara_attestation {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };


        // Convert Python-passed hex strings to [u8;32] for the
        // validator_id-keyed S-ABR overlap selection. Validators
        // tuple acquires a default fee_rate_bps=0 (Python harness
        // doesn't surface fee yet; soak doesn't pay fees).
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let prev_validator_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let blacklist: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;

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
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            // YP §16.14.11 delivery override, now exposed to Python so the
            // soak can drive cross-site delivery. None => unchanged fallback.
            receiver_address,
            allow_undersized,
        };

        // Per the SDK ↔ transport contract (sdk/client/src/outbox.rs): the SDK
        // WRITES THE OUTBOX AND STOPS. It opens no network connection.
        //
        // ⚠ This used to spawn a KIDDO SMTP carrier here, which broke that
        // contract in the SDK's own binding — KIDDO is the MAC CLIENT's shipper
        // and is not protocol. Design ruling, 2026-08-21: "Why sdk has smtp! It is
        // forbidden!" Shipping belongs to whoever owns the wallet directory:
        // FATMAMA collects the outbox locally, the soak ships it for real email.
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
        let result = result.map_err(to_py_err)?;

        let dict = PyDict::new(py);
        dict.set_item("txid", &result.txid)?;
        dict.set_item("new_balance", result.new_balance)?;
        dict.set_item("cheques_written", result.cheques_written)?;
        dict.set_item("registration", &result.registration)?;
        Ok(dict.into())
    }

    /// The cheque id of an outstanding interrupted redeem, or None.
    ///
    /// While this is set, `send()` refuses and `redeem()` accepts ONLY this
    /// cheque — the retry IS the recovery (YP-SDK §4.6a). An app surfaces this
    /// so the user retries the right cheque instead of guessing.
    fn pending_redeem_cheque_id(&self) -> PyResult<Option<String>> {
        Ok(::axiom_sdk::redeem::pending_redeem_cheque_id(self.get_inner()?))
    }

    /// Abandon an outstanding interrupted redeem (§14 — client-initiated, the
    /// SDK never does this on its own).
    ///
    /// ⚠ The guard must not become a terminal state: a wallet is unrecoverable
    /// ONLY if BANNED. Sends have had `discard_pending_round` all along; this
    /// is the redeem twin. The cheque stays redeemable — what is discarded is
    /// the bookkeeping that lets the retry ADOPT a committed round, so offer it
    /// only after the retry has genuinely failed.
    fn discard_pending_redeem(&mut self) -> PyResult<()> {
        ::axiom_sdk::redeem::discard_pending_redeem(self.get_inner()?);
        Ok(())
    }

    /// Resume an interrupted witness round (KI#111): sweep the maildir for
    /// witness responses that arrived after the client gave up, then continue
    /// the remaining hops with the SAME tx — the sigs already collected stay
    /// valid. Mirrors the FFI wrapper; recipient/amount/k come from the
    /// persisted round in {wallet_dir}/pending_round/current.cbor.
    ///
    /// CLIENT-INITIATED by design (CLAUDE.md §14 — the SDK never fires this
    /// autonomously). The caller decides when: the soak calls it at the start
    /// of each op when a pending round file exists, which is the same shape
    /// §17.9.4.3 mandates for pending registrations.
    ///
    /// Errors with WalletStateStale if the wallet moved since the interruption
    /// (the round is discarded — nothing from it was committed locally).
    /// Returns dict with {txid, new_balance, cheques_written, registration}.
    #[pyo3(signature = (maildir_path, from_email, nabla_addresses=vec![], poll_timeout_secs=None))]
    fn resume_send(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
        nabla_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let (prev_validator_ids, blacklist, prev_receipts, declared_balance,
             fc_bytes, nh_bytes, ca_bytes) = {
            let g = self.get_inner_mut()?;
            let prev_validator_ids: Vec<[u8; 32]> = g.extract_last_validator_ids();
            let mut blacklist: Vec<[u8; 32]> = g.poisoned_committers().to_vec();
            for vid in g.reactive_blacklist() {
                if !blacklist.contains(vid) {
                    blacklist.push(*vid);
                }
            }
            let prev_receipts: Vec<Vec<u8>> = g.last_receipt()
                .map(|r| vec![r.to_vec()])
                .unwrap_or_default();
            (prev_validator_ids, blacklist, prev_receipts, g.balance(),
             g.fact_chain().map(|b| b.to_vec()),
             g.nabla_hint().map(|b| b.to_vec()),
             g.clara_attestation().map(|b| b.to_vec()))
        };
        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),          // held by the persisted round
            prev_validator_ids,
            blacklist,
            overlapped_signatures: Vec::new(),
            declared_balance,
            prev_receipts,
            fact_chain: fc_bytes,
            nabla_hint: nh_bytes,
            clara_attestation: ca_bytes,
            reference: String::new(),        // restored from the round
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            receiver_address: None,          // restored from the round
            allow_undersized: false,
        };
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let result = ::axiom_sdk::send::resume_send(
            self.get_inner_mut()?, &nabla, &config,
        ).map_err(to_py_err)?;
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
    #[pyo3(signature = (passcode, maildir_path, from_email, validators, prev_validator_ids=vec![], blacklist=vec![], overlapped_signatures=vec![], declared_balance=0, prev_receipts=vec![], fact_chain=None, nabla_hint=None, clara_attestation=None, k=3, nabla_addresses=vec![], allow_undersized=false, poll_timeout_secs=None))]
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
        k: usize,
        nabla_addresses: Vec<String>,
        allow_undersized: bool,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let fc_bytes = match fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let nh_bytes = match nabla_hint {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };
        let ca_bytes = match clara_attestation {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };


        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let prev_validator_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let blacklist: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;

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
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            receiver_address: None,
            allow_undersized,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let result = ::axiom_sdk::send::send_with_scar_passcode(
            self.get_inner_mut()?, &nabla, &config, passcode,
        );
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
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], amount=10_000_000_000, reference="sdk".to_string(), receiver_address=None))]
    fn fund(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        amount: u64,
        reference: String,
        // The wallet's OWN published delivery address. Genesis is a self-send,
        // so this routes the wallet's genesis cheque to its homebase — which is
        // how funding exercises cross-site delivery. None = unchanged.
        receiver_address: Option<String>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::send::FundConfig {
            // §17.11 genesis airdrop — not a validator stake claim (§5.2.3).
            stake_claim_tier: 0,
            // Airdrop, not a subsidy claim — no certificate to present.
            claimant_vbc: None,
            from_email,
            maildir_path,
            validators,
            amount,
            reference,
            nabla_tcp_addresses,
            receiver_address,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::send::fund_genesis(
            self.get_inner_mut()?, &nabla, &config,
        );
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
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_addresses=vec![], amount=10_000_000_000))]
    fn fund_full(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_addresses: Vec<String>,
        amount: u64,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::send::FundFullConfig {
            from_email,
            maildir_path,
            validators,
            amount,
            nabla_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::send::fund_full(
            self.get_inner_mut()?, &nabla, &config,
        );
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
    ///
    /// ╔═ BOOTSTRAP SUBSIDY — REMOVE WHEN POOLS DRAIN ═══════════════╗
    /// `stake_claim_tier` defaults to 0 (the genesis airdrop). Pass 2 or 3 to
    /// make a validator-join stake claim instead (§5.2.3). Same orchestration —
    /// only the signing bind, the tx discriminant and the amount differ, and
    /// the caller supplies the amount.
    /// ╚═════════════════════════════════════════════════════════════╝
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], amount=10_000_000_000, reference="GENESIS".to_string(), stake_claim_tier=0, claimant_vbc_cbor=None))]
    fn claim_genesis_full(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        amount: u64,
        reference: String,
        stake_claim_tier: u8,
        // §5.2.2b — the claimant's PROVISIONAL certificate, CBOR-encoded as
        // returned by `request_vbc`. REQUIRED on tier 2/3; Core refuses the
        // claim without it (E_VALIDATOR_JOIN_NO_PROVISIONAL_VBC).
        claimant_vbc_cbor: Option<Vec<u8>>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::send::FundConfig {
            // §17.11 genesis airdrop — not a validator stake claim (§5.2.3).
            stake_claim_tier,
            claimant_vbc: match claimant_vbc_cbor {
                None => None,
                Some(bytes) => Some(
                    ciborium::from_reader(bytes.as_slice()).map_err(|e| {
                        to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                            ::axiom_sdk_core::errors::ErrorCode::InternalError,
                            format!("claimant_vbc_cbor did not decode: {e}"),
                        ))
                    })?,
                ),
            },
            from_email,
            maildir_path,
            validators,
            amount,
            reference,
            nabla_tcp_addresses,
            // fund_full is the local flow — no delivery override.
            receiver_address: None,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::send::claim_genesis_full(
            self.get_inner_mut()?, &nabla, &config,
        );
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
    #[pyo3(signature = (cheque_id, maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![], prev_validator_ids=vec![], cheque_signer_ids=vec![], blacklist=vec![], receiver_fact_chain=None, k=3, poll_timeout_secs=None))]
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
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let rfc_bytes = match receiver_fact_chain {
            Some(ref obj) if !obj.is_none() => Some(py_to_cbor_bytes(py, obj)?),
            _ => None,
        };

        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let prev_validator_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let cheque_signer_ids: Vec<[u8; 32]> = ids_from_hex("cheque_signer_ids", &cheque_signer_ids)?;
        let blacklist: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;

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
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            acceptance: ::axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::redeem::redeem(
            self.get_inner_mut()?, cheque_id, &nabla, &config,
        );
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
        // ForkSettlement §4 (R3) — informational settle report (RULE 5B: the
        // harness/app decides whether to wait; the SDK never does).
        let (os, secs) = origin_settlement_py(result.origin_settlement);
        dict.set_item("origin_settlement", os)?;
        dict.set_item("settles_in_secs", secs)?;
        // Fork Settlement W7e — the register ack's provenance ("held" →
        // diagnose() offers the burn; never auto-burned, RULE 5B).
        let (prov, held) = ::axiom_sdk_core::types::provenance_parts(result.provenance.as_ref());
        dict.set_item("provenance", prov)?;
        dict.set_item("held_cheques", held)?;
        Ok(dict.into())
    }

    /// ForkSettlement §4 (plan A3) — READ-ONLY pre-redeem query: the settle
    /// state of a pending cheque's ORIGIN (best of 3 Nabla nodes, R21).
    /// Returns `{"origin_settlement": "settled"|"settling"|"unvouched"|"held"|
    /// "not_queried", "settles_in_secs": int|None}`. Registers nothing.
    fn cheque_origin_settlement(&self, py: Python<'_>, cheque_id: &str) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let o = ::axiom_sdk::redeem::cheque_origin_settlement(self.get_inner()?, &nabla, cheque_id)
            .map_err(to_py_err)?;
        let (os, secs) = origin_settlement_py(o);
        let dict = PyDict::new(py);
        dict.set_item("origin_settlement", os)?;
        dict.set_item("settles_in_secs", secs)?;
        Ok(dict.into())
    }

    /// Ark leg S1 (YPX-010 §11.2): initiate an offline ⟠→⟠ trade — build +
    /// sign the k=0 trade tx, CL1 self-check, ship the WitnessRequest to the
    /// peer's maildir, persist the pending-trade record. Returns
    /// {request_id, amount}.
    #[pyo3(signature = (to, amount, maildir_path, from_email, peer_email, reference="ark trade".to_string()))]
    #[allow(clippy::too_many_arguments)]
    fn ark_trade_initiate(
        &mut self,
        py: Python<'_>,
        to: String,
        amount: u64,
        maildir_path: String,
        from_email: String,
        peer_email: String,
        reference: String,
    ) -> PyResult<PyObject> {
        let config = ::axiom_sdk::ark_trade::ArkTradeConfig {
            from_email, peer_email, maildir_path, reference,
            accept_yellow: true, accept_red: false,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_trade_initiate(
            self.get_inner_mut()?, &to, amount, &config,
        );
        drain_outbox_before_stop(&outbox_dir);
        let result = result.map_err(to_py_err)?;
        let dict = PyDict::new(py);
        dict.set_item("request_id", &result.request_id)?;
        dict.set_item("amount", result.amount)?;
        Ok(dict.into())
    }

    /// Ark leg R2 (§11.6): scan the maildir for incoming S1 trades, run the
    /// receiver-as-witness Core check + the receiver-computed CI, and reply
    /// R2 on accept. RED is never auto-accepted; YELLOW only when
    /// accept_yellow. Returns a list of
    /// {request_id, txid, ci, accepted, rejection}.
    #[pyo3(signature = (maildir_path, from_email, accept_yellow=true, accept_red=false))]
    fn ark_trade_respond(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
        accept_yellow: bool,
        accept_red: bool,
    ) -> PyResult<PyObject> {
        let config = ::axiom_sdk::ark_trade::ArkTradeConfig {
            from_email, peer_email: String::new(), maildir_path,
            reference: String::new(), accept_yellow, accept_red,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_trade_respond(self.get_inner_mut()?, &config);
        drain_outbox_before_stop(&outbox_dir);
        let outcomes = result.map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("request_id", &o.request_id)?;
            dict.set_item("txid", hex::encode(o.txid))?;
            dict.set_item("ci", format!("{:?}", o.ci_status).to_lowercase())?;
            dict.set_item("accepted", o.accepted)?;
            dict.set_item("rejection", o.rejection)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// Ark leg S3 (§11.2.1): scan for R2 witness responses, run the Core
    /// ArkSendFinalize (assembles the k=0 send link), advance the wallet,
    /// ship the k=0 cheque, queue for settlement. Returns a list of
    /// {request_id, txid, new_balance}.
    #[pyo3(signature = (maildir_path, from_email))]
    fn ark_trade_finalize(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
    ) -> PyResult<PyObject> {
        let config = ::axiom_sdk::ark_trade::ArkTradeConfig {
            from_email, peer_email: String::new(), maildir_path,
            reference: String::new(), accept_yellow: true, accept_red: false,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_trade_finalize(self.get_inner_mut()?, &config);
        drain_outbox_before_stop(&outbox_dir);
        let outcomes = result.map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("request_id", &o.request_id)?;
            dict.set_item("txid", hex::encode(o.txid))?;
            dict.set_item("new_balance", o.new_balance)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// Ark leg 4 (§11.4): scan for incoming k=0 cheques and redeem each
    /// LOCALLY (k=0 CL5 profile — no validators, no Nabla; Core assembles
    /// the receiver-witnessed redeem link in-guest). Returns a list of
    /// {txid, amount, new_balance}.
    #[pyo3(signature = (maildir_path,))]
    fn ark_trade_redeem(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
    ) -> PyResult<PyObject> {
        let config = ::axiom_sdk::ark_trade::ArkTradeConfig {
            from_email: String::new(), peer_email: String::new(), maildir_path,
            reference: String::new(), accept_yellow: true, accept_red: false,
        };
        let outcomes = ::axiom_sdk::ark_trade::ark_trade_redeem(self.get_inner_mut()?, &config)
            .map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("txid", hex::encode(o.txid))?;
            dict.set_item("amount", o.amount)?;
            dict.set_item("new_balance", o.new_balance)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// Ark §12 settlement: replay each queued offline trade
    /// (replayed as-is, same txid; settlement derived) through the online witness
    /// pipeline. First settlement wins; a consume-once/fork refusal
    /// surfaces as settled=false. Returns a list of {txid, settled, error}.
    #[pyo3(signature = (maildir_path, from_email, validators, prev_validator_ids=vec![], blacklist=vec![], k=3, nabla_addresses=vec![], poll_timeout_secs=None))]
    #[allow(clippy::too_many_arguments)]
    fn ark_settle(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        prev_validator_ids: Vec<String>,
        blacklist: Vec<String>,
        k: usize,
        nabla_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let prev_validator_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let blacklist: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;
        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids,
            blacklist,
            overlapped_signatures: vec![],
            declared_balance: 0,
            prev_receipts: vec![],
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: String::new(),
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            receiver_address: None,
            allow_undersized: false,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_settle(self.get_inner_mut()?, &nabla, &config);
        let outcomes = result.map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("txid", &o.txid_hex)?;
            dict.set_item("settled", o.settled)?;
            dict.set_item("error", o.error)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// §12.2 RECEIVER-side settlement — the mirror of `ark_settle`. Pulls in
    /// any delivered validator settlement cheques and, for each queued offline
    /// redeem, reverts to the pre-redeem snapshot and re-redeems the cheque
    /// online (fee-free → idempotent) to register the claim (double-redeem
    /// consume-once) and heal the scar. Returns a list of {txid, settled, error}.
    #[allow(clippy::too_many_arguments)]
    fn ark_settle_receive(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        prev_validator_ids: Vec<String>,
        cheque_signer_ids: Vec<String>,
        blacklist: Vec<String>,
        k: usize,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let prev_validator_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let cheque_signer_ids: Vec<[u8; 32]> = ids_from_hex("cheque_signer_ids", &cheque_signer_ids)?;
        let blacklist: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;
        let config = ::axiom_sdk::redeem::RedeemConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids,
            cheque_signer_ids,
            blacklist,
            nabla_tcp_addresses,
            nabla_http_addresses,
            receiver_fact_chain: None,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            acceptance: ::axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_settle_receive(self.get_inner_mut()?, &nabla, &config);
        let outcomes = result.map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("txid", &o.txid_hex)?;
            dict.set_item("settled", o.settled)?;
            dict.set_item("error", o.error)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// §12.2 UNIFIED settlement (structural fix, soak 9): settle the wallet's
    /// WHOLE offline chain — sends AND receives merged in chain order, one pass.
    /// Prevents the out-of-order revert that flags `needs_resync` and blocks
    /// burns. Returns a list of {txid, settled, error}.
    #[allow(clippy::too_many_arguments)]
    fn ark_settle_all(
        &mut self,
        py: Python<'_>,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        prev_validator_ids: Vec<String>,
        cheque_signer_ids: Vec<String>,
        blacklist: Vec<String>,
        k: usize,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators_s: Vec<([u8; 32], String, u32)> = validators.iter()
            .filter_map(|(id_hex, email)| {
                let bytes: [u8; 32] = hex::decode(id_hex).ok()?.try_into().ok()?;
                Some((bytes, email.clone(), 0u32))
            })
            .collect();
        let prev_ids: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
        let signer_ids: Vec<[u8; 32]> = ids_from_hex("cheque_signer_ids", &cheque_signer_ids)?;
        let bl: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;

        let send_config = ::axiom_sdk::send::SendConfig {
            from_email: from_email.clone(),
            maildir_path: maildir_path.clone(),
            validators: validators_s.clone(),
            prev_validator_ids: prev_ids.clone(),
            blacklist: bl.clone(),
            overlapped_signatures: vec![],
            declared_balance: 0,
            prev_receipts: vec![],
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: String::new(),
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses: nabla_tcp_addresses.clone(),
            receiver_address: None,
            allow_undersized: false,
        };
        let redeem_config = ::axiom_sdk::redeem::RedeemConfig {
            from_email,
            maildir_path,
            validators: validators_s,
            prev_validator_ids: prev_ids,
            cheque_signer_ids: signer_ids,
            blacklist: bl,
            nabla_tcp_addresses,
            nabla_http_addresses,
            receiver_fact_chain: None,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            acceptance: ::axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::ark_trade::ark_settle_all(
            self.get_inner_mut()?, &nabla, &send_config, &redeem_config);
        let outcomes = result.map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for o in outcomes {
            let dict = PyDict::new(py);
            dict.set_item("txid", &o.txid_hex)?;
            dict.set_item("settled", o.settled)?;
            dict.set_item("error", o.error)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// §12.9 read-only sweep of BOTH Ark settlement queues. Returns a list of
    /// dicts {id, kind, status} — the standard Nabla registration lifecycle per
    /// queued entry. Registers nothing; touches no k0 link. The caller decides
    /// `ark_settle` (wait) vs `ark_discard` (give up).
    #[pyo3(signature = (nabla_tcp_addresses=vec![]))]
    fn ark_pending_status(
        &self,
        py: Python<'_>,
        nabla_tcp_addresses: Vec<String>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let rows = ::axiom_sdk::ark_trade::ark_pending_status(
            self.get_inner()?, &nabla, &nabla_tcp_addresses,
        ).map_err(to_py_err)?;
        let list = pyo3::types::PyList::empty(py);
        for r in rows {
            let dict = PyDict::new(py);
            dict.set_item("id", &r.id)?;
            dict.set_item("kind", &r.kind)?;
            dict.set_item("status", &r.status)?;
            list.append(dict)?;
        }
        Ok(list.into())
    }

    /// §12.4 / §12.9 LOCAL discard of an un-settled pending Ark credit. Takes a
    /// queue entry id (txid_hex for a send, cheque_id for a redeem), reverts the
    /// wallet to that record's pre snapshot (dropping the optimistic redeem
    /// credit), removes the queue entry, saves. No network, no witnesses.
    /// Returns the amount discarded.
    fn ark_discard(&mut self, id: &str) -> PyResult<u64> {
        ::axiom_sdk::ark_trade::ark_discard(self.get_inner_mut()?, id).map_err(to_py_err)
    }

    /// Automatic wallet recovery — analyzes state, runs appropriate fix.
    ///
    /// Handles: CLARA TX_HEAL (poisoned committers), burn (scarred FACT),
    /// supplemental Nabla registration. Returns dict with
    /// {issues_found, issues_fixed, healthy}.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn heal(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<PyObject> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::heal(
            self.get_inner_mut()?, &nabla, &config,
        );
        let result = result.map_err(to_py_err)?;

        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("issues_found", result.issues_found)?;
            dict.set_item("issues_fixed", result.issues_fixed)?;
            dict.set_item("healthy", result.healthy)?;
            dict.set_item("permanent_conflicts", result.permanent_conflicts.clone())?;
            dict.set_item("awaiting_backfill", result.awaiting_backfill.clone())?; // KI#204
            Ok(dict.into())
        })
    }

    /// YPX-020 HAL — re-anchor a dead-overlap (healthy) wallet whose prior
    /// witnesses are unreachable, so it can resume sending. Explicit,
    /// client-initiated; mirrors `heal()`'s carrier/transport setup.
    /// Returns `True` when the re-anchor was k-witnessed and committed.
    /// KI#216 INITIAL-ANCHOR (`docs/AXIOM_DESIGN_FirstAnchor.md`): create this
    /// wallet's OWN first, key-anchored state before it ever receives. Only for
    /// a wallet with NO history (else `WalletAlreadyAnchored`). User-initiated;
    /// anchor BEFORE sharing the address. Returns True when k-witnessed + registered.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn initial_anchor(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };
        ::axiom_sdk::heal::initial_anchor(self.get_inner_mut()?, &nabla, &config).map_err(to_py_err)
    }

    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn hal_reanchor(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::hal_reanchor(
            self.get_inner_mut()?, &nabla, &config,
        );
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
    ) -> PyResult<bool> {
        let failed_send_tx: ::axiom_core_logic::types::Transaction =
            ciborium::from_reader(failed_send_tx_cbor.as_slice()).map_err(|e|
                to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                    ::axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("recall: bad failed_send_tx CBOR: {}", e))))?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::recall(
            self.get_inner_mut()?, &nabla, &config, &failed_send_tx,
        );
        result.map_err(to_py_err)
    }

    /// ⚠ **VALIDATOR OPERATORS ONLY.** Continue a certificate request that was
    /// interrupted before three issuers had signed.
    ///
    /// **This is the normal completion path, not an error path.** CL8 SPHINCS+
    /// signing measures ~70s inside the DMAP-VM — routinely longer than a hop
    /// window — so a certificate request frequently outlives the call that
    /// started it. A witness reply has no expiry: one that arrives after the
    /// client stopped waiting still counts, and this sweeps it up.
    ///
    /// Returns `(bundle_cbor, txid_hex, provisional)`.
    #[pyo3(signature = (maildir_path, from_email, validators,
                        nabla_tcp_addresses, nabla_http_addresses=vec![],
                        poll_timeout_secs=None, collect_timeout_secs=None))]
    fn resume_vbc_request(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
        collect_timeout_secs: Option<u64>,
    ) -> PyResult<(Vec<u8>, String, bool)> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators
            .into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let mut nabla_addresses = nabla_tcp_addresses.clone();
        nabla_addresses.extend(nabla_http_addresses.iter().cloned());
        let declared_balance = self.get_inner_mut()?.balance();
        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids: Vec::new(),
            blacklist: Vec::new(),
            overlapped_signatures: Vec::new(),
            declared_balance,
            prev_receipts: Vec::new(),
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: "vbc-request".to_string(),
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs:
                ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            receiver_address: None,
            allow_undersized: false,
        };
        let out = ::axiom_sdk::validator_join::resume_vbc_request(
            self.get_inner_mut()?, &nabla, &config, collect_timeout_secs.unwrap_or(300),
        ).map_err(to_py_err)?;
        let mut cbor = Vec::new();
        ciborium::into_writer(&out.bundle, &mut cbor).map_err(|e| {
            to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("resume_vbc_request: bundle encode failed: {e}"),
            ))
        })?;
        Ok((cbor, out.txid, out.provisional))
    }

    /// ⚠ **VALIDATOR OPERATORS ONLY — a general user must never call this.**
    ///
    /// Request a validator certificate (VBC) from exactly three meta-validators
    /// as an ordinary witnessed transaction
    /// (`AXIOM_DESIGN_ValidatorJoin.md` §5.2.2d).
    ///
    /// Exposed to Python so the harness can obtain the PROVISIONAL certificate
    /// that the §5.2.2b subsidy-claim gate now demands. It is NOT a wallet
    /// feature: a general user who calls it spends a real transaction, advances
    /// their sequence, and receives a certificate that confers no service
    /// rights and expires in twelve hours.
    ///
    /// `validators` must hold EXACTLY three entries — the issuer set is signed
    /// INTO the certificate, so the round must reach exactly the three it names.
    ///
    /// Returns `(bundle_cbor, txid_hex, provisional)`.
    #[pyo3(signature = (sphincs_pk_hex, issuer_sphincs_pks_hex, issuer_certs_cbor, node_name,
                        proof_cap, issued_at, expires_at, maildir_path,
                        from_email, validators, nabla_tcp_addresses,
                        nabla_http_addresses=vec![], poll_timeout_secs=None,
                        candidacy=false, candidacy_entries=None, collect_timeout_secs=None))]
    #[allow(clippy::too_many_arguments)]
    fn request_vbc(
        &mut self,
        sphincs_pk_hex: String,
        // The three issuers' SPHINCS+ PUBLIC keys, hex, in signing order.
        // NOT validator_ids — both are 32 bytes, so nothing about their shape
        // distinguishes them, and passing ids yields a certificate that fails
        // late inside CL8 (E_INVALID_VBC).
        issuer_sphincs_pks_hex: Vec<String>,
        // §5.3 — the three issuers' OWN certificates, CBOR-encoded, in the same
        // order. They carry the genesis lineages the rule is checked against
        // and ride in supporting_vbcs; without them the certificate cannot
        // verify at all.
        issuer_certs_cbor: Vec<Vec<u8>>,
        node_name: String,
        proof_cap: String,
        issued_at: u64,
        expires_at: u64,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
        // §5.2.2e part iii — produce the candidate's self-audit Pulse INSIDE
        // the request, seeded with the round's attested tick (True for a
        // PROVISIONAL request; False = no proof, CL8 refuses 1319).
        candidacy: bool,
        candidacy_entries: Option<u32>,
        // §5.2.2f — seconds to wait for the mailed signatures (default 300).
        collect_timeout_secs: Option<u64>,
    ) -> PyResult<(Vec<u8>, String, bool)> {
        let candidacy = if candidacy {
            Some(::axiom_sdk::validator_join::CandidacySelfAudit { entries: candidacy_entries })
        } else {
            None
        };
        let sphincs_pk = hex::decode(&sphincs_pk_hex).map_err(|e| {
            to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("request_vbc: sphincs_pk must be hex: {e}"),
            ))
        })?;
        let issuer_pks: Vec<Vec<u8>> = issuer_sphincs_pks_hex
            .iter()
            .map(|h| {
                hex::decode(h).map_err(|e| {
                    to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                        ::axiom_sdk_core::errors::ErrorCode::InternalError,
                        format!("issuer SPHINCS+ pk must be hex: {e}"),
                    ))
                })
            })
            .collect::<PyResult<Vec<_>>>()?;
        let issuer_certs: Vec<::axiom_core_logic::types::VBC> = issuer_certs_cbor
            .iter()
            .map(|b| ciborium::from_reader(b.as_slice()).map_err(|e| {
                to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                    ::axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("issuer certificate did not decode: {e}"),
                ))
            }))
            .collect::<PyResult<Vec<_>>>()?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators
            .into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let mut nabla_addresses = nabla_tcp_addresses.clone();
        nabla_addresses.extend(nabla_http_addresses.iter().cloned());
        let declared_balance = self.get_inner_mut()?.balance();
        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids: Vec::new(),
            blacklist: Vec::new(),
            overlapped_signatures: Vec::new(),
            declared_balance,
            prev_receipts: Vec::new(),
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: "vbc-request".to_string(),
            // The issuer set IS the witness set — three, exactly.
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs:
                ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses,
            receiver_address: None,
            allow_undersized: false,
        };
        let out = ::axiom_sdk::validator_join::request_vbc(
            self.get_inner_mut()?,
            &nabla,
            &config,
            &sphincs_pk,
            &issuer_pks,
            &issuer_certs,
            candidacy,
            &node_name,
            &proof_cap,
            issued_at,
            expires_at,
            None, // previous_vbc (initial issuance)
            None, // Q2-b renewal_work_receipt (None for a first issuance)
                    collect_timeout_secs.unwrap_or(300),
        )
        .map_err(to_py_err)?;
        let mut cbor = Vec::new();
        ciborium::into_writer(&out.bundle, &mut cbor).map_err(|e| {
            to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("request_vbc: bundle encode failed: {e}"),
            ))
        })?;
        Ok((cbor, out.txid, out.provisional))
    }

    /// Discard the interrupted round on record for this wallet — an EXPLICIT
    /// client action (RULE 5: the SDK never discards on its own). For a round
    /// that can never complete — one saved under a Core the mesh no longer
    /// accepts (handoff §14.11) — or a harness that wants a clean retry; a
    /// discarded round's late replies are ignored. Returns whether a round was
    /// on record. A round is on record ONLY after a hop TIMEOUT; a hard
    /// refusal persists nothing (measured 2026-09-10). Before then harnesses deleted
    /// `pending_round/current.cbor` by hand — the SDK's own `discard_pending_round`
    /// existed but the wheel did not expose it (handoff §14.11).
    fn discard_pending_round(&mut self) -> PyResult<bool> {
        let w = self.get_inner_mut()?;
        let had = ::axiom_sdk::send::load_pending_round(w).is_some();
        ::axiom_sdk::send::discard_pending_round(w);
        Ok(had)
    }

    /// §6b — register a candidate certificate with Nabla from THIS wallet (the
    /// stake wallet the certificate names). `vbc_bundle_cbor` is what
    /// `request_vbc` returned; the same bundle comes back with
    /// `target_vbc.nabla_registration` set, verified under Core's rules.
    /// A refusal raises with Nabla's status and reason verbatim.
    #[pyo3(signature = (vbc_bundle_cbor, nabla_tcp_addresses))]
    fn register_vbc(
        &mut self,
        vbc_bundle_cbor: Vec<u8>,
        nabla_tcp_addresses: Vec<String>,
    ) -> PyResult<Vec<u8>> {
        let mut bundle: ::axiom_core_logic::types::VBCProofBundle =
            ciborium::from_reader(vbc_bundle_cbor.as_slice()).map_err(|e| {
                to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                    ::axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("register_vbc: bundle did not decode: {e}"),
                ))
            })?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let stamped = ::axiom_sdk::validator_join::register_vbc(
            self.get_inner_mut()?, &nabla, &nabla_tcp_addresses, &bundle,
        ).map_err(to_py_err)?;
        bundle.target_vbc = stamped;
        let mut cbor = Vec::new();
        ciborium::into_writer(&bundle, &mut cbor).map_err(|e| {
            to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("register_vbc: bundle encode failed: {e}"),
            ))
        })?;
        Ok(cbor)
    }

    /// §5.2.2e — produce and sign this wallet's candidacy SELF-AUDIT Pulse at
    /// `tick` (use the same clock the certificate dates use); returns the
    /// `PulseProofRequest` CBOR to pass as `request_vbc(candidacy_pulse_cbor=)`.
    /// `entries` None = Core's floor (`PULSE_CANDIDACY_MIN_ENTRIES`). Real
    /// Argon2id work — seconds on a workstation, longer on small silicon.
    #[pyo3(signature = (tick, entries=None))]
    fn self_audit_pulse(&self, tick: u64, entries: Option<u32>) -> PyResult<Vec<u8>> {
        let proof = ::axiom_sdk::validator_join::self_audit_candidacy(self.get_inner()?, tick, entries)
            .map_err(to_py_err)?;
        let mut cbor = Vec::new();
        ciborium::into_writer(&proof, &mut cbor).map_err(|e| {
            to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                format!("self_audit_pulse: encode failed: {e}"),
            ))
        })?;
        Ok(cbor)
    }

    /// §6b — the same registration over a certificate bundle file's bytes
    /// (`config/vbc-bundle.cbor`, ValidatorJoin §6b.12). Returns the bundle with
    /// its target certificate STAMPED, ready to write back in place.
    #[pyo3(signature = (bundle_cbor, nabla_tcp_addresses))]
    fn register_vbc_file(
        &mut self,
        bundle_cbor: Vec<u8>,
        nabla_tcp_addresses: Vec<String>,
    ) -> PyResult<Vec<u8>> {
        let mut bundle = ::axiom_sdk_core::validator_join::vbc_bundle_from_cbor(&bundle_cbor)
            .map_err(to_py_err)?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        bundle.target_vbc = ::axiom_sdk::validator_join::register_vbc(
            self.get_inner_mut()?, &nabla, &nabla_tcp_addresses, &bundle,
        ).map_err(to_py_err)?;
        ::axiom_sdk_core::validator_join::vbc_bundle_to_cbor(&bundle).map_err(to_py_err)
    }

    /// §10.0 FOB fee-claim — the stake wallet collects its validator's swept
    /// fees (BoundedPools §10.0; KI#83 flow — wallet-initiated, validators
    /// never contact validators). Fetches the Nabla FobClaimAttestation,
    /// drives the witnessed no-debit claim self-send, and arms the register
    /// with the attestation (Nabla verify #1 + pool sweep). Completion is the
    /// STANDARD redeem of the claim cheque — this call never auto-redeems.
    /// Returns True when the claim tx was k-witnessed and committed.
    #[pyo3(signature = (validator_id_hex, is_dev, maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn claim_validator_fees(
        &mut self,
        validator_id_hex: String,
        is_dev: bool,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let validator_id: [u8; 32] = hex::decode(&validator_id_hex)
            .ok().and_then(|b| b.try_into().ok())
            .ok_or_else(|| to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
                ::axiom_sdk_core::errors::ErrorCode::InternalError,
                "claim_validator_fees: validator_id must be 64 hex chars".to_string())))?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };
        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::claim_validator_fees(
            self.get_inner_mut()?, &nabla, &config, validator_id, is_dev,
        );
        result.map_err(to_py_err)
    }

    /// YPX-020 HAL — COMPLETE the distress session: a self-send that ENDS the
    /// wallet's hibernation. Core accepts it while hibernating (the binary gate
    /// exempts `HalComplete`), its produced state clears `hibernation_until`, and
    /// the Nabla register clears the cheque-claim lock + gossips the clear
    /// mesh-wide. Call after the re-anchor's k-witness round converges (success),
    /// the completion window lapses (fail), or to retry. Mirrors `hal_reanchor`.
    /// Returns `True` when the completion was k-witnessed and committed.
    /// Contribution emission claim (YP §25.2.4, design §4.2a) — sent by THIS
    /// wallet, which must be the wallet of the certificate's own key (the
    /// validator's stake wallet / the Nabla node's node-key wallet), PAID TO
    /// `operational_wallet_id`. `pool`: 1 = validator, 2 = Nabla node;
    /// `identity_cert_hex`: `emission_identity_bundle(bundle_cbor)` (its stamped vbc-bundle.cbor) for a validator,
    /// `nabla-node --emission-bundle` for a node; `epoch`: the current emission
    /// epoch (Nabla `/status` `emission_epoch`). Returns the witnessed send's
    /// txid hex; the Operational wallet redeems the cheque as for any send.
    #[pyo3(signature = (pool, identity_cert_hex, epoch, operational_wallet_id, maildir_path, from_email, validators, nabla_tcp_addresses=vec![], poll_timeout_secs=None))]
    fn claim_emission(
        &mut self,
        pool: u8,
        identity_cert_hex: String,
        epoch: u64,
        operational_wallet_id: String,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        poll_timeout_secs: Option<u64>,
    ) -> PyResult<String> {
        let identity_cert = hex::decode(&identity_cert_hex).map_err(|_| to_py_err(::axiom_sdk_core::errors::SdkError::fatal(
            ::axiom_sdk_core::errors::ErrorCode::InternalError, "claim_emission: identity_cert must be hex".to_string())))?;
        let nabla = ::axiom_sdk::TcpNablaTransport::new();
        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;
        let declared_balance = self.get_inner()?.balance();
        let config = ::axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators,
            prev_validator_ids: Vec::new(),
            blacklist: Vec::new(),
            overlapped_signatures: Vec::new(),
            declared_balance,
            prev_receipts: Vec::new(),
            fact_chain: None,
            nabla_hint: None,
            clara_attestation: None,
            reference: "emission-claim".to_string(),
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs: ::axiom_sdk::runtime::resolve_poll_timeout_secs(poll_timeout_secs),
            nabla_addresses: nabla_tcp_addresses,
            receiver_address: None,
            allow_undersized: false,
        };
        let r = ::axiom_sdk::heal::claim_emission(
            self.get_inner_mut()?, &nabla, &config, pool, identity_cert, epoch, &operational_wallet_id,
        ).map_err(to_py_err)?;
        Ok(hex::encode(r.txid))
    }

    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn hal_complete(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<bool> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::hal_complete(
            self.get_inner_mut()?, &nabla, &config,
        );
        result.map_err(to_py_err)
    }

    /// Explicit, user-decided scar BURN — DESTROYS the scarred links' value.
    /// Self-tx de-orchestration: `heal()` no longer auto-burns (that was the
    /// treadmill source); the app/user calls this deliberately. Returns the count
    /// of scars burned. See docs/AXIOM_DESIGN_SelfTransactions.md.
    #[pyo3(signature = (maildir_path, from_email, validators, nabla_tcp_addresses=vec![], nabla_http_addresses=vec![]))]
    fn burn_scars(
        &mut self,
        maildir_path: String,
        from_email: String,
        validators: Vec<(String, String)>,
        nabla_tcp_addresses: Vec<String>,
        nabla_http_addresses: Vec<String>,
    ) -> PyResult<usize> {
        let nabla = ::axiom_sdk::TcpNablaTransport::new();

        let validators: Vec<([u8; 32], String, u32)> = validators.into_iter()
            .map(|(id_hex, email)| {
                let bytes = ids_from_hex("validators", core::slice::from_ref(&id_hex))?.remove(0);
                Ok((bytes, email, 0u32))
            })
            .collect::<PyResult<Vec<_>>>()?;

        let config = ::axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators,
            nabla_tcp_addresses,
            nabla_http_addresses,
        };

        let outbox_dir = format!("{}/outbox", self.get_inner_mut()?.dir());
        let result = ::axiom_sdk::heal::burn_scars(
            self.get_inner_mut()?, &nabla, &config,
        );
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
                // KI#242: the SDK answers typed; JSON is made HERE, at the Python
                // boundary (via `to_value`, so the object matches the old map).
                let val = serde_json::to_value(&val)
                    .map_err(|e| PyRuntimeError::new_err(format!("json: {}", e)))?;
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
        let w = self.get_inner()?;
        let claimant_wallet_id = w.address().map_err(to_py_err)?;
        // YPX-022 §2.1.2a (KI#205): the claim is signed by this wallet's key
        // over its own address — the ONE builder in sdk-core does it.
        let claimant = ::axiom_sdk_core::redeem::ChequeClaimant {
            private_key: w.private_key(),
            public_key: w.public_key(),
            wallet_address: &claimant_wallet_id,
        };
        Ok(::axiom_sdk::nabla::register_cheque_claim(
            &nabla, &nabla_addresses, txid_hex, &claimant,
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
        let w = self.get_inner()?;
        let claimant_wallet_id = w.address().map_err(to_py_err)?;
        // YPX-022 §2.1.2a (KI#205): the claim inside verify is signed by this
        // wallet's key over its own address.
        let claimant = ::axiom_sdk_core::redeem::ChequeClaimant {
            private_key: w.private_key(),
            public_key: w.public_key(),
            wallet_address: &claimant_wallet_id,
        };
        let result = ::axiom_sdk::nabla::verify_cheque(
            &nabla, &nabla_addresses, sender_wallet_pk, cheque_txid_hex,
            &claimant, scar_count, None,
        );
        // KI#242: typed `ChequeVerdict`; serialized at the Python boundary.
        let result = serde_json::to_value(&result)
            .map_err(|e| PyRuntimeError::new_err(format!("json: {}", e)))?;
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

/// §5.3 — the TARGET certificate of a bundle file (`config/vbc-bundle.cbor`) as the raw
/// `VBC` CBOR `request_vbc(..., issuer_certs_cbor, ...)` takes: an issuer's certificate is
/// the target of the issuer's own bundle. Decoded and re-encoded through the Core type
/// (ValidatorJoin §6b.12 — no JSON, nothing hand-parsed).
#[pyfunction]
fn vbc_bundle_target(bundle_cbor: &[u8]) -> PyResult<Vec<u8>> {
    let bundle = ::axiom_sdk_core::validator_join::vbc_bundle_from_cbor(bundle_cbor).map_err(to_py_err)?;
    let mut cbor = Vec::new();
    ciborium::into_writer(&bundle.target_vbc, &mut cbor).map_err(|e| {
        pyo3::exceptions::PyValueError::new_err(format!("vbc_bundle_target: encode failed: {e}"))
    })?;
    Ok(cbor)
}

/// YP §25.2.4 — a validator's `identity_cert` for `claim_emission`: its stamped certificate
/// bundle (`config/vbc-bundle.cbor`), issuer certificates inside, as hex.
#[pyfunction]
fn emission_identity_bundle(bundle_cbor: &[u8]) -> PyResult<String> {
    Ok(hex::encode(::axiom_sdk::heal::emission_identity_bundle(bundle_cbor).map_err(to_py_err)?))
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

/// Set this client's per-hop wait, once, for every subsequent witness round
/// (YP-SDK §4.6b). `None` restores the SDK's built-in 60s.
///
/// The correct value depends on the CARRIER, not the protocol: loopback
/// answers in milliseconds, a real mail provider takes tens of seconds on the
/// return leg. Before this existed the value was a per-call argument with an
/// invisible default, and a harness ended up passing it at ONE call site and
/// silently taking the default at fourteen others.
#[pyfunction]
#[pyo3(signature = (secs=None))]
fn set_poll_timeout_secs(secs: Option<u64>) {
    ::axiom_sdk::runtime::set_poll_timeout_secs(secs);
}

/// Declare the carriers THIS PROCESS can deliver over — a per-host
/// capability set, no default (AXIOM_DESIGN_CarrierBoundary.md §4.2;
/// replaced `set_carrier_preference`, KI#154). The soak ships outbox
/// files over SMTP, so it declares ["email"]; a harness that also runs
/// a TOT drainer declares ["email", "tot"]. Until declared, every send
/// raises with a clear message.
#[pyfunction]
fn declare_carriers(carriers: Vec<String>) -> PyResult<()> {
    ::axiom_sdk::runtime::declare_carriers(carriers).map_err(to_py_err)
}

/// The declared set (case-folded). Empty = nothing declared.
#[pyfunction]
fn declared_carriers() -> Vec<String> {
    ::axiom_sdk::runtime::declared_carriers()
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
    let available: Vec<[u8; 32]> = ids_from_hex("available_ids", &available_ids)?;
    let prev: Vec<[u8; 32]> = ids_from_hex("prev_validator_ids", &prev_validator_ids)?;
    let bl: Vec<[u8; 32]> = ids_from_hex("blacklist", &blacklist)?;
    // Python helper exposes the legacy identity-only selector
    // shape (no tier filter, no ZKP preference). Pre-mainnet
    // soak / pmc helpers use this; production code paths go
    // through the Rust SDK callers which pass `proof_caps` +
    // `requires_zkp` from the receiver tier.
    axiom_sdk_core::send::select_validators(
        &available, None, false, k, &prev, &bl,
        &[], // reachability ordering: the harness keeps its own avoid list (soak _apply_validator_avoid)
        &random_seed,
    ).map_err(|sf| PyRuntimeError::new_err(format!(
        "S-ABR overlap shortfall: {} of {} previous witnesses reachable (KI#101)", sf.reachable, sf.required)))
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
    let consumed: &[u8; 32] = consumed_state_id.try_into().map_err(|_| pyo3::exceptions::PyValueError::new_err(
        format!("consumed_state_id must be 32 bytes, got {}", consumed_state_id.len())))?;
    // KI#55: Core's own builder (`compute_signing_message_public`) via the SDK.
    let msg = axiom_sdk_core::send::build_signing_message(
        consumed, wallet_seq, sender_wallet_id, receiver_wallet_id,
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
    // YP §17.3.1.4 v2.19.0 (KI#150): overlap is Core's `sabr_overlap(prev_k)`,
    // not a hand mirror of it.
    let sabr_overlap = axiom_core_logic::wallet_id::sabr_overlap(
        if !prev_validator_ids.is_empty() { prev_validator_ids.len() } else { k } as u8,
    ) as usize;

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
#[pyo3(signature = (wallet, seed_email, from_email, maildir_inbox))]
fn discover_validators_from_vsp(
    wallet: &mut Wallet,
    seed_email: &str,
    from_email: &str,
    maildir_inbox: &str,
) -> PyResult<Vec<(String, String)>> {
    let inner = wallet.get_inner_mut()?;
    let outbox_dir = format!("{}/outbox", inner.dir());
    let wallet_dir = inner.dir().to_string();
    let storage = inner.storage_ref();
    let infos = ::axiom_sdk::discovery::discover_from_validator(
        storage, &wallet_dir, seed_email, from_email, maildir_inbox,
    );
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

/// §5.2.3a — what a validator stake claim PAYS, in atoms, per tier.
///
/// Exposed so a harness cannot type the number itself. It is NOT the stake
/// floor: a claim pays the floor plus a fee allowance, because the witness fee
/// comes out of the amount in transit. The two were the same constant until
/// 2026-09-04, and the gate carried one table used as both — which is exactly
/// how it kept sending 500 to a Core that had begun requiring 505.
#[pyfunction]
fn validator_stake_claim_atoms(tier: u8) -> PyResult<u64> {
    match tier {
        2 => Ok(axiom_core_logic::types::TIER2_CLAIM_ATOMS),
        3 => Ok(axiom_core_logic::types::TIER3_CLAIM_ATOMS),
        _ => Err(pyo3::exceptions::PyValueError::new_err(
            format!("tier {tier} has no subsidy claim — only tiers 2 and 3 draw from a pool"))),
    }
}

/// §7.1 — what a validator claiming through that kind must land at, in atoms. The
/// other half of the pair above. Ruled 2026-09-13: a Community claim must clear the
/// ONE stake floor (`validator_stake_floor_axc`); a Foundation claim is a stimulus
/// and must land at `foundation_stimulus_landed_axc` (above the floor).
#[pyfunction]
fn validator_min_stake_atoms(tier: u8) -> PyResult<u64> {
    match tier {
        2 => Ok(axiom_core_logic::types::FOUNDATION_STIMULUS_LANDED_ATOMS),
        3 => Ok(axiom_core_logic::types::VALIDATOR_STAKE_FLOOR_ATOMS),
        _ => Err(pyo3::exceptions::PyValueError::new_err(
            format!("tier {tier} has no subsidised stake floor"))),
    }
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
    // KI#240: which register twin set this wheel's core/logic carries ("dev"/"real").
    // A harness can assert it equals the network's; scripts/build_profile.py verify
    // greps the marker bytes in the installed .so against the ELF's profile.
    m.add("TUNING_PROFILE", axiom_core_logic::version::TUNING_PROFILE)?;
    m.add("TUNING_PROFILE_MARKER", axiom_core_logic::version::TUNING_PROFILE_MARKER)?;
    m.add_class::<App>()?;
    m.add_class::<Wallet>()?;
    // SDK runtime — mandatory process-start initialisation.
    // Soak harness / Python tooling MUST call setup() in __main__
    // (and again in each forked subprocess; OnceLock is per-process).
    m.add_function(wrap_pyfunction!(setup, m)?)?;
    m.add_function(wrap_pyfunction!(vbc_bundle_target, m)?)?;
    m.add_function(wrap_pyfunction!(emission_identity_bundle, m)?)?;
    m.add_function(wrap_pyfunction!(verify_send_proof, m)?)?;
    m.add_function(wrap_pyfunction!(verify_send_proof_core, m)?)?;
    m.add_function(wrap_pyfunction!(is_initialized, m)?)?;
    m.add_function(wrap_pyfunction!(warm_jit, m)?)?;
    m.add_function(wrap_pyfunction!(is_jit_warm, m)?)?;
    m.add_function(wrap_pyfunction!(declare_carriers, m)?)?;
    m.add_function(wrap_pyfunction!(declared_carriers, m)?)?;
    // Crypto primitives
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
    m.add_function(wrap_pyfunction!(set_poll_timeout_secs, m)?)?;
    m.add_function(wrap_pyfunction!(validator_stake_claim_atoms, m)?)?;
    m.add_function(wrap_pyfunction!(validator_min_stake_atoms, m)?)?;
    // Constants
    m.add("SDK_VERSION", axiom_sdk_core::constants::SDK_VERSION)?;
    m.add("ATOMS_PER_AXC", axiom_sdk_core::constants::ATOMS_PER_AXC)?;
    m.add("DUST_THRESHOLD", axiom_sdk_core::constants::DUST_THRESHOLD)?;
    m.add("DUST_LIMIT", axiom_sdk_core::constants::DUST_THRESHOLD)?;
    Ok(())
}
