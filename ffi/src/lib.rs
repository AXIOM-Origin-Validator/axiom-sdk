//! AXIOM SDK Swift FFI surface.
//!
//! Wraps `axiom-sdk-core` types in concretely-instantiated, FFI-safe
//! shapes that uniffi can bind to Swift. Generic parameters
//! (`Wallet<S, P>`) are pinned to (`FsStorage`, `DesktopPlatform`)
//! since the macOS app always runs on the desktop platform.
//!
//! Per the integration rule: the macOS app talks to validators and
//! Nabla ONLY through this FFI. No direct Swift-side network.
//! Anything the UI needs from the network that this FFI doesn't
//! expose is a documented SDK gap, not a Swift `URLSession`
//! workaround.
//!
//! Build: `cargo build -p axiom-sdk-ffi --release`
//! Generate Swift bindings:
//! `cargo run -p axiom-sdk-ffi --bin uniffi-bindgen -- generate \`
//!   `--library target/release/libaxiom_sdk_ffi.dylib --language swift \`
//!   `--out-dir apps/macos/AxiomWallet/Generated/`

use std::sync::Mutex;

use axiom_sdk::{DesktopPlatform, FsStorage};
use axiom_sdk_core::wallet::Wallet as CoreWallet;
use axiom_sdk_core::wallet_pairs::{
    WalletMode as CoreWalletMode, WalletPair as CoreWalletPair,
    WalletPairs as CoreWalletPairs,
};

uniffi::setup_scaffolding!();

// ── Errors ─────────────────────────────────────────────────────────

/// Error type surfaced to Swift. We collapse the Rust `SdkError`'s
/// rich code+message+recovery into a single string-keyed enum that
/// Swift `try` / `catch` can pattern-match. Granular dispatch
/// (e.g., "is this retryable") is left to follow-up commits as
/// the UI needs it.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("WalletNotFound: {message}")]
    WalletNotFound { message: String },
    #[error("WalletAlreadyExists: {message}")]
    WalletAlreadyExists { message: String },
    #[error("WalletLocked: {message}")]
    WalletLocked { message: String },
    #[error("WalletVersionMismatch: {message}")]
    WalletVersionMismatch { message: String },
    #[error("InvalidRecipient: {message}")]
    InvalidRecipient { message: String },
    #[error("StorageError: {message}")]
    StorageError { message: String },
    /// Catch-all for SDK errors not yet broken out into specific
    /// FFI variants. Swift sees:
    /// - `code` — the `ErrorCode` variant name (debug-str), e.g.
    ///   `"AirdropPoolExhausted"`.
    /// - `message` — the SdkError's human-readable text.
    /// - `recovery` — the canonical recovery action as a string:
    ///   `"Retry"` / `"RetryAfter:<secs>"` / `"Heal"` /
    ///   `"CheckInbox"` / `"CompleteRegistration"` / `"Fatal"`. Maps
    ///   `ErrorCode::canonical_recovery()` (sdk-core/src/errors.rs).
    ///   UI routing keys off this — never re-derive the disposition
    ///   from `code` on the UI side; that's the bug pattern the
    ///   taxonomy work closes.
    /// - `is_wallet_terminal` — true iff the wallet identity itself
    ///   is dead (currently: `AirdropPoolExhausted`). When the
    ///   recovery is `"Fatal"`, UI consults this to discriminate the
    ///   "create new keypair" affordance from the "internal bug,
    ///   please report" affordance — both are Fatal, but the
    ///   user-facing action differs.
    #[error("Other: {code} — {message}")]
    Other {
        code: String,
        message: String,
        recovery: String,
        is_wallet_terminal: bool,
    },
}

/// Serialise a `Recovery` to a wire-stable string the Swift side
/// matches on. The format is `<VariantName>` for unit variants and
/// `RetryAfter:<secs>` for the parameterised one. Keeps the FFI
/// surface a flat string instead of pushing the whole `Recovery`
/// enum across the UniFFI boundary (associated-value enums roundtrip
/// fine, but stringly-typed dispatch is cheaper to evolve when new
/// recovery actions appear).
fn recovery_to_str(r: &axiom_sdk_core::errors::Recovery) -> String {
    use axiom_sdk_core::errors::Recovery;
    match r {
        Recovery::Retry => "Retry".to_string(),
        Recovery::RetryAfter(secs) => format!("RetryAfter:{}", secs),
        Recovery::Heal => "Heal".to_string(),
        Recovery::CheckInbox => "CheckInbox".to_string(),
        Recovery::CompleteRegistration => "CompleteRegistration".to_string(),
        Recovery::Fatal => "Fatal".to_string(),
    }
}

impl From<axiom_sdk_core::errors::SdkError> for FfiError {
    fn from(e: axiom_sdk_core::errors::SdkError) -> Self {
        use axiom_sdk_core::errors::ErrorCode;
        let message = e.message.clone();
        // Use the SdkError's actual recovery (may be a per-call-site
        // override of the canonical disposition — e.g.
        // `retry_after` with a specific reset_tick), not just the
        // canonical. UI gets the value the call site intended.
        let recovery = recovery_to_str(&e.recovery);
        let is_wallet_terminal = e.code.is_wallet_terminal();
        match e.code {
            ErrorCode::WalletNotFound => FfiError::WalletNotFound { message },
            ErrorCode::WalletAlreadyExists => FfiError::WalletAlreadyExists { message },
            ErrorCode::WalletLocked => FfiError::WalletLocked { message },
            ErrorCode::WalletVersionMismatch => {
                FfiError::WalletVersionMismatch { message }
            }
            ErrorCode::InvalidRecipient => FfiError::InvalidRecipient { message },
            ErrorCode::StorageError => FfiError::StorageError { message },
            other => FfiError::Other {
                code: format!("{:?}", other),
                message,
                recovery,
                is_wallet_terminal,
            },
        }
    }
}

type FfiResult<T> = Result<T, FfiError>;

// ── App-layer at-rest cipher seam (crypto stays in the app) ─────────
//
// The SDK is PROTOCOL security only; protecting the wallet keystore at rest is
// the application's job (docs/AXIOM_YellowPaper_SDK.md §4.2). `WalletCipher` is
// a foreign-implemented (Swift) callback applied ONLY to the keystore blob
// (`*/wallet.axiom`) — every other path (maildir, outbox, cheques, send_proofs)
// stays plaintext. The SDK ships ZERO at-rest crypto: it just calls seal()/open()
// at the storage boundary, keeping ownership of the filesystem IO + atomic
// writes. This is the native sibling of the wasm webclient's JsStorage + vault.js
// seam, narrowed to a cipher. Nothing app-specific leaks into the SDK — any
// uniffi consumer (macOS/iOS Swift, Android Kotlin) can supply a cipher.
use axiom_sdk_core::traits::Storage as CoreStorage;
use axiom_sdk_core::{ErrorCode, SdkError, SdkResult};

/// At-rest cipher for the wallet keystore, implemented by the host app.
#[uniffi::export(with_foreign)]
pub trait WalletCipher: Send + Sync {
    /// Seal plaintext keystore bytes → the app's at-rest ciphertext.
    fn seal(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    /// Un-seal at-rest ciphertext → plaintext keystore bytes. A wrong key / bad
    /// blob MUST error — that error becomes the at-rest unlock gate. (Named
    /// `unseal`, not `open`, because `open` is a Swift keyword that uniffi
    /// mis-escapes into the generated C header.)
    fn unseal(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, FfiError>;
}

fn is_keystore(path: &str) -> bool {
    path.ends_with("/wallet.axiom")
}

fn cipher_err(e: FfiError) -> SdkError {
    SdkError::fatal(ErrorCode::StorageError, format!("at-rest cipher failed: {e}"))
}

/// The single `Storage` type the FFI pins the wallet to: either plaintext FS
/// (pairs.json metadata, tests) or the app-ciphered keystore. Keeping it one
/// concrete type lets every `AxiomWallet` method stay storage-agnostic while
/// `open` vs `open_encrypted` pick the backend. Only the keystore file is
/// ciphered; all other IO passes straight through to `FsStorage`.
#[derive(Clone)]
enum AppStorage {
    Plain(FsStorage),
    Ciphered {
        inner: FsStorage,
        cipher: std::sync::Arc<dyn WalletCipher>,
    },
}

impl AppStorage {
    fn plain() -> Self {
        AppStorage::Plain(FsStorage::new())
    }
    fn ciphered(cipher: std::sync::Arc<dyn WalletCipher>) -> Self {
        AppStorage::Ciphered { inner: FsStorage::new(), cipher }
    }
    fn fs(&self) -> &FsStorage {
        match self {
            AppStorage::Plain(s) => s,
            AppStorage::Ciphered { inner, .. } => inner,
        }
    }
}

impl CoreStorage for AppStorage {
    fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
        match self {
            AppStorage::Plain(s) => s.read(path),
            AppStorage::Ciphered { inner, cipher } => {
                let raw = inner.read(path)?;
                if !is_keystore(path) {
                    return Ok(raw);
                }
                match raw {
                    None => Ok(None),
                    Some(ct) => cipher.unseal(ct).map(Some).map_err(cipher_err),
                }
            }
        }
    }
    fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
        match self {
            AppStorage::Plain(s) => s.write_atomic(path, data),
            AppStorage::Ciphered { inner, cipher } => {
                if !is_keystore(path) {
                    return inner.write_atomic(path, data);
                }
                let ct = cipher.seal(data.to_vec()).map_err(cipher_err)?;
                inner.write_atomic(path, &ct)
            }
        }
    }
    fn list_dir(&self, path: &str) -> SdkResult<Vec<String>> {
        self.fs().list_dir(path)
    }
    fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
        self.fs().rename(from, to)
    }
    fn mkdir_p(&self, path: &str) -> SdkResult<()> {
        self.fs().mkdir_p(path)
    }
    fn remove(&self, path: &str) -> SdkResult<()> {
        self.fs().remove(path)
    }
}

// ── Wallet handle ──────────────────────────────────────────────────

/// Opaque wallet handle exposed to Swift.
///
/// Wraps `CoreWallet<FsStorage, DesktopPlatform>` in a `Mutex` so
/// Swift can hold the handle across multiple method calls without
/// `&mut` ergonomics on the FFI boundary. uniffi generates a
/// reference-counted `Arc` wrapper on the Swift side, so the handle
/// is freed when the last Swift reference drops.
#[derive(uniffi::Object)]
pub struct AxiomWallet {
    inner: Mutex<CoreWallet<AppStorage, DesktopPlatform>>,
    /// Send-progress observers. Cloned from the wallet at construction
    /// so they can be read from the UI thread without taking `inner`'s
    /// Mutex — important because that Mutex is held by the in-flight
    /// `send()` call for the entire broadcast.
    progress_responded: std::sync::Arc<std::sync::atomic::AtomicU32>,
    progress_expected_k: std::sync::Arc<std::sync::atomic::AtomicU32>,
    progress_started_at: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// User send-cancel flag. Cloned from the wallet so a cancel can
    /// be raised without taking `inner`'s Mutex (held for the whole
    /// `send()`). The witness loop checks it between non-final hops.
    cancel_requested: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Display-value cache. The scalar read methods (`balance`,
    /// `fact_scar_count`, …) `try_lock` the wallet: on success they
    /// refresh these and return live; on failure — `inner` is held by
    /// an in-flight `send()` — they return the cached copy so the UI
    /// never blocks for the length of a witness round. Values are
    /// stale-but-correct during a send (wallet state does not change
    /// until the send finalizes). Seeded at construction.
    cache_balance: std::sync::atomic::AtomicU64,
    cache_wallet_seq: std::sync::atomic::AtomicU64,
    cache_fact_link_count: std::sync::atomic::AtomicU32,
    cache_fact_scar_count: std::sync::atomic::AtomicU32,
    cache_garbage_count: std::sync::atomic::AtomicU32,
    cache_pending_cheque_count: std::sync::atomic::AtomicU32,
    /// YPX-020 hibernation deadline (unix seconds; `0` = not
    /// hibernating). Same try_lock + cache rationale as the scalars
    /// above — the Mac UI polls `hibernation_until()` on a UI timer to
    /// drive the HIBERNATING badge/countdown, and that poll must not
    /// block for the length of an in-flight `send()`/`hal_reanchor()`.
    cache_hibernation_until: std::sync::atomic::AtomicU64,
    /// True if the wallet has at least one `PendingRegistration` with
    /// `is_genesis_claim: true`. The Mac UI uses this to keep the
    /// Claim CTA visible after a recoverable cap rejection (YP
    /// §17.11.7) so the user can resume the claim once the cycle
    /// resets — `wallet_seq` is already 1 at that point, so the
    /// `seq == 0 && balance == 0` gate would otherwise hide the
    /// button. Seeded at construction; refreshed on every try_lock.
    cache_has_pending_genesis_registration: std::sync::atomic::AtomicBool,
    /// Vec-typed display caches (KnownIssue #15). Same intent as the
    /// scalar caches above — on `try_lock` failure (an in-flight
    /// `send()` holds `inner`) return the previous stale-but-correct
    /// snapshot rather than blocking the UI thread. Each cache holds
    /// the most-recent successful fetch.
    cache_history: Mutex<Vec<TxHistoryRow>>,
    cache_last_witness_ids: Mutex<Vec<String>>,
    cache_scarred_links: Mutex<Vec<ScarLinkRow>>,
    /// Pending-bundle list cache (KI#15 v2, 2026-05-26). Same
    /// try_lock + cache pattern — `list_pending_cheque_bundles`
    /// was missed in the v1 fix and produced the same beachball
    /// when the Mac wallet's Receive route polled it during an
    /// in-flight `send()`.
    cache_pending_bundles: Mutex<Vec<ChequeBundleRow>>,
    /// Recall bookkeeping rows cache (KI#15 pattern) — the hibernation
    /// banner + Sent-payments surface poll `recall_records()` and must not
    /// block on an in-flight witness round.
    cache_recall_records: Mutex<Vec<RecallRecordRow>>,
    /// All-tier addresses cache (KI#15 v2). The 7 tier addresses
    /// derive deterministically from the wallet's keypair and
    /// never change after construction — so this cache is
    /// effectively immutable. Seeded once; reads never block on
    /// a send.
    cache_all_addresses: Mutex<Vec<TierAddress>>,
    /// Immutable identity strings — fixed at wallet creation, so they
    /// are cached once and returned lock-free (never blocks a send).
    cached_name: String,
    cached_email: String,
    cached_address: String,
}

/// The OODS reading the network stamped onto a receipt during a tx (YPX-021
/// §8.2): `oods_size` the estimate the witnessing Nabla held, `tick` when, and
/// `healthy` whether it was in range of that node's NBC baseline. Read from the
/// wallet's own receipt — never a live query.
#[derive(uniffi::Record)]
pub struct OodsFlagInfo {
    pub tick: u64,
    pub oods_size: u32,
    pub healthy: bool,
}

/// YPX-022 (repurpose) — one Nabla node's answer to a txid enquiry
/// (`query-txid`), the same read-only enquiry the redeem and recall paths
/// run. Drives the sender's Sent-payments surface (is this send still
/// unclaimed? recallable?) and the receiver's held-cheque retract notices.
#[derive(Clone, uniffi::Record)]
pub struct TxidStatusRow {
    /// Signed status: `"REDEEMED"` or `"NOT_REDEEMED"`.
    pub status: String,
    /// UNSIGNED informational reason (`query-txid`'s `claim_status`): `""`,
    /// `"CLAIMED"` / `"UNCLAIMED"` (§4.6 cheque-claim state),
    /// `"RETRACT_PENDING"` (an OPEN recall reservation — the cheque is still
    /// live and redeemable; a redeem that finalizes now WINS), or
    /// `"RETRACTED"` (the recall committed — the cheque is permanently dead).
    pub claim_status: String,
    /// Nabla virtual tick when the attestation was signed. Tick values are
    /// unix-second stamps (TARDIS), so `nabla_tick - send_timestamp` is the
    /// send's age in seconds — what the recall window gates on.
    pub nabla_tick: u64,
    /// The tick Nabla stamped when it registered this txid's COMPLETION — the
    /// EXACT baseline the recall window is measured from
    /// (age = current_tick - completion_tick, nabla/src/smt.rs). 0 when the txid
    /// isn't completion-registered (or the node didn't return it). The UI gates
    /// the recall countdown on completion_tick + RECALL_INIT_WINDOW_LOW when
    /// non-zero, instead of the looser local-send-time estimate.
    pub completion_tick: u64,
}

/// YPX-022 §2.1 — the recall initiation window, in seconds of send age.
/// DISPLAY-ONLY (the "recallable in …" countdown + button gating): Nabla
/// re-checks the window under lock and stays the authority, and
/// `register_recall` answers a mistimed attempt with a legible
/// TOO_EARLY / TOO_LATE either way.
#[derive(Clone, uniffi::Record)]
pub struct RecallWindow {
    pub low_secs: u64,
    pub high_secs: u64,
}

/// YPX-022 — one recall bookkeeping row (`WalletState.recall_records`):
/// a recall this wallet initiated, and whether its completion redeem
/// (the recall cheque's self-redeem) has landed.
#[derive(Clone, uniffi::Record)]
pub struct RecallRecordRow {
    pub recalled_txid_hex: String,
    /// The retracted payment's amount (atoms) — the recall cheque's face value.
    pub amount: u64,
    /// Nabla tick (unix-second stamp) when the recall reservation was opened.
    pub recall_tick: u64,
    /// True once the completion redeem filled `recall_cheque_id` — false
    /// while the recall is still converging (wallet hibernating).
    pub completed: bool,
}

/// An interrupted send round that can be RESUMED (late-response salvage,
/// 2026-07-07): witnessing has no protocol expiry, so a per-hop timeout
/// only means the client stopped waiting — the signed tx + collected sigs
/// stay valid until the wallet's state moves, and responses that arrive
/// after the timeout still count. Latest-wins: a NEW send abandons this.
#[derive(Clone, uniffi::Record)]
pub struct ResumableSendRow {
    pub to: String,
    pub amount: u64,
    /// Witness sigs already collected before the interruption.
    pub sigs_have: u32,
    /// The round's quorum (k from the recipient's tier).
    pub sigs_needed: u32,
    /// Unix seconds when the round was interrupted.
    pub created_at_secs: u64,
}

/// YPX-022 §2.1 — the recall initiation window, read DIRECTLY from the
/// protocol_core.toml `[timing]` register via core-logic (2026-07-07
/// consolidation — no hand mirror, no dev-mode inference; the constant
/// itself is cfg-selected at build). The register values are tick COUNTS, so
/// they are PROJECTED to seconds via `.to_secs()` before display — the fields
/// are `_secs` and the "recallable in …" countdown measures send age in seconds.
/// (Pre-fix these shipped the raw tick counts, making the countdown
/// `TICK_INTERVAL_SECS`× too short.) Display-only (see [`RecallWindow`]); Nabla
/// re-checks under lock and stays the authority.
/// KI#240 — the core/logic tuning profile this library was compiled with, as the
/// greppable marker (`version::TUNING_PROFILE_MARKER`). ⚠ Never spell the
/// marker literally in a doc comment here: binding generators embed docs in the
/// artifact, and a literal would plant a marker the code did not compile. Exporting it is
/// what puts the marker's BYTES into the shipped `.a` / `.dylib` (an unused
/// `&str` const emits nothing), so `scripts/build_profile.py verify` can measure
/// the macOS wallet's SDK against the ELF. Read-only, not protocol surface.
#[uniffi::export]
pub fn sdk_tuning_profile() -> String {
    axiom_core_logic::version::TUNING_PROFILE_MARKER.to_string()
}

#[uniffi::export]
pub fn recall_window() -> RecallWindow {
    RecallWindow {
        low_secs: axiom_core_logic::types::RECALL_INIT_WINDOW_LOW.to_secs(),
        high_secs: axiom_core_logic::types::RECALL_INIT_WINDOW_HIGH.to_secs(),
    }
}

/// One validator a seed told us about (YPX-008 VSP `known_validators`).
#[derive(Clone, uniffi::Record)]
pub struct DiscoveredValidatorRow {
    pub name: String,
    /// Its `email:` carrier address — what the seed reported.
    pub email: String,
}

#[uniffi::export]
impl AxiomWallet {
    /// Open an existing wallet by directory path.
    ///
    /// `dir` is the wallet directory (e.g.
    /// `~/Library/Application Support/Axiom/wallets/personal-normal`).
    /// Acquires the on-disk flock — fails with `WalletLocked` if
    /// another process holds it.
    #[uniffi::constructor]
    pub fn open(dir: String) -> FfiResult<std::sync::Arc<Self>> {
        let inner = CoreWallet::open(&dir, AppStorage::plain(), DesktopPlatform::new())?;
        Ok(std::sync::Arc::new(wrap_axiom_wallet(inner)))
    }

    /// Open an existing wallet whose keystore (`wallet.axiom`) is encrypted at
    /// rest by the app. `cipher` (Swift) decrypts the keystore on read; a wrong
    /// key surfaces as `StorageError` here — decryption IS the at-rest gate.
    /// All non-keystore files (maildir, cheques, …) are untouched plaintext.
    #[uniffi::constructor]
    pub fn open_encrypted(
        dir: String,
        cipher: std::sync::Arc<dyn WalletCipher>,
    ) -> FfiResult<std::sync::Arc<Self>> {
        let inner = CoreWallet::open(&dir, AppStorage::ciphered(cipher), DesktopPlatform::new())?;
        Ok(std::sync::Arc::new(wrap_axiom_wallet(inner)))
    }

    /// Static constructor: import a wallet from a `wallet.axiom`
    /// backup file. Copies the source to
    /// `<parent_dir>/<wallet_name>/wallet.axiom` and opens the result.
    ///
    /// `wallet_name` is the directory name on disk (typically
    /// `<pair_name>-<mode>`). The imported wallet's auth_hash is
    /// whatever was set on the source device — the user must know
    /// that password to sign sends.
    ///
    /// Errors:
    /// - `WalletAlreadyExists` — target already has a wallet.axiom.
    /// - `StorageError` — source file missing or unreadable.
    /// - `WalletVersionMismatch` — source is a v1 wallet (legacy
    ///   schema, no longer loadable).
    #[uniffi::constructor]
    pub fn from_file(
        source_path: String,
        parent_dir: String,
        wallet_name: String,
    ) -> FfiResult<std::sync::Arc<Self>> {
        let inner = CoreWallet::import_from_file(
            &source_path,
            &parent_dir,
            &wallet_name,
            AppStorage::plain(),
            DesktopPlatform::new(),
        )?;
        Ok(std::sync::Arc::new(wrap_axiom_wallet(inner)))
    }

    /// Restore a wallet from a `source_path` holding **plaintext canonical
    /// `wallet.axiom` bytes** (the cross-platform AXWL backup), sealing it at
    /// rest under `cipher` on the way in. The caller (Swift) is responsible for
    /// decrypting any portable/password-protected backup to plaintext AXWL
    /// first, and for ensuring `source_path` does NOT itself end in
    /// `/wallet.axiom` (else the source read would be treated as ciphered).
    #[uniffi::constructor]
    pub fn from_file_encrypted(
        source_path: String,
        parent_dir: String,
        wallet_name: String,
        cipher: std::sync::Arc<dyn WalletCipher>,
    ) -> FfiResult<std::sync::Arc<Self>> {
        let inner = CoreWallet::import_from_file(
            &source_path,
            &parent_dir,
            &wallet_name,
            AppStorage::ciphered(cipher),
            DesktopPlatform::new(),
        )?;
        Ok(std::sync::Arc::new(wrap_axiom_wallet(inner)))
    }

    /// Verify a wallet_key (the per-wallet sign-time password)
    /// against the stored auth_hash. Constant-time compare.
    /// Used by the login + pre-sign confirmation flows.
    pub fn verify_wallet_key(&self, wallet_key: String) -> bool {
        self.inner.lock().unwrap().verify_wallet_key(&wallet_key)
    }

    /// Recovery — verify the supplied 32-byte wallet_secret matches
    /// the stored one. Hex-encoded input. Used by the "Forgot app
    /// password?" flow to gate wallet_key rotation.
    pub fn verify_wallet_secret_hex(&self, wallet_secret_hex: String) -> bool {
        let bytes = match hex_decode(&wallet_secret_hex) {
            Some(b) => b,
            None => return false,
        };
        self.inner.lock().unwrap().verify_wallet_secret(&bytes)
    }

    /// Recovery — rotate this wallet's wallet_key after proving
    /// ownership via wallet_secret. Recomputes auth_hash from
    /// `new_wallet_key` and persists. Returns
    /// `ErrorCode::WalletSecretMismatch` on bad backup; nothing is
    /// written in that case. Pair members each have their own
    /// wallet_secret, so the caller drives this once per member.
    pub fn reset_wallet_key_with_secret(
        &self,
        wallet_secret_hex: String,
        new_wallet_key: String,
    ) -> FfiResult<()> {
        let bytes = hex_decode(&wallet_secret_hex).ok_or_else(|| FfiError::Other {
            code: "InvalidInput".to_string(),
            message: "wallet_secret hex must be 64 chars (32 bytes)".to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        })?;
        Ok(self
            .inner
            .lock()
            .unwrap()
            .reset_wallet_key_with_secret(&bytes, &new_wallet_key)?)
    }

    /// Routine password change — for logged-in users who remember
    /// their current wallet_key. Verifies `old_wallet_key` against
    /// the stored auth_hash, then rewrites auth_hash from
    /// `new_wallet_key`. Same outcome as
    /// `reset_wallet_key_with_secret` but with the easier proof of
    /// authorisation. Returns `WalletKeyMismatch` if the current
    /// password is wrong; no state mutation in that case.
    pub fn change_wallet_key(
        &self,
        old_wallet_key: String,
        new_wallet_key: String,
    ) -> FfiResult<()> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .change_wallet_key(&old_wallet_key, &new_wallet_key)?)
    }

    /// Return the wallet's current name (the directory basename).
    /// Immutable after creation — served from the construction-time
    /// cache, so it never blocks behind an in-flight `send()`.
    pub fn name(&self) -> String {
        self.cached_name.clone()
    }

    /// Return the wallet's email (principal identity). Immutable —
    /// cached, lock-free.
    pub fn email(&self) -> String {
        self.cached_email.clone()
    }

    /// Return the wallet's Standard-tier address. Derived from the
    /// (immutable) keypair — cached, lock-free.
    pub fn address(&self) -> FfiResult<String> {
        Ok(self.cached_address.clone())
    }

    /// Return the current balance in atoms (raw integer; UI applies
    /// `digit_version` formatting separately).
    /// Wallet sequence number — number of TXs this wallet has signed.
    /// `0` for a freshly-created wallet that hasn't transacted yet
    /// (eligible for genesis claim per YP §17.11). `>= 1` after any
    /// send / redeem / heal / fund_genesis succeeds. Used by the UI
    /// to decide whether to surface the "Claim genesis" CTA — once
    /// wallet_seq advances past 1, the genesis claim is no longer
    /// available (Core's CL5 rejects it).
    pub fn wallet_seq(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.wallet_seq();
                self.cache_wallet_seq.store(v, Relaxed);
                v
            }
            // `inner` is held by an in-flight send() — return the
            // cached value rather than blocking the caller's thread.
            Err(_) => self.cache_wallet_seq.load(Relaxed),
        }
    }

    pub fn balance(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.balance();
                self.cache_balance.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_balance.load(Relaxed),
        }
    }

    /// §5.2.2c — the wall-clock lock deadline (unix seconds), `0` when unlocked.
    ///
    /// The SECOND deadline a claimed stake wallet carries; `hibernation_until()`
    /// above is the first, and the wallet may send once BOTH have passed. Release
    /// needs no notification and no protocol event — the UI reads both and shows
    /// when each expires; the holder simply attempts a transaction (the owner,
    /// 2026-09-05). Enforced at Lambda (which holds a real clock) and, for the
    /// tick half, at Core against the attested tick — this getter is display
    /// only and must never be treated as the control.
    pub fn wall_clock_lock(&self) -> u64 {
        match self.inner.try_lock() {
            Ok(g) => g.wall_clock_lock(),
            Err(_) => 0,
        }
    }

    /// ValidatorJoin §6b.13 — the STAKE FLOOR on the wallet's current state
    /// (unix-second tick value; 0 = none). While live, a debit may not take
    /// the wallet below 500 AXC — only the surplus moves. Display only; the
    /// control is Core's (`E_STAKE_FLOOR`).
    pub fn stake_floor_until(&self) -> u64 {
        match self.inner.try_lock() {
            Ok(g) => g.stake_floor_until(),
            Err(_) => 0,
        }
    }

    /// YPX-020 HAL — the wallet's hibernation deadline as a unix-second
    /// timestamp, or `0` when the wallet is not hibernating.
    ///
    /// After a `hal_reanchor()` the wallet is frozen for the convergence
    /// window (Core sets `hibernation_until = epoch + HIBERNATION_WINDOW
    /// * TICK_INTERVAL_SECS` on the produced state; dev ≈ 50 s, prod ≈
    /// 25 h — see `docs/AXIOM_YPX-020_HAL.md` §7). The UI computes the
    /// remaining seconds locally — `max(0, hibernation_until - now)` in
    /// unix seconds — to drive the HIBERNATING badge/countdown and to
    /// disable Send/Redeem while it is in the future (an in-window spend
    /// would reject `E_WALLET_HIBERNATING` anyway). The deadline clears
    /// itself once the window elapses; no heal is needed.
    ///
    /// This is a Core-attested value the wallet replays into its state
    /// on every tx — it is NOT a client-side clock the wallet can fake;
    /// the gate is enforced by Core/Lambda (send) and Nabla (cheque
    /// claim) against the authoritative TARDIS tick.
    pub fn hibernation_until(&self) -> u64 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.hibernation_until();
                self.cache_hibernation_until.store(v, Relaxed);
                v
            }
            // `inner` is held by an in-flight send()/hal_reanchor() —
            // return the cached value rather than blocking the UI timer.
            Err(_) => self.cache_hibernation_until.load(Relaxed),
        }
    }

    /// True iff the wallet has a saved `PendingRegistration` with
    /// `is_genesis_claim: true`. The Mac UI uses this to keep the
    /// Claim CTA visible after a recoverable cap rejection (YP
    /// §17.11.7): once `fund_genesis` returns Pending on
    /// `MeshCapReached` / `AllPerNablaCapsHit` / `NetworkTimeout`,
    /// the wallet sits at `wallet_seq=1, balance=0` with a saved
    /// witness round; a subsequent `claim_genesis_full` call will
    /// detect the entry and resume via `complete_registration`
    /// without re-witnessing.
    pub fn has_pending_genesis_registration(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.pending_registrations()
                    .iter()
                    .any(|e| e.is_genesis_claim);
                self.cache_has_pending_genesis_registration.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_has_pending_genesis_registration.load(Relaxed),
        }
    }

    /// SDK-validator-name list extracted from the wallet's most-recent
    /// receipt's `witness_sigs`. These are the validators that
    /// witnessed this wallet's last successful TX (send / redeem /
    /// heal) — used by the Settings → Network UI to badge "previous
    /// witness" validators in the hint list. Returns hex-encoded
    /// validator_ids (= `blake3(sphincs_pk)`). Empty for a fresh wallet
    /// (no receipt yet), or when the last receipt happens to be
    /// unparseable for some reason.
    pub fn last_receipt_witness_ids(&self) -> Vec<String> {
        // KnownIssue #15 pattern: try_lock + Vec cache.
        // Live path: refresh cache, return live. Contention path
        // (in-flight `send()` holds `inner`): return prior snapshot
        // rather than block — the underlying state can't change
        // until the send finalises, so stale-but-correct is safe.
        match self.inner.try_lock() {
            Ok(g) => {
                let v: Vec<String> = match g.last_receipt() {
                    Some(bytes) => axiom_sdk_core::extract_witness_validator_ids(bytes)
                        .iter().map(hex::encode).collect(),
                    None => Vec::new(),
                };
                *self.cache_last_witness_ids.lock().unwrap() = v.clone();
                v
            }
            Err(_) => self.cache_last_witness_ids.lock().unwrap().clone(),
        }
    }

    /// The OODS reading stored on the wallet's last receipt (YPX-021 §8.2) —
    /// the `{tick, oods_size, healthy}` the network stamped during the last tx.
    /// This is read from the WALLET, never a live Nabla query. `None` = no flag
    /// (genesis / Phase-1 receipt / no last_receipt). Read-only display.
    pub fn last_receipt_oods_flag(&self) -> Option<OodsFlagInfo> {
        match self.inner.try_lock() {
            Ok(g) => g.last_receipt().and_then(|bytes| {
                axiom_sdk_core::extract_oods_flag(bytes).map(|(tick, oods_size, healthy)| {
                    OodsFlagInfo { tick, oods_size, healthy }
                })
            }),
            // in-flight send holds the lock; not cached — transient None is fine.
            Err(_) => None,
        }
    }

    /// TARDIS depth (YPX-021 §6) from the last register ACK — this witnessing
    /// node's DEPTH in the tick tree, to display next to the Nabla network size
    /// (OODS-gossip, from `last_receipt_oods_flag().oods_size`). It is the OODS
    /// estimate over the TARDIS tick's down-cascade accumulator = the count of
    /// verified writers in the node's lineage from the root. NOT a network-size
    /// count, and informational only (NOT Core-verified). 0 until the first
    /// register on this run (or while a send holds the lock).
    pub fn last_tardis_depth(&self) -> u32 {
        match self.inner.try_lock() {
            Ok(g) => g.last_tardis_depth(),
            Err(_) => 0,
        }
    }

    /// YPX-007 §10.2 pre-flight: check whether a send to `to` should
    /// trigger the ZKP-tier warning sheet before the actual
    /// `send()` call.
    ///
    /// Returns `Some(TierWarningRow)` when the receiver address is a
    /// ZKP-tier (`A+` / `Secure+` / `AAA+`) AND the wallet's prior
    /// receipt's witness set has fewer than `sabr_overlap(prev_k)`
    /// validators with a verified ZKP qualification record (YPX-007 §9.5). The host UI
    /// should present the warning copy per YPX-007 §10.3 and only
    /// invoke `send()` after explicit user consent.
    ///
    /// Returns `None` when the warning shouldn't fire (DMAP-tier
    /// receiver, genesis wallet with no `last_receipt`, or prior
    /// overlap pool with sufficient ZKP-capable validators).
    ///
    /// Does no network I/O and does not mutate wallet state.
    pub fn check_zkp_tier_warning(&self, to: String) -> Option<TierWarningRow> {
        let g = self.inner.lock().unwrap();
        axiom_sdk::send::check_zkp_tier_overlap(&g, &to)
            .map(|w| TierWarningRow {
                receiver_address: w.receiver_address,
                required_proof: w.required_proof,
                zkp_capable_in_prev: w.zkp_capable_in_prev as u32,
                required_overlap: w.required_overlap as u32,
                prev_k: w.prev_k as u32,
            })
    }

    /// validator_ids (hex) currently in this wallet's reactive
    /// blacklist (validators that hard-rejected recent witness
    /// attempts — see Wallet::add_to_reactive_blacklist). The UI
    /// renders these in red in the validator hint table. List is
    /// persisted on the wallet; surviving across restarts.
    pub fn reactive_blacklist(&self) -> Vec<String> {
        self.inner.lock().unwrap().reactive_blacklist()
            .iter().map(hex::encode).collect()
    }

    /// YPX-008 VSP discovery: ask ONE seed validator who it knows. Writes a
    /// `validator_status` request to this wallet's outbox — the application's
    /// transport ships it like any other envelope (CarrierBoundary: the SDK
    /// opens no socket) — and waits up to 15 s for the reply in
    /// `<wallet>/maildir/inbox`. BLOCKS for up to that long and holds the
    /// wallet lock while it does: call from a background queue.
    ///
    /// Was Python-only until 2026-09-13 (CLAUDE.md "Not yet in place"). Rows
    /// are what the seed reported; nothing is written to the seed list —
    /// steady-state discovery is the hint relay (YP §27), this is the
    /// cold-start primitive for an operator who has one address and nothing
    /// else.
    pub fn discover_validators(&self, seed_email: String) -> FfiResult<Vec<DiscoveredValidatorRow>> {
        let w = self.inner.lock().unwrap();
        let maildir_inbox = format!("{}/maildir/inbox", w.dir());
        let infos = axiom_sdk::discovery::discover_from_validator(
            w.storage_ref(), w.dir(), &seed_email, w.email(), &maildir_inbox,
        )?;
        Ok(infos.into_iter().map(|v| DiscoveredValidatorRow { name: v.name, email: v.email }).collect())
    }

    /// Number of FACT-chain links currently held by this wallet.
    /// Drives the Overview view's "FACT chain depth N of 8" indicator.
    pub fn fact_link_count(&self) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.fact_link_count() as u32;
                self.cache_fact_link_count.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_fact_link_count.load(Relaxed),
        }
    }

    /// What client-protocol version this SDK was compiled with. Mac
    /// can compare against `server_protocol_version()` to decide
    /// whether to render "Update available" hints (server > client,
    /// not critical) vs "Update required" (server reports a min_client
    /// floor newer than this SDK — see `is_sdk_too_old()`).
    pub fn client_protocol_version(&self) -> u32 {
        axiom_sdk::runtime::CLIENT_PROTOCOL_VERSION
    }

    /// `server_protocol_version` from the most recent Nabla ACK this
    /// SDK has received, or 0 if no ACK has landed in this process.
    /// Bumped on the server every time the wire format adds new error
    /// codes / fields a wallet UI needs to know about.
    pub fn server_protocol_version(&self) -> u32 {
        axiom_sdk::runtime::get_server_version().server_protocol_version
    }

    /// The mesh's stated floor — the oldest client protocol version
    /// the server will still serve. If this exceeds
    /// `client_protocol_version()` (see `is_sdk_too_old()`), the
    /// wallet should refuse to keep operating and surface an
    /// "Update required" prompt to the user.
    pub fn min_client_protocol_version(&self) -> u32 {
        axiom_sdk::runtime::get_server_version().min_client_protocol_version
    }

    /// `true` when the server's `min_client_protocol_version` exceeds
    /// this SDK's baked `CLIENT_PROTOCOL_VERSION`. Mac wallet should
    /// poll this on app launch and after every send/redeem and surface
    /// a blocking "Update required" prompt — the SDK can no longer
    /// reliably interpret newer error codes and may misroute UX.
    /// Returns `false` until the first ACK has landed in this process
    /// (i.e. before any wire round-trip we have no evidence either way).
    pub fn is_sdk_too_old(&self) -> bool {
        axiom_sdk::runtime::get_server_version().is_too_old
    }

    /// Snapshot of the live send-progress counters. Returns `None`
    /// when no broadcast is in flight (the SDK clears `started_at` at
    /// terminal states). Safe to call concurrently with a running
    /// `send()` — the underlying atomics live behind their own `Arc`,
    /// not behind the wallet's outer Mutex.
    ///
    /// `responded` increments after each validator returns a
    /// `witness_signature`; `expectedK` is latched at round entry.
    /// `startedAtSecs` is the unix-seconds wall-clock of round entry,
    /// so the UI can compute elapsed locally.
    pub fn send_progress(&self) -> Option<AppSendProgress> {
        use std::sync::atomic::Ordering::Acquire;
        let started_at = self.progress_started_at.load(Acquire);
        if started_at == 0 {
            return None;
        }
        Some(AppSendProgress {
            responded: self.progress_responded.load(Acquire),
            expected_k: self.progress_expected_k.load(Acquire),
            started_at_secs: started_at,
        })
    }

    /// Request cancellation of the in-flight send. Lock-free — does
    /// NOT take `inner`'s Mutex (held by the running `send()` for the
    /// whole witness round), so the request lands immediately.
    ///
    /// The SDK honors a cancel only BEFORE the final witness request
    /// is dispatched; on the last hop the flag is ignored and the
    /// round finalizes. The client must grey the Cancel button once
    /// `send_progress().responded` reaches `expected_k - 1`. An
    /// honored cancel resolves as: no validator witnessed → clean
    /// cancel, no funds moved; one or more witnessed → partial commit,
    /// the wallet needs a heal afterwards.
    pub fn request_send_cancel(&self) {
        self.cancel_requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Number of scarred FACT links (links missing
    /// `nabla_confirmation` — see YPX-001 §1.5). 0 means the chain is
    /// fully verified.
    ///
    /// This is an **informational count only** — it is NOT the heal
    /// trigger. Per CLAUDE.md §14 (corrected 2026-05-16) the
    /// client-side heal trigger is `diagnose()`, not a raw
    /// `scar_count` threshold: scars plateau (a wallet whose later
    /// registers succeed sits at 1–4 forever), so any fixed cutoff
    /// leaves the wallet permanently diverged. Use `fact_scar_count`
    /// to *display* "N unresolved scars"; use `diagnose()` to decide
    /// whether to prompt heal.
    pub fn fact_scar_count(&self) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.count_fact_scars();
                self.cache_fact_scar_count.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_fact_scar_count.load(Relaxed),
        }
    }

    /// YPX-001 §1.5.1a — count of UNRESOLVED inherited scar sources on this
    /// wallet's chain. Distinct from `fact_scar_count` (own scars, the burn
    /// targets): an inherited scar sits on a redeem link whose OWN transition
    /// is fine but whose sender carried unresolved provenance. NOT user-fixable
    /// and NOT burnable — clears automatically when the origin txid heals/burns
    /// (checked on every send). Display-only; drives the "inherited provenance
    /// pending" banner + FACT-chain subtitle so an inherited-tainted wallet
    /// doesn't read as clean.
    pub fn inherited_scar_count(&self) -> u32 {
        match self.inner.try_lock() {
            Ok(g) => g.count_inherited_scars(),
            Err(_) => 0,
        }
    }

    /// Prioritised recovery actions for the wallet — the
    /// authoritative heal trigger (CLAUDE.md §14). Returns an empty
    /// list when the wallet is healthy. Each action carries:
    ///
    /// * `action` — verb: `wait` / `register` / `burn` / `heal` /
    ///   `recv` / `redeem` / `compress`.
    /// * `reason` — human-readable, UI-displayable.
    /// * `call`   — the SDK function to invoke: `heal` /
    ///   `nabla_register` / `burn` / `recv` / `redeem` / ...
    /// * `detail` — optional context (txid, validator name, etc.).
    ///
    /// The wallet should prompt heal whenever any action's `call` is
    /// `heal`, `burn`, or `nabla_register`. Pure local read — no
    /// network.
    pub fn diagnose(&self) -> FfiResult<Vec<AppDiagnoseAction>> {
        // A send holds `inner` — diagnose is meaningless mid-send (you
        // can't heal while busy). Return empty so the heal banner
        // doesn't block; the UI re-evaluates once the send finishes.
        let g = match self.inner.try_lock() {
            Ok(g) => g,
            Err(_) => return Ok(Vec::new()),
        };
        Ok(g.diagnose()?
            .into_iter()
            .map(|a| AppDiagnoseAction {
                action: a.action,
                reason: a.reason,
                call: a.call,
                detail: a.detail,
            })
            .collect())
    }

    /// Number of garbage state IDs recorded on the wallet — populated
    /// by the SDK after any partial-commit / chaos event. Non-zero
    /// means the wallet has poisoned state that requires CLARA
    /// TX_HEAL recovery (per CLAUDE.md §14). The macOS Overview's
    /// heal callout surfaces this as a separate trigger from the
    /// scar-count one.
    pub fn garbage_state_id_count(&self) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = g.garbage_state_ids().len() as u32;
                self.cache_garbage_count.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_garbage_count.load(Relaxed),
        }
    }

    /// Enumerate scarred FACT links — links in the wallet's chain
    /// that have `nabla_confirmation = Null`. Returns one row per
    /// scar, in chain order (oldest first). The macOS Activity view
    /// surfaces these as a dedicated section above the transaction
    /// history with a per-row "Heal" CTA.
    ///
    /// Per-link burn targeting is a future addition — today the SDK's
    /// `heal()` picks the oldest scar itself, so clicking Heal on any
    /// row triggers the same global heal. The list is informational
    /// + CTA shortcut rather than per-link control.
    pub fn list_scarred_links(&self) -> Vec<ScarLinkRow> {
        // KnownIssue #15 pattern: try_lock + Vec cache. Previously
        // returned empty on contention; now returns the prior
        // stale-but-correct snapshot so the Activity view's scar
        // section doesn't blink to "no scars" during a send.
        match self.inner.try_lock() {
            Ok(g) => {
                let v: Vec<ScarLinkRow> = match g.fact_chain() {
                    Some(bytes) => extract_scarred_links(bytes),
                    None => Vec::new(),
                };
                *self.cache_scarred_links.lock().unwrap() = v.clone();
                v
            }
            Err(_) => self.cache_scarred_links.lock().unwrap().clone(),
        }
    }

    /// Discard a pending cheque bundle without redeeming it.
    /// Pure local file delete + verify-cache clear; no protocol
    /// effect. Idempotent. See `Wallet::discard_cheque` rustdoc
    /// for the "discard vs burn" distinction.
    pub fn discard_cheque(&self, cheque_id: String) -> FfiResult<()> {
        Ok(self.inner.lock().unwrap().discard_cheque(&cheque_id)?)
    }

    /// Re-scan `maildir/inbox/cur` and re-ingest every cheque .eml
    /// through the bundle accumulator. Recovers from the pre-fix
    /// kiddo-cheque-drop bug where recv() overwrote bundles instead
    /// of merging — cheques previously rename'd into inbox/cur are
    /// still on disk and get re-merged into their matching bundle.
    ///
    /// Idempotent and read-only on the maildir (no .eml is moved
    /// or deleted). Writes are append-merge to `cheques/<id>.cbor`.
    /// Existing `list_cheques()` / `redeem()` pick up the recovered
    /// bundle state with no further intervention.
    pub fn rescan_inbox_cur(&self) -> FfiResult<RescanInboxCurRow> {
        let s = self.inner.lock().unwrap().rescan_inbox_cur()?;
        Ok(RescanInboxCurRow {
            scanned: s.scanned,
            ingested: s.ingested,
            already: s.already,
            not_cheque: s.not_cheque,
            not_mine: s.not_mine,
            already_redeemed: s.already_redeemed,
        })
    }

    /// Import cheque(s) from out-of-band bytes — a mail-client export
    /// (`.eml` / `.emlx` / `.msg`), a `.txt`, raw cheque CBOR, or
    /// pasted message text. Extracts every cheque payload found and
    /// drops each into the wallet's `maildir/inbox/new/`. Returns the
    /// count written (`0` ⇒ no recognisable cheque). The caller then
    /// runs `recv()` to group / dedup / store them. See
    /// `Wallet::import_cheque`.
    pub fn import_cheque(&self, raw: Vec<u8>) -> FfiResult<u32> {
        let n = self.inner.lock().unwrap().import_cheque(&raw)?;
        Ok(n as u32)
    }

    /// Genesis claim — the first transaction a fresh wallet makes.
    /// Funds the wallet with `amount_atoms` from the genesis pool
    /// (per YP §17.11). Self-send TX with `is_genesis_claim=true`.
    ///
    /// Per CLAUDE.md §8: the SDK writes UMP to outbox/ and blocks on
    /// inbox/. The application is responsible for running a separate
    /// carrier daemon (AxiomKiddo.app, soak harness's KIDDO) that
    /// ships outbox SMTP and drops inbound cheques into inbox/. If no
    /// carrier is running, this call times out cleanly after 60s.
    ///
    /// Pre-flight wallet_key gating is the caller's responsibility
    /// (verify with `verify_wallet_key` before calling). The signing
    /// key is read from the wallet's in-memory state.
    ///
    /// Blocks for up to 60s on the witness round; call from a
    /// background Task on the Swift side.
    /// Genesis claim REQUEST leg: send genesis TX, wait for the validator
    /// cheques to arrive via Kiddo, extract them into the PENDING store,
    /// and return `pending_cheque_id`. **Does NOT redeem** — the wallet is
    /// not yet funded. Credit the balance with a separate `redeem()` of
    /// `pending_cheque_id` (2-step), exactly like any inbound payment; an
    /// app that wants the one-shot UX redeems on return itself
    /// (AxiomWallet demonstrates both). De-orchestrated 2026-06-25 so the
    /// SDK has no genesis special case — see the doc on `ClaimCoordinator`
    /// + `docs/AXIOM_DESIGN_SelfTransactions.md`.
    ///
    /// Blocks on the witness round + Nabla register, then waits for Kiddo
    /// to deliver the cheque emails. The cheque-wait step has **no
    /// timeout** (like send/redeem) so a slow network can't fail a
    /// potentially-terminal claim; cancel it via `request_send_cancel()`
    /// (the same handle Send/Redeem use), which surfaces as
    /// `SendCancelled`. Call from a background queue on the Swift side.
    pub fn claim_genesis_full(
        &self,
        amount_atoms: u64,
        reference: String,
    ) -> FfiResult<ClaimGenesisResultRow> {
        let mut g = self.inner.lock().unwrap();
        let email = g.email().to_string();
        let maildir_path = format!("{}/maildir", g.dir());
        let cfg = axiom_sdk::send::FundConfig {
            // §17.11 genesis airdrop — not a validator stake claim (§5.2.3).
            stake_claim_tier: 0,
            from_email: email,
            maildir_path,
            validators: Vec::new(),
            amount: amount_atoms,
            reference,
            nabla_tcp_addresses: Vec::new(),
            // FFI fund path: no delivery override (local flow).
            receiver_address: None,
            // ⚠ The Mac/mobile wallets are GENERAL-USER surfaces. A subsidy claim
            // is a validator's path (§5.2.2d) and must not be reachable here, so
            // there is no certificate to present.
            claimant_vbc: None,
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let result = axiom_sdk::send::claim_genesis_full(
            &mut g, &nabla, &cfg,
        )?;
        Ok(ClaimGenesisResultRow {
            txid: result.txid,
            pending_cheque_id: result.pending_cheque_id.unwrap_or_default(),
            registration: result.registration,
        })
    }

    pub fn fund_genesis(
        &self,
        amount_atoms: u64,
        reference: String,
    ) -> FfiResult<SendResultRow> {
        let mut g = self.inner.lock().unwrap();
        let email = g.email().to_string();
        let maildir_path = format!("{}/maildir", g.dir());

        // Validators + Nabla addresses come from the SDK runtime
        // (hint files loaded by `sdk_setup(app_dir)`); the FFI no
        // longer threads them per call.
        let cfg = axiom_sdk::send::FundConfig {
            // §17.11 genesis airdrop — not a validator stake claim (§5.2.3).
            stake_claim_tier: 0,
            from_email: email,
            maildir_path,
            validators: Vec::new(),
            amount: amount_atoms,
            reference,
            nabla_tcp_addresses: Vec::new(),
            // FFI fund path: no delivery override (local flow).
            receiver_address: None,
            // ⚠ The Mac/mobile wallets are GENERAL-USER surfaces. A subsidy claim
            // is a validator's path (§5.2.2d) and must not be reachable here, so
            // there is no certificate to present.
            claimant_vbc: None,
        };

        // Per CLAUDE.md §8: the SDK writes UMP to outbox/new/ and reads
        // from inbox/new/. SMTP delivery is the application's job — a
        // separate carrier daemon (AxiomKiddo.app, or the soak harness's
        // KIDDO process) moves bytes between those directories and the
        // mail network. The FFI does not spawn anything.
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let result = axiom_sdk::send::fund_genesis(&mut g, &nabla, &cfg)?;

        Ok(SendResultRow {
            txid: result.txid,
            cheques_written: result.cheques_written,
            new_balance: result.new_balance,
            registration: result.registration,
        })
    }

    /// Send AXC to another wallet. The recipient address determines
    /// the security tier (k = number of validator witnesses required);
    /// the sender cannot lower it.
    ///
    /// Wallet state is assembled internally from this wallet's existing
    /// fields (`last_receipt`, `fact_chain`, `nabla_hint`,
    /// `clara_attestation`, `poisoned_committers`, `reactive_blacklist`)
    /// — the caller doesn't have to thread protocol state through.
    ///
    /// Pre-flight wallet_key gating is the caller's responsibility
    /// (verify with `verify_wallet_key` before calling). Signing key
    /// is read from in-memory state.
    ///
    /// Per CLAUDE.md §8: SDK writes outbox/, blocks on inbox/. The
    /// application's carrier (AxiomKiddo.app on macOS, KIDDO daemon
    /// in the dev env) ships SMTP and drops inbound cheques. Blocks
    /// for up to 60s on the witness round; call from a background
    /// Task on the Swift side.
    pub fn send(
        &self,
        to: String,
        amount_atoms: u64,
        reference: String,
        delivery_email_override: Option<String>,
    ) -> FfiResult<SendResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        // S-ABR overlap: validator_ids (`blake3(sphincs_pk)`) from the
        // prior receipt's `witness_sigs[].validator_id`. That's the
        // immutable cryptographic identity — no SDK-side tagging needed.
        let prev_validator_ids: Vec<[u8; 32]> = g.extract_last_validator_ids();

        // Merge poisoned (TX_HEAL accounting) + reactive (1/k detection
        // accumulator) blacklists, deduplicated. Both are now
        // validator_id-keyed.
        let mut blacklist: Vec<[u8; 32]> = g.poisoned_committers().to_vec();
        for vid in g.reactive_blacklist() {
            if !blacklist.contains(vid) {
                blacklist.push(*vid);
            }
        }

        // prev_receipts: single-element vec carrying the last receipt
        // for the SDK's S-ABR proof construction. Empty for a wallet
        // that has never transacted (rare — fund_genesis runs first).
        let prev_receipts: Vec<Vec<u8>> = g.last_receipt()
            .map(|r| vec![r.to_vec()])
            .unwrap_or_default();

        // k from recipient address tier (YP §6.3 — sender cannot
        // override). Default to k=3 (Standard tier) if address parse
        // fails — the SDK will reject the unparseable address before
        // it gets that far anyway.
        let k = axiom_sdk_core::wallet_id_decode_tier(&to)
            .map(|(k, _, _)| k as usize)
            .unwrap_or(3);

        // YP §16.14.11 cheque delivery override — caller-supplied
        // delivery email per send. Empty string = no override (passes
        // through as None). Mac side drives this from the Contact's
        // `deliveryEmail` field when sending to a saved contact.
        let receiver_address: Option<String> = delivery_email_override
            .filter(|s| !s.is_empty());
        let cfg = axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            // Empty — runtime hint files are authoritative; broadcast op
            // fills in from `sdk_setup(app_dir)`-loaded state.
            validators: Vec::new(),
            prev_validator_ids,
            blacklist,
            // Empty — the SendMachine extracts witness sigs from the
            // wallet's last_receipt itself; this field is a vestige
            // from PMC's manual-assembly pattern.
            overlapped_signatures: Vec::new(),
            declared_balance: g.balance(),
            prev_receipts,
            fact_chain: g.fact_chain().map(|b| b.to_vec()),
            nabla_hint: g.nabla_hint().map(|b| b.to_vec()),
            clara_attestation: g.clara_attestation().map(|b| b.to_vec()),
            reference,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            nabla_addresses: Vec::new(),
            receiver_address,
            allow_undersized: false,
        };

        // SMTP delivery is the application's responsibility (CLAUDE.md
        // §8). The FFI writes UMP to outbox/new/ and reads inbox/new/;
        // a separately-running carrier daemon (e.g. AxiomKiddo.app)
        // ships the bytes.
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let send_result = axiom_sdk::send::send(&mut g, &to, amount_atoms, &nabla, &cfg);
        // Always clear the live progress indicator — success OR error.
        // `begin_send_progress` (in `send_imperative`) sets `started_at` at round entry; if the round
        // returned early the UI would otherwise see a stale "round
        // active" signal.
        g.end_send_progress();
        let result = send_result?;

        Ok(SendResultRow {
            txid: result.txid,
            cheques_written: result.cheques_written,
            new_balance: result.new_balance,
            registration: result.registration,
        })
    }

    /// The interrupted-but-resumable send round on this wallet, if one is
    /// still valid (the wallet hasn't moved since the timeout). A stale
    /// round is cleaned up and reported as None. Cheap disk read — safe
    /// for UI polling on pane entry.
    pub fn resumable_send(&self) -> Option<ResumableSendRow> {
        let g = self.inner.try_lock().ok()?;
        let pr = axiom_sdk::send::load_pending_round(&g)?;
        if !axiom_sdk::send::pending_round_is_current(&g, &pr) {
            axiom_sdk::send::discard_pending_round(&g);
            return None;
        }
        let sigs_have = ciborium::from_reader::<Vec<ciborium::Value>, _>(
            pr.accumulated_sigs_cbor.as_slice(),
        ).map(|v| v.len() as u32).unwrap_or(0);
        let sigs_needed = axiom_sdk_core::wallet_id_decode_tier(&pr.to)
            .map(|(k, _, _)| k as u32)
            .unwrap_or(3);
        Some(ResumableSendRow {
            to: pr.to,
            amount: pr.amount,
            sigs_have,
            sigs_needed,
            created_at_secs: pr.created_at_secs,
        })
    }

    /// Resume the interrupted send round: sweep the inbox for witness
    /// responses that arrived after the client gave up, then continue the
    /// remaining hops with the SAME tx (same txid — the collected sigs
    /// stay valid). Same result shape as `send()`. Errors with
    /// WalletStateStale if the wallet moved since the interruption
    /// (the round is discarded; nothing from it was committed).
    pub fn resume_send(&self) -> FfiResult<SendResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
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
        // k / reference / recipient come from the persisted round inside
        // resume_send; the config carries the wallet-shaped context only
        // (mirror of the send() wrapper above).
        let cfg = axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            prev_validator_ids,
            blacklist,
            overlapped_signatures: Vec::new(),
            declared_balance: g.balance(),
            prev_receipts,
            fact_chain: g.fact_chain().map(|b| b.to_vec()),
            nabla_hint: g.nabla_hint().map(|b| b.to_vec()),
            clara_attestation: g.clara_attestation().map(|b| b.to_vec()),
            reference: String::new(),
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            nabla_addresses: Vec::new(),
            receiver_address: None,
            allow_undersized: false,
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let send_result = axiom_sdk::send::resume_send(&mut g, &nabla, &cfg);
        g.end_send_progress();
        let result = send_result?;
        Ok(SendResultRow {
            txid: result.txid,
            cheques_written: result.cheques_written,
            new_balance: result.new_balance,
            registration: result.registration,
        })
    }

    /// Explicitly abandon the interrupted send round (the user chose not
    /// to resume). Nothing from it was committed; balance is untouched.
    pub fn discard_resumable_send(&self) {
        if let Ok(g) = self.inner.try_lock() {
            axiom_sdk::send::discard_pending_round(&g);
        }
    }

    // ── Scar-consent gate (YPX-001 §1.5.1) ──────────────────────────────
    //
    // A send whose FACT chain carries unresolved scar(s) pauses at the
    // overlapped validator with ScarConsentRequired (Recovery::Fatal — the
    // SDK NEVER retries this autonomously; consent is a user decision).
    // The receiver is notified out-of-band with a 6-digit passcode; the
    // sender re-initiates the SAME txid via `send_with_scar_passcode`.
    // All voucher/hop-pinning/same-txid mechanics live in the SDK — the
    // app only collects the passcode.

    /// Re-initiate the scar-consent-paused send with the receiver's
    /// passcode (YPX-001 §1.5.1 step 6). `to`/`amount`/`reference` come
    /// from the persisted pending record (`pending_scar_send()`), NEVER
    /// from user input. Same result shape as `send()`.
    ///
    /// Error dispatch for the UI:
    /// - `ScarConsentRequired` again = wrong/unknown passcode ("rejected
    ///   by validator" text) — the record AND the validator's stored
    ///   passcode survive; let the user re-enter.
    /// - `WalletStateStale` = the wallet moved since the pause; the
    ///   record was discarded — tell the user to start a fresh send
    ///   (it will re-pause with a new code).
    pub fn send_with_scar_passcode(&self, passcode: u32) -> FfiResult<SendResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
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
        // to / amount / reference / k / receiver_address come from the
        // persisted PendingScarSend inside send_with_scar_passcode; the
        // config carries the wallet-shaped context only (mirror of the
        // resume_send() wrapper above).
        let cfg = axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            prev_validator_ids,
            blacklist,
            overlapped_signatures: Vec::new(),
            declared_balance: g.balance(),
            prev_receipts,
            fact_chain: g.fact_chain().map(|b| b.to_vec()),
            nabla_hint: g.nabla_hint().map(|b| b.to_vec()),
            clara_attestation: g.clara_attestation().map(|b| b.to_vec()),
            reference: String::new(),
            k: 3,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            nabla_addresses: Vec::new(),
            receiver_address: None,
            allow_undersized: false,
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let send_result =
            axiom_sdk::send::send_with_scar_passcode(&mut g, &nabla, &cfg, passcode);
        g.end_send_progress();
        let result = send_result?;
        Ok(SendResultRow {
            txid: result.txid,
            cheques_written: result.cheques_written,
            new_balance: result.new_balance,
            registration: result.registration,
        })
    }

    /// The wallet's scar-consent-paused send, if any (sender side).
    /// `current == false` means the wallet moved since the pause and the
    /// record can no longer be re-initiated — UI should tell the user to
    /// start a fresh send. Cheap disk read, KI#15 try_lock discipline —
    /// safe to call on SendView load.
    pub fn pending_scar_send(&self) -> Option<PendingScarSendRow> {
        let g = self.inner.try_lock().ok()?;
        let ps = axiom_sdk::send::load_pending_scar_send(&g)?;
        let current = axiom_sdk::send::pending_scar_send_is_current(&g, &ps);
        Some(PendingScarSendRow {
            txid_hex: hex::encode(ps.txid),
            to: ps.to,
            amount: ps.amount,
            reference: ps.reference,
            created_at_secs: ps.created_at_secs,
            current,
        })
    }

    /// Discard the scar-consent pending record (user abandoned the paused
    /// send / receiver declined). Nothing was witnessed, nothing moved —
    /// the sender's wallet is untouched.
    pub fn discard_pending_scar_send(&self) {
        if let Ok(g) = self.inner.try_lock() {
            axiom_sdk::send::discard_pending_scar_send(&g);
        }
    }

    /// Scan the maildir for scar-consent notifications addressed to this
    /// wallet (receiver side, YPX-001 §1.5.1). Each entry = an incoming
    /// payment PAUSED because the sender's money carries unresolved
    /// scar(s). ACCEPT = the user shares the passcode with the sender
    /// out-of-band (that hand-off IS the consent); REJECT = do nothing
    /// (nothing was witnessed, no funds move either way).
    ///
    /// Mirror of `recv()`: KI#15 try_lock + skip — wired to the same
    /// ReceiveView refresh timer, contention returns empty and the next
    /// tick drains.
    pub fn recv_scar_consents(&self) -> FfiResult<Vec<ScarConsentRow>> {
        match self.inner.try_lock() {
            Ok(mut g) => {
                let maildir_path = format!("{}/maildir", g.dir());
                let consents = g.recv_scar_consents(&maildir_path)?;
                Ok(consents
                    .into_iter()
                    .map(|n| ScarConsentRow {
                        txid_hex: hex::encode(n.txid),
                        sender: n.sender_wallet_id,
                        receiver: n.receiver_wallet_id,
                        amount: n.amount,
                        scar_count: n.scar_count,
                        passcode: n.passcode,
                    })
                    .collect())
            }
            Err(_) => Ok(Vec::new()),
        }
    }

    /// Bank-grade send. Same protocol path as `send()` (no fork), plus:
    /// binds an optional payment `message` (the SWIFT-MT103 / memo channel)
    /// via `reference = BLAKE3(message)`, and EAGERLY persists the verifiable
    /// Send Proof to `send_proofs/{txid}.cbor` the instant the money leaves.
    /// SDK-only, additive — no protocol/CoreID change.
    pub fn send_with_proof(
        &self,
        to: String,
        amount_atoms: u64,
        reference: String,
        message: Option<Vec<u8>>,
        delivery_email_override: Option<String>,
    ) -> FfiResult<SendResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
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
        let k = axiom_sdk_core::wallet_id_decode_tier(&to)
            .map(|(k, _, _)| k as usize)
            .unwrap_or(3);
        let receiver_address: Option<String> = delivery_email_override
            .filter(|s| !s.is_empty());
        let cfg = axiom_sdk::send::SendConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            prev_validator_ids,
            blacklist,
            overlapped_signatures: Vec::new(),
            declared_balance: g.balance(),
            prev_receipts,
            fact_chain: g.fact_chain().map(|b| b.to_vec()),
            nabla_hint: g.nabla_hint().map(|b| b.to_vec()),
            clara_attestation: g.clara_attestation().map(|b| b.to_vec()),
            reference,
            k,
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            nabla_addresses: Vec::new(),
            receiver_address,
            allow_undersized: false,
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        // PQ-durable retention: keep the witness VBC chain in the stored proof.
        // The classical `send_retained` strips VBCs (smaller, but only the
        // library verifier can check it); Core CL12 — the authoritative path —
        // REQUIRES the VBCs to confirm each witness is a genesis-anchored
        // validator. Without this, exported proofs fail Core verification.
        let send_result = axiom_sdk::send_retained_pq(
            &mut g, &to, amount_atoms, message.as_deref(), &nabla, &cfg,
        );
        g.end_send_progress();
        let result = send_result?;
        Ok(SendResultRow {
            txid: result.txid,
            cheques_written: result.cheques_written,
            new_balance: result.new_balance,
            registration: result.registration,
        })
    }

    /// Read the raw retained Send Proof CBOR bundle for a txid. This is THE
    /// verifiable object — export it for independent offline verification.
    pub fn export_send_proof_cbor(&self, txid_hex: String) -> FfiResult<Vec<u8>> {
        let g = self.inner.lock().unwrap();
        Ok(axiom_sdk::export_send_proof(&g, &txid_hex)?)
    }

    /// One-call certificate for the UI: export → verify (against the local
    /// CoreID) → render the dependency-free PDF (which embeds the CBOR bundle).
    /// `ok=false` with a `reason` if the proof is missing or fails verification.
    pub fn export_send_certificate_pdf(&self, txid_hex: String) -> SendCertificatePdfRow {
        let g = self.inner.lock().unwrap();
        let proof = match axiom_sdk::export_send_proof(&g, &txid_hex) {
            Ok(p) => p,
            Err(e) => return SendCertificatePdfRow::err(e.to_string()),
        };
        // Do NOT pin the CoreID to the current bundled ELF: a proof produced
        // under an EARLIER CoreID (before an ELF rotation) is still a valid proof
        // of a past transaction. Pinning would reject every historical proof with
        // "CoreID not in accepted anchor". The rendered certificate prints the
        // proof's own CoreID, so a reader can match it to the published lineage.
        let verdict = match axiom_sdk::verify_send_proof(&proof, None, None) {
            Ok(v) => v,
            Err(e) => return SendCertificatePdfRow::err(e.to_string()),
        };
        if !verdict.valid {
            return SendCertificatePdfRow::err(
                verdict.reason.unwrap_or_else(|| "invalid send proof".into()),
            );
        }
        match axiom_sdk::render_send_certificate_pdf(&verdict, &proof) {
            Ok(pdf) => SendCertificatePdfRow { ok: true, pdf, reason: None },
            Err(e) => SendCertificatePdfRow::err(e.to_string()),
        }
    }

    /// Redeem a pending cheque bundle into the wallet's balance.
    ///
    /// `cheque_id` matches what `list_pending_cheque_bundles` returns.
    /// The SDK loads the bundle, queries Nabla for the txid attestation,
    /// builds a redeem TX, runs the k-witness round, then registers
    /// the state transition with Nabla.
    ///
    /// Wallet state — `last_receipt`, `fact_chain`, blacklist, etc. —
    /// is assembled internally. The `cheque_signer_ids` (validators
    /// who issued the original cheque, needed for S-ABR overlap on
    /// first-time receivers) are extracted from the cheque bundle on
    /// disk by `extract_cheque_signer_ids` below.
    ///
    /// Same locking + Timer-driven inbound polling rules as `send`:
    /// blocks for up to 60s; caller pulls FATMAMA HTTP concurrently.
    pub fn redeem(
        &self,
        cheque_id: String,
    ) -> FfiResult<RedeemResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        // S-ABR overlap from prior receipt — validator_ids; see send().
        let prev_validator_ids: Vec<[u8; 32]> = g.extract_last_validator_ids();

        // First-time receivers (no last_receipt) need to find overlap
        // candidates via the cheque's own signer set — Core CL5 requires
        // redeem validators to include the original send's witnesses.
        let cheque_signer_ids: Vec<[u8; 32]> =
            extract_cheque_signer_ids(&dir, &cheque_id).unwrap_or_default();

        let mut blacklist: Vec<[u8; 32]> = g.poisoned_committers().to_vec();
        for vid in g.reactive_blacklist() {
            if !blacklist.contains(vid) {
                blacklist.push(*vid);
            }
        }

        let cfg = axiom_sdk::redeem::RedeemConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            prev_validator_ids,
            cheque_signer_ids,
            blacklist,
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
            receiver_fact_chain: g.fact_chain().map(|b| b.to_vec()),
            // Receiver's address tier dictates k for the outgoing redeem
            // witness round (the receiver IS the recipient of the redeem).
            k: g.address()
                .ok()
                .and_then(|a| axiom_sdk_core::wallet_id_decode_tier(&a))
                .map(|(k, _, _)| k as usize)
                .unwrap_or(3),
            poll_interval_ms: 200,
            poll_timeout_secs: 60,
            acceptance: axiom_sdk_core::types::ChequeAcceptance::RequireConfirmed,
        };

        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let result = axiom_sdk::redeem::redeem(&mut g, &cheque_id, &nabla, &cfg)?;

        let fact_state = match result.fact_state {
            axiom_sdk_core::types::FactState::Confirmed => "confirmed".to_string(),
            axiom_sdk_core::types::FactState::Scarred => "scarred".to_string(),
        };
        let (origin_settlement, settles_in_secs) = origin_settlement_parts(result.origin_settlement);
        let (provenance, held_cheques) = axiom_sdk_core::types::provenance_parts(result.provenance.as_ref());
        Ok(RedeemResultRow {
            txid: result.txid,
            new_balance: result.new_balance,
            registration: result.registration,
            fact_state,
            origin_settlement,
            settles_in_secs,
            provenance: provenance.to_string(),
            held_cheques,
        })
    }

    /// ForkSettlement §4 (plan A3) — READ-ONLY pre-redeem query: has this
    /// pending cheque's ORIGIN settled at Nabla (best of 3 nodes, R21)? Lets
    /// the app choose to redeem now (a transient scar that clears by itself)
    /// or wait `settles_in_secs`. Registers nothing, writes nothing, never
    /// waits (RULE 5B). Blocking TCP to Nabla.
    pub fn cheque_origin_settlement(&self, cheque_id: String) -> FfiResult<OriginSettlementRow> {
        let g = self.inner.lock().unwrap();
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let o = axiom_sdk::redeem::cheque_origin_settlement(&g, &nabla, &cheque_id)?;
        let (state, settles_in_secs) = origin_settlement_parts(o);
        Ok(OriginSettlementRow { state, settles_in_secs })
    }

    /// The cheque id of an OUTSTANDING interrupted redeem, or `None`.
    ///
    /// While this is `Some`, `send()` and every other `redeem()` are refused
    /// (`PendingRoundOutstanding`) — that guard is what stops a stale-state
    /// divergence. The app shows WHICH cheque is blocking and offers the
    /// RETRY first: `redeem(that_id)` reuses the round's own attestation and
    /// claim proof and adopts the committed result.
    pub fn pending_redeem_cheque_id(&self) -> Option<String> {
        match self.inner.try_lock() {
            Ok(g) => axiom_sdk::redeem::pending_redeem_cheque_id(&g),
            // Busy wallet: a redeem/send is in flight, so nothing is blocked
            // right now. The caller re-reads on the next refresh tick.
            Err(_) => None,
        }
    }

    /// Abandon an outstanding interrupted redeem (§14 — client-initiated;
    /// the SDK never does this on its own).
    ///
    /// SAFE for value: the cheque is untouched and stays redeemable. What is
    /// discarded is the bookkeeping that lets a retry ADOPT a round that may
    /// already have committed — so offer it ONLY after the retry has genuinely
    /// failed, never as the first affordance. Idempotent.
    ///
    /// Takes the BLOCKING lock (like `discard_cheque`): a `try_lock` that
    /// silently no-ops on contention would be a ghost — the user presses
    /// Discard, the marker survives, and the wallet stays refused with no
    /// error to show for it.
    pub fn discard_pending_redeem(&self) {
        let g = self.inner.lock().unwrap();
        axiom_sdk::redeem::discard_pending_redeem(&g);
    }

    /// Run wallet recovery — analyzes state, runs the appropriate fix.
    ///
    /// Handles:
    /// - CLARA TX_HEAL when `poisoned_committers` + `garbage_state_ids`
    ///   indicate a partial-commit recovery is needed.
    /// - Burn of a single scarred FACT link (when chain is otherwise
    ///   clean — drift-state empty).
    /// - Pending cheque accounting (reports unredeemed cheques as
    ///   "issues" but doesn't auto-redeem them).
    ///
    /// Returns a summary the UI can render. Blocks for up to 30s while
    /// CLARA registration / burn witness completes; the caller's
    /// external carrier (AxiomKiddo.app, soak harness's KIDDO) is
    /// responsible for shipping outbox/ to SMTP and dropping inbound
    /// witness cheques into inbox/.
    pub fn heal(&self) -> FfiResult<HealResultRow> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };

        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let result = axiom_sdk::heal::heal(&mut g, &nabla, &cfg)?;

        Ok(HealResultRow {
            issues_found: result.issues_found,
            issues_fixed: result.issues_fixed,
            healthy: result.healthy,
        })
    }

    /// YPX-001 §1.5 — explicitly burn the wallet's scarred FACT links.
    ///
    /// **User-decided, value-destroying.** As of the self-tx de-orchestration
    /// (2026-06-24), `heal()` NO LONGER auto-burns scars — that auto-burn was the
    /// burn-treadmill source. `heal()` now only REPORTS scars
    /// (`HealResultRow.issues_found`). Burning DESTROYS the scarred amount to
    /// clean the FACT chain, so it MUST be a deliberate, user-confirmed action:
    /// surface a "Burn scarred links" affordance that calls this ONLY after
    /// explicit consent. Core recovery (TX_HEAL via `heal()`) still works without
    /// burning; burn is for retiring un-resolvable scarred links so the chain can
    /// compress.
    ///
    /// Returns the number of scars burned this call (bounded by
    /// `MAX_FACT_DEPTH + 1`; re-call to drain more). Returns `Ok(0)` and burns
    /// nothing if the wallet has blocking drift (garbage_state_ids /
    /// clara_attestation / needs_resync) — heal or re-anchor that first; burning
    /// cannot fix a divergence.
    ///
    /// Mirrors `heal()`'s config assembly; SMTP delivery of the outbox is handled
    /// by the external carrier (CLAUDE.md §8).
    pub fn burn_scars(&self) -> FfiResult<u32> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };

        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let burned = axiom_sdk::heal::burn_scars(&mut g, &nabla, &cfg)?;

        // Refresh the scar-count cache so the UI's next read reflects the burn.
        self.cache_fact_scar_count.store(
            g.count_fact_scars(),
            std::sync::atomic::Ordering::Relaxed,
        );

        Ok(burned as u32)
    }

    // ── RESTORED 2026-09-11 ────────────────────────────────────────────────
    // These three wrappers (and the two Records below) were added by
    // `d400d256` (the Mac re-registration queue UI) and then DELETED twelve
    // minutes later by `8d9188c3` (FOB Phase C) — an accidental post-merge
    // clobber, not a design change: the SDK functions they wrap
    // (`axiom_sdk::registration::{complete_registration,
    // complete_pending_registrations}`, `Wallet::pending_registrations`) never
    // went away. The Mac app's Settings → Recovery queue has called them since
    // 2026-08-10, so AxiomWallet has NOT COMPILED for a month; the gap was
    // invisible because no Mac build ran in that window. Restored verbatim,
    // plus `permanent_conflicts` (KI#124) which the summary gained meanwhile.

    /// The wallet's local supplemental-registration queue (YP-SDK §8.4.0),
    /// oldest first — the same order the auto-sweep uses.
    ///
    /// Read-only: touches no network and mutates nothing. The amount on
    /// each row is joined from local history by txid, because
    /// `PendingRegistration` itself carries no amount (it carries the
    /// state transition and its k=3 witness sigs).
    pub fn pending_registrations(&self) -> Vec<PendingRegistrationRow> {
        let g = match self.inner.try_lock() {
            Ok(g) => g,
            // Busy wallet: report an empty queue rather than blocking the
            // UI thread. The caller re-reads on the next refresh tick.
            Err(_) => return Vec::new(),
        };

        // txid -> gross amount, from the wallet's own history.
        let amounts: std::collections::HashMap<String, u64> = g
            .history(axiom_sdk_core::types::HistoryFilter { tx_type: None, limit: None })
            .map(|rows| rows.into_iter().map(|r| (r.txid, r.amount)).collect())
            .unwrap_or_default();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut entries: Vec<_> = g.pending_registrations().to_vec();
        // Sweep order is created_at ascending — mirror it here so `is_head`
        // means the same thing the SDK means by it.
        entries.sort_by_key(|e| e.created_at);

        entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let txid = hex::encode(&e.txid);
                let found = amounts.get(&txid).copied();
                let backoff =
                    axiom_sdk_core::wallet::PendingRegistration::backoff_seconds(e.attempts);
                PendingRegistrationRow {
                    amount: found.unwrap_or(0),
                    amount_known: found.is_some(),
                    txid,
                    created_at: e.created_at,
                    attempts: e.attempts,
                    last_attempt_at: e.last_attempt_at,
                    next_retry_at: e.last_attempt_at.saturating_add(backoff),
                    is_ready_for_retry: e.is_ready_for_retry(now),
                    is_head: i == 0,
                    is_genesis_claim: e.is_genesis_claim,
                }
            })
            .collect()
    }

    /// Retry ONE queued registration by txid (YP-SDK §8.4.0).
    ///
    /// Returns `"confirmed"` (registered, entry dropped), `"pending"`
    /// (transient failure, attempts bumped) or `"skipped"` (no Nabla
    /// addresses).
    ///
    /// **Ordering caveat the UI must honour:** a non-head entry cannot
    /// register while an older one is queued, because Nabla only accepts a
    /// register whose `old_state` equals the head it holds. Calling this on
    /// a non-head entry is not harmful — it just returns `"pending"` and
    /// burns an attempt. Check `is_head` first and tell the user.
    pub fn complete_registration(
        &self,
        txid_hex: String,
        nabla_tcp_addresses: Vec<String>,
    ) -> FfiResult<String> {
        let mut g = self.inner.lock().unwrap();
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let status = axiom_sdk::registration::complete_registration(
            &mut g,
            &nabla,
            &nabla_tcp_addresses,
            &txid_hex,
        )?;
        // A successful retry clears a scar; refresh the cached count so the
        // next UI read is not stale.
        self.cache_fact_scar_count.store(
            g.count_fact_scars(),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(format!("{status:?}").to_lowercase())
    }

    /// Retry the WHOLE queue in order (YP-SDK §8.4.0) — the same sweep
    /// that runs automatically at the start of every send / redeem / heal.
    /// Exposed so the UI can offer an explicit "Retry all now" instead of
    /// requiring the user to invent an outbound transaction.
    ///
    /// Stops at the first entry that stays pending: later entries are
    /// blocked by ordering, so continuing past it would only burn attempts.
    pub fn complete_pending_registrations(
        &self,
        nabla_tcp_addresses: Vec<String>,
    ) -> FfiResult<RegistrationSweepRow> {
        let mut g = self.inner.lock().unwrap();
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let s = axiom_sdk::registration::complete_pending_registrations(
            &mut g,
            &nabla,
            &nabla_tcp_addresses,
        );
        self.cache_fact_scar_count.store(
            g.count_fact_scars(),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(RegistrationSweepRow {
            attempted: s.attempted,
            succeeded: s.succeeded,
            still_pending: s.still_pending,
            permanent_conflicts: s.permanent_conflicts.clone(),
            skipped_throttled: s.skipped_throttled,
            skipped_no_nabla: s.skipped_no_nabla,
        })
    }

    /// YPX-010 §12.9 — read-only sweep of this wallet's pending Ark
    /// settlements, one row per un-settled offline leg.
    ///
    /// **Surfaces information; decides nothing.** Each row's `status` is
    /// the ordinary registration lifecycle — `"cleared"` (registered; the
    /// happy path), `"pending"` (in flight), `"bundle_received"` (the
    /// validator cheque is present but not yet registered), or
    /// `"rejected"` (the source send never registered — the fork-loser /
    /// void case). A `"rejected"` row is the ONLY one for which
    /// `ark_discard` is appropriate, and even then it is the user's call:
    /// the alternative is to wait, since a source that is merely lagging
    /// may still register.
    ///
    /// Read-only against the registry (`/query-txid` probes) and against
    /// the wallet; registers nothing, mutates nothing.
    pub fn ark_pending_status(
        &self,
        nabla_tcp_addresses: Vec<String>,
    ) -> FfiResult<Vec<ArkPendingRow>> {
        let g = self.inner.lock().unwrap();
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let rows = axiom_sdk::ark_trade::ark_pending_status(
            &g,
            &nabla,
            &nabla_tcp_addresses,
        )?;
        Ok(rows
            .into_iter()
            .map(|r| ArkPendingRow {
                id: r.id,
                kind: r.kind,
                status: r.status,
            })
            .collect())
    }

    /// YPX-010 §12.4 — write off an **un-settled** Ark credit, reverting
    /// the wallet to its pre-receive snapshot. Returns the amount, in
    /// atoms, that was removed from the local view.
    ///
    /// **This is the "give up" action, and it is the user's decision, not
    /// the SDK's.** It is the resolution for a credit whose settlement was
    /// refused because the source send never became validator-backed —
    /// the losing branch of an offline double-spend. Such a credit was
    /// applied locally and optimistically at accept time and was NEVER
    /// witnessed, so there is nothing to burn and no validator round to
    /// run: the fix is local, cheap, and always available.
    ///
    /// Do NOT call this on a `"pending"` or `"bundle_received"` row. Those
    /// may still clear, and discarding one throws away money that was
    /// merely slow. Call `ark_pending_status` first and act only on
    /// `"rejected"`.
    ///
    /// Value-removing, and therefore requires explicit user confirmation
    /// in the same way `burn_scars` does — but note the difference: a burn
    /// destroys *settled* value, whereas this drops a credit that never
    /// existed on the ledger. The user is not losing money here; they are
    /// correcting a local view that briefly showed money they never had.
    pub fn ark_discard(&self, id: String) -> FfiResult<u64> {
        let mut g = self.inner.lock().unwrap();
        Ok(axiom_sdk::ark_trade::ark_discard(&mut g, &id)?)
    }

    /// YPX-020 HAL — re-anchor a dead-overlap wallet
    /// (`docs/AXIOM_YPX-020_HAL.md`).
    ///
    /// When a healthy wallet's prior witnesses have all gone away it can
    /// no longer meet the `k-1` S-ABR overlap on an ordinary send and is
    /// stuck (a liveness failure, never a double-spend). `heal()` does
    /// NOT recover this — a TX_HEAL is also a returning tx and still
    /// needs prior-witness overlap. `hal_reanchor()` is the recovery: a
    /// key-proved self-send `X → X'` that Core CL2 accepts WITHOUT the
    /// overlap requirement, then HIBERNATES the wallet for the
    /// convergence window (the double-spend gate the relaxation gives up
    /// moves to the hibernation lock + Nabla consume-once).
    ///
    /// Client-initiated and explicit, exactly like `heal()` — the SDK
    /// NEVER fires it autonomously (CLAUDE.md §14). The app offers it
    /// when a send/redeem fails with dead-overlap
    /// (`SABRInsufficientOverlap` / "insufficient overlap").
    ///
    /// Returns `Ok(true)` when the re-anchor was k-witnessed and
    /// committed (the wallet is now HIBERNATING — poll
    /// `hibernation_until()`), `Ok(false)` when not enough fresh
    /// validators witnessed it (retryable; no state change).
    ///
    /// Mirrors `heal()`'s config assembly: validators / Nabla addresses
    /// are filled from the SDK runtime, and SMTP delivery of the outbox
    /// is handled by the external carrier (CLAUDE.md §8).
    /// KI#216 INITIAL-ANCHOR (`docs/AXIOM_DESIGN_FirstAnchor.md`): create this
    /// wallet's OWN first, key-anchored state before it ever receives. Only for a
    /// wallet with NO history (else `WalletAlreadyAnchored`). User-initiated —
    /// an app offers it as "Secure this address" BEFORE the address is shared,
    /// never silently at creation. Returns true when k-witnessed + registered.
    pub fn initial_anchor(&self) -> FfiResult<bool> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };
        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        Ok(axiom_sdk::heal::initial_anchor(&mut g, &nabla, &cfg)?)
    }

    pub fn hal_reanchor(&self) -> FfiResult<bool> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };

        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let committed = axiom_sdk::heal::hal_reanchor(&mut g, &nabla, &cfg)?;

        // Refresh the hibernation cache so the UI's next poll sees the
        // freshly-set deadline without waiting for a try_lock window.
        self.cache_hibernation_until.store(
            g.hibernation_until(),
            std::sync::atomic::Ordering::Relaxed,
        );

        Ok(committed)
    }

    /// YPX-022 RECALL — serde-CBOR of the most recent send()'s tx, for feeding recall().
    /// Session-only cache; for any older send use `retained_send_tx_cbor` (the
    /// durable per-txid Send Proof store every Mac send writes).
    pub fn last_send_tx_cbor(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap().last_send_tx_cbor().map(|b| b.to_vec())
    }

    /// YPX-022 (repurpose) — the exact canonical Transaction CBOR of a past
    /// send, read from the durable Send Proof store
    /// (`send_proofs/{txid}.cbor`, written eagerly by every `send_with_proof`).
    /// This is the `recall()` argument for a send from ANY session — the
    /// recall retracts a COMPLETED send, so the tx must be the completed
    /// send's own signed bytes (Nabla recomputes the txid from them).
    /// `None` when no proof was retained for that txid.
    pub fn retained_send_tx_cbor(&self, txid_hex: String) -> Option<Vec<u8>> {
        let g = self.inner.lock().unwrap();
        let raw = axiom_sdk::export_send_proof(&g, &txid_hex).ok()?;
        let rec: axiom_sdk_core::send_proof::RetainedSend =
            ciborium::from_reader(raw.as_slice()).ok()?;
        Some(rec.transaction_cbor)
    }

    /// YPX-022 (repurpose) — enquire a txid's settlement status at Nabla
    /// (`query-txid`, read-only, no wallet state touched). Network call —
    /// run off the main thread. `None` when no Nabla node responded or the
    /// txid_hex is malformed. Drives the Sent-payments surface (sender) and
    /// the held-cheque retract notice (receiver).
    pub fn txid_status(&self, txid_hex: String) -> Option<TxidStatusRow> {
        axiom_sdk::ensure_setup().ok()?;
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let q = axiom_sdk::nabla::query_txid(&nabla, &[], &txid_hex)?;
        Some(TxidStatusRow {
            status: q.status,
            claim_status: q.claim_status,
            nabla_tick: q.nabla_tick,
            completion_tick: q.completion_tick.unwrap_or(0),
        })
    }

    /// YPX-022 — this wallet's recall bookkeeping rows (initiated recalls +
    /// whether each completed). KnownIssue #15 pattern: try_lock + cache so a
    /// UI poll never blocks a witness round.
    pub fn recall_records(&self) -> Vec<RecallRecordRow> {
        match self.inner.try_lock() {
            Ok(g) => {
                let rows: Vec<RecallRecordRow> = g.recall_records().iter().map(|r| {
                    RecallRecordRow {
                        recalled_txid_hex: hex::encode(r.recalled_txid),
                        amount: r.amount,
                        recall_tick: r.recall_tick,
                        completed: r.recall_cheque_id.is_some(),
                    }
                }).collect();
                *self.cache_recall_records.lock().unwrap() = rows.clone();
                rows
            }
            Err(_) => self.cache_recall_records.lock().unwrap().clone(),
        }
    }

    /// YPX-022 RECALL (repurposed 2026-07-07) — RETRACT a COMPLETED but
    /// UNDELIVERED payment: a send that reached 3-of-3 and debited this
    /// wallet, whose cheque never reached the receiver, and which the
    /// receiver has NOT redeemed. `send_tx_cbor` = the completed send's own
    /// canonical Transaction CBOR (`retained_send_tx_cbor` /
    /// `last_send_tx_cbor`).
    ///
    /// Two-phase at Nabla (§2.2.1): this call first opens a RESERVATION
    /// (the cheque STAYS redeemable; the receiver keeps priority — a redeem
    /// that finalizes during the reservation WINS and the recall aborts
    /// cleanly), then the witnessed recall self-send COMMITS at
    /// hibernation-entry — the point of no return. The SDK ENQUIRES first
    /// (query-txid) and surfaces the legible refusals — already-redeemed /
    /// already-recalled / nothing-to-recall / too-early / too-late — BEFORE
    /// spending the consume-once. Eligibility (§2.1): completion-registered
    /// + NotRedeemed + aged into the recall window + OODS-healthy.
    /// Returns true when witnessed (wallet now hibernating; complete later
    /// via `recall_complete`); refusals error with the server's sentence,
    /// wallet untouched.
    pub fn recall(&self, send_tx_cbor: Vec<u8>) -> FfiResult<bool> {
        let completed_send_tx: axiom_core_logic::types::Transaction =
            ciborium::from_reader(send_tx_cbor.as_slice()).map_err(|e|
                axiom_sdk_core::errors::SdkError::fatal(
                    axiom_sdk_core::errors::ErrorCode::InternalError,
                    format!("recall: bad send_tx CBOR: {}", e)))?;
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let committed = axiom_sdk::heal::recall(&mut g, &nabla, &cfg, &completed_send_tx)?;
        self.cache_hibernation_until.store(
            g.hibernation_until(),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(committed)
    }

    /// YPX-020 HAL — COMPLETE the re-anchor and END hibernation
    /// (`docs/AXIOM_YPX-020_HAL.md` §7, binary model).
    ///
    /// Hibernation is a BINARY flag, not a clock: after `hal_reanchor()`
    /// the wallet is hibernating and Core hard-rejects every tx EXCEPT
    /// this completion and a restart `hal_reanchor()`. It does NOT clear
    /// on a timer — only by completing. `hal_complete()` is the `X → X'`
    /// completion self-send Core accepts while hibernating; on commit the
    /// produced state carries `hibernation_until = 0`, the SDK clears the
    /// local flag, and Nabla drops the SMT hibernation entry + gossips
    /// the clear mesh-wide. The three completion cases (success / window
    /// lapsed / retry) all route through this one call; "restart HAL" is
    /// another `hal_reanchor()`.
    ///
    /// Client-initiated and explicit — the SDK NEVER fires it
    /// autonomously (CLAUDE.md §14); the app's "Finish recovery" action
    /// invokes it. Single-flight via the same `inner` lock as every other
    /// broadcast.
    ///
    /// Returns `Ok(true)` when k-witnessed and committed — the wallet is
    /// now UN-hibernated (`hibernation_until()` returns to 0; the UI's
    /// next poll drops the frozen state and re-enables Send/Redeem).
    /// Returns `Ok(false)` when not enough fresh validators witnessed it
    /// (retryable — call again, or re-enter HAL via `hal_reanchor()`).
    ///
    /// Mirrors `hal_reanchor()`'s config assembly: validators / Nabla
    /// addresses are filled from the SDK runtime, SMTP delivery is the
    /// external carrier's job (CLAUDE.md §8).
    /// YPX-022 RECALL (repurposed) — complete the retract: redeem the
    /// Lambda-built recall cheque (the retracted payment's amount, delivered
    /// to this wallet's own inbox), which credits the recovered balance AND
    /// clears hibernation (the shared HAL completion — redeem pending
    /// self-cheques). Call after the convergence window. Returns false if the
    /// recall cheque hasn't arrived yet (retryable). §2.2.2: Core CL5 accepts
    /// this hibernation-exit redeem only under a verified-healthy OODS
    /// reading — E_OODS_UNHEALTHY_RETRY means wait and retry (liveness-only,
    /// never a fund reject).
    pub fn recall_complete(&self) -> FfiResult<bool> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);
        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let committed = axiom_sdk::heal::recall_complete(&mut g, &nabla, &cfg)?;
        self.cache_hibernation_until.store(
            g.hibernation_until(),
            std::sync::atomic::Ordering::Relaxed,
        );
        Ok(committed)
    }

    pub fn hal_complete(&self) -> FfiResult<bool> {
        let mut g = self.inner.lock().unwrap();
        let from_email = g.email().to_string();
        let dir = g.dir().to_string();
        let maildir_path = format!("{}/maildir", dir);

        let cfg = axiom_sdk::heal::HealConfig {
            from_email,
            maildir_path,
            validators: Vec::new(),
            nabla_tcp_addresses: Vec::new(),
            nabla_http_addresses: Vec::new(),
        };

        // SMTP delivery handled by external carrier (CLAUDE.md §8).
        let nabla = axiom_sdk::TcpNablaTransport::new();
        let committed = axiom_sdk::heal::hal_complete(&mut g, &nabla, &cfg)?;

        // Refresh the hibernation cache so the UI's next poll sees the
        // cleared flag (0 on a committed completion) without waiting for a
        // try_lock window.
        self.cache_hibernation_until.store(
            g.hibernation_until(),
            std::sync::atomic::Ordering::Relaxed,
        );

        Ok(committed)
    }

    /// Recent transaction history. Returns up to `limit` records,
    /// newest first. Drives the Activity view's table.
    ///
    /// Records are wallet-local — written by the SDK after each
    /// successful send / redeem / heal / burn / genesis. No network
    /// involvement; pure on-disk read.
    pub fn history(&self, limit: u32) -> Vec<TxHistoryRow> {
        // KnownIssue #15 pattern: try_lock + Vec cache.
        //
        // Cache strategy: the live path fetches with the caller's
        // `limit` AND stores the result whole. On contention, we
        // serve from cache, truncated to the caller's `limit`. If
        // the cache is shorter than `limit` (e.g. the UI previously
        // asked for 5 and now wants 50 mid-send), the caller gets
        // what's there — better than blocking the witness round.
        // Next non-contended call refreshes with the larger limit.
        let filter = axiom_sdk_core::types::HistoryFilter {
            tx_type: None,
            limit: Some(limit),
        };
        match self.inner.try_lock() {
            Ok(g) => {
                let records = match g.history(filter) {
                    Ok(v) => v,
                    Err(_) => return Vec::new(),
                };
                // Tier addresses for the airdrop self-send discriminator.
                let my_tier_addrs: Vec<String> = g
                    .all_addresses()
                    .map(|v| v.into_iter().map(|(a, _, _, _)| a).collect())
                    .unwrap_or_default();
                let v: Vec<TxHistoryRow> = records.into_iter()
                    .map(|r| build_history_row(r, &my_tier_addrs))
                    .collect();
                *self.cache_history.lock().unwrap() = v.clone();
                v
            }
            Err(_) => {
                let cache = self.cache_history.lock().unwrap();
                cache.iter().take(limit as usize).cloned().collect()
            }
        }
    }

    /// Scan `<wallet.dir()>/maildir/inbox/new/` for cheque payloads
    /// addressed to one of this wallet's 7 tier addresses, dedupe by
    /// validator, and store each pending bundle under
    /// `<wallet.dir()>/cheques/`. Returns the number of new bundles
    /// stored (0 means nothing inbound, or everything seen already).
    ///
    /// Idempotent and inexpensive — safe to call on every UI refresh
    /// tick. Cheques meant for OTHER wallets are left untouched in
    /// `inbox/new/`; non-cheque emails (e.g. witness responses
    /// consumed by send) are likewise untouched.
    pub fn recv(&self) -> FfiResult<u32> {
        // KnownIssue #15 pattern (mac-beachball-during-broadcast):
        // try_lock + skip. recv() is wired to ReceiveView's 3-second
        // Timer.scheduledTimer on the main RunLoop, so a blocking
        // lock here freezes the UI for the entire duration of any
        // in-flight send/redeem/heal that holds the wallet lock
        // (5-30s of beachball per FATMAMA witness round).
        //
        // Skipping on contention is safe — recv() is the inbox
        // drain: if it can't run this tick because a broadcast is
        // mid-flight, the .eml files stay in inbox/new/ and the
        // NEXT tick (3s later) drains them. No mail is lost; the
        // user just sees newly-arrived cheques after the in-flight
        // op completes. The blocking call was wrong: there's no
        // value in main-thread-blocking for a Timer tick.
        match self.inner.try_lock() {
            Ok(mut g) => {
                let maildir_path = format!("{}/maildir", g.dir());
                let new_cheques = g.recv(&maildir_path)?;
                Ok(new_cheques.len() as u32)
            }
            Err(_) => Ok(0),
        }
    }

    /// List pending (unredeemed) cheque bundles in the inbox, with
    /// each entry decorated for the Receive view's row table:
    /// last-known §4.6 verify status (CLEAN / SCARRED / REJECTED /
    /// LOADING), sender's tier decoded from their address.
    ///
    /// Returns the bundles in insertion order (most recent first
    /// would be ideal but the underlying store is currently
    /// dictionary-ordered — sorting by `created_at` happens on the
    /// Swift side for now).
    pub fn list_pending_cheque_bundles(&self) -> Vec<ChequeBundleRow> {
        // KI#15 v2: try_lock + cache. Mac wallet's Receive view
        // polls this; without the cache it beachballs the whole
        // UI for the duration of an in-flight `send()`.
        match self.inner.try_lock() {
            Ok(g) => {
                let cheques = match g.list_cheques(
                    axiom_sdk_core::types::ChequeStatus::Pending,
                ) {
                    Ok(v) => v,
                    Err(_) => return Vec::new(),
                };
                // The wallet's own tier addresses — used to flag the genesis
                // airdrop cheque (a self-send of GENESIS_CLAIM_AMOUNT), so the
                // Receive view can label it "airdrop" instead of a generic
                // self-sender. Mirrors redeem.rs's `my_tier_addresses` +
                // is_airdrop_replay self-send/amount discriminator.
                let my_tier_addrs: Vec<String> = g
                    .all_addresses()
                    .map(|v| v.into_iter().map(|(a, _, _, _)| a).collect())
                    .unwrap_or_default();
                let v: Vec<ChequeBundleRow> = cheques.into_iter().map(|c| {
                    let (display_status, display_reason) = interpret_verify_status(
                        g.cheque_verify_status(&c.cheque_id),
                    );
                    let tier_display_name = axiom_sdk_core::wallet_id_decode_tier(&c.sender)
                        .map(|(_, _, name)| name.to_string());
                    // Genesis/airdrop = a self-send (sender is one of MY tier
                    // addresses) of exactly GENESIS_CLAIM_AMOUNT. TX_HEAL/HAL
                    // self-cheques carry a different (dust) amount, so the amount
                    // clause gates this to the airdrop only (same as Core CL5).
                    let is_genesis_airdrop = c.amount
                        == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT
                        && my_tier_addrs.iter().any(|a| a == &c.sender);
                    ChequeBundleRow {
                        cheque_id: c.cheque_id,
                        sender: c.sender,
                        amount: c.amount,
                        created_at: c.created_at,
                        reference: c.reference,
                        display_status,
                        display_reason,
                        tier_display_name,
                        signature_count: c.signature_count,
                        required_k: c.required_k,
                        is_genesis_airdrop,
                    }
                }).collect();
                *self.cache_pending_bundles.lock().unwrap() = v.clone();
                v
            }
            Err(_) => self.cache_pending_bundles.lock().unwrap().clone(),
        }
    }

    /// All 7 tier addresses for this wallet — Ark / Standard / A+ /
    /// Secure / Secure+ / AAA / AAA+. Drives the Receive view's
    /// tier picker so the user can choose which address to share
    /// (the address itself encodes (k, proof_type) — sender cannot
    /// override the security level, see YP §6.3).
    pub fn all_addresses(&self) -> FfiResult<Vec<TierAddress>> {
        // KI#15 v2: try_lock + cache. The 7 tier addresses derive
        // deterministically from the wallet's keypair so the cache
        // is effectively immutable after construction; we still
        // refresh on the live path for safety.
        match self.inner.try_lock() {
            Ok(g) => {
                let raw = g.all_addresses()?;
                let v: Vec<TierAddress> = raw.into_iter().map(|(addr, k, proof_type, name)| TierAddress {
                    address: addr,
                    k: k as u32,
                    proof_type: proof_type as u32,
                    display_name: name.to_string(),
                }).collect();
                *self.cache_all_addresses.lock().unwrap() = v.clone();
                Ok(v)
            }
            Err(_) => Ok(self.cache_all_addresses.lock().unwrap().clone()),
        }
    }

    /// Number of pending cheque bundles in the inbox awaiting redeem.
    /// Drives the Overview view's "Incoming · N bundles pending"
    /// indicator and the sidebar `Receive` badge.
    pub fn pending_cheque_count(&self) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        match self.inner.try_lock() {
            Ok(g) => {
                let v = match g
                    .list_cheques(axiom_sdk_core::types::ChequeStatus::Pending)
                {
                    Ok(cheques) => cheques.len() as u32,
                    Err(_) => 0,
                };
                self.cache_pending_cheque_count.store(v, Relaxed);
                v
            }
            Err(_) => self.cache_pending_cheque_count.load(Relaxed),
        }
    }

    /// Return the 32-byte wallet_secret (YP §31.9) as uppercase hex.
    ///
    /// SENSITIVE. The UI should only display this during the
    /// onboarding backup ceremony or in an explicit "show secret"
    /// flow gated by re-entering the wallet_key. Anyone with these
    /// bytes can claim incoming cheques addressed to this wallet.
    ///
    /// Hex string format chosen over raw bytes because uniffi's
    /// Swift mapping for `Vec<u8>` produces `[UInt8]` which is awkward
    /// to render — hex is what the UI displays anyway. The Swift
    /// code groups the 64 hex chars into the 8x4 cell layout of the
    /// backup screen.
    pub fn wallet_secret_hex(&self) -> String {
        let g = self.inner.lock().unwrap();
        hex_upper(g.wallet_secret())
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02X}", b));
    }
    s
}

/// Lenient hex decoder for recovery-flow input — strips whitespace
/// and case-folds, returns `None` on any malformed input. Treats
/// the typical paper-backup formats (`AB CD EF` groups, line breaks)
/// as valid since the user transcribed it manually.
fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let stripped: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if !stripped.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(stripped.len() / 2);
    let bytes = stripped.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Walk a cheque bundle CBOR (loaded from
/// `<wallet.dir()>/cheques/<id>.cbor`) and pull the carrier_address
/// strings from each cheque's witness_sig set, returning local-part
/// validator ids for S-ABR overlap selection on first-time receivers.
///
/// Bundle shape (per `axiom_sdk_core::recv::extract_cheque_from_value`):
///
///   { "cheques": [
///       { "cheque": {...}, "witness_sigs": [
///           { "carrier_address": "alpha@axiom", ... },
///           ...
///       ]},
///       ...
///   ], ... }
///
/// Returns the deduplicated set of validator_ids
/// (= `blake3(sphincs_pk)`) from a cheque bundle's `witness_sigs`.
/// Empty vec when the bundle file is missing or has unexpected shape;
/// the redeem path treats that case as "no overlap hint, fall back to
/// blacklist + random selection".
fn extract_cheque_signer_ids(wallet_dir: &str, cheque_id: &str) -> Option<Vec<[u8; 32]>> {
    use std::fs;
    let safe_id = cheque_id.replace([':', '/'], "_");
    let path = format!("{}/cheques/{}.cbor", wallet_dir, safe_id);
    let data = fs::read(&path).ok()?;
    let val: ciborium::Value = ciborium::from_reader(data.as_slice()).ok()?;
    let map = val.as_map()?;
    let cheques = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("cheques"))
        .and_then(|(_, v)| v.as_array())?;

    let mut out: Vec<[u8; 32]> = Vec::new();
    for c in cheques {
        let cmap = match c.as_map() { Some(m) => m, None => continue };
        let sigs = match cmap.iter()
            .find(|(k, _)| k.as_text() == Some("witness_sigs"))
            .and_then(|(_, v)| v.as_array())
        {
            Some(s) => s,
            None => continue,
        };
        for sig in sigs {
            let smap = match sig.as_map() { Some(m) => m, None => continue };
            let vid_val = match smap.iter()
                .find(|(k, _)| k.as_text() == Some("validator_id"))
                .map(|(_, v)| v)
            {
                Some(v) => v,
                None => continue,
            };
            // Validator_id may be encoded as a CBOR bytes blob OR as an
            // array of 32 integers depending on the serde encoder. Accept
            // either shape.
            let id: [u8; 32] = if let Some(b) = vid_val.as_bytes() {
                if b.len() != 32 { continue; }
                let mut a = [0u8; 32]; a.copy_from_slice(b); a
            } else if let Some(arr) = vid_val.as_array() {
                if arr.len() != 32 { continue; }
                let mut a = [0u8; 32];
                let mut ok = true;
                for (i, x) in arr.iter().enumerate() {
                    match x.as_integer().and_then(|n| u8::try_from(i128::from(n)).ok()) {
                        Some(b) => a[i] = b,
                        None => { ok = false; break; }
                    }
                }
                if !ok { continue; }
                a
            } else {
                continue;
            };
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    Some(out)
}

/// Walk the FACT chain CBOR and return one `ScarLinkRow` per scarred
/// link (where `nabla_confirmation` is missing or null). Mirrors the
/// shape of `axiom_sdk::heal::find_first_scar` but returns every
/// scar instead of just the oldest, and exposes them as uniffi-
/// safe records.
fn extract_scarred_links(fact_chain_bytes: &[u8]) -> Vec<ScarLinkRow> {
    let val: ciborium::Value = match ciborium::from_reader(fact_chain_bytes) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let map = match val.as_map() { Some(m) => m, None => return Vec::new() };
    let links_val = match map.iter().find(|(k, _)| k.as_text() == Some("links")) {
        Some((_, v)) => v,
        None => return Vec::new(),
    };
    let links = match links_val.as_array() { Some(a) => a, None => return Vec::new() };

    let mut out: Vec<ScarLinkRow> = Vec::new();
    for (idx, link) in links.iter().enumerate() {
        let lmap = match link.as_map() { Some(m) => m, None => continue };
        let conf = lmap.iter().find(|(k, _)| k.as_text() == Some("nabla_confirmation"));
        let is_scarred = conf.map(|(_, v)| v.is_null()).unwrap_or(true);
        if !is_scarred { continue; }

        let tx_id: Vec<u8> = lmap.iter()
            .find(|(k, _)| k.as_text() == Some("tx_id"))
            .and_then(|(_, v)| {
                v.as_bytes().map(|b| b.to_vec())
                    .or_else(|| v.as_array().map(|a| a.iter()
                        .filter_map(|x| x.as_integer().and_then(|i| u8::try_from(i128::from(i)).ok()))
                        .collect()))
            })
            .unwrap_or_default();
        let amount = lmap.iter()
            .find(|(k, _)| k.as_text() == Some("amount"))
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| u64::try_from(i128::from(i)).ok())
            .unwrap_or(0);

        if tx_id.is_empty() && amount == 0 { continue; }

        out.push(ScarLinkRow {
            link_index: idx as u32,
            txid_hex: hex_upper(&tx_id),
            amount,
            is_scarred: true,
        });
    }
    out
}


// ── Onboarding: pair creation ─────────────────────────────────────

/// Create a Normal + Ark wallet pair (the default onboarding step 4).
///
/// `pair_name` is the user-visible label that goes on the tab strip
/// (e.g. "Personal"). The two underlying wallets are created at
/// `<parent_dir>/<pair_name>-normal/` and `<parent_dir>/<pair_name>-ark/`,
/// both with the same `wallet_key` (per-pair shared, option (a) from
/// the onboarding-flow decision) but distinct keypairs and
/// wallet_secrets.
///
/// Returns `(normal, ark)` — both wallets opened with the lock held.
/// Caller closes them when done with the onboarding session.
#[uniffi::export]
fn create_wallet_pair(
    pair_name: String,
    email: String,
    wallet_key: String,
    parent_dir: String,
) -> FfiResult<CreatedPair> {
    let (normal, ark) = CoreWallet::create_pair(
        &pair_name,
        &email,
        &wallet_key,
        &parent_dir,
        AppStorage::plain(),
        DesktopPlatform::new(),
        DesktopPlatform::new(),
    )?;
    Ok(CreatedPair {
        normal: std::sync::Arc::new(wrap_axiom_wallet(normal)),
        ark: std::sync::Arc::new(wrap_axiom_wallet(ark)),
    })
}

/// Like `create_wallet_pair`, but seals both keystores at rest under `cipher`
/// (the app's Keychain-backed cipher). Both wallets in the pair share the one
/// cipher; only their `wallet.axiom` files are encrypted.
#[uniffi::export]
fn create_wallet_pair_encrypted(
    pair_name: String,
    email: String,
    wallet_key: String,
    parent_dir: String,
    cipher: std::sync::Arc<dyn WalletCipher>,
) -> FfiResult<CreatedPair> {
    let (normal, ark) = CoreWallet::create_pair(
        &pair_name,
        &email,
        &wallet_key,
        &parent_dir,
        AppStorage::ciphered(cipher),
        DesktopPlatform::new(),
        DesktopPlatform::new(),
    )?;
    Ok(CreatedPair {
        normal: std::sync::Arc::new(wrap_axiom_wallet(normal)),
        ark: std::sync::Arc::new(wrap_axiom_wallet(ark)),
    })
}

/// Build an `AxiomWallet` around a freshly-constructed `CoreWallet`,
/// cloning the wallet's send-progress atomic handles so the FFI can
/// expose them without locking the outer Mutex.
fn wrap_axiom_wallet(inner: CoreWallet<AppStorage, DesktopPlatform>) -> AxiomWallet {
    use std::sync::atomic::{AtomicU32, AtomicU64};
    let (responded, expected_k, started_at) = inner.send_progress_handles();
    let cancel_requested = inner.send_cancel_handle();
    // Seed the display cache from the freshly-opened wallet so a read
    // that races an immediate send still returns real values, not zeros.
    let seed_balance = inner.balance();
    let seed_seq = inner.wallet_seq();
    let seed_links = inner.fact_link_count() as u32;
    let seed_scars = inner.count_fact_scars();
    let seed_garbage = inner.garbage_state_ids().len() as u32;
    let seed_pending = inner
        .list_cheques(axiom_sdk_core::types::ChequeStatus::Pending)
        .map(|c| c.len() as u32)
        .unwrap_or(0);
    let seed_has_pending_genesis = inner
        .pending_registrations()
        .iter()
        .any(|e| e.is_genesis_claim);
    let seed_hibernation = inner.hibernation_until();
    // Tier addresses — used by the history seed (airdrop discriminator) AND the
    // pending-bundle seed below; compute once.
    let seed_tier_addrs: Vec<String> = inner
        .all_addresses()
        .map(|v| v.into_iter().map(|(a, _, _, _)| a).collect())
        .unwrap_or_default();
    // Seed the Vec-typed caches too (KnownIssue #15). A reasonable
    // default `limit` for history — UI callers ask for 5–50 today;
    // 100 covers the common cases without burning memory.
    let seed_history: Vec<TxHistoryRow> = inner
        .history(axiom_sdk_core::types::HistoryFilter {
            tx_type: None,
            limit: Some(100),
        })
        .map(|recs| recs.into_iter().map(|r| build_history_row(r, &seed_tier_addrs)).collect())
        .unwrap_or_default();
    let seed_witness_ids: Vec<String> = inner.last_receipt()
        .map(|bytes| axiom_sdk_core::extract_witness_validator_ids(bytes)
            .iter().map(hex::encode).collect())
        .unwrap_or_default();
    let seed_scarred_links: Vec<ScarLinkRow> = inner.fact_chain()
        .map(extract_scarred_links)
        .unwrap_or_default();
    let seed_pending_bundles: Vec<ChequeBundleRow> = inner
        .list_cheques(axiom_sdk_core::types::ChequeStatus::Pending)
        .map(|cheques| {
            cheques.into_iter().map(|c| {
                let (display_status, display_reason) = interpret_verify_status(
                    inner.cheque_verify_status(&c.cheque_id),
                );
                let tier_display_name = axiom_sdk_core::wallet_id_decode_tier(&c.sender)
                    .map(|(_, _, name)| name.to_string());
                let is_genesis_airdrop = c.amount
                    == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT
                    && seed_tier_addrs.iter().any(|a| a == &c.sender);
                ChequeBundleRow {
                    cheque_id: c.cheque_id,
                    sender: c.sender,
                    amount: c.amount,
                    created_at: c.created_at,
                    reference: c.reference,
                    display_status,
                    display_reason,
                    tier_display_name,
                    signature_count: c.signature_count,
                    required_k: c.required_k,
                    is_genesis_airdrop,
                }
            }).collect()
        })
        .unwrap_or_default();
    let seed_all_addresses: Vec<TierAddress> = inner.all_addresses()
        .map(|raw| raw.into_iter().map(|(addr, k, proof_type, name)| TierAddress {
            address: addr,
            k: k as u32,
            proof_type: proof_type as u32,
            display_name: name.to_string(),
        }).collect())
        .unwrap_or_default();
    let seed_recall_records: Vec<RecallRecordRow> = inner.recall_records().iter()
        .map(|r| RecallRecordRow {
            recalled_txid_hex: hex::encode(r.recalled_txid),
            amount: r.amount,
            recall_tick: r.recall_tick,
            completed: r.recall_cheque_id.is_some(),
        })
        .collect();
    let cached_name = inner.name().to_string();
    let cached_email = inner.email().to_string();
    let cached_address = inner.address().unwrap_or_default();
    AxiomWallet {
        inner: Mutex::new(inner),
        progress_responded: responded,
        progress_expected_k: expected_k,
        progress_started_at: started_at,
        cancel_requested,
        cache_balance: AtomicU64::new(seed_balance),
        cache_wallet_seq: AtomicU64::new(seed_seq),
        cache_fact_link_count: AtomicU32::new(seed_links),
        cache_fact_scar_count: AtomicU32::new(seed_scars),
        cache_garbage_count: AtomicU32::new(seed_garbage),
        cache_pending_cheque_count: AtomicU32::new(seed_pending),
        cache_has_pending_genesis_registration: std::sync::atomic::AtomicBool::new(
            seed_has_pending_genesis,
        ),
        cache_hibernation_until: AtomicU64::new(seed_hibernation),
        cache_history: Mutex::new(seed_history),
        cache_last_witness_ids: Mutex::new(seed_witness_ids),
        cache_scarred_links: Mutex::new(seed_scarred_links),
        cache_pending_bundles: Mutex::new(seed_pending_bundles),
        cache_recall_records: Mutex::new(seed_recall_records),
        cache_all_addresses: Mutex::new(seed_all_addresses),
        cached_name,
        cached_email,
        cached_address,
    }
}

/// Result of `create_wallet_pair`. Two opaque wallet handles, both
/// already locked + persisted.
#[derive(uniffi::Record)]
pub struct CreatedPair {
    pub normal: std::sync::Arc<AxiomWallet>,
    pub ark: std::sync::Arc<AxiomWallet>,
}

/// Result of `wallet.claim_genesis_full()` — the genesis-claim REQUEST
/// leg (send + recv). The k-signed genesis cheque is left PENDING; the
/// wallet is NOT yet funded. Credit the balance by redeeming
/// `pending_cheque_id` with a normal `redeem()` — the app decides when
/// (2-step), or auto-redeems on return for a one-shot UX. See
/// `docs/AXIOM_DESIGN_SelfTransactions.md`.
#[derive(Clone, uniffi::Record)]
pub struct ClaimGenesisResultRow {
    /// Genesis self-send txid, hex-encoded.
    pub txid: String,
    /// The k-signed genesis cheque now in the wallet's pending store,
    /// ready to redeem (`id = "{txid}:{sender_wallet_id}"`). Empty only
    /// on the race where the bundle was removed out from under the wait.
    pub pending_cheque_id: String,
    /// `"confirmed"` (Nabla register succeeded, FACT chain clean),
    /// `"pending"` (Nabla register failed → FACT chain scarred,
    /// call `heal()` later), or `"skipped"` (no Nabla addresses).
    pub registration: String,
}

/// One row of `AxiomWallet.ark_pending_status()` — an un-settled offline
/// Ark leg and where it stands in the ordinary registration lifecycle.
#[derive(Clone, uniffi::Record)]
pub struct ArkPendingRow {
    /// Opaque identifier to pass to `ark_discard`. A `txid_hex` for a
    /// send record; the cheque id (or the trade `txid_hex` if the bundle
    /// has not landed yet) for a redeem record.
    pub id: String,
    /// `"send"` (sender-side settle queue) or `"redeem"` (receiver-side).
    pub kind: String,
    /// `"cleared"` | `"pending"` | `"bundle_received"` | `"rejected"`.
    /// Only `"rejected"` is a candidate for `ark_discard`.
    pub status: String,
}

/// One entry of the wallet's local supplemental-registration queue
/// (YP-SDK §8.4.0). Returned by `AxiomWallet.pending_registrations()`.
///
/// **An entry here is normal, not broken.** Every tx is scarred until
/// registration; registration CLEARS the scar, it does not confer
/// validity (k=3 witness did that at send time).
///
/// **The queue is strictly ordered.** Nabla holds exactly one head per
/// wallet, so entry N+1 cannot land before entry N — which is why
/// `is_head` exists: retrying a non-head entry cannot succeed until the
/// head resolves. The UI must say so rather than letting the user fire a
/// retry that is guaranteed to fail.
#[derive(Clone, uniffi::Record)]
pub struct PendingRegistrationRow {
    /// Hex-encoded 32-byte txid. This is the handle for
    /// `complete_registration` and the burn target for `burn_scars`.
    pub txid: String,
    /// Gross amount in atoms, joined from the wallet's own history by
    /// txid. `0` when no history row matches (the entry is still
    /// listed — a missing amount must never hide a queued registration).
    pub amount: u64,
    /// True when the amount above was actually found in history, so the
    /// UI can render "unknown" instead of a misleading 0.00 AXC.
    pub amount_known: bool,
    /// Unix seconds the entry was created. Sweep order is this, ascending.
    pub created_at: u64,
    /// Retry attempts so far, including the initial failure that created
    /// the entry.
    pub attempts: u32,
    /// Unix seconds of the most recent attempt.
    pub last_attempt_at: u64,
    /// Unix seconds when this entry next becomes eligible, i.e.
    /// `last_attempt_at + backoff_seconds(attempts)`. Backoff schedule is
    /// 1s, 5s, 30s, 5m, 30m, then 1h.
    pub next_retry_at: u64,
    /// True when `next_retry_at` has already passed.
    pub is_ready_for_retry: bool,
    /// True for the oldest entry — the ONLY one that can currently
    /// register. Everything else is head-of-line blocked behind it.
    pub is_head: bool,
    /// True if this was a genesis claim (retried via the genesis
    /// register path rather than the normal one).
    pub is_genesis_claim: bool,
}

/// Result of `AxiomWallet.complete_pending_registrations()` — the ordered
/// sweep across the whole queue. Mirrors `RegistrationSweepSummary`.
#[derive(Clone, uniffi::Record)]
pub struct RegistrationSweepRow {
    /// Entries actually attempted (throttled ones are not counted here).
    pub attempted: u32,
    /// Entries that registered and were dropped from the queue.
    pub succeeded: u32,
    /// Entries that failed transiently and stay queued with bumped
    /// attempts. The sweep STOPS at the first of these — everything
    /// behind it is blocked by ordering, not by its own failure.
    pub still_pending: u32,
    /// KI#124 — txid hexes the mesh refused as a CONFLICTING state
    /// transition: that state was consumed by a different tx, so the entry
    /// can never register. The sweep DROPS these (head-of-line unblock), so
    /// they leave the queue without landing in `succeeded`. The UI must say
    /// so; otherwise an entry vanishes and "nothing left waiting" reads as
    /// success. Added on the 2026-09-11 restore (the summary gained the
    /// field while the wrappers were missing).
    pub permanent_conflicts: Vec<String>,
    /// Entries whose backoff window had not elapsed.
    pub skipped_throttled: u32,
    /// Entries abandoned because no Nabla addresses were configured.
    pub skipped_no_nabla: u32,
}

/// Snapshot of the wallet's live send-progress counters. Returned by
/// `AxiomWallet.send_progress()`; absent when no broadcast is in
/// flight. Drives the SignModal's per-witness chip-strip animation
/// while a send is running.
#[derive(Clone, uniffi::Record)]
pub struct AppSendProgress {
    /// Validators that have returned a `witness_signature` so far.
    /// Monotonically increasing within a round; reset to 0 when
    /// `SendMachine` begins the next broadcast.
    pub responded: u32,
    /// Required witness count for this send (k). Drives the chip-strip
    /// width; UI shows `<responded> of <expected_k>`.
    pub expected_k: u32,
    /// Unix seconds the round started. UI uses this to compute
    /// elapsed locally; the round is considered "in flight" iff this
    /// value is non-zero.
    pub started_at_secs: u64,
}

/// One recovery action from `AxiomWallet.diagnose()`. Mirrors
/// `axiom_sdk_core::types::DiagnoseAction`. The wallet's heal-trigger
/// UI follows these (CLAUDE.md §14) — not a raw scar-count threshold.
#[derive(Clone, uniffi::Record)]
pub struct AppDiagnoseAction {
    /// Verb: `wait` / `register` / `burn` / `heal` / `recv` /
    /// `redeem` / `compress`.
    pub action: String,
    /// Human-readable, UI-displayable reason.
    pub reason: String,
    /// SDK function to call: `heal` / `nabla_register` / `burn` /
    /// `recv` / `redeem` / ...
    pub call: String,
    /// Optional context — txid, cheque_id, validator name, etc.
    pub detail: String,
}

/// Result of `wallet.fund_genesis()` (and eventually `wallet.send()`,
/// once that FFI export lands). Mirrors `axiom_sdk_core::types::SendResult`.
#[derive(Clone, uniffi::Record)]
pub struct SendResultRow {
    /// Transaction ID, hex-encoded.
    pub txid: String,
    /// Number of cheque files validators wrote to the wallet's
    /// outbox during the witness round.
    pub cheques_written: u32,
    /// Wallet balance in atoms after the operation completes.
    pub new_balance: u64,
    /// `"confirmed"` (Nabla register succeeded, FACT chain clean),
    /// `"pending"` (Nabla register failed → FACT chain scarred,
    /// caller should call `heal()` later), or `"skipped"` (no Nabla
    /// addresses configured).
    pub registration: String,
}

/// The sender's scar-consent-paused send (YPX-001 §1.5.1). Mirrors
/// `axiom_sdk::send::PendingScarSend` for the SendView resume banner.
#[derive(Clone, uniffi::Record)]
pub struct PendingScarSendRow {
    /// Txid of the paused tx (passcode-independent), hex-encoded —
    /// what the app shows the user.
    pub txid_hex: String,
    /// Recipient wallet_id from the persisted record.
    pub to: String,
    /// Amount in atoms from the persisted record.
    pub amount: u64,
    /// Reference from the persisted record.
    pub reference: String,
    /// Unix seconds the pause was recorded.
    pub created_at_secs: u64,
    /// False = the wallet moved since the pause; the record is stale
    /// and cannot be re-initiated (start a fresh send instead).
    pub current: bool,
}

/// One scar-consent notification addressed to this wallet (receiver
/// side, YPX-001 §1.5.1). Mirrors
/// `axiom_core_logic::types::ScarConsentNotification`.
#[derive(Clone, uniffi::Record)]
pub struct ScarConsentRow {
    /// Txid of the paused incoming payment, hex-encoded.
    pub txid_hex: String,
    /// Sender's wallet_id.
    pub sender: String,
    /// Receiver's wallet_id (this wallet).
    pub receiver: String,
    /// Amount in atoms.
    pub amount: u64,
    /// Unresolved (non-Ark) links in the sender's provenance.
    pub scar_count: u32,
    /// The 6-digit consent passcode. Displayed large + copyable;
    /// sharing it with the sender out-of-band IS the consent.
    pub passcode: u32,
}

// ── Send Proof (bank-grade send) — additive, SDK-only ───────────────────────

/// Attested facts extracted from a Send Proof during offline verification.
/// Mirrors `axiom_sdk::SendProofVerdict`. The CBOR bundle is THE verifiable
/// object; this is the decoded, verified view for display.
#[derive(Clone, uniffi::Record)]
pub struct SendProofVerdictRow {
    /// Overall result. UI MUST NOT present a certificate when this is false.
    pub valid: bool,
    /// On INVALID, the failing check; `None` when valid.
    pub reason: Option<String>,
    pub txid_hex: String,
    pub sender_wallet_id: String,
    pub receiver_wallet_id: String,
    pub amount: u64,
    /// Signed reference (= hex BLAKE3(message) when a message is bound).
    pub reference: String,
    /// Payment message as UTF-8 (lossy), for display. `None` if no message.
    pub message_utf8: Option<String>,
    /// Raw payment-message bytes, if carried.
    pub message_bytes: Option<Vec<u8>>,
    pub core_id_hex: String,
    pub sdid_hex: String,
    pub witness_count: u64,
}

impl From<axiom_sdk::SendProofVerdict> for SendProofVerdictRow {
    fn from(v: axiom_sdk::SendProofVerdict) -> Self {
        SendProofVerdictRow {
            valid: v.valid,
            reason: v.reason,
            txid_hex: v.txid_hex,
            sender_wallet_id: v.sender_wallet_id,
            receiver_wallet_id: v.receiver_wallet_id,
            amount: v.amount,
            reference: v.reference,
            message_utf8: v.message.as_ref().map(|m| String::from_utf8_lossy(m).into_owned()),
            message_bytes: v.message,
            core_id_hex: v.core_id_hex,
            sdid_hex: v.sdid_hex,
            witness_count: v.witness_count as u64,
        }
    }
}

/// PDF certificate result — the dependency-free PDF (with the CBOR bundle
/// embedded as attachment `send_proof.cbor`). `ok=false` carries a `reason`.
#[derive(Clone, uniffi::Record)]
pub struct SendCertificatePdfRow {
    pub ok: bool,
    pub pdf: Vec<u8>,
    pub reason: Option<String>,
}

impl SendCertificatePdfRow {
    fn err(reason: String) -> Self {
        SendCertificatePdfRow { ok: false, pdf: Vec::new(), reason: Some(reason) }
    }
}

fn opt_arr32(v: Option<Vec<u8>>) -> FfiResult<Option<[u8; 32]>> {
    match v {
        None => Ok(None),
        Some(b) => {
            let arr: [u8; 32] = b.as_slice().try_into().map_err(|_| {
                FfiError::Other {
                    code: "InvalidInput".to_string(),
                    message: "expected 32-byte CoreID/SDID".to_string(),
                    recovery: "None".to_string(),
                    is_wallet_terminal: false,
                }
            })?;
            Ok(Some(arr))
        }
    }
}

/// Offline, deterministic verification of an imported Send Proof CBOR bundle.
/// No network, no clock — the same bytes yield the same verdict anywhere.
/// Pass the published anchor's CoreID/SDID to pin (or `None` to skip a gate).
/// Used by UNCLE Sam to adjudicate an imported proof.
#[uniffi::export]
pub fn verify_send_proof_bytes(
    proof: Vec<u8>,
    expected_core_id: Option<Vec<u8>>,
    expected_sdid: Option<Vec<u8>>,
) -> FfiResult<SendProofVerdictRow> {
    let cid = opt_arr32(expected_core_id)?;
    let sdid = opt_arr32(expected_sdid)?;
    let v = axiom_sdk::verify_send_proof(&proof, cid, sdid)?;
    Ok(v.into())
}

/// Verify an imported proof bundle and, if valid, render its PDF certificate
/// in one call. `ok=false` with a `reason` if invalid (never renders an
/// invalid certificate).
#[uniffi::export]
pub fn certificate_pdf_from_proof(
    proof: Vec<u8>,
    expected_core_id: Option<Vec<u8>>,
    expected_sdid: Option<Vec<u8>>,
) -> SendCertificatePdfRow {
    let cid = match opt_arr32(expected_core_id) {
        Ok(v) => v,
        Err(e) => return SendCertificatePdfRow::err(e.to_string()),
    };
    let sdid = match opt_arr32(expected_sdid) {
        Ok(v) => v,
        Err(e) => return SendCertificatePdfRow::err(e.to_string()),
    };
    let verdict = match axiom_sdk::verify_send_proof(&proof, cid, sdid) {
        Ok(v) => v,
        Err(e) => return SendCertificatePdfRow::err(e.to_string()),
    };
    if !verdict.valid {
        return SendCertificatePdfRow::err(
            verdict.reason.unwrap_or_else(|| "invalid send proof".into()),
        );
    }
    match axiom_sdk::render_send_certificate_pdf(&verdict, &proof) {
        Ok(pdf) => SendCertificatePdfRow { ok: true, pdf, reason: None },
        Err(e) => SendCertificatePdfRow::err(e.to_string()),
    }
}

/// The AUTHORITATIVE, Core-attested Send Proof verdict — produced by running
/// CL12 INSIDE the Core ELF (vs the library `SendProofVerdictRow`). `core_id_hex`
/// is the CoreID of the ELF that produced it; compare to the published canonical
/// CoreID to confirm the verdict came from the real Core.
#[derive(Clone, uniffi::Record)]
pub struct CoreSendProofVerdictRow {
    pub valid: bool,
    pub reason: Option<String>,
    pub txid_hex: String,
    pub core_id_hex: String,
}

impl From<axiom_sdk::CoreSendProofVerdict> for CoreSendProofVerdictRow {
    fn from(v: axiom_sdk::CoreSendProofVerdict) -> Self {
        CoreSendProofVerdictRow {
            valid: v.valid,
            reason: v.reason,
            txid_hex: v.txid_hex,
            core_id_hex: v.core_id_hex,
        }
    }
}

/// AUTHORITATIVE Send Proof verification: runs CL12 INSIDE the Core ELF (via the
/// DMAP-VM) using the SDK runtime's cached canonical ELF — so it rejects a proof
/// whose witnesses cannot prove they are genesis-anchored validators (the forgery
/// the library `verify_send_proof_bytes` misses). The verdict is Core's. No
/// network; no local Core build (uses the bundled canonical ELF — `sdkSetup()`
/// must have run). A malformed bundle returns an error; a decodable-but-rejected
/// bundle returns `valid = false` with a reason.
#[uniffi::export]
pub fn verify_send_proof_core_bytes(proof: Vec<u8>) -> FfiResult<CoreSendProofVerdictRow> {
    let v = axiom_sdk::verify_send_proof_core(&proof, None)?;
    Ok(v.into())
}

/// Normalize an imported file to a Send Proof bundle: if it's a certificate PDF
/// (the wallet's exported `.pdf`, which embeds the bundle), extract the embedded
/// bundle; if it's already a raw `.axproof` / `.cbor` bundle, return it as-is.
/// Lets the verify UIs accept EITHER artifact as a single input, so the
/// certificate PDF can be the one all-in-one file (human-readable + verifiable).
#[uniffi::export]
pub fn proof_bundle_from_any(data: Vec<u8>) -> FfiResult<Vec<u8>> {
    if data.starts_with(b"%PDF") {
        axiom_sdk_core::send_proof::extract_bundle_from_certificate_pdf(&data).ok_or_else(|| {
            FfiError::Other {
                code: "NoEmbeddedProof".to_string(),
                message: "This PDF has no embedded AXIOM proof bundle.".to_string(),
                recovery: "None".to_string(),
                is_wallet_terminal: false,
            }
        })
    } else {
        Ok(data)
    }
}

/// Result of `wallet.redeem()`. Mirrors
/// `axiom_sdk_core::types::RedeemResult`.
#[derive(Clone, uniffi::Record)]
pub struct RedeemResultRow {
    pub txid: String,
    pub new_balance: u64,
    pub registration: String,
    /// `"confirmed"` (FACT link clean) or `"scarred"` (link will need
    /// heal/burn). Driven by §4.6 verify pass + Nabla register outcome.
    pub fact_state: String,
    /// ForkSettlement §4 (R3, KI#221) — `"settled"` | `"settling"` |
    /// `"unvouched"` | `"held"` (§9p) | `"not_queried"`: the settle state of the cheque's
    /// origin in the attestation this redeem carried. Informational only —
    /// whether to wait before redeeming is the APP's policy (RULE 5B).
    pub origin_settlement: String,
    /// Seconds (on the vouching Nabla node's clock) until the origin settles;
    /// `Some` only when `origin_settlement == "settling"`. Until then the
    /// redeem link carries a transient inherited scar that clears by itself;
    /// a send meanwhile returns `ScarSettling` (`RetryAfter:<secs>`).
    pub settles_in_secs: Option<u64>,
    /// Fork Settlement W7e — the register ack's provenance: `"ok"` |
    /// `"settling"` (retry later) | `"held"` | `"not_reported"`. `"held"` =
    /// this payment traces back to a double-spend; `diagnose()` offers the
    /// burn of each held cheque. The SDK never burns (RULE 5B).
    pub provenance: String,
    /// The held cheque txids (hex) when `provenance == "held"`; empty there =
    /// held with no cheque listed (a fork — unburnable — or a > 32-root burn
    /// ledger that burning every scarred link pays down, KI#241 F-9).
    pub held_cheques: Vec<String>,
}

/// ForkSettlement §4 — a cheque origin's settle state (see
/// `RedeemResultRow::origin_settlement`), for the read-only pre-redeem query
/// `AxiomWallet::cheque_origin_settlement`.
#[derive(Clone, uniffi::Record)]
pub struct OriginSettlementRow {
    pub state: String,
    pub settles_in_secs: Option<u64>,
}

/// `OriginSettlement` → (`state`, `settles_in_secs`) — the ONE FFI mapping.
fn origin_settlement_parts(o: axiom_sdk_core::types::OriginSettlement) -> (String, Option<u64>) {
    let (state, secs) = axiom_sdk_core::types::origin_settlement_parts(o);
    (state.into(), secs)
}

/// Per-wallet result of `wallet.rescan_inbox_cur()`. Mirrors
/// `axiom_sdk_core::recv::RescanInboxCurSummary`. UI surfaces
/// the counts in a log pane after the scan completes.
#[derive(Clone, uniffi::Record)]
pub struct RescanInboxCurRow {
    /// Total .eml files walked in maildir/inbox/cur.
    pub scanned: u32,
    /// Cheques newly merged into a bundle (validator wasn't
    /// previously represented). >0 → bundles healed.
    pub ingested: u32,
    /// Cheques skipped — their validator was already in the
    /// matching bundle. Normal on idempotent re-runs.
    pub already: u32,
    /// Files that didn't parse as a cheque (witness_responses,
    /// error responses, unrelated mail).
    pub not_cheque: u32,
    /// Cheques addressed to a different wallet — shouldn't happen
    /// for files in THIS wallet's inbox/cur, defensive count.
    pub not_mine: u32,
    /// Cheques whose txid matches a Redeem entry in wallet history
    /// — bundle was previously redeemed + deleted, MUST be skipped
    /// or the user could replay-redeem. UI should surface a warning
    /// when >0, because >0 means the rescan ALMOST recreated a
    /// stale bundle that the protocol layer wouldn't reliably
    /// reject on a second redeem.
    pub already_redeemed: u32,
}

/// Result of `wallet.heal()`. Mirrors
/// `axiom_sdk_core::types::HealSummary`.
#[derive(Clone, uniffi::Record)]
pub struct HealResultRow {
    /// How many issues the heal pass detected (poisoned committers,
    /// scarred FACT links, pending cheques).
    pub issues_found: u32,
    /// How many of those were resolved this run. Some issues require
    /// retries (e.g. CLARA TX_HEAL after Nabla recovers from gossip
    /// partition); call heal() again later if `healthy == false`.
    pub issues_fixed: u32,
    /// True iff `issues_found == 0` or `issues_found == issues_fixed`
    /// — convenience boolean for the UI's "all clear" indicator.
    pub healthy: bool,
}

/// One scarred FACT link, surfaced for the Activity view's
/// "unresolved scars" section. Order in the returned Vec matches
/// chain order — oldest first.
#[derive(Clone, uniffi::Record)]
pub struct ScarLinkRow {
    /// Position in the FACT chain (0-based). Older links have lower
    /// indices. Useful for "scar #3 of 8 chain links" framing.
    pub link_index: u32,
    /// Transaction id of the scarred link, hex-encoded (no 0x prefix).
    pub txid_hex: String,
    /// Amount associated with the link, atoms.
    pub amount: u64,
    /// True when this link has no `nabla_confirmation`. False values
    /// shouldn't appear in the returned list (the walker filters);
    /// kept on the record for future "show all links" surfaces.
    pub is_scarred: bool,
}

/// One transaction-history row, surfaced to Swift for the Activity
/// view. `tx_type` is one of the strings produced by `tx_type_str`:
/// `"send"`, `"receive"`, `"redeem"`, `"heal"`, `"burn"`,
/// `"genesis"`. Swift switches on the string for icon + color.
#[derive(Clone, uniffi::Record)]
pub struct TxHistoryRow {
    pub txid: String,
    pub tx_type: String,
    /// Gross amount in atoms. For `"redeem"`, this is the cheque face
    /// value; the net credited to the wallet is
    /// `amount - sum(fee_breakdown.amount)`.
    pub amount: u64,
    pub counterparty: String,
    pub timestamp: u64,
    pub reference: Option<String>,
    /// Receiver-pays-only per-validator service fees. Non-empty only
    /// on `"redeem"` rows per the cashier's-cheque model (sender's
    /// `"send"`, `"heal"`, `"burn"` rows carry an empty vec — sender
    /// pays nothing). Bank-statement renderable in the UI: each
    /// entry shows the validator name + atoms earned.
    pub fee_breakdown: Vec<TxFeeShareRow>,
    /// True iff this row is the wallet's genesis/airdrop redeem — a
    /// `"redeem"` of a self-sent cheque (counterparty is one of MY tier
    /// addresses) for exactly `GENESIS_CLAIM_AMOUNT`. Mirrors
    /// `ChequeBundleRow.is_genesis_airdrop` + `redeem.rs::is_airdrop_replay`.
    /// Lets the Activity view label it "Airdrop" instead of "Received from <self>".
    pub is_genesis_airdrop: bool,
}

/// One per-validator fee share on a `TxHistoryRow`, with the
/// validator's display name pre-resolved from the runtime's static
/// `validators.list` parse so the UI doesn't need to do its own
/// lookup. Unknown validator IDs (not present in `validators.list`
/// when this row was queried) fall back to the hex prefix
/// (`"a1b2c3d4…"`) — same convention as the rest of the wallet UI.
#[derive(Clone, uniffi::Record)]
pub struct TxFeeShareRow {
    /// Hex-encoded 32-byte `validator_id` (= `blake3(sphincs_pk)`).
    /// Matches the comparison key carried on every `WitnessSig` and
    /// indexed by Nabla's `validator_earnings`.
    pub validator_id_hex: String,
    /// Operator-chosen display name (column 1 of `validators.list`).
    /// Empty when the runtime cannot resolve the id — UI falls back
    /// to `validator_id_hex`'s leading 8 chars.
    pub validator_name: String,
    /// Atoms this validator earned for witnessing this transaction.
    /// `0` on Send rows (sender pays no fees per the cashier's-
    /// cheque model — the row is repurposed as a witness-participation
    /// list).
    pub amount: u64,
    /// True iff this validator was carried over from the prior
    /// round's witness set (S-ABR overlap). Mac wallet's Activity
    /// row renders these with a green border on the "witness" pill
    /// so the operator-overlap distribution is visible at a glance.
    pub is_overlapped: bool,
}

/// Build the FFI surface of one history row, resolving each
/// `validator_id_hex` in `fee_breakdown` to its display name via
/// the runtime's static `validators.list`. Unknown ids yield an
/// empty `validator_name` — the Swift side renders the hex prefix
/// in that case.
fn build_history_row(
    r: axiom_sdk_core::types::TxRecord,
    my_tier_addrs: &[String],
) -> TxHistoryRow {
    let fee_breakdown: Vec<TxFeeShareRow> = r.fee_breakdown
        .into_iter()
        .map(|fs| {
            // Decode hex → 32 bytes for the runtime lookup. A
            // malformed entry from disk (corruption, hand-edit)
            // falls through to an empty name — UI degrades to
            // the hex prefix and keeps rendering.
            let id_bytes: Option<[u8; 32]> = hex::decode(&fs.validator_id_hex)
                .ok()
                .and_then(|v| v.as_slice().try_into().ok());
            let name = id_bytes
                .and_then(|id| axiom_sdk::runtime::runtime()
                    .validator_by_id(&id)
                    .map(|v| v.name.clone()))
                .unwrap_or_default();
            TxFeeShareRow {
                validator_id_hex: fs.validator_id_hex,
                validator_name: name,
                amount: fs.amount,
                is_overlapped: fs.is_overlapped,
            }
        })
        .collect();
    let tx_type = tx_type_str(r.tx_type);
    // Genesis/airdrop = a redeem of a self-sent cheque (counterparty is one of
    // MY tier addresses) of exactly GENESIS_CLAIM_AMOUNT. Same discriminator the
    // cheque row + redeem.rs::is_airdrop_replay use, so the Activity view can
    // label it "Airdrop" instead of a generic "Received from <self>".
    let is_genesis_airdrop = tx_type == "redeem"
        && r.amount == axiom_core_logic::types::GENESIS_CLAIM_AMOUNT
        && my_tier_addrs.iter().any(|a| a == &r.counterparty);
    TxHistoryRow {
        txid: r.txid,
        tx_type,
        amount: r.amount,
        counterparty: r.counterparty,
        timestamp: r.timestamp,
        reference: r.reference,
        fee_breakdown,
        is_genesis_airdrop,
    }
}

/// Map TxType enum → stable lowercase string for Swift to switch on.
/// Stable ordering: changing one of these strings breaks the Swift
/// view's switch arms, so treat as part of the FFI contract.
fn tx_type_str(t: axiom_sdk_core::types::TxType) -> String {
    use axiom_sdk_core::types::TxType;
    match t {
        TxType::Send => "send",
        TxType::Receive => "receive",
        TxType::Redeem => "redeem",
        TxType::Heal => "heal",
        TxType::Burn => "burn",
        TxType::Genesis => "genesis",
        TxType::HalReanchor => "hal_reanchor",
    }.to_string()
}

/// One pending cheque bundle row, surfaced to Swift for the Receive
/// view's bundle list. `display_status` is one of `"clean"`,
/// `"scarred"`, `"rejected"`, `"loading"` — Swift maps these to
/// the visual chip directly, no further interpretation needed.
#[derive(Clone, uniffi::Record)]
pub struct ChequeBundleRow {
    pub cheque_id: String,
    pub sender: String,
    pub amount: u64,
    pub created_at: u64,
    pub reference: Option<String>,
    pub display_status: String,
    pub display_reason: Option<String>,
    pub tier_display_name: Option<String>,
    /// Number of validator signatures accumulated so far. 0..=required_k.
    pub signature_count: u32,
    /// Quorum size for this bundle's tier (k = 1 / 3 / 5 / …).
    pub required_k: u32,
    /// True iff this is the wallet's genesis/airdrop cheque — a self-send
    /// (sender is one of the wallet's own tier addresses) of exactly
    /// `GENESIS_CLAIM_AMOUNT` (1 AXC). The Receive view labels it as the
    /// airdrop rather than a generic self-sender. HAL/HEAL self-cheques
    /// carry a dust amount, so they do NOT match (Core-CL5-consistent).
    pub is_genesis_airdrop: bool,
}

/// Map a stored §4.6 verify-status JSON value to the four UI states
/// the Receive view's row table renders. Caller in
/// `AxiomWallet.list_pending_cheque_bundles` calls this once per row.
///
/// The on-wire shape is `{"status": "ready"|"pending"|"rejected"|
/// "unavailable", ...}` with `kind` for ready and `reason` for
/// rejected. Anything we don't recognise — including a None status
/// (no verify pass yet) — falls back to `loading` (the
/// gossip-propagation / maturity window state).
fn interpret_verify_status(
    status: Option<serde_json::Value>,
) -> (String, Option<String>) {
    let Some(value) = status else {
        return ("loading".to_string(), None);
    };
    let obj = match value.as_object() {
        Some(o) => o,
        None => return ("loading".to_string(), None),
    };
    let status_str = obj.get("status").and_then(|v| v.as_str()).unwrap_or("");
    match status_str {
        "ready" => {
            let kind = obj.get("kind").and_then(|v| v.as_str()).unwrap_or("clean");
            match kind {
                "scarred" => ("scarred".to_string(), None),
                _ => ("clean".to_string(), None),
            }
        }
        "rejected" => {
            let reason = obj.get("reason").and_then(|v| v.as_str()).map(String::from);
            ("rejected".to_string(), reason)
        }
        // pending / unavailable / unknown all map to "loading" (the
        // visible state is "we're still figuring out, check back").
        _ => ("loading".to_string(), None),
    }
}

/// One of a wallet's 7 tier addresses.
///
/// `display_name` is one of the canonical names (Ark / Standard /
/// A+ / Secure / Secure+ / AAA / AAA+ per `WALLET_ID_PARAMS`).
/// `k` is the witness count (0 / 3 / 4 / 5). `proof_type` is the
/// raw proof_type byte: 0=ZKP, 1=DMAP, 2=ARK.
#[derive(Clone, uniffi::Record)]
pub struct TierAddress {
    pub address: String,
    pub k: u32,
    pub proof_type: u32,
    pub display_name: String,
}

// ── Wallet pairs registry ──────────────────────────────────────────

/// Mode of a wallet within a pair, surfaced to Swift as an enum.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum WalletMode {
    Normal,
    Ark,
}

impl From<CoreWalletMode> for WalletMode {
    fn from(m: CoreWalletMode) -> Self {
        match m {
            CoreWalletMode::Normal => WalletMode::Normal,
            CoreWalletMode::Ark => WalletMode::Ark,
        }
    }
}

/// Plain-data view of a registered pair, surfaced to Swift.
/// Either `normal` or `ark` may be `None` for a partial pair (e.g.
/// imported one wallet, Ark companion not yet created).
#[derive(Clone, uniffi::Record)]
pub struct WalletPairView {
    pub name: String,
    pub normal_wallet_name: Option<String>,
    pub ark_wallet_name: Option<String>,
}

impl From<&CoreWalletPair> for WalletPairView {
    fn from(p: &CoreWalletPair) -> Self {
        Self {
            name: p.name.clone(),
            normal_wallet_name: p.normal.clone(),
            ark_wallet_name: p.ark.clone(),
        }
    }
}

/// Register a wallet pair in pairs.json. Either `normal_wallet_name`
/// or `ark_wallet_name` (or both) may be `None` for a partial pair.
/// Used by the Add-Pair flow's "Load from file" path: after
/// `AxiomWallet::from_file` puts the wallet on disk under
/// `<wallet_name>`, this call labels it with a user-visible pair
/// name + mode in `pairs.json`.
///
/// Errors `WalletAlreadyExists` if `pair_name` is already registered.
#[uniffi::export]
fn add_wallet_pair_registration(
    parent_dir: String,
    pair_name: String,
    normal_wallet_name: Option<String>,
    ark_wallet_name: Option<String>,
) -> FfiResult<()> {
    let mut pairs = CoreWalletPairs::load(&parent_dir, FsStorage::new())?;
    pairs.add_pair(pair_name, normal_wallet_name, ark_wallet_name)?;
    Ok(())
}

/// Rename a registered pair. The wallet directories themselves are
/// unchanged — only the pair label moves. Used by the Wallets
/// management view's Rename action.
///
/// Errors: `WalletNotFound` if `oldName` isn't registered;
/// `WalletAlreadyExists` if `newName` is already in use.
#[uniffi::export]
fn rename_wallet_pair(parent_dir: String, old_name: String, new_name: String) -> FfiResult<()> {
    let mut pairs = CoreWalletPairs::load(&parent_dir, FsStorage::new())?;
    pairs.rename_pair(&old_name, new_name)?;
    Ok(())
}

/// List all registered wallet pairs at the given parent directory.
///
/// `parent_dir` is the wallets root (e.g.
/// `~/Library/Application Support/Axiom/wallets`). Reads
/// `pairs.json` and returns one entry per registered pair.
/// Empty list on a fresh install (no pairs registered yet).
#[uniffi::export]
fn list_wallet_pairs(parent_dir: String) -> FfiResult<Vec<WalletPairView>> {
    let pairs = CoreWalletPairs::load(&parent_dir, FsStorage::new())?;
    Ok(pairs.pairs().map(WalletPairView::from).collect())
}

// ── SDK runtime setup ──────────────────────────────────────────────

/// Initialise the SDK against `app_dir`. Must be called once at
/// application startup before opening any wallet or running any
/// broadcast operation.
///
/// What it does:
/// 1. Verifies the Core ELF is reachable (for CL1 execution proofs)
///    and caches its bytes.
/// 2. `App::init(app_dir)` — creates `axiom.conf`, `validators.list`,
///    `nabla-nodes.list` under `app_dir` if they don't exist.
/// 3. Reads `validators.list` + `nabla-nodes.list`. Both MUST be
///    non-empty — the SDK refuses to start otherwise, surfacing a
///    clear "fill in the hint files" error instead of producing a
///    broadcast with no `To:` addresses far downstream.
/// 4. Caches everything in the process-global runtime.
///
/// Idempotent: safe to call multiple times.
#[uniffi::export]
fn sdk_setup(app_dir: String) -> FfiResult<()> {
    axiom_sdk::setup(&app_dir)?;
    Ok(())
}

/// Read-only check: returns `true` after `sdk_setup()` succeeded.
/// Useful for the UI to show a "Connecting…" / "Ready" indicator
/// without raising an error from the broadcast path.
#[uniffi::export]
fn sdk_is_initialized() -> bool {
    axiom_sdk::is_initialized()
}

/// Pre-compile the Cranelift JIT cache so the user's first protocol
/// op doesn't eat the ~8s `AvmInterpreter::new()` lag. Call from a
/// background thread shortly after `sdk_setup()` succeeds. Idempotent
/// — a second call is a cheap no-op once the cache is warm.
///
/// Without this, every `wallet.send` / `wallet.redeem` / `wallet.heal`
/// pays the JIT cost from scratch because the SDK currently builds a
/// fresh `AvmInterpreter` per CL1 invocation. With `sdk_warm_jit`,
/// one process-shared interpreter is constructed and reused.
#[uniffi::export]
fn sdk_warm_jit() -> FfiResult<()> {
    axiom_sdk::warm_jit()?;
    Ok(())
}

/// `true` once `sdk_warm_jit()` has finished compiling the JIT cache.
/// UI polls this to dismiss the "Preparing wallet…" indicator.
#[uniffi::export]
fn sdk_is_jit_warm() -> bool {
    axiom_sdk::is_jit_warm()
}

/// Current genesis-claim phase, for the host UI's claim-progress
/// screen. A genesis claim (`wallet.claim_genesis_full`) is one long
/// blocking call; this coarse phase lets the UI render a 5-stage
/// step list with the active stage highlighted. Phase codes:
///
///   0 = idle (no claim running)
///   1 = signing the transaction (build + local CL1)
///   2 = witness round (k validators) — pair with `send_progress`
///       for the live N-of-k count within this stage
///   3 = registering the txid with Nabla
///   4 = waiting for the validator cheques to arrive
///   6 = complete (genesis cheque is now PENDING, ready to redeem)
///
/// Phase 5 (redeeming) is no longer part of the claim — the claim leg
/// stops at the pending cheque and the redeem is a separate `redeem()`
/// step the app drives (see `claim_genesis_full`). The code is retained
/// in the enum for the app's own redeem-progress UI if it composes one.
///
/// Process-global: at most one claim runs per process (the call
/// holds the wallet lock throughout). Poll it at a few Hz while a
/// claim is in flight.
#[uniffi::export]
fn sdk_claim_phase() -> u8 {
    axiom_sdk::send::current_claim_phase()
}

/// The most recent Nabla TARDIS tick the wallet observed, or 0 if it
/// hasn't completed a Nabla register this process. Captured passively
/// on every register (genesis claim, send, heal) — the SDK does not
/// poll Nabla for it. Drives the host UI's "Last Nabla tick"
/// freshness indicator.
#[uniffi::export]
fn sdk_last_nabla_tick() -> u64 {
    axiom_sdk::nabla::last_nabla_tick()
}

/// Unix-seconds time the wallet last observed a Nabla tick, or 0.
/// Pair with `sdk_last_nabla_tick()`; the UI renders this as a
/// relative "seen N ago".
#[uniffi::export]
fn sdk_last_nabla_seen_at() -> u64 {
    axiom_sdk::nabla::last_nabla_seen_at()
}

/// YPX-007 §10 pre-flight result. See
/// `AxiomWallet.check_zkp_tier_warning(to)`.
#[derive(Clone, uniffi::Record)]
pub struct TierWarningRow {
    /// Echo of the receiver address that triggered the warning.
    pub receiver_address: String,
    /// `"zkvm"` — the proof type the receiver tier requires.
    pub required_proof: String,
    /// How many validators in the wallet's prior receipt witness set
    /// have a verified ZKP qualification record (YPX-007 §9.5).
    pub zkp_capable_in_prev: u32,
    /// `sabr_overlap(prev_k)` — the protocol's required overlap from
    /// the prior witness set.
    pub required_overlap: u32,
    /// Size of the prior witness set.
    pub prev_k: u32,
}

/// One parsed line of the SDK's `validators.list`. Returned by
/// `sdk_app_validators()` for UI display / AxiomKiddo defaulting.
#[derive(Clone, uniffi::Record)]
pub struct AppValidatorHint {
    pub name: String,
    /// Hex-encoded `validator_id` (64 chars). The cryptographic identity
    /// = `blake3(sphincs_pk)`. Comparison key for S-ABR overlap.
    pub validator_id: String,
    /// The validator's `email:` carrier address — the UMP `To:`.
    /// Empty if the line carries no email carrier.
    pub email: String,
    /// Validator's Ed25519 pubkey from `validators.list` (32 bytes).
    /// `None` ⇒ wallet ships `UmpEnvelope::Plain`; `Some` ⇒ `build_email`
    /// derives the X25519 key via `to_montgomery()` and ships
    /// `UmpEnvelope::Encrypted`.
    pub ed25519_pk: Option<Vec<u8>>,
    /// Witness proof capability: `"dmap"` or `"zkvm"` (YPX-007).
    pub proof_cap: String,
    /// Fee rate in basis points (1 bps = 0.01%). `50` = 0.50%.
    pub fee_rate_bps: u32,
    /// Every carrier URI for this validator — raw `<scheme>:<addr>`
    /// tokens (email, TOT, FATMAMA, P2P). UI renders the scheme chips
    /// off this list.
    pub carriers: Vec<String>,
}

/// Read-only view of the hint-loaded `validators.list`. Empty before
/// `sdk_setup()` runs successfully.
#[uniffi::export]
fn sdk_app_validators() -> Vec<AppValidatorHint> {
    if !axiom_sdk::is_initialized() {
        return Vec::new();
    }
    axiom_sdk::runtime::runtime().validators.iter()
        .map(|v| AppValidatorHint {
            name: v.name.clone(),
            validator_id: hex::encode(v.validator_id),
            email: v.email().unwrap_or_default().to_string(),
            ed25519_pk: v.ed25519_pk.map(|arr| arr.to_vec()),
            proof_cap: v.proof_cap.as_str().to_string(),
            fee_rate_bps: v.fee_rate_bps,
            carriers: v.carriers.clone(),
        })
        .collect()
}

/// One entry from the runtime cache of validator hints learned from
/// response payloads (Lambda VSP + every other response per YP §27.5).
/// Surfaced for Settings → Network rendering of the live carrier set.
#[derive(Clone, uniffi::Record)]
pub struct AppValidatorHintLive {
    /// Hex-encoded validator_id, lowercase.
    pub validator_id: String,
    /// Validator display name (operator-chosen).
    pub name: String,
    /// Carrier URIs in YP §26.9.3 form, ordered by preference (e.g.
    /// `["email:alpha@axiom", "tcp:axiom-dev.mooo.com:9001"]`).
    pub carriers: Vec<String>,
    /// Optional proof capability tag ("dmap" / "zkvm" / "ark").
    pub proof_cap: Option<String>,
    /// Validator-reported last_seen tick.
    pub last_seen: u64,
    /// Unix seconds at which this client first/last observed the hint
    /// in a peer's `validator_hints` array — i.e. gossip discovery
    /// time. NOT the UI "last seen": discovery is not contact.
    pub observed_at: u64,
    /// Unix seconds of the last successful witness round this
    /// validator took part in (returned a witness signature for one
    /// of this wallet's transactions). 0 = never transacted with.
    /// THIS is the UI's "last seen".
    pub last_witnessed_at: u64,
    /// Operator's encryption public key (PGP/GPG armoured or base64).
    /// Empty string ⇒ no encryption advertised. Lets Settings show a
    /// 🔒 chip for validators reachable over an encrypted carrier.
    pub encryption_public_key: String,
    /// Encryption scheme tag ("PGP" / "GPG" / "none" / …). Empty ⇒
    /// unknown.
    pub supported_encryption: String,
}

/// Snapshot the runtime hints cache. Empty before any response with
/// `validator_hints` has been observed. Sorted by name.
#[uniffi::export]
fn sdk_validator_hints_live() -> Vec<AppValidatorHintLive> {
    if !axiom_sdk::is_initialized() {
        return Vec::new();
    }
    axiom_sdk::runtime::validator_hints_snapshot()
        .into_iter()
        .map(|c| AppValidatorHintLive {
            // The display record keeps a hex id (Swift keys on it); the cache holds Core's type.
            validator_id: c.id_hex(),
            observed_at: c.observed_at,
            last_witnessed_at: c.last_witnessed_at,
            name: c.hint.name,
            carriers: c.hint.carriers,
            proof_cap: c.hint.proof_cap,
            last_seen: c.hint.last_seen.unwrap_or(0),
            encryption_public_key: c.hint.encryption_public_key,
            supported_encryption: c.hint.supported_encryption,
        })
        .collect()
}

/// One parsed line of the SDK's `nabla-nodes.list`. Carries the
/// operator-chosen Nabla node name + TCP `host:port`. Name comes
/// from the ceremony (`nabla/src/ceremony.rs::node_name` — genesis:
/// `alpha … kappa`; non-genesis: penguin species names; UTF-8 free-
/// form). Surfaces in the wallet's Settings → Network table.
#[derive(Clone, uniffi::Record)]
pub struct AppNablaNodeHint {
    pub name: String,
    pub address: String,
}

/// Read-only view of the hint-loaded `nabla-nodes.list`. Empty
/// before `sdk_setup()` runs successfully.
#[uniffi::export]
fn sdk_app_nabla_nodes() -> Vec<AppNablaNodeHint> {
    if !axiom_sdk::is_initialized() {
        return Vec::new();
    }
    axiom_sdk::runtime::runtime().nabla_nodes.iter()
        .map(|h| AppNablaNodeHint {
            name: h.name.clone(),
            address: h.tcp_address().unwrap_or_default().to_string(),
        })
        .collect()
}

/// Transport relay defaults parsed from `axiom.conf` — consumed by
/// AxiomKiddo as the initial smtp/pop3 host:port for new accounts so
/// it doesn't need to hardcode a LAN IP. Any field can be `None` if
/// the user hasn't set it in axiom.conf yet.
#[derive(Clone, uniffi::Record)]
pub struct AppTransportDefaults {
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u32>,
    pub pop3_host: Option<String>,
    pub pop3_port: Option<u32>,
}

/// Read transport-relay defaults from axiom.conf. All fields are
/// optional — a missing key returns `None`, not an error.
#[uniffi::export]
fn sdk_app_transport_defaults() -> AppTransportDefaults {
    if !axiom_sdk::is_initialized() {
        return AppTransportDefaults {
            smtp_host: None, smtp_port: None,
            pop3_host: None, pop3_port: None,
        };
    }
    let td = &axiom_sdk::runtime::runtime().transport_defaults;
    AppTransportDefaults {
        smtp_host: td.smtp_host.clone(),
        smtp_port: td.smtp_port.map(|p| p as u32),
        pop3_host: td.pop3_host.clone(),
        pop3_port: td.pop3_port.map(|p| p as u32),
    }
}

// ── System status diagnostic readbacks ────────────────────────────
//
// Read-only mirrors of `runtime()` + `nabla_picker` + the compile-time
// `CANONICAL_CORE_ID`. Consumed by the wallet's System Status sheet
// (`apps/macos/AxiomWallet/Sources/AxiomWallet/SystemStatusSheet.swift`)
// to answer "is this install healthy" without the user having to ask.

/// BLAKE3 (hex, lowercase) of the Core ELF the SDK loaded at startup.
/// Empty until `sdk_setup()` runs. Compare against
/// `sdk_canonical_core_id()` — mismatch means the wallet refused
/// the ELF and would have erred out at setup-time.
#[uniffi::export]
fn sdk_loaded_core_id() -> String {
    if !axiom_sdk::is_initialized() {
        return String::new();
    }
    hex::encode(axiom_sdk::runtime::runtime().local_core_id)
}

/// `AXIOM_CANONICAL_CORE_ID` env var baked at FFI build time via
/// `option_env!` (see `core/logic/src/version.rs`). Hex string when
/// the release pipeline ran (`release-dmg.sh` exports the value);
/// empty string for plain `cargo build` / dev runs. Empty means the
/// canonical-CoreID gate is OFF — any ELF loads.
#[uniffi::export]
fn sdk_canonical_core_id() -> String {
    axiom_core_logic::version::CANONICAL_CORE_ID.to_string()
}

/// Absolute path of the Core ELF the SDK is using. The diagnostic UI
/// surfaces this so users can see *which* ELF (dev / bundled /
/// AXIOM_CORE_ELF override) the loaded hash refers to. Empty until
/// `sdk_setup()` runs.
#[uniffi::export]
fn sdk_elf_path() -> String {
    if !axiom_sdk::is_initialized() {
        return String::new();
    }
    axiom_sdk::runtime::runtime().elf_path.clone()
}

/// Application directory the SDK was initialised against (the `app_dir`
/// argument to `sdk_setup`). Holds `axiom.conf`, the hint files, the
/// wallets/ subtree, and the SeedFetcher version stamp. Empty until
/// `sdk_setup()` runs.
#[uniffi::export]
fn sdk_app_dir() -> String {
    if !axiom_sdk::is_initialized() {
        return String::new();
    }
    axiom_sdk::runtime::runtime().app_dir.clone()
}

/// `axiom-sdk-ffi` cargo `[package].version` — the SDK build number
/// the wallet linked against. Captured at FFI compile time via
/// `env!("CARGO_PKG_VERSION")`.
#[uniffi::export]
fn sdk_build_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// ── Canonical AXC/L$/atom formatters ─────────────────────────────────
//
// Single source of truth: `axiom-denomination::format_axc` and
// `format_ldollar`. Mac wallet (and any future FFI consumer) calls
// these instead of reimplementing the arithmetic in their host
// language. The previous Swift reimplementation drifted from the
// Rust formatters and produced "0.842 L$ / 0.-169934592 AXC" for a
// 8.42 × 10⁹ atom balance because a `String(format: "%d", u64)` call
// truncated to Int32. That class of bug is impossible here — the
// Rust formatter uses `{:010}` on a real u64.
//
// `format_axc` doesn't need a digit_version: 1 AXC = 10^10 atoms is
// invariant (YP §6.1). `format_ldollar` does — the L$ scale depends
// on the current d_v (YP §2.3). Caller passes d_v explicitly so the
// FFI doesn't have to read process-global state (which historically
// has been a source of "different process saw different d_v" pain).

/// Render an atom balance as a canonical AXC string. 1 AXC = 10^10
/// atoms. Trailing zeros in the fractional part are trimmed.
/// Examples (atoms → output):
///   8_420_000_000  → "0.842 AXC"
///   10_000_000_000 → "1 AXC"
///   1              → "0.0000000001 AXC"
#[uniffi::export]
fn format_axc(atoms: u64) -> String {
    axiom_denomination::format_axc(atoms)
}

/// Render an atom balance as a canonical L$ string at the given
/// digit_version. 1 L$ at d_v=N = 10^(10-N) atoms (YP §2.3).
///
/// Uses `format_ldollar_precise` (integer math + trim) rather than
/// `format_ldollar` (f64 + `"{:.2}"`). The f64 path silently
/// truncates sub-cent precision — fine for casual reads but loses
/// information when an exact 0.842 L$ balance is being audited.
/// The precise path keeps every atom of precision visible while
/// still trimming trailing zeros down to a 2-character minimum
/// so whole-cent reads stay tidy.
///
/// Examples at d_v=0 (1 L$ = 10^10 atoms = 1 AXC):
///   8_420_000_000  → "0.842 L$"
///   10_000_000_000 → "1 L$"
///   1              → "0.0000000001 L$"
#[uniffi::export]
fn format_ldollar(atoms: u64, dv: u32) -> String {
    axiom_denomination::format_ldollar_precise(atoms, dv)
}

/// Money-style L$ — at most 2 decimal places (fiat convention), integer
/// math. Whole amounts drop the decimals; a non-zero amount under
/// 0.01 L$ renders "< 0.01 L$" (never a misleading "0.00"). For wallet
/// balance displays where the exact value is also shown as AXC.
#[uniffi::export]
fn format_ldollar_short(atoms: u64, dv: u32) -> String {
    axiom_denomination::format_ldollar_2dp(atoms, dv)
}

/// One row of the Nabla picker snapshot — used by the System Status
/// sheet to show each known Nabla node and its connection liveness.
#[derive(Clone, uniffi::Record)]
pub struct AppNablaPickerEntry {
    /// Operator-chosen node name when the address matches an entry
    /// in `nabla-nodes.list`. Empty string for picker entries learned
    /// purely via runtime discovery (no seed-file mapping).
    pub name: String,
    pub address: String,
    /// Connection liveness — one of:
    /// - `"connected"` — reached in the most recent connection round.
    /// - `"stale"` — reached successfully before, but not recently.
    /// - `"failed"` — last attempt failed (marked dead).
    /// - `"untested"` — never successfully reached; in the pool only
    ///   as the optimistic default.
    pub state: String,
    /// Unix-epoch seconds of the last successful connect. Zero when
    /// the node has never been reached. UI renders this as "Ns ago".
    pub last_ok_secs: u64,
    /// Unix-epoch seconds when the node was marked dead. Zero unless
    /// `state` is `"failed"`. UI renders this as "failed Ns ago".
    pub dead_since_secs: u64,
}

/// Probe a single Nabla TCP `host:port` address for reachability and
/// update the picker's liveness state accordingly. Returns `true`
/// when the address accepted a TCP handshake within the timeout.
///
/// Side-effects: on success, `picker.mark_alive(addr)`; on failure
/// (DNS error, connection refused, timeout), `picker.mark_dead(addr)`.
/// After the call, `sdk_nabla_picker_snapshot` reflects the new state.
///
/// Use case: the System Status diagnostic sheet's "Refresh probes"
/// button. Lets a user verify Nabla connectivity without doing a
/// broadcast (the only other path that exercises `mark_alive` /
/// `mark_dead` today is the register flow on send/redeem/heal,
/// which is gated on having actually-broadcastable state).
///
/// No payload is sent — just a TCP handshake. That's sufficient for
/// "is this port open and answering?"; wire-format compatibility is
/// out of scope for a connectivity probe.
#[uniffi::export]
fn sdk_probe_nabla_node(address: String) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    if !axiom_sdk::is_initialized() {
        return false;
    }
    let picker = &axiom_sdk::runtime::runtime().nabla_picker;

    // Resolve DNS first — failures here count as unreachable.
    let socket_addr = match address.to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(sa) => sa,
            None => {
                picker.mark_dead(&address);
                return false;
            }
        },
        Err(_) => {
            picker.mark_dead(&address);
            return false;
        }
    };

    // 3-second probe timeout — long enough for cross-Pacific RTT,
    // short enough that a "Refresh" tap doesn't hang the UI.
    match TcpStream::connect_timeout(&socket_addr, Duration::from_secs(3)) {
        Ok(stream) => {
            drop(stream);
            picker.mark_alive(&address);
            true
        }
        Err(_) => {
            picker.mark_dead(&address);
            false
        }
    }
}

/// Probe every Nabla address currently in the picker's alive bucket.
/// Returns the count of probes that succeeded. Sequential — for the
/// 10-node dev mesh that's tens of ms per probe.
///
/// The dead bucket is intentionally NOT probed: if an address is in
/// dead, the picker already knows it failed in the most recent
/// attempt. Re-probing it from this surface would just refresh the
/// failure timestamp; users can mark a dead node alive by doing a
/// successful broadcast that exercises it (via the existing pool-
/// fallback path in `pick_n`).
#[uniffi::export]
fn sdk_probe_all_nabla_nodes() -> u32 {
    if !axiom_sdk::is_initialized() {
        return 0;
    }
    let picker = &axiom_sdk::runtime::runtime().nabla_picker;
    let addrs = picker.alive_snapshot();
    let mut ok = 0u32;
    for addr in addrs {
        if sdk_probe_nabla_node(addr) {
            ok += 1;
        }
    }
    ok
}

/// Snapshot of the picker: every known Nabla node with its 4-state
/// connection liveness (see `AppNablaPickerEntry::state`). Order:
/// alive bucket first (insertion order), then failed nodes. Empty
/// until `sdk_setup()` runs.
#[uniffi::export]
fn sdk_nabla_picker_snapshot() -> Vec<AppNablaPickerEntry> {
    if !axiom_sdk::is_initialized() {
        return Vec::new();
    }
    let rt = axiom_sdk::runtime::runtime();
    let picker = &rt.nabla_picker;
    // address → name lookup off the seed list. Picker may know
    // addresses not in this map (e.g. learnt via runtime discovery
    // gossip); those surface with an empty name.
    let name_of = |addr: &str| -> String {
        rt.nabla_nodes.iter()
            .find(|h| h.tcp_address() == Some(addr))
            .map(|h| h.name.clone())
            .unwrap_or_default()
    };
    picker
        .liveness_snapshot()
        .into_iter()
        .map(|l| AppNablaPickerEntry {
            name: name_of(&l.address),
            address: l.address,
            state: l.state.to_string(),
            last_ok_secs: l.last_ok_secs,
            dead_since_secs: l.dead_since_secs,
        })
        .collect()
}

// ── Network identity ───────────────────────────────────────────────

/// Return the AXIOM network fingerprint as a 49-character display
/// string (10 groups of 4 uppercase hex separated by spaces). Used
/// by the onboarding trust-verification screen.
#[uniffi::export]
fn network_fingerprint() -> String {
    axiom_sdk_core::network::network_fingerprint_display()
}

/// Return the 32-byte `WALLET_IDENTITY_KEY` formatted as 16 groups of
/// 4 uppercase hex chars (the wallet-checksum anchor). One of two
/// inputs into the network fingerprint — exposed so the About surface
/// can show the underlying anchor next to the hashed display value.
#[uniffi::export]
fn wallet_identity_anchor() -> String {
    axiom_sdk_core::network::wallet_identity_anchor_hex()
}

/// Return the three Root Authority public keys (validator-trust
/// anchor) — each 32 bytes formatted as 16 groups of 4 uppercase hex
/// chars. Chain verification stops when it hits one of these (YP §G1).
#[uniffi::export]
fn root_authority_anchors() -> Vec<String> {
    axiom_sdk_core::network::root_authority_anchors_hex()
}

/// Genesis (AXC release) anchor — YPX-011. Returns the unforgeable
/// FACT #0 in display-friendly form: launch date, unix timestamp,
/// total supply, sub-pool breakdown, and the 7 country headline
/// anchors. The headlines must be locatable in the public news
/// archives of those 7 organisations on the named date — if not,
/// the binary is talking to a fabricated network.
#[derive(Clone, uniffi::Record)]
pub struct GenesisAnchorView {
    pub date: String,
    pub unix_timestamp: u64,
    pub pool_total_axc: u64,
    pub sub_pools: Vec<GenesisSubPoolRow>,
    pub headlines: Vec<GenesisHeadlineRow>,
}

#[derive(Clone, uniffi::Record)]
pub struct GenesisSubPoolRow {
    pub pool_id: String,
    pub initial_balance: u64,
}

#[derive(Clone, uniffi::Record)]
pub struct GenesisHeadlineRow {
    pub country: String,
    pub organisation: String,
    pub timestamp: String,
    pub headline: String,
}

#[uniffi::export]
fn genesis_anchor() -> GenesisAnchorView {
    let a = axiom_sdk_core::network::genesis_anchor();
    GenesisAnchorView {
        date: a.date,
        unix_timestamp: a.unix_timestamp,
        pool_total_axc: a.pool_total_axc,
        sub_pools: a.sub_pools.into_iter().map(|p| GenesisSubPoolRow {
            pool_id: p.pool_id,
            initial_balance: p.initial_balance,
        }).collect(),
        headlines: a.headlines.into_iter().map(|h| GenesisHeadlineRow {
            country: h.country,
            organisation: h.organisation,
            timestamp: h.timestamp,
            headline: h.headline,
        }).collect(),
    }
}

/// Decoded recipient address, surfaced to Swift for the Send view's
/// live tier badge. `None` when the address is malformed (no `/`,
/// not 10 hex chars after the slash, checksum doesn't match any
/// of the 7 (k, proof_type) combinations).
#[derive(Clone, uniffi::Record)]
pub struct DecodedAddress {
    /// Witness count (0 / 3 / 4 / 5).
    pub k: u32,
    /// Proof-type byte: 0=ZKP, 1=DMAP, 2=ARK.
    pub proof_type: u32,
    /// Display name from `WALLET_ID_PARAMS` — Ark / Standard / A+ /
    /// Secure / Secure+ / AAA / AAA+.
    pub display_name: String,
}

/// Decode a recipient address into its (k, proof_type, display_name)
/// tier. Used by the Send view to render the recipient tier badge as
/// the user types — the address itself enforces the security level
/// (sender cannot override per YP §6.3).
#[uniffi::export]
fn decode_address(address: String) -> Option<DecodedAddress> {
    // `wallet_id_decode_tier` → `extract_security_level` can PANIC on malformed
    // or partial input (string slicing at non-char boundaries, etc.). SendView
    // calls this on every render as the user types a recipient, so an unguarded
    // panic crashes the whole app (uniffi turns the panic on this infallible fn
    // into a fatal `swift_unexpectedError`). Treat any panic as "not a decodable
    // address" → None. (The deeper fix — making the core/logic decoder
    // panic-free — belongs in Core; tracked for Linux since it rotates CoreID.)
    let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        axiom_sdk_core::wallet_id_decode_tier(&address)
    }))
    .ok()
    .flatten()?;
    let (k, pt, name) = decoded;
    Some(DecodedAddress {
        k: k as u32,
        proof_type: pt as u32,
        display_name: name.to_string(),
    })
}

// ── Carrier boundary (2026-09-13, AXIOM_DESIGN_CarrierBoundary.md) ────────
//
// ⚠ `sdk_set_carrier_preference` / `sdk_get_carrier_preference` LIVED HERE.
// Removed under KI#154: the wallet has no carrier preference. What the app
// tells the SDK now is a per-host CAPABILITY — which carriers it runs a
// transport for — and what it reads back is the SDK's knowledge: every
// validator's carriers, and which validators have not answered recently.

/// Declare the carriers this application can DELIVER over (a set, per host,
/// case-insensitive, no default). The Mac wallet calls this with the answer
/// to its claim-time question — `["email"]` when AxiomKiddo drains the
/// outbox. Until it is called, every send fails with a clear error.
#[uniffi::export]
fn sdk_declare_carriers(carriers: Vec<String>) -> FfiResult<()> {
    axiom_sdk::runtime::declare_carriers(carriers)?;
    Ok(())
}

/// The declared set, case-folded. Empty = nothing declared yet.
#[uniffi::export]
fn sdk_declared_carriers() -> Vec<String> {
    axiom_sdk::runtime::declared_carriers()
}

/// One row of the SDK's validator table (seed ∪ hints, §4.1).
#[derive(Clone, uniffi::Record)]
pub struct ValidatorTableRow {
    /// Hex `blake3(sphincs_pk)`.
    pub validator_id: String,
    pub name: String,
    /// `<scheme>:<addr>` URIs in advertised order — what this validator
    /// can be reached over. The app decides which of these it runs.
    pub carriers: Vec<String>,
    /// `"seed"` (axiom-dist, authoritative on identity) or `"hint"`
    /// (relayed by another validator; identity unverified until a
    /// Core-verified VBC confirms the key).
    pub source: String,
    /// Whether an Ed25519 key is known (envelopes are sealed to it).
    pub has_pubkey: bool,
    pub proof_cap: String,
    /// Basis points. 0 for hint rows (the hint shape carries no fee).
    pub fee_rate_bps: u32,
}

/// THE validator table — what the SDK knows about every validator's
/// carriers. Empty before `sdk_setup()`.
#[uniffi::export]
fn sdk_validator_table() -> Vec<ValidatorTableRow> {
    axiom_sdk::runtime::validator_table()
        .into_iter()
        .map(|(v, src)| ValidatorTableRow {
            validator_id: hex::encode(v.validator_id),
            name: v.name,
            carriers: v.carriers,
            source: match src {
                axiom_sdk::runtime::ValidatorSource::Seed => "seed".to_string(),
                axiom_sdk::runtime::ValidatorSource::Hint => "hint".to_string(),
            },
            has_pubkey: v.ed25519_pk.is_some(),
            proof_cap: v.proof_cap.as_str().to_string(),
            fee_rate_bps: v.fee_rate_bps,
        })
        .collect()
}

/// One entry of a wallet's reachability list (§4.6) — a decaying penalty,
/// NOT the reactive blacklist.
#[derive(Clone, uniffi::Record)]
pub struct ValidatorReachabilityRow {
    pub validator_id: String,
    /// Decayed penalty now; above `0.1` the validator is ordered last.
    pub penalty: f32,
    pub last_fail_secs: u64,
    pub deprioritized: bool,
}

fn parse_vid_hex(validator_id_hex: &str) -> FfiResult<[u8; 32]> {
    let bytes = hex::decode(validator_id_hex.trim()).map_err(|e| {
        axiom_sdk::SdkError::fatal(
            axiom_sdk::ErrorCode::InternalError,
            format!("validator_id must be 64 hex chars: {e}"),
        )
    })?;
    bytes.try_into().map_err(|_| {
        axiom_sdk::SdkError::fatal(
            axiom_sdk::ErrorCode::InternalError,
            "validator_id must decode to 32 bytes".to_string(),
        )
        .into()
    })
}

/// Read a wallet's reachability list. `wallet_dir` is the wallet's own
/// directory (the file is `<wallet_dir>/validators.avoid`).
#[uniffi::export]
fn sdk_validator_reachability(wallet_dir: String) -> Vec<ValidatorReachabilityRow> {
    let now = axiom_sdk::validator_avoid::now_secs();
    axiom_sdk::validator_avoid::ValidatorAvoid::load(&wallet_dir)
        .snapshot(now)
        .into_iter()
        .map(|(vid, penalty, last)| ValidatorReachabilityRow {
            validator_id: hex::encode(vid),
            penalty,
            last_fail_secs: last,
            deprioritized: penalty > axiom_sdk::validator_avoid::PENALTY_BLOCK,
        })
        .collect()
}

/// The application observed a TRANSPORT failure for this validator over a
/// carrier it runs (a bounce, a refused connection) — the failure the SDK
/// cannot see (§4.5). Adds one strike to the wallet's reachability list.
#[uniffi::export]
fn sdk_mark_validator_failed(wallet_dir: String, validator_id_hex: String) -> FfiResult<()> {
    let vid = parse_vid_hex(&validator_id_hex)?;
    axiom_sdk::validator_avoid::record_failure(&wallet_dir, &vid, axiom_sdk::validator_avoid::now_secs());
    Ok(())
}

/// The application observed a successful delivery / reply — clears the
/// validator's penalty.
#[uniffi::export]
fn sdk_mark_validator_ok(wallet_dir: String, validator_id_hex: String) -> FfiResult<()> {
    let vid = parse_vid_hex(&validator_id_hex)?;
    axiom_sdk::validator_avoid::record_success(&wallet_dir, &vid);
    Ok(())
}

/// KI#34 — how the receiver picks the Nablas it checks an INCOMING payment
/// with. A receiver CHOICE (a double-spend is always caught with zero economic
/// damage; only this receiver can take a temporary hit), never a protocol gate
/// or a special node. The Mac UI surfaces this PER WALLET in Settings.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum NablaSelectionMode {
    /// 1 from the sender's hint (if any) + 2 random. Fast; fine when the
    /// adversary isn't the majority. Good for everyday / pocket-money wallets.
    Default,
    /// 1 of the receiver's OWN previous/seed Nablas + 2 random, sender hint
    /// IGNORED. The sender can't steer the check. Good for important wallets.
    Secure,
    /// 3 fully random — trust nothing pre-supplied.
    Random,
}

impl From<NablaSelectionMode> for axiom_sdk::runtime::NablaSelectionMode {
    fn from(m: NablaSelectionMode) -> Self {
        match m {
            NablaSelectionMode::Default => axiom_sdk::runtime::NablaSelectionMode::Default,
            NablaSelectionMode::Secure => axiom_sdk::runtime::NablaSelectionMode::Secure,
            NablaSelectionMode::Random => axiom_sdk::runtime::NablaSelectionMode::Random,
        }
    }
}

impl From<axiom_sdk::runtime::NablaSelectionMode> for NablaSelectionMode {
    fn from(m: axiom_sdk::runtime::NablaSelectionMode) -> Self {
        match m {
            axiom_sdk::runtime::NablaSelectionMode::Default => NablaSelectionMode::Default,
            axiom_sdk::runtime::NablaSelectionMode::Secure => NablaSelectionMode::Secure,
            axiom_sdk::runtime::NablaSelectionMode::Random => NablaSelectionMode::Random,
        }
    }
}

/// Set the Nabla-selection mode for the NEXT incoming-payment check.
///
/// PROCESS-GLOBAL. For a per-wallet UX: store the mode per wallet in the app,
/// and call this right before driving any operation on that wallet (redeem /
/// verify). In-flight checks keep the mode they already captured. (This USED
/// to say "mirrors `sdk_set_carrier_preference`" — that one is gone, KI#154;
/// THIS setting is legitimately per wallet, a receiver's caution level.)
#[uniffi::export]
fn sdk_set_nabla_selection_mode(mode: NablaSelectionMode) {
    axiom_sdk::runtime::set_nabla_selection_mode(mode.into());
}

/// Read back the SDK's current Nabla-selection mode (default `Default`).
#[uniffi::export]
fn sdk_get_nabla_selection_mode() -> NablaSelectionMode {
    axiom_sdk::runtime::get_nabla_selection_mode().into()
}

/// Probe one Nabla node's YPX-014 settlement mode.
///
/// `tcp_address` is the Nabla's TCP-CBOR wire endpoint (e.g.
/// `"127.0.0.1:7300"` or `"nabla-alpha.bigbank.com:7300"`) — the
/// same address `sdk_nabla_picker_snapshot()` returns. Returns
/// `"hashmap"` for audit-grade exact-lookup mode (UNCLE-routable),
/// `"bloom"` for consumer-grade probabilistic mode, or an empty
/// string `""` for a pre-2026-05-30 Nabla binary that doesn't
/// advertise the field. The UNCLE SAM Settings → Network panel
/// calls this per-node to flip the "Provisional / Confirmed" badge
/// from mock to real.
///
/// Errors when the Nabla is unreachable (network timeout) or when
/// it replies with a non-QueryTxidResponse variant — the caller can
/// treat both as "unknown mode, display fallback chip."
#[uniffi::export]
fn sdk_probe_nabla_mode(tcp_address: String) -> FfiResult<String> {
    let nabla = axiom_sdk::TcpNablaTransport::new();
    let mode = axiom_sdk::nabla::probe_nabla_mode(&nabla, &tcp_address)?;
    Ok(mode)
}

// YPX-021 §8.2 — no standalone OODS query. The client NEVER connects to Nabla
// just for the OODS value: the reading rides the register RESPONSE the client
// already receives, is cached on the wallet, and Core stamps `Receipt.oods_flag`
// from it. The wallet UI reads that stored flag off the last receipt via
// `AxiomWallet::last_receipt_oods_flag()` -> `OodsFlagInfo` (defined near the
// AxiomWallet impl). The flag is exactly `{tick, oods_size, healthy}` — the
// attestation's baseline fields are not part of the stamped flag.
// ── PGP envelope (UNCLE SAM bilateral notification protocol) ────────
//
// Sealed-and-signed messages between bank UNCLE SAM peers. Two layers:
// outer = encrypt to recipient pubkey, inner = sign by sender. See
// `pgp-envelope/src/lib.rs` for the canonical implementation; this FFI
// layer is a thin wrapper so Mac doesn't reimplement the envelope
// semantics in Swift.

/// Operator-side PGP material — load once at startup and keep around.
/// Holds a parsed sequoia `Cert` plus an optional passphrase; cheap
/// to clone-the-Arc, expensive to re-parse, so the FFI exposes it as
/// an opaque handle Mac stores between operations.
#[derive(uniffi::Object)]
pub struct FfiOperatorPgpKey {
    inner: std::sync::Arc<axiom_pgp_envelope::OperatorPgpKey>,
}

#[uniffi::export]
impl FfiOperatorPgpKey {
    /// Load the operator's PGP secret key from disk. `path` is an
    /// ASCII-armoured `.asc` (or unarmoured `.pgp`) file containing
    /// secret-key material; `passphrase` decrypts the key on first
    /// use, pass `None` for a passphrase-less key.
    #[uniffi::constructor]
    pub fn load(path: String, passphrase: Option<String>) -> FfiResult<std::sync::Arc<Self>> {
        let key = axiom_pgp_envelope::OperatorPgpKey::load(
            std::path::Path::new(&path),
            passphrase.as_deref(),
        )
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        })?;
        Ok(std::sync::Arc::new(Self { inner: std::sync::Arc::new(key) }))
    }

    /// Hex-encoded fingerprint of the operator's primary key. UNCLE
    /// SAM displays this on the Identity / Settings panel so the
    /// operator can confirm which key is in use.
    pub fn fingerprint(&self) -> String {
        self.inner.fingerprint()
    }
}

/// Outcome of `sdk_pgp_envelope_unwrap`. `payload` is the caller-
/// defined inner bytes; the two `sender_*` fields drive ACL /
/// counterparty-directory lookup on the receiving side.
#[derive(uniffi::Record)]
pub struct FfiVerifiedEnvelope {
    pub payload: Vec<u8>,
    pub sender_pgp_fingerprint: String,
    pub sender_email: String,
}

/// Sign `payload` with `operator_key` (inner layer) and encrypt the
/// result to `recipient_pubkey_armored` (outer layer). Output is the
/// ASCII-armoured envelope bytes ready to transmit. Used by UNCLE SAM
/// to compose `NotifyCheques` for the receiving bank's UNCLE SAM.
#[uniffi::export]
fn sdk_pgp_envelope_wrap(
    operator_key: std::sync::Arc<FfiOperatorPgpKey>,
    recipient_pubkey_armored: Vec<u8>,
    payload: Vec<u8>,
) -> FfiResult<Vec<u8>> {
    axiom_pgp_envelope::wrap_reply(&operator_key.inner, &recipient_pubkey_armored, &payload)
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        }.into())
}

/// Decrypt the outer layer with `operator_key`, then verify the inner
/// signature against `sender_pubkey_armored`. On success returns the
/// payload bytes + the sender's cryptographic identity for ACL use.
#[uniffi::export]
fn sdk_pgp_envelope_unwrap(
    operator_key: std::sync::Arc<FfiOperatorPgpKey>,
    sender_pubkey_armored: Vec<u8>,
    envelope_bytes: Vec<u8>,
) -> FfiResult<FfiVerifiedEnvelope> {
    let inner = axiom_pgp_envelope::unwrap_outer(&operator_key.inner, &envelope_bytes)
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        })?;
    let v = axiom_pgp_envelope::verify_inner(&inner, &sender_pubkey_armored)
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        })?;
    Ok(FfiVerifiedEnvelope {
        payload: v.payload,
        sender_pgp_fingerprint: v.sender_pgp_fingerprint,
        sender_email: v.sender_email,
    })
}

/// Decrypt the outer layer with `operator_key` and return the signing
/// key's fingerprint WITHOUT verifying the signature.
///
/// Useful for the keyserver-discovery flow: UNCLE SAM receives an
/// envelope from an unknown counterparty, peeks the signer to drive an
/// HKPS lookup for the sender's pubkey, then calls
/// `sdk_pgp_envelope_unwrap` with the fetched pubkey. In the bilateral
/// pre-arranged bilateral flow, this helper isn't needed
/// (counterparty pubkeys are in the directory at onboarding) — exposed
/// for completeness and for forks that adopt a discovery model later.
#[uniffi::export]
fn sdk_pgp_envelope_peek_signer(
    operator_key: std::sync::Arc<FfiOperatorPgpKey>,
    envelope_bytes: Vec<u8>,
) -> FfiResult<String> {
    let inner = axiom_pgp_envelope::unwrap_outer(&operator_key.inner, &envelope_bytes)
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        })?;
    axiom_pgp_envelope::peek_signer_fingerprint(&inner)
        .map_err(|e| FfiError::Other {
            code: "PgpEnvelope".to_string(),
            message: e.to_string(),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        }.into())
}

// ── UNCLE SAM peer wire — canonical-bytes helper ────────────────────
//
// Mac builds NotifyCheques in Swift, calls this helper to compute the
// canonical signature-input bytes, signs with ed25519 (Mac's own
// CryptoKit or our existing SDK ed25519 path), sets sender_signature,
// then CBOR-encodes the whole struct, then PGP-envelope-wraps via
// sdk_pgp_envelope_wrap above. The two-step (canonical-bytes here,
// signing in Mac) keeps the FFI surface narrow while ensuring Swift
// NEVER reimplements the layout — which would be the single most
// likely source of future sender_signature verification mismatches.

/// One witness validator's UNCLE pull endpoint. Mirror of
/// `axiom_unclesam_wire::ExpectedPiece` in a uniffi-friendly shape.
#[derive(uniffi::Record, Clone)]
pub struct FfiExpectedPiece {
    pub validator_id: Vec<u8>,    // 32 bytes (caller verifies len)
    pub uncle_endpoint: String,
}

/// NotifyCheques in a uniffi-friendly shape. `cheque_bundle_id` and
/// `sender_signature` come through as `Vec<u8>` because uniffi has no
/// native fixed-length-array type; this FFI helper checks the lengths.
#[derive(uniffi::Record, Clone)]
pub struct FfiNotifyCheques {
    pub cheque_bundle_id: Vec<u8>,           // 32 bytes
    pub sender_wallet_id: String,
    pub receiver_wallet_id: String,
    pub amount_atoms: u64,
    pub expected_pieces: Vec<FfiExpectedPiece>,
    pub swift_reference: String,
    pub issued_at_wall_ns: i64,
    pub issued_at_tick: Option<u64>,
    pub sender_signature: Vec<u8>,           // 64 bytes
}

/// Compute the canonical byte stream the `sender_signature` field
/// signs over. Both sides MUST use THIS helper for signing and
/// verifying; the layout is documented in `unclesam-wire/src/lib.rs`.
///
/// Errors only on shape mismatch (wrong-length `cheque_bundle_id`,
/// wrong-length `validator_id` on any piece). `sender_signature`
/// length is NOT checked here — this helper is also used on the sign
/// side, where the field hasn't been computed yet.
#[uniffi::export]
fn unclesam_wire_notify_cheques_canonical_bytes(
    msg: FfiNotifyCheques,
) -> FfiResult<Vec<u8>> {
    let bundle_id: [u8; 32] = msg.cheque_bundle_id.as_slice().try_into().map_err(|_| {
        FfiError::Other {
            code: "UnclesamWire".to_string(),
            message: format!(
                "cheque_bundle_id must be 32 bytes (got {})",
                msg.cheque_bundle_id.len()
            ),
            recovery: "Fatal".to_string(),
            is_wallet_terminal: false,
        }
    })?;

    let mut pieces = Vec::with_capacity(msg.expected_pieces.len());
    for (i, p) in msg.expected_pieces.iter().enumerate() {
        let validator_id: [u8; 32] = p.validator_id.as_slice().try_into().map_err(|_| {
            FfiError::Other {
                code: "UnclesamWire".to_string(),
                message: format!(
                    "expected_pieces[{}].validator_id must be 32 bytes (got {})",
                    i,
                    p.validator_id.len()
                ),
                recovery: "Fatal".to_string(),
                is_wallet_terminal: false,
            }
        })?;
        pieces.push(axiom_unclesam_wire::ExpectedPiece {
            validator_id,
            uncle_endpoint: p.uncle_endpoint.clone(),
        });
    }

    // `sender_signature` is irrelevant to canonical_bytes (it isn't in
    // the input) — pass zeros so a too-short or absent field on the
    // sign side doesn't trip the wire struct's [u8; 64] constraint.
    let inner = axiom_unclesam_wire::NotifyCheques {
        cheque_bundle_id: bundle_id,
        sender_wallet_id: msg.sender_wallet_id,
        receiver_wallet_id: msg.receiver_wallet_id,
        amount_atoms: msg.amount_atoms,
        expected_pieces: pieces,
        swift_reference: msg.swift_reference,
        issued_at_wall_ns: msg.issued_at_wall_ns,
        issued_at_tick: msg.issued_at_tick,
        sender_signature: [0u8; 64],
    };

    Ok(axiom_unclesam_wire::canonical_bytes(&inner))
}

#[cfg(test)]
mod scar_settling_ffi_tests {
    /// ForkSettlement wave 5 test 13 — `ScarSettling` crosses the FFI with its
    /// REAL seconds (`RetryAfter:<secs>`), not the canonical `Retry`.
    /// Mutation: `From` uses `e.code.canonical_recovery()` instead of
    /// `e.recovery` → red.
    #[test]
    fn ffi_scar_settling_carries_retry_after_secs() {
        let e: super::FfiError = axiom_sdk_core::inherited_sweep::scar_settling_error(42, 1).into();
        match e {
            super::FfiError::Other { code, recovery, is_wallet_terminal, .. } => {
                assert_eq!(code, "ScarSettling");
                assert_eq!(recovery, "RetryAfter:42");
                assert!(!is_wallet_terminal);
            }
            _ => panic!("ScarSettling must surface as Other{{code:\"ScarSettling\"}}"),
        }
        assert_eq!(super::origin_settlement_parts(axiom_sdk_core::types::OriginSettlement::SettlesIn(7)),
            ("settling".to_string(), Some(7)));
    }
}

#[cfg(test)]
mod decode_address_panic_tests {
    use super::decode_address;

    /// decode_address must NEVER panic, for any input the SendView could feed it
    /// as the user types. Pre-fix, malformed input panicked in core/logic's
    /// extract_security_level and crashed the app. Also reports which raw inputs
    /// panic the underlying core decoder (for the Linux/Core follow-up).
    #[test]
    fn decode_address_never_panics_on_hostile_input() {
        let inputs = [
            "", " ", "a", "@", "/", "@/", "test@", "@x.com", "test@x.com",
            "test@x.com/", "test@x.com/abc", "x/y/z", "café@x.com/é",
            "🙂@x.com/🙂", "a@b-XX", "a@b-P", "a@b-P-XX",
            "burn@axiom.protocol", "developer@axiom.internal/deadbeef",
            &"x".repeat(5000),
        ];
        for s in inputs {
            // The guarded FFI fn must return without crashing.
            let _ = decode_address(s.to_string());
            // Report whether the RAW core decoder panics on this input.
            let raw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                axiom_sdk_core::wallet_id_decode_tier(s)
            }));
            if raw.is_err() {
                eprintln!("[CORE-PANIC] wallet_id_decode_tier panics on {:?}", s);
            }
        }
    }
}

#[cfg(test)]
mod hibernation_tests {
    use super::{wrap_axiom_wallet, AppStorage, CoreWallet, DesktopPlatform};

    /// YPX-020 — the FFI `hibernation_until()` accessor must report the
    /// wallet's authoritative deadline: `0` for a fresh wallet, and the
    /// live value once a re-anchor sets it. This is the value the Mac UI
    /// polls to drive the HIBERNATING badge/countdown and to gate
    /// Send/Redeem; reading a stale/wrong value would either freeze a
    /// usable wallet or let a doomed in-window send through.
    #[test]
    fn hibernation_until_reflects_wallet_state() {
        let parent = std::env::temp_dir()
            .join(format!("axiom_hib_test_{}", std::process::id()));
        let parent_str = parent.to_str().unwrap().to_string();
        let _ = std::fs::create_dir_all(&parent);

        let inner = CoreWallet::create(
            "hibtest",
            "hibtest@axiom.internal",
            "pw-correct-horse",
            &parent_str,
            AppStorage::plain(),
            DesktopPlatform::new(),
        )
        .expect("wallet create");

        let w = wrap_axiom_wallet(inner);

        // Fresh wallet is not hibernating.
        assert_eq!(w.hibernation_until(), 0, "fresh wallet must report 0");

        // Set a deadline directly on the wallet (stands in for what a
        // committed hal_reanchor() does) and confirm the accessor's
        // live try_lock read surfaces it.
        const DEADLINE: u64 = 4_000_000_000;
        w.inner.lock().unwrap().set_hibernation_until(DEADLINE);
        assert_eq!(
            w.hibernation_until(),
            DEADLINE,
            "accessor must surface the live wallet hibernation deadline",
        );

        let _ = std::fs::remove_dir_all(&parent);
    }
}

#[cfg(test)]
mod pending_registration_tests {
    use super::{wrap_axiom_wallet, AppStorage, CoreWallet, DesktopPlatform};
    use axiom_sdk_core::wallet::PendingRegistration;

    fn entry(txid: u8, created_at: u64, attempts: u32, last_attempt_at: u64) -> PendingRegistration {
        PendingRegistration {
            txid: vec![txid; 32],
            old_state_id: vec![0xA0; 32],
            new_state_id: vec![0xB0; 32],
            witness_sigs_cbor: Vec::new(),
            receipt_cbor: None,
            tx_amount: None,
            is_genesis_claim: false,
            created_at,
            attempts,
            last_attempt_at,
            preimage: axiom_core_logic::nabla_wire::LegPreimage::Redeem { redeem: axiom_core_logic::types::RedeemPreimage {
                cheque_txid: [txid; 32], receiver_pk: [0x11; 32], new_balance: 0,
                new_state_id: [0xB0; 32], consumed_state_id: [0xA0; 32],
            }, cheque: axiom_core_logic::types::OriginRecord { preimage: axiom_core_logic::types::WitnessPreimage { consumed_state_id: [0; 32], client_pk: [0x22; 32], wallet_seq: 1, receiver_wallet_id: Default::default(), amount: 0, nonce: 0 }, epoch: 0, kind: axiom_core_logic::types::LegKind::Send } /* KI#241 F-2: fixture origin, never verified here */ }, // W7e-a fixture
            declared: axiom_sdk_core::wallet::DeclaredAnchor { balance: 0, hibernation_until: 0, wall_clock_lock: 0, emission_claimed_epoch: 0, stake_floor_until: 0, wallet_format: axiom_core_logic::types::WalletFormat::CURRENT },
        }
    }

    /// YP-SDK §8.4.0. The queue is STRICTLY ORDERED — Nabla holds one head
    /// per wallet, so only the oldest entry can currently register. The UI
    /// disables per-row retry on everything else, and it decides that from
    /// `is_head`. If this mapping is wrong in either direction the UI either
    /// blocks a retry that would have worked, or offers one that is
    /// guaranteed to fail and silently burns an attempt.
    ///
    /// Insertion order is deliberately NOT chronological here: the getter
    /// must sort by `created_at`, not trust the stored order.
    #[test]
    fn pending_rows_are_chronological_and_only_the_oldest_is_head() {
        let parent = std::env::temp_dir()
            .join(format!("axiom_pendreg_test_{}", std::process::id()));
        let parent_str = parent.to_str().unwrap().to_string();
        let _ = std::fs::create_dir_all(&parent);

        let mut inner = CoreWallet::create(
            "pendregtest",
            "pendregtest@axiom.internal",
            "pw-correct-horse",
            &parent_str,
            AppStorage::plain(),
            DesktopPlatform::new(),
        )
        .expect("wallet create");

        // Newest first on the way in — the getter must reorder.
        inner.add_pending_registration(entry(0x33, 3_000, 1, 3_000));
        inner.add_pending_registration(entry(0x11, 1_000, 4, 1_000));
        inner.add_pending_registration(entry(0x22, 2_000, 2, 2_000));

        let w = wrap_axiom_wallet(inner);
        let rows = w.pending_registrations();

        assert_eq!(rows.len(), 3, "every queued entry must be listed");
        assert_eq!(
            rows.iter().map(|r| r.created_at).collect::<Vec<_>>(),
            vec![1_000, 2_000, 3_000],
            "rows must be sorted oldest-first, matching the sweep order",
        );
        assert!(rows[0].is_head, "the oldest entry is the head");
        assert!(!rows[1].is_head && !rows[2].is_head,
                "only ONE entry may be head — everything else is blocked behind it");

        // Backoff schedule is 1s, 5s, 30s, 300s, 1800s, then 3600s.
        // attempts=4 -> 300s after last_attempt_at.
        assert_eq!(rows[0].attempts, 4);
        assert_eq!(rows[0].next_retry_at, 1_000 + 300,
                   "next_retry_at must be last_attempt_at + backoff(attempts)");
        // attempts=2 -> 5s.
        assert_eq!(rows[1].next_retry_at, 2_000 + 5);

        // These stamps are in 1970, so every entry is long past due.
        assert!(rows.iter().all(|r| r.is_ready_for_retry),
                "entries whose backoff window has elapsed must read as ready");

        // No history rows exist for these synthetic txids, so the amount is
        // unknown — and that must be VISIBLE, not rendered as 0.00 AXC.
        assert!(rows.iter().all(|r| !r.amount_known && r.amount == 0),
                "a missing amount must be flagged, never shown as a real zero");

        let _ = std::fs::remove_dir_all(&parent);
    }

    /// An empty queue must produce an empty list — the UI's "nothing
    /// awaiting registration" state depends on it.
    #[test]
    fn fresh_wallet_has_an_empty_queue() {
        let parent = std::env::temp_dir()
            .join(format!("axiom_pendreg_empty_{}", std::process::id()));
        let parent_str = parent.to_str().unwrap().to_string();
        let _ = std::fs::create_dir_all(&parent);

        let inner = CoreWallet::create(
            "pendregempty",
            "pendregempty@axiom.internal",
            "pw-correct-horse",
            &parent_str,
            AppStorage::plain(),
            DesktopPlatform::new(),
        )
        .expect("wallet create");

        let w = wrap_axiom_wallet(inner);
        assert!(w.pending_registrations().is_empty());

        let _ = std::fs::remove_dir_all(&parent);
    }
}
