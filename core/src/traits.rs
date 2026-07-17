//! The three IO traits — Storage, Transport, Platform.
//!
//! axiom-sdk-core does ZERO IO. All IO flows through these traits.
//! Platform-specific crates (axiom-sdk for desktop, axiom-sdk-wasm for
//! browser, etc.) provide implementations. See YP SDK §2.1.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::errors::SdkResult;

/// Storage: read and write wallet state, maildir files, cheques.
///
/// Desktop/mobile: filesystem (std::fs).
/// WASM: front-end provides (OPFS, IndexedDB, or custom).
///
/// The SDK uses this for ALL file operations including the maildir
/// model for validator communication (inbox/new, outbox/pending).
pub trait Storage {
    /// Read a file's contents. Returns `Ok(None)` if file doesn't exist.
    fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>>;

    /// Write a file atomically (write-to-tmp + rename where supported).
    fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()>;

    /// List file names in a directory. Returns empty vec if dir doesn't exist.
    fn list_dir(&self, path: &str) -> SdkResult<Vec<String>>;

    /// Move/rename a file (for maildir new/ -> cur/ transitions).
    fn rename(&self, from: &str, to: &str) -> SdkResult<()>;

    /// Create directory tree (like mkdir -p).
    fn mkdir_p(&self, path: &str) -> SdkResult<()>;

    /// Delete a file. No error if the file doesn't exist.
    fn remove(&self, path: &str) -> SdkResult<()>;
}

/// A lock guard — the lock releases when this is dropped.
/// Must be Send + Sync for PyO3 compatibility.
pub trait LockGuard: Send + Sync {}

/// Platform: OS-level services that vary per target.
///
/// Desktop/mobile: flock + getrandom + std::time.
/// WASM: no-op lock + crypto.getRandomValues + Date.now().
pub trait Platform {
    /// Acquire an exclusive lock on a named resource.
    /// Returns a guard — the lock releases when the guard is dropped.
    /// WASM: no-op (single-threaded).
    fn acquire_lock(&self, name: &str) -> SdkResult<Box<dyn LockGuard>>;

    /// Fill buffer with cryptographically secure random bytes.
    fn random_bytes(&self, buf: &mut [u8]);

    /// Current Unix timestamp in seconds.
    fn now_unix_secs(&self) -> u64;

    /// Sleep for the given number of milliseconds.
    /// Used for polling loops (maildir inbox checks during send).
    fn sleep_ms(&self, ms: u64);
}

/// Nabla client: TCP CBOR communication with Nabla nodes.
///
/// The SDK talks to Nabla directly via TCP — Nabla is infrastructure,
/// not a carrier. This is built into the SDK by default (desktop/mobile
/// use std::net::TcpStream). WASM overrides with a fetch-based impl.
///
/// This is the ONLY network IO the SDK does. Validator communication
/// goes through the maildir model (outbox/inbox) — the developer's
/// email layer handles actual delivery.
pub trait NablaTransport {
    /// Send a CBOR message to a Nabla node and read the response.
    /// Wire format: [4-byte BE length][CBOR payload].
    fn send_recv(&self, address: &str, payload: &[u8]) -> SdkResult<Vec<u8>>;

    /// HTTP request to a Nabla node (supplemental registration, CLARA, etc.).
    fn http_request(
        &self,
        address: &str,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> SdkResult<Vec<u8>>;
}
