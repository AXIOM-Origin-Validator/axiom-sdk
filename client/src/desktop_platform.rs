//! Desktop Platform implementation — flock, getrandom, std::time.

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::{LockGuard, Platform};

use std::fs;

/// Desktop platform: flock on Unix, getrandom, std::time.
///
/// `Clone + Copy` because the post-2c/3c/4c cutover paths
/// (`pub fn send` / `redeem` / `heal`) need to hand the platform
/// to `*_via_machine` separately from the `&mut Wallet` borrow —
/// they clone it off `wallet.platform_ref()` before taking the
/// machine's borrow on the wallet itself. Trivial since the type
/// is unit.
#[derive(Clone, Copy)]
pub struct DesktopPlatform;

impl Default for DesktopPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopPlatform {
    pub fn new() -> Self {
        DesktopPlatform
    }
}

/// A lock guard backed by an flock'd file descriptor.
///
/// Prints `[FLOCK-RELEASED]` on Drop so investigations can pair acquires
/// with releases and see exact hold durations per wallet.
///
/// **Spike instrumentation (2026-06-01).** When `AXIOM_FLOCK_SPIKE_TRACE=1`
/// the acquire site captures a backtrace and stashes it; on Drop, if
/// `held_ms >= AXIOM_FLOCK_SPIKE_MS` (default 500), we emit a
/// `[FLOCK-SPIKE]` line with `pid` / `path` / `held_ms` / `acquire_backtrace`.
/// This was added to reproduce the T+12:51 verify-soak hang where flock
/// hold went from sub-ms to 8-10 seconds — we need to know which code
/// path acquired the lock during the spike (send / redeem / heal / save
/// from an unexpected caller).
struct FlockGuard {
    _file: fs::File,
    path: String,
    pid: u32,
    acquired_at: std::time::Instant,
    /// `Some(_)` only when `AXIOM_FLOCK_SPIKE_TRACE=1`. Otherwise we skip
    /// the capture cost entirely (force_capture symbolicates eagerly and
    /// is not free on hot wallet save paths).
    acquire_backtrace: Option<std::backtrace::Backtrace>,
}

impl LockGuard for FlockGuard {}

fn flock_spike_threshold_ms() -> u128 {
    std::env::var("AXIOM_FLOCK_SPIKE_MS")
        .ok()
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(500)
}

fn flock_spike_trace_enabled() -> bool {
    matches!(
        std::env::var("AXIOM_FLOCK_SPIKE_TRACE").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE"),
    )
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let held_ms = self.acquired_at.elapsed().as_millis();
        eprintln!(
            "[FLOCK-RELEASED] pid={} path={} held_ms={}",
            self.pid, self.path, held_ms,
        );
        if held_ms >= flock_spike_threshold_ms() {
            // Always log the spike marker so soak log grep finds it,
            // even when AXIOM_FLOCK_SPIKE_TRACE wasn't set (in that
            // case we just don't have a backtrace to attach).
            let bt = self
                .acquire_backtrace
                .as_ref()
                .map(|b| format!("{:?}", b))
                .unwrap_or_else(|| {
                    "<no acquire backtrace — re-run with AXIOM_FLOCK_SPIKE_TRACE=1>"
                        .to_string()
                });
            eprintln!(
                "[FLOCK-SPIKE] pid={} path={} held_ms={} acquire_backtrace={}",
                self.pid, self.path, held_ms, bt,
            );
        }
    }
}

// Safety: FlockGuard holds a File which is Send + Sync.
// The flock is process-wide and releasing via Drop (file close) is safe.
unsafe impl Send for FlockGuard {}
unsafe impl Sync for FlockGuard {}

impl Platform for DesktopPlatform {
    fn acquire_lock(&self, name: &str) -> SdkResult<Box<dyn LockGuard>> {
        // Ensure parent directory exists
        let path = std::path::Path::new(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SdkError::fatal(ErrorCode::StorageError, format!("mkdir for lock: {}", e))
            })?;
        }

        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(name)
            .map_err(|e| {
                SdkError::fatal(ErrorCode::StorageError, format!("Open lock file: {}", e))
            })?;

        // flock with bounded retry up to 200ms (10 × 20ms). The 30s
        // window from the prior commit was a diagnostic crutch — back
        // when cross-wallet contention (6bcf2d5 -> 7d257cf) made it
        // unclear whether 30s holds were structural or transient. Now
        // that 7d257cf eliminated the cross-wallet load, every legit
        // case where a subprocess can acquire the lock at all should
        // do so within a sub-millisecond post-exit-fd-cleanup window.
        // Any FLOCK-EXHAUSTED at 200ms is a real same-wallet concurrent
        // fork — which `--no-concurrent-forks` should prevent at the
        // parent — and surfacing it fast (instead of waiting 30s)
        // releases the parent's fork slot immediately so the next
        // subprocess can run on an idle wallet. Net effect: throughput
        // climbs because failed forks no longer waste 30s of
        // subprocess time.
        //
        // The [FLOCK-ATTEMPT] / [FLOCK-ACQUIRED] / [FLOCK-RELEASED]
        // log triplet stays in place so the harness's behaviour is
        // observable per wallet/pid.
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let pid = std::process::id();
            eprintln!("[FLOCK-ATTEMPT] pid={} path={}", pid, name);
            let fd = file.as_raw_fd();
            const MAX_ATTEMPTS: u32 = 10;
            const RETRY_SLEEP_MS: u64 = 20;
            let mut last_errno = None;
            let mut acquired = false;
            let attempt_start = std::time::Instant::now();
            for attempt in 0..MAX_ATTEMPTS {
                let ret = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                if ret == 0 {
                    eprintln!(
                        "[FLOCK-ACQUIRED] pid={} path={} attempt={} waited_ms={}",
                        pid,
                        name,
                        attempt,
                        attempt_start.elapsed().as_millis(),
                    );
                    acquired = true;
                    break;
                }
                let errno = std::io::Error::last_os_error();
                if errno.raw_os_error() != Some(libc::EWOULDBLOCK) {
                    return Err(SdkError::fatal(
                        ErrorCode::StorageError,
                        format!("flock failed: {}", errno),
                    ));
                }
                last_errno = Some(errno);
                std::thread::sleep(std::time::Duration::from_millis(RETRY_SLEEP_MS));
            }
            if !acquired {
                eprintln!(
                    "[FLOCK-EXHAUSTED] pid={} path={} waited_ms={}",
                    pid,
                    name,
                    attempt_start.elapsed().as_millis(),
                );
                return Err(SdkError {
                    code: ErrorCode::WalletLocked,
                    message: format!(
                        "Wallet locked by another process after {} retries over {}ms ({})",
                        MAX_ATTEMPTS,
                        MAX_ATTEMPTS as u64 * RETRY_SLEEP_MS,
                        last_errno.map(|e| format!("{}", e)).unwrap_or_else(|| "unknown".into()),
                    ),
                    recovery: axiom_sdk_core::errors::Recovery::RetryAfter(1),
                    network_code: None,
                });
            }
        }

        #[cfg(windows)]
        {
            // TODO: LockFileEx for Windows
            // For now, no-op on Windows (development happens on Linux/Mac)
        }

        let acquire_backtrace = if flock_spike_trace_enabled() {
            Some(std::backtrace::Backtrace::force_capture())
        } else {
            None
        };
        Ok(Box::new(FlockGuard {
            _file: file,
            path: name.to_string(),
            pid: std::process::id(),
            acquired_at: std::time::Instant::now(),
            acquire_backtrace,
        }))
    }

    fn random_bytes(&self, buf: &mut [u8]) {
        getrandom::getrandom(buf).expect("getrandom failed");
    }

    fn now_unix_secs(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time before epoch")
            .as_secs()
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}
