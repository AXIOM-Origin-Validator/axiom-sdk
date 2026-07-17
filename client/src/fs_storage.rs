//! Filesystem-backed Storage implementation for desktop platforms.

use axiom_sdk_core::errors::{ErrorCode, SdkError, SdkResult};
use axiom_sdk_core::traits::Storage;

use std::fs;
use std::io::Write;
use std::path::PathBuf;

/// Filesystem storage using std::fs with atomic writes (tmp + rename).
#[derive(Clone, Copy, Default)]
pub struct FsStorage;

impl FsStorage {
    pub fn new() -> Self {
        FsStorage
    }
}

impl Storage for FsStorage {
    fn read(&self, path: &str) -> SdkResult<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SdkError::fatal(
                ErrorCode::StorageError,
                format!("Read failed: {}: {}", path, e),
            )),
        }
    }

    fn write_atomic(&self, path: &str, data: &[u8]) -> SdkResult<()> {
        // Per-phase timing instrumentation (2026-06-01). The T+12:51
        // verify-soak hang showed flock holds of 8-10 SECONDS where
        // wallet.save was the last thing inside the lock. We don't yet
        // know whether the bulk of the 8s is encode_wallet (caller side),
        // file create, write_all, fsync, or rename. This logs a single
        // [WRITE-ATOMIC-SLOW] line per write when total_us crosses
        // AXIOM_WRITE_ATOMIC_SLOW_US (default 100_000 = 100 ms) — far
        // below the spike threshold, so we capture the precursor curve
        // and not just the worst cases.
        let t_start = std::time::Instant::now();
        let path_buf = PathBuf::from(path);
        if let Some(parent) = path_buf.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SdkError::fatal(ErrorCode::StorageError, format!("mkdir failed: {}", e))
            })?;
        }
        let t_mkdir = t_start.elapsed().as_micros();

        let tmp_path = format!("{}.tmp.{}", path, std::process::id());
        let mut f = fs::File::create(&tmp_path).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Create tmp failed: {}", e))
        })?;
        let t_create = t_start.elapsed().as_micros();

        f.write_all(data).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Write failed: {}", e))
        })?;
        let t_write = t_start.elapsed().as_micros();

        f.flush().map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Flush failed: {}", e))
        })?;
        let t_flush = t_start.elapsed().as_micros();

        // fsync before rename for crash safety
        f.sync_all().ok(); // Some fs (tmpfs) don't support fsync
        let t_fsync = t_start.elapsed().as_micros();

        fs::rename(&tmp_path, path).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Rename failed: {}", e))
        })?;
        let t_rename = t_start.elapsed().as_micros();

        let slow_threshold_us = std::env::var("AXIOM_WRITE_ATOMIC_SLOW_US")
            .ok()
            .and_then(|s| s.parse::<u128>().ok())
            .unwrap_or(100_000);
        if t_rename >= slow_threshold_us {
            eprintln!(
                "[WRITE-ATOMIC-SLOW] pid={} path={} bytes={} mkdir_us={} create_us={} write_us={} flush_us={} fsync_us={} rename_us={}",
                std::process::id(),
                path,
                data.len(),
                t_mkdir,
                t_create - t_mkdir,
                t_write - t_create,
                t_flush - t_write,
                t_fsync - t_flush,
                t_rename - t_fsync,
            );
        }

        Ok(())
    }

    fn list_dir(&self, path: &str) -> SdkResult<Vec<String>> {
        match fs::read_dir(path) {
            Ok(entries) => {
                let mut result = Vec::new();
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        result.push(name.to_string());
                    }
                }
                result.sort();
                Ok(result)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(SdkError::fatal(
                ErrorCode::StorageError,
                format!("List dir failed: {}: {}", path, e),
            )),
        }
    }

    fn rename(&self, from: &str, to: &str) -> SdkResult<()> {
        fs::rename(from, to).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Rename failed: {}", e))
        })
    }

    fn mkdir_p(&self, path: &str) -> SdkResult<()> {
        fs::create_dir_all(path).map_err(|e| {
            SdkError::fatal(ErrorCode::StorageError, format!("Mkdir failed: {}", e))
        })
    }

    fn remove(&self, path: &str) -> SdkResult<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SdkError::fatal(
                ErrorCode::StorageError,
                format!("Remove failed: {}", e),
            )),
        }
    }
}
