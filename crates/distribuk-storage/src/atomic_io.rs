use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use distribuk_application::{AppResult, ApplicationError, LockGuard};
use fs2::FileExt;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// RAII advisory OS file lock guard backed by `fs2`.
/// Unlocks automatically when dropped.
pub struct FileLockGuard {
    file: File,
}

impl LockGuard for FileLockGuard {}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Ensures `dir` exists; on Unix, optionally restricts permissions to `0700`.
pub fn ensure_dir(dir: &Path, owner_only: bool) -> AppResult<()> {
    fs::create_dir_all(dir)
        .map_err(|e| ApplicationError::Storage(format!("create_dir_all {}: {e}", dir.display())))?;

    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms).map_err(|e| {
            ApplicationError::Storage(format!("chmod 0700 {}: {e}", dir.display()))
        })?;
    }
    #[cfg(not(unix))]
    let _ = owner_only;

    Ok(())
}

/// Opens (creating if needed) a sentinel lock file and acquires an EXCLUSIVE advisory OS lock.
pub fn lock_exclusive(lock_path: &Path) -> AppResult<FileLockGuard> {
    let file = open_lock_file(lock_path)?;
    file.lock_exclusive().map_err(|e| {
        ApplicationError::Storage(format!("lock_exclusive {}: {e}", lock_path.display()))
    })?;
    Ok(FileLockGuard { file })
}

/// Opens (creating if needed) a sentinel lock file and acquires a SHARED advisory OS lock.
pub fn lock_shared(lock_path: &Path) -> AppResult<FileLockGuard> {
    let file = open_lock_file(lock_path)?;
    file.lock_shared().map_err(|e| {
        ApplicationError::Storage(format!("lock_shared {}: {e}", lock_path.display()))
    })?;
    Ok(FileLockGuard { file })
}

fn open_lock_file(lock_path: &Path) -> AppResult<File> {
    if let Some(parent) = lock_path.parent() {
        ensure_dir(parent, true)?;
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(lock_path).map_err(|e| {
        ApplicationError::Storage(format!("open lock file {}: {e}", lock_path.display()))
    })
}

/// Crash-safe atomic file write:
/// 1. Create sibling temp file with mode `0600`.
/// 2. `write_all` + `sync_all`.
/// 3. Atomic POSIX `rename` into `target_path`.
/// 4. `sync_all` on parent directory.
pub fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = target_path.parent().ok_or_else(|| {
        ApplicationError::Storage(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;
    ensure_dir(parent, true)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            ApplicationError::Storage(format!("invalid target filename: {}", target_path.display()))
        })?;

    let tmp_path = unique_temp_path(parent, file_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target_path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApplicationError::Storage(format!(
            "atomic write to {} failed: {err}",
            target_path.display()
        )));
    }

    // Best-effort parent directory fsync to persist directory entry rename.
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

/// Reads a file if it exists, returning `Ok(None)` on `NotFound`.
pub fn read_file_optional(path: &Path) -> AppResult<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(ApplicationError::Storage(format!(
            "read {}: {err}",
            path.display()
        ))),
    }
}

/// Removes a file if it exists (idempotent on `NotFound`).
pub fn remove_file_if_exists(path: &Path) -> AppResult<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ApplicationError::Storage(format!(
            "remove {}: {err}",
            path.display()
        ))),
    }
}

fn unique_temp_path(parent: &Path, file_name: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{file_name}.tmp.{pid}.{seq}"))
}
