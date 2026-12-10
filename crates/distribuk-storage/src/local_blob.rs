use std::path::PathBuf;

use async_trait::async_trait;
use distribuk_application::{AppResult, ApplicationError, BlobStoragePort};

use crate::atomic_io::{atomic_write_file, ensure_dir, read_file_optional, remove_file_if_exists};

/// Local filesystem `BlobStoragePort` adapter storing pre-encrypted `PqEnvelopeV1` blobs
/// under `{data_dir}/blobs/` with strict path-traversal protection and atomic writes.
pub struct LocalFsBlobStorage {
    blobs_root: PathBuf,
}

impl LocalFsBlobStorage {
    /// Creates a new `LocalFsBlobStorage` storing blobs under `{data_dir}/blobs/`.
    pub fn new(data_dir: impl Into<PathBuf>) -> AppResult<Self> {
        let blobs_root = data_dir.into().join("blobs");
        ensure_dir(&blobs_root, true)?;
        Ok(Self { blobs_root })
    }

    /// Strictly validates a blob key and resolves it cleanly under `blobs_root`.
    pub fn resolve_key(&self, key: &str) -> AppResult<PathBuf> {
        if key.is_empty() || key.len() > 512 {
            return Err(ApplicationError::Storage(
                "blob key must be 1..=512 characters".into(),
            ));
        }
        if key.starts_with('/') || key.ends_with('/') || key.contains('\\') || key.contains('\0') {
            return Err(ApplicationError::Storage(
                "blob key contains forbidden path characters".into(),
            ));
        }
        if !key.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'.' | b'-')
        }) {
            return Err(ApplicationError::Storage(
                "blob key contains disallowed characters".into(),
            ));
        }

        // Normalize optional leading "blobs/" prefix so "blobs/{uid}/{aid}.blob.enc"
        // maps directly to "{data_dir}/blobs/{uid}/{aid}.blob.enc".
        let normalized = key.strip_prefix("blobs/").unwrap_or(key);
        if normalized.is_empty() {
            return Err(ApplicationError::Storage("blob key cannot be empty".into()));
        }

        let mut path = self.blobs_root.clone();
        for segment in normalized.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." || segment.contains("..") {
                return Err(ApplicationError::Storage(
                    "blob key contains path traversal segment".into(),
                ));
            }
            path.push(segment);
        }
        Ok(path)
    }

    async fn run_blocking<F, T>(f: F) -> AppResult<T>
    where
        F: FnOnce() -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| ApplicationError::Internal(format!("blocking blob task failed: {e}")))?
    }
}

#[async_trait]
impl BlobStoragePort for LocalFsBlobStorage {
    async fn put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> AppResult<()> {
        let path = self.resolve_key(key)?;
        Self::run_blocking(move || atomic_write_file(&path, &encrypted_bytes)).await
    }

    async fn get_blob(&self, key: &str) -> AppResult<Vec<u8>> {
        let path = self.resolve_key(key)?;
        let key_owned = key.to_owned();
        Self::run_blocking(move || {
            read_file_optional(&path)?
                .ok_or_else(|| ApplicationError::NotFound(format!("blob {key_owned}")))
        })
        .await
    }

    async fn delete_blob(&self, key: &str) -> AppResult<()> {
        let path = self.resolve_key(key)?;
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn exists_blob(&self, key: &str) -> AppResult<bool> {
        let path = self.resolve_key(key)?;
        Self::run_blocking(move || Ok(path.exists())).await
    }

    fn backend_name(&self) -> &'static str {
        "local_fs"
    }
}
