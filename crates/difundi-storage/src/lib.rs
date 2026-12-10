//! Plain-file post-quantum encrypted persistence, tamper-evident audit log,
//! and configurable blob storage (LocalFS & S3-compatible with AWS SigV4).
//!
//! ZERO database engines are used anywhere in this crate.

pub mod atomic_io;
pub mod audit_log;
pub mod local_blob;
pub mod metadata_store;
pub mod s3_blob;

pub use atomic_io::{FileLockGuard, atomic_write_file, ensure_dir, lock_exclusive, lock_shared};
pub use audit_log::EncryptedFileAuditLog;
pub use local_blob::LocalFsBlobStorage;
pub use metadata_store::EncryptedFileMetadataStore;
pub use s3_blob::{S3BlobStorage, S3Config};

#[cfg(test)]
mod tests;
