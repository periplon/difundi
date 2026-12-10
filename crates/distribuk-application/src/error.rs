use distribuk_domain::DomainError;
use thiserror::Error;

/// Unified result alias across application ports and use cases.
pub type AppResult<T> = Result<T, ApplicationError>;

/// Application-layer error type bridging domain rule denials and infrastructure adapter failures.
#[derive(Debug, Error)]
pub enum ApplicationError {
    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("authentication error: {0}")]
    Auth(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("integrity verification failed: {0}")]
    IntegrityMismatch(String),

    #[error("email delivery error: {0}")]
    Email(String),

    #[error("internal error: {0}")]
    Internal(String),
}
