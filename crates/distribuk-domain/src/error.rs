use chrono::{DateTime, Utc};
use thiserror::Error;

/// Pure domain errors representing invariant violations and business rule denials.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("invalid email address: {0}")]
    InvalidEmail(String),

    #[error("invalid domain name: {0}")]
    InvalidDomain(String),

    #[error("invalid filename: {0}")]
    InvalidFilename(String),

    #[error("invalid sha256 digest: {0}")]
    InvalidSha256(String),

    #[error("invalid token: {0}")]
    InvalidToken(String),

    #[error("invalid expiration policy: {0}")]
    InvalidExpirationPolicy(String),

    #[error("invalid access policy: {0}")]
    InvalidAccessPolicy(String),

    #[error("authentication is required to access this resource")]
    AuthenticationRequired,

    #[error("access denied")]
    AccessDenied,

    #[error("a passphrase is required to unlock this share")]
    PassphraseRequired,

    #[error("invalid passphrase")]
    InvalidPassphrase,

    #[error("email verification code is required to access this share")]
    OtpRequired,

    #[error("invalid verification code")]
    InvalidOtp,

    #[error("verification code has expired")]
    OtpExpired,

    #[error("too many incorrect verification code attempts")]
    OtpLockedOut,

    #[error("please wait {retry_after_secs} seconds before requesting another verification code")]
    OtpCooldownActive { retry_after_secs: u64 },

    #[error("email OTP shares require a configured email delivery provider")]
    EmailProviderRequiredForOtp,

    #[error("share has been revoked")]
    ShareRevoked,

    #[error("share has expired")]
    ShareExpiredByTime,

    #[error("share has expired due to inactivity")]
    ShareExpiredByInactivity,

    #[error("share download limit has been exhausted")]
    ShareExhausted,

    #[error("share is not available until {available_from}")]
    ShareNotYetAvailable { available_from: DateTime<Utc> },

    #[error("per-recipient download limit reached for this share")]
    RecipientDownloadLimitReached,

    #[error("single asset size ({size_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)")]
    SingleAssetTooLarge { size_bytes: u64, max_bytes: u64 },

    #[error("group size ({current_bytes} + {added_bytes} bytes) exceeds maximum group size ({max_bytes} bytes)")]
    GroupQuotaExceeded {
        current_bytes: u64,
        added_bytes: u64,
        max_bytes: u64,
    },

    #[error("user quota exceeded ({used_bytes} + {added_bytes} bytes exceeds limit of {limit_bytes} bytes)")]
    UserQuotaExceeded {
        used_bytes: u64,
        added_bytes: u64,
        limit_bytes: u64,
    },

    #[error("share expiration exceeds maximum legal retention period of {max_retention_days} days")]
    RetentionLimitExceeded { max_retention_days: u64 },

    #[error("arithmetic overflow while evaluating size or counter invariant")]
    ArithmeticOverflow,
}
