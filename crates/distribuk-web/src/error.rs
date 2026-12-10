use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use distribuk_application::ApplicationError;
use distribuk_domain::DomainError;
use serde::Serialize;
use serde_json::{Value, json};

/// Standardized JSON API error envelope (ARCHITECTURE.md §9.2).
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
    pub retry_after_secs: Option<u64>,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
            retry_after_secs: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "VALIDATION_ERROR", message)
    }

    pub fn csrf_required() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "CSRF_REQUIRED",
            "Missing or invalid CSRF protection header.",
        )
    }

    pub fn rate_limited(retry_after_secs: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "RATE_LIMITED",
            message: "Too many requests. Please wait before trying again.".into(),
            details: Some(json!({ "retry_after_secs": retry_after_secs })),
            retry_after_secs: Some(retry_after_secs.max(1)),
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(err: DomainError) -> Self {
        match err {
            DomainError::Validation(m)
            | DomainError::InvalidEmail(m)
            | DomainError::InvalidDomain(m)
            | DomainError::InvalidFilename(m)
            | DomainError::InvalidSha256(m)
            | DomainError::InvalidToken(m)
            | DomainError::InvalidExpirationPolicy(m)
            | DomainError::InvalidAccessPolicy(m) => Self::validation(m),

            DomainError::AuthenticationRequired => Self::new(
                StatusCode::UNAUTHORIZED,
                "AUTHENTICATION_REQUIRED",
                "Authentication is required to access this resource.",
            ),
            DomainError::PassphraseRequired => Self::new(
                StatusCode::UNAUTHORIZED,
                "PASSPHRASE_REQUIRED",
                "A passphrase is required to unlock this share.",
            ),
            DomainError::AccessDenied => Self::new(
                StatusCode::FORBIDDEN,
                "ACCESS_DENIED",
                "You are not authorized to access this resource.",
            ),
            DomainError::InvalidPassphrase => Self::new(
                StatusCode::FORBIDDEN,
                "INVALID_PASSPHRASE",
                "Incorrect passphrase.",
            ),
            DomainError::OtpRequired => Self::new(
                StatusCode::UNAUTHORIZED,
                "OTP_REQUIRED",
                "Email verification code is required to access this share.",
            ),
            DomainError::InvalidOtp => Self::new(
                StatusCode::FORBIDDEN,
                "INVALID_OTP",
                "Invalid or expired verification code.",
            ),
            DomainError::OtpExpired => Self::new(
                StatusCode::UNAUTHORIZED,
                "OTP_EXPIRED",
                "This verification code has expired. Request a new code to continue.",
            ),
            DomainError::OtpLockedOut => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "OTP_LOCKED_OUT",
                "Too many incorrect verification code attempts. Request a new code after the cooldown.",
            )
            .with_details(json!({ "max_attempts": distribuk_domain::OTP_MAX_ATTEMPTS })),
            DomainError::OtpCooldownActive { retry_after_secs } => {
                let retry = retry_after_secs.max(1);
                Self {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    code: "OTP_COOLDOWN_ACTIVE",
                    message: format!(
                        "Please wait {retry} seconds before requesting another verification code."
                    ),
                    details: Some(json!({ "retry_after_secs": retry })),
                    retry_after_secs: Some(retry),
                }
            }
            DomainError::EmailProviderRequiredForOtp => Self::new(
                StatusCode::BAD_REQUEST,
                "EMAIL_PROVIDER_REQUIRED_FOR_OTP",
                "Email OTP shares require a configured email delivery provider.",
            ),
            DomainError::ShareRevoked => Self::new(
                StatusCode::GONE,
                "SHARE_REVOKED",
                "This share has been revoked by its owner.",
            )
            .with_details(json!({ "reason": "revoked" })),
            DomainError::ShareExpiredByTime => Self::new(
                StatusCode::GONE,
                "SHARE_EXPIRED",
                "This share has expired and is no longer available.",
            )
            .with_details(json!({ "reason": "expired_by_time" })),
            DomainError::ShareExpiredByInactivity => Self::new(
                StatusCode::GONE,
                "SHARE_EXPIRED",
                "This share expired due to inactivity.",
            )
            .with_details(json!({ "reason": "expired_by_inactivity" })),
            DomainError::ShareExhausted => Self::new(
                StatusCode::GONE,
                "SHARE_EXHAUSTED",
                "This share has reached its maximum download limit.",
            )
            .with_details(json!({ "reason": "exhausted" })),
            DomainError::ShareNotYetAvailable { available_from } => Self::new(
                StatusCode::TOO_EARLY,
                "SHARE_NOT_YET_AVAILABLE",
                "This share is scheduled for a future time and is not yet available.",
            )
            .with_details(json!({ "available_from": available_from.to_rfc3339() })),
            DomainError::RecipientDownloadLimitReached => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RECIPIENT_DOWNLOAD_LIMIT_REACHED",
                "You have reached the per-recipient download limit for this share.",
            ),
            DomainError::SingleAssetTooLarge {
                size_bytes,
                max_bytes,
            } => Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SINGLE_ASSET_TOO_LARGE",
                format!("File size ({size_bytes} bytes) exceeds maximum allowed ({max_bytes} bytes)."),
            )
            .with_details(json!({ "size_bytes": size_bytes, "max_bytes": max_bytes })),
            DomainError::GroupQuotaExceeded {
                current_bytes,
                added_bytes,
                max_bytes,
            } => Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "GROUP_QUOTA_EXCEEDED",
                format!("Adding {added_bytes} bytes exceeds maximum group size ({max_bytes} bytes)."),
            )
            .with_details(json!({
                "current_bytes": current_bytes,
                "added_bytes": added_bytes,
                "max_bytes": max_bytes
            })),
            DomainError::UserQuotaExceeded {
                used_bytes,
                added_bytes,
                limit_bytes,
            } => Self::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "USER_QUOTA_EXCEEDED",
                format!("Upload exceeds your storage quota ({limit_bytes} bytes)."),
            )
            .with_details(json!({
                "used_bytes": used_bytes,
                "added_bytes": added_bytes,
                "limit_bytes": limit_bytes
            })),
            DomainError::RetentionLimitExceeded { max_retention_days } => Self::new(
                StatusCode::BAD_REQUEST,
                "RETENTION_LIMIT_EXCEEDED",
                format!(
                    "Share expiration exceeds maximum legal retention period of {max_retention_days} days."
                ),
            )
            .with_details(json!({ "max_retention_days": max_retention_days })),
            DomainError::ArithmeticOverflow => Self::new(
                StatusCode::INTERNAL_ERROR_OR_400_SAFE,
                "INTERNAL_ERROR",
                "Arithmetic overflow while processing request.",
            ),
        }
    }
}

trait StatusCodeExt {
    const INTERNAL_ERROR_OR_400_SAFE: StatusCode;
}
impl StatusCodeExt for StatusCode {
    const INTERNAL_ERROR_OR_400_SAFE: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
}

impl From<ApplicationError> for ApiError {
    fn from(err: ApplicationError) -> Self {
        match err {
            ApplicationError::Domain(d) => Self::from(d),
            ApplicationError::NotFound(msg) => Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", msg),
            ApplicationError::Forbidden(msg) => {
                Self::new(StatusCode::FORBIDDEN, "ACCESS_DENIED", msg)
            }
            ApplicationError::Conflict(msg) => {
                Self::new(StatusCode::CONFLICT, "VALIDATION_ERROR", msg)
            }
            ApplicationError::Auth(msg) => {
                Self::new(StatusCode::UNAUTHORIZED, "AUTHENTICATION_REQUIRED", msg)
            }
            ApplicationError::Crypto(ref m)
            | ApplicationError::Storage(ref m)
            | ApplicationError::IntegrityMismatch(ref m)
            | ApplicationError::Email(ref m)
            | ApplicationError::Internal(ref m) => {
                tracing::error!(error = %m, "Internal server error in Distribuk HTTP handler");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An unexpected internal error occurred.",
                )
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
                details: self.details.as_ref(),
            },
        };
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}
