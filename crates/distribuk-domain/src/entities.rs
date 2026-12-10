use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::i18n::Locale;
use crate::policy::{AccessPolicy, ExpirationPolicy};
use crate::value_objects::{
    AssetId, Email, GroupId, SafeFilename, SessionId, Sha256Hex, ShareId, ShareToken, UserId,
};

/// Authenticated user entity persisted from verified Google OIDC claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub google_sub: String,
    pub email: Email,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_admin: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
    #[serde(default)]
    pub preferred_locale: Option<Locale>,
    #[serde(default)]
    pub marketing_opt_in: bool,
    #[serde(default)]
    pub terms_accepted_version: Option<u32>,
    #[serde(default)]
    pub terms_accepted_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub privacy_accepted_version: Option<u32>,
}

impl User {
    pub fn validate_display_name(raw: &str) -> Result<String, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 120 {
            return Err(DomainError::Validation(
                "display_name must be 1..=120 characters".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "display_name cannot contain control characters".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    pub fn as_principal(&self) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            user_id: self.id,
            email: self.email.clone(),
            display_name: self.display_name.clone(),
            is_admin: self.is_admin,
        }
    }
}

/// Lightweight identity projection passed into domain policy evaluation and use cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedPrincipal {
    pub user_id: UserId,
    pub email: Email,
    pub display_name: String,
    pub is_admin: bool,
}

/// Digital asset metadata (plaintext bytes live encrypted in `BlobStoragePort`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub id: AssetId,
    pub owner_id: UserId,
    pub group_id: Option<GroupId>,
    pub filename: SafeFilename,
    pub content_type: String,
    pub size_bytes: u64,
    pub encrypted_size_bytes: u64,
    pub sha256: Sha256Hex,
    pub blob_key: String,
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl Asset {
    /// Validates and normalizes an uploaded MIME content type.
    /// Falls back to `"application/octet-stream"` when absent or blank, and rejects header injection.
    pub fn sanitize_content_type(raw: Option<&str>) -> String {
        let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return "application/octet-stream".to_owned();
        };
        let mime = value.split(';').next().unwrap_or_default().trim();
        let valid = mime.len() <= 127
            && mime.contains('/')
            && mime.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_')
            });
        if valid {
            mime.to_ascii_lowercase()
        } else {
            "application/octet-stream".to_owned()
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// Logical container grouping multiple assets owned by the same user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetGroup {
    pub id: GroupId,
    pub owner_id: UserId,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<AssetId>,
    pub total_size_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AssetGroup {
    pub fn validate_name(raw: &str) -> Result<String, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 120 {
            return Err(DomainError::Validation(
                "group name must be 1..=120 characters".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "group name cannot contain control characters".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    pub fn validate_description(raw: Option<&str>) -> Result<Option<String>, DomainError> {
        let Some(desc) = raw else {
            return Ok(None);
        };
        let trimmed = desc.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.chars().count() > 1000 {
            return Err(DomainError::Validation(
                "group description cannot exceed 1000 characters".into(),
            ));
        }
        Ok(Some(trimmed.to_owned()))
    }
}

/// Target of a share: either a single digital asset or a group of assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ShareTarget {
    SingleAsset { asset_id: AssetId },
    AssetGroup { group_id: GroupId },
}

impl ShareTarget {
    pub fn single_asset(asset_id: AssetId) -> Self {
        Self::SingleAsset { asset_id }
    }

    pub fn asset_group(group_id: GroupId) -> Self {
        Self::AssetGroup { group_id }
    }
}

/// Configured share link with access control, optional passphrase, and multi-mode expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub id: ShareId,
    pub token: ShareToken,
    pub owner_id: UserId,
    pub owner_email: Email,
    pub target: ShareTarget,
    pub title: Option<String>,
    pub access_policy: AccessPolicy,
    pub passphrase_hash: Option<String>,
    pub expiration_policy: ExpirationPolicy,
    pub notify_owner_on_download: bool,
    pub send_invite_emails: bool,
    pub created_at: DateTime<Utc>,
    pub total_downloads: u64,
    pub downloads_by_recipient: BTreeMap<String, u64>,
    pub last_download_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub expiry_notified_at: Option<DateTime<Utc>>,
}

impl Share {
    pub fn validate_title(raw: Option<&str>) -> Result<Option<String>, DomainError> {
        let Some(title) = raw else {
            return Ok(None);
        };
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.chars().count() > 160 {
            return Err(DomainError::Validation(
                "share title cannot exceed 160 characters".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "share title cannot contain control characters".into(),
            ));
        }
        Ok(Some(trimmed.to_owned()))
    }
}

/// Server-side authenticated session stored encrypted on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub user_email: Email,
    pub is_admin: bool,
    pub csrf_token: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub user_agent_hash: Option<Sha256Hex>,
}

impl Session {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// Short-lived OAuth2 CSRF state + PKCE verifier persisted between `/auth/google` and `/auth/callback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthPendingState {
    pub state: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub return_to: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl OAuthPendingState {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    /// Sanitizes an optional post-login redirect path so open redirects are impossible.
    /// Only allows relative paths starting with a single `'/'` (not `"//"` or backslashes/control chars).
    pub fn sanitize_return_to(raw: Option<&str>) -> Option<String> {
        let path = raw?.trim();
        if path.is_empty()
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path.len() > 2048
        {
            return None;
        }
        Some(path.to_owned())
    }
}
