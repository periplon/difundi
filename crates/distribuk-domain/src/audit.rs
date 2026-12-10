use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::value_objects::{AuditEntryId, Email, Sha256Hex, UserId};

/// Complete set of auditable security and lifecycle events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    UserLoggedIn,
    UserLoggedOut,
    AssetUploaded,
    AssetDeleted,
    GroupCreated,
    GroupUpdated,
    GroupDeleted,
    ShareCreated,
    ShareRevoked,
    ShareExpired,
    AssetDownloaded,
    GroupZipDownloaded,
    PassphraseFailed,
    UnauthorizedAccessAttempt,
    QuotaOverrideUpdated,
    AuditVerified,
    AuditExported,
    ConsentRecorded,
    ConsentWithdrawn,
    PersonalDataExported,
    PersonalDataErased,
    ProfileRectified,
    TermsAccepted,
    AbuseReportSubmitted,
}

impl AuditEventType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserLoggedIn => "user_logged_in",
            Self::UserLoggedOut => "user_logged_out",
            Self::AssetUploaded => "asset_uploaded",
            Self::AssetDeleted => "asset_deleted",
            Self::GroupCreated => "group_created",
            Self::GroupUpdated => "group_updated",
            Self::GroupDeleted => "group_deleted",
            Self::ShareCreated => "share_created",
            Self::ShareRevoked => "share_revoked",
            Self::ShareExpired => "share_expired",
            Self::AssetDownloaded => "asset_downloaded",
            Self::GroupZipDownloaded => "group_zip_downloaded",
            Self::PassphraseFailed => "passphrase_failed",
            Self::UnauthorizedAccessAttempt => "unauthorized_access_attempt",
            Self::QuotaOverrideUpdated => "quota_override_updated",
            Self::AuditVerified => "audit_verified",
            Self::AuditExported => "audit_exported",
            Self::ConsentRecorded => "consent_recorded",
            Self::ConsentWithdrawn => "consent_withdrawn",
            Self::PersonalDataExported => "personal_data_exported",
            Self::PersonalDataErased => "personal_data_erased",
            Self::ProfileRectified => "profile_rectified",
            Self::TermsAccepted => "terms_accepted",
            Self::AbuseReportSubmitted => "abuse_report_submitted",
        }
    }
}

/// Outcome of an audited action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Failed,
}

impl AuditOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
        }
    }
}

/// Actor metadata associated with an audit event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditActor {
    pub user_id: Option<UserId>,
    pub email: Option<Email>,
    pub ip_hash: Option<Sha256Hex>,
}

/// Unchained, unsigned input passed to `AuditLogPort::append`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntryDraft {
    pub event_type: AuditEventType,
    pub actor: AuditActor,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub metadata: BTreeMap<String, String>,
}

/// Deterministic canonical payload hashed with SHA-256 (`"distribuk-audit-v1|" || json`) to produce `entry_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAuditPayload {
    pub sequence: u64,
    pub id: AuditEntryId,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub actor_user_id: Option<UserId>,
    pub actor_email: Option<Email>,
    pub actor_ip_hash: Option<Sha256Hex>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub metadata: BTreeMap<String, String>,
    pub prev_hash: Sha256Hex,
}

/// Tamper-evident hash-chained and ML-DSA-65-signed audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub id: AuditEntryId,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub actor_user_id: Option<UserId>,
    pub actor_email: Option<Email>,
    pub actor_ip_hash: Option<Sha256Hex>,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,
    pub metadata: BTreeMap<String, String>,
    pub prev_hash: Sha256Hex,
    pub entry_hash: Sha256Hex,
    pub signature_alg: String,
    pub signature_b64: String,
    pub signer_key_id: String,
}

impl AuditEntry {
    pub fn actor(&self) -> AuditActor {
        AuditActor {
            user_id: self.actor_user_id,
            email: self.actor_email.clone(),
            ip_hash: self.actor_ip_hash.clone(),
        }
    }

    pub fn to_canonical_payload(&self) -> CanonicalAuditPayload {
        CanonicalAuditPayload {
            sequence: self.sequence,
            id: self.id,
            timestamp: self.timestamp,
            event_type: self.event_type,
            actor_user_id: self.actor_user_id,
            actor_email: self.actor_email.clone(),
            actor_ip_hash: self.actor_ip_hash.clone(),
            target_type: self.target_type.clone(),
            target_id: self.target_id.clone(),
            outcome: self.outcome,
            metadata: self.metadata.clone(),
            prev_hash: self.prev_hash.clone(),
        }
    }
}

/// Query filter for listing or exporting audit log entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryFilter {
    pub limit: usize,
    pub offset: usize,
    pub event_type: Option<AuditEventType>,
    pub target_id: Option<String>,
    /// When `Some`, restricts results to entries where `actor_user_id == Some(uid)` OR
    /// `target_id` is in `scoped_target_ids` (used for non-admin owners).
    pub scope_user_id: Option<UserId>,
    pub scoped_target_ids: Option<Vec<String>>,
}

impl Default for AuditQueryFilter {
    fn default() -> Self {
        Self {
            limit: 50,
            offset: 0,
            event_type: None,
            target_id: None,
            scope_user_id: None,
            scoped_target_ids: None,
        }
    }
}

impl AuditQueryFilter {
    /// Returns true if `entry` matches all configured filter predicates.
    pub fn matches(&self, entry: &AuditEntry) -> bool {
        if let Some(expected_type) = self.event_type
            && entry.event_type != expected_type
        {
            return false;
        }
        if let Some(ref expected_target) = self.target_id
            && entry.target_id.as_deref() != Some(expected_target.as_str())
        {
            return false;
        }
        if let Some(scope_uid) = self.scope_user_id {
            let is_actor = entry.actor_user_id == Some(scope_uid);
            let is_owned_target = match (&self.scoped_target_ids, &entry.target_id) {
                (Some(allowed_ids), Some(tid)) => allowed_ids.iter().any(|id| id == tid),
                _ => false,
            };
            if !is_actor && !is_owned_target {
                return false;
            }
        }
        true
    }
}

/// Paginated audit listing result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub entries: Vec<AuditEntry>,
    pub total: u64,
    pub signer_key_id: String,
}

/// Individual integrity violation reported by `AuditLogPort::verify_chain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationError {
    pub sequence: Option<u64>,
    pub reason: String,
}

/// Full verification report for the append-only PQ-signed audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    pub entries_verified: u64,
    pub signer_key_id: String,
    pub ml_dsa_65_public_key_b64: String,
    pub first_sequence: Option<u64>,
    pub last_sequence: Option<u64>,
    pub errors: Vec<AuditVerificationError>,
}

/// Deterministic payload signed to produce `SignedAuditProofBundle::bundle_signature_b64`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAuditProofBundlePayload {
    pub exported_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub ml_dsa_65_public_key_b64: String,
    pub chain_verified: bool,
    pub total_entries: u64,
    pub entries: Vec<AuditEntry>,
}

/// Exportable JSON audit proof bundle verifiable offline with the embedded ML-DSA-65 public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditProofBundle {
    pub exported_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub ml_dsa_65_public_key_b64: String,
    pub chain_verified: bool,
    pub total_entries: u64,
    pub entries: Vec<AuditEntry>,
    pub bundle_signature_b64: String,
}

impl SignedAuditProofBundle {
    pub fn to_canonical_payload(&self) -> CanonicalAuditProofBundlePayload {
        CanonicalAuditProofBundlePayload {
            exported_at: self.exported_at,
            signer_key_id: self.signer_key_id.clone(),
            ml_dsa_65_public_key_b64: self.ml_dsa_65_public_key_b64.clone(),
            chain_verified: self.chain_verified,
            total_entries: self.total_entries,
            entries: self.entries.clone(),
        }
    }
}
