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
    OtpRequested,
    OtpVerified,
    OtpFailed,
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
            Self::OtpRequested => "otp_requested",
            Self::OtpVerified => "otp_verified",
            Self::OtpFailed => "otp_failed",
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
    /// When `true`, fetches and includes archived cold segments from S3/Tigris in addition to
    /// hot local entries. Defaults to `false` so dashboard queries remain local-only with zero S3 I/O.
    #[serde(default)]
    pub include_archived: bool,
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
            include_archived: false,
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
    /// Total number of archived entries anchored in local signed checkpoints (zero S3 GETs).
    #[serde(default)]
    pub archived_total: u64,
    /// Whether this query included archived cold segments from S3/Tigris.
    #[serde(default)]
    pub includes_archived: bool,
}

/// Depth selector for audit chain verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditVerificationDepth {
    /// Verifies all signed checkpoints + every hot local entry (zero S3 I/O).
    #[default]
    Fast,
    /// Verifies all signed checkpoints + fetches/decrypts/verifies every archived S3 segment
    /// and every entry `1..=N` end-to-end.
    Deep,
}

/// Format version for `SealedAuditSegment` payloads stored inside `PqEnvelopeV1` in S3.
pub const AUDIT_SEGMENT_FORMAT_VERSION: u8 = 1;

/// Format version for `AuditSegmentCheckpoint` records stored in `audit/checkpoints.audit.enc`.
pub const AUDIT_CHECKPOINT_FORMAT_VERSION: u8 = 1;

/// Hard upper bound (32 MiB) on any single PQ-encrypted cold audit segment ciphertext.
/// Shared across upload sealing and bounded S3 GET streaming to prevent OOM DoS.
pub const MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum entries packed into a single sealed cold audit segment (~20 MiB ciphertext).
pub const DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT: usize = 4_000;

/// Canonical relative S3 key for a sealed audit segment:
/// `audit/segments/{from_sequence:012}-{to_sequence:012}.segment.enc`.
pub fn audit_segment_key(from_sequence: u64, to_sequence: u64) -> String {
    format!("audit/segments/{from_sequence:012}-{to_sequence:012}.segment.enc")
}

/// Deterministic payload hashed (`b"distribuk-audit-checkpoint-v1|" || json`)
/// and ML-DSA-65 signed to produce [`AuditSegmentCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalAuditCheckpointPayload {
    pub version: u8,
    pub checkpoint_index: u64,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub entry_count: u64,
    pub first_timestamp: DateTime<Utc>,
    pub last_timestamp: DateTime<Utc>,
    pub prev_checkpoint_hash: Sha256Hex,
    pub prev_entry_hash: Sha256Hex,
    pub first_entry_hash: Sha256Hex,
    pub last_entry_hash: Sha256Hex,
    pub entries_digest_sha256: Sha256Hex,
    pub segment_key: String,
    pub segment_ciphertext_sha256: Sha256Hex,
    pub segment_ciphertext_bytes: u64,
    pub archived_at: DateTime<Utc>,
    pub signer_key_id: String,
}

/// Tamper-evident, hash-chained, ML-DSA-65-signed checkpoint anchoring an immutable cold S3 segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSegmentCheckpoint {
    pub version: u8,
    pub checkpoint_index: u64,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub entry_count: u64,
    pub first_timestamp: DateTime<Utc>,
    pub last_timestamp: DateTime<Utc>,
    pub prev_checkpoint_hash: Sha256Hex,
    pub prev_entry_hash: Sha256Hex,
    pub first_entry_hash: Sha256Hex,
    pub last_entry_hash: Sha256Hex,
    pub entries_digest_sha256: Sha256Hex,
    pub segment_key: String,
    pub segment_ciphertext_sha256: Sha256Hex,
    pub segment_ciphertext_bytes: u64,
    pub archived_at: DateTime<Utc>,
    pub signer_key_id: String,
    pub checkpoint_hash: Sha256Hex,
    pub signature_alg: String,
    pub signature_b64: String,
}

impl AuditSegmentCheckpoint {
    pub fn to_canonical_payload(&self) -> CanonicalAuditCheckpointPayload {
        CanonicalAuditCheckpointPayload {
            version: self.version,
            checkpoint_index: self.checkpoint_index,
            from_sequence: self.from_sequence,
            to_sequence: self.to_sequence,
            entry_count: self.entry_count,
            first_timestamp: self.first_timestamp,
            last_timestamp: self.last_timestamp,
            prev_checkpoint_hash: self.prev_checkpoint_hash.clone(),
            prev_entry_hash: self.prev_entry_hash.clone(),
            first_entry_hash: self.first_entry_hash.clone(),
            last_entry_hash: self.last_entry_hash.clone(),
            entries_digest_sha256: self.entries_digest_sha256.clone(),
            segment_key: self.segment_key.clone(),
            segment_ciphertext_sha256: self.segment_ciphertext_sha256.clone(),
            segment_ciphertext_bytes: self.segment_ciphertext_bytes,
            archived_at: self.archived_at,
            signer_key_id: self.signer_key_id.clone(),
        }
    }
}

/// Plaintext JSON payload sealed inside `PqEnvelopeV1` with AAD
/// `distribuk:v1:audit:segment:{from_sequence}-{to_sequence}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedAuditSegment {
    pub version: u8,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub prev_entry_hash: Sha256Hex,
    pub first_entry_hash: Sha256Hex,
    pub last_entry_hash: Sha256Hex,
    pub entries_digest_sha256: Sha256Hex,
    pub sealed_at: DateTime<Utc>,
    pub entries: Vec<AuditEntry>,
}

/// Outcome of a single segment archival run (`AuditArchivePort::archive_older_than`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditArchiveResult {
    pub checkpoint: Option<AuditSegmentCheckpoint>,
    pub entries_archived: u64,
    pub local_files_pruned: u64,
    pub bytes_uploaded: u64,
    pub resumed_from_existing_segment: bool,
}

/// Aggregate summary returned by a multi-segment archival sweep (e.g., background reaper tick).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditArchivalSummary {
    pub segments_sealed: u64,
    pub entries_archived: u64,
    pub entries_pruned_locally: u64,
    pub bytes_uploaded: u64,
    pub last_archived_sequence: Option<u64>,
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
    /// Verification depth used (`fast` = checkpoints + hot suffix; `deep` = checkpoints + all S3 segments + hot suffix).
    #[serde(default)]
    pub verification_depth: AuditVerificationDepth,
    /// Convenience boolean matching `verification_depth == AuditVerificationDepth::Deep`.
    #[serde(default)]
    pub deep_verified: bool,
    /// Number of signed checkpoints verified locally.
    #[serde(default)]
    pub checkpoints_verified: u64,
    /// Total archived segments anchored by local checkpoints.
    #[serde(default)]
    pub archived_segments_count: u64,
    /// Number of archived S3 segments downloaded, decrypted, and verified (non-zero only in `deep` mode).
    #[serde(default)]
    pub archived_segments_verified: u64,
    /// Number of hot local entries verified individually.
    #[serde(default)]
    pub hot_entries_verified: u64,
    /// Number of archived entries verified individually (non-zero only in `deep` mode).
    #[serde(default)]
    pub archived_entries_verified: u64,
    /// Total archived entries covered by verified signed checkpoints.
    #[serde(default)]
    pub archived_entries_covered: u64,
    /// Sequence number of the last archived entry, if any segment has been sealed.
    #[serde(default)]
    pub last_archived_sequence: Option<u64>,
}

impl AuditVerificationReport {
    /// Constructs a report for an unarchived local-only audit chain.
    pub fn unarchived(
        valid: bool,
        entries_verified: u64,
        signer_key_id: String,
        ml_dsa_65_public_key_b64: String,
        first_sequence: Option<u64>,
        last_sequence: Option<u64>,
        errors: Vec<AuditVerificationError>,
    ) -> Self {
        Self {
            valid,
            entries_verified,
            signer_key_id,
            ml_dsa_65_public_key_b64,
            first_sequence,
            last_sequence,
            errors,
            verification_depth: AuditVerificationDepth::Fast,
            deep_verified: false,
            checkpoints_verified: 0,
            archived_segments_count: 0,
            archived_segments_verified: 0,
            hot_entries_verified: entries_verified,
            archived_entries_verified: 0,
            archived_entries_covered: 0,
            last_archived_sequence: None,
        }
    }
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
