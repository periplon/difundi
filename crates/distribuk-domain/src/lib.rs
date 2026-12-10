//! Pure domain layer for Distribuk.
//!
//! Contains business entities, validated value objects, deterministic share expiration and
//! access control state machines, overflow-safe quota invariants, and tamper-evident audit
//! models. This crate has ZERO IO, async, HTTP, crypto-implementation, or database dependencies.

pub mod audit;
pub mod compliance;
pub mod email;
pub mod entities;
pub mod error;
pub mod i18n;
pub mod policy;
pub mod quota;
pub mod value_objects;

pub use audit::{
    AUDIT_CHECKPOINT_FORMAT_VERSION, AUDIT_SEGMENT_FORMAT_VERSION, AuditActor,
    AuditArchivalSummary, AuditArchiveResult, AuditEntry, AuditEntryDraft, AuditEventType,
    AuditOutcome, AuditPage, AuditQueryFilter, AuditSegmentCheckpoint, AuditVerificationDepth,
    AuditVerificationError, AuditVerificationReport, CanonicalAuditCheckpointPayload,
    CanonicalAuditPayload, CanonicalAuditProofBundlePayload, DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT,
    MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES, SealedAuditSegment, SignedAuditProofBundle,
    audit_segment_key,
};
pub use compliance::{
    AbuseReport, AbuseReportCategory, AbuseReportId, AbuseReportStatus,
    CanonicalPersonalDataExportPayload, ComplianceJurisdiction, ConsentId, ConsentPreferences,
    ConsentRecord, CookieCatalogEntry, DataControllerInfo, EffectiveConsent, ExportedProfile,
    ExportedQuota, ExportedShare, JurisdictionRules, LegalDocumentKind, PersonalDataExportArchive,
    RetentionPolicy, effective_processing,
};
pub use email::{CapturedEmailRecord, EmailCategory, EmailMessage};
pub use entities::{
    Asset, AssetGroup, AuthenticatedPrincipal, OAuthPendingState, Session, Share, ShareTarget,
    TextAssetContentType, User, resolve_text_asset_filename,
};
pub use error::DomainError;
pub use i18n::{Locale, LocaleMetadata, TextDirection};
pub use policy::{AccessPolicy, ExpirationPolicy, ShareLifecycleState};
pub use quota::{
    DEFAULT_MAX_GROUP_BYTES, DEFAULT_MAX_SINGLE_ASSET_BYTES, DEFAULT_USER_QUOTA_BYTES, QuotaConfig,
    QuotaOverride, QuotaPolicy, UserQuotaStatus,
};
pub use value_objects::{
    AssetId, AuditEntryId, ByteSize, Domain, Email, GroupId, SafeFilename, SessionId, Sha256Hex,
    ShareId, ShareToken, UserId,
};

#[cfg(test)]
mod tests;
