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
pub mod otp;
pub mod policy;
pub mod preview;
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
pub use otp::{
    OTP_CODE_DIGITS, OTP_EMAIL_SEND_WINDOW_SECS, OTP_GRANT_TTL_SECS, OTP_MAX_ATTEMPTS,
    OTP_MAX_SENDS_PER_EMAIL_WINDOW, OTP_MAX_SENDS_PER_SHARE_WINDOW, OTP_RESEND_COOLDOWN_SECS,
    OTP_SHARE_SEND_WINDOW_SECS, OTP_TTL_SECS, OtpChallenge, OtpShareGrant, validate_otp_code,
};
pub use policy::{AccessPolicy, ExpirationPolicy, ShareLifecycleState};
pub use preview::{
    HtmlSandboxProfile, MimeClass, PREVIEW_MAX_AUDIO_BYTES, PREVIEW_MAX_HTML_BYTES,
    PREVIEW_MAX_IMAGE_BYTES, PREVIEW_MAX_PDF_BYTES, PREVIEW_MAX_TEXT_BYTES,
    PREVIEW_MAX_VIDEO_BYTES, PreviewBlockReason, PreviewCapability, PreviewKind, PreviewLimits,
    PreviewPolicy,
};
pub use quota::{
    DEFAULT_MAX_GROUP_BYTES, DEFAULT_MAX_SINGLE_ASSET_BYTES, DEFAULT_USER_QUOTA_BYTES, QuotaConfig,
    QuotaOverride, QuotaPolicy, UserQuotaStatus,
};
pub use value_objects::{
    AssetId, AuditEntryId, ByteSize, Domain, Email, GroupId, OtpChallengeId, OtpGrantToken,
    SafeFilename, SessionId, Sha256Hex, ShareId, ShareToken, UserId,
};

#[cfg(test)]
mod tests;
