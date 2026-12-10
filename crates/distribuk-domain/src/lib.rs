//! Pure domain layer for Distribuk.
//!
//! Contains business entities, validated value objects, deterministic share expiration and
//! access control state machines, overflow-safe quota invariants, and tamper-evident audit
//! models. This crate has ZERO IO, async, HTTP, crypto-implementation, or database dependencies.

pub mod audit;
pub mod compliance;
pub mod deploy;
pub mod email;
pub mod entities;
pub mod error;
pub mod i18n;
pub mod policy;
pub mod quota;
pub mod value_objects;

pub use audit::{
    AuditActor, AuditEntry, AuditEntryDraft, AuditEventType, AuditOutcome, AuditPage,
    AuditQueryFilter, AuditVerificationError, AuditVerificationReport, CanonicalAuditPayload,
    CanonicalAuditProofBundlePayload, SignedAuditProofBundle,
};
pub use compliance::{
    AbuseReport, AbuseReportCategory, AbuseReportId, AbuseReportStatus,
    CanonicalPersonalDataExportPayload, ComplianceJurisdiction, ConsentId, ConsentPreferences,
    ConsentRecord, CookieCatalogEntry, DataControllerInfo, EffectiveConsent, ExportedProfile,
    ExportedQuota, ExportedShare, JurisdictionRules, LegalDocumentKind, PersonalDataExportArchive,
    RetentionPolicy, effective_processing,
};
pub use deploy::{
    DeployBlobBackend, DeployEmailProvider, DeployS3Provider, DeployS3ProviderInfo,
    FLY_ALLOWED_MEMORY_MB, FLY_DEFAULT_MOUNT_PATH, FLY_DEFAULT_VOLUME_NAME, FLY_INTERNAL_PORT,
    FLY_MAX_VOLUME_SIZE_GB, FLY_MEMORY_FLOOR_GROUP_THRESHOLD_BYTES, FLY_MIN_VOLUME_SIZE_GB,
    FLY_TRUSTED_PROXIES, FlyAppName, FlyAutoStopMode, FlyCliCommands, FlyDeployPlan,
    FlyDeployRequest, FlyRegion, FlyRegionInfo, FlyS3Plan, FlySecretRequirement,
    all_fly_secret_references,
};
pub use email::{CapturedEmailRecord, EmailCategory, EmailMessage};
pub use entities::{
    Asset, AssetGroup, AuthenticatedPrincipal, OAuthPendingState, Session, Share, ShareTarget, User,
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
