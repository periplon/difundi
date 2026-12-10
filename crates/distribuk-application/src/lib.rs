//! Application layer (Hexagonal Ports & Use Cases) for Distribuk.
//!
//! Defines all 9 outbound port traits (driven ports), all 7 inbound use-case traits (driving ports),
//! concrete hexagonal application services, email templates, and canonical audit proof/CSV helpers.
//! Depends strictly on `distribuk-domain` and never on infrastructure adapters.

pub mod audit_helpers;
pub mod email_templates;
pub mod error;
pub mod legal_texts;
pub mod ports;
pub mod services;
pub mod use_cases;

pub use error::{AppResult, ApplicationError};
pub use ports::{
    ArchivedSegmentHead, AuditArchivePort, AuditArchiveRunOptions, AuditArchiveStoragePort,
    AuditLogPort, AuditSegmentPutOptions, BlobStoragePort, BlockingExecutorPort, BlockingJob,
    ClockPort, ConditionalPutOutcome, CryptoPort, EmailCaptureReadPort, EmailPort,
    IdGeneratorPort, InlineBlockingExecutor, LockGuard, MetadataStorePort, OAuthProviderPort,
    OAuthUserInfo, ObjectLockMode, OtpChallengeMutator, OtpChallengeWrite, PqSignature,
    ShareUpdater, run_blocking_task,
};
pub use services::{
    AssetService, AuditArchivePolicy, AuditService, AuthService, AuthServiceConfig,
    ComplianceService, ComplianceServiceConfig, DownloadService, ShareService, UserQuotaService,
};
pub use use_cases::{
    AbuseReportReceiptView, AssetUseCases, AuditUseCases, AuthCallbackResult, AuthUseCases,
    ComplianceConfigView, ComplianceUseCases, ConsentReceiptView, ConsentStateView,
    CreateGroupCommand, CreateShareCommand, DownloadAssetCommand, DownloadGroupZipCommand,
    DownloadUseCases, DownloadedFile, ErasureReceiptView, ExecuteErasureCommand, GroupWithAssets,
    InspectShareCommand, LegalDocumentSection, LegalDocumentView, PublicShareInfo,
    RecordConsentCommand, RectifyProfileCommand, RequestOtpCommand, RequestOtpResult,
    RuntimeDisclosures, ShareUseCases, SharedAssetSummary, SubmitAbuseReportCommand,
    UpdateGroupCommand, UploadAssetCommand, UserQuotaUseCases, VerifyOtpCommand, VerifyOtpResult,
    VerifyPassphraseCommand, WithdrawConsentView,
};

#[cfg(test)]
mod tests;
