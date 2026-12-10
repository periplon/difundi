//! Application layer (Hexagonal Ports & Use Cases) for Distribuk.
//!
//! Defines all 9 outbound port traits (driven ports), all 6 inbound use-case traits (driving ports),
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
    AuditLogPort, BlobStoragePort, BlockingExecutorPort, BlockingJob, ClockPort, CryptoPort,
    EmailCaptureReadPort, EmailPort, IdGeneratorPort, InlineBlockingExecutor, LockGuard,
    MetadataStorePort, OAuthProviderPort, OAuthUserInfo, PqSignature, ShareUpdater,
    run_blocking_task,
};
pub use services::{
    AssetService, AuditService, AuthService, AuthServiceConfig, ComplianceService,
    ComplianceServiceConfig, DeployService, DownloadService, ShareService, UserQuotaService,
};
pub use use_cases::{
    AbuseReportReceiptView, AssetUseCases, AuditUseCases, AuthCallbackResult, AuthUseCases,
    ComplianceConfigView, ComplianceUseCases, ConsentReceiptView, ConsentStateView,
    CreateGroupCommand, CreateShareCommand, DeployUseCases, DownloadAssetCommand,
    DownloadGroupZipCommand, DownloadUseCases, DownloadedFile, ErasureReceiptView,
    ExecuteErasureCommand, FlyDeployDefaultsDto, FlyDeployPlanResult, GenerateFlyPlanCommand,
    GroupWithAssets, InspectShareCommand, LegalDocumentSection, LegalDocumentView, PublicShareInfo,
    RecordConsentCommand, RectifyProfileCommand, RuntimeDisclosures, ShareUseCases,
    SharedAssetSummary, SubmitAbuseReportCommand, UpdateGroupCommand, UploadAssetCommand,
    UserQuotaUseCases, VerifyPassphraseCommand, WithdrawConsentView,
};

#[cfg(test)]
mod tests;
