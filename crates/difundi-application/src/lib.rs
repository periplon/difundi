//! Application layer (Hexagonal Ports & Use Cases) for Difundi.
//!
//! Defines all 9 outbound port traits (driven ports), all 6 inbound use-case traits (driving ports),
//! concrete hexagonal application services, email templates, and canonical audit proof/CSV helpers.
//! Depends strictly on `difundi-domain` and never on infrastructure adapters.

pub mod audit_helpers;
pub mod email_templates;
pub mod error;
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
    AssetService, AuditService, AuthService, AuthServiceConfig, DownloadService, ShareService,
    UserQuotaService,
};
pub use use_cases::{
    AssetUseCases, AuditUseCases, AuthCallbackResult, AuthUseCases, CreateGroupCommand,
    CreateShareCommand, DownloadAssetCommand, DownloadGroupZipCommand, DownloadUseCases,
    DownloadedFile, GroupWithAssets, InspectShareCommand, PublicShareInfo, ShareUseCases,
    SharedAssetSummary, UpdateGroupCommand, UploadAssetCommand, UserQuotaUseCases,
    VerifyPassphraseCommand,
};

#[cfg(test)]
mod tests;
