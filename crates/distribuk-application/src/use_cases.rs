use async_trait::async_trait;
use chrono::{DateTime, Utc};
use distribuk_domain::{
    AbuseReportCategory, AbuseReportId, AbuseReportStatus, AccessPolicy, Asset, AssetGroup,
    AssetId, AuditPage, AuditQueryFilter, AuditVerificationReport, AuthenticatedPrincipal,
    ComplianceJurisdiction, ConsentId, ConsentPreferences, CookieCatalogEntry, DataControllerInfo,
    DeployBlobBackend, DeployEmailProvider, DeployS3Provider, DeployS3ProviderInfo, Email,
    ExpirationPolicy, FlyCliCommands, FlyDeployPlan, FlyDeployRequest, FlyRegion, FlyRegionInfo,
    FlySecretRequirement, GroupId, JurisdictionRules, LegalDocumentKind, Locale, LocaleMetadata,
    PersonalDataExportArchive, QuotaConfig, QuotaOverride, SafeFilename, Session, SessionId,
    Sha256Hex, Share, ShareId, ShareLifecycleState, ShareTarget, ShareToken,
    SignedAuditProofBundle, TextDirection, User, UserId, UserQuotaStatus,
};
use serde::{Deserialize, Serialize};

use crate::error::AppResult;

/// Result of completing the OAuth2 callback flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCallbackResult {
    pub session: Session,
    pub user: User,
    pub return_to: String,
}

/// Command to upload a new digital asset.
#[derive(Debug, Clone)]
pub struct UploadAssetCommand {
    pub caller: AuthenticatedPrincipal,
    pub raw_filename: String,
    pub content_type: Option<String>,
    pub group_id: Option<GroupId>,
    pub bytes: Vec<u8>,
    pub client_ip: Option<String>,
}

/// Command to create an asset group.
#[derive(Debug, Clone)]
pub struct CreateGroupCommand {
    pub caller: AuthenticatedPrincipal,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<AssetId>,
    pub client_ip: Option<String>,
}

/// Command to update an asset group.
#[derive(Debug, Clone)]
pub struct UpdateGroupCommand {
    pub caller: AuthenticatedPrincipal,
    pub group_id: GroupId,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<AssetId>,
    pub client_ip: Option<String>,
}

/// Group detail view including resolved member assets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupWithAssets {
    pub group: AssetGroup,
    pub assets: Vec<Asset>,
}

/// Command to create a new share link.
#[derive(Debug, Clone)]
pub struct CreateShareCommand {
    pub caller: AuthenticatedPrincipal,
    pub target: ShareTarget,
    pub title: Option<String>,
    pub access_policy: AccessPolicy,
    pub passphrase: Option<String>,
    pub expiration_policy: ExpirationPolicy,
    pub notify_owner_on_download: bool,
    pub send_invite_emails: bool,
    pub client_ip: Option<String>,
}

/// Command to inspect a share from the public/recipient share portal.
#[derive(Debug, Clone)]
pub struct InspectShareCommand {
    pub token: ShareToken,
    pub caller: Option<AuthenticatedPrincipal>,
    pub passphrase: Option<String>,
    pub client_ip: Option<String>,
}

/// Command to explicitly verify a share passphrase.
#[derive(Debug, Clone)]
pub struct VerifyPassphraseCommand {
    pub token: ShareToken,
    pub passphrase: String,
    pub caller: Option<AuthenticatedPrincipal>,
    pub client_ip: Option<String>,
}

/// Command to download a single asset from a share.
#[derive(Debug, Clone)]
pub struct DownloadAssetCommand {
    pub token: ShareToken,
    pub asset_id: AssetId,
    pub caller: Option<AuthenticatedPrincipal>,
    pub passphrase: Option<String>,
    pub client_ip: Option<String>,
}

/// Command to download a shared group (or single asset) as a ZIP archive.
#[derive(Debug, Clone)]
pub struct DownloadGroupZipCommand {
    pub token: ShareToken,
    pub caller: Option<AuthenticatedPrincipal>,
    pub passphrase: Option<String>,
    pub client_ip: Option<String>,
}

/// Sanitized asset projection exposed on the recipient share portal only after authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedAssetSummary {
    pub id: AssetId,
    pub filename: SafeFilename,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: Sha256Hex,
}

/// Sanitized share metadata returned by `GET /api/shares/{token}/info` and `verify-passphrase`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicShareInfo {
    pub title: Option<String>,
    pub target_type: String,
    pub lifecycle_state: ShareLifecycleState,
    pub access_policy_type: String,
    pub requires_authentication: bool,
    pub requires_passphrase: bool,
    pub passphrase_verified: bool,
    pub access_granted: bool,
    pub available_from: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub remaining_downloads: Option<u64>,
    pub assets: Vec<SharedAssetSummary>,
}

/// Verified plaintext file payload returned by download use cases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    pub filename: String,
    pub content_type: String,
    pub sha256: Sha256Hex,
    pub bytes: Vec<u8>,
}

/// 1. Inbound authentication & session use cases.
#[async_trait]
pub trait AuthUseCases: Send + Sync + 'static {
    async fn start_google_login(&self, return_to: Option<String>) -> AppResult<String>;

    async fn complete_google_callback(
        &self,
        code: &str,
        state: &str,
        user_agent: Option<&str>,
        client_ip: Option<&str>,
    ) -> AppResult<AuthCallbackResult>;

    async fn get_session(&self, session_id: &SessionId) -> AppResult<Option<(Session, User)>>;

    async fn logout(&self, session_id: &SessionId, client_ip: Option<&str>) -> AppResult<()>;

    async fn purge_expired_auth_artifacts(&self) -> AppResult<(u64, u64)>;
}

/// 2. Inbound asset & asset group management use cases.
#[async_trait]
pub trait AssetUseCases: Send + Sync + 'static {
    async fn upload_asset(&self, cmd: UploadAssetCommand) -> AppResult<Asset>;

    async fn list_assets(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: Option<GroupId>,
    ) -> AppResult<Vec<Asset>>;

    async fn get_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
    ) -> AppResult<Asset>;

    async fn download_own_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
    ) -> AppResult<DownloadedFile>;

    async fn delete_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
        client_ip: Option<&str>,
    ) -> AppResult<()>;

    async fn create_group(&self, cmd: CreateGroupCommand) -> AppResult<AssetGroup>;

    async fn update_group(&self, cmd: UpdateGroupCommand) -> AppResult<AssetGroup>;

    async fn list_groups(&self, caller: &AuthenticatedPrincipal) -> AppResult<Vec<AssetGroup>>;

    async fn get_group(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: GroupId,
    ) -> AppResult<GroupWithAssets>;

    async fn delete_group(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: GroupId,
        delete_assets: bool,
        client_ip: Option<&str>,
    ) -> AppResult<()>;
}

/// 3. Inbound share lifecycle management use cases.
#[async_trait]
pub trait ShareUseCases: Send + Sync + 'static {
    async fn create_share(&self, cmd: CreateShareCommand) -> AppResult<Share>;

    async fn list_shares(&self, caller: &AuthenticatedPrincipal) -> AppResult<Vec<Share>>;

    async fn get_share(
        &self,
        caller: &AuthenticatedPrincipal,
        share_id: ShareId,
    ) -> AppResult<Share>;

    async fn revoke_share(
        &self,
        caller: &AuthenticatedPrincipal,
        share_id: ShareId,
        reason: Option<String>,
        client_ip: Option<&str>,
    ) -> AppResult<Share>;

    async fn reap_expired_shares(&self) -> AppResult<u64>;
}

/// 4. Inbound recipient share portal & download use cases.
#[async_trait]
pub trait DownloadUseCases: Send + Sync + 'static {
    async fn inspect_share(&self, cmd: InspectShareCommand) -> AppResult<PublicShareInfo>;

    async fn verify_share_passphrase(
        &self,
        cmd: VerifyPassphraseCommand,
    ) -> AppResult<PublicShareInfo>;

    async fn download_asset(&self, cmd: DownloadAssetCommand) -> AppResult<DownloadedFile>;

    async fn download_group_zip(&self, cmd: DownloadGroupZipCommand) -> AppResult<DownloadedFile>;
}

/// 5. Inbound tamper-evident audit query, verification, and export use cases.
#[async_trait]
pub trait AuditUseCases: Send + Sync + 'static {
    async fn list_audit_entries(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
    ) -> AppResult<AuditPage>;

    async fn verify_audit_log(
        &self,
        caller: &AuthenticatedPrincipal,
        client_ip: Option<&str>,
    ) -> AppResult<AuditVerificationReport>;

    async fn export_audit_json(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
        client_ip: Option<&str>,
    ) -> AppResult<SignedAuditProofBundle>;

    async fn export_audit_csv(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
        client_ip: Option<&str>,
    ) -> AppResult<String>;
}

/// 6. Inbound user storage quota & admin override use cases.
#[async_trait]
pub trait UserQuotaUseCases: Send + Sync + 'static {
    async fn get_my_quota(&self, caller: &AuthenticatedPrincipal) -> AppResult<UserQuotaStatus>;

    async fn set_user_quota_override(
        &self,
        admin: &AuthenticatedPrincipal,
        email: Email,
        limit_bytes: u64,
        client_ip: Option<&str>,
    ) -> AppResult<QuotaOverride>;

    async fn remove_user_quota_override(
        &self,
        admin: &AuthenticatedPrincipal,
        email: Email,
        client_ip: Option<&str>,
    ) -> AppResult<()>;

    async fn list_quota_overrides(
        &self,
        admin: &AuthenticatedPrincipal,
    ) -> AppResult<Vec<QuotaOverride>>;
}

// ============================================================================
// Compliance, CMP, DSAR (Export / Rectification / Erasure) & Legal Use Cases
// ============================================================================

/// Public compliance configuration returned by `GET /api/compliance/config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceConfigView {
    pub jurisdiction: ComplianceJurisdiction,
    pub resolved_locale: Locale,
    pub resolved_dir: TextDirection,
    pub supported_locales: Vec<LocaleMetadata>,
    pub gpc_detected: bool,
    pub gpc_honored: bool,
    pub policy_version: u32,
    pub terms_version: u32,
    pub cookie_policy_version: u32,
    pub controller: DataControllerInfo,
    pub jurisdiction_rules: JurisdictionRules,
    pub cookie_catalog: Vec<CookieCatalogEntry>,
}

/// Evaluated CMP consent state returned by `GET /api/compliance/consent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentStateView {
    pub consent_id: Option<ConsentId>,
    pub has_record: bool,
    pub requires_consent_prompt: bool,
    pub jurisdiction: ComplianceJurisdiction,
    pub policy_version: Option<u32>,
    pub current_policy_version: u32,
    pub preferences: ConsentPreferences,
    pub gpc_detected: bool,
    pub gpc_honored: bool,
    pub withdrawn: bool,
    pub recorded_at: Option<DateTime<Utc>>,
    pub withdrawn_at: Option<DateTime<Utc>>,
}

/// Command to record consent via `POST /api/compliance/consent`.
#[derive(Debug, Clone)]
pub struct RecordConsentCommand {
    pub preferences: bool,
    pub diagnostics: bool,
    pub jurisdiction: ComplianceJurisdiction,
    pub gpc_signal: bool,
    pub client_ip: Option<String>,
}

/// Receipt returned after recording consent (`201 Created`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReceiptView {
    pub consent_id: ConsentId,
    pub jurisdiction: ComplianceJurisdiction,
    pub policy_version: u32,
    pub preferences: ConsentPreferences,
    pub gpc_detected: bool,
    pub gpc_honored: bool,
    pub withdrawn: bool,
    pub recorded_at: DateTime<Utc>,
}

/// Receipt returned after withdrawing consent (`200 OK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawConsentView {
    pub consent_id: ConsentId,
    pub withdrawn: bool,
    pub withdrawn_at: DateTime<Utc>,
    pub preferences: ConsentPreferences,
    pub gpc_honored: bool,
}

/// Command for GDPR Art. 16 profile rectification (`PATCH /api/privacy/profile`).
#[derive(Debug, Clone, Default)]
pub struct RectifyProfileCommand {
    pub display_name: Option<String>,
    pub preferred_locale: Option<Locale>,
    pub marketing_opt_in: Option<bool>,
    pub terms_accepted_version: Option<u32>,
    pub jurisdiction: ComplianceJurisdiction,
    pub client_ip: Option<String>,
}

/// Command for GDPR Art. 17 right-to-erasure (`POST /api/privacy/erasure`).
#[derive(Debug, Clone)]
pub struct ExecuteErasureCommand {
    pub confirm_email: String,
    pub reason: Option<String>,
    pub client_ip: Option<String>,
}

/// Receipt emitted after atomic GDPR Art. 17 erasure preserving the ML-DSA-65 audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureReceiptView {
    pub erased: bool,
    pub user_id: UserId,
    pub erased_at: DateTime<Utc>,
    pub erased_assets: u64,
    pub erased_groups: u64,
    pub erased_shares: u64,
    pub erased_sessions: u64,
    pub audit_sequence: u64,
    pub confirmation_email_sent: bool,
}

/// Command to submit an EU DSA Art. 16 / DMCA abuse report.
#[derive(Debug, Clone)]
pub struct SubmitAbuseReportCommand {
    pub target_url_or_token: String,
    pub category: AbuseReportCategory,
    pub description: String,
    pub reporter_email: Option<String>,
    pub client_ip: Option<String>,
}

/// Receipt emitted after persisting an encrypted abuse report (`201 Created`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseReportReceiptView {
    pub report_id: AbuseReportId,
    pub received_at: DateTime<Utc>,
    pub status: AbuseReportStatus,
}

/// Structured section inside a legal notice document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalDocumentSection {
    pub id: String,
    pub heading: String,
    pub paragraphs: Vec<String>,
}

/// Dynamic runtime infrastructure disclosures embedded into legal documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDisclosures {
    pub blob_storage_backend: String,
    pub email_provider: String,
    pub identity_provider: String,
    pub encryption_at_rest: String,
    pub audit_signatures: String,
    pub database_engine: String,
    pub third_party_trackers: String,
}

/// Structured legal notice returned by `GET /api/compliance/legal/{doc}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalDocumentView {
    pub doc: LegalDocumentKind,
    pub locale: Locale,
    pub dir: TextDirection,
    pub version: u32,
    pub effective_date: String,
    pub jurisdiction: ComplianceJurisdiction,
    pub title: String,
    pub controller: DataControllerInfo,
    pub runtime_disclosures: RuntimeDisclosures,
    pub sections: Vec<LegalDocumentSection>,
}

/// 7. Inbound regulatory compliance, CMP, DSAR, and legal notice use cases.
#[async_trait]
pub trait ComplianceUseCases: Send + Sync + 'static {
    async fn get_compliance_config(
        &self,
        jurisdiction: ComplianceJurisdiction,
        locale: Locale,
        gpc_detected: bool,
    ) -> AppResult<ComplianceConfigView>;

    async fn get_consent_state(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        consent_id: Option<ConsentId>,
        jurisdiction: ComplianceJurisdiction,
        gpc_detected: bool,
    ) -> AppResult<ConsentStateView>;

    async fn record_consent(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        cmd: RecordConsentCommand,
        gpc_detected: bool,
    ) -> AppResult<ConsentReceiptView>;

    async fn withdraw_consent(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        consent_id: Option<ConsentId>,
        jurisdiction: ComplianceJurisdiction,
        gpc_detected: bool,
        client_ip: Option<&str>,
    ) -> AppResult<WithdrawConsentView>;

    async fn export_personal_data(
        &self,
        caller: &AuthenticatedPrincipal,
        locale: Locale,
        client_ip: Option<&str>,
    ) -> AppResult<PersonalDataExportArchive>;

    async fn rectify_profile(
        &self,
        caller: &AuthenticatedPrincipal,
        cmd: RectifyProfileCommand,
    ) -> AppResult<User>;

    async fn execute_erasure(
        &self,
        caller: &AuthenticatedPrincipal,
        cmd: ExecuteErasureCommand,
        locale: Locale,
    ) -> AppResult<ErasureReceiptView>;

    async fn submit_abuse_report(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        cmd: SubmitAbuseReportCommand,
        locale: Locale,
    ) -> AppResult<AbuseReportReceiptView>;

    async fn get_legal_document(
        &self,
        doc: LegalDocumentKind,
        locale: Locale,
        jurisdiction: ComplianceJurisdiction,
    ) -> AppResult<LegalDocumentView>;
}

/// Default configuration, regions, S3 provider metadata, workflow links, and secrets
/// reference returned by `GET /api/deploy/fly/defaults`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyDeployDefaultsDto {
    pub default_app_name: String,
    pub default_region: FlyRegion,
    pub default_volume_size_gb: u32,
    pub min_volume_size_gb: u32,
    pub max_volume_size_gb: u32,
    pub default_vm_memory_mb: u32,
    pub allowed_vm_memory_mb: Vec<u32>,
    pub memory_floor_group_threshold_bytes: u64,
    pub default_auto_stop_machines: String,
    pub default_blob_backend: DeployBlobBackend,
    pub default_s3_provider: DeployS3Provider,
    pub default_email_provider: DeployEmailProvider,
    pub default_quotas: QuotaConfig,
    pub regions: Vec<FlyRegionInfo>,
    pub s3_providers: Vec<DeployS3ProviderInfo>,
    pub repository_url: String,
    pub github_actions_workflow_url: String,
    pub secrets_reference: Vec<FlySecretRequirement>,
}

/// Command submitted to `POST /api/deploy/fly/plan` to generate a validated Fly.io deployment plan.
pub type GenerateFlyPlanCommand = FlyDeployRequest;

/// Validated Fly.io deployment plan bundle returned by `POST /api/deploy/fly/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyDeployPlanResult {
    pub plan: FlyDeployPlan,
    pub fly_toml: String,
    pub oauth_redirect_uri: String,
    pub required_secrets: Vec<FlySecretRequirement>,
    pub cli_commands: FlyCliCommands,
    pub github_actions_workflow_url: String,
    pub repository_url: String,
}

/// 8. Inbound Fly.io deployment planning & defaults use cases.
pub trait DeployUseCases: Send + Sync + 'static {
    fn get_fly_defaults(&self) -> FlyDeployDefaultsDto;
    fn generate_fly_plan(&self, cmd: GenerateFlyPlanCommand) -> AppResult<FlyDeployPlanResult>;
}
