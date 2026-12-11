use async_trait::async_trait;
use chrono::{DateTime, Utc};
use distribuk_domain::{
    AbuseReportCategory, AbuseReportId, AbuseReportStatus, AccessPolicy, Asset, AssetGroup,
    AssetId, AuditArchivalSummary, AuditPage, AuditQueryFilter, AuditVerificationDepth,
    AuditVerificationReport, AuthenticatedPrincipal, ComplianceJurisdiction, ConsentId,
    ConsentPreferences, CookieCatalogEntry, DataControllerInfo, Email, ExpirationPolicy, GroupId,
    JurisdictionRules, LegalDocumentKind, Locale, LocaleMetadata, OtpGrantToken, OtpShareGrant,
    PersonalDataExportArchive, QuotaOverride, SafeFilename, Session, SessionId, Sha256Hex, Share,
    ShareId, ShareLifecycleState, ShareTarget, ShareToken, SignedAuditProofBundle, TextDirection,
    User, UserId, UserQuotaStatus,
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
#[derive(Clone)]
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

impl std::fmt::Debug for CreateShareCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateShareCommand")
            .field("caller", &self.caller)
            .field("target", &self.target)
            .field("title", &self.title)
            .field("access_policy", &self.access_policy)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field("expiration_policy", &self.expiration_policy)
            .field("notify_owner_on_download", &self.notify_owner_on_download)
            .field("send_invite_emails", &self.send_invite_emails)
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

/// Command to inspect a share from the public/recipient share portal.
#[derive(Clone)]
pub struct InspectShareCommand {
    pub token: ShareToken,
    pub caller: Option<AuthenticatedPrincipal>,
    pub otp_grant_token: Option<OtpGrantToken>,
    pub passphrase: Option<String>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for InspectShareCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectShareCommand")
            .field("token", &self.token)
            .field("caller", &self.caller)
            .field("otp_grant_token", &self.otp_grant_token)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

/// Command to request a one-time 6-digit Email OTP verification code for an `EmailOtp` share.
#[derive(Debug, Clone)]
pub struct RequestOtpCommand {
    pub token: ShareToken,
    pub email: Email,
    pub locale: Locale,
    pub client_ip: Option<String>,
}

/// Uniform anti-enumeration response returned by `request_share_otp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOtpResult {
    pub sent: bool,
    pub cooldown_secs: u64,
    pub expires_in_secs: u64,
}

/// Command to verify a 6-digit Email OTP code and mint a share-scoped `OtpShareGrant`.
#[derive(Clone)]
pub struct VerifyOtpCommand {
    pub token: ShareToken,
    pub email: Email,
    pub code: String,
    pub caller: Option<AuthenticatedPrincipal>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for VerifyOtpCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyOtpCommand")
            .field("token", &self.token)
            .field("email", &self.email)
            .field("code", &"[REDACTED]")
            .field("caller", &self.caller)
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

/// Result of verifying an Email OTP code: newly minted share-scoped grant + updated share info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOtpResult {
    pub grant: OtpShareGrant,
    pub share_info: PublicShareInfo,
}

/// Command to explicitly verify a share passphrase.
#[derive(Clone)]
pub struct VerifyPassphraseCommand {
    pub token: ShareToken,
    pub passphrase: String,
    pub caller: Option<AuthenticatedPrincipal>,
    pub otp_grant_token: Option<OtpGrantToken>,
    pub client_ip: Option<String>,
}

impl std::fmt::Debug for VerifyPassphraseCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyPassphraseCommand")
            .field("token", &self.token)
            .field("passphrase", &"[REDACTED]")
            .field("caller", &self.caller)
            .field("otp_grant_token", &self.otp_grant_token)
            .field("client_ip", &self.client_ip)
            .finish()
    }
}

/// Command to download a single asset from a share.
#[derive(Debug, Clone)]
pub struct DownloadAssetCommand {
    pub token: ShareToken,
    pub asset_id: AssetId,
    pub caller: Option<AuthenticatedPrincipal>,
    pub otp_grant_token: Option<OtpGrantToken>,
    pub passphrase: Option<String>,
    pub client_ip: Option<String>,
}

/// Command to download a shared group (or single asset) as a ZIP archive.
#[derive(Debug, Clone)]
pub struct DownloadGroupZipCommand {
    pub token: ShareToken,
    pub caller: Option<AuthenticatedPrincipal>,
    pub otp_grant_token: Option<OtpGrantToken>,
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
    pub preview: distribuk_domain::PreviewCapability,
}

/// Sanitized share metadata returned by `GET /api/shares/{token}/info` and `verify-passphrase`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicShareInfo {
    pub title: Option<String>,
    pub target_type: String,
    pub lifecycle_state: ShareLifecycleState,
    pub access_policy_type: String,
    pub requires_authentication: bool,
    pub requires_email_otp: bool,
    pub otp_verified: bool,
    pub otp_verified_email: Option<Email>,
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

    async fn purge_expired_otp_artifacts(&self) -> AppResult<(u64, u64)>;
}

/// 4. Inbound recipient share portal & download use cases.
#[async_trait]
pub trait DownloadUseCases: Send + Sync + 'static {
    async fn inspect_share(&self, cmd: InspectShareCommand) -> AppResult<PublicShareInfo>;

    async fn request_share_otp(&self, cmd: RequestOtpCommand) -> AppResult<RequestOtpResult>;

    async fn verify_share_otp(&self, cmd: VerifyOtpCommand) -> AppResult<VerifyOtpResult>;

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

    async fn verify_audit_log_with_depth(
        &self,
        caller: &AuthenticatedPrincipal,
        depth: AuditVerificationDepth,
        client_ip: Option<&str>,
    ) -> AppResult<AuditVerificationReport> {
        let _ = depth;
        self.verify_audit_log(caller, client_ip).await
    }

    async fn archive_expired_local_entries(&self) -> AppResult<AuditArchivalSummary> {
        Ok(AuditArchivalSummary::default())
    }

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
