use async_trait::async_trait;
use chrono::{DateTime, Utc};
use difundi_domain::{
    AccessPolicy, Asset, AssetGroup, AssetId, AuditPage, AuditQueryFilter,
    AuditVerificationReport, AuthenticatedPrincipal, Email, ExpirationPolicy, GroupId,
    QuotaOverride, SafeFilename, Session, SessionId, Sha256Hex, Share, ShareId,
    ShareLifecycleState, ShareTarget, ShareToken, SignedAuditProofBundle, User, UserQuotaStatus,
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
