use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use distribuk_application::{GroupWithAssets, PublicShareInfo, SharedAssetSummary};
use distribuk_domain::{
    AccessPolicy, Asset, AssetGroup, AssetId, CapturedEmailRecord, Email, ExpirationPolicy,
    GroupId, Locale, QuotaOverride, Sha256Hex, Share, ShareId, ShareTarget, User, UserId,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
pub struct PublicConfigResponse {
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub default_user_quota_bytes: u64,
    pub email_capture_enabled: bool,
    pub otp_shares_enabled: bool,
}

#[derive(Serialize)]
pub struct UserDto {
    pub id: UserId,
    pub email: Email,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_admin: bool,
    pub preferred_locale: Option<Locale>,
    pub marketing_opt_in: bool,
    pub terms_accepted_version: Option<u32>,
    pub terms_accepted_at: Option<DateTime<Utc>>,
    pub privacy_accepted_version: Option<u32>,
}

impl From<&User> for UserDto {
    fn from(u: &User) -> Self {
        Self {
            id: u.id,
            email: u.email.clone(),
            display_name: u.display_name.clone(),
            avatar_url: u.avatar_url.clone(),
            is_admin: u.is_admin,
            preferred_locale: u.preferred_locale,
            marketing_opt_in: u.marketing_opt_in,
            terms_accepted_version: u.terms_accepted_version,
            terms_accepted_at: u.terms_accepted_at,
            privacy_accepted_version: u.privacy_accepted_version,
        }
    }
}

#[derive(Serialize)]
pub struct MeResponse {
    pub authenticated: bool,
    pub user: Option<UserDto>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<String>,
}

#[derive(Serialize)]
pub struct AssetDto {
    pub id: AssetId,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    pub sha256: Sha256Hex,
    pub group_id: Option<GroupId>,
    pub created_at: DateTime<Utc>,
    pub preview: distribuk_domain::PreviewCapability,
}

impl From<Asset> for AssetDto {
    fn from(a: Asset) -> Self {
        let preview = a.preview_capability();
        Self {
            id: a.id,
            filename: a.filename.as_str().to_owned(),
            content_type: a.content_type,
            size_bytes: a.size_bytes,
            sha256: a.sha256,
            group_id: a.group_id,
            created_at: a.created_at,
            preview,
        }
    }
}

#[derive(Serialize)]
pub struct AssetsListResponse {
    pub assets: Vec<AssetDto>,
}

/// JSON request payload for `POST /api/assets/text` (creating an encrypted asset from pasted text).
#[derive(Deserialize)]
pub struct CreateTextAssetRequest {
    #[serde(default)]
    pub filename: Option<String>,
    pub content: String,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub group_id: Option<GroupId>,
}

#[derive(Serialize)]
pub struct GroupDto {
    pub id: GroupId,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<AssetId>,
    pub total_size_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<AssetGroup> for GroupDto {
    fn from(g: AssetGroup) -> Self {
        Self {
            id: g.id,
            name: g.name,
            description: g.description,
            asset_ids: g.asset_ids,
            total_size_bytes: g.total_size_bytes,
            created_at: g.created_at,
            updated_at: g.updated_at,
        }
    }
}

#[derive(Serialize)]
pub struct GroupDetailDto {
    pub id: GroupId,
    pub name: String,
    pub description: Option<String>,
    pub asset_ids: Vec<AssetId>,
    pub total_size_bytes: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub assets: Vec<AssetDto>,
}

impl From<GroupWithAssets> for GroupDetailDto {
    fn from(gwa: GroupWithAssets) -> Self {
        Self {
            id: gwa.group.id,
            name: gwa.group.name,
            description: gwa.group.description,
            asset_ids: gwa.group.asset_ids,
            total_size_bytes: gwa.group.total_size_bytes,
            created_at: gwa.group.created_at,
            updated_at: gwa.group.updated_at,
            assets: gwa.assets.into_iter().map(AssetDto::from).collect(),
        }
    }
}

#[derive(Serialize)]
pub struct GroupsListResponse {
    pub groups: Vec<GroupDto>,
}

#[derive(Deserialize)]
pub struct GroupMutationRequest {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub asset_ids: Vec<AssetId>,
}

#[derive(Deserialize)]
pub struct CreateShareRequest {
    pub target: ShareTarget,
    pub title: Option<String>,
    pub access_policy: AccessPolicy,
    pub passphrase: Option<String>,
    #[serde(default)]
    pub expiration_policy: ExpirationPolicy,
    #[serde(default)]
    pub notify_owner_on_download: bool,
    #[serde(default)]
    pub send_invite_emails: bool,
}

#[derive(Deserialize, Default)]
pub struct RevokeShareRequest {
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct ShareDto {
    pub id: ShareId,
    pub token: String,
    pub share_url: String,
    pub target: ShareTarget,
    pub title: Option<String>,
    pub access_policy: AccessPolicy,
    pub access_policy_type: &'static str,
    pub has_passphrase: bool,
    pub requires_passphrase: bool,
    pub expiration_policy: ExpirationPolicy,
    pub lifecycle_state: &'static str,
    pub notify_owner_on_download: bool,
    pub send_invite_emails: bool,
    pub created_at: DateTime<Utc>,
    pub total_downloads: u64,
    pub remaining_downloads: Option<u64>,
    pub downloads_by_recipient: BTreeMap<String, u64>,
    pub last_download_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
}

impl ShareDto {
    pub fn from_share(share: Share, now: DateTime<Utc>, share_url: String) -> Self {
        let lifecycle_state = share.lifecycle_state(now).as_str();
        let access_policy_type = share.access_policy.policy_type();
        let has_passphrase = share.requires_passphrase();
        let remaining_downloads = share.remaining_downloads();
        Self {
            id: share.id,
            token: share.token.as_str().to_owned(),
            share_url,
            target: share.target,
            title: share.title,
            access_policy: share.access_policy,
            access_policy_type,
            has_passphrase,
            requires_passphrase: has_passphrase,
            expiration_policy: share.expiration_policy,
            lifecycle_state,
            notify_owner_on_download: share.notify_owner_on_download,
            send_invite_emails: share.send_invite_emails,
            created_at: share.created_at,
            total_downloads: share.total_downloads,
            remaining_downloads,
            downloads_by_recipient: share.downloads_by_recipient,
            last_download_at: share.last_download_at,
            revoked_at: share.revoked_at,
            revoked_reason: share.revoked_reason,
        }
    }
}

#[derive(Serialize)]
pub struct SharesListResponse {
    pub shares: Vec<ShareDto>,
}

#[derive(Deserialize)]
pub struct VerifyPassphraseRequest {
    pub passphrase: String,
}

#[derive(Deserialize)]
pub struct RequestOtpRequest {
    pub email: String,
}

#[derive(Serialize)]
pub struct RequestOtpResponse {
    pub sent: bool,
    pub cooldown_secs: u64,
    pub expires_in_secs: u64,
}

#[derive(Deserialize)]
pub struct VerifyOtpRequest {
    pub email: String,
    pub code: String,
}

#[derive(Serialize)]
pub struct PublicShareInfoDto {
    pub title: Option<String>,
    pub target_type: String,
    pub lifecycle_state: &'static str,
    pub access_policy_type: String,
    pub requires_authentication: bool,
    pub requires_email_otp: bool,
    pub otp_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp_verified_email: Option<Email>,
    pub requires_passphrase: bool,
    pub passphrase_verified: bool,
    pub access_granted: bool,
    pub available_from: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub remaining_downloads: Option<u64>,
    pub assets: Vec<SharedAssetSummary>,
}

impl From<PublicShareInfo> for PublicShareInfoDto {
    fn from(info: PublicShareInfo) -> Self {
        Self {
            title: info.title,
            target_type: info.target_type,
            lifecycle_state: info.lifecycle_state.as_str(),
            access_policy_type: info.access_policy_type,
            requires_authentication: info.requires_authentication,
            requires_email_otp: info.requires_email_otp,
            otp_verified: info.otp_verified,
            otp_verified_email: info.otp_verified_email,
            requires_passphrase: info.requires_passphrase,
            passphrase_verified: info.passphrase_verified,
            access_granted: info.access_granted,
            available_from: info.available_from,
            expires_at: info.expires_at,
            remaining_downloads: info.remaining_downloads,
            assets: info.assets,
        }
    }
}

#[derive(Deserialize)]
pub struct SetQuotaOverrideRequest {
    pub limit_bytes: u64,
}

#[derive(Serialize)]
pub struct QuotaOverridesListResponse {
    pub overrides: Vec<QuotaOverride>,
}

#[derive(Serialize)]
pub struct DevEmailsListResponse {
    pub emails: Vec<CapturedEmailRecord>,
}
