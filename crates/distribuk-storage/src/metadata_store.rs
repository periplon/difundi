use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use distribuk_application::{
    AppResult, ApplicationError, CryptoPort, LockGuard, MetadataStorePort, OtpChallengeMutator,
    OtpChallengeWrite, ShareUpdater,
};
use distribuk_domain::{
    AbuseReport, AbuseReportId, Asset, AssetGroup, AssetId, ConsentId, ConsentRecord, Email,
    GroupId, OAuthPendingState, OtpChallenge, OtpGrantToken, OtpShareGrant, QuotaOverride, Session,
    SessionId, Share, ShareId, ShareToken, User, UserId,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq;

use crate::atomic_io::{
    atomic_write_file, ensure_dir, lock_exclusive, lock_shared, read_file_optional,
    remove_file_if_exists,
};

/// Plain-file PQ-encrypted `MetadataStorePort` implementation (ZERO database).
///
/// Every entity is persisted as an independent `PqEnvelopeV1`-encrypted file with
/// entity-bound AAD (`distribuk:v1:{entity}:{id}`), atomic write-fsync-rename, and
/// `fs2` advisory file locks respecting the deadlock-free lock hierarchy:
/// `user_quota_{uid}.lock` -> `share_{sid}.lock` -> `otp_{sid}.lock` -> `quotas.lock` -> `compliance.lock` -> `audit.lock`.
pub struct EncryptedFileMetadataStore {
    data_dir: PathBuf,
    crypto: Arc<dyn CryptoPort>,
}

impl EncryptedFileMetadataStore {
    pub fn new(data_dir: impl Into<PathBuf>, crypto: Arc<dyn CryptoPort>) -> AppResult<Self> {
        let data_dir = data_dir.into();
        ensure_dir(&data_dir, true)?;
        for sub in [
            "locks",
            "users",
            "assets",
            "groups",
            "shares",
            "sessions",
            "oauth_states",
            "otp_challenges",
            "otp_grants",
            "quotas",
            "consents",
            "abuse_reports",
        ] {
            ensure_dir(&data_dir.join(sub), true)?;
        }
        Ok(Self { data_dir, crypto })
    }

    fn lock_path(&self, name: &str) -> PathBuf {
        self.data_dir.join("locks").join(name)
    }

    fn user_path(&self, id: UserId) -> PathBuf {
        self.data_dir.join("users").join(format!("{id}.user.enc"))
    }

    fn asset_path(&self, id: AssetId) -> PathBuf {
        self.data_dir.join("assets").join(format!("{id}.asset.enc"))
    }

    fn group_path(&self, id: GroupId) -> PathBuf {
        self.data_dir.join("groups").join(format!("{id}.group.enc"))
    }

    fn share_path(&self, id: ShareId) -> PathBuf {
        self.data_dir.join("shares").join(format!("{id}.share.enc"))
    }

    fn session_path(&self, id: &SessionId) -> PathBuf {
        let hash = self.crypto.sha256_hex(id.as_str().as_bytes());
        self.data_dir
            .join("sessions")
            .join(format!("{}.session.enc", hash.as_str()))
    }

    fn oauth_state_path(&self, state: &str) -> PathBuf {
        let hash = self.crypto.sha256_hex(state.as_bytes());
        self.data_dir
            .join("oauth_states")
            .join(format!("{}.oauth.enc", hash.as_str()))
    }

    fn quotas_path(&self) -> PathBuf {
        self.data_dir.join("quotas").join("overrides.quotas.enc")
    }

    fn consent_path(&self, id: ConsentId) -> PathBuf {
        self.data_dir
            .join("consents")
            .join(format!("{id}.consent.enc"))
    }

    fn abuse_report_path(&self, id: AbuseReportId) -> PathBuf {
        self.data_dir
            .join("abuse_reports")
            .join(format!("{id}.report.enc"))
    }

    fn otp_challenge_key(&self, share_id: ShareId, email: &Email) -> String {
        self.crypto
            .sha256_hex(format!("{share_id}|{}", email.as_str()).as_bytes())
            .as_str()
            .to_owned()
    }

    fn otp_challenge_path(&self, challenge_key: &str) -> PathBuf {
        self.data_dir
            .join("otp_challenges")
            .join(format!("{challenge_key}.otp.enc"))
    }

    fn otp_grant_key(&self, token: &OtpGrantToken) -> String {
        self.crypto
            .sha256_hex(token.as_str().as_bytes())
            .as_str()
            .to_owned()
    }

    fn otp_grant_path(&self, grant_key: &str) -> PathBuf {
        self.data_dir
            .join("otp_grants")
            .join(format!("{grant_key}.grant.enc"))
    }

    fn aad(entity: &str, id: &str) -> Vec<u8> {
        format!("distribuk:v1:{entity}:{id}").into_bytes()
    }

    fn write_encrypted<T: Serialize>(
        crypto: &dyn CryptoPort,
        path: &Path,
        value: &T,
        aad: &[u8],
    ) -> AppResult<()> {
        let json = serde_json::to_vec(value)
            .map_err(|e| ApplicationError::Storage(format!("serialize metadata: {e}")))?;
        let encrypted = crypto.encrypt_envelope(&json, aad)?;
        atomic_write_file(path, &encrypted)
    }

    fn read_encrypted<T: DeserializeOwned>(
        crypto: &dyn CryptoPort,
        path: &Path,
        aad: &[u8],
    ) -> AppResult<Option<T>> {
        let Some(encrypted) = read_file_optional(path)? else {
            return Ok(None);
        };
        let plaintext = crypto.decrypt_envelope(&encrypted, aad)?;
        let value = serde_json::from_slice(&plaintext).map_err(|e| {
            ApplicationError::Storage(format!("deserialize {}: {e}", path.display()))
        })?;
        Ok(Some(value))
    }

    fn list_encrypted_entities<T: DeserializeOwned>(
        crypto: &dyn CryptoPort,
        dir: &Path,
        suffix: &str,
        entity_tag: &str,
    ) -> AppResult<Vec<T>> {
        let mut results = Vec::new();
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(results),
            Err(e) => {
                return Err(ApplicationError::Storage(format!(
                    "read_dir {}: {e}",
                    dir.display()
                )));
            }
        };

        for entry in entries {
            let entry = entry.map_err(|e| {
                ApplicationError::Storage(format!("dir entry in {}: {e}", dir.display()))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Some(stem) = name.strip_suffix(suffix) else {
                continue;
            };
            let aad = Self::aad(entity_tag, stem);
            if let Some(item) = Self::read_encrypted::<T>(crypto, &path, &aad)? {
                results.push(item);
            }
        }
        Ok(results)
    }

    async fn run_blocking<F, T>(f: F) -> AppResult<T>
    where
        F: FnOnce() -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| ApplicationError::Internal(format!("blocking storage task failed: {e}")))?
    }
}

#[async_trait]
impl MetadataStorePort for EncryptedFileMetadataStore {
    async fn upsert_user(&self, user: &User) -> AppResult<()> {
        let path = self.user_path(user.id);
        let aad = Self::aad("user", &user.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let user = user.clone();
        Self::run_blocking(move || Self::write_encrypted(crypto.as_ref(), &path, &user, &aad)).await
    }

    async fn get_user_by_id(&self, id: UserId) -> AppResult<Option<User>> {
        let path = self.user_path(id);
        let aad = Self::aad("user", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || Self::read_encrypted(crypto.as_ref(), &path, &aad)).await
    }

    async fn get_user_by_google_sub(&self, google_sub: &str) -> AppResult<Option<User>> {
        let dir = self.data_dir.join("users");
        let crypto = Arc::clone(&self.crypto);
        let sub = google_sub.to_owned();
        Self::run_blocking(move || {
            let users: Vec<User> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".user.enc", "user")?;
            Ok(users.into_iter().find(|u| u.google_sub == sub))
        })
        .await
    }

    async fn get_user_by_email(&self, email: &Email) -> AppResult<Option<User>> {
        let dir = self.data_dir.join("users");
        let crypto = Arc::clone(&self.crypto);
        let email = email.clone();
        Self::run_blocking(move || {
            let users: Vec<User> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".user.enc", "user")?;
            Ok(users.into_iter().find(|u| u.email == email))
        })
        .await
    }

    async fn delete_user(&self, id: UserId) -> AppResult<()> {
        let path = self.user_path(id);
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn put_asset(&self, asset: &Asset) -> AppResult<()> {
        let path = self.asset_path(asset.id);
        let aad = Self::aad("asset", &asset.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let asset = asset.clone();
        Self::run_blocking(move || Self::write_encrypted(crypto.as_ref(), &path, &asset, &aad))
            .await
    }

    async fn get_asset(&self, id: AssetId) -> AppResult<Option<Asset>> {
        let path = self.asset_path(id);
        let aad = Self::aad("asset", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || Self::read_encrypted(crypto.as_ref(), &path, &aad)).await
    }

    async fn list_assets_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Asset>> {
        let dir = self.data_dir.join("assets");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let assets: Vec<Asset> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".asset.enc", "asset")?;
            Ok(assets
                .into_iter()
                .filter(|a| a.owner_id == owner_id)
                .collect())
        })
        .await
    }

    async fn delete_asset(&self, id: AssetId) -> AppResult<()> {
        let path = self.asset_path(id);
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn put_group(&self, group: &AssetGroup) -> AppResult<()> {
        let path = self.group_path(group.id);
        let aad = Self::aad("group", &group.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let group = group.clone();
        Self::run_blocking(move || Self::write_encrypted(crypto.as_ref(), &path, &group, &aad))
            .await
    }

    async fn get_group(&self, id: GroupId) -> AppResult<Option<AssetGroup>> {
        let path = self.group_path(id);
        let aad = Self::aad("group", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || Self::read_encrypted(crypto.as_ref(), &path, &aad)).await
    }

    async fn list_groups_by_owner(&self, owner_id: UserId) -> AppResult<Vec<AssetGroup>> {
        let dir = self.data_dir.join("groups");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let groups: Vec<AssetGroup> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".group.enc", "group")?;
            Ok(groups
                .into_iter()
                .filter(|g| g.owner_id == owner_id)
                .collect())
        })
        .await
    }

    async fn delete_group(&self, id: GroupId) -> AppResult<()> {
        let path = self.group_path(id);
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn put_share(&self, share: &Share) -> AppResult<()> {
        let path = self.share_path(share.id);
        let lock = self.lock_path(&format!("share_{}.lock", share.id));
        let aad = Self::aad("share", &share.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let share = share.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            Self::write_encrypted(crypto.as_ref(), &path, &share, &aad)
        })
        .await
    }

    async fn get_share_by_id(&self, id: ShareId) -> AppResult<Option<Share>> {
        let path = self.share_path(id);
        let lock = self.lock_path(&format!("share_{id}.lock"));
        let aad = Self::aad("share", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::read_encrypted(crypto.as_ref(), &path, &aad)
        })
        .await
    }

    async fn get_share_by_token(&self, token: &ShareToken) -> AppResult<Option<Share>> {
        let dir = self.data_dir.join("shares");
        let crypto = Arc::clone(&self.crypto);
        let token = token.clone();
        Self::run_blocking(move || {
            let shares: Vec<Share> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".share.enc", "share")?;
            Ok(shares.into_iter().find(|s| s.token == token))
        })
        .await
    }

    async fn list_shares_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Share>> {
        let dir = self.data_dir.join("shares");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let shares: Vec<Share> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".share.enc", "share")?;
            Ok(shares
                .into_iter()
                .filter(|s| s.owner_id == owner_id)
                .collect())
        })
        .await
    }

    async fn list_all_shares(&self) -> AppResult<Vec<Share>> {
        let dir = self.data_dir.join("shares");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            Self::list_encrypted_entities(crypto.as_ref(), &dir, ".share.enc", "share")
        })
        .await
    }

    async fn delete_share(&self, id: ShareId) -> AppResult<()> {
        let path = self.share_path(id);
        let lock = self.lock_path(&format!("share_{id}.lock"));
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            remove_file_if_exists(&path)
        })
        .await
    }

    async fn update_share_atomic(
        &self,
        share_id: ShareId,
        updater: ShareUpdater,
    ) -> AppResult<Share> {
        let path = self.share_path(share_id);
        let lock = self.lock_path(&format!("share_{share_id}.lock"));
        let aad = Self::aad("share", &share_id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let mut share: Share = Self::read_encrypted(crypto.as_ref(), &path, &aad)?
                .ok_or_else(|| ApplicationError::NotFound(format!("share {share_id}")))?;
            updater(&mut share)?;
            Self::write_encrypted(crypto.as_ref(), &path, &share, &aad)?;
            Ok(share)
        })
        .await
    }

    async fn put_session(&self, session: &Session) -> AppResult<()> {
        let path = self.session_path(&session.id);
        let hash = self.crypto.sha256_hex(session.id.as_str().as_bytes());
        let aad = Self::aad("session", hash.as_str());
        let crypto = Arc::clone(&self.crypto);
        let session = session.clone();
        Self::run_blocking(move || Self::write_encrypted(crypto.as_ref(), &path, &session, &aad))
            .await
    }

    async fn get_session(&self, id: &SessionId) -> AppResult<Option<Session>> {
        let path = self.session_path(id);
        let hash = self.crypto.sha256_hex(id.as_str().as_bytes());
        let aad = Self::aad("session", hash.as_str());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || Self::read_encrypted(crypto.as_ref(), &path, &aad)).await
    }

    async fn delete_session(&self, id: &SessionId) -> AppResult<()> {
        let path = self.session_path(id);
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn delete_sessions_for_user(&self, user_id: UserId) -> AppResult<u64> {
        let dir = self.data_dir.join("sessions");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let mut deleted = 0u64;
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => {
                    return Err(ApplicationError::Storage(format!(
                        "read_dir {}: {e}",
                        dir.display()
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".session.enc") else {
                    continue;
                };
                let aad = Self::aad("session", stem);
                if let Ok(Some(session)) =
                    Self::read_encrypted::<Session>(crypto.as_ref(), &path, &aad)
                    && session.user_id == user_id
                {
                    let _ = remove_file_if_exists(&path);
                    deleted += 1;
                }
            }
            Ok(deleted)
        })
        .await
    }

    async fn purge_expired_sessions(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let dir = self.data_dir.join("sessions");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let mut purged = 0u64;
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => {
                    return Err(ApplicationError::Storage(format!(
                        "read_dir {}: {e}",
                        dir.display()
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".session.enc") else {
                    continue;
                };
                let aad = Self::aad("session", stem);
                if let Ok(Some(session)) =
                    Self::read_encrypted::<Session>(crypto.as_ref(), &path, &aad)
                    && session.is_expired(now)
                {
                    let _ = remove_file_if_exists(&path);
                    purged += 1;
                }
            }
            Ok(purged)
        })
        .await
    }

    async fn put_oauth_state(&self, state: &OAuthPendingState) -> AppResult<()> {
        let path = self.oauth_state_path(&state.state);
        let hash = self.crypto.sha256_hex(state.state.as_bytes());
        let aad = Self::aad("oauth_state", hash.as_str());
        let crypto = Arc::clone(&self.crypto);
        let state = state.clone();
        Self::run_blocking(move || Self::write_encrypted(crypto.as_ref(), &path, &state, &aad))
            .await
    }

    async fn take_oauth_state(&self, state: &str) -> AppResult<Option<OAuthPendingState>> {
        let path = self.oauth_state_path(state);
        let hash = self.crypto.sha256_hex(state.as_bytes());
        let aad = Self::aad("oauth_state", hash.as_str());
        let lock = self.lock_path("metadata.lock");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let found: Option<OAuthPendingState> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?;
            if found.is_some() {
                remove_file_if_exists(&path)?;
            }
            Ok(found)
        })
        .await
    }

    async fn purge_expired_oauth_states(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let dir = self.data_dir.join("oauth_states");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let mut purged = 0u64;
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => {
                    return Err(ApplicationError::Storage(format!(
                        "read_dir {}: {e}",
                        dir.display()
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".oauth.enc") else {
                    continue;
                };
                let aad = Self::aad("oauth_state", stem);
                if let Ok(Some(pending)) =
                    Self::read_encrypted::<OAuthPendingState>(crypto.as_ref(), &path, &aad)
                    && pending.is_expired(now)
                {
                    let _ = remove_file_if_exists(&path);
                    purged += 1;
                }
            }
            Ok(purged)
        })
        .await
    }

    async fn get_quota_override(&self, email: &Email) -> AppResult<Option<u64>> {
        let path = self.quotas_path();
        let lock = self.lock_path("quotas.lock");
        let aad = Self::aad("quotas", "overrides");
        let crypto = Arc::clone(&self.crypto);
        let email = email.clone();
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let map: BTreeMap<Email, u64> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?.unwrap_or_default();
            Ok(map.get(&email).copied())
        })
        .await
    }

    async fn set_quota_override(&self, email: &Email, limit_bytes: u64) -> AppResult<()> {
        let path = self.quotas_path();
        let lock = self.lock_path("quotas.lock");
        let aad = Self::aad("quotas", "overrides");
        let crypto = Arc::clone(&self.crypto);
        let email = email.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let mut map: BTreeMap<Email, u64> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?.unwrap_or_default();
            map.insert(email, limit_bytes);
            Self::write_encrypted(crypto.as_ref(), &path, &map, &aad)
        })
        .await
    }

    async fn remove_quota_override(&self, email: &Email) -> AppResult<()> {
        let path = self.quotas_path();
        let lock = self.lock_path("quotas.lock");
        let aad = Self::aad("quotas", "overrides");
        let crypto = Arc::clone(&self.crypto);
        let email = email.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let mut map: BTreeMap<Email, u64> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?.unwrap_or_default();
            if map.remove(&email).is_some() {
                Self::write_encrypted(crypto.as_ref(), &path, &map, &aad)?;
            }
            Ok(())
        })
        .await
    }

    async fn list_quota_overrides(&self) -> AppResult<Vec<QuotaOverride>> {
        let path = self.quotas_path();
        let lock = self.lock_path("quotas.lock");
        let aad = Self::aad("quotas", "overrides");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let map: BTreeMap<Email, u64> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?.unwrap_or_default();
            Ok(map
                .into_iter()
                .map(|(email, limit_bytes)| QuotaOverride { email, limit_bytes })
                .collect())
        })
        .await
    }

    async fn acquire_user_quota_lock(&self, user_id: UserId) -> AppResult<Box<dyn LockGuard>> {
        let lock = self.lock_path(&format!("user_quota_{user_id}.lock"));
        let guard = Self::run_blocking(move || lock_exclusive(&lock)).await?;
        Ok(Box::new(guard))
    }

    async fn save_consent(&self, record: &ConsentRecord) -> AppResult<()> {
        let path = self.consent_path(record.id);
        let lock = self.lock_path("compliance.lock");
        let aad = Self::aad("consent", &record.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let record = record.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            Self::write_encrypted(crypto.as_ref(), &path, &record, &aad)
        })
        .await
    }

    async fn get_consent(&self, id: ConsentId) -> AppResult<Option<ConsentRecord>> {
        let path = self.consent_path(id);
        let lock = self.lock_path("compliance.lock");
        let aad = Self::aad("consent", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::read_encrypted(crypto.as_ref(), &path, &aad)
        })
        .await
    }

    async fn list_consents_by_user(&self, user_id: UserId) -> AppResult<Vec<ConsentRecord>> {
        let dir = self.data_dir.join("consents");
        let lock = self.lock_path("compliance.lock");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let records: Vec<ConsentRecord> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".consent.enc", "consent")?;
            Ok(records
                .into_iter()
                .filter(|r| r.subject_user_id == Some(user_id))
                .collect())
        })
        .await
    }

    async fn anonymize_consents_for_user(&self, user_id: UserId) -> AppResult<u64> {
        let dir = self.data_dir.join("consents");
        let lock = self.lock_path("compliance.lock");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let records: Vec<ConsentRecord> =
                Self::list_encrypted_entities(crypto.as_ref(), &dir, ".consent.enc", "consent")?;
            let mut count = 0u64;
            for mut rec in records {
                if rec.subject_user_id == Some(user_id) {
                    rec.subject_user_id = None;
                    let path = dir.join(format!("{}.consent.enc", rec.id));
                    let aad = Self::aad("consent", &rec.id.to_string());
                    Self::write_encrypted(crypto.as_ref(), &path, &rec, &aad)?;
                    count += 1;
                }
            }
            Ok(count)
        })
        .await
    }

    async fn save_abuse_report(&self, report: &AbuseReport) -> AppResult<()> {
        let path = self.abuse_report_path(report.id);
        let lock = self.lock_path("compliance.lock");
        let aad = Self::aad("abuse_report", &report.id.to_string());
        let crypto = Arc::clone(&self.crypto);
        let report = report.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            Self::write_encrypted(crypto.as_ref(), &path, &report, &aad)
        })
        .await
    }

    async fn get_abuse_report(&self, id: AbuseReportId) -> AppResult<Option<AbuseReport>> {
        let path = self.abuse_report_path(id);
        let lock = self.lock_path("compliance.lock");
        let aad = Self::aad("abuse_report", &id.to_string());
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::read_encrypted(crypto.as_ref(), &path, &aad)
        })
        .await
    }

    async fn list_abuse_reports(&self) -> AppResult<Vec<AbuseReport>> {
        let dir = self.data_dir.join("abuse_reports");
        let lock = self.lock_path("compliance.lock");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::list_encrypted_entities(
                crypto.as_ref(),
                &dir,
                ".report.enc",
                "abuse_report",
            )
        })
        .await
    }

    async fn mutate_otp_challenge(
        &self,
        share_id: ShareId,
        email: &Email,
        mutator: OtpChallengeMutator,
    ) -> AppResult<()> {
        let key = self.otp_challenge_key(share_id, email);
        let path = self.otp_challenge_path(&key);
        let lock = self.lock_path(&format!("otp_{share_id}.lock"));
        let aad = Self::aad("otp_challenge", &key);
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let current: Option<OtpChallenge> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?;
            match mutator(current)? {
                OtpChallengeWrite::KeepUnchanged => Ok(()),
                OtpChallengeWrite::Write(updated) => {
                    Self::write_encrypted(crypto.as_ref(), &path, &updated, &aad)
                }
                OtpChallengeWrite::Delete => remove_file_if_exists(&path),
            }
        })
        .await
    }

    async fn put_otp_grant(&self, grant: &OtpShareGrant) -> AppResult<()> {
        let key = self.otp_grant_key(&grant.token);
        let path = self.otp_grant_path(&key);
        let aad = Self::aad("otp_grant", &key);
        let lock = self.lock_path(&format!("otp_{}.lock", grant.share_id));
        let crypto = Arc::clone(&self.crypto);
        let grant = grant.clone();
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            Self::write_encrypted(crypto.as_ref(), &path, &grant, &aad)
        })
        .await
    }

    async fn get_otp_grant(&self, token: &OtpGrantToken) -> AppResult<Option<OtpShareGrant>> {
        let key = self.otp_grant_key(token);
        let path = self.otp_grant_path(&key);
        let aad = Self::aad("otp_grant", &key);
        let crypto = Arc::clone(&self.crypto);
        let expected = token.as_str().to_owned();
        Self::run_blocking(move || {
            let grant: Option<OtpShareGrant> =
                Self::read_encrypted(crypto.as_ref(), &path, &aad)?;
            Ok(grant.filter(|g| {
                bool::from(g.token.as_str().as_bytes().ct_eq(expected.as_bytes()))
            }))
        })
        .await
    }

    async fn delete_otp_grant(&self, token: &OtpGrantToken) -> AppResult<()> {
        let key = self.otp_grant_key(token);
        let path = self.otp_grant_path(&key);
        Self::run_blocking(move || remove_file_if_exists(&path)).await
    }

    async fn delete_otp_artifacts_for_share(&self, share_id: ShareId) -> AppResult<(u64, u64)> {
        let challenges_dir = self.data_dir.join("otp_challenges");
        let grants_dir = self.data_dir.join("otp_grants");
        let lock = self.lock_path(&format!("otp_{share_id}.lock"));
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let mut removed_challenges = 0u64;
            if let Ok(entries) = fs::read_dir(&challenges_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    let Some(stem) = name.strip_suffix(".otp.enc") else {
                        continue;
                    };
                    let aad = Self::aad("otp_challenge", stem);
                    if let Ok(Some(ch)) =
                        Self::read_encrypted::<OtpChallenge>(crypto.as_ref(), &path, &aad)
                        && ch.share_id == share_id
                    {
                        let _ = remove_file_if_exists(&path);
                        removed_challenges += 1;
                    }
                }
            }

            let mut removed_grants = 0u64;
            if let Ok(entries) = fs::read_dir(&grants_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with('.') {
                        continue;
                    }
                    let Some(stem) = name.strip_suffix(".grant.enc") else {
                        continue;
                    };
                    let aad = Self::aad("otp_grant", stem);
                    if let Ok(Some(grant)) =
                        Self::read_encrypted::<OtpShareGrant>(crypto.as_ref(), &path, &aad)
                        && grant.share_id == share_id
                    {
                        let _ = remove_file_if_exists(&path);
                        removed_grants += 1;
                    }
                }
            }
            Ok((removed_challenges, removed_grants))
        })
        .await
    }

    async fn purge_expired_otp_challenges(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let dir = self.data_dir.join("otp_challenges");
        let locks_dir = self.data_dir.join("locks");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let mut purged = 0u64;
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => {
                    return Err(ApplicationError::Storage(format!(
                        "read_dir {}: {e}",
                        dir.display()
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".otp.enc") else {
                    continue;
                };
                let aad = Self::aad("otp_challenge", stem);
                if let Ok(Some(candidate)) =
                    Self::read_encrypted::<OtpChallenge>(crypto.as_ref(), &path, &aad)
                    && candidate.can_be_purged(now)
                {
                    // Re-read under exclusive per-share lock to avoid racing a concurrent resend.
                    let lock_path = locks_dir.join(format!("otp_{}.lock", candidate.share_id));
                    let _guard = lock_exclusive(&lock_path)?;
                    if let Ok(Some(fresh)) =
                        Self::read_encrypted::<OtpChallenge>(crypto.as_ref(), &path, &aad)
                        && fresh.can_be_purged(now)
                    {
                        let _ = remove_file_if_exists(&path);
                        purged += 1;
                    }
                }
            }
            Ok(purged)
        })
        .await
    }

    async fn purge_expired_otp_grants(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let dir = self.data_dir.join("otp_grants");
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let mut purged = 0u64;
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => {
                    return Err(ApplicationError::Storage(format!(
                        "read_dir {}: {e}",
                        dir.display()
                    )));
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                let Some(stem) = name.strip_suffix(".grant.enc") else {
                    continue;
                };
                let aad = Self::aad("otp_grant", stem);
                if let Ok(Some(grant)) =
                    Self::read_encrypted::<OtpShareGrant>(crypto.as_ref(), &path, &aad)
                    && grant.is_expired(now)
                {
                    let _ = remove_file_if_exists(&path);
                    purged += 1;
                }
            }
            Ok(purged)
        })
        .await
    }
}
