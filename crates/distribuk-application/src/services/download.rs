use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use distribuk_domain::{
    Asset, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome, AuthenticatedPrincipal,
    DomainError, Locale, Share, ShareId, ShareLifecycleState, ShareTarget,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::email_templates::{
    build_download_receipt_email, build_share_expired_email, build_unauthorized_access_email,
};
use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlobStoragePort, BlockingExecutorPort, ClockPort, CryptoPort, EmailPort,
    InlineBlockingExecutor, MetadataStorePort, run_blocking_task,
};
use crate::use_cases::{
    DownloadAssetCommand, DownloadGroupZipCommand, DownloadUseCases, DownloadedFile,
    InspectShareCommand, PublicShareInfo, SharedAssetSummary, VerifyPassphraseCommand,
};

const UNAUTHORIZED_ALERT_COOLDOWN_SECS: i64 = 300; // 5 minutes per share

/// Application service implementing recipient share portal inspection, passphrase verification,
/// atomic download-limit enforcement, PQ decryption + SHA-256 verification, and ZIP bundle assembly.
pub struct DownloadService {
    metadata: Arc<dyn MetadataStorePort>,
    blobs: Arc<dyn BlobStoragePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    email: Arc<dyn EmailPort>,
    clock: Arc<dyn ClockPort>,
    blocking: Arc<dyn BlockingExecutorPort>,
    alert_cooldowns: Mutex<HashMap<ShareId, DateTime<Utc>>>,
}

impl DownloadService {
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        blobs: Arc<dyn BlobStoragePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        email: Arc<dyn EmailPort>,
        clock: Arc<dyn ClockPort>,
    ) -> Self {
        Self {
            metadata,
            blobs,
            crypto,
            audit,
            email,
            clock,
            blocking: Arc::new(InlineBlockingExecutor),
            alert_cooldowns: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_blocking_executor(mut self, blocking: Arc<dyn BlockingExecutorPort>) -> Self {
        self.blocking = blocking;
        self
    }

    fn recipient_key(
        &self,
        share: &Share,
        caller: Option<&AuthenticatedPrincipal>,
        client_ip: Option<&str>,
    ) -> String {
        match caller {
            Some(principal) => format!("email:{}", principal.email.as_str()),
            None => {
                let raw = format!("{}|{}", client_ip.unwrap_or("unknown"), share.id);
                let hash = self.crypto.hash_ip(&raw);
                format!("anon:{}", hash.as_str())
            }
        }
    }

    fn actor_from_caller(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        client_ip: Option<&str>,
    ) -> AuditActor {
        AuditActor {
            user_id: caller.map(|c| c.user_id),
            email: caller.map(|c| c.email.clone()),
            ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
        }
    }

    fn downloader_label(caller: Option<&AuthenticatedPrincipal>) -> String {
        match caller {
            Some(c) => c.email.as_str().to_owned(),
            None => "Anonymous public link user".to_owned(),
        }
    }

    fn should_send_unauthorized_alert(&self, share_id: ShareId, now: DateTime<Utc>) -> bool {
        let mut guard = self
            .alert_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cooldown = Duration::seconds(UNAUTHORIZED_ALERT_COOLDOWN_SECS);
        // Prune expired cooldown entries to keep map strictly bounded.
        guard.retain(|_, last| now.signed_duration_since(*last) < cooldown);
        if guard.contains_key(&share_id) {
            return false;
        }
        guard.insert(share_id, now);
        true
    }

    async fn resolve_owner_locale(&self, owner_id: distribuk_domain::UserId) -> Locale {
        self.metadata
            .get_user_by_id(owner_id)
            .await
            .ok()
            .flatten()
            .and_then(|u| u.preferred_locale)
            .unwrap_or(Locale::En)
    }

    async fn record_unauthorized_event(
        &self,
        share: &Share,
        event_type: AuditEventType,
        reason: &str,
        caller: Option<&AuthenticatedPrincipal>,
        client_ip: Option<&str>,
    ) {
        let now = self.clock.now();
        let mut meta = BTreeMap::new();
        meta.insert("reason".into(), reason.to_owned());
        let _ = self
            .audit
            .append(AuditEntryDraft {
                event_type,
                actor: self.actor_from_caller(caller, client_ip),
                target_type: Some("share".into()),
                target_id: Some(share.id.to_string()),
                outcome: AuditOutcome::Denied,
                metadata: meta,
            })
            .await;

        if self.should_send_unauthorized_alert(share.id, now) {
            let title = share
                .title
                .clone()
                .unwrap_or_else(|| format!("Share {}", share.id));
            let actor_label = Self::downloader_label(caller);
            let owner_locale = self.resolve_owner_locale(share.owner_id).await;
            let msg = build_unauthorized_access_email(
                owner_locale,
                share.owner_email.clone(),
                &title,
                reason,
                &actor_label,
                now,
            );
            let _ = self.email.send(msg).await;
        }
    }

    async fn resolve_target_assets(&self, target: &ShareTarget) -> AppResult<(String, Vec<Asset>)> {
        match target {
            ShareTarget::SingleAsset { asset_id } => {
                let asset = self
                    .metadata
                    .get_asset(*asset_id)
                    .await?
                    .filter(|a| !a.is_deleted())
                    .ok_or_else(|| ApplicationError::NotFound(format!("asset {asset_id}")))?;
                let title = asset.filename.as_str().to_owned();
                Ok((title, vec![asset]))
            }
            ShareTarget::AssetGroup { group_id } => {
                let group = self
                    .metadata
                    .get_group(*group_id)
                    .await?
                    .ok_or_else(|| ApplicationError::NotFound(format!("group {group_id}")))?;
                let mut assets = Vec::with_capacity(group.asset_ids.len());
                for &aid in &group.asset_ids {
                    if let Some(asset) = self.metadata.get_asset(aid).await?
                        && !asset.is_deleted()
                    {
                        assets.push(asset);
                    }
                }
                if assets.is_empty() {
                    return Err(ApplicationError::NotFound(format!(
                        "group {group_id} has no available assets"
                    )));
                }
                Ok((group.name, assets))
            }
        }
    }

    async fn fetch_and_decrypt_asset(&self, asset: &Asset) -> AppResult<Vec<u8>> {
        let encrypted = self.blobs.get_blob(&asset.blob_key).await?;
        let crypto = Arc::clone(&self.crypto);
        let aad = format!("blob:{}", asset.id);
        let expected_sha = asset.sha256.clone();
        let aid = asset.id;
        run_blocking_task(self.blocking.as_ref(), move || {
            let plaintext = crypto.decrypt_envelope(&encrypted, aad.as_bytes())?;
            let actual_sha = crypto.sha256_hex(&plaintext);
            if actual_sha != expected_sha {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "SHA-256 verification failed for asset {aid}"
                )));
            }
            Ok(plaintext)
        })
        .await
    }

    async fn build_public_share_info(
        &self,
        share: &Share,
        now: DateTime<Utc>,
        caller: Option<&AuthenticatedPrincipal>,
        passphrase_verified: bool,
    ) -> AppResult<PublicShareInfo> {
        let lifecycle_state = share.lifecycle_state(now);
        let access_granted = share.check_access(caller).is_ok();
        let requires_passphrase = share.requires_passphrase();

        let should_reveal_assets = lifecycle_state.is_active()
            && access_granted
            && (!requires_passphrase || passphrase_verified);

        let assets = if should_reveal_assets {
            match self.resolve_target_assets(&share.target).await {
                Ok((_, list)) => list
                    .into_iter()
                    .map(|a| SharedAssetSummary {
                        id: a.id,
                        filename: a.filename,
                        content_type: a.content_type,
                        size_bytes: a.size_bytes,
                        sha256: a.sha256,
                    })
                    .collect(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

        let target_type = match share.target {
            ShareTarget::SingleAsset { .. } => "single_asset",
            ShareTarget::AssetGroup { .. } => "asset_group",
        };

        Ok(PublicShareInfo {
            title: share.title.clone(),
            target_type: target_type.to_owned(),
            lifecycle_state,
            access_policy_type: share.access_policy.policy_type().to_owned(),
            requires_authentication: share.access_policy.requires_authentication(),
            requires_passphrase,
            passphrase_verified,
            access_granted,
            available_from: share.expiration_policy.available_from,
            expires_at: share.expiration_policy.expires_at,
            remaining_downloads: share.remaining_downloads(),
            assets,
        })
    }

    async fn verify_access_and_passphrase_precheck(
        &self,
        share: &Share,
        now: DateTime<Utc>,
        caller: Option<&AuthenticatedPrincipal>,
        passphrase: Option<&str>,
        client_ip: Option<&str>,
    ) -> AppResult<()> {
        share.check_lifecycle_active(now)?;

        if let Err(err) = share.check_access(caller) {
            if err == DomainError::AccessDenied {
                self.record_unauthorized_event(
                    share,
                    AuditEventType::UnauthorizedAccessAttempt,
                    "access_policy_denied",
                    caller,
                    client_ip,
                )
                .await;
            }
            return Err(err.into());
        }

        if let Some(ref phc_hash) = share.passphrase_hash {
            let supplied = passphrase
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .ok_or(DomainError::PassphraseRequired)?;
            let crypto = Arc::clone(&self.crypto);
            let supplied_owned = supplied.to_owned();
            let hash_owned = phc_hash.clone();
            let valid = run_blocking_task(self.blocking.as_ref(), move || {
                crypto.verify_passphrase(&supplied_owned, &hash_owned)
            })
            .await?;
            if !valid {
                self.record_unauthorized_event(
                    share,
                    AuditEventType::PassphraseFailed,
                    "invalid_passphrase",
                    caller,
                    client_ip,
                )
                .await;
                return Err(DomainError::InvalidPassphrase.into());
            }
        }

        Ok(())
    }

    async fn consume_download_slot_atomic(
        &self,
        share_id: ShareId,
        now: DateTime<Utc>,
        caller: Option<AuthenticatedPrincipal>,
        recipient_key: String,
    ) -> AppResult<(Share, bool)> {
        let newly_exhausted = Arc::new(AtomicBool::new(false));
        let newly_exhausted_clone = Arc::clone(&newly_exhausted);

        let updated = self
            .metadata
            .update_share_atomic(
                share_id,
                Box::new(move |share| {
                    share.check_lifecycle_active(now)?;
                    share.check_access(caller.as_ref())?;
                    share.check_recipient_limit(&recipient_key)?;
                    share.record_download(now, recipient_key)?;
                    if share.lifecycle_state(now) == ShareLifecycleState::Exhausted
                        && share.expiry_notified_at.is_none()
                    {
                        share.expiry_notified_at = Some(now);
                        newly_exhausted_clone.store(true, Ordering::SeqCst);
                    }
                    Ok(())
                }),
            )
            .await?;

        Ok((updated, newly_exhausted.load(Ordering::SeqCst)))
    }

    async fn send_post_download_notifications(
        &self,
        share: &Share,
        resource_name: &str,
        caller: Option<&AuthenticatedPrincipal>,
        now: DateTime<Utc>,
        newly_exhausted: bool,
    ) {
        let owner_locale = self.resolve_owner_locale(share.owner_id).await;
        if share.notify_owner_on_download {
            let downloader = Self::downloader_label(caller);
            let msg = build_download_receipt_email(
                owner_locale,
                share.owner_email.clone(),
                resource_name,
                &downloader,
                now,
                share.total_downloads,
                share.expiration_policy.max_downloads,
            );
            let _ = self.email.send(msg).await;
        }

        if newly_exhausted {
            let mut meta = BTreeMap::new();
            meta.insert("reason".into(), "exhausted".into());
            let _ = self
                .audit
                .append(AuditEntryDraft {
                    event_type: AuditEventType::ShareExpired,
                    actor: AuditActor::default(),
                    target_type: Some("share".into()),
                    target_id: Some(share.id.to_string()),
                    outcome: AuditOutcome::Success,
                    metadata: meta,
                })
                .await;

            let title = share
                .title
                .clone()
                .unwrap_or_else(|| resource_name.to_owned());
            let msg = build_share_expired_email(
                owner_locale,
                share.owner_email.clone(),
                &title,
                "exhausted",
                now,
            );
            let _ = self.email.send(msg).await;
        }
    }

    fn deduplicate_zip_entry_name(used: &mut HashSet<String>, raw_name: &str) -> String {
        if used.insert(raw_name.to_owned()) {
            return raw_name.to_owned();
        }
        let (stem, ext) = match raw_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s, Some(e)),
            _ => (raw_name, None),
        };
        let mut idx = 2u32;
        loop {
            let candidate = match ext {
                Some(e) => format!("{stem} ({idx}).{e}"),
                None => format!("{stem} ({idx})"),
            };
            if used.insert(candidate.clone()) {
                return candidate;
            }
            idx += 1;
        }
    }

    fn build_zip_archive(files: &[(String, Vec<u8>)]) -> AppResult<Vec<u8>> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated);
            let mut used_names = HashSet::new();

            for (name, bytes) in files {
                let entry_name = Self::deduplicate_zip_entry_name(&mut used_names, name);
                writer
                    .start_file(&entry_name, options)
                    .map_err(|e| ApplicationError::Internal(format!("zip start_file failed: {e}")))?;
                writer
                    .write_all(bytes)
                    .map_err(|e| ApplicationError::Internal(format!("zip write failed: {e}")))?;
            }

            writer
                .finish()
                .map_err(|e| ApplicationError::Internal(format!("zip finish failed: {e}")))?;
        }
        Ok(cursor.into_inner())
    }

    fn sanitize_zip_filename(name: &str) -> String {
        let cleaned: String = name
            .chars()
            .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | '"' | '\0'))
            .collect();
        let trimmed = cleaned.trim();
        let base = if trimmed.is_empty() {
            "distribuk-bundle"
        } else {
            trimmed
        };
        if base.to_ascii_lowercase().ends_with(".zip") {
            base.to_owned()
        } else {
            format!("{base}.zip")
        }
    }
}

#[async_trait]
impl DownloadUseCases for DownloadService {
    async fn inspect_share(&self, cmd: InspectShareCommand) -> AppResult<PublicShareInfo> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;

        let now = self.clock.now();
        let access_result = share.check_access(cmd.caller.as_ref());
        if cmd.caller.is_some() && access_result == Err(DomainError::AccessDenied) {
            self.record_unauthorized_event(
                &share,
                AuditEventType::UnauthorizedAccessAttempt,
                "access_policy_denied",
                cmd.caller.as_ref(),
                cmd.client_ip.as_deref(),
            )
            .await;
        }

        let passphrase_verified = match (&share.passphrase_hash, cmd.passphrase.as_deref()) {
            (None, _) => true,
            (Some(hash), Some(supplied)) if !supplied.trim().is_empty() => {
                let crypto = Arc::clone(&self.crypto);
                let supplied_owned = supplied.trim().to_owned();
                let hash_owned = hash.clone();
                let verified = run_blocking_task(self.blocking.as_ref(), move || {
                    crypto.verify_passphrase(&supplied_owned, &hash_owned)
                })
                .await
                .unwrap_or(false);
                if !verified {
                    self.record_unauthorized_event(
                        &share,
                        AuditEventType::PassphraseFailed,
                        "invalid_passphrase",
                        cmd.caller.as_ref(),
                        cmd.client_ip.as_deref(),
                    )
                    .await;
                }
                verified
            }
            (Some(_), _) => false,
        };

        self.build_public_share_info(&share, now, cmd.caller.as_ref(), passphrase_verified)
            .await
    }

    async fn verify_share_passphrase(
        &self,
        cmd: VerifyPassphraseCommand,
    ) -> AppResult<PublicShareInfo> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;
        let now = self.clock.now();

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            Some(&cmd.passphrase),
            cmd.client_ip.as_deref(),
        )
        .await?;

        self.build_public_share_info(&share, now, cmd.caller.as_ref(), true)
            .await
    }

    async fn download_asset(&self, cmd: DownloadAssetCommand) -> AppResult<DownloadedFile> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;
        let now = self.clock.now();

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            cmd.passphrase.as_deref(),
            cmd.client_ip.as_deref(),
        )
        .await?;

        // Verify the requested asset belongs to this share's target before consuming a download slot.
        let (_, target_assets) = self.resolve_target_assets(&share.target).await?;
        let asset = target_assets
            .into_iter()
            .find(|a| a.id == cmd.asset_id)
            .ok_or_else(|| {
                ApplicationError::NotFound(format!("asset {} not in share", cmd.asset_id))
            })?;

        let recipient_key =
            self.recipient_key(&share, cmd.caller.as_ref(), cmd.client_ip.as_deref());
        let (updated_share, newly_exhausted) = self
            .consume_download_slot_atomic(share.id, now, cmd.caller.clone(), recipient_key)
            .await?;

        let plaintext = self.fetch_and_decrypt_asset(&asset).await?;

        let mut meta = BTreeMap::new();
        meta.insert("share_id".into(), updated_share.id.to_string());
        meta.insert("asset_id".into(), asset.id.to_string());
        meta.insert("filename".into(), asset.filename.as_str().to_owned());
        meta.insert("size_bytes".into(), asset.size_bytes.to_string());
        meta.insert(
            "total_downloads".into(),
            updated_share.total_downloads.to_string(),
        );
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AssetDownloaded,
                actor: self.actor_from_caller(cmd.caller.as_ref(), cmd.client_ip.as_deref()),
                target_type: Some("share".into()),
                target_id: Some(updated_share.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        self.send_post_download_notifications(
            &updated_share,
            asset.filename.as_str(),
            cmd.caller.as_ref(),
            now,
            newly_exhausted,
        )
        .await;

        Ok(DownloadedFile {
            filename: asset.filename.as_str().to_owned(),
            content_type: asset.content_type,
            sha256: asset.sha256,
            bytes: plaintext,
        })
    }

    async fn download_group_zip(&self, cmd: DownloadGroupZipCommand) -> AppResult<DownloadedFile> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;
        let now = self.clock.now();

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            cmd.passphrase.as_deref(),
            cmd.client_ip.as_deref(),
        )
        .await?;

        let (bundle_name, assets) = self.resolve_target_assets(&share.target).await?;

        let recipient_key =
            self.recipient_key(&share, cmd.caller.as_ref(), cmd.client_ip.as_deref());
        let (updated_share, newly_exhausted) = self
            .consume_download_slot_atomic(share.id, now, cmd.caller.clone(), recipient_key)
            .await?;

        let mut decrypted_files = Vec::with_capacity(assets.len());
        for asset in &assets {
            let bytes = self.fetch_and_decrypt_asset(asset).await?;
            decrypted_files.push((asset.filename.as_str().to_owned(), bytes));
        }

        let crypto = Arc::clone(&self.crypto);
        let (zip_bytes, zip_sha256) = run_blocking_task(self.blocking.as_ref(), move || {
            let bytes = Self::build_zip_archive(&decrypted_files)?;
            let sha = crypto.sha256_hex(&bytes);
            Ok((bytes, sha))
        })
        .await?;
        let zip_filename = Self::sanitize_zip_filename(
            share.title.as_deref().unwrap_or(&bundle_name),
        );

        let mut meta = BTreeMap::new();
        meta.insert("share_id".into(), updated_share.id.to_string());
        meta.insert("asset_count".into(), assets.len().to_string());
        meta.insert("zip_filename".into(), zip_filename.clone());
        meta.insert("zip_size_bytes".into(), zip_bytes.len().to_string());
        meta.insert(
            "total_downloads".into(),
            updated_share.total_downloads.to_string(),
        );
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::GroupZipDownloaded,
                actor: self.actor_from_caller(cmd.caller.as_ref(), cmd.client_ip.as_deref()),
                target_type: Some("share".into()),
                target_id: Some(updated_share.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        self.send_post_download_notifications(
            &updated_share,
            &zip_filename,
            cmd.caller.as_ref(),
            now,
            newly_exhausted,
        )
        .await;

        Ok(DownloadedFile {
            filename: zip_filename,
            content_type: "application/zip".to_owned(),
            sha256: zip_sha256,
            bytes: zip_bytes,
        })
    }
}
