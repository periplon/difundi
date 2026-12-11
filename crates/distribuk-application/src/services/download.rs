use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use distribuk_domain::{
    Asset, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome, AuthenticatedPrincipal,
    DomainError, Email, Locale, OTP_EMAIL_SEND_WINDOW_SECS, OTP_MAX_ATTEMPTS,
    OTP_MAX_SENDS_PER_EMAIL_WINDOW, OTP_MAX_SENDS_PER_SHARE_WINDOW, OTP_RESEND_COOLDOWN_SECS,
    OTP_SHARE_SEND_WINDOW_SECS, OTP_TTL_SECS, OtpChallenge, OtpChallengeId, OtpGrantToken,
    OtpShareGrant, Sha256Hex, Share, ShareId, ShareLifecycleState, ShareTarget, validate_otp_code,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::email_templates::{
    build_download_receipt_email, build_share_expired_email, build_share_otp_email,
    build_unauthorized_access_email,
};
use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlobStoragePort, BlockingExecutorPort, ClockPort, CryptoPort, EmailPort,
    IdGeneratorPort, InlineBlockingExecutor, MetadataStorePort, OtpChallengeWrite,
    run_blocking_task,
};
use crate::use_cases::{
    DownloadAssetCommand, DownloadGroupZipCommand, DownloadUseCases, DownloadedFile,
    InspectShareCommand, PublicShareInfo, RequestOtpCommand, RequestOtpResult, SharedAssetSummary,
    VerifyOtpCommand, VerifyOtpResult, VerifyPassphraseCommand,
};

const UNAUTHORIZED_ALERT_COOLDOWN_SECS: i64 = 300; // 5 minutes per share
const MAX_SYNTHETIC_COOLDOWN_BUCKETS: usize = 8192;
const MAX_SHARE_OTP_QUOTA_BUCKETS: usize = 4096;

/// Anti-enumeration synthetic mirror of `OtpChallenge` state for unpermitted emails.
/// Mirrors cooldowns, 3/10m send window, 10m TTL expiry, and 5-attempt lockout so
/// `request_share_otp` and `verify_share_otp` produce indistinguishable external responses
/// without writing any files to disk or sending any emails.
#[derive(Debug, Clone, Default)]
struct SyntheticOtpState {
    recent_send_timestamps: VecDeque<DateTime<Utc>>,
    last_sent_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    failed_attempts: u32,
}

type SyntheticOtpStateMap = HashMap<(ShareId, Sha256Hex), SyntheticOtpState>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum OtpVerifyOutcome {
    Verified(OtpChallengeId),
    Invalid(&'static str),
    Expired,
    LockedOut,
}

/// Application service implementing recipient share portal inspection, Email OTP request/verify,
/// passphrase verification, atomic download-limit enforcement, PQ decryption + SHA-256 verification,
/// and ZIP bundle assembly.
pub struct DownloadService {
    metadata: Arc<dyn MetadataStorePort>,
    blobs: Arc<dyn BlobStoragePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    email: Arc<dyn EmailPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    blocking: Arc<dyn BlockingExecutorPort>,
    alert_cooldowns: Mutex<HashMap<ShareId, DateTime<Utc>>>,
    share_otp_sends: Mutex<HashMap<ShareId, VecDeque<DateTime<Utc>>>>,
    synthetic_otp_state: Mutex<SyntheticOtpStateMap>,
    otp_max_sends_per_share_hour: usize,
}

impl DownloadService {
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        blobs: Arc<dyn BlobStoragePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        email: Arc<dyn EmailPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
    ) -> Self {
        Self {
            metadata,
            blobs,
            crypto,
            audit,
            email,
            clock,
            ids,
            blocking: Arc::new(InlineBlockingExecutor),
            alert_cooldowns: Mutex::new(HashMap::new()),
            share_otp_sends: Mutex::new(HashMap::new()),
            synthetic_otp_state: Mutex::new(HashMap::new()),
            otp_max_sends_per_share_hour: OTP_MAX_SENDS_PER_SHARE_WINDOW,
        }
    }

    pub fn with_blocking_executor(mut self, blocking: Arc<dyn BlockingExecutorPort>) -> Self {
        self.blocking = blocking;
        self
    }

    pub fn with_otp_share_hourly_limit(mut self, max_sends: usize) -> Self {
        self.otp_max_sends_per_share_hour = max_sends.max(1);
        self
    }

    fn recipient_key(
        &self,
        share: &Share,
        caller: Option<&AuthenticatedPrincipal>,
        otp_verified_email: Option<&Email>,
        client_ip: Option<&str>,
    ) -> String {
        if let Some(email) = otp_verified_email {
            return format!("email:{}", email.as_str());
        }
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
        otp_verified_email: Option<&Email>,
        client_ip: Option<&str>,
    ) -> AuditActor {
        if let Some(otp_email) = otp_verified_email {
            return AuditActor {
                user_id: caller.filter(|c| &c.email == otp_email).map(|c| c.user_id),
                email: Some(otp_email.clone()),
                ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
            };
        }
        AuditActor {
            user_id: caller.map(|c| c.user_id),
            email: caller.map(|c| c.email.clone()),
            ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
        }
    }

    fn downloader_label(
        caller: Option<&AuthenticatedPrincipal>,
        otp_verified_email: Option<&Email>,
    ) -> String {
        if let Some(email) = otp_verified_email {
            return email.as_str().to_owned();
        }
        match caller {
            Some(c) => c.email.as_str().to_owned(),
            None => "Anonymous public link user".to_owned(),
        }
    }

    async fn resolve_otp_verified_email(
        &self,
        share: &Share,
        grant_token: Option<&OtpGrantToken>,
        now: DateTime<Utc>,
    ) -> Option<Email> {
        if !share.access_policy.requires_email_otp() {
            return None;
        }
        let token = grant_token?;
        let grant = self.metadata.get_otp_grant(token).await.ok().flatten()?;
        if grant.is_valid_for_share(share.id, now)
            && share.access_policy.is_email_permitted_for_otp(&grant.email)
        {
            Some(grant.email)
        } else {
            None
        }
    }

    /// Atomically reserves one slot in the per-share global hourly OTP send cap (default: 20/hr).
    /// Callers MUST call `release_share_otp_quota_slot` if a downstream per-email cooldown or
    /// persistence error rejects the send so rejected retries cannot exhaust the share's quota.
    fn reserve_share_otp_quota(&self, share_id: ShareId, now: DateTime<Utc>) -> Result<(), u64> {
        let mut guard = self
            .share_otp_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let window = Duration::seconds(OTP_SHARE_SEND_WINDOW_SECS);
        guard.retain(|_, q| {
            while let Some(&front) = q.front() {
                if now.signed_duration_since(front) >= window {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
        if guard.len() >= MAX_SHARE_OTP_QUOTA_BUCKETS && !guard.contains_key(&share_id) {
            let mut entries: Vec<(ShareId, DateTime<Utc>)> = guard
                .iter()
                .map(|(k, q)| (*k, q.back().copied().unwrap_or(now)))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            let evict_count = (entries.len() / 4).max(1);
            for (k, _) in entries.into_iter().take(evict_count) {
                guard.remove(&k);
            }
        }
        let queue = guard.entry(share_id).or_default();
        if queue.len() >= self.otp_max_sends_per_share_hour {
            let retry_after = queue
                .front()
                .map(|oldest| {
                    let elapsed = now.signed_duration_since(*oldest).num_seconds().max(0);
                    (OTP_SHARE_SEND_WINDOW_SECS - elapsed).max(1) as u64
                })
                .unwrap_or(60);
            return Err(retry_after);
        }
        queue.push_back(now);
        Ok(())
    }

    /// Releases a previously reserved per-share hourly OTP slot when a request is rejected by
    /// per-email cooldown or storage failure (prevents single-email DoS on the share's quota).
    fn release_share_otp_quota_slot(&self, share_id: ShareId, reserved_at: DateTime<Utc>) {
        let mut guard = self
            .share_otp_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(queue) = guard.get_mut(&share_id) {
            if let Some(pos) = queue.iter().rposition(|ts| *ts == reserved_at) {
                queue.remove(pos);
            }
            if queue.is_empty() {
                guard.remove(&share_id);
            }
        }
    }

    /// Anti-enumeration synthetic request mirror for unpermitted emails: enforces the exact same
    /// 60s cooldown + 3/10m window and tracks synthetic TTL/attempt state in bounded memory
    /// (oldest-25% eviction, never full flush) without creating disk files or sending emails.
    fn check_and_record_synthetic_email_request(
        &self,
        share_id: ShareId,
        email: &Email,
        now: DateTime<Utc>,
    ) -> Result<(), u64> {
        let email_hash = self.crypto.sha256_hex(email.as_str().as_bytes());
        let mut guard = self
            .synthetic_otp_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let window = Duration::seconds(OTP_EMAIL_SEND_WINDOW_SECS);
        let retain_horizon = Duration::seconds(OTP_TTL_SECS.max(OTP_EMAIL_SEND_WINDOW_SECS) * 2);
        guard.retain(|_, st| {
            while let Some(&front) = st.recent_send_timestamps.front() {
                if now.signed_duration_since(front) >= window {
                    st.recent_send_timestamps.pop_front();
                } else {
                    break;
                }
            }
            let recently_sent = st
                .last_sent_at
                .is_some_and(|t| now.signed_duration_since(t) < retain_horizon);
            !st.recent_send_timestamps.is_empty() || recently_sent
        });

        let bucket_key = (share_id, email_hash);
        if guard.len() >= MAX_SYNTHETIC_COOLDOWN_BUCKETS && !guard.contains_key(&bucket_key) {
            let mut entries: Vec<((ShareId, Sha256Hex), DateTime<Utc>)> = guard
                .iter()
                .map(|(k, st)| (k.clone(), st.last_sent_at.unwrap_or(now)))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            let evict_count = (entries.len() / 4).max(1);
            for (k, _) in entries.into_iter().take(evict_count) {
                guard.remove(&k);
            }
        }

        let state = guard.entry(bucket_key).or_default();
        let cooldown_rem = state
            .recent_send_timestamps
            .back()
            .map(|last| {
                let elapsed = now.signed_duration_since(*last).num_seconds();
                if elapsed < OTP_RESEND_COOLDOWN_SECS {
                    (OTP_RESEND_COOLDOWN_SECS - elapsed.max(0)).max(1) as u64
                } else {
                    0
                }
            })
            .unwrap_or(0);
        let window_rem = if state.recent_send_timestamps.len() >= OTP_MAX_SENDS_PER_EMAIL_WINDOW {
            state
                .recent_send_timestamps
                .front()
                .map(|oldest| {
                    let elapsed = now.signed_duration_since(*oldest).num_seconds().max(0);
                    (OTP_EMAIL_SEND_WINDOW_SECS - elapsed).max(1) as u64
                })
                .unwrap_or(60)
        } else {
            0
        };
        let retry_after = cooldown_rem.max(window_rem);
        if retry_after > 0 {
            return Err(retry_after);
        }
        state.recent_send_timestamps.push_back(now);
        state.last_sent_at = Some(now);
        state.expires_at = Some(now + Duration::seconds(OTP_TTL_SECS));
        state.failed_attempts = 0;
        Ok(())
    }

    /// Anti-enumeration synthetic verify mirror for unpermitted emails: produces identical
    /// `Invalid` (attempts 1..4) -> `LockedOut` (attempt 5+) and `Expired` (post-TTL) outcomes
    /// as a persisted `OtpChallenge`, eliminating any allowlist enumeration oracle.
    fn evaluate_synthetic_verify_outcome(
        &self,
        share_id: ShareId,
        email: &Email,
        now: DateTime<Utc>,
    ) -> OtpVerifyOutcome {
        let email_hash = self.crypto.sha256_hex(email.as_str().as_bytes());
        let mut guard = self
            .synthetic_otp_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(state) = guard.get_mut(&(share_id, email_hash)) else {
            return OtpVerifyOutcome::Invalid("no_active_challenge");
        };
        let Some(expires_at) = state.expires_at else {
            return OtpVerifyOutcome::Invalid("no_active_challenge");
        };
        if now >= expires_at {
            return OtpVerifyOutcome::Expired;
        }
        if state.failed_attempts >= OTP_MAX_ATTEMPTS {
            return OtpVerifyOutcome::LockedOut;
        }
        state.failed_attempts = state.failed_attempts.saturating_add(1);
        if state.failed_attempts >= OTP_MAX_ATTEMPTS {
            OtpVerifyOutcome::LockedOut
        } else {
            OtpVerifyOutcome::Invalid("invalid_code")
        }
    }

    fn should_send_unauthorized_alert(&self, share_id: ShareId, now: DateTime<Utc>) -> bool {
        let mut guard = self
            .alert_cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cooldown = Duration::seconds(UNAUTHORIZED_ALERT_COOLDOWN_SECS);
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
        otp_email: Option<&Email>,
        client_ip: Option<&str>,
    ) {
        let now = self.clock.now();
        let mut meta = BTreeMap::new();
        meta.insert("reason".into(), reason.to_owned());
        let _ = self
            .audit
            .append(AuditEntryDraft {
                event_type,
                actor: self.actor_from_caller(caller, otp_email, client_ip),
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
            let actor_label = Self::downloader_label(caller, otp_email);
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
        otp_verified_email: Option<&Email>,
        passphrase_verified: bool,
    ) -> AppResult<PublicShareInfo> {
        let lifecycle_state = share.lifecycle_state(now);
        let access_granted = share.check_access(caller, otp_verified_email).is_ok();
        let requires_passphrase = share.requires_passphrase();

        let should_reveal_assets = lifecycle_state.is_active()
            && access_granted
            && (!requires_passphrase || passphrase_verified);

        let assets = if should_reveal_assets {
            match self.resolve_target_assets(&share.target).await {
                Ok((_, list)) => list
                    .into_iter()
                    .map(|a| {
                        let preview = a.preview_capability();
                        SharedAssetSummary {
                            id: a.id,
                            filename: a.filename,
                            content_type: a.content_type,
                            size_bytes: a.size_bytes,
                            sha256: a.sha256,
                            preview,
                        }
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
            requires_email_otp: share.access_policy.requires_email_otp(),
            otp_verified: otp_verified_email.is_some(),
            otp_verified_email: otp_verified_email.cloned(),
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
        otp_verified_email: Option<&Email>,
        passphrase: Option<&str>,
        client_ip: Option<&str>,
    ) -> AppResult<()> {
        share.check_lifecycle_active(now)?;

        if let Err(err) = share.check_access(caller, otp_verified_email) {
            if err == DomainError::AccessDenied {
                self.record_unauthorized_event(
                    share,
                    AuditEventType::UnauthorizedAccessAttempt,
                    "access_policy_denied",
                    caller,
                    otp_verified_email,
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
                    otp_verified_email,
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
        otp_verified_email: Option<Email>,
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
                    share.check_access(caller.as_ref(), otp_verified_email.as_ref())?;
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
        otp_verified_email: Option<&Email>,
        now: DateTime<Utc>,
        newly_exhausted: bool,
    ) {
        let owner_locale = self.resolve_owner_locale(share.owner_id).await;
        if share.notify_owner_on_download {
            let downloader = Self::downloader_label(caller, otp_verified_email);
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
        let otp_verified_email = self
            .resolve_otp_verified_email(&share, cmd.otp_grant_token.as_ref(), now)
            .await;

        let access_result = share.check_access(cmd.caller.as_ref(), otp_verified_email.as_ref());
        if cmd.caller.is_some() && access_result == Err(DomainError::AccessDenied) {
            self.record_unauthorized_event(
                &share,
                AuditEventType::UnauthorizedAccessAttempt,
                "access_policy_denied",
                cmd.caller.as_ref(),
                otp_verified_email.as_ref(),
                cmd.client_ip.as_deref(),
            )
            .await;
        }

        // Security: NEVER verify the second-factor Argon2id passphrase until the share is active
        // AND primary access policy (including Email OTP) has already been granted. This prevents
        // pre-OTP passphrase probing and unauthenticated Argon2id CPU DoS on 2FA shares.
        let can_evaluate_passphrase =
            share.lifecycle_state(now).is_active() && access_result.is_ok();
        let passphrase_verified = match (
            &share.passphrase_hash,
            cmd.passphrase.as_deref(),
            can_evaluate_passphrase,
        ) {
            (None, _, _) => true,
            (Some(hash), Some(supplied), true) if !supplied.trim().is_empty() => {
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
                        otp_verified_email.as_ref(),
                        cmd.client_ip.as_deref(),
                    )
                    .await;
                }
                verified
            }
            (Some(_), _, _) => false,
        };

        self.build_public_share_info(
            &share,
            now,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            passphrase_verified,
        )
        .await
    }

    async fn request_share_otp(&self, cmd: RequestOtpCommand) -> AppResult<RequestOtpResult> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;

        let now = self.clock.now();
        share.check_lifecycle_active(now)?;
        if !share.access_policy.requires_email_otp() {
            return Err(DomainError::Validation(
                "this share does not use email OTP verification".into(),
            )
            .into());
        }
        if self.email.provider_name() == "noop" {
            return Err(DomainError::EmailProviderRequiredForOtp.into());
        }

        // Atomically reserve a per-share hourly quota slot, releasing it if a per-email cooldown
        // or storage check rejects the request (prevents single-email DoS on the share's quota).
        if let Err(retry_after_secs) = self.reserve_share_otp_quota(share.id, now) {
            return Err(DomainError::OtpCooldownActive { retry_after_secs }.into());
        }

        let uniform_ok = RequestOtpResult {
            sent: true,
            cooldown_secs: OTP_RESEND_COOLDOWN_SECS as u64,
            expires_in_secs: OTP_TTL_SECS as u64,
        };

        if !share.access_policy.is_email_permitted_for_otp(&cmd.email) {
            // Mirror identical 60s cooldown, 3/10m window, TTL & lockout state for anti-enumeration
            // without touching disk or sending emails.
            if let Err(retry_after_secs) =
                self.check_and_record_synthetic_email_request(share.id, &cmd.email, now)
            {
                self.release_share_otp_quota_slot(share.id, now);
                return Err(DomainError::OtpCooldownActive { retry_after_secs }.into());
            }
            self.record_unauthorized_event(
                &share,
                AuditEventType::UnauthorizedAccessAttempt,
                "otp_email_not_permitted",
                None,
                Some(&cmd.email),
                cmd.client_ip.as_deref(),
            )
            .await;
            return Ok(uniform_ok);
        }

        // Permitted email: generate fresh CSPRNG 6-digit code & HMAC, then atomically check cooldown & persist.
        let code = match self.crypto.generate_otp_code() {
            Ok(code) => code,
            Err(err) => {
                self.release_share_otp_quota_slot(share.id, now);
                return Err(err);
            }
        };
        let challenge_id = OtpChallengeId::from_uuid(self.ids.new_uuid());
        let code_hmac = self.crypto.hash_otp(challenge_id, &code);
        let share_id = share.id;
        let email_for_store = cmd.email.clone();

        if let Err(err) = self
            .metadata
            .mutate_otp_challenge(
                share_id,
                &cmd.email,
                Box::new(move |existing| {
                    if let Some(mut ch) = existing {
                        let retry_after_secs = ch.resend_retry_after_secs(now);
                        if retry_after_secs > 0 {
                            return Err(DomainError::OtpCooldownActive { retry_after_secs }.into());
                        }
                        ch.rotate_for_resend(challenge_id, code_hmac, now);
                        Ok(OtpChallengeWrite::Write(ch))
                    } else {
                        let fresh =
                            OtpChallenge::new(challenge_id, share_id, email_for_store, code_hmac, now);
                        Ok(OtpChallengeWrite::Write(fresh))
                    }
                }),
            )
            .await
        {
            self.release_share_otp_quota_slot(share.id, now);
            return Err(err);
        }

        let display_title = share
            .title
            .clone()
            .unwrap_or_else(|| "Distribuk Encrypted Share".to_owned());
        let otp_email = build_share_otp_email(
            cmd.locale,
            cmd.email.clone(),
            &display_title,
            &code,
            (OTP_TTL_SECS / 60) as u64,
        );
        self.email.send(otp_email).await?;

        let mut meta = BTreeMap::new();
        meta.insert("challenge_id".into(), challenge_id.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::OtpRequested,
                actor: AuditActor {
                    user_id: None,
                    email: Some(cmd.email),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("share".into()),
                target_id: Some(share.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(uniform_ok)
    }

    async fn verify_share_otp(&self, cmd: VerifyOtpCommand) -> AppResult<VerifyOtpResult> {
        let clean_code = validate_otp_code(&cmd.code)?;
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;

        let now = self.clock.now();
        share.check_lifecycle_active(now)?;
        if !share.access_policy.requires_email_otp() {
            return Err(DomainError::Validation(
                "this share does not use email OTP verification".into(),
            )
            .into());
        }

        let outcome = if !share.access_policy.is_email_permitted_for_otp(&cmd.email) {
            // Anti-enumeration: mirror identical attempt lockout & TTL expiry behavior without
            // reading or writing any disk challenge file.
            self.evaluate_synthetic_verify_outcome(share.id, &cmd.email, now)
        } else {
            let outcome_slot: Arc<Mutex<Option<OtpVerifyOutcome>>> = Arc::new(Mutex::new(None));
            let outcome_clone = Arc::clone(&outcome_slot);
            let crypto = Arc::clone(&self.crypto);
            let code_for_verify = clean_code;

            self.metadata
                .mutate_otp_challenge(
                    share.id,
                    &cmd.email,
                    Box::new(move |existing| {
                        let Some(mut ch) = existing else {
                            *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(OtpVerifyOutcome::Invalid("no_active_challenge"));
                            return Ok(OtpChallengeWrite::KeepUnchanged);
                        };
                        if ch.is_consumed() {
                            *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(OtpVerifyOutcome::Invalid("already_consumed"));
                            return Ok(OtpChallengeWrite::KeepUnchanged);
                        }
                        if ch.is_expired(now) {
                            *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(OtpVerifyOutcome::Expired);
                            return Ok(OtpChallengeWrite::KeepUnchanged);
                        }
                        if ch.is_locked_out() {
                            *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(OtpVerifyOutcome::LockedOut);
                            return Ok(OtpChallengeWrite::KeepUnchanged);
                        }

                        if !crypto.verify_otp(ch.id, &code_for_verify, &ch.code_hmac) {
                            let remaining = ch.record_failed_attempt();
                            let next_outcome = if remaining == 0 {
                                OtpVerifyOutcome::LockedOut
                            } else {
                                OtpVerifyOutcome::Invalid("invalid_code")
                            };
                            *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                                Some(next_outcome);
                            return Ok(OtpChallengeWrite::Write(ch));
                        }

                        let cid = ch.id;
                        ch.mark_consumed(now);
                        *outcome_clone.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(OtpVerifyOutcome::Verified(cid));
                        Ok(OtpChallengeWrite::Write(ch))
                    }),
                )
                .await?;

            outcome_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or(OtpVerifyOutcome::Invalid("no_active_challenge"))
        };

        let challenge_id = match outcome {
            OtpVerifyOutcome::Verified(cid) => cid,
            OtpVerifyOutcome::Invalid(reason) => {
                let mut meta = BTreeMap::new();
                meta.insert("reason".into(), reason.to_owned());
                let _ = self
                    .audit
                    .append(AuditEntryDraft {
                        event_type: AuditEventType::OtpFailed,
                        actor: AuditActor {
                            user_id: None,
                            email: Some(cmd.email),
                            ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                        },
                        target_type: Some("share".into()),
                        target_id: Some(share.id.to_string()),
                        outcome: AuditOutcome::Denied,
                        metadata: meta,
                    })
                    .await;
                return Err(DomainError::InvalidOtp.into());
            }
            OtpVerifyOutcome::Expired => {
                let mut meta = BTreeMap::new();
                meta.insert("reason".into(), "expired".into());
                let _ = self
                    .audit
                    .append(AuditEntryDraft {
                        event_type: AuditEventType::OtpFailed,
                        actor: AuditActor {
                            user_id: None,
                            email: Some(cmd.email),
                            ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                        },
                        target_type: Some("share".into()),
                        target_id: Some(share.id.to_string()),
                        outcome: AuditOutcome::Denied,
                        metadata: meta,
                    })
                    .await;
                return Err(DomainError::OtpExpired.into());
            }
            OtpVerifyOutcome::LockedOut => {
                let mut meta = BTreeMap::new();
                meta.insert("reason".into(), "locked_out".into());
                let _ = self
                    .audit
                    .append(AuditEntryDraft {
                        event_type: AuditEventType::OtpFailed,
                        actor: AuditActor {
                            user_id: None,
                            email: Some(cmd.email),
                            ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                        },
                        target_type: Some("share".into()),
                        target_id: Some(share.id.to_string()),
                        outcome: AuditOutcome::Denied,
                        metadata: meta,
                    })
                    .await;
                return Err(DomainError::OtpLockedOut.into());
            }
        };

        // Defense-in-depth allowlist check before minting grant.
        if !share.access_policy.is_email_permitted_for_otp(&cmd.email) {
            return Err(DomainError::AccessDenied.into());
        }

        let grant_token = OtpGrantToken::parse(self.ids.new_secure_token())?;
        let grant = OtpShareGrant::new(grant_token, share.id, cmd.email.clone(), now);
        self.metadata.put_otp_grant(&grant).await?;

        let mut meta = BTreeMap::new();
        meta.insert("challenge_id".into(), challenge_id.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::OtpVerified,
                actor: AuditActor {
                    user_id: cmd
                        .caller
                        .as_ref()
                        .filter(|c| c.email == cmd.email)
                        .map(|c| c.user_id),
                    email: Some(cmd.email),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("share".into()),
                target_id: Some(share.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        let share_info = self
            .build_public_share_info(
                &share,
                now,
                cmd.caller.as_ref(),
                Some(&grant.email),
                !share.requires_passphrase(),
            )
            .await?;

        Ok(VerifyOtpResult { grant, share_info })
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
        let otp_verified_email = self
            .resolve_otp_verified_email(&share, cmd.otp_grant_token.as_ref(), now)
            .await;

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            Some(&cmd.passphrase),
            cmd.client_ip.as_deref(),
        )
        .await?;

        self.build_public_share_info(
            &share,
            now,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            true,
        )
        .await
    }

    async fn download_asset(&self, cmd: DownloadAssetCommand) -> AppResult<DownloadedFile> {
        let share = self
            .metadata
            .get_share_by_token(&cmd.token)
            .await?
            .ok_or_else(|| ApplicationError::NotFound("share not found".into()))?;
        let now = self.clock.now();
        let otp_verified_email = self
            .resolve_otp_verified_email(&share, cmd.otp_grant_token.as_ref(), now)
            .await;

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            cmd.passphrase.as_deref(),
            cmd.client_ip.as_deref(),
        )
        .await?;

        let (_, target_assets) = self.resolve_target_assets(&share.target).await?;
        let asset = target_assets
            .into_iter()
            .find(|a| a.id == cmd.asset_id)
            .ok_or_else(|| {
                ApplicationError::NotFound(format!("asset {} not in share", cmd.asset_id))
            })?;

        let recipient_key = self.recipient_key(
            &share,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            cmd.client_ip.as_deref(),
        );
        let (updated_share, newly_exhausted) = self
            .consume_download_slot_atomic(
                share.id,
                now,
                cmd.caller.clone(),
                otp_verified_email.clone(),
                recipient_key,
            )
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
        if otp_verified_email.is_some() {
            meta.insert("auth_method".into(), "email_otp".into());
        }
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AssetDownloaded,
                actor: self.actor_from_caller(
                    cmd.caller.as_ref(),
                    otp_verified_email.as_ref(),
                    cmd.client_ip.as_deref(),
                ),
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
            otp_verified_email.as_ref(),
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
        let otp_verified_email = self
            .resolve_otp_verified_email(&share, cmd.otp_grant_token.as_ref(), now)
            .await;

        self.verify_access_and_passphrase_precheck(
            &share,
            now,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            cmd.passphrase.as_deref(),
            cmd.client_ip.as_deref(),
        )
        .await?;

        let (bundle_name, assets) = self.resolve_target_assets(&share.target).await?;

        let recipient_key = self.recipient_key(
            &share,
            cmd.caller.as_ref(),
            otp_verified_email.as_ref(),
            cmd.client_ip.as_deref(),
        );
        let (updated_share, newly_exhausted) = self
            .consume_download_slot_atomic(
                share.id,
                now,
                cmd.caller.clone(),
                otp_verified_email.clone(),
                recipient_key,
            )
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
        if otp_verified_email.is_some() {
            meta.insert("auth_method".into(), "email_otp".into());
        }
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::GroupZipDownloaded,
                actor: self.actor_from_caller(
                    cmd.caller.as_ref(),
                    otp_verified_email.as_ref(),
                    cmd.client_ip.as_deref(),
                ),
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
            otp_verified_email.as_ref(),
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
