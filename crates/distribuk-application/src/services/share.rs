use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use distribuk_domain::{
    AccessPolicy, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome,
    AuthenticatedPrincipal, DomainError, Locale, RetentionPolicy, Share, ShareId,
    ShareLifecycleState, ShareTarget, ShareToken,
};

use crate::email_templates::{build_share_expired_email, build_share_invite_email};
use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlockingExecutorPort, ClockPort, CryptoPort, EmailPort, IdGeneratorPort,
    InlineBlockingExecutor, MetadataStorePort, run_blocking_task,
};
use crate::use_cases::{CreateShareCommand, ShareUseCases};

/// Application service managing share creation, listing, revocation, invite emails,
/// and background expired-share reaping.
pub struct ShareService {
    metadata: Arc<dyn MetadataStorePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    email: Arc<dyn EmailPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    blocking: Arc<dyn BlockingExecutorPort>,
    public_base_url: String,
    max_retention_days: u64,
    auto_clamp_retention: bool,
}

impl ShareService {
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        email: Arc<dyn EmailPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
        public_base_url: String,
    ) -> Self {
        Self {
            metadata,
            crypto,
            audit,
            email,
            clock,
            ids,
            blocking: Arc::new(InlineBlockingExecutor),
            public_base_url: public_base_url.trim_end_matches('/').to_owned(),
            max_retention_days: 0,
            auto_clamp_retention: false,
        }
    }

    pub fn with_blocking_executor(mut self, blocking: Arc<dyn BlockingExecutorPort>) -> Self {
        self.blocking = blocking;
        self
    }

    pub fn with_retention_policy(mut self, max_retention_days: u64, auto_clamp: bool) -> Self {
        self.max_retention_days = max_retention_days;
        self.auto_clamp_retention = auto_clamp;
        self
    }

    async fn resolve_user_locale(&self, user_id: distribuk_domain::UserId) -> Locale {
        self.metadata
            .get_user_by_id(user_id)
            .await
            .ok()
            .flatten()
            .and_then(|u| u.preferred_locale)
            .unwrap_or(Locale::En)
    }

    pub fn share_url(&self, token: &ShareToken) -> String {
        format!("{}/s/{}", self.public_base_url, token.as_str())
    }

    async fn verify_target_ownership_and_default_title(
        &self,
        caller: &AuthenticatedPrincipal,
        target: &ShareTarget,
    ) -> AppResult<String> {
        match target {
            ShareTarget::SingleAsset { asset_id } => {
                let asset = self
                    .metadata
                    .get_asset(*asset_id)
                    .await?
                    .filter(|a| !a.is_deleted())
                    .ok_or_else(|| ApplicationError::NotFound(format!("asset {asset_id}")))?;
                if asset.owner_id != caller.user_id {
                    return Err(ApplicationError::Forbidden(
                        "you do not own the target asset".into(),
                    ));
                }
                Ok(asset.filename.as_str().to_owned())
            }
            ShareTarget::AssetGroup { group_id } => {
                let group = self
                    .metadata
                    .get_group(*group_id)
                    .await?
                    .ok_or_else(|| ApplicationError::NotFound(format!("group {group_id}")))?;
                if group.owner_id != caller.user_id {
                    return Err(ApplicationError::Forbidden(
                        "you do not own the target group".into(),
                    ));
                }
                if group.asset_ids.is_empty() {
                    return Err(DomainError::Validation(
                        "cannot create a share for an empty asset group".into(),
                    )
                    .into());
                }
                Ok(group.name)
            }
        }
    }
}

#[async_trait]
impl ShareUseCases for ShareService {
    async fn create_share(&self, cmd: CreateShareCommand) -> AppResult<Share> {
        let now = self.clock.now();
        let mut expiration_policy = cmd.expiration_policy;
        expiration_policy.validate()?;
        RetentionPolicy::enforce_on_expiration_policy(
            &mut expiration_policy,
            now,
            self.max_retention_days,
            self.auto_clamp_retention,
        )?;
        cmd.access_policy.validate()?;
        if cmd.access_policy.requires_email_otp() && self.email.provider_name() == "noop" {
            return Err(DomainError::EmailProviderRequiredForOtp.into());
        }
        let default_title = self
            .verify_target_ownership_and_default_title(&cmd.caller, &cmd.target)
            .await?;
        let title = Share::validate_title(cmd.title.as_deref())?;

        let passphrase_hash = match cmd.passphrase.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => {
                let crypto = Arc::clone(&self.crypto);
                let pass = p.to_owned();
                let hashed = run_blocking_task(self.blocking.as_ref(), move || {
                    crypto.hash_passphrase(&pass)
                })
                .await?;
                Some(hashed)
            }
            _ => None,
        };

        let share_id = ShareId::from_uuid(self.ids.new_uuid());
        let token = ShareToken::parse(self.ids.new_secure_token())?;

        let share = Share {
            id: share_id,
            token,
            owner_id: cmd.caller.user_id,
            owner_email: cmd.caller.email.clone(),
            target: cmd.target,
            title,
            access_policy: cmd.access_policy,
            passphrase_hash,
            expiration_policy,
            notify_owner_on_download: cmd.notify_owner_on_download,
            send_invite_emails: cmd.send_invite_emails,
            created_at: now,
            total_downloads: 0,
            downloads_by_recipient: BTreeMap::new(),
            last_download_at: None,
            revoked_at: None,
            revoked_reason: None,
            expiry_notified_at: None,
        };

        self.metadata.put_share(&share).await?;

        let mut audit_meta = BTreeMap::new();
        audit_meta.insert(
            "access_policy".into(),
            share.access_policy.policy_type().to_owned(),
        );
        audit_meta.insert(
            "requires_passphrase".into(),
            share.requires_passphrase().to_string(),
        );
        if let Some(max) = share.expiration_policy.max_downloads {
            audit_meta.insert("max_downloads".into(), max.to_string());
        }
        if let Some(exp) = share.expiration_policy.expires_at {
            audit_meta.insert("expires_at".into(), exp.to_rfc3339());
        }

        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::ShareCreated,
                actor: AuditActor {
                    user_id: Some(cmd.caller.user_id),
                    email: Some(cmd.caller.email.clone()),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("share".into()),
                target_id: Some(share.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: audit_meta,
            })
            .await?;

        let invite_recipients: Option<&[distribuk_domain::Email]> = if share.send_invite_emails {
            match &share.access_policy {
                AccessPolicy::SpecificEmails { emails } if !emails.is_empty() => Some(emails),
                AccessPolicy::EmailOtp { allowed_emails, .. } if !allowed_emails.is_empty() => {
                    Some(allowed_emails)
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some(emails) = invite_recipients {
            let url = self.share_url(&share.token);
            let display_title = share.title.as_deref().unwrap_or(&default_title);
            let owner_locale = self.resolve_user_locale(cmd.caller.user_id).await;
            let mut seen = std::collections::HashSet::new();
            for recipient in emails {
                if !seen.insert(recipient.clone()) {
                    continue;
                }
                let recipient_locale = self
                    .metadata
                    .get_user_by_email(recipient)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|u| u.preferred_locale)
                    .unwrap_or(owner_locale);
                let message = build_share_invite_email(
                    recipient_locale,
                    recipient.clone(),
                    &cmd.caller.display_name,
                    &cmd.caller.email,
                    display_title,
                    &url,
                    &share.expiration_policy,
                    share.requires_passphrase(),
                );
                let _ = self.email.send(message).await;
            }
        }

        Ok(share)
    }

    async fn list_shares(&self, caller: &AuthenticatedPrincipal) -> AppResult<Vec<Share>> {
        let mut shares = self.metadata.list_shares_by_owner(caller.user_id).await?;
        shares.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        Ok(shares)
    }

    async fn get_share(
        &self,
        caller: &AuthenticatedPrincipal,
        share_id: ShareId,
    ) -> AppResult<Share> {
        let share = self
            .metadata
            .get_share_by_id(share_id)
            .await?
            .ok_or_else(|| ApplicationError::NotFound(format!("share {share_id}")))?;
        if share.owner_id != caller.user_id {
            return Err(ApplicationError::Forbidden(
                "you do not own this share".into(),
            ));
        }
        Ok(share)
    }

    async fn revoke_share(
        &self,
        caller: &AuthenticatedPrincipal,
        share_id: ShareId,
        reason: Option<String>,
        client_ip: Option<&str>,
    ) -> AppResult<Share> {
        let now = self.clock.now();
        let owner_id = caller.user_id;
        let sanitized_reason = reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());
        let reason_for_audit = sanitized_reason.clone();

        let updated = self
            .metadata
            .update_share_atomic(
                share_id,
                Box::new(move |share| {
                    if share.owner_id != owner_id {
                        return Err(ApplicationError::Forbidden(
                            "you do not own this share".into(),
                        ));
                    }
                    if share.revoked_at.is_none() {
                        share.revoked_at = Some(now);
                        share.revoked_reason = sanitized_reason;
                    }
                    Ok(())
                }),
            )
            .await?;

        let mut meta = BTreeMap::new();
        if let Some(reason) = reason_for_audit {
            meta.insert("reason".into(), reason);
        }
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::ShareRevoked,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("share".into()),
                target_id: Some(share_id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        let _ = self.metadata.delete_otp_artifacts_for_share(share_id).await;

        Ok(updated)
    }

    async fn reap_expired_shares(&self) -> AppResult<u64> {
        let now = self.clock.now();
        let shares = self.metadata.list_all_shares().await?;
        let mut notified_count = 0u64;

        for share in shares {
            if share.expiry_notified_at.is_some() {
                continue;
            }
            let state = share.lifecycle_state(now);
            let reason = match state {
                ShareLifecycleState::ExpiredByTime => "expired_by_time",
                ShareLifecycleState::ExpiredByInactivity => "expired_by_inactivity",
                ShareLifecycleState::Exhausted => "exhausted",
                _ => continue,
            };

            let newly_marked = Arc::new(AtomicBool::new(false));
            let newly_marked_clone = Arc::clone(&newly_marked);
            let _updated = self
                .metadata
                .update_share_atomic(
                    share.id,
                    Box::new(move |s| {
                        if s.expiry_notified_at.is_none() && s.lifecycle_state(now) == state {
                            s.expiry_notified_at = Some(now);
                            newly_marked_clone.store(true, Ordering::SeqCst);
                        }
                        Ok(())
                    }),
                )
                .await?;

            if !newly_marked.load(Ordering::SeqCst) {
                continue;
            }

            let mut meta = BTreeMap::new();
            meta.insert("reason".into(), reason.to_owned());
            self.audit
                .append(AuditEntryDraft {
                    event_type: AuditEventType::ShareExpired,
                    actor: AuditActor::default(),
                    target_type: Some("share".into()),
                    target_id: Some(share.id.to_string()),
                    outcome: AuditOutcome::Success,
                    metadata: meta,
                })
                .await?;

            let title = share
                .title
                .clone()
                .unwrap_or_else(|| format!("Share {}", share.id));
            let owner_locale = self.resolve_user_locale(share.owner_id).await;
            let msg = build_share_expired_email(
                owner_locale,
                share.owner_email.clone(),
                &title,
                reason,
                now,
            );
            let _ = self.email.send(msg).await;
            notified_count += 1;
        }

        Ok(notified_count)
    }

    async fn purge_expired_otp_artifacts(&self) -> AppResult<(u64, u64)> {
        let now = self.clock.now();
        let challenges = self.metadata.purge_expired_otp_challenges(now).await?;
        let grants = self.metadata.purge_expired_otp_grants(now).await?;
        Ok((challenges, grants))
    }
}
