use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use distribuk_domain::{
    AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome, AuthenticatedPrincipal, DomainError,
    Email, QuotaConfig, QuotaOverride, QuotaPolicy, UserQuotaStatus,
};

use crate::error::{AppResult, ApplicationError};
use crate::ports::{AuditLogPort, CryptoPort, MetadataStorePort};
use crate::use_cases::UserQuotaUseCases;

/// Application service managing per-user quota status calculation and admin quota overrides.
pub struct UserQuotaService {
    metadata: Arc<dyn MetadataStorePort>,
    audit: Arc<dyn AuditLogPort>,
    crypto: Arc<dyn CryptoPort>,
    quota_config: QuotaConfig,
}

impl UserQuotaService {
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        audit: Arc<dyn AuditLogPort>,
        crypto: Arc<dyn CryptoPort>,
        quota_config: QuotaConfig,
    ) -> Self {
        Self {
            metadata,
            audit,
            crypto,
            quota_config,
        }
    }

    fn require_admin(caller: &AuthenticatedPrincipal) -> AppResult<()> {
        if !caller.is_admin {
            return Err(ApplicationError::Forbidden(
                "administrator privileges required".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl UserQuotaUseCases for UserQuotaService {
    async fn get_my_quota(&self, caller: &AuthenticatedPrincipal) -> AppResult<UserQuotaStatus> {
        let assets = self.metadata.list_assets_by_owner(caller.user_id).await?;
        let sizes: Vec<u64> = assets
            .iter()
            .filter(|a| !a.is_deleted())
            .map(|a| a.size_bytes)
            .collect();
        let used_bytes = QuotaPolicy::sum_bytes(&sizes)?;
        let custom_override = self.metadata.get_quota_override(&caller.email).await?;

        Ok(QuotaPolicy::compute_status(
            caller.user_id,
            caller.email.clone(),
            used_bytes,
            custom_override,
            &self.quota_config,
        ))
    }

    async fn set_user_quota_override(
        &self,
        admin: &AuthenticatedPrincipal,
        email: Email,
        limit_bytes: u64,
        client_ip: Option<&str>,
    ) -> AppResult<QuotaOverride> {
        Self::require_admin(admin)?;
        if limit_bytes == 0 {
            return Err(
                DomainError::Validation("quota limit_bytes must be greater than zero".into())
                    .into(),
            );
        }

        self.metadata
            .set_quota_override(&email, limit_bytes)
            .await?;

        let mut meta = BTreeMap::new();
        meta.insert("action".into(), "set".into());
        meta.insert("target_email".into(), email.as_str().to_owned());
        meta.insert("limit_bytes".into(), limit_bytes.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::QuotaOverrideUpdated,
                actor: AuditActor {
                    user_id: Some(admin.user_id),
                    email: Some(admin.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("user".into()),
                target_id: Some(email.as_str().to_owned()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(QuotaOverride { email, limit_bytes })
    }

    async fn remove_user_quota_override(
        &self,
        admin: &AuthenticatedPrincipal,
        email: Email,
        client_ip: Option<&str>,
    ) -> AppResult<()> {
        Self::require_admin(admin)?;
        self.metadata.remove_quota_override(&email).await?;

        let mut meta = BTreeMap::new();
        meta.insert("action".into(), "remove".into());
        meta.insert("target_email".into(), email.as_str().to_owned());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::QuotaOverrideUpdated,
                actor: AuditActor {
                    user_id: Some(admin.user_id),
                    email: Some(admin.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("user".into()),
                target_id: Some(email.as_str().to_owned()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(())
    }

    async fn list_quota_overrides(
        &self,
        admin: &AuthenticatedPrincipal,
    ) -> AppResult<Vec<QuotaOverride>> {
        Self::require_admin(admin)?;
        self.metadata.list_quota_overrides().await
    }
}
