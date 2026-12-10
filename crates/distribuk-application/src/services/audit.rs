use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use distribuk_domain::{
    AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome, AuditPage, AuditQueryFilter,
    AuditVerificationReport, AuthenticatedPrincipal, SignedAuditProofBundle,
};

use crate::error::AppResult;
use crate::ports::{AuditLogPort, CryptoPort, MetadataStorePort};
use crate::use_cases::AuditUseCases;

/// Application service orchestrating scoped audit queries, chain verification,
/// and cryptographically signed JSON / RFC 4180 CSV exports.
pub struct AuditService {
    audit: Arc<dyn AuditLogPort>,
    metadata: Arc<dyn MetadataStorePort>,
    crypto: Arc<dyn CryptoPort>,
}

impl AuditService {
    pub fn new(
        audit: Arc<dyn AuditLogPort>,
        metadata: Arc<dyn MetadataStorePort>,
        crypto: Arc<dyn CryptoPort>,
    ) -> Self {
        Self {
            audit,
            metadata,
            crypto,
        }
    }

    async fn apply_caller_scope(
        &self,
        caller: &AuthenticatedPrincipal,
        mut filter: AuditQueryFilter,
    ) -> AppResult<AuditQueryFilter> {
        if caller.is_admin {
            filter.scope_user_id = None;
            filter.scoped_target_ids = None;
            return Ok(filter);
        }

        let mut target_ids = Vec::new();
        target_ids.push(caller.user_id.to_string());
        for asset in self.metadata.list_assets_by_owner(caller.user_id).await? {
            target_ids.push(asset.id.to_string());
        }
        for group in self.metadata.list_groups_by_owner(caller.user_id).await? {
            target_ids.push(group.id.to_string());
        }
        for share in self.metadata.list_shares_by_owner(caller.user_id).await? {
            target_ids.push(share.id.to_string());
        }

        filter.scope_user_id = Some(caller.user_id);
        filter.scoped_target_ids = Some(target_ids);
        Ok(filter)
    }
}

#[async_trait]
impl AuditUseCases for AuditService {
    async fn list_audit_entries(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
    ) -> AppResult<AuditPage> {
        let scoped = self.apply_caller_scope(caller, filter).await?;
        self.audit.query(scoped).await
    }

    async fn verify_audit_log(
        &self,
        caller: &AuthenticatedPrincipal,
        client_ip: Option<&str>,
    ) -> AppResult<AuditVerificationReport> {
        let initial_report = self.audit.verify_chain().await?;

        let mut meta = BTreeMap::new();
        meta.insert("valid".into(), initial_report.valid.to_string());
        meta.insert(
            "entries_verified".into(),
            initial_report.entries_verified.to_string(),
        );
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AuditVerified,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("audit".into()),
                target_id: None,
                outcome: if initial_report.valid {
                    AuditOutcome::Success
                } else {
                    AuditOutcome::Failed
                },
                metadata: meta,
            })
            .await?;

        if initial_report.valid {
            // Re-verify the chain including the newly appended AuditVerified entry so
            // `entries_verified` and `last_sequence` match the visible ledger with zero off-by-one.
            self.audit.verify_chain().await
        } else {
            Ok(initial_report)
        }
    }

    async fn export_audit_json(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
        client_ip: Option<&str>,
    ) -> AppResult<SignedAuditProofBundle> {
        let scoped = self.apply_caller_scope(caller, filter).await?;
        let bundle = self.audit.export_proof_bundle(scoped).await?;

        let mut meta = BTreeMap::new();
        meta.insert("format".into(), "json".into());
        meta.insert("total_entries".into(), bundle.total_entries.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AuditExported,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("audit".into()),
                target_id: None,
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(bundle)
    }

    async fn export_audit_csv(
        &self,
        caller: &AuthenticatedPrincipal,
        filter: AuditQueryFilter,
        client_ip: Option<&str>,
    ) -> AppResult<String> {
        let scoped = self.apply_caller_scope(caller, filter).await?;
        let csv = self.audit.export_csv(scoped).await?;

        let mut meta = BTreeMap::new();
        meta.insert("format".into(), "csv".into());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AuditExported,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("audit".into()),
                target_id: None,
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(csv)
    }
}
