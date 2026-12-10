use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Duration;
use distribuk_domain::{
    AuditActor, AuditArchivalSummary, AuditEntryDraft, AuditEventType, AuditOutcome, AuditPage,
    AuditQueryFilter, AuditVerificationDepth, AuditVerificationReport, AuthenticatedPrincipal,
    SignedAuditProofBundle,
};

use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditArchivePort, AuditArchiveRunOptions, AuditLogPort, ClockPort, CryptoPort,
    MetadataStorePort,
};
use crate::use_cases::AuditUseCases;

/// Runtime policy controlling how [`AuditService::archive_expired_local_entries`] seals
/// expired local hot audit entries to S3/Tigris and prunes them locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArchivePolicy {
    pub local_retention_secs: u64,
    pub run_options: AuditArchiveRunOptions,
    pub max_segments_per_sweep: usize,
}

impl AuditArchivePolicy {
    pub fn new(local_retention_secs: u64, run_options: AuditArchiveRunOptions) -> Self {
        Self {
            local_retention_secs,
            run_options,
            max_segments_per_sweep: 16,
        }
    }
}

/// Application service orchestrating scoped audit queries, chain verification,
/// periodic cold archival, and cryptographically signed JSON / RFC 4180 CSV exports.
pub struct AuditService {
    audit: Arc<dyn AuditLogPort>,
    metadata: Arc<dyn MetadataStorePort>,
    crypto: Arc<dyn CryptoPort>,
    archiver: Option<Arc<dyn AuditArchivePort>>,
    clock: Option<Arc<dyn ClockPort>>,
    archive_policy: Option<AuditArchivePolicy>,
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
            archiver: None,
            clock: None,
            archive_policy: None,
        }
    }

    pub fn with_archiver(
        mut self,
        archiver: Arc<dyn AuditArchivePort>,
        clock: Arc<dyn ClockPort>,
        policy: AuditArchivePolicy,
    ) -> Self {
        self.archiver = Some(archiver);
        self.clock = Some(clock);
        self.archive_policy = Some(policy);
        self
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
        self.verify_audit_log_with_depth(caller, AuditVerificationDepth::Fast, client_ip)
            .await
    }

    async fn verify_audit_log_with_depth(
        &self,
        caller: &AuthenticatedPrincipal,
        depth: AuditVerificationDepth,
        client_ip: Option<&str>,
    ) -> AppResult<AuditVerificationReport> {
        if depth == AuditVerificationDepth::Deep && !caller.is_admin {
            return Err(ApplicationError::Forbidden(
                "deep audit verification requires administrator privileges".into(),
            ));
        }

        let initial_report = self.audit.verify_chain_with_depth(depth).await?;

        let mut meta = BTreeMap::new();
        meta.insert("valid".into(), initial_report.valid.to_string());
        meta.insert(
            "mode".into(),
            match depth {
                AuditVerificationDepth::Fast => "fast".into(),
                AuditVerificationDepth::Deep => "deep".into(),
            },
        );
        meta.insert(
            "entries_verified".into(),
            initial_report.entries_verified.to_string(),
        );
        let append_res = self
            .audit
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
            .await;

        if !initial_report.valid {
            // Best-effort audit record on an already-corrupted ledger: never mask the diagnostic
            // verification report behind an append failure (e.g. missing/rolled-back head.audit.enc).
            let _ = append_res;
            return Ok(initial_report);
        }
        append_res?;

        // Re-verify locally (zero redundant S3 downloads!) to incorporate the newly appended
        // `AuditVerified` entry so `last_sequence` and `entries_verified` stay aligned with zero off-by-one.
        let mut post_report = self
            .audit
            .verify_chain_with_depth(AuditVerificationDepth::Fast)
            .await?;

        if depth == AuditVerificationDepth::Deep {
            if post_report.valid
                && post_report.last_archived_sequence == initial_report.last_archived_sequence
                && post_report.archived_segments_count == initial_report.archived_segments_count
            {
                post_report.verification_depth = AuditVerificationDepth::Deep;
                post_report.deep_verified = true;
                post_report.archived_segments_verified = initial_report.archived_segments_verified;
                post_report.archived_entries_verified = initial_report.archived_entries_verified;
                post_report.entries_verified = initial_report
                    .archived_entries_verified
                    .saturating_add(post_report.hot_entries_verified);
                return Ok(post_report);
            }
            // Fallback if archival concurrently rotated checkpoints between the initial deep check
            // and the AuditVerified append: run a fresh deep verification to stay strictly truthful.
            return self
                .audit
                .verify_chain_with_depth(AuditVerificationDepth::Deep)
                .await;
        }

        Ok(post_report)
    }

    async fn archive_expired_local_entries(&self) -> AppResult<AuditArchivalSummary> {
        let (Some(archiver), Some(clock), Some(policy)) =
            (&self.archiver, &self.clock, &self.archive_policy)
        else {
            return Ok(AuditArchivalSummary::default());
        };
        if policy.local_retention_secs == 0 {
            return Ok(AuditArchivalSummary::default());
        }

        let Some(cutoff) = i64::try_from(policy.local_retention_secs)
            .ok()
            .and_then(Duration::try_seconds)
            .and_then(|delta| clock.now().checked_sub_signed(delta))
        else {
            return Err(ApplicationError::Storage(
                "audit local_retention_secs exceeds supported DateTime range".into(),
            ));
        };
        let max_iters = policy.max_segments_per_sweep.max(1);

        let mut summary = AuditArchivalSummary::default();
        for _ in 0..max_iters {
            let outcome = archiver
                .archive_older_than(cutoff, &policy.run_options)
                .await?;
            if let Some(cp) = outcome.checkpoint {
                summary.segments_sealed = summary.segments_sealed.saturating_add(1);
                summary.entries_archived = summary
                    .entries_archived
                    .saturating_add(outcome.entries_archived);
                summary.entries_pruned_locally = summary
                    .entries_pruned_locally
                    .saturating_add(outcome.local_files_pruned);
                summary.bytes_uploaded = summary
                    .bytes_uploaded
                    .saturating_add(outcome.bytes_uploaded);
                summary.last_archived_sequence = Some(cp.to_sequence);
            } else {
                summary.entries_pruned_locally = summary
                    .entries_pruned_locally
                    .saturating_add(outcome.local_files_pruned);
                break;
            }
        }
        Ok(summary)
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
