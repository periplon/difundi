use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use distribuk_domain::{
    AbuseReport, AbuseReportId, AbuseReportStatus, AuditActor, AuditEntryDraft, AuditEventType,
    AuditOutcome, AuditQueryFilter, AuthenticatedPrincipal, CanonicalPersonalDataExportPayload,
    ComplianceJurisdiction, ConsentId, ConsentPreferences, ConsentRecord, CookieCatalogEntry,
    DataControllerInfo, DomainError, Email, ExportedProfile, ExportedQuota, ExportedShare,
    LegalDocumentKind, Locale, PersonalDataExportArchive, QuotaConfig, QuotaPolicy, User,
    effective_processing,
};

use crate::audit_helpers::{PQ_SIGNATURE_ALGORITHM, compute_dsar_export_hash};
use crate::email_templates::{
    build_abuse_report_receipt_email, build_account_erased_email,
    build_personal_data_exported_email,
};
use crate::error::{AppResult, ApplicationError};
use crate::legal_texts::build_localized_legal_content;
use crate::ports::{
    AuditLogPort, BlobStoragePort, BlockingExecutorPort, ClockPort, CryptoPort, EmailPort,
    IdGeneratorPort, InlineBlockingExecutor, MetadataStorePort, run_blocking_task,
};
use crate::use_cases::{
    AbuseReportReceiptView, ComplianceConfigView, ComplianceUseCases, ConsentReceiptView,
    ConsentStateView, ErasureReceiptView, ExecuteErasureCommand, LegalDocumentSection,
    LegalDocumentView, RecordConsentCommand, RectifyProfileCommand, RuntimeDisclosures,
    SubmitAbuseReportCommand, WithdrawConsentView,
};

/// Configuration injected into `ComplianceService` from the composition root.
#[derive(Debug, Clone)]
pub struct ComplianceServiceConfig {
    pub default_jurisdiction: ComplianceJurisdiction,
    pub default_locale: Locale,
    pub policy_version: u32,
    pub terms_version: u32,
    pub cookie_policy_version: u32,
    pub effective_date: String,
    pub controller: DataControllerInfo,
    pub session_ttl_secs: u64,
    pub quota_config: QuotaConfig,
    pub blob_backend_name: String,
    pub email_provider_name: String,
}

/// Application service implementing CMP, GPC enforcement, GDPR DSAR (Export, Rectification,
/// Erasure), EU DSA Art. 16 Abuse Reporting, and multi-locale legal notices.
pub struct ComplianceService {
    metadata: Arc<dyn MetadataStorePort>,
    blobs: Arc<dyn BlobStoragePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    email: Arc<dyn EmailPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    blocking: Arc<dyn BlockingExecutorPort>,
    config: ComplianceServiceConfig,
}

impl ComplianceService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        blobs: Arc<dyn BlobStoragePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        email: Arc<dyn EmailPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
        config: ComplianceServiceConfig,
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
            config,
        }
    }

    pub fn with_blocking_executor(mut self, blocking: Arc<dyn BlockingExecutorPort>) -> Self {
        self.blocking = blocking;
        self
    }

    fn cookie_catalog(&self) -> Vec<CookieCatalogEntry> {
        vec![
            CookieCatalogEntry {
                name: "distribuk_session".into(),
                category: "necessary".into(),
                storage: "cookie".into(),
                max_age_secs: Some(self.config.session_ttl_secs),
                http_only: true,
                same_site: "Lax".into(),
                purpose_key: "cookie.purpose.session".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_otp_grant".into(),
                category: "necessary".into(),
                storage: "cookie".into(),
                max_age_secs: Some(distribuk_domain::OTP_GRANT_TTL_SECS as u64),
                http_only: true,
                same_site: "Lax".into(),
                purpose_key: "cookie.purpose.otp_grant".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_consent_id".into(),
                category: "necessary".into(),
                storage: "cookie".into(),
                max_age_secs: Some(31_536_000),
                http_only: true,
                same_site: "Lax".into(),
                purpose_key: "cookie.purpose.consent_id".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_locale".into(),
                category: "necessary".into(),
                storage: "cookie".into(),
                max_age_secs: Some(31_536_000),
                http_only: false,
                same_site: "Lax".into(),
                purpose_key: "cookie.purpose.locale".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_jurisdiction".into(),
                category: "necessary".into(),
                storage: "cookie".into(),
                max_age_secs: Some(31_536_000),
                http_only: false,
                same_site: "Lax".into(),
                purpose_key: "cookie.purpose.jurisdiction".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_a11y_prefs".into(),
                category: "necessary".into(),
                storage: "local_storage".into(),
                max_age_secs: None,
                http_only: false,
                same_site: "Strict".into(),
                purpose_key: "cookie.purpose.a11y".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_ui_prefs".into(),
                category: "preferences".into(),
                storage: "local_storage".into(),
                max_age_secs: None,
                http_only: false,
                same_site: "Strict".into(),
                purpose_key: "cookie.purpose.ui_prefs".into(),
            },
            CookieCatalogEntry {
                name: "distribuk_diag_opt_in".into(),
                category: "diagnostics".into(),
                storage: "memory".into(),
                max_age_secs: None,
                http_only: false,
                same_site: "Strict".into(),
                purpose_key: "cookie.purpose.diagnostics".into(),
            },
        ]
    }

    fn runtime_disclosures(&self) -> RuntimeDisclosures {
        RuntimeDisclosures {
            blob_storage_backend: self.config.blob_backend_name.clone(),
            email_provider: self.config.email_provider_name.clone(),
            identity_provider: "Google OAuth2 / OIDC (PKCE S256)".into(),
            encryption_at_rest: "ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1)".into(),
            audit_signatures: "FIPS 204 ML-DSA-65 + SHA-256 hash chain".into(),
            database_engine: "None (encrypted plain files only)".into(),
            third_party_trackers: "None".into(),
        }
    }

    async fn resolve_existing_consent(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        consent_id: Option<ConsentId>,
    ) -> AppResult<Option<ConsentRecord>> {
        if let Some(cid) = consent_id
            && let Some(rec) = self.metadata.get_consent(cid).await?
        {
            let owner_matches = rec.subject_user_id.is_none()
                || caller.is_some_and(|c| rec.subject_user_id == Some(c.user_id));
            if owner_matches {
                return Ok(Some(rec));
            }
        }
        if let Some(principal) = caller {
            let mut list = self.metadata.list_consents_by_user(principal.user_id).await?;
            list.sort_by_key(|r| std::cmp::Reverse(r.recorded_at));
            return Ok(list.into_iter().next());
        }
        Ok(None)
    }

    fn build_legal_title_and_sections(
        &self,
        doc: LegalDocumentKind,
        locale: Locale,
        jurisdiction: ComplianceJurisdiction,
    ) -> (String, Vec<LegalDocumentSection>) {
        build_localized_legal_content(
            doc,
            locale,
            jurisdiction,
            &self.config.controller,
            &self.config.blob_backend_name,
            &self.config.email_provider_name,
        )
    }
}

#[async_trait]
impl ComplianceUseCases for ComplianceService {
    async fn get_compliance_config(
        &self,
        jurisdiction: ComplianceJurisdiction,
        locale: Locale,
        gpc_detected: bool,
    ) -> AppResult<ComplianceConfigView> {
        Ok(ComplianceConfigView {
            jurisdiction,
            resolved_locale: locale,
            resolved_dir: locale.dir(),
            supported_locales: Locale::all_metadata(),
            gpc_detected,
            gpc_honored: gpc_detected,
            policy_version: self.config.policy_version,
            terms_version: self.config.terms_version,
            cookie_policy_version: self.config.cookie_policy_version,
            controller: self.config.controller.clone(),
            jurisdiction_rules: jurisdiction.jurisdiction_rules(),
            cookie_catalog: self.cookie_catalog(),
        })
    }

    async fn get_consent_state(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        consent_id: Option<ConsentId>,
        jurisdiction: ComplianceJurisdiction,
        gpc_detected: bool,
    ) -> AppResult<ConsentStateView> {
        let existing = self.resolve_existing_consent(caller, consent_id).await?;
        let eff = effective_processing(
            jurisdiction,
            self.config.cookie_policy_version,
            gpc_detected,
            existing.as_ref(),
        );
        // When the browser asserts Sec-GPC: 1 directly, honor opt-out immediately without a nag banner.
        let requires_consent_prompt = eff.requires_consent_prompt && !gpc_detected;

        Ok(ConsentStateView {
            consent_id: existing.as_ref().map(|r| r.id),
            has_record: existing.is_some(),
            requires_consent_prompt,
            jurisdiction: existing.as_ref().map(|r| r.jurisdiction).unwrap_or(jurisdiction),
            policy_version: existing.as_ref().map(|r| r.policy_version),
            current_policy_version: self.config.cookie_policy_version,
            preferences: eff.to_preferences(),
            gpc_detected,
            gpc_honored: eff.gpc_honored,
            withdrawn: existing.as_ref().is_some_and(|r| r.withdrawn),
            recorded_at: existing.as_ref().map(|r| r.recorded_at),
            withdrawn_at: existing.as_ref().and_then(|r| r.withdrawn_at),
        })
    }

    async fn record_consent(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        cmd: RecordConsentCommand,
        gpc_detected: bool,
    ) -> AppResult<ConsentReceiptView> {
        let effective_gpc = gpc_detected || cmd.gpc_signal;
        let effective_prefs =
            ConsentPreferences::evaluated(cmd.preferences, cmd.diagnostics, effective_gpc);
        let consent_id = ConsentId::from_uuid(self.ids.new_uuid());
        let now = self.clock.now();
        let subject_token_hash = self.crypto.sha256_hex(consent_id.to_string().as_bytes());

        let record = ConsentRecord {
            id: consent_id,
            subject_user_id: caller.map(|c| c.user_id),
            subject_token_hash,
            jurisdiction: cmd.jurisdiction,
            policy_version: self.config.cookie_policy_version,
            necessary: effective_prefs.necessary,
            preferences: effective_prefs.preferences,
            diagnostics: effective_prefs.diagnostics,
            gpc_signal: effective_gpc,
            withdrawn: false,
            recorded_at: now,
            withdrawn_at: None,
        };

        self.metadata.save_consent(&record).await?;

        let mut meta = BTreeMap::new();
        meta.insert("jurisdiction".into(), record.jurisdiction.as_str().to_owned());
        meta.insert("policy_version".into(), record.policy_version.to_string());
        meta.insert("preferences".into(), record.preferences.to_string());
        meta.insert("diagnostics".into(), record.diagnostics.to_string());
        meta.insert("gpc_signal".into(), record.gpc_signal.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::ConsentRecorded,
                actor: AuditActor {
                    user_id: caller.map(|c| c.user_id),
                    email: caller.map(|c| c.email.clone()),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("consent".into()),
                target_id: Some(consent_id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(ConsentReceiptView {
            consent_id,
            jurisdiction: record.jurisdiction,
            policy_version: record.policy_version,
            preferences: effective_prefs,
            gpc_detected,
            gpc_honored: effective_gpc,
            withdrawn: false,
            recorded_at: now,
        })
    }

    async fn withdraw_consent(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        consent_id: Option<ConsentId>,
        jurisdiction: ComplianceJurisdiction,
        gpc_detected: bool,
        client_ip: Option<&str>,
    ) -> AppResult<WithdrawConsentView> {
        let now = self.clock.now();
        let mut record = match self.resolve_existing_consent(caller, consent_id).await? {
            Some(existing) => existing,
            None => {
                let new_id = ConsentId::from_uuid(self.ids.new_uuid());
                ConsentRecord {
                    id: new_id,
                    subject_user_id: caller.map(|c| c.user_id),
                    subject_token_hash: self.crypto.sha256_hex(new_id.to_string().as_bytes()),
                    jurisdiction,
                    policy_version: self.config.cookie_policy_version,
                    necessary: true,
                    preferences: false,
                    diagnostics: false,
                    gpc_signal: gpc_detected,
                    withdrawn: false,
                    recorded_at: now,
                    withdrawn_at: None,
                }
            }
        };

        if gpc_detected {
            record.gpc_signal = true;
        }
        record.withdraw(now);
        self.metadata.save_consent(&record).await?;

        let mut meta = BTreeMap::new();
        meta.insert("jurisdiction".into(), record.jurisdiction.as_str().to_owned());
        meta.insert("policy_version".into(), record.policy_version.to_string());
        meta.insert("gpc_signal".into(), record.gpc_signal.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::ConsentWithdrawn,
                actor: AuditActor {
                    user_id: caller.map(|c| c.user_id),
                    email: caller.map(|c| c.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("consent".into()),
                target_id: Some(record.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(WithdrawConsentView {
            consent_id: record.id,
            withdrawn: true,
            withdrawn_at: now,
            preferences: ConsentPreferences::default(),
            gpc_honored: record.gpc_signal || gpc_detected,
        })
    }

    async fn export_personal_data(
        &self,
        caller: &AuthenticatedPrincipal,
        locale: Locale,
        client_ip: Option<&str>,
    ) -> AppResult<PersonalDataExportArchive> {
        let user = self
            .metadata
            .get_user_by_id(caller.user_id)
            .await?
            .ok_or_else(|| ApplicationError::NotFound(format!("user {}", caller.user_id)))?;
        let assets = self.metadata.list_assets_by_owner(user.id).await?;
        let groups = self.metadata.list_groups_by_owner(user.id).await?;
        let shares = self.metadata.list_shares_by_owner(user.id).await?;
        let consents = self.metadata.list_consents_by_user(user.id).await?;

        let sizes: Vec<u64> = assets
            .iter()
            .filter(|a| !a.is_deleted())
            .map(|a| a.size_bytes)
            .collect();
        let used_bytes = QuotaPolicy::sum_bytes(&sizes)?;
        let custom_override = self.metadata.get_quota_override(&user.email).await?;
        let quota_status = QuotaPolicy::compute_status(
            user.id,
            user.email.clone(),
            used_bytes,
            custom_override,
            &self.config.quota_config,
        );

        let mut scoped_target_ids = vec![user.id.to_string()];
        for a in &assets {
            scoped_target_ids.push(a.id.to_string());
        }
        for g in &groups {
            scoped_target_ids.push(g.id.to_string());
        }
        for s in &shares {
            scoped_target_ids.push(s.id.to_string());
        }
        for c in &consents {
            scoped_target_ids.push(c.id.to_string());
        }
        let audit_page = self
            .audit
            .query(AuditQueryFilter {
                limit: usize::MAX,
                offset: 0,
                event_type: None,
                target_id: None,
                scope_user_id: Some(user.id),
                scoped_target_ids: Some(scoped_target_ids),
                include_archived: true,
            })
            .await?;

        let exported_shares: Vec<ExportedShare> = shares
            .into_iter()
            .map(|s| ExportedShare {
                id: s.id,
                target: s.target,
                title: s.title,
                access_policy: s.access_policy,
                has_passphrase: s.passphrase_hash.is_some(),
                expiration_policy: s.expiration_policy,
                created_at: s.created_at,
                total_downloads: s.total_downloads,
                last_download_at: s.last_download_at,
                revoked_at: s.revoked_at,
                revoked_reason: s.revoked_reason,
            })
            .collect();

        let exported_at = self.clock.now();
        let effective_locale = user.preferred_locale.unwrap_or(locale);
        let profile = ExportedProfile {
            id: user.id,
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            avatar_url: user.avatar_url.clone(),
            is_admin: user.is_admin,
            preferred_locale: effective_locale,
            marketing_opt_in: user.marketing_opt_in,
            terms_accepted_version: user.terms_accepted_version,
            terms_accepted_at: user.terms_accepted_at,
            privacy_accepted_version: user.privacy_accepted_version,
            created_at: user.created_at,
            last_login_at: user.last_login_at,
        };
        let quota = ExportedQuota {
            used_bytes: quota_status.used_bytes,
            limit_bytes: quota_status.limit_bytes,
            remaining_bytes: quota_status.remaining_bytes,
            is_custom_override: quota_status.is_custom_override,
        };

        let canonical = CanonicalPersonalDataExportPayload {
            schema_version: 1,
            exported_at,
            controller: self.config.controller.clone(),
            profile: profile.clone(),
            quota: quota.clone(),
            assets: assets.clone(),
            groups: groups.clone(),
            shares: exported_shares.clone(),
            consents: consents.clone(),
            audit_entries: audit_page.entries.clone(),
        };

        let crypto = Arc::clone(&self.crypto);
        let (payload_sha256, sig) = run_blocking_task(self.blocking.as_ref(), move || {
            let (raw_hash, sha) = compute_dsar_export_hash(crypto.as_ref(), &canonical)?;
            let sig = crypto.sign_pq(&raw_hash)?;
            Ok((sha, sig))
        })
        .await?;

        let archive = PersonalDataExportArchive {
            schema_version: 1,
            exported_at,
            controller: self.config.controller.clone(),
            profile,
            quota,
            assets,
            groups,
            shares: exported_shares,
            consents,
            audit_entries: audit_page.entries,
            payload_sha256: payload_sha256.clone(),
            signature_alg: PQ_SIGNATURE_ALGORITHM.to_owned(),
            signer_key_id: sig.signer_key_id,
            ml_dsa_65_public_key_b64: self.crypto.signing_public_key_b64(),
            export_signature_b64: sig.signature_b64,
        };

        let ip_hash = client_ip.map(|ip| self.crypto.hash_ip(ip));
        let mut meta = BTreeMap::new();
        meta.insert("format".into(), "signed_json".into());
        meta.insert("export_sha256".into(), payload_sha256.as_str().to_owned());
        meta.insert("locale".into(), effective_locale.as_str().to_owned());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::PersonalDataExported,
                actor: AuditActor {
                    user_id: Some(user.id),
                    email: Some(user.email.clone()),
                    ip_hash: ip_hash.clone(),
                },
                target_type: Some("user".into()),
                target_id: Some(user.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        let ip_fp = ip_hash
            .as_ref()
            .map(|h| h.as_str())
            .unwrap_or("unavailable");
        let notice = build_personal_data_exported_email(
            effective_locale,
            user.email,
            &user.display_name,
            exported_at,
            ip_fp,
            payload_sha256.as_str(),
        );
        let _ = self.email.send(notice).await;

        Ok(archive)
    }

    async fn rectify_profile(
        &self,
        caller: &AuthenticatedPrincipal,
        cmd: RectifyProfileCommand,
    ) -> AppResult<User> {
        if cmd.display_name.is_none()
            && cmd.preferred_locale.is_none()
            && cmd.marketing_opt_in.is_none()
            && cmd.terms_accepted_version.is_none()
        {
            return Err(DomainError::Validation(
                "at least one profile field must be provided for rectification".into(),
            )
            .into());
        }

        if cmd.marketing_opt_in == Some(true) {
            return Err(DomainError::Validation(
                "Distribuk does not send marketing communications; marketing_opt_in must be false"
                    .into(),
            )
            .into());
        }

        let mut user = self
            .metadata
            .get_user_by_id(caller.user_id)
            .await?
            .ok_or_else(|| ApplicationError::NotFound(format!("user {}", caller.user_id)))?;

        let now = self.clock.now();
        let mut updated_fields: Vec<&'static str> = Vec::new();
        let mut accepted_terms: Option<u32> = None;

        if let Some(ref raw_name) = cmd.display_name {
            user.display_name = User::validate_display_name(raw_name)?;
            updated_fields.push("display_name");
        }
        if let Some(locale) = cmd.preferred_locale {
            user.preferred_locale = Some(locale);
            updated_fields.push("preferred_locale");
        }
        if let Some(false) = cmd.marketing_opt_in {
            user.marketing_opt_in = false;
            updated_fields.push("marketing_opt_in");
        }
        if let Some(ver) = cmd.terms_accepted_version {
            if ver == 0 || ver > self.config.terms_version {
                return Err(DomainError::Validation(format!(
                    "terms_accepted_version must be between 1 and {}",
                    self.config.terms_version
                ))
                .into());
            }
            user.terms_accepted_version = Some(ver);
            user.terms_accepted_at = Some(now);
            user.privacy_accepted_version = Some(self.config.policy_version);
            accepted_terms = Some(ver);
            updated_fields.push("terms_accepted_version");
        }

        self.metadata.upsert_user(&user).await?;

        let actor = AuditActor {
            user_id: Some(user.id),
            email: Some(user.email.clone()),
            ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
        };

        let mut rect_meta = BTreeMap::new();
        rect_meta.insert("fields_updated".into(), updated_fields.join(","));
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::ProfileRectified,
                actor: actor.clone(),
                target_type: Some("user".into()),
                target_id: Some(user.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: rect_meta,
            })
            .await?;

        if let Some(terms_ver) = accepted_terms {
            let mut terms_meta = BTreeMap::new();
            terms_meta.insert("terms_version".into(), terms_ver.to_string());
            terms_meta.insert("policy_version".into(), self.config.policy_version.to_string());
            terms_meta.insert("jurisdiction".into(), cmd.jurisdiction.as_str().to_owned());
            self.audit
                .append(AuditEntryDraft {
                    event_type: AuditEventType::TermsAccepted,
                    actor,
                    target_type: Some("user".into()),
                    target_id: Some(user.id.to_string()),
                    outcome: AuditOutcome::Success,
                    metadata: terms_meta,
                })
                .await?;
        }

        Ok(user)
    }

    async fn execute_erasure(
        &self,
        caller: &AuthenticatedPrincipal,
        cmd: ExecuteErasureCommand,
        locale: Locale,
    ) -> AppResult<ErasureReceiptView> {
        let confirm = cmd.confirm_email.trim().to_ascii_lowercase();
        if confirm != caller.email.as_str() {
            return Err(DomainError::Validation(
                "EMAIL_CONFIRMATION_MISMATCH: confirm_email must match your account email".into(),
            )
            .into());
        }
        let reason_provided = match cmd.reason.as_deref().map(str::trim) {
            Some(r) if !r.is_empty() => {
                if r.chars().count() > 500 || r.chars().any(char::is_control) {
                    return Err(DomainError::Validation(
                        "erasure reason must be <= 500 chars with no control characters".into(),
                    )
                    .into());
                }
                true
            }
            _ => false,
        };

        let user = self
            .metadata
            .get_user_by_id(caller.user_id)
            .await?
            .ok_or_else(|| ApplicationError::NotFound(format!("user {}", caller.user_id)))?;
        let user_locale = user.preferred_locale.unwrap_or(locale);
        let erased_at = self.clock.now();

        let (erased_assets, erased_groups, erased_shares, erased_sessions) = {
            let _quota_lock = self.metadata.acquire_user_quota_lock(user.id).await?;

            // 1. Delete all owned shares first (immediately invalidates all share links so no
            //    concurrent OTP challenge/grant can be minted), then shred all OTP artifacts.
            let shares = self.metadata.list_shares_by_owner(user.id).await?;
            let erased_shares = shares.len() as u64;
            for share in shares {
                self.metadata.delete_share(share.id).await?;
                self.metadata.delete_otp_artifacts_for_share(share.id).await?;
            }

            // 2. Delete all owned asset groups
            let groups = self.metadata.list_groups_by_owner(user.id).await?;
            let erased_groups = groups.len() as u64;
            for group in groups {
                self.metadata.delete_group(group.id).await?;
            }

            // 3. Delete all owned blobs (LocalFS or S3) + asset metadata
            let assets = self.metadata.list_assets_by_owner(user.id).await?;
            let erased_assets = assets.len() as u64;
            for asset in assets {
                self.blobs.delete_blob(&asset.blob_key).await?;
                self.metadata.delete_asset(asset.id).await?;
            }

            // 4. Remove custom quota override
            self.metadata.remove_quota_override(&user.email).await?;

            // 5. Terminate all user sessions
            let erased_sessions = self.metadata.delete_sessions_for_user(user.id).await?;

            // 6. Anonymize user's consent records (preserves GDPR Art. 7(1) proof without PII link)
            let _ = self.metadata.anonymize_consents_for_user(user.id).await?;

            // 7. Delete user PII file
            self.metadata.delete_user(user.id).await?;

            (erased_assets, erased_groups, erased_shares, erased_sessions)
        };

        // 8. Append cryptographically linked PersonalDataErased entry with ZERO raw email/name PII!
        let mut meta = BTreeMap::new();
        meta.insert("erased_assets".into(), erased_assets.to_string());
        meta.insert("erased_groups".into(), erased_groups.to_string());
        meta.insert("erased_shares".into(), erased_shares.to_string());
        meta.insert("erased_sessions".into(), erased_sessions.to_string());
        meta.insert("reason_provided".into(), reason_provided.to_string());

        let audit_entry = self
            .audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::PersonalDataErased,
                actor: AuditActor {
                    user_id: Some(user.id),
                    email: None,
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("user".into()),
                target_id: Some(user.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        // 9. Send final localized erasure confirmation email (best-effort)
        let notice = build_account_erased_email(
            user_locale,
            user.email,
            &user.display_name,
            erased_at,
            erased_assets,
            erased_groups,
            erased_shares,
        );
        let confirmation_email_sent = self.email.send(notice).await.is_ok();

        Ok(ErasureReceiptView {
            erased: true,
            user_id: user.id,
            erased_at,
            erased_assets,
            erased_groups,
            erased_shares,
            erased_sessions,
            audit_sequence: audit_entry.sequence,
            confirmation_email_sent,
        })
    }

    async fn submit_abuse_report(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        cmd: SubmitAbuseReportCommand,
        locale: Locale,
    ) -> AppResult<AbuseReportReceiptView> {
        let target = AbuseReport::validate_target(&cmd.target_url_or_token)?;
        let description = AbuseReport::validate_description(&cmd.description)?;
        let reporter_email = match cmd.reporter_email.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(Email::parse(raw)?),
            _ => None,
        };

        let report_id = AbuseReportId::from_uuid(self.ids.new_uuid());
        let received_at = self.clock.now();
        let ip_hash = self
            .crypto
            .hash_ip(cmd.client_ip.as_deref().unwrap_or("unknown"));

        let report = AbuseReport {
            id: report_id,
            target_url_or_token: target,
            category: cmd.category,
            description,
            reporter_email: reporter_email.clone(),
            reporter_user_id: caller.map(|c| c.user_id),
            reporter_ip_hash: ip_hash.clone(),
            status: AbuseReportStatus::Received,
            locale,
            received_at,
        };

        self.metadata.save_abuse_report(&report).await?;

        let mut meta = BTreeMap::new();
        meta.insert("category".into(), report.category.as_str().to_owned());
        meta.insert(
            "has_reporter_email".into(),
            reporter_email.is_some().to_string(),
        );
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AbuseReportSubmitted,
                actor: AuditActor {
                    user_id: caller.map(|c| c.user_id),
                    email: caller.map(|c| c.email.clone()),
                    ip_hash: Some(ip_hash),
                },
                target_type: Some("abuse_report".into()),
                target_id: Some(report_id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        if let Some(email) = reporter_email {
            let receipt = build_abuse_report_receipt_email(
                locale,
                email,
                report_id,
                report.category,
                received_at,
            );
            let _ = self.email.send(receipt).await;
        }

        Ok(AbuseReportReceiptView {
            report_id,
            received_at,
            status: AbuseReportStatus::Received,
        })
    }

    async fn get_legal_document(
        &self,
        doc: LegalDocumentKind,
        locale: Locale,
        jurisdiction: ComplianceJurisdiction,
    ) -> AppResult<LegalDocumentView> {
        let version = match doc {
            LegalDocumentKind::Terms => self.config.terms_version,
            LegalDocumentKind::Cookies => self.config.cookie_policy_version,
            _ => self.config.policy_version,
        };
        let (title, sections) = self.build_legal_title_and_sections(doc, locale, jurisdiction);

        Ok(LegalDocumentView {
            doc,
            locale,
            dir: locale.dir(),
            version,
            effective_date: self.config.effective_date.clone(),
            jurisdiction,
            title,
            controller: self.config.controller.clone(),
            runtime_disclosures: self.runtime_disclosures(),
            sections,
        })
    }
}
