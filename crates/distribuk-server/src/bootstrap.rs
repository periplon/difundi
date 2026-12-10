use std::collections::HashSet;
use std::error::Error;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use distribuk_application::{
    AppResult, ApplicationError, AssetService, AuditArchivePolicy, AuditArchivePort,
    AuditArchiveRunOptions, AuditArchiveStoragePort, AuditLogPort, AuditService, AuditUseCases,
    AuthService, AuthServiceConfig, AuthUseCases, BlobStoragePort, BlockingExecutorPort,
    BlockingJob, ClockPort, ComplianceService, ComplianceServiceConfig, CryptoPort,
    DownloadService, EmailCaptureReadPort, EmailPort, IdGeneratorPort, MetadataStorePort,
    OAuthProviderPort, ShareService, ShareUseCases, UserQuotaService,
};
use distribuk_auth::{GoogleOAuth2Adapter, GoogleOAuth2Config, RandomIdGenerator, SystemClock};
use distribuk_crypto::PqCryptoAdapter;
use distribuk_domain::Email;
use distribuk_email::{
    FileCaptureEmailAdapter, MailgunEmailAdapter, NoopEmailAdapter, ResendEmailAdapter,
    SendGridEmailAdapter, SmtpConfig, SmtpEmailAdapter, SmtpTlsMode,
};
use distribuk_storage::{
    EncryptedFileAuditLog, EncryptedFileMetadataStore, LocalFsBlobStorage, S3BlobStorage, S3Config,
    ensure_dir,
};
use distribuk_web::{AppState, WebConfig, build_router};

use crate::config::DistribukConfig;

pub type BoxError = Box<dyn Error + Send + Sync>;

/// Tokio blocking-pool implementation of [`BlockingExecutorPort`] so CPU-heavy Argon2id,
/// hybrid PQ encryption/decryption, and ZIP compression never starve async Tokio worker threads.
struct TokioBlockingExecutor;

#[async_trait]
impl BlockingExecutorPort for TokioBlockingExecutor {
    async fn run_blocking(&self, job: BlockingJob) -> AppResult<()> {
        tokio::task::spawn_blocking(job)
            .await
            .map_err(|e| ApplicationError::Internal(format!("blocking pool task failed: {e}")))
    }
}

/// Fully wired Distribuk server composition root produced by [`compose_application`].
pub struct ComposedApp {
    pub router: Router,
    pub auth: Arc<dyn AuthUseCases>,
    pub shares: Arc<dyn ShareUseCases>,
    pub audit: Arc<dyn AuditUseCases>,
    pub config: DistribukConfig,
    pub signing_key_id: String,
    pub blob_backend: String,
    pub email_provider: String,
    pub audit_archive_enabled: bool,
    pub audit_local_retention_secs: Option<u64>,
}

/// Executes the full startup & dependency-injection sequence (ARCHITECTURE.md §10.3).
pub async fn compose_application(config: DistribukConfig) -> Result<ComposedApp, BoxError> {
    let data_dir = &config.storage.data_dir;

    // 0. Fail-fast validate optional S3/Tigris segmented audit archival configuration.
    let resolved_audit_archive = config.storage.resolve_audit_archive()?;
    let read_only_audit_s3 = if resolved_audit_archive.is_none() {
        config.storage.resolve_read_only_audit_archive_s3()?
    } else {
        None
    };
    let audit_archive_enabled = resolved_audit_archive.is_some();
    let audit_local_retention_secs = resolved_audit_archive
        .as_ref()
        .map(|cfg| cfg.local_retention_secs);

    // 1. Ensure data_dir directory tree exists with strict owner-only 0700 permissions on Unix.
    ensure_dir(data_dir, true)?;
    ensure_dir(&data_dir.join("keys"), true)?;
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
        "audit",
        "audit/entries",
    ] {
        ensure_dir(&data_dir.join(sub), true)?;
    }

    // 2. Load or generate Post-Quantum MasterKeyMaterial (0600).
    let key_path = data_dir.join("keys").join("master.key.json");
    let pq_crypto = Arc::new(PqCryptoAdapter::load_or_generate(&key_path)?);
    let signing_key_id = pq_crypto.signing_key_id();
    let crypto: Arc<dyn CryptoPort> = pq_crypto;

    // 3. Instantiate Clock & IdGenerator.
    let clock: Arc<dyn ClockPort> = Arc::new(SystemClock);
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(RandomIdGenerator::new(Arc::clone(&crypto)));

    // 4. Instantiate plain-file PQ-encrypted MetadataStore & AuditLog (with optional S3 cold archival).
    let metadata: Arc<dyn MetadataStorePort> =
        Arc::new(EncryptedFileMetadataStore::new(data_dir, Arc::clone(&crypto))?);
    let mut file_audit_log = EncryptedFileAuditLog::new(
        data_dir,
        Arc::clone(&crypto),
        Arc::clone(&clock),
        Arc::clone(&ids),
    )?;
    let audit_archive_policy = if let Some(ref archive_cfg) = resolved_audit_archive {
        let archive_s3_cfg = S3Config {
            bucket: archive_cfg.bucket.clone(),
            region: archive_cfg.region.clone(),
            endpoint_url: archive_cfg.endpoint_url.clone(),
            prefix: archive_cfg.prefix.clone(),
            force_path_style: archive_cfg.force_path_style,
            access_key_id: archive_cfg.access_key_id.clone(),
            secret_access_key: archive_cfg.secret_access_key.clone(),
            session_token: archive_cfg.session_token.clone(),
        };
        let archive_storage: Arc<dyn AuditArchiveStoragePort> = Arc::new(
            S3BlobStorage::new(archive_s3_cfg, Arc::clone(&clock))?
                .with_tigris_consistent(archive_cfg.tigris_consistent),
        );
        file_audit_log = file_audit_log.with_archive_storage(archive_storage);
        Some(AuditArchivePolicy::new(
            archive_cfg.local_retention_secs,
            AuditArchiveRunOptions {
                max_entries_per_segment: archive_cfg.max_entries_per_segment,
                min_entries_per_segment: archive_cfg.min_entries,
                object_lock_mode: archive_cfg.object_lock_mode,
                object_lock_retention_days: archive_cfg.object_lock_days,
            },
        ))
    } else if let Some(ref ro_s3) = read_only_audit_s3 {
        // Attach read-only S3 access when pruning is paused (local_retention_days == 0) so
        // previously archived segments remain readable for deep verify, export, and GDPR DSAR.
        let archive_s3_cfg = S3Config {
            bucket: ro_s3.bucket.clone(),
            region: ro_s3.region.clone(),
            endpoint_url: ro_s3.endpoint_url.clone(),
            prefix: ro_s3.prefix.clone(),
            force_path_style: ro_s3.force_path_style,
            access_key_id: ro_s3.access_key_id.clone(),
            secret_access_key: ro_s3.secret_access_key.clone(),
            session_token: ro_s3.session_token.clone(),
        };
        let archive_storage: Arc<dyn AuditArchiveStoragePort> = Arc::new(
            S3BlobStorage::new(archive_s3_cfg, Arc::clone(&clock))?
                .with_tigris_consistent(ro_s3.tigris_consistent),
        );
        file_audit_log = file_audit_log.with_archive_storage(archive_storage);
        None
    } else {
        None
    };
    let file_audit_log = Arc::new(file_audit_log);
    let audit_log: Arc<dyn AuditLogPort> = file_audit_log.clone();
    let audit_archiver: Arc<dyn AuditArchivePort> = file_audit_log;

    // 5. Instantiate configured BlobStoragePort (local_fs | s3).
    let blob_backend_cfg = config.storage.blob_backend.trim().to_ascii_lowercase();
    let blobs: Arc<dyn BlobStoragePort> = match blob_backend_cfg.as_str() {
        "local_fs" => Arc::new(LocalFsBlobStorage::new(data_dir)?),
        "s3" => {
            let s3_cfg = S3Config {
                bucket: config.storage.s3.bucket.clone(),
                region: config.storage.s3.region.clone(),
                endpoint_url: non_empty(&config.storage.s3.endpoint_url),
                prefix: non_empty(&config.storage.s3.prefix),
                force_path_style: config.storage.s3.force_path_style,
                access_key_id: config.storage.s3.access_key_id.clone(),
                secret_access_key: config.storage.s3.secret_access_key.clone(),
                session_token: non_empty(&config.storage.s3.session_token),
            };
            Arc::new(S3BlobStorage::new(s3_cfg, Arc::clone(&clock))?)
        }
        other => {
            return Err(format!(
                "unsupported storage.blob_backend '{other}' (expected 'local_fs' or 's3')"
            )
            .into());
        }
    };
    let blob_backend = blobs.backend_name().to_owned();

    // 6. Instantiate configured EmailPort (+ optional EmailCaptureReadPort for file_capture).
    let email_provider_cfg = config.email.provider.trim().to_ascii_lowercase();
    let (email, email_capture): (Arc<dyn EmailPort>, Option<Arc<dyn EmailCaptureReadPort>>) =
        match email_provider_cfg.as_str() {
            "file_capture" => {
                let adapter = Arc::new(FileCaptureEmailAdapter::new(
                    data_dir,
                    config.email.from_address.clone(),
                    Arc::clone(&crypto),
                    Arc::clone(&clock),
                    Arc::clone(&ids),
                )?);
                let email_port: Arc<dyn EmailPort> = adapter.clone();
                let read_port: Arc<dyn EmailCaptureReadPort> = adapter;
                (email_port, Some(read_port))
            }
            "noop" => (Arc::new(NoopEmailAdapter), None),
            "smtp" => {
                let smtp_cfg = SmtpConfig {
                    from_address: config.email.from_address.clone(),
                    host: config.email.smtp.host.clone(),
                    port: config.email.smtp.port,
                    username: non_empty(&config.email.smtp.username),
                    password: non_empty(&config.email.smtp.password),
                    tls_mode: SmtpTlsMode::parse(&config.email.smtp.tls_mode)?,
                };
                (Arc::new(SmtpEmailAdapter::new(smtp_cfg)?), None)
            }
            "resend" => (
                Arc::new(ResendEmailAdapter::new(
                    config.email.from_address.clone(),
                    config.email.resend.api_key.clone(),
                    config.email.resend.api_base.clone(),
                )?),
                None,
            ),
            "sendgrid" => (
                Arc::new(SendGridEmailAdapter::new(
                    config.email.from_address.clone(),
                    config.email.sendgrid.api_key.clone(),
                    config.email.sendgrid.api_base.clone(),
                )?),
                None,
            ),
            "mailgun" => (
                Arc::new(MailgunEmailAdapter::new(
                    config.email.from_address.clone(),
                    config.email.mailgun.api_key.clone(),
                    config.email.mailgun.domain.clone(),
                    config.email.mailgun.api_base.clone(),
                )?),
                None,
            ),
            other => {
                return Err(format!(
                    "unsupported email.provider '{other}' (expected smtp|resend|sendgrid|mailgun|file_capture|noop)"
                )
                .into());
            }
        };
    let email_provider = email.provider_name().to_owned();

    // 7. Instantiate GoogleOAuth2Adapter.
    let redirect_uri = format!(
        "{}/auth/callback",
        config.server.public_base_url.trim_end_matches('/')
    );
    let oauth: Arc<dyn OAuthProviderPort> = Arc::new(GoogleOAuth2Adapter::new(GoogleOAuth2Config {
        client_id: config.auth.google.client_id.clone(),
        client_secret: config.auth.google.client_secret.clone(),
        redirect_uri,
        auth_url: config.auth.google.auth_url.clone(),
        token_url: config.auth.google.token_url.clone(),
        userinfo_url: config.auth.google.userinfo_url.clone(),
    })?);

    // 8. Apply static [quotas.overrides] from config if not already overridden on disk.
    for (raw_email, &limit_bytes) in &config.quotas.overrides {
        let email_vo = Email::parse(raw_email)
            .map_err(|e| format!("invalid email '{raw_email}' in [quotas.overrides]: {e}"))?;
        if limit_bytes > 0 && metadata.get_quota_override(&email_vo).await?.is_none() {
            metadata.set_quota_override(&email_vo, limit_bytes).await?;
        }
    }

    // 9. Parse admin emails and wire all 6 hexagonal application services.
    let mut admin_emails = HashSet::new();
    for raw in &config.auth.admin_emails {
        let parsed = Email::parse(raw)
            .map_err(|e| format!("invalid email '{raw}' in auth.admin_emails: {e}"))?;
        admin_emails.insert(parsed);
    }

    let quota_config = config.quotas.to_domain_config();
    let blocking: Arc<dyn BlockingExecutorPort> = Arc::new(TokioBlockingExecutor);

    let auth_service: Arc<dyn AuthUseCases> = Arc::new(AuthService::new(
        oauth,
        Arc::clone(&metadata),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&clock),
        Arc::clone(&ids),
        AuthServiceConfig {
            session_ttl_secs: config.auth.session_ttl_secs,
            admin_emails,
        },
    ));

    let asset_service = Arc::new(
        AssetService::new(
            Arc::clone(&metadata),
            Arc::clone(&blobs),
            Arc::clone(&crypto),
            Arc::clone(&audit_log),
            Arc::clone(&clock),
            Arc::clone(&ids),
            quota_config,
        )
        .with_blocking_executor(Arc::clone(&blocking)),
    );

    let share_service: Arc<dyn ShareUseCases> = Arc::new(
        ShareService::new(
            Arc::clone(&metadata),
            Arc::clone(&crypto),
            Arc::clone(&audit_log),
            Arc::clone(&email),
            Arc::clone(&clock),
            Arc::clone(&ids),
            config.server.public_base_url.clone(),
        )
        .with_blocking_executor(Arc::clone(&blocking))
        .with_retention_policy(
            config.compliance.max_retention_days,
            config.compliance.auto_clamp_retention,
        ),
    );

    let download_service = Arc::new(
        DownloadService::new(
            Arc::clone(&metadata),
            Arc::clone(&blobs),
            Arc::clone(&crypto),
            Arc::clone(&audit_log),
            Arc::clone(&email),
            Arc::clone(&clock),
            Arc::clone(&ids),
        )
        .with_blocking_executor(Arc::clone(&blocking))
        .with_otp_share_hourly_limit(config.rate_limits.otp_requests_per_share_hour as usize),
    );

    let mut audit_service_inner = AuditService::new(
        Arc::clone(&audit_log),
        Arc::clone(&metadata),
        Arc::clone(&crypto),
    );
    if let Some(policy) = audit_archive_policy {
        audit_service_inner =
            audit_service_inner.with_archiver(audit_archiver, Arc::clone(&clock), policy);
    }
    let audit_service: Arc<dyn AuditUseCases> = Arc::new(audit_service_inner);

    let quota_service = Arc::new(UserQuotaService::new(
        Arc::clone(&metadata),
        Arc::clone(&audit_log),
        Arc::clone(&crypto),
        quota_config,
    ));

    let default_jurisdiction = config.compliance.parsed_jurisdiction()?;
    let default_locale = config.compliance.parsed_locale()?;
    let compliance_service = Arc::new(
        ComplianceService::new(
            Arc::clone(&metadata),
            Arc::clone(&blobs),
            Arc::clone(&crypto),
            Arc::clone(&audit_log),
            Arc::clone(&email),
            Arc::clone(&clock),
            Arc::clone(&ids),
            ComplianceServiceConfig {
                default_jurisdiction,
                default_locale,
                policy_version: config.compliance.policy_version,
                terms_version: config.compliance.terms_version,
                cookie_policy_version: config.compliance.cookie_policy_version,
                effective_date: config.compliance.effective_date.clone(),
                controller: config.compliance.to_controller_info(),
                session_ttl_secs: config.auth.session_ttl_secs,
                quota_config,
                blob_backend_name: blob_backend.clone(),
                email_provider_name: email_provider.clone(),
            },
        )
        .with_blocking_executor(blocking),
    );

    // 10. Wire inbound HTTP router (`distribuk-web`).
    let web_config = WebConfig {
        public_base_url: config.server.public_base_url.clone(),
        frontend_dir: config.server.frontend_dir.clone(),
        secure_cookies: config.server.effective_secure_cookies(),
        session_ttl_secs: config.auth.session_ttl_secs,
        blob_backend_name: blob_backend.clone(),
        email_provider_name: email_provider.clone(),
        quota_config,
        rate_limits: config.rate_limits.to_web_config(),
        trusted_proxies: config.server.trusted_proxies.clone(),
        enable_dev_email_api: config.server.enable_dev_email_api,
        default_jurisdiction,
        default_locale,
        fly_region: config.server.fly_region.clone(),
    };

    let state = AppState::new(
        Arc::clone(&auth_service),
        asset_service,
        Arc::clone(&share_service),
        download_service,
        Arc::clone(&audit_service),
        quota_service,
        compliance_service,
        clock,
        email_capture,
        web_config,
    );

    let router = build_router(state);

    Ok(ComposedApp {
        router,
        auth: auth_service,
        shares: share_service,
        audit: audit_service,
        config,
        signing_key_id,
        blob_backend,
        email_provider,
        audit_archive_enabled,
        audit_local_retention_secs,
    })
}

fn non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}
