use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use distribuk_application::ObjectLockMode;
use distribuk_auth::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_TOKEN_URL, DEFAULT_GOOGLE_USERINFO_URL,
};
use distribuk_domain::{
    ComplianceJurisdiction, DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT, DEFAULT_MAX_GROUP_BYTES,
    DEFAULT_MAX_SINGLE_ASSET_BYTES, DEFAULT_USER_QUOTA_BYTES, DataControllerInfo, Locale,
    QuotaConfig,
};

const DEFAULT_PUBLIC_BASE_URL: &str = "http://localhost:8080";
use distribuk_web::RateLimitConfig;
use serde::Deserialize;

/// Root configuration loaded from defaults -> TOML file -> `DISTRIBUK_*` environment overrides.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DistribukConfig {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub auth: AuthConfig,
    pub quotas: QuotasConfig,
    pub email: EmailConfig,
    pub rate_limits: RateLimitsConfig,
    pub compliance: ComplianceConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub public_base_url: String,
    pub frontend_dir: PathBuf,
    pub secure_cookies: Option<bool>,
    pub reaper_interval_secs: u64,
    pub trusted_proxies: Vec<String>,
    pub enable_dev_email_api: bool,
    pub fly_region: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".into(),
            public_base_url: DEFAULT_PUBLIC_BASE_URL.into(),
            frontend_dir: PathBuf::from("frontend"),
            secure_cookies: None,
            reaper_interval_secs: 60,
            trusted_proxies: Vec::new(),
            enable_dev_email_api: false,
            fly_region: None,
        }
    }
}

impl ServerConfig {
    /// Auto-enables `Secure` cookies when `public_base_url` uses HTTPS unless explicitly set.
    pub fn effective_secure_cookies(&self) -> bool {
        self.secure_cookies.unwrap_or_else(|| {
            self.public_base_url
                .trim()
                .to_ascii_lowercase()
                .starts_with("https://")
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
    pub blob_backend: String,
    pub s3: S3StorageConfig,
    pub audit_archive: AuditArchiveConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            blob_backend: "local_fs".into(),
            s3: S3StorageConfig::default(),
            audit_archive: AuditArchiveConfig::default(),
        }
    }
}

/// Optional hot/cold S3/Tigris segmented audit log archival settings.
///
/// When `local_retention_days == 0` (and `local_retention_secs` is unset or `0`), archival is
/// disabled and all audit entries remain on local disk (100% backward-compatible default).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuditArchiveConfig {
    /// Days to retain hot audit entries locally before sealing to S3/Tigris & pruning.
    /// `0` = disabled (keep all audit entries locally).
    pub local_retention_days: u32,
    /// Optional retention override in seconds (primarily for staging/E2E tests with real clocks).
    pub local_retention_secs: Option<u64>,
    /// Minimum expired hot entries required before sealing a new cold segment (default `1`).
    pub min_entries: usize,
    /// Maximum entries packed into a single sealed S3 segment (default `4_000`).
    pub max_entries_per_segment: usize,
    /// Optional S3 key prefix prepended before `audit/segments/...`.
    /// When empty, inherits `storage.s3.prefix` (default `"distribuk/"`).
    pub prefix: String,
    /// Send `X-Tigris-Consistent: true` on S3/Tigris audit archival requests.
    /// When `None`, auto-enabled whenever a custom `endpoint_url` (e.g. Tigris) is configured.
    pub s3_consistent: Option<bool>,
    /// Optional S3 Object Lock mode: `"GOVERNANCE"` or `"COMPLIANCE"` (case-insensitive).
    pub object_lock_mode: Option<String>,
    /// Optional S3 Object Lock retention duration in days (`1..=36500`; required when mode is set).
    pub object_lock_days: Option<u32>,
    /// Optional dedicated S3 target overrides for audit segments (e.g. WORM Object Lock bucket).
    /// Unset fields fall back to `[storage.s3]`.
    pub s3: AuditArchiveS3Config,
}

impl Default for AuditArchiveConfig {
    fn default() -> Self {
        Self {
            local_retention_days: 0,
            local_retention_secs: None,
            min_entries: 1,
            max_entries_per_segment: DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT,
            prefix: String::new(),
            s3_consistent: None,
            object_lock_mode: None,
            object_lock_days: None,
            s3: AuditArchiveS3Config::default(),
        }
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
pub struct AuditArchiveS3Config {
    pub bucket: String,
    pub region: String,
    pub endpoint_url: String,
    pub force_path_style: Option<bool>,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
}

impl fmt::Debug for AuditArchiveS3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditArchiveS3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &if self.secret_access_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "session_token",
                &if self.session_token.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .finish()
    }
}

/// Validated S3 connection target for read-only or read/write audit archive access.
#[derive(Clone)]
pub struct ResolvedAuditArchiveS3 {
    pub tigris_consistent: bool,
    pub bucket: String,
    pub region: String,
    pub endpoint_url: Option<String>,
    pub prefix: Option<String>,
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for ResolvedAuditArchiveS3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuditArchiveS3")
            .field("tigris_consistent", &self.tigris_consistent)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Validated, resolved S3/Tigris audit archival configuration produced by
/// [`StorageConfig::resolve_audit_archive`].
#[derive(Clone)]
pub struct ResolvedAuditArchiveConfig {
    pub local_retention_secs: u64,
    pub min_entries: usize,
    pub max_entries_per_segment: usize,
    pub tigris_consistent: bool,
    pub object_lock_mode: Option<ObjectLockMode>,
    pub object_lock_days: Option<u32>,
    pub bucket: String,
    pub region: String,
    pub endpoint_url: Option<String>,
    pub prefix: Option<String>,
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for ResolvedAuditArchiveConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedAuditArchiveConfig")
            .field("local_retention_secs", &self.local_retention_secs)
            .field("min_entries", &self.min_entries)
            .field("max_entries_per_segment", &self.max_entries_per_segment)
            .field("tigris_consistent", &self.tigris_consistent)
            .field("object_lock_mode", &self.object_lock_mode)
            .field("object_lock_days", &self.object_lock_days)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl StorageConfig {
    /// Validates and resolves `[storage.audit_archive]` (with fallback to `[storage.s3]`).
    ///
    /// Returns `Ok(None)` when local audit archival is disabled (`local_retention_days == 0`
    /// and `local_retention_secs` unset or `0`), while still validating explicit Object Lock
    /// settings so configuration typos fail fast on startup.
    pub fn resolve_audit_archive(&self) -> Result<Option<ResolvedAuditArchiveConfig>, String> {
        let cfg = &self.audit_archive;

        // Validate Object Lock pairing & bounds even if retention is disabled so typos fail fast.
        let (object_lock_mode, object_lock_days) = match (&cfg.object_lock_mode, cfg.object_lock_days)
        {
            (None, None) => (None, None),
            (Some(raw_mode), Some(days)) => {
                let mode = ObjectLockMode::parse(raw_mode).ok_or_else(|| {
                    format!(
                        "invalid storage.audit_archive.object_lock_mode '{raw_mode}' (expected GOVERNANCE or COMPLIANCE)"
                    )
                })?;
                if !(1..=36_500).contains(&days) {
                    return Err(format!(
                        "invalid storage.audit_archive.object_lock_days {days} (expected 1..=36500)"
                    ));
                }
                (Some(mode), Some(days))
            }
            (Some(_), None) => {
                return Err(
                    "storage.audit_archive.object_lock_mode (DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE) requires object_lock_days (DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS >= 1)"
                        .into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "storage.audit_archive.object_lock_days (DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS) requires object_lock_mode (DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE = GOVERNANCE|COMPLIANCE)"
                        .into(),
                );
            }
        };

        let retention_secs = match cfg.local_retention_secs {
            Some(0) => None,
            Some(secs) => Some(secs),
            None => (cfg.local_retention_days > 0)
                .then(|| u64::from(cfg.local_retention_days) * 86_400),
        };

        let Some(local_retention_secs) = retention_secs else {
            return Ok(None);
        };

        const MAX_RETENTION_SECS: u64 = 36_500 * 86_400;
        if local_retention_secs > MAX_RETENTION_SECS {
            return Err(format!(
                "invalid audit local retention ({local_retention_secs}s): exceeds maximum supported retention of 36500 days ({MAX_RETENTION_SECS}s)"
            ));
        }

        if cfg.min_entries == 0 {
            return Err(
                "storage.audit_archive.min_entries (DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES) must be >= 1"
                    .into(),
            );
        }
        if cfg.max_entries_per_segment == 0 {
            return Err(
                "storage.audit_archive.max_entries_per_segment (DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES) must be >= 1"
                    .into(),
            );
        }
        if cfg.min_entries > cfg.max_entries_per_segment {
            return Err(format!(
                "storage.audit_archive.min_entries ({}) must not exceed max_entries_per_segment ({})",
                cfg.min_entries, cfg.max_entries_per_segment
            ));
        }

        let s3 = self.resolve_audit_archive_s3_inner()?.ok_or_else(|| {
            "audit log S3 archival is enabled (DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS / DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS > 0), \
             but S3 storage is incomplete: configure DISTRIBUK_AUDIT_S3_* or main DISTRIBUK_S3_* / Fly.io Tigris (BUCKET_NAME, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION)"
                .to_owned()
        })?;

        Ok(Some(ResolvedAuditArchiveConfig {
            local_retention_secs,
            min_entries: cfg.min_entries,
            max_entries_per_segment: cfg.max_entries_per_segment,
            tigris_consistent: s3.tigris_consistent,
            object_lock_mode,
            object_lock_days,
            bucket: s3.bucket,
            region: s3.region,
            endpoint_url: s3.endpoint_url,
            prefix: s3.prefix,
            force_path_style: s3.force_path_style,
            access_key_id: s3.access_key_id,
            secret_access_key: s3.secret_access_key,
            session_token: s3.session_token,
        }))
    }

    /// Resolves optional read-only S3 archive access when active archival/pruning is paused
    /// (`local_retention_days == 0`), so previously archived cold segments remain readable for
    /// `GET /api/audit/verify?deep=true`, `GET /api/audit/export`, and GDPR Art. 15 DSAR exports.
    pub fn resolve_read_only_audit_archive_s3(
        &self,
    ) -> Result<Option<ResolvedAuditArchiveS3>, String> {
        self.resolve_audit_archive_s3_inner()
    }

    fn resolve_audit_archive_s3_inner(&self) -> Result<Option<ResolvedAuditArchiveS3>, String> {
        let cfg = &self.audit_archive;

        // Prevent pairing a dedicated audit access key with the main blob secret key (or vice versa).
        let has_dedicated_ak = !cfg.s3.access_key_id.trim().is_empty();
        let has_dedicated_sk = !cfg.s3.secret_access_key.trim().is_empty();
        if has_dedicated_ak != has_dedicated_sk {
            return Err(
                "dedicated audit S3 credentials require BOTH DISTRIBUK_AUDIT_S3_ACCESS_KEY_ID and DISTRIBUK_AUDIT_S3_SECRET_ACCESS_KEY"
                    .into(),
            );
        }

        let dedicated_creds_or_endpoint =
            has_dedicated_ak || !cfg.s3.endpoint_url.trim().is_empty();

        let bucket = pick_non_empty(&cfg.s3.bucket, &self.s3.bucket);
        let region = pick_non_empty(&cfg.s3.region, &self.s3.region);
        // When dedicated audit S3 credentials are configured (e.g. a separate AWS S3 WORM bucket
        // alongside Fly.io Tigris for user blobs), do NOT silently inherit the main Tigris endpoint
        // or path-style setting unless explicitly configured under `[storage.audit_archive.s3]`.
        let endpoint_raw = if has_dedicated_ak {
            cfg.s3.endpoint_url.trim().to_owned()
        } else {
            pick_non_empty(&cfg.s3.endpoint_url, &self.s3.endpoint_url)
        };
        let force_path_style = if has_dedicated_ak {
            cfg.s3.force_path_style.unwrap_or(false)
        } else {
            cfg.s3
                .force_path_style
                .unwrap_or(self.s3.force_path_style)
        };
        let access_key_id = if has_dedicated_ak {
            cfg.s3.access_key_id.trim().to_owned()
        } else {
            self.s3.access_key_id.trim().to_owned()
        };
        let secret_access_key = if has_dedicated_sk {
            cfg.s3.secret_access_key.trim().to_owned()
        } else {
            self.s3.secret_access_key.trim().to_owned()
        };
        let session_token = if !cfg.s3.session_token.trim().is_empty() {
            Some(cfg.s3.session_token.trim().to_owned())
        } else if !dedicated_creds_or_endpoint && !self.s3.session_token.trim().is_empty() {
            Some(self.s3.session_token.trim().to_owned())
        } else {
            None
        };

        if bucket.is_empty()
            || region.is_empty()
            || access_key_id.is_empty()
            || secret_access_key.is_empty()
        {
            return Ok(None);
        }

        let endpoint_url = if endpoint_raw.is_empty() {
            None
        } else {
            if !endpoint_raw.starts_with("http://") && !endpoint_raw.starts_with("https://") {
                return Err(format!(
                    "invalid audit archive S3 endpoint_url '{endpoint_raw}' (must start with http:// or https://)"
                ));
            }
            Some(endpoint_raw)
        };

        let raw_prefix = pick_non_empty(&cfg.prefix, &self.s3.prefix);
        if raw_prefix.contains("..")
            || raw_prefix.contains('\\')
            || raw_prefix.chars().any(|c| c.is_control())
        {
            return Err(format!(
                "invalid storage.audit_archive.prefix '{raw_prefix}' (must not contain '..', '\\\\', or control characters)"
            ));
        }
        let trimmed_prefix = raw_prefix.trim_matches('/');
        let prefix = if trimmed_prefix.is_empty() {
            None
        } else {
            Some(format!("{trimmed_prefix}/"))
        };

        let tigris_consistent = cfg.s3_consistent.unwrap_or(endpoint_url.is_some());

        Ok(Some(ResolvedAuditArchiveS3 {
            tigris_consistent,
            bucket,
            region,
            endpoint_url,
            prefix,
            force_path_style,
            access_key_id,
            secret_access_key,
            session_token,
        }))
    }
}

fn pick_non_empty(primary: &str, fallback: &str) -> String {
    let p = primary.trim();
    if !p.is_empty() {
        p.to_owned()
    } else {
        fallback.trim().to_owned()
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct S3StorageConfig {
    pub bucket: String,
    pub region: String,
    pub endpoint_url: String,
    pub prefix: String,
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
}

impl fmt::Debug for S3StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StorageConfig")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint_url", &self.endpoint_url)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &if self.secret_access_key.is_empty() { "" } else { "[REDACTED]" },
            )
            .field(
                "session_token",
                &if self.session_token.is_empty() { "" } else { "[REDACTED]" },
            )
            .finish()
    }
}

impl Default for S3StorageConfig {
    fn default() -> Self {
        Self {
            bucket: String::new(),
            region: "us-east-1".into(),
            endpoint_url: String::new(),
            prefix: "distribuk/".into(),
            force_path_style: false,
            access_key_id: String::new(),
            secret_access_key: String::new(),
            session_token: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    pub session_ttl_secs: u64,
    pub admin_emails: Vec<String>,
    pub google: GoogleAuthConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_ttl_secs: 86_400,
            admin_emails: Vec::new(),
            google: GoogleAuthConfig::default(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct GoogleAuthConfig {
    pub client_id: String,
    pub client_secret: String,
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
}

impl fmt::Debug for GoogleAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleAuthConfig")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &if self.client_secret.is_empty() { "" } else { "[REDACTED]" },
            )
            .field("auth_url", &self.auth_url)
            .field("token_url", &self.token_url)
            .field("userinfo_url", &self.userinfo_url)
            .finish()
    }
}

impl Default for GoogleAuthConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            client_secret: String::new(),
            auth_url: DEFAULT_GOOGLE_AUTH_URL.into(),
            token_url: DEFAULT_GOOGLE_TOKEN_URL.into(),
            userinfo_url: DEFAULT_GOOGLE_USERINFO_URL.into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct QuotasConfig {
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub default_user_quota_bytes: u64,
    pub overrides: BTreeMap<String, u64>,
}

impl Default for QuotasConfig {
    fn default() -> Self {
        Self {
            max_single_asset_bytes: DEFAULT_MAX_SINGLE_ASSET_BYTES,
            max_group_bytes: DEFAULT_MAX_GROUP_BYTES,
            default_user_quota_bytes: DEFAULT_USER_QUOTA_BYTES,
            overrides: BTreeMap::new(),
        }
    }
}

impl QuotasConfig {
    pub fn to_domain_config(&self) -> QuotaConfig {
        QuotaConfig {
            max_single_asset_bytes: self.max_single_asset_bytes,
            max_group_bytes: self.max_group_bytes,
            default_user_quota_bytes: self.default_user_quota_bytes,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EmailConfig {
    pub provider: String,
    pub from_address: String,
    pub smtp: SmtpEmailConfig,
    pub resend: ResendEmailConfig,
    pub sendgrid: SendGridEmailConfig,
    pub mailgun: MailgunEmailConfig,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            provider: "noop".into(),
            from_address: "Distribuk <noreply@distribuk.local>".into(),
            smtp: SmtpEmailConfig::default(),
            resend: ResendEmailConfig::default(),
            sendgrid: SendGridEmailConfig::default(),
            mailgun: MailgunEmailConfig::default(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct SmtpEmailConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub tls_mode: String,
}

impl fmt::Debug for SmtpEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpEmailConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() { "" } else { "[REDACTED]" },
            )
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

impl Default for SmtpEmailConfig {
    fn default() -> Self {
        Self {
            host: "localhost".into(),
            port: 587,
            username: String::new(),
            password: String::new(),
            tls_mode: "starttls".into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct ResendEmailConfig {
    pub api_key: String,
    pub api_base: String,
}

impl fmt::Debug for ResendEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendEmailConfig")
            .field(
                "api_key",
                &if self.api_key.is_empty() { "" } else { "[REDACTED]" },
            )
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl Default for ResendEmailConfig {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            api_base: "https://api.resend.com".into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct SendGridEmailConfig {
    pub api_key: String,
    pub api_base: String,
}

impl fmt::Debug for SendGridEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendGridEmailConfig")
            .field(
                "api_key",
                &if self.api_key.is_empty() { "" } else { "[REDACTED]" },
            )
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl Default for SendGridEmailConfig {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            api_base: "https://api.sendgrid.com".into(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct MailgunEmailConfig {
    pub api_key: String,
    pub domain: String,
    pub api_base: String,
}

impl fmt::Debug for MailgunEmailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailgunEmailConfig")
            .field(
                "api_key",
                &if self.api_key.is_empty() { "" } else { "[REDACTED]" },
            )
            .field("domain", &self.domain)
            .field("api_base", &self.api_base)
            .finish()
    }
}

impl Default for MailgunEmailConfig {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            domain: String::new(),
            api_base: "https://api.mailgun.net".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitsConfig {
    pub api_per_minute: u32,
    pub auth_per_minute: u32,
    pub download_per_minute: u32,
    pub passphrase_failures_per_15m: u32,
    pub abuse_reports_per_15m: u32,
    pub otp_requests_per_ip_10m: u32,
    pub otp_verify_per_ip_10m: u32,
    pub otp_requests_per_share_hour: u32,
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        let d = RateLimitConfig::default();
        Self {
            api_per_minute: d.api_per_minute,
            auth_per_minute: d.auth_per_minute,
            download_per_minute: d.download_per_minute,
            passphrase_failures_per_15m: d.passphrase_failures_per_15m,
            abuse_reports_per_15m: d.abuse_reports_per_15m,
            otp_requests_per_ip_10m: d.otp_requests_per_ip_10m,
            otp_verify_per_ip_10m: d.otp_verify_per_ip_10m,
            otp_requests_per_share_hour: d.otp_requests_per_share_hour,
        }
    }
}

impl RateLimitsConfig {
    pub fn to_web_config(&self) -> RateLimitConfig {
        RateLimitConfig {
            api_per_minute: self.api_per_minute,
            auth_per_minute: self.auth_per_minute,
            download_per_minute: self.download_per_minute,
            passphrase_failures_per_15m: self.passphrase_failures_per_15m,
            abuse_reports_per_15m: self.abuse_reports_per_15m,
            otp_requests_per_ip_10m: self.otp_requests_per_ip_10m,
            otp_verify_per_ip_10m: self.otp_verify_per_ip_10m,
            otp_requests_per_share_hour: self.otp_requests_per_share_hour,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ComplianceConfig {
    pub default_jurisdiction: String,
    pub default_locale: String,
    pub policy_version: u32,
    pub terms_version: u32,
    pub cookie_policy_version: u32,
    pub effective_date: String,
    pub max_retention_days: u64,
    pub auto_clamp_retention: bool,
    pub controller_name: String,
    pub controller_address: String,
    #[serde(alias = "controller_registration_id")]
    pub imprint_registration_id: String,
    pub dpo_name: String,
    pub dpo_email: String,
    pub supervisory_authority: String,
    pub data_residency_region: String,
}

impl Default for ComplianceConfig {
    fn default() -> Self {
        Self {
            default_jurisdiction: "global_strict".into(),
            default_locale: "en".into(),
            policy_version: 1,
            terms_version: 1,
            cookie_policy_version: 1,
            effective_date: "2026-12-10".into(),
            max_retention_days: 365,
            auto_clamp_retention: false,
            controller_name: "Distribuk".into(),
            controller_address: "European Union (Amsterdam, NL)".into(),
            imprint_registration_id: String::new(),
            dpo_name: "Distribuk Privacy & Data Protection Officer".into(),
            dpo_email: "info@distribuk.com".into(),
            supervisory_authority: "Dutch Data Protection Authority (Autoriteit Persoonsgegevens)"
                .into(),
            data_residency_region: "EU / Amsterdam (Fly.io ams)".into(),
        }
    }
}

impl ComplianceConfig {
    pub fn parsed_jurisdiction(&self) -> Result<ComplianceJurisdiction, String> {
        ComplianceJurisdiction::parse(&self.default_jurisdiction).ok_or_else(|| {
            format!(
                "invalid compliance.default_jurisdiction '{}'",
                self.default_jurisdiction
            )
        })
    }

    pub fn parsed_locale(&self) -> Result<Locale, String> {
        Locale::from_code(&self.default_locale).ok_or_else(|| {
            format!(
                "invalid compliance.default_locale '{}' (expected en|es|fr|de|ja|ar)",
                self.default_locale
            )
        })
    }

    pub fn to_controller_info(&self) -> DataControllerInfo {
        DataControllerInfo {
            name: self.controller_name.clone(),
            address: self.controller_address.clone(),
            registration_id: self.imprint_registration_id.clone(),
            dpo_name: self.dpo_name.clone(),
            dpo_email: self.dpo_email.clone(),
            supervisory_authority: self.supervisory_authority.clone(),
            data_residency_region: self.data_residency_region.clone(),
            retention_max_days: self.max_retention_days,
        }
    }
}

impl DistribukConfig {
    /// Loads configuration with precedence: defaults -> TOML file -> `DISTRIBUK_*` env vars.
    pub fn load() -> Result<Self, String> {
        let config_path = env::var("DISTRIBUK_CONFIG").ok().map(PathBuf::from);
        let mut cfg = match config_path {
            Some(path) => Self::load_from_file(&path)?,
            None => {
                let default_path = PathBuf::from("distribuk.toml");
                if default_path.exists() {
                    Self::load_from_file(&default_path)?
                } else {
                    Self::default()
                }
            }
        };
        cfg.apply_env_overrides()?;
        Ok(cfg)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config file {}: {e}", path.display()))?;
        toml::from_str(&raw)
            .map_err(|e| format!("failed to parse TOML config {}: {e}", path.display()))
    }

    pub fn apply_env_overrides(&mut self) -> Result<(), String> {
        self.apply_env_overrides_with(|key| env::var(key).ok())
    }

    /// Applies environment variable overrides using an injected lookup function so unit tests
    /// can verify env precedence cleanly without mutating global process state.
    pub fn apply_env_overrides_with<F>(&mut self, lookup: F) -> Result<(), String>
    where
        F: Fn(&str) -> Option<String>,
    {
        // [server]
        if let Some(bind) = lookup_non_empty(&lookup, "DISTRIBUK_BIND_ADDR") {
            self.server.bind_addr = bind;
        } else if let Some(raw_port) = lookup_non_empty(&lookup, "PORT") {
            let port = raw_port
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("invalid u16 for PORT: {e}"))?;
            self.server.bind_addr = format!("0.0.0.0:{port}");
        }

        let explicit_public_url = lookup_non_empty(&lookup, "DISTRIBUK_PUBLIC_BASE_URL");
        if let Some(url) = explicit_public_url {
            self.server.public_base_url = url;
        } else if self.server.public_base_url == DEFAULT_PUBLIC_BASE_URL
            && let Some(raw_app) = lookup_non_empty(&lookup, "FLY_APP_NAME")
        {
            let app_name = validate_fly_app_name(raw_app.trim())
                .map_err(|e| format!("invalid FLY_APP_NAME '{raw_app}': {e}"))?;
            self.server.public_base_url = format!("https://{app_name}.fly.dev");
            if self.server.secure_cookies.is_none() {
                self.server.secure_cookies = Some(true);
            }
        }

        if let Some(raw_region) = lookup_non_empty(&lookup, "FLY_REGION") {
            let trimmed = raw_region.trim();
            if trimmed.len() <= 32
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                self.server.fly_region = Some(trimmed.to_ascii_lowercase());
            }
        }

        if let Some(v) = lookup_non_empty(&lookup, "DISTRIBUK_FRONTEND_DIR") {
            self.server.frontend_dir = PathBuf::from(v);
        }
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_SECURE_COOKIES")? {
            self.server.secure_cookies = Some(b);
        }
        lookup_u64(
            &lookup,
            "DISTRIBUK_REAPER_INTERVAL_SECS",
            &mut self.server.reaper_interval_secs,
        )?;
        if let Some(raw) = lookup_non_empty(&lookup, "DISTRIBUK_TRUSTED_PROXIES") {
            self.server.trusted_proxies = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_ENABLE_DEV_EMAIL_API")? {
            self.server.enable_dev_email_api = b;
        }

        // [storage]
        if let Some(v) = lookup_non_empty(&lookup, "DISTRIBUK_DATA_DIR") {
            self.storage.data_dir = PathBuf::from(v);
        }
        lookup_string(&lookup, "DISTRIBUK_BLOB_BACKEND", &mut self.storage.blob_backend);

        // [storage.s3] — DISTRIBUK_S3_* always takes precedence over Fly.io Tigris / standard AWS fallbacks.
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_BUCKET",
            "BUCKET_NAME",
            &mut self.storage.s3.bucket,
        );
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_REGION",
            "AWS_REGION",
            &mut self.storage.s3.region,
        );
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_ENDPOINT_URL",
            "AWS_ENDPOINT_URL_S3",
            &mut self.storage.s3.endpoint_url,
        );
        lookup_string(&lookup, "DISTRIBUK_S3_PREFIX", &mut self.storage.s3.prefix);
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_S3_FORCE_PATH_STYLE")? {
            self.storage.s3.force_path_style = b;
        }
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_ACCESS_KEY_ID",
            "AWS_ACCESS_KEY_ID",
            &mut self.storage.s3.access_key_id,
        );
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_SECRET_ACCESS_KEY",
            "AWS_SECRET_ACCESS_KEY",
            &mut self.storage.s3.secret_access_key,
        );
        lookup_string_with_fallback(
            &lookup,
            "DISTRIBUK_S3_SESSION_TOKEN",
            "AWS_SESSION_TOKEN",
            &mut self.storage.s3.session_token,
        );

        // [storage.audit_archive]
        lookup_u32(
            &lookup,
            "DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS",
            &mut self.storage.audit_archive.local_retention_days,
        )?;
        if let Some(raw_secs) = lookup_non_empty(&lookup, "DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS") {
            let secs = raw_secs
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid u64 for DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS: {e}"))?;
            self.storage.audit_archive.local_retention_secs = Some(secs);
        }
        if let Some(raw_min) = lookup_non_empty(&lookup, "DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES") {
            self.storage.audit_archive.min_entries = raw_min.trim().parse::<usize>().map_err(
                |e| format!("invalid usize for DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES: {e}"),
            )?;
        }
        if let Some(raw_max) = lookup_non_empty(&lookup, "DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES") {
            self.storage.audit_archive.max_entries_per_segment =
                raw_max.trim().parse::<usize>().map_err(|e| {
                    format!("invalid usize for DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES: {e}")
                })?;
        }
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_ARCHIVE_PREFIX",
            &mut self.storage.audit_archive.prefix,
        );
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_AUDIT_S3_CONSISTENT")? {
            self.storage.audit_archive.s3_consistent = Some(b);
        }
        if let Some(mode) = lookup_non_empty(&lookup, "DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE") {
            self.storage.audit_archive.object_lock_mode = Some(mode);
        }
        if let Some(raw_days) = lookup_non_empty(&lookup, "DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS") {
            let days = raw_days.trim().parse::<u32>().map_err(|e| {
                format!("invalid u32 for DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS: {e}")
            })?;
            self.storage.audit_archive.object_lock_days = Some(days);
        }

        // [storage.audit_archive.s3] — optional dedicated S3 target overrides
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_BUCKET",
            &mut self.storage.audit_archive.s3.bucket,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_REGION",
            &mut self.storage.audit_archive.s3.region,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_ENDPOINT_URL",
            &mut self.storage.audit_archive.s3.endpoint_url,
        );
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_AUDIT_S3_FORCE_PATH_STYLE")? {
            self.storage.audit_archive.s3.force_path_style = Some(b);
        }
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_ACCESS_KEY_ID",
            &mut self.storage.audit_archive.s3.access_key_id,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_SECRET_ACCESS_KEY",
            &mut self.storage.audit_archive.s3.secret_access_key,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_AUDIT_S3_SESSION_TOKEN",
            &mut self.storage.audit_archive.s3.session_token,
        );

        // [auth]
        lookup_u64(
            &lookup,
            "DISTRIBUK_SESSION_TTL_SECS",
            &mut self.auth.session_ttl_secs,
        )?;
        if let Some(raw) = lookup_non_empty(&lookup, "DISTRIBUK_ADMIN_EMAILS") {
            self.auth.admin_emails = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        lookup_string(
            &lookup,
            "DISTRIBUK_GOOGLE_CLIENT_ID",
            &mut self.auth.google.client_id,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_GOOGLE_CLIENT_SECRET",
            &mut self.auth.google.client_secret,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_OAUTH_AUTH_URL",
            &mut self.auth.google.auth_url,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_OAUTH_TOKEN_URL",
            &mut self.auth.google.token_url,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_OAUTH_USERINFO_URL",
            &mut self.auth.google.userinfo_url,
        );

        // [quotas]
        lookup_u64(
            &lookup,
            "DISTRIBUK_MAX_SINGLE_ASSET_BYTES",
            &mut self.quotas.max_single_asset_bytes,
        )?;
        lookup_u64(
            &lookup,
            "DISTRIBUK_MAX_GROUP_BYTES",
            &mut self.quotas.max_group_bytes,
        )?;
        lookup_u64(
            &lookup,
            "DISTRIBUK_DEFAULT_USER_QUOTA_BYTES",
            &mut self.quotas.default_user_quota_bytes,
        )?;

        // [email]
        lookup_string(&lookup, "DISTRIBUK_EMAIL_PROVIDER", &mut self.email.provider);
        lookup_string(
            &lookup,
            "DISTRIBUK_EMAIL_FROM",
            &mut self.email.from_address,
        );
        lookup_string(&lookup, "DISTRIBUK_SMTP_HOST", &mut self.email.smtp.host);
        lookup_u16(&lookup, "DISTRIBUK_SMTP_PORT", &mut self.email.smtp.port)?;
        lookup_string(
            &lookup,
            "DISTRIBUK_SMTP_USERNAME",
            &mut self.email.smtp.username,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_SMTP_PASSWORD",
            &mut self.email.smtp.password,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_SMTP_TLS_MODE",
            &mut self.email.smtp.tls_mode,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_RESEND_API_KEY",
            &mut self.email.resend.api_key,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_RESEND_API_BASE",
            &mut self.email.resend.api_base,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_SENDGRID_API_KEY",
            &mut self.email.sendgrid.api_key,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_SENDGRID_API_BASE",
            &mut self.email.sendgrid.api_base,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_MAILGUN_API_KEY",
            &mut self.email.mailgun.api_key,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_MAILGUN_DOMAIN",
            &mut self.email.mailgun.domain,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_MAILGUN_API_BASE",
            &mut self.email.mailgun.api_base,
        );

        // [rate_limits]
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_API_PER_MIN",
            &mut self.rate_limits.api_per_minute,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_AUTH_PER_MIN",
            &mut self.rate_limits.auth_per_minute,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_DOWNLOAD_PER_MIN",
            &mut self.rate_limits.download_per_minute,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_PASSPHRASE_FAIL_15M",
            &mut self.rate_limits.passphrase_failures_per_15m,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_ABUSE_PER_15M",
            &mut self.rate_limits.abuse_reports_per_15m,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_OTP_REQ_IP_10M",
            &mut self.rate_limits.otp_requests_per_ip_10m,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_OTP_VERIFY_IP_10M",
            &mut self.rate_limits.otp_verify_per_ip_10m,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_RATE_LIMIT_OTP_SHARE_HOUR",
            &mut self.rate_limits.otp_requests_per_share_hour,
        )?;

        // [compliance]
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION",
            &mut self.compliance.default_jurisdiction,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_DEFAULT_LOCALE",
            &mut self.compliance.default_locale,
        );
        lookup_u32(
            &lookup,
            "DISTRIBUK_COMPLIANCE_POLICY_VERSION",
            &mut self.compliance.policy_version,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_COMPLIANCE_TERMS_VERSION",
            &mut self.compliance.terms_version,
        )?;
        lookup_u32(
            &lookup,
            "DISTRIBUK_COMPLIANCE_COOKIE_POLICY_VERSION",
            &mut self.compliance.cookie_policy_version,
        )?;
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_EFFECTIVE_DATE",
            &mut self.compliance.effective_date,
        );
        lookup_u64(
            &lookup,
            "DISTRIBUK_COMPLIANCE_MAX_RETENTION_DAYS",
            &mut self.compliance.max_retention_days,
        )?;
        if let Some(b) = lookup_bool(&lookup, "DISTRIBUK_COMPLIANCE_AUTO_CLAMP_RETENTION")? {
            self.compliance.auto_clamp_retention = b;
        }
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_CONTROLLER_NAME",
            &mut self.compliance.controller_name,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_CONTROLLER_ADDRESS",
            &mut self.compliance.controller_address,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_CONTROLLER_REG_ID",
            &mut self.compliance.imprint_registration_id,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_IMPRINT_REGISTRATION_ID",
            &mut self.compliance.imprint_registration_id,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_DPO_NAME",
            &mut self.compliance.dpo_name,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_DPO_EMAIL",
            &mut self.compliance.dpo_email,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_SUPERVISORY_AUTHORITY",
            &mut self.compliance.supervisory_authority,
        );
        lookup_string(
            &lookup,
            "DISTRIBUK_COMPLIANCE_DATA_RESIDENCY_REGION",
            &mut self.compliance.data_residency_region,
        );

        Ok(())
    }
}

fn lookup_non_empty<F: Fn(&str) -> Option<String>>(lookup: &F, key: &str) -> Option<String> {
    lookup(key).filter(|v| !v.trim().is_empty())
}

fn lookup_string<F: Fn(&str) -> Option<String>>(lookup: &F, key: &str, target: &mut String) {
    if let Some(v) = lookup_non_empty(lookup, key) {
        *target = v;
    }
}

fn lookup_string_with_fallback<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    primary: &str,
    fallback: &str,
    target: &mut String,
) {
    if let Some(v) = lookup_non_empty(lookup, primary) {
        *target = v;
    } else if let Some(v) = lookup_non_empty(lookup, fallback) {
        *target = v;
    }
}

fn lookup_bool<F: Fn(&str) -> Option<String>>(lookup: &F, key: &str) -> Result<Option<bool>, String> {
    let Some(v) = lookup_non_empty(lookup, key) else {
        return Ok(None);
    };
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(Some(true)),
        "false" | "0" | "no" => Ok(Some(false)),
        other => Err(format!("invalid boolean for {key}: '{other}'")),
    }
}

fn lookup_u64<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
    target: &mut u64,
) -> Result<(), String> {
    if let Some(v) = lookup_non_empty(lookup, key) {
        *target = v
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("invalid u64 for {key}: {e}"))?;
    }
    Ok(())
}

fn lookup_u32<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
    target: &mut u32,
) -> Result<(), String> {
    if let Some(v) = lookup_non_empty(lookup, key) {
        *target = v
            .trim()
            .parse::<u32>()
            .map_err(|e| format!("invalid u32 for {key}: {e}"))?;
    }
    Ok(())
}

fn lookup_u16<F: Fn(&str) -> Option<String>>(
    lookup: &F,
    key: &str,
    target: &mut u16,
) -> Result<(), String> {
    if let Some(v) = lookup_non_empty(lookup, key) {
        *target = v
            .trim()
            .parse::<u16>()
            .map_err(|e| format!("invalid u16 for {key}: {e}"))?;
    }
    Ok(())
}

fn validate_fly_app_name(raw: &str) -> Result<&str, String> {
    let bytes = raw.as_bytes();
    if raw.len() < 3 || raw.len() > 63 {
        return Err("Fly.io app name must be between 3 and 63 ASCII characters".into());
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("Fly.io app name must start with a lowercase letter or digit".into());
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err("Fly.io app name must end with a lowercase letter or digit".into());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(
            "Fly.io app name may contain only lowercase ASCII letters, digits, and hyphens".into(),
        );
    }
    if raw.contains("--") {
        return Err("Fly.io app name must not contain consecutive hyphens ('--')".into());
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use distribuk_auth::SystemClock;
    use distribuk_storage::{S3BlobStorage, S3Config};

    use super::*;

    fn apply_map(cfg: &mut DistribukConfig, entries: &[(&str, &str)]) -> Result<(), String> {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        cfg.apply_env_overrides_with(|k| map.get(k).cloned())
    }

    #[test]
    fn port_and_fly_app_name_and_fly_region_auto_configure_server() {
        let mut cfg = DistribukConfig::default();
        apply_map(
            &mut cfg,
            &[
                ("PORT", "9090"),
                ("FLY_APP_NAME", "distribuk-eu-vault"),
                ("FLY_REGION", "FRA"),
            ],
        )
        .unwrap();

        assert_eq!(cfg.server.bind_addr, "0.0.0.0:9090");
        assert_eq!(cfg.server.public_base_url, "https://distribuk-eu-vault.fly.dev");
        assert_eq!(cfg.server.secure_cookies, Some(true));
        assert!(cfg.server.effective_secure_cookies());
        assert_eq!(cfg.server.fly_region.as_deref(), Some("fra"));

        // Explicit DISTRIBUK_BIND_ADDR and DISTRIBUK_PUBLIC_BASE_URL take precedence
        let mut explicit = DistribukConfig::default();
        apply_map(
            &mut explicit,
            &[
                ("PORT", "9090"),
                ("DISTRIBUK_BIND_ADDR", "127.0.0.1:4444"),
                ("FLY_APP_NAME", "distribuk-eu-vault"),
                ("DISTRIBUK_PUBLIC_BASE_URL", "https://share.custom.example"),
            ],
        )
        .unwrap();
        assert_eq!(explicit.server.bind_addr, "127.0.0.1:4444");
        assert_eq!(explicit.server.public_base_url, "https://share.custom.example");

        // Valid boundary FLY_APP_NAME lengths (3 and 63) + whitespace trimming
        assert_eq!(validate_fly_app_name("a1b").unwrap(), "a1b");
        let max_len_name = "a".repeat(63);
        assert_eq!(validate_fly_app_name(&max_len_name).unwrap(), max_len_name);
        let mut trimmed_cfg = DistribukConfig::default();
        apply_map(&mut trimmed_cfg, &[("FLY_APP_NAME", "  distribuk-eu  ")]).unwrap();
        assert_eq!(trimmed_cfg.server.public_base_url, "https://distribuk-eu.fly.dev");

        // Invalid FLY_APP_NAME values (including empty, non-ASCII, injection, >63 chars) are rejected cleanly
        assert!(validate_fly_app_name("").is_err());
        let too_long = "a".repeat(64);
        for bad_name in [
            "ab",
            "-leading",
            "trailing-",
            "bad--app",
            "UpperCase",
            "aéa",
            "日本語",
            "evil\"\n[env]",
            too_long.as_str(),
        ] {
            assert!(validate_fly_app_name(bad_name).is_err());
            let mut bad = DistribukConfig::default();
            assert!(
                apply_map(&mut bad, &[("FLY_APP_NAME", bad_name)]).is_err(),
                "expected invalid FLY_APP_NAME '{bad_name}' to fail"
            );
        }
    }

    #[test]
    fn tigris_and_aws_env_fallbacks_configure_s3_and_distribuk_s3_takes_precedence() {
        // 1. Fly.io Tigris env vars configure S3BlobStorage cleanly out of the box
        let mut tigris_cfg = DistribukConfig::default();
        apply_map(
            &mut tigris_cfg,
            &[
                ("DISTRIBUK_BLOB_BACKEND", "s3"),
                ("BUCKET_NAME", "distribuk-tigris-bucket"),
                ("AWS_REGION", "auto"),
                ("AWS_ENDPOINT_URL_S3", "https://fly.storage.tigris.dev"),
                ("AWS_ACCESS_KEY_ID", "tid_example_key"),
                ("AWS_SECRET_ACCESS_KEY", "tsec_example_secret"),
                ("AWS_SESSION_TOKEN", "tsess_optional"),
            ],
        )
        .unwrap();

        assert_eq!(tigris_cfg.storage.blob_backend, "s3");
        assert_eq!(tigris_cfg.storage.s3.bucket, "distribuk-tigris-bucket");
        assert_eq!(tigris_cfg.storage.s3.region, "auto");
        assert_eq!(
            tigris_cfg.storage.s3.endpoint_url,
            "https://fly.storage.tigris.dev"
        );
        assert_eq!(tigris_cfg.storage.s3.access_key_id, "tid_example_key");
        assert_eq!(
            tigris_cfg.storage.s3.secret_access_key,
            "tsec_example_secret"
        );
        assert_eq!(tigris_cfg.storage.s3.session_token, "tsess_optional");

        // Verify S3BlobStorage constructs cleanly from the Tigris fallback config
        let s3 = S3BlobStorage::new(
            S3Config {
                bucket: tigris_cfg.storage.s3.bucket.clone(),
                region: tigris_cfg.storage.s3.region.clone(),
                endpoint_url: Some(tigris_cfg.storage.s3.endpoint_url.clone()),
                prefix: Some(tigris_cfg.storage.s3.prefix.clone()),
                force_path_style: tigris_cfg.storage.s3.force_path_style,
                access_key_id: tigris_cfg.storage.s3.access_key_id.clone(),
                secret_access_key: tigris_cfg.storage.s3.secret_access_key.clone(),
                session_token: Some(tigris_cfg.storage.s3.session_token.clone()),
            },
            Arc::new(SystemClock),
        );
        assert!(s3.is_ok(), "Tigris fallback config must initialize S3BlobStorage");

        // 2. Explicit DISTRIBUK_S3_* ALWAYS takes precedence over Tigris / AWS fallbacks
        let mut override_cfg = DistribukConfig::default();
        apply_map(
            &mut override_cfg,
            &[
                ("BUCKET_NAME", "tigris-bucket"),
                ("DISTRIBUK_S3_BUCKET", "explicit-distribuk-bucket"),
                ("AWS_REGION", "auto"),
                ("DISTRIBUK_S3_REGION", "eu-central-1"),
                ("AWS_ENDPOINT_URL_S3", "https://fly.storage.tigris.dev"),
                ("DISTRIBUK_S3_ENDPOINT_URL", "https://s3.eu-central-1.amazonaws.com"),
                ("AWS_ACCESS_KEY_ID", "aws-fallback-key"),
                ("DISTRIBUK_S3_ACCESS_KEY_ID", "distribuk-explicit-key"),
                ("AWS_SECRET_ACCESS_KEY", "aws-fallback-secret"),
                ("DISTRIBUK_S3_SECRET_ACCESS_KEY", "distribuk-explicit-secret"),
                ("AWS_SESSION_TOKEN", "aws-fallback-token"),
                ("DISTRIBUK_S3_SESSION_TOKEN", "distribuk-explicit-token"),
            ],
        )
        .unwrap();

        assert_eq!(override_cfg.storage.s3.bucket, "explicit-distribuk-bucket");
        assert_eq!(override_cfg.storage.s3.region, "eu-central-1");
        assert_eq!(
            override_cfg.storage.s3.endpoint_url,
            "https://s3.eu-central-1.amazonaws.com"
        );
        assert_eq!(override_cfg.storage.s3.access_key_id, "distribuk-explicit-key");
        assert_eq!(
            override_cfg.storage.s3.secret_access_key,
            "distribuk-explicit-secret"
        );
        assert_eq!(
            override_cfg.storage.s3.session_token,
            "distribuk-explicit-token"
        );
    }

    #[test]
    fn audit_archive_config_resolution_fallbacks_and_fail_fast_validation() {
        // 1. Disabled by default (local_retention_days == 0)
        let default_cfg = DistribukConfig::default();
        assert!(default_cfg.storage.resolve_audit_archive().unwrap().is_none());

        // 2. Fails fast when retention > 0 but no S3 credentials/bucket exist
        let mut missing_s3 = DistribukConfig::default();
        apply_map(&mut missing_s3, &[("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "30")]).unwrap();
        let err = missing_s3.storage.resolve_audit_archive().unwrap_err();
        assert!(err.contains("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS"));

        // 3. Falls back cleanly to Fly.io Tigris env vars even when blob_backend = local_fs
        let mut tigris_fallback = DistribukConfig::default();
        apply_map(
            &mut tigris_fallback,
            &[
                ("DISTRIBUK_BLOB_BACKEND", "local_fs"),
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "7"),
                ("BUCKET_NAME", "distribuk-tigris"),
                ("AWS_REGION", "auto"),
                ("AWS_ENDPOINT_URL_S3", "https://fly.storage.tigris.dev"),
                ("AWS_ACCESS_KEY_ID", "tid_key"),
                ("AWS_SECRET_ACCESS_KEY", "tsec_secret"),
                ("AWS_SESSION_TOKEN", "tsess_main"),
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE", "governance"),
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS", "365"),
            ],
        )
        .unwrap();
        let resolved = tigris_fallback
            .storage
            .resolve_audit_archive()
            .unwrap()
            .expect("archival enabled");
        assert_eq!(resolved.local_retention_secs, 7 * 86_400);
        assert_eq!(resolved.bucket, "distribuk-tigris");
        assert_eq!(resolved.region, "auto");
        assert_eq!(
            resolved.endpoint_url.as_deref(),
            Some("https://fly.storage.tigris.dev")
        );
        assert_eq!(resolved.prefix.as_deref(), Some("distribuk/"));
        assert!(resolved.tigris_consistent);
        assert_eq!(resolved.object_lock_mode, Some(ObjectLockMode::Governance));
        assert_eq!(resolved.object_lock_days, Some(365));
        assert_eq!(resolved.session_token.as_deref(), Some("tsess_main"));

        // 4. Dedicated DISTRIBUK_AUDIT_S3_* overrides take precedence and do NOT leak main
        //    Tigris endpoint_url, force_path_style, or session_token
        let mut dedicated = DistribukConfig::default();
        apply_map(
            &mut dedicated,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS", "120"),
                ("BUCKET_NAME", "main-blobs-bucket"),
                ("AWS_ENDPOINT_URL_S3", "https://fly.storage.tigris.dev"),
                ("DISTRIBUK_S3_FORCE_PATH_STYLE", "true"),
                ("AWS_ACCESS_KEY_ID", "main-ak"),
                ("AWS_SECRET_ACCESS_KEY", "main-sk"),
                ("AWS_SESSION_TOKEN", "main-session-token"),
                ("DISTRIBUK_AUDIT_S3_BUCKET", "worm-audit-bucket"),
                ("DISTRIBUK_AUDIT_S3_REGION", "eu-central-1"),
                ("DISTRIBUK_AUDIT_S3_ACCESS_KEY_ID", "audit-ak"),
                ("DISTRIBUK_AUDIT_S3_SECRET_ACCESS_KEY", "audit-sk"),
                ("DISTRIBUK_AUDIT_ARCHIVE_PREFIX", "custom-audit"),
            ],
        )
        .unwrap();
        let res_ded = dedicated
            .storage
            .resolve_audit_archive()
            .unwrap()
            .expect("dedicated enabled");
        assert_eq!(res_ded.local_retention_secs, 120);
        assert_eq!(res_ded.bucket, "worm-audit-bucket");
        assert_eq!(res_ded.region, "eu-central-1");
        assert_eq!(res_ded.access_key_id, "audit-ak");
        assert_eq!(res_ded.secret_access_key, "audit-sk");
        assert_eq!(res_ded.endpoint_url, None);
        assert!(!res_ded.force_path_style);
        assert!(!res_ded.tigris_consistent);
        assert_eq!(res_ded.session_token, None);
        assert_eq!(res_ded.prefix.as_deref(), Some("custom-audit/"));

        // Debug redacts secrets on AuditArchiveS3Config & ResolvedAuditArchiveConfig
        let dbg_cfg = format!("{:?}", dedicated.storage.audit_archive.s3);
        assert!(!dbg_cfg.contains("audit-sk"));
        assert!(dbg_cfg.contains("[REDACTED]"));
        let dbg_res = format!("{res_ded:?}");
        assert!(!dbg_res.contains("audit-sk"));
        assert!(dbg_res.contains("[REDACTED]"));

        // 5. DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS=0 disables active archival while keeping
        //    read-only S3 access available for previously archived segments
        let mut paused = DistribukConfig::default();
        apply_map(
            &mut paused,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "30"),
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS", "0"),
                ("BUCKET_NAME", "main-bucket"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
            ],
        )
        .unwrap();
        assert!(paused.storage.resolve_audit_archive().unwrap().is_none());
        assert!(
            paused
                .storage
                .resolve_read_only_audit_archive_s3()
                .unwrap()
                .is_some()
        );

        // 6. Rejects extreme retention (> 36500 days), max_entries=0, min > max, Object Lock bounds,
        //    partial dedicated credentials, bad endpoint_url, bad prefix, and min_entries=0
        let mut huge_retention = DistribukConfig::default();
        apply_map(
            &mut huge_retention,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "40000"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
            ],
        )
        .unwrap();
        assert!(huge_retention.storage.resolve_audit_archive().is_err());

        let mut zero_max = DistribukConfig::default();
        apply_map(
            &mut zero_max,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "7"),
                ("DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES", "0"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
            ],
        )
        .unwrap();
        assert!(zero_max.storage.resolve_audit_archive().is_err());

        let mut min_gt_max = DistribukConfig::default();
        apply_map(
            &mut min_gt_max,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "7"),
                ("DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES", "50"),
                ("DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES", "10"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
            ],
        )
        .unwrap();
        assert!(min_gt_max.storage.resolve_audit_archive().is_err());

        let mut bad_lock_days = DistribukConfig::default();
        apply_map(
            &mut bad_lock_days,
            &[
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE", "COMPLIANCE"),
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS", "36501"),
            ],
        )
        .unwrap();
        assert!(bad_lock_days.storage.resolve_audit_archive().is_err());

        let mut days_without_mode = DistribukConfig::default();
        apply_map(
            &mut days_without_mode,
            &[("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS", "30")],
        )
        .unwrap();
        assert!(days_without_mode.storage.resolve_audit_archive().is_err());

        let mut bad_endpoint = DistribukConfig::default();
        apply_map(
            &mut bad_endpoint,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "7"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
                ("DISTRIBUK_AUDIT_S3_ENDPOINT_URL", "ftp://not-http.example"),
            ],
        )
        .unwrap();
        assert!(bad_endpoint.storage.resolve_audit_archive().is_err());

        // 7. distribuk.toml.example parses cleanly with DistribukConfig::load_from_file
        let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("distribuk.toml.example");
        let parsed_example = DistribukConfig::load_from_file(&example_path).unwrap();
        assert_eq!(parsed_example.storage.audit_archive.local_retention_days, 0);
        assert_eq!(
            parsed_example.storage.audit_archive.max_entries_per_segment,
            DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT
        );

        let mut partial_creds = DistribukConfig::default();
        apply_map(
            &mut partial_creds,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "30"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "main-ak"),
                ("AWS_SECRET_ACCESS_KEY", "main-sk"),
                ("DISTRIBUK_AUDIT_S3_ACCESS_KEY_ID", "audit-ak-only"),
            ],
        )
        .unwrap();
        assert!(partial_creds.storage.resolve_audit_archive().is_err());

        let mut unpaired_lock = DistribukConfig::default();
        apply_map(
            &mut unpaired_lock,
            &[("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE", "COMPLIANCE")],
        )
        .unwrap();
        assert!(unpaired_lock.storage.resolve_audit_archive().is_err());

        let mut bad_lock_mode = DistribukConfig::default();
        apply_map(
            &mut bad_lock_mode,
            &[
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE", "IMMUTABLE"),
                ("DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS", "30"),
            ],
        )
        .unwrap();
        assert!(bad_lock_mode.storage.resolve_audit_archive().is_err());

        let mut bad_prefix = DistribukConfig::default();
        apply_map(
            &mut bad_prefix,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "30"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
                ("DISTRIBUK_AUDIT_ARCHIVE_PREFIX", "../escape"),
            ],
        )
        .unwrap();
        assert!(bad_prefix.storage.resolve_audit_archive().is_err());

        let mut zero_min = DistribukConfig::default();
        apply_map(
            &mut zero_min,
            &[
                ("DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS", "30"),
                ("DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES", "0"),
                ("BUCKET_NAME", "b"),
                ("AWS_ACCESS_KEY_ID", "ak"),
                ("AWS_SECRET_ACCESS_KEY", "sk"),
            ],
        )
        .unwrap();
        assert!(zero_min.storage.resolve_audit_archive().is_err());
    }
}
