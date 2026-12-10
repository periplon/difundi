use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use difundi_auth::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_TOKEN_URL, DEFAULT_GOOGLE_USERINFO_URL,
};
use difundi_domain::{
    ComplianceJurisdiction, DEFAULT_MAX_GROUP_BYTES, DEFAULT_MAX_SINGLE_ASSET_BYTES,
    DEFAULT_USER_QUOTA_BYTES, DataControllerInfo, Locale, QuotaConfig,
};
use difundi_web::RateLimitConfig;
use serde::Deserialize;

/// Root configuration loaded from defaults -> TOML file -> `DIFUNDI_*` environment overrides.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DifundiConfig {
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".into(),
            public_base_url: "http://localhost:8080".into(),
            frontend_dir: PathBuf::from("frontend"),
            secure_cookies: None,
            reaper_interval_secs: 60,
            trusted_proxies: Vec::new(),
            enable_dev_email_api: false,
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
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("./data"),
            blob_backend: "local_fs".into(),
            s3: S3StorageConfig::default(),
        }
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
            prefix: "difundi/".into(),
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
            from_address: "Difundi <noreply@difundi.local>".into(),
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
            controller_name: "Difundi Self-Hosted Operator".into(),
            controller_address: "Configure in difundi.toml".into(),
            imprint_registration_id: String::new(),
            dpo_name: "Data Protection Officer".into(),
            dpo_email: "privacy@difundi.local".into(),
            supervisory_authority: "Local Data Protection Authority".into(),
            data_residency_region: "local".into(),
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

impl DifundiConfig {
    /// Loads configuration with precedence: defaults -> TOML file -> `DIFUNDI_*` env vars.
    pub fn load() -> Result<Self, String> {
        let config_path = env::var("DIFUNDI_CONFIG").ok().map(PathBuf::from);
        let mut cfg = match config_path {
            Some(path) => Self::load_from_file(&path)?,
            None => {
                let default_path = PathBuf::from("difundi.toml");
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
        // [server]
        env_string("DIFUNDI_BIND_ADDR", &mut self.server.bind_addr);
        env_string("DIFUNDI_PUBLIC_BASE_URL", &mut self.server.public_base_url);
        if let Some(v) = env_non_empty("DIFUNDI_FRONTEND_DIR") {
            self.server.frontend_dir = PathBuf::from(v);
        }
        if let Some(b) = env_bool("DIFUNDI_SECURE_COOKIES")? {
            self.server.secure_cookies = Some(b);
        }
        env_u64("DIFUNDI_REAPER_INTERVAL_SECS", &mut self.server.reaper_interval_secs)?;
        if let Some(raw) = env_non_empty("DIFUNDI_TRUSTED_PROXIES") {
            self.server.trusted_proxies = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(b) = env_bool("DIFUNDI_ENABLE_DEV_EMAIL_API")? {
            self.server.enable_dev_email_api = b;
        }

        // [storage]
        if let Some(v) = env_non_empty("DIFUNDI_DATA_DIR") {
            self.storage.data_dir = PathBuf::from(v);
        }
        env_string("DIFUNDI_BLOB_BACKEND", &mut self.storage.blob_backend);

        // [storage.s3]
        env_string("DIFUNDI_S3_BUCKET", &mut self.storage.s3.bucket);
        env_string("DIFUNDI_S3_REGION", &mut self.storage.s3.region);
        env_string("DIFUNDI_S3_ENDPOINT_URL", &mut self.storage.s3.endpoint_url);
        env_string("DIFUNDI_S3_PREFIX", &mut self.storage.s3.prefix);
        if let Some(b) = env_bool("DIFUNDI_S3_FORCE_PATH_STYLE")? {
            self.storage.s3.force_path_style = b;
        }
        env_string("DIFUNDI_S3_ACCESS_KEY_ID", &mut self.storage.s3.access_key_id);
        env_string(
            "DIFUNDI_S3_SECRET_ACCESS_KEY",
            &mut self.storage.s3.secret_access_key,
        );
        env_string("DIFUNDI_S3_SESSION_TOKEN", &mut self.storage.s3.session_token);

        // [auth]
        env_u64("DIFUNDI_SESSION_TTL_SECS", &mut self.auth.session_ttl_secs)?;
        if let Some(raw) = env_non_empty("DIFUNDI_ADMIN_EMAILS") {
            self.auth.admin_emails = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        env_string("DIFUNDI_GOOGLE_CLIENT_ID", &mut self.auth.google.client_id);
        env_string(
            "DIFUNDI_GOOGLE_CLIENT_SECRET",
            &mut self.auth.google.client_secret,
        );
        env_string("DIFUNDI_OAUTH_AUTH_URL", &mut self.auth.google.auth_url);
        env_string("DIFUNDI_OAUTH_TOKEN_URL", &mut self.auth.google.token_url);
        env_string(
            "DIFUNDI_OAUTH_USERINFO_URL",
            &mut self.auth.google.userinfo_url,
        );

        // [quotas]
        env_u64(
            "DIFUNDI_MAX_SINGLE_ASSET_BYTES",
            &mut self.quotas.max_single_asset_bytes,
        )?;
        env_u64("DIFUNDI_MAX_GROUP_BYTES", &mut self.quotas.max_group_bytes)?;
        env_u64(
            "DIFUNDI_DEFAULT_USER_QUOTA_BYTES",
            &mut self.quotas.default_user_quota_bytes,
        )?;

        // [email]
        env_string("DIFUNDI_EMAIL_PROVIDER", &mut self.email.provider);
        env_string("DIFUNDI_EMAIL_FROM", &mut self.email.from_address);
        env_string("DIFUNDI_SMTP_HOST", &mut self.email.smtp.host);
        env_u16("DIFUNDI_SMTP_PORT", &mut self.email.smtp.port)?;
        env_string("DIFUNDI_SMTP_USERNAME", &mut self.email.smtp.username);
        env_string("DIFUNDI_SMTP_PASSWORD", &mut self.email.smtp.password);
        env_string("DIFUNDI_SMTP_TLS_MODE", &mut self.email.smtp.tls_mode);
        env_string("DIFUNDI_RESEND_API_KEY", &mut self.email.resend.api_key);
        env_string("DIFUNDI_RESEND_API_BASE", &mut self.email.resend.api_base);
        env_string("DIFUNDI_SENDGRID_API_KEY", &mut self.email.sendgrid.api_key);
        env_string(
            "DIFUNDI_SENDGRID_API_BASE",
            &mut self.email.sendgrid.api_base,
        );
        env_string("DIFUNDI_MAILGUN_API_KEY", &mut self.email.mailgun.api_key);
        env_string("DIFUNDI_MAILGUN_DOMAIN", &mut self.email.mailgun.domain);
        env_string(
            "DIFUNDI_MAILGUN_API_BASE",
            &mut self.email.mailgun.api_base,
        );

        // [rate_limits]
        env_u32(
            "DIFUNDI_RATE_LIMIT_API_PER_MIN",
            &mut self.rate_limits.api_per_minute,
        )?;
        env_u32(
            "DIFUNDI_RATE_LIMIT_AUTH_PER_MIN",
            &mut self.rate_limits.auth_per_minute,
        )?;
        env_u32(
            "DIFUNDI_RATE_LIMIT_DOWNLOAD_PER_MIN",
            &mut self.rate_limits.download_per_minute,
        )?;
        env_u32(
            "DIFUNDI_RATE_LIMIT_PASSPHRASE_FAIL_15M",
            &mut self.rate_limits.passphrase_failures_per_15m,
        )?;
        env_u32(
            "DIFUNDI_RATE_LIMIT_ABUSE_PER_15M",
            &mut self.rate_limits.abuse_reports_per_15m,
        )?;

        // [compliance]
        env_string(
            "DIFUNDI_COMPLIANCE_DEFAULT_JURISDICTION",
            &mut self.compliance.default_jurisdiction,
        );
        env_string(
            "DIFUNDI_COMPLIANCE_DEFAULT_LOCALE",
            &mut self.compliance.default_locale,
        );
        env_u32(
            "DIFUNDI_COMPLIANCE_POLICY_VERSION",
            &mut self.compliance.policy_version,
        )?;
        env_u32(
            "DIFUNDI_COMPLIANCE_TERMS_VERSION",
            &mut self.compliance.terms_version,
        )?;
        env_u32(
            "DIFUNDI_COMPLIANCE_COOKIE_POLICY_VERSION",
            &mut self.compliance.cookie_policy_version,
        )?;
        env_string(
            "DIFUNDI_COMPLIANCE_EFFECTIVE_DATE",
            &mut self.compliance.effective_date,
        );
        env_u64(
            "DIFUNDI_COMPLIANCE_MAX_RETENTION_DAYS",
            &mut self.compliance.max_retention_days,
        )?;
        if let Some(b) = env_bool("DIFUNDI_COMPLIANCE_AUTO_CLAMP_RETENTION")? {
            self.compliance.auto_clamp_retention = b;
        }
        env_string(
            "DIFUNDI_COMPLIANCE_CONTROLLER_NAME",
            &mut self.compliance.controller_name,
        );
        env_string(
            "DIFUNDI_COMPLIANCE_CONTROLLER_ADDRESS",
            &mut self.compliance.controller_address,
        );
        env_string(
            "DIFUNDI_COMPLIANCE_CONTROLLER_REG_ID",
            &mut self.compliance.imprint_registration_id,
        );
        env_string(
            "DIFUNDI_COMPLIANCE_IMPRINT_REGISTRATION_ID",
            &mut self.compliance.imprint_registration_id,
        );
        env_string("DIFUNDI_COMPLIANCE_DPO_NAME", &mut self.compliance.dpo_name);
        env_string("DIFUNDI_COMPLIANCE_DPO_EMAIL", &mut self.compliance.dpo_email);
        env_string(
            "DIFUNDI_COMPLIANCE_SUPERVISORY_AUTHORITY",
            &mut self.compliance.supervisory_authority,
        );
        env_string(
            "DIFUNDI_COMPLIANCE_DATA_RESIDENCY_REGION",
            &mut self.compliance.data_residency_region,
        );

        Ok(())
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn env_string(key: &str, target: &mut String) {
    if let Some(v) = env_non_empty(key) {
        *target = v;
    }
}

fn env_bool(key: &str) -> Result<Option<bool>, String> {
    let Some(v) = env_non_empty(key) else {
        return Ok(None);
    };
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(Some(true)),
        "false" | "0" | "no" => Ok(Some(false)),
        other => Err(format!("invalid boolean for {key}: '{other}'")),
    }
}

fn env_u64(key: &str, target: &mut u64) -> Result<(), String> {
    if let Some(v) = env_non_empty(key) {
        *target = v
            .trim()
            .parse::<u64>()
            .map_err(|e| format!("invalid u64 for {key}: {e}"))?;
    }
    Ok(())
}

fn env_u32(key: &str, target: &mut u32) -> Result<(), String> {
    if let Some(v) = env_non_empty(key) {
        *target = v
            .trim()
            .parse::<u32>()
            .map_err(|e| format!("invalid u32 for {key}: {e}"))?;
    }
    Ok(())
}

fn env_u16(key: &str, target: &mut u16) -> Result<(), String> {
    if let Some(v) = env_non_empty(key) {
        *target = v
            .trim()
            .parse::<u16>()
            .map_err(|e| format!("invalid u16 for {key}: {e}"))?;
    }
    Ok(())
}
