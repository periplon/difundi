//! Pure domain models, validation invariants, secret checklists, and sanitized
//! `fly.toml` / CLI command rendering for Fly.io deployment.
//!
//! Zero IO, HTTP, clock, or database dependencies.

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::compliance::ComplianceJurisdiction;
use crate::error::DomainError;
use crate::quota::{
    DEFAULT_MAX_GROUP_BYTES, DEFAULT_MAX_SINGLE_ASSET_BYTES, DEFAULT_USER_QUOTA_BYTES,
};
use crate::value_objects::Email;

/// Group size threshold above which Fly.io VM RAM MUST be at least 512 MiB
/// to accommodate hybrid PQ encryption + DEFLATE ZIP bundling without OOM.
pub const FLY_MEMORY_FLOOR_GROUP_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB
pub const FLY_MIN_VOLUME_SIZE_GB: u32 = 1;
pub const FLY_MAX_VOLUME_SIZE_GB: u32 = 500;
pub const FLY_ALLOWED_MEMORY_MB: [u32; 4] = [256, 512, 1024, 2048];
pub const FLY_DEFAULT_VOLUME_NAME: &str = "distribuk_data";
pub const FLY_DEFAULT_MOUNT_PATH: &str = "/data";
pub const FLY_INTERNAL_PORT: u16 = 8080;
pub const FLY_TRUSTED_PROXIES: &str = "172.16.0.0/12,10.0.0.0/8,fdaa::/16";

/// Strict DNS-safe Fly.io application name (`3..=63` chars, `[a-z0-9-]`,
/// starts and ends with `[a-z0-9]`, no `--`, zero TOML/shell metacharacters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FlyAppName(String);

impl FlyAppName {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.len() < 3 || raw.len() > 63 {
            return Err(DomainError::Validation(
                "Fly.io app_name must be between 3 and 63 ASCII characters".into(),
            ));
        }
        let bytes = raw.as_bytes();
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return Err(DomainError::Validation(
                "Fly.io app_name must start with a lowercase letter or digit".into(),
            ));
        }
        if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit()
        {
            return Err(DomainError::Validation(
                "Fly.io app_name must end with a lowercase letter or digit".into(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(DomainError::Validation(
                "Fly.io app_name may contain only lowercase ASCII letters, digits, and hyphens"
                    .into(),
            ));
        }
        if raw.contains("--") {
            return Err(DomainError::Validation(
                "Fly.io app_name must not contain consecutive hyphens ('--')".into(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for FlyAppName {
    type Error = DomainError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<FlyAppName> for String {
    fn from(value: FlyAppName) -> Self {
        value.0
    }
}

impl fmt::Display for FlyAppName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated enumeration of Fly.io regions with display labels and suggested
/// regulatory compliance jurisdictions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlyRegion {
    Ams,
    Iad,
    Fra,
    Lhr,
    Cdg,
    Mad,
    Ewr,
    Ord,
    Sjc,
    Lax,
    Dfw,
    Gru,
    Nrt,
    Sin,
    Syd,
    Yyz,
    Bom,
    Jnb,
}

impl FlyRegion {
    pub const ALL: [Self; 18] = [
        Self::Ams,
        Self::Iad,
        Self::Fra,
        Self::Lhr,
        Self::Cdg,
        Self::Mad,
        Self::Ewr,
        Self::Ord,
        Self::Sjc,
        Self::Lax,
        Self::Dfw,
        Self::Gru,
        Self::Nrt,
        Self::Sin,
        Self::Syd,
        Self::Yyz,
        Self::Bom,
        Self::Jnb,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::Ams => "ams",
            Self::Iad => "iad",
            Self::Fra => "fra",
            Self::Lhr => "lhr",
            Self::Cdg => "cdg",
            Self::Mad => "mad",
            Self::Ewr => "ewr",
            Self::Ord => "ord",
            Self::Sjc => "sjc",
            Self::Lax => "lax",
            Self::Dfw => "dfw",
            Self::Gru => "gru",
            Self::Nrt => "nrt",
            Self::Sin => "sin",
            Self::Syd => "syd",
            Self::Yyz => "yyz",
            Self::Bom => "bom",
            Self::Jnb => "jnb",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Ams => "Amsterdam, Netherlands",
            Self::Iad => "Ashburn, Virginia (US)",
            Self::Fra => "Frankfurt, Germany",
            Self::Lhr => "London, United Kingdom",
            Self::Cdg => "Paris, France",
            Self::Mad => "Madrid, Spain",
            Self::Ewr => "Secaucus, New Jersey (US)",
            Self::Ord => "Chicago, Illinois (US)",
            Self::Sjc => "San Jose, California (US)",
            Self::Lax => "Los Angeles, California (US)",
            Self::Dfw => "Dallas, Texas (US)",
            Self::Gru => "São Paulo, Brazil",
            Self::Nrt => "Tokyo, Japan",
            Self::Sin => "Singapore",
            Self::Syd => "Sydney, Australia",
            Self::Yyz => "Toronto, Canada",
            Self::Bom => "Mumbai, India",
            Self::Jnb => "Johannesburg, South Africa",
        }
    }

    pub const fn suggested_jurisdiction(self) -> ComplianceJurisdiction {
        match self {
            Self::Ams | Self::Fra | Self::Cdg | Self::Mad => ComplianceJurisdiction::EuEea,
            Self::Lhr => ComplianceJurisdiction::Uk,
            Self::Sjc | Self::Lax => ComplianceJurisdiction::UsCa,
            Self::Gru => ComplianceJurisdiction::Br,
            Self::Nrt => ComplianceJurisdiction::Jp,
            Self::Yyz => ComplianceJurisdiction::Ca,
            Self::Iad
            | Self::Ewr
            | Self::Ord
            | Self::Dfw
            | Self::Sin
            | Self::Syd
            | Self::Bom
            | Self::Jnb => ComplianceJurisdiction::GlobalStrict,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ams" => Some(Self::Ams),
            "iad" => Some(Self::Iad),
            "fra" => Some(Self::Fra),
            "lhr" => Some(Self::Lhr),
            "cdg" => Some(Self::Cdg),
            "mad" => Some(Self::Mad),
            "ewr" => Some(Self::Ewr),
            "ord" => Some(Self::Ord),
            "sjc" => Some(Self::Sjc),
            "lax" => Some(Self::Lax),
            "dfw" => Some(Self::Dfw),
            "gru" => Some(Self::Gru),
            "nrt" => Some(Self::Nrt),
            "sin" => Some(Self::Sin),
            "syd" => Some(Self::Syd),
            "yyz" => Some(Self::Yyz),
            "bom" => Some(Self::Bom),
            "jnb" => Some(Self::Jnb),
            _ => None,
        }
    }

    pub fn all_info() -> Vec<FlyRegionInfo> {
        Self::ALL
            .iter()
            .map(|&region| FlyRegionInfo {
                code: region.code().to_owned(),
                display_name: region.display_name().to_owned(),
                suggested_jurisdiction: region.suggested_jurisdiction(),
            })
            .collect()
    }
}

/// Descriptive metadata for a Fly.io region returned by deployment defaults APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyRegionInfo {
    pub code: String,
    pub display_name: String,
    pub suggested_jurisdiction: ComplianceJurisdiction,
}

/// Supported blob storage backends for Fly.io deployment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployBlobBackend {
    #[default]
    LocalFs,
    S3,
}

impl DeployBlobBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalFs => "local_fs",
            Self::S3 => "s3",
        }
    }
}

/// Supported S3-compatible object storage providers for Fly.io deployments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployS3Provider {
    #[default]
    Tigris,
    AwsS3,
    CloudflareR2,
    CustomS3,
}

impl DeployS3Provider {
    pub const ALL: [Self; 4] = [
        Self::Tigris,
        Self::AwsS3,
        Self::CloudflareR2,
        Self::CustomS3,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tigris => "tigris",
            Self::AwsS3 => "aws_s3",
            Self::CloudflareR2 => "cloudflare_r2",
            Self::CustomS3 => "custom_s3",
        }
    }

    /// Returns the exact `--s3-provider` flag value accepted by `scripts/fly-deploy.sh`.
    pub const fn script_flag_value(self) -> &'static str {
        match self {
            Self::Tigris => "tigris",
            Self::AwsS3 => "aws_s3",
            Self::CloudflareR2 | Self::CustomS3 => "r2_custom",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Tigris => "Fly.io Tigris (Native S3)",
            Self::AwsS3 => "Amazon S3",
            Self::CloudflareR2 => "Cloudflare R2",
            Self::CustomS3 => "Custom S3-Compatible (MinIO / Backblaze B2 / Scaleway)",
        }
    }

    pub fn all_info() -> Vec<DeployS3ProviderInfo> {
        Self::ALL
            .iter()
            .map(|&provider| DeployS3ProviderInfo {
                id: provider,
                code: provider.as_str().to_owned(),
                display_name: provider.display_name().to_owned(),
                auto_provisioned: matches!(provider, Self::Tigris),
                requires_endpoint_url: matches!(provider, Self::CloudflareR2 | Self::CustomS3),
            })
            .collect()
    }
}

/// Descriptive metadata for a supported S3 provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployS3ProviderInfo {
    pub id: DeployS3Provider,
    pub code: String,
    pub display_name: String,
    pub auto_provisioned: bool,
    pub requires_endpoint_url: bool,
}

/// Supported email delivery providers for Fly.io deployments (production-safe only; no `file_capture`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployEmailProvider {
    #[default]
    Noop,
    Smtp,
    Resend,
    SendGrid,
    Mailgun,
}

impl DeployEmailProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Noop => "noop",
            Self::Smtp => "smtp",
            Self::Resend => "resend",
            Self::SendGrid => "sendgrid",
            Self::Mailgun => "mailgun",
        }
    }
}

/// Validated Fly.io `auto_stop_machines` policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlyAutoStopMode {
    #[default]
    Off,
    Stop,
}

impl FlyAutoStopMode {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "stop" => Ok(Self::Stop),
            other => Err(DomainError::Validation(format!(
                "auto_stop_machines must be 'off' or 'stop' (got '{other}')"
            ))),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Stop => "stop",
        }
    }
}

/// Secret requirement emitted alongside a deployment plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlySecretRequirement {
    pub name: String,
    pub required: bool,
    pub category: String,
    pub description_key: String,
    pub how_to_obtain_key: String,
}

/// Validated S3 configuration attached to a [`FlyDeployPlan`] when `blob_backend == S3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyS3Plan {
    pub provider: DeployS3Provider,
    pub bucket: Option<String>,
    pub region: String,
    pub endpoint_url: Option<String>,
    pub prefix: String,
    pub force_path_style: bool,
    pub auto_provisioned_by_tigris: bool,
}

/// Copy-pasteable CLI commands rendered from a validated [`FlyDeployPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyCliCommands {
    pub deploy_script_cmd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fly_storage_cmd: Option<String>,
    pub fly_secrets_cmd: String,
    pub fly_deploy_cmd: String,
}

/// Unvalidated deployment parameters submitted by an operator or UI form.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlyDeployRequest {
    pub app_name: String,
    pub primary_region: FlyRegion,
    #[serde(default = "default_volume_size_gb")]
    pub volume_size_gb: u32,
    #[serde(default = "default_vm_memory_mb")]
    pub vm_memory_mb: u32,
    #[serde(default = "default_auto_stop_machines")]
    pub auto_stop_machines: String,
    #[serde(default)]
    pub blob_backend: DeployBlobBackend,
    #[serde(default)]
    pub s3_provider: Option<DeployS3Provider>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_endpoint_url: Option<String>,
    #[serde(default)]
    pub s3_prefix: Option<String>,
    #[serde(default)]
    pub s3_force_path_style: bool,
    #[serde(default)]
    pub email_provider: DeployEmailProvider,
    #[serde(default)]
    pub compliance_jurisdiction: Option<ComplianceJurisdiction>,
    #[serde(default = "default_max_single_asset_bytes")]
    pub max_single_asset_bytes: u64,
    #[serde(default = "default_max_group_bytes")]
    pub max_group_bytes: u64,
    #[serde(default = "default_user_quota_bytes")]
    pub default_user_quota_bytes: u64,
    #[serde(default)]
    pub admin_emails: Vec<String>,
    #[serde(default)]
    pub custom_domain: Option<String>,
}

const fn default_volume_size_gb() -> u32 {
    5
}
const fn default_vm_memory_mb() -> u32 {
    512
}
fn default_auto_stop_machines() -> String {
    "off".into()
}
const fn default_max_single_asset_bytes() -> u64 {
    DEFAULT_MAX_SINGLE_ASSET_BYTES
}
const fn default_max_group_bytes() -> u64 {
    DEFAULT_MAX_GROUP_BYTES
}
const fn default_user_quota_bytes() -> u64 {
    DEFAULT_USER_QUOTA_BYTES
}

/// Validated, production-hardened Fly.io deployment plan.
///
/// Guarantees:
/// - Single-machine encrypted volume invariant (`machine_count == 1`, `ha == false`)
/// - HTTPS & `Secure` cookies enforced (`force_https == true`, `secure_cookies == true`)
/// - Dev email capture API unconditionally disabled (`dev_email_api_enabled == false`)
/// - All interpolated fields strictly validated & TOML-safe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlyDeployPlan {
    pub app_name: FlyAppName,
    pub primary_region: FlyRegion,
    pub volume_name: String,
    pub volume_mount_path: String,
    pub volume_size_gb: u32,
    pub vm_memory_mb: u32,
    pub auto_stop_machines: FlyAutoStopMode,
    pub machine_count: u8,
    pub ha: bool,
    pub force_https: bool,
    pub secure_cookies: bool,
    pub dev_email_api_enabled: bool,
    pub internal_port: u16,
    pub blob_backend: DeployBlobBackend,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3: Option<FlyS3Plan>,
    pub email_provider: DeployEmailProvider,
    pub compliance_jurisdiction: ComplianceJurisdiction,
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub default_user_quota_bytes: u64,
    pub admin_emails: Vec<Email>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_domain: Option<String>,
    pub public_base_url: String,
    pub oauth_redirect_uri: String,
    pub required_secrets: Vec<FlySecretRequirement>,
}

impl FlyDeployPlan {
    /// Validates a [`FlyDeployRequest`] against all Fly.io safety, memory, quota,
    /// S3, and injection-prevention invariants, producing an immutable [`FlyDeployPlan`].
    pub fn from_request(req: FlyDeployRequest) -> Result<Self, DomainError> {
        let app_name = FlyAppName::parse(&req.app_name)?;

        if !(FLY_MIN_VOLUME_SIZE_GB..=FLY_MAX_VOLUME_SIZE_GB).contains(&req.volume_size_gb) {
            return Err(DomainError::Validation(format!(
                "volume_size_gb must be between {FLY_MIN_VOLUME_SIZE_GB} and {FLY_MAX_VOLUME_SIZE_GB} GB"
            )));
        }

        if !FLY_ALLOWED_MEMORY_MB.contains(&req.vm_memory_mb) {
            return Err(DomainError::Validation(
                "vm_memory_mb must be one of 256, 512, 1024, or 2048".into(),
            ));
        }

        if req.max_single_asset_bytes == 0 {
            return Err(DomainError::Validation(
                "max_single_asset_bytes must be greater than 0".into(),
            ));
        }
        if req.max_group_bytes < req.max_single_asset_bytes {
            return Err(DomainError::Validation(
                "max_group_bytes must be greater than or equal to max_single_asset_bytes".into(),
            ));
        }
        if req.default_user_quota_bytes < req.max_group_bytes {
            return Err(DomainError::Validation(
                "default_user_quota_bytes must be greater than or equal to max_group_bytes".into(),
            ));
        }

        if req.max_group_bytes > FLY_MEMORY_FLOOR_GROUP_THRESHOLD_BYTES && req.vm_memory_mb < 512 {
            return Err(DomainError::Validation(
                "vm_memory_mb must be at least 512 MB when max_group_bytes exceeds 64 MiB".into(),
            ));
        }

        let auto_stop_machines = FlyAutoStopMode::parse(&req.auto_stop_machines)?;

        let custom_domain = match req.custom_domain.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(validate_custom_domain(raw)?),
            _ => None,
        };

        let mut seen_emails = HashSet::new();
        let mut admin_emails = Vec::with_capacity(req.admin_emails.len());
        for raw in &req.admin_emails {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let email = Email::parse(trimmed)?;
            if seen_emails.insert(email.as_str().to_owned()) {
                admin_emails.push(email);
            }
        }

        let s3 = match req.blob_backend {
            DeployBlobBackend::LocalFs => None,
            DeployBlobBackend::S3 => Some(validate_s3_plan(
                req.s3_provider.unwrap_or(DeployS3Provider::Tigris),
                req.s3_bucket.as_deref(),
                req.s3_region.as_deref(),
                req.s3_endpoint_url.as_deref(),
                req.s3_prefix.as_deref(),
                req.s3_force_path_style,
            )?),
        };

        let compliance_jurisdiction = req
            .compliance_jurisdiction
            .unwrap_or_else(|| req.primary_region.suggested_jurisdiction());

        let public_base_url = match &custom_domain {
            Some(domain) => format!("https://{domain}"),
            None => format!("https://{}.fly.dev", app_name.as_str()),
        };
        let oauth_redirect_uri = format!("{public_base_url}/auth/callback");

        let required_secrets = compute_required_secrets(s3.as_ref(), req.email_provider);

        Ok(Self {
            app_name,
            primary_region: req.primary_region,
            volume_name: FLY_DEFAULT_VOLUME_NAME.to_owned(),
            volume_mount_path: FLY_DEFAULT_MOUNT_PATH.to_owned(),
            volume_size_gb: req.volume_size_gb,
            vm_memory_mb: req.vm_memory_mb,
            auto_stop_machines,
            machine_count: 1,
            ha: false,
            force_https: true,
            secure_cookies: true,
            dev_email_api_enabled: false,
            internal_port: FLY_INTERNAL_PORT,
            blob_backend: req.blob_backend,
            s3,
            email_provider: req.email_provider,
            compliance_jurisdiction,
            max_single_asset_bytes: req.max_single_asset_bytes,
            max_group_bytes: req.max_group_bytes,
            default_user_quota_bytes: req.default_user_quota_bytes,
            admin_emails,
            custom_domain,
            public_base_url,
            oauth_redirect_uri,
            required_secrets,
        })
    }

    /// Renders a sanitized, production-hardened `fly.toml` configuration.
    /// Every interpolated string is strictly validated and escaped so TOML injection is impossible.
    pub fn render_fly_toml(&self) -> String {
        let mut out = String::with_capacity(1280);
        out.push_str("# Generated by Distribuk Fly.io Deployment Planner\n");
        out.push_str(
            "# Hybrid Post-Quantum encryption (ML-KEM-1024 + X25519 + AES-256-GCM + ML-DSA-65)\n",
        );
        out.push_str("# Zero-database plain-file storage on a single encrypted Fly volume (ha=false)\n");
        out.push_str(&format!(
            "app = \"{}\"\n",
            toml_escape_basic_string(self.app_name.as_str())
        ));
        out.push_str(&format!(
            "primary_region = \"{}\"\n\n",
            toml_escape_basic_string(self.primary_region.code())
        ));

        out.push_str("[build]\n");
        out.push_str("  dockerfile = \"Dockerfile\"\n\n");

        out.push_str("[env]\n");
        out.push_str(&format!(
            "  DISTRIBUK_BIND_ADDR = \"0.0.0.0:{}\"\n",
            self.internal_port
        ));
        out.push_str(&format!(
            "  DISTRIBUK_DATA_DIR = \"{}\"\n",
            toml_escape_basic_string(&self.volume_mount_path)
        ));
        out.push_str("  DISTRIBUK_FRONTEND_DIR = \"/app/frontend\"\n");
        out.push_str(&format!(
            "  DISTRIBUK_PUBLIC_BASE_URL = \"{}\"\n",
            toml_escape_basic_string(&self.public_base_url)
        ));
        out.push_str("  DISTRIBUK_SECURE_COOKIES = \"true\"\n");
        out.push_str("  DISTRIBUK_ENABLE_DEV_EMAIL_API = \"false\"\n");
        out.push_str(&format!(
            "  DISTRIBUK_TRUSTED_PROXIES = \"{FLY_TRUSTED_PROXIES}\"\n"
        ));
        out.push_str(&format!(
            "  DISTRIBUK_BLOB_BACKEND = \"{}\"\n",
            self.blob_backend.as_str()
        ));

        if let Some(s3) = &self.s3 {
            out.push_str(&format!(
                "  DISTRIBUK_S3_REGION = \"{}\"\n",
                toml_escape_basic_string(&s3.region)
            ));
            if let Some(endpoint) = &s3.endpoint_url {
                out.push_str(&format!(
                    "  DISTRIBUK_S3_ENDPOINT_URL = \"{}\"\n",
                    toml_escape_basic_string(endpoint)
                ));
            }
            if !s3.prefix.is_empty() {
                out.push_str(&format!(
                    "  DISTRIBUK_S3_PREFIX = \"{}\"\n",
                    toml_escape_basic_string(&s3.prefix)
                ));
            }
            if s3.force_path_style {
                out.push_str("  DISTRIBUK_S3_FORCE_PATH_STYLE = \"true\"\n");
            }
        }

        out.push_str(&format!(
            "  DISTRIBUK_EMAIL_PROVIDER = \"{}\"\n",
            self.email_provider.as_str()
        ));
        out.push_str(&format!(
            "  DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION = \"{}\"\n",
            self.compliance_jurisdiction.as_str()
        ));
        out.push_str(&format!(
            "  DISTRIBUK_MAX_SINGLE_ASSET_BYTES = \"{}\"\n",
            self.max_single_asset_bytes
        ));
        out.push_str(&format!(
            "  DISTRIBUK_MAX_GROUP_BYTES = \"{}\"\n",
            self.max_group_bytes
        ));
        out.push_str(&format!(
            "  DISTRIBUK_DEFAULT_USER_QUOTA_BYTES = \"{}\"\n",
            self.default_user_quota_bytes
        ));
        if !self.admin_emails.is_empty() {
            let joined: Vec<&str> = self.admin_emails.iter().map(Email::as_str).collect();
            out.push_str(&format!(
                "  DISTRIBUK_ADMIN_EMAILS = \"{}\"\n",
                toml_escape_basic_string(&joined.join(","))
            ));
        }

        out.push('\n');
        out.push_str("[[mounts]]\n");
        out.push_str(&format!(
            "  source = \"{}\"\n",
            toml_escape_basic_string(&self.volume_name)
        ));
        out.push_str(&format!(
            "  destination = \"{}\"\n",
            toml_escape_basic_string(&self.volume_mount_path)
        ));
        out.push_str(&format!("  initial_size = \"{}gb\"\n\n", self.volume_size_gb));

        let min_running = match self.auto_stop_machines {
            FlyAutoStopMode::Off => 1,
            FlyAutoStopMode::Stop => 0,
        };
        out.push_str("[http_service]\n");
        out.push_str(&format!("  internal_port = {}\n", self.internal_port));
        out.push_str("  force_https = true\n");
        out.push_str(&format!(
            "  auto_stop_machines = \"{}\"\n",
            self.auto_stop_machines.as_str()
        ));
        out.push_str("  auto_start_machines = true\n");
        out.push_str(&format!("  min_machines_running = {min_running}\n\n"));

        out.push_str("  [[http_service.checks]]\n");
        out.push_str("    grace_period = \"10s\"\n");
        out.push_str("    interval = \"30s\"\n");
        out.push_str("    method = \"GET\"\n");
        out.push_str("    timeout = \"5s\"\n");
        out.push_str("    path = \"/api/health\"\n\n");

        out.push_str("[[vm]]\n");
        out.push_str(&format!("  memory = \"{}mb\"\n", self.vm_memory_mb));
        out.push_str("  cpu_kind = \"shared\"\n");
        out.push_str("  cpus = 1\n");

        out
    }

    /// Renders exact, shell-safe CLI commands for scripted and manual Fly.io deployment.
    pub fn render_cli_commands(&self) -> FlyCliCommands {
        let app = self.app_name.as_str();
        let region = self.primary_region.code();

        let mut script_parts = vec![
            "./scripts/fly-deploy.sh".to_owned(),
            format!("--app {app}"),
            format!("--region {region}"),
            format!("--volume-gb {}", self.volume_size_gb),
            format!("--blob-backend {}", self.blob_backend.as_str()),
            format!("--email-provider {}", self.email_provider.as_str()),
            format!(
                "--compliance-jurisdiction {}",
                self.compliance_jurisdiction.as_str()
            ),
        ];
        if let Some(s3) = &self.s3 {
            script_parts.push(format!("--s3-provider {}", s3.provider.script_flag_value()));
            if let Some(bucket) = &s3.bucket {
                script_parts.push(format!("--s3-bucket {bucket}"));
            }
            if !s3.region.is_empty() {
                script_parts.push(format!("--s3-region {}", s3.region));
            }
            if let Some(endpoint) = &s3.endpoint_url {
                script_parts.push(format!("--s3-endpoint-url '{endpoint}'"));
            }
            if !s3.prefix.is_empty() {
                script_parts.push(format!("--s3-prefix '{}'", s3.prefix));
            }
            if s3.force_path_style {
                script_parts.push("--s3-force-path-style true".to_owned());
            }
        }
        if let Some(domain) = &self.custom_domain {
            script_parts.push(format!("--public-base-url https://{domain}"));
        }
        script_parts.push("--config fly.toml".to_owned());
        let deploy_script_cmd = script_parts.join(" ");

        let fly_storage_cmd = self.s3.as_ref().and_then(|s3| {
            if s3.auto_provisioned_by_tigris {
                Some(format!("fly storage create --app {app}"))
            } else {
                None
            }
        });

        let manual_secret_pairs: Vec<String> = self
            .required_secrets
            .iter()
            .filter(|s| s.required)
            .filter(|s| {
                // Tigris secrets are auto-injected by `fly storage create --app <app>`.
                !(self.s3.as_ref().is_some_and(|cfg| cfg.auto_provisioned_by_tigris)
                    && matches!(
                        s.name.as_str(),
                        "BUCKET_NAME"
                            | "AWS_ENDPOINT_URL_S3"
                            | "AWS_ACCESS_KEY_ID"
                            | "AWS_SECRET_ACCESS_KEY"
                    ))
            })
            .map(|s| {
                if s.name == "DISTRIBUK_S3_BUCKET"
                    && let Some(bucket) = self.s3.as_ref().and_then(|cfg| cfg.bucket.as_deref())
                {
                    return format!("DISTRIBUK_S3_BUCKET=\"{bucket}\"");
                }
                format!("{}=\"<YOUR_{}>\"", s.name, s.name)
            })
            .collect();

        let fly_secrets_cmd = format!(
            "fly secrets set --app {app} {}",
            manual_secret_pairs.join(" ")
        );

        let fly_deploy_cmd = format!("fly deploy --app {app} --ha=false --config fly.toml");

        FlyCliCommands {
            deploy_script_cmd,
            fly_storage_cmd,
            fly_secrets_cmd,
            fly_deploy_cmd,
        }
    }
}

fn validate_custom_domain(raw: &str) -> Result<String, DomainError> {
    let lower = raw.to_ascii_lowercase();
    if lower.len() < 4 || lower.len() > 253 {
        return Err(DomainError::Validation(
            "custom_domain must be between 4 and 253 characters".into(),
        ));
    }
    if lower.contains("://")
        || lower.contains('/')
        || lower.contains(':')
        || lower.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(DomainError::Validation(
            "custom_domain must be a bare hostname (e.g. share.example.com) without scheme, port, or path".into(),
        ));
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainError::Validation(
            "custom_domain must include a top-level domain (e.g. share.example.com)".into(),
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(DomainError::Validation(
                "each label in custom_domain must be between 1 and 63 characters".into(),
            ));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(DomainError::Validation(
                "each custom_domain label must start and end with an ASCII letter or digit".into(),
            ));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(DomainError::Validation(
                "custom_domain may contain only ASCII letters, digits, hyphens, and dots".into(),
            ));
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(DomainError::Validation(
            "custom_domain top-level domain must be at least 2 ASCII letters".into(),
        ));
    }
    Ok(lower)
}

fn validate_s3_plan(
    provider: DeployS3Provider,
    raw_bucket: Option<&str>,
    raw_region: Option<&str>,
    raw_endpoint: Option<&str>,
    raw_prefix: Option<&str>,
    force_path_style: bool,
) -> Result<FlyS3Plan, DomainError> {
    let prefix = match raw_prefix.map(str::trim) {
        Some(p) if !p.is_empty() => validate_s3_prefix(p)?,
        _ => "distribuk/".to_owned(),
    };

    match provider {
        DeployS3Provider::Tigris => {
            let bucket = match raw_bucket.map(str::trim) {
                Some(b) if !b.is_empty() => Some(validate_s3_bucket(b)?),
                _ => None,
            };
            let endpoint_url = match raw_endpoint.map(str::trim) {
                Some(e) if !e.is_empty() => Some(validate_s3_endpoint_url(e)?),
                _ => None,
            };
            Ok(FlyS3Plan {
                provider,
                bucket,
                region: "auto".to_owned(),
                endpoint_url,
                prefix,
                force_path_style,
                auto_provisioned_by_tigris: true,
            })
        }
        DeployS3Provider::AwsS3 => {
            let bucket = raw_bucket
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DomainError::Validation("s3_bucket is required for AWS S3 deployments".into())
                })?;
            let bucket = validate_s3_bucket(bucket)?;
            let region = match raw_region.map(str::trim) {
                Some(r) if !r.is_empty() => validate_s3_region(r)?,
                _ => "us-east-1".to_owned(),
            };
            let endpoint_url = match raw_endpoint.map(str::trim) {
                Some(e) if !e.is_empty() => Some(validate_s3_endpoint_url(e)?),
                _ => None,
            };
            Ok(FlyS3Plan {
                provider,
                bucket: Some(bucket),
                region,
                endpoint_url,
                prefix,
                force_path_style,
                auto_provisioned_by_tigris: false,
            })
        }
        DeployS3Provider::CloudflareR2 | DeployS3Provider::CustomS3 => {
            let provider_label = provider.display_name();
            let bucket = raw_bucket
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DomainError::Validation(format!(
                        "s3_bucket is required for {provider_label} deployments"
                    ))
                })?;
            let bucket = validate_s3_bucket(bucket)?;
            let endpoint = raw_endpoint
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    DomainError::Validation(format!(
                        "s3_endpoint_url (https://...) is required for {provider_label} deployments"
                    ))
                })?;
            let endpoint_url = validate_s3_endpoint_url(endpoint)?;
            let default_region = match provider {
                DeployS3Provider::CloudflareR2 => "auto",
                _ => "us-east-1",
            };
            let region = match raw_region.map(str::trim) {
                Some(r) if !r.is_empty() => validate_s3_region(r)?,
                _ => default_region.to_owned(),
            };
            Ok(FlyS3Plan {
                provider,
                bucket: Some(bucket),
                region,
                endpoint_url: Some(endpoint_url),
                prefix,
                force_path_style,
                auto_provisioned_by_tigris: false,
            })
        }
    }
}

fn validate_s3_bucket(raw: &str) -> Result<String, DomainError> {
    if raw.len() < 3 || raw.len() > 63 {
        return Err(DomainError::Validation(
            "s3_bucket must be between 3 and 63 characters".into(),
        ));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(DomainError::Validation(
            "s3_bucket must start with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(DomainError::Validation(
            "s3_bucket must end with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
    {
        return Err(DomainError::Validation(
            "s3_bucket may contain only lowercase ASCII letters, digits, dots, and hyphens".into(),
        ));
    }
    if raw.contains("..") || raw.contains(".-") || raw.contains("-.") {
        return Err(DomainError::Validation(
            "s3_bucket must not contain consecutive dots or adjacent dot/hyphen pairs".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_s3_region(raw: &str) -> Result<String, DomainError> {
    if raw.len() < 2 || raw.len() > 64 {
        return Err(DomainError::Validation(
            "s3_region must be between 2 and 64 characters".into(),
        ));
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(DomainError::Validation(
            "s3_region must start with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(DomainError::Validation(
            "s3_region must end with a lowercase ASCII letter or digit".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(DomainError::Validation(
            "s3_region may contain only lowercase ASCII letters, digits, and hyphens".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_s3_endpoint_url(raw: &str) -> Result<String, DomainError> {
    if raw.len() > 256 {
        return Err(DomainError::Validation(
            "s3_endpoint_url must be 256 characters or fewer".into(),
        ));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(DomainError::Validation(
            "s3_endpoint_url must start with 'https://'".into(),
        ));
    };
    if rest.is_empty() {
        return Err(DomainError::Validation(
            "s3_endpoint_url must include a valid host after 'https://'".into(),
        ));
    }
    if raw.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '"' | '\'' | '\\' | '`' | '$' | ';' | '|' | '&' | '<' | '>')
    }) {
        return Err(DomainError::Validation(
            "s3_endpoint_url contains forbidden characters".into(),
        ));
    }
    let (host_port, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, Some(p)),
        None => (rest, None),
    };
    if host_port.is_empty()
        || !host_port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err(DomainError::Validation(
            "s3_endpoint_url contains an invalid hostname".into(),
        ));
    }
    if let Some(p) = path
        && (p.contains("..")
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')))
    {
        return Err(DomainError::Validation(
            "s3_endpoint_url contains an invalid path".into(),
        ));
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn validate_s3_prefix(raw: &str) -> Result<String, DomainError> {
    if raw.len() > 128 {
        return Err(DomainError::Validation(
            "s3_prefix must be 128 characters or fewer".into(),
        ));
    }
    if raw.starts_with('/') || raw.contains("..") {
        return Err(DomainError::Validation(
            "s3_prefix must not start with '/' or contain '..'".into(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    {
        return Err(DomainError::Validation(
            "s3_prefix may contain only ASCII letters, digits, '.', '_', '-', and '/'".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn compute_required_secrets(
    s3: Option<&FlyS3Plan>,
    email_provider: DeployEmailProvider,
) -> Vec<FlySecretRequirement> {
    let mut secrets = vec![
        FlySecretRequirement {
            name: "DISTRIBUK_GOOGLE_CLIENT_ID".into(),
            required: true,
            category: "oauth".into(),
            description_key: "deploy.secret.google_client_id.desc".into(),
            how_to_obtain_key: "deploy.secret.google_client_id.obtain".into(),
        },
        FlySecretRequirement {
            name: "DISTRIBUK_GOOGLE_CLIENT_SECRET".into(),
            required: true,
            category: "oauth".into(),
            description_key: "deploy.secret.google_client_secret.desc".into(),
            how_to_obtain_key: "deploy.secret.google_client_secret.obtain".into(),
        },
    ];

    if let Some(s3_cfg) = s3 {
        if s3_cfg.auto_provisioned_by_tigris {
            secrets.extend([
                FlySecretRequirement {
                    name: "BUCKET_NAME".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.tigris_bucket.desc".into(),
                    how_to_obtain_key: "deploy.secret.tigris_bucket.obtain".into(),
                },
                FlySecretRequirement {
                    name: "AWS_ENDPOINT_URL_S3".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.tigris_endpoint.desc".into(),
                    how_to_obtain_key: "deploy.secret.tigris_endpoint.obtain".into(),
                },
                FlySecretRequirement {
                    name: "AWS_ACCESS_KEY_ID".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.tigris_access_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.tigris_access_key.obtain".into(),
                },
                FlySecretRequirement {
                    name: "AWS_SECRET_ACCESS_KEY".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.tigris_secret_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.tigris_secret_key.obtain".into(),
                },
            ]);
        } else {
            secrets.extend([
                FlySecretRequirement {
                    name: "DISTRIBUK_S3_BUCKET".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.s3_bucket.desc".into(),
                    how_to_obtain_key: "deploy.secret.s3_bucket.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_S3_ACCESS_KEY_ID".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.s3_access_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.s3_access_key.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_S3_SECRET_ACCESS_KEY".into(),
                    required: true,
                    category: "storage".into(),
                    description_key: "deploy.secret.s3_secret_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.s3_secret_key.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_S3_SESSION_TOKEN".into(),
                    required: false,
                    category: "storage".into(),
                    description_key: "deploy.secret.s3_session_token.desc".into(),
                    how_to_obtain_key: "deploy.secret.s3_session_token.obtain".into(),
                },
            ]);
        }
    }

    match email_provider {
        DeployEmailProvider::Noop => {}
        DeployEmailProvider::Resend => {
            secrets.extend([
                FlySecretRequirement {
                    name: "DISTRIBUK_EMAIL_FROM".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.email_from.desc".into(),
                    how_to_obtain_key: "deploy.secret.email_from.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_RESEND_API_KEY".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.resend_api_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.resend_api_key.obtain".into(),
                },
            ]);
        }
        DeployEmailProvider::SendGrid => {
            secrets.extend([
                FlySecretRequirement {
                    name: "DISTRIBUK_EMAIL_FROM".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.email_from.desc".into(),
                    how_to_obtain_key: "deploy.secret.email_from.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SENDGRID_API_KEY".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.sendgrid_api_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.sendgrid_api_key.obtain".into(),
                },
            ]);
        }
        DeployEmailProvider::Mailgun => {
            secrets.extend([
                FlySecretRequirement {
                    name: "DISTRIBUK_EMAIL_FROM".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.email_from.desc".into(),
                    how_to_obtain_key: "deploy.secret.email_from.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_MAILGUN_API_KEY".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.mailgun_api_key.desc".into(),
                    how_to_obtain_key: "deploy.secret.mailgun_api_key.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_MAILGUN_DOMAIN".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.mailgun_domain.desc".into(),
                    how_to_obtain_key: "deploy.secret.mailgun_domain.obtain".into(),
                },
            ]);
        }
        DeployEmailProvider::Smtp => {
            secrets.extend([
                FlySecretRequirement {
                    name: "DISTRIBUK_EMAIL_FROM".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.email_from.desc".into(),
                    how_to_obtain_key: "deploy.secret.email_from.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SMTP_HOST".into(),
                    required: true,
                    category: "email".into(),
                    description_key: "deploy.secret.smtp_host.desc".into(),
                    how_to_obtain_key: "deploy.secret.smtp_host.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SMTP_PORT".into(),
                    required: false,
                    category: "email".into(),
                    description_key: "deploy.secret.smtp_port.desc".into(),
                    how_to_obtain_key: "deploy.secret.smtp_port.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SMTP_USERNAME".into(),
                    required: false,
                    category: "email".into(),
                    description_key: "deploy.secret.smtp_username.desc".into(),
                    how_to_obtain_key: "deploy.secret.smtp_username.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SMTP_PASSWORD".into(),
                    required: false,
                    category: "email".into(),
                    description_key: "deploy.secret.smtp_password.desc".into(),
                    how_to_obtain_key: "deploy.secret.smtp_password.obtain".into(),
                },
                FlySecretRequirement {
                    name: "DISTRIBUK_SMTP_TLS_MODE".into(),
                    required: false,
                    category: "email".into(),
                    description_key: "deploy.secret.smtp_tls_mode.desc".into(),
                    how_to_obtain_key: "deploy.secret.smtp_tls_mode.obtain".into(),
                },
            ]);
        }
    }

    secrets
}

/// Returns the complete reference catalog of secrets across all supported Fly.io
/// backend combinations (OAuth2, Tigris, S3, Resend, SendGrid, Mailgun, SMTP).
pub fn all_fly_secret_references() -> Vec<FlySecretRequirement> {
    let mut all = compute_required_secrets(
        Some(&FlyS3Plan {
            provider: DeployS3Provider::Tigris,
            bucket: None,
            region: "auto".into(),
            endpoint_url: None,
            prefix: "distribuk/".into(),
            force_path_style: false,
            auto_provisioned_by_tigris: true,
        }),
        DeployEmailProvider::Noop,
    );

    let mut seen: HashSet<String> = all.iter().map(|s| s.name.clone()).collect();
    let extra_s3 = compute_required_secrets(
        Some(&FlyS3Plan {
            provider: DeployS3Provider::AwsS3,
            bucket: Some("example-bucket".into()),
            region: "us-east-1".into(),
            endpoint_url: None,
            prefix: "distribuk/".into(),
            force_path_style: false,
            auto_provisioned_by_tigris: false,
        }),
        DeployEmailProvider::Noop,
    );
    for s in extra_s3 {
        if seen.insert(s.name.clone()) {
            all.push(s);
        }
    }

    for provider in [
        DeployEmailProvider::Resend,
        DeployEmailProvider::SendGrid,
        DeployEmailProvider::Mailgun,
        DeployEmailProvider::Smtp,
    ] {
        for s in compute_required_secrets(None, provider) {
            if seen.insert(s.name.clone()) {
                all.push(s);
            }
        }
    }

    all
}

/// Escapes TOML basic string characters as defense-in-depth against injection.
fn toml_escape_basic_string(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {}
            c => escaped.push(c),
        }
    }
    escaped
}
