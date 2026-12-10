//! Formal Verification of Distribuk Fly.io Deployment Safety & Security Invariants
//!
//! Aligned 1-to-1 with `crates/distribuk-domain/src/deploy.rs`.
//! Verifies with Verus (`--no-cheating`: zero `assume`, zero `admit`, zero `external_body`):
//! 1. Single-Volume Split-Brain Prevention Theorem:
//!    Distribuk stores PQ-encrypted metadata and the append-only hash-chained audit log
//!    as plain files with `fs2` locks on `/data` (zero database). Any valid Fly.io
//!    deployment MUST enforce `uses_local_encrypted_volume == true`, `machine_count == 1`,
//!    `!ha_enabled`, and `1 <= volume_size_gb <= 500`.
//! 2. Discrete Memory Safety Floor & Quota Hierarchy Theorem:
//!    Every valid Fly.io deployment restricts `vm_memory_mb` to `{256, 512, 1024, 2048}`,
//!    enforces `vm_memory_mb >= 512` whenever `max_group_bytes > 67_108_864` (64 MiB),
//!    and enforces `0 < max_single_asset_bytes <= max_group_bytes <= default_user_quota_bytes`.
//! 3. Production HTTPS & Cookie Hardening Invariant:
//!    Every valid Fly.io deployment enforces `force_https == true`,
//!    `secure_cookies == true`, and `dev_email_api_enabled == false`.
//! 4. S3 Provider & Required Secrets Completeness Theorem (Positive & Negative):
//!    - Exact `EmailProviderKind`: `{ Noop, Smtp, Resend, SendGrid, Mailgun }`
//!    - Exact `S3ProviderKind`: `{ Tigris, AwsS3, CloudflareR2, CustomS3 }`
//!    - `BlobBackendKind::S3` requires `s3_provider.is_some()`.
//!    - `Tigris` auto-provisions bucket & keys via `fly storage create` (manual S3 keys NOT required).
//!    - External S3 (`AwsS3`, `CloudflareR2`, `CustomS3`) requires manual
//!      `has_s3_bucket && has_s3_access_key && has_s3_secret_key`.
//!    - `CloudflareR2` and `CustomS3` additionally require `has_https_s3_endpoint == true`.
//!    - Core secrets (`has_fly_api_token && has_google_client_id && has_google_client_secret`)
//!      and email secrets (when `email_provider != Noop`) are always mandatory.

use vstd::prelude::*;

verus! {

// ============================================================================
// Constants & Domain Types (1-to-1 with `crates/distribuk-domain/src/deploy.rs`)
// ============================================================================

/// Minimum permitted Fly.io encrypted volume size in GiB.
pub const MIN_VOLUME_GB: u64 = 1;

/// Maximum permitted Fly.io encrypted volume size in GiB.
pub const MAX_VOLUME_GB: u64 = 500;

/// Absolute minimum VM memory floor in MiB (`FLY_ALLOWED_MEMORY_MB` minimum).
pub const MIN_VM_MEMORY_MB: u64 = 256;

/// Elevated VM memory floor in MiB required when `max_group_bytes > 64 MiB`.
pub const LARGE_GROUP_VM_MEMORY_MB: u64 = 512;

/// Group bundle size threshold (64 MiB) above which 512 MiB VM RAM is mandatory.
pub const LARGE_GROUP_THRESHOLD_BYTES: u64 = 67_108_864;

/// Blob storage backend selected for the Fly.io deployment (`DeployBlobBackend`).
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum BlobBackendKind {
    /// Encrypted blobs stored alongside metadata on the Fly encrypted `/data` volume.
    Local,
    /// Encrypted blobs stored in S3-compatible object storage.
    S3,
}

/// Supported S3-compatible object storage providers (`DeployS3Provider`).
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum S3ProviderKind {
    /// Fly.io native Tigris S3 (auto-provisioned via `fly storage create`).
    Tigris,
    /// Amazon S3 (manual bucket + credentials).
    AwsS3,
    /// Cloudflare R2 (manual bucket + credentials + HTTPS endpoint URL).
    CloudflareR2,
    /// Custom S3-compatible provider such as MinIO / Backblaze B2 / Scaleway
    /// (manual bucket + credentials + HTTPS endpoint URL).
    CustomS3,
}

/// Production-safe outbound email providers (`DeployEmailProvider`; no `file_capture`).
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum EmailProviderKind {
    Noop,
    Smtp,
    Resend,
    SendGrid,
    Mailgun,
}

/// Boolean presence flags for Fly.io deployment and runtime secrets
/// (secret values themselves are never logged or embedded in specs).
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct FlySecretPresence {
    pub has_fly_api_token: bool,
    pub has_google_client_id: bool,
    pub has_google_client_secret: bool,
    pub has_s3_bucket: bool,
    pub has_s3_access_key: bool,
    pub has_s3_secret_key: bool,
    pub has_email_credentials: bool,
    pub has_email_from: bool,
}

/// Complete declarative Fly.io deployment plan specification for Distribuk.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct FlyDeploySpec {
    pub uses_local_encrypted_volume: bool,
    pub machine_count: u64,
    pub ha_enabled: bool,
    pub volume_size_gb: u64,
    pub vm_memory_mb: u64,
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub default_user_quota_bytes: u64,
    pub force_https: bool,
    pub secure_cookies: bool,
    pub dev_email_api_enabled: bool,
    pub blob_backend: BlobBackendKind,
    pub s3_provider: Option<S3ProviderKind>,
    pub has_https_s3_endpoint: bool,
    pub email_provider: EmailProviderKind,
    pub secrets: FlySecretPresence,
}

/// Structural safety/security validation errors for a `FlyDeploySpec`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum FlyDeployError {
    LocalEncryptedVolumeRequired,
    SplitBrainRiskMultipleMachines,
    SplitBrainRiskHaEnabled,
    VolumeSizeOutOfRange,
    InvalidVmMemoryTier,
    VmMemoryInsufficientForLargeGroup,
    InvalidQuotaHierarchy,
    ForceHttpsRequired,
    SecureCookiesRequired,
    DevEmailApiForbiddenInProduction,
    MissingS3Provider,
    HttpsS3EndpointRequired,
}

/// Full pre-flight deployment readiness errors (spec validation + secret completeness).
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ReadinessError {
    InvalidDeploySpec(FlyDeployError),
    MissingFlyApiToken,
    MissingGoogleOAuthSecrets,
    MissingS3Secrets,
    MissingEmailSecrets,
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Discrete allowed Fly.io VM memory tiers (`FLY_ALLOWED_MEMORY_MB = [256, 512, 1024, 2048]`).
pub open spec fn spec_allowed_vm_memory_mb(mb: u64) -> bool {
    mb == 256 || mb == 512 || mb == 1024 || mb == 2048
}

/// Returns `true` iff the S3 provider requires an explicit HTTPS endpoint URL.
pub open spec fn spec_s3_provider_requires_https_endpoint(provider: S3ProviderKind) -> bool {
    match provider {
        S3ProviderKind::CloudflareR2 | S3ProviderKind::CustomS3 => true,
        S3ProviderKind::Tigris | S3ProviderKind::AwsS3 => false,
    }
}

/// Returns `true` iff the S3 provider requires operator-supplied manual bucket & key secrets
/// (false for `Tigris`, which auto-provisions via `fly storage create`).
pub open spec fn spec_s3_provider_requires_manual_keys(provider: S3ProviderKind) -> bool {
    match provider {
        S3ProviderKind::Tigris => false,
        S3ProviderKind::AwsS3 | S3ProviderKind::CloudflareR2 | S3ProviderKind::CustomS3 => true,
    }
}

/// Single-Volume Split-Brain Prevention predicate:
/// ensures `/data` uses a local encrypted Fly Volume with strictly 1 machine,
/// HA disabled, and a valid volume size in `1..=500` GiB.
pub open spec fn spec_single_volume_safe(spec: FlyDeploySpec) -> bool {
    spec.uses_local_encrypted_volume
        && spec.machine_count == 1
        && !spec.ha_enabled
        && MIN_VOLUME_GB <= spec.volume_size_gb
        && spec.volume_size_gb <= MAX_VOLUME_GB
}

/// Quota hierarchy invariant matching `FlyDeployPlan::from_request`:
/// `0 < max_single_asset_bytes <= max_group_bytes <= default_user_quota_bytes`.
pub open spec fn spec_quota_hierarchy_valid(spec: FlyDeploySpec) -> bool {
    0 < spec.max_single_asset_bytes
        && spec.max_single_asset_bytes <= spec.max_group_bytes
        && spec.max_group_bytes <= spec.default_user_quota_bytes
}

/// Discrete Memory Safety Floor predicate:
/// `vm_memory_mb` is in `{256, 512, 1024, 2048}` (hence `>= 256`), and
/// `vm_memory_mb >= 512` whenever `max_group_bytes > 67_108_864` (64 MiB).
pub open spec fn spec_memory_safe(spec: FlyDeploySpec) -> bool {
    spec_allowed_vm_memory_mb(spec.vm_memory_mb)
        && (spec.max_group_bytes > LARGE_GROUP_THRESHOLD_BYTES
            ==> spec.vm_memory_mb >= LARGE_GROUP_VM_MEMORY_MB)
}

/// Production HTTPS & Cookie Hardening predicate:
/// forces HTTPS, requires `Secure` session cookies, and forbids the dev email capture API.
pub open spec fn spec_production_hardened(spec: FlyDeploySpec) -> bool {
    spec.force_https
        && spec.secure_cookies
        && !spec.dev_email_api_enabled
}

/// Structural S3 provider configuration predicate:
/// - `BlobBackendKind::Local` imposes no S3 provider requirement.
/// - `BlobBackendKind::S3` requires `s3_provider == Some(p)`, and if `p` is
///   `CloudflareR2` or `CustomS3`, requires `has_https_s3_endpoint == true`.
pub open spec fn spec_s3_config_valid(spec: FlyDeploySpec) -> bool {
    match spec.blob_backend {
        BlobBackendKind::Local => true,
        BlobBackendKind::S3 => match spec.s3_provider {
            None => false,
            Some(provider) => {
                spec_s3_provider_requires_https_endpoint(provider) ==> spec.has_https_s3_endpoint
            }
        },
    }
}

/// Complete structural validity predicate for `validate_deploy_spec`.
pub open spec fn spec_deploy_spec_valid(spec: FlyDeploySpec) -> bool {
    spec_single_volume_safe(spec)
        && spec_quota_hierarchy_valid(spec)
        && spec_memory_safe(spec)
        && spec_production_hardened(spec)
        && spec_s3_config_valid(spec)
}

/// Core mandatory secrets required for every Fly.io Distribuk deployment.
pub open spec fn spec_core_secrets_present(secrets: FlySecretPresence) -> bool {
    secrets.has_fly_api_token
        && secrets.has_google_client_id
        && secrets.has_google_client_secret
}

/// Manual S3 bucket & credentials presence predicate (required for external S3 providers).
pub open spec fn spec_s3_manual_secrets_present(secrets: FlySecretPresence) -> bool {
    secrets.has_s3_bucket
        && secrets.has_s3_access_key
        && secrets.has_s3_secret_key
}

/// Email provider secrets required when `email_provider != EmailProviderKind::Noop`.
pub open spec fn spec_email_secrets_present(secrets: FlySecretPresence) -> bool {
    secrets.has_email_credentials
        && secrets.has_email_from
}

/// Complete secrets presence predicate conditioned on the selected backends & S3 provider:
/// - Core secrets always required.
/// - For `BlobBackendKind::S3`:
///     * `Some(Tigris)` => auto-provisioned via `fly storage create` (manual S3 keys NOT required).
///     * `Some(AwsS3 | CloudflareR2 | CustomS3)` => manual S3 bucket & keys REQUIRED.
///     * `None` => invalid (`false`).
/// - For `email_provider != Noop`: email credentials & sender address REQUIRED.
pub open spec fn spec_secrets_complete(spec: FlyDeploySpec) -> bool {
    spec_core_secrets_present(spec.secrets)
        && (match spec.blob_backend {
            BlobBackendKind::Local => true,
            BlobBackendKind::S3 => match spec.s3_provider {
                None => false,
                Some(provider) => {
                    spec_s3_provider_requires_manual_keys(provider)
                        ==> spec_s3_manual_secrets_present(spec.secrets)
                }
            },
        })
        && (spec.email_provider != EmailProviderKind::Noop ==> spec_email_secrets_present(spec.secrets))
}

/// Master Fly.io deployment readiness predicate.
pub open spec fn spec_ready_to_deploy(spec: FlyDeploySpec) -> bool {
    spec_deploy_spec_valid(spec) && spec_secrets_complete(spec)
}

// ============================================================================
// Verified Executable Implementation (`exec fn`)
// ============================================================================

/// Executable discrete VM memory tier check (`{256, 512, 1024, 2048}`).
pub fn is_allowed_vm_memory_mb(mb: u64) -> (allowed: bool)
    ensures
        allowed == spec_allowed_vm_memory_mb(mb),
        allowed ==> mb >= MIN_VM_MEMORY_MB,
{
    mb == 256 || mb == 512 || mb == 1024 || mb == 2048
}

/// Validates all structural Fly.io safety, memory, quota, S3, and hardening invariants.
pub fn validate_deploy_spec(spec: FlyDeploySpec) -> (res: Result<(), FlyDeployError>)
    ensures
        res.is_ok() <==> spec_deploy_spec_valid(spec),
        // Direct executable safety guarantees on `Ok(())`:
        res.is_ok() ==> spec.uses_local_encrypted_volume,
        res.is_ok() ==> (spec.machine_count == 1 && !spec.ha_enabled),
        res.is_ok() ==> (1 <= spec.volume_size_gb && spec.volume_size_gb <= 500),
        res.is_ok() ==> (
            0 < spec.max_single_asset_bytes
                && spec.max_single_asset_bytes <= spec.max_group_bytes
                && spec.max_group_bytes <= spec.default_user_quota_bytes
        ),
        res.is_ok() ==> spec_allowed_vm_memory_mb(spec.vm_memory_mb),
        res.is_ok() ==> spec.vm_memory_mb >= 256,
        res.is_ok() ==> (spec.max_group_bytes > 67_108_864 ==> spec.vm_memory_mb >= 512),
        res.is_ok() ==> (spec.force_https && spec.secure_cookies && !spec.dev_email_api_enabled),
        res.is_ok() ==> spec_s3_config_valid(spec),
        // Precise error classification:
        res == Err(FlyDeployError::LocalEncryptedVolumeRequired) ==> !spec.uses_local_encrypted_volume,
        res == Err(FlyDeployError::SplitBrainRiskMultipleMachines) ==> spec.machine_count != 1,
        res == Err(FlyDeployError::SplitBrainRiskHaEnabled) ==> spec.ha_enabled,
        res == Err(FlyDeployError::VolumeSizeOutOfRange) ==> (spec.volume_size_gb < 1 || spec.volume_size_gb > 500),
        res == Err(FlyDeployError::InvalidQuotaHierarchy) ==> !spec_quota_hierarchy_valid(spec),
        res == Err(FlyDeployError::InvalidVmMemoryTier) ==> !spec_allowed_vm_memory_mb(spec.vm_memory_mb),
        res == Err(FlyDeployError::VmMemoryInsufficientForLargeGroup) ==> (
            spec.max_group_bytes > 67_108_864 && spec.vm_memory_mb < 512
        ),
        res == Err(FlyDeployError::ForceHttpsRequired) ==> !spec.force_https,
        res == Err(FlyDeployError::SecureCookiesRequired) ==> !spec.secure_cookies,
        res == Err(FlyDeployError::DevEmailApiForbiddenInProduction) ==> spec.dev_email_api_enabled,
        res == Err(FlyDeployError::MissingS3Provider) ==> (
            spec.blob_backend == BlobBackendKind::S3 && spec.s3_provider.is_none()
        ),
        res == Err(FlyDeployError::HttpsS3EndpointRequired) ==> (
            spec.blob_backend == BlobBackendKind::S3
                && match spec.s3_provider {
                    Some(p) => spec_s3_provider_requires_https_endpoint(p) && !spec.has_https_s3_endpoint,
                    None => false,
                }
        ),
{
    if !spec.uses_local_encrypted_volume {
        return Err(FlyDeployError::LocalEncryptedVolumeRequired);
    }
    if spec.machine_count != 1 {
        return Err(FlyDeployError::SplitBrainRiskMultipleMachines);
    }
    if spec.ha_enabled {
        return Err(FlyDeployError::SplitBrainRiskHaEnabled);
    }
    if spec.volume_size_gb < MIN_VOLUME_GB || spec.volume_size_gb > MAX_VOLUME_GB {
        return Err(FlyDeployError::VolumeSizeOutOfRange);
    }
    if spec.max_single_asset_bytes == 0
        || spec.max_group_bytes < spec.max_single_asset_bytes
        || spec.default_user_quota_bytes < spec.max_group_bytes
    {
        return Err(FlyDeployError::InvalidQuotaHierarchy);
    }
    if !is_allowed_vm_memory_mb(spec.vm_memory_mb) {
        return Err(FlyDeployError::InvalidVmMemoryTier);
    }
    if spec.max_group_bytes > LARGE_GROUP_THRESHOLD_BYTES
        && spec.vm_memory_mb < LARGE_GROUP_VM_MEMORY_MB
    {
        return Err(FlyDeployError::VmMemoryInsufficientForLargeGroup);
    }
    if !spec.force_https {
        return Err(FlyDeployError::ForceHttpsRequired);
    }
    if !spec.secure_cookies {
        return Err(FlyDeployError::SecureCookiesRequired);
    }
    if spec.dev_email_api_enabled {
        return Err(FlyDeployError::DevEmailApiForbiddenInProduction);
    }
    match spec.blob_backend {
        BlobBackendKind::Local => {}
        BlobBackendKind::S3 => match spec.s3_provider {
            None => return Err(FlyDeployError::MissingS3Provider),
            Some(S3ProviderKind::Tigris) | Some(S3ProviderKind::AwsS3) => {}
            Some(S3ProviderKind::CloudflareR2) | Some(S3ProviderKind::CustomS3) => {
                if !spec.has_https_s3_endpoint {
                    return Err(FlyDeployError::HttpsS3EndpointRequired);
                }
            }
        },
    }
    Ok(())
}

/// Validates that all required deployment & backend secrets are present.
pub fn check_secrets_complete(spec: FlyDeploySpec) -> (res: Result<(), ReadinessError>)
    ensures
        res.is_ok() <==> spec_secrets_complete(spec),
        res == Err(ReadinessError::MissingFlyApiToken) ==> !spec.secrets.has_fly_api_token,
        res == Err(ReadinessError::MissingGoogleOAuthSecrets) ==> (
            !spec.secrets.has_google_client_id || !spec.secrets.has_google_client_secret
        ),
        res == Err(ReadinessError::InvalidDeploySpec(FlyDeployError::MissingS3Provider)) ==> (
            spec.blob_backend == BlobBackendKind::S3 && spec.s3_provider.is_none()
        ),
        res == Err(ReadinessError::MissingS3Secrets) ==> (
            spec.blob_backend == BlobBackendKind::S3
                && match spec.s3_provider {
                    Some(p) => spec_s3_provider_requires_manual_keys(p)
                        && !spec_s3_manual_secrets_present(spec.secrets),
                    None => false,
                }
        ),
        res == Err(ReadinessError::MissingEmailSecrets) ==> (
            spec.email_provider != EmailProviderKind::Noop
                && !spec_email_secrets_present(spec.secrets)
        ),
{
    if !spec.secrets.has_fly_api_token {
        return Err(ReadinessError::MissingFlyApiToken);
    }
    if !spec.secrets.has_google_client_id || !spec.secrets.has_google_client_secret {
        return Err(ReadinessError::MissingGoogleOAuthSecrets);
    }
    match spec.blob_backend {
        BlobBackendKind::Local => {}
        BlobBackendKind::S3 => match spec.s3_provider {
            None => return Err(ReadinessError::InvalidDeploySpec(FlyDeployError::MissingS3Provider)),
            Some(S3ProviderKind::Tigris) => {
                // Tigris bucket & credentials are auto-provisioned via `fly storage create`.
            }
            Some(S3ProviderKind::AwsS3)
            | Some(S3ProviderKind::CloudflareR2)
            | Some(S3ProviderKind::CustomS3) => {
                if !spec.secrets.has_s3_bucket
                    || !spec.secrets.has_s3_access_key
                    || !spec.secrets.has_s3_secret_key
                {
                    return Err(ReadinessError::MissingS3Secrets);
                }
            }
        },
    }
    match spec.email_provider {
        EmailProviderKind::Noop => {}
        EmailProviderKind::Smtp
        | EmailProviderKind::Resend
        | EmailProviderKind::SendGrid
        | EmailProviderKind::Mailgun => {
            if !spec.secrets.has_email_credentials || !spec.secrets.has_email_from {
                return Err(ReadinessError::MissingEmailSecrets);
            }
        }
    }
    Ok(())
}

/// Full structured pre-flight deployment readiness check combining
/// `validate_deploy_spec` and `check_secrets_complete`.
pub fn evaluate_readiness(spec: FlyDeploySpec) -> (res: Result<(), ReadinessError>)
    ensures
        res.is_ok() <==> spec_ready_to_deploy(spec),
{
    match validate_deploy_spec(spec) {
        Ok(()) => {}
        Err(err) => return Err(ReadinessError::InvalidDeploySpec(err)),
    }
    check_secrets_complete(spec)
}

/// Boolean pre-flight readiness gate for executing a Fly.io deployment.
pub fn is_ready_to_deploy(spec: FlyDeploySpec) -> (ready: bool)
    ensures
        ready <==> spec_ready_to_deploy(spec),
        ready ==> spec_deploy_spec_valid(spec),
        ready ==> (
            spec.secrets.has_fly_api_token
                && spec.secrets.has_google_client_id
                && spec.secrets.has_google_client_secret
        ),
        ready ==> (
            spec.blob_backend == BlobBackendKind::S3 ==> match spec.s3_provider {
                Some(S3ProviderKind::Tigris) => true,
                Some(S3ProviderKind::AwsS3) => spec_s3_manual_secrets_present(spec.secrets),
                Some(S3ProviderKind::CloudflareR2) | Some(S3ProviderKind::CustomS3) => {
                    spec.has_https_s3_endpoint && spec_s3_manual_secrets_present(spec.secrets)
                }
                None => false,
            }
        ),
        ready ==> (
            spec.email_provider != EmailProviderKind::Noop
                ==> (spec.secrets.has_email_credentials && spec.secrets.has_email_from)
        ),
{
    match evaluate_readiness(spec) {
        Ok(()) => true,
        Err(_) => false,
    }
}

/// Constructs a canonical safe default Fly.io deployment specification matching
/// production `FlyDeployRequest` defaults (5 GiB volume, 512 MiB RAM, LocalFs, Noop email).
pub fn safe_default_fly_spec(secrets: FlySecretPresence) -> (spec: FlyDeploySpec)
    ensures
        spec_deploy_spec_valid(spec),
        spec.uses_local_encrypted_volume,
        spec.machine_count == 1,
        !spec.ha_enabled,
        spec.volume_size_gb == 5,
        spec.vm_memory_mb == 512,
        spec.force_https && spec.secure_cookies && !spec.dev_email_api_enabled,
{
    FlyDeploySpec {
        uses_local_encrypted_volume: true,
        machine_count: 1,
        ha_enabled: false,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        max_single_asset_bytes: 52_428_800,     // 50 MiB
        max_group_bytes: 209_715_200,           // 200 MiB (> 64 MiB -> 512 MiB RAM satisfied)
        default_user_quota_bytes: 1_073_741_824, // 1 GiB
        force_https: true,
        secure_cookies: true,
        dev_email_api_enabled: false,
        blob_backend: BlobBackendKind::Local,
        s3_provider: None,
        has_https_s3_endpoint: false,
        email_provider: EmailProviderKind::Noop,
        secrets,
    }
}

// ============================================================================
// Formal Theorems (`proof fn`)
// ============================================================================

/// Theorem 1 — Single-Volume Split-Brain Prevention:
/// Any deployment accepted by `validate_deploy_spec` uses a local encrypted
/// `/data` volume, runs strictly 1 machine, has HA disabled, and sizes its
/// volume within `1..=500` GiB — making multi-machine `/data` split-brain impossible.
pub proof fn theorem_single_volume_split_brain_prevention(spec: FlyDeploySpec)
    requires
        spec_deploy_spec_valid(spec),
    ensures
        spec.uses_local_encrypted_volume,
        spec.machine_count == 1,
        !spec.ha_enabled,
        spec.volume_size_gb >= 1,
        spec.volume_size_gb <= 500,
{
}

/// Companion Negative Theorem 1b — Split-Brain Configurations Always Rejected.
pub proof fn theorem_split_brain_configurations_rejected(spec: FlyDeploySpec)
    requires
        !spec.uses_local_encrypted_volume
            || spec.machine_count != 1
            || spec.ha_enabled
            || spec.volume_size_gb < 1
            || spec.volume_size_gb > 500,
    ensures
        !spec_deploy_spec_valid(spec),
        !spec_ready_to_deploy(spec),
{
}

/// Theorem 2 — Discrete Memory Safety Floor & Quota Hierarchy:
/// Any deployment accepted by `validate_deploy_spec` satisfies:
/// - `vm_memory_mb` is in `{256, 512, 1024, 2048}` (and therefore `>= 256`),
/// - whenever `max_group_bytes > 67_108_864` (64 MiB), `vm_memory_mb >= 512`,
/// - `0 < max_single_asset_bytes <= max_group_bytes <= default_user_quota_bytes`.
pub proof fn theorem_memory_safety_floor_and_quota_hierarchy(spec: FlyDeploySpec)
    requires
        spec_deploy_spec_valid(spec),
    ensures
        spec.vm_memory_mb == 256
            || spec.vm_memory_mb == 512
            || spec.vm_memory_mb == 1024
            || spec.vm_memory_mb == 2048,
        spec.vm_memory_mb >= 256,
        spec.max_group_bytes > 67_108_864 ==> spec.vm_memory_mb >= 512,
        0 < spec.max_single_asset_bytes,
        spec.max_single_asset_bytes <= spec.max_group_bytes,
        spec.max_group_bytes <= spec.default_user_quota_bytes,
{
}

/// Companion Negative Theorem 2b — Invalid Memory Tiers, Undersized VMs, and
/// Inverted Quota Hierarchies Are Always Rejected.
pub proof fn theorem_invalid_memory_or_quota_rejected(spec: FlyDeploySpec)
    requires
        !spec_allowed_vm_memory_mb(spec.vm_memory_mb)
            || (spec.max_group_bytes > 67_108_864 && spec.vm_memory_mb < 512)
            || spec.max_single_asset_bytes == 0
            || spec.max_group_bytes < spec.max_single_asset_bytes
            || spec.default_user_quota_bytes < spec.max_group_bytes,
    ensures
        !spec_deploy_spec_valid(spec),
        !spec_ready_to_deploy(spec),
{
}

/// Theorem 3 — Production HTTPS & Cookie Hardening Invariant:
/// Any deployment accepted by `validate_deploy_spec` enforces HTTPS redirection,
/// `Secure` cookies, and guarantees the dev email capture API is disabled.
pub proof fn theorem_production_https_and_cookie_hardening(spec: FlyDeploySpec)
    requires
        spec_deploy_spec_valid(spec),
    ensures
        spec.force_https == true,
        spec.secure_cookies == true,
        spec.dev_email_api_enabled == false,
{
}

/// Theorem 4 — Tigris vs External S3 Provider Distinction & Endpoint Enforcement:
/// 1. `BlobBackendKind::S3` with `s3_provider == None` is ALWAYS rejected.
/// 2. `CloudflareR2` or `CustomS3` without an HTTPS endpoint is ALWAYS rejected.
/// 3. `Tigris` auto-provisions via `fly storage create` and is ready even when
///    manual S3 secrets are all `false` (provided all other invariants hold).
/// 4. External S3 (`AwsS3`, `CloudflareR2`, `CustomS3`) MUST have manual
///    `has_s3_bucket && has_s3_access_key && has_s3_secret_key`.
pub proof fn theorem_s3_provider_tigris_vs_external_distinction(spec: FlyDeploySpec)
    ensures
        (spec.blob_backend == BlobBackendKind::S3 && spec.s3_provider.is_none())
            ==> (!spec_deploy_spec_valid(spec) && !spec_ready_to_deploy(spec)),
        (spec.blob_backend == BlobBackendKind::S3
            && (spec.s3_provider == Some(S3ProviderKind::CloudflareR2)
                || spec.s3_provider == Some(S3ProviderKind::CustomS3))
            && !spec.has_https_s3_endpoint)
            ==> (!spec_deploy_spec_valid(spec) && !spec_ready_to_deploy(spec)),
        (spec_ready_to_deploy(spec)
            && spec.blob_backend == BlobBackendKind::S3
            && (spec.s3_provider == Some(S3ProviderKind::AwsS3)
                || spec.s3_provider == Some(S3ProviderKind::CloudflareR2)
                || spec.s3_provider == Some(S3ProviderKind::CustomS3)))
            ==> (spec.secrets.has_s3_bucket
                && spec.secrets.has_s3_access_key
                && spec.secrets.has_s3_secret_key),
        (spec_single_volume_safe(spec)
            && spec_quota_hierarchy_valid(spec)
            && spec_memory_safe(spec)
            && spec_production_hardened(spec)
            && spec.blob_backend == BlobBackendKind::S3
            && spec.s3_provider == Some(S3ProviderKind::Tigris)
            && spec_core_secrets_present(spec.secrets)
            && (spec.email_provider != EmailProviderKind::Noop
                ==> spec_email_secrets_present(spec.secrets)))
            ==> spec_ready_to_deploy(spec),
{
}

/// Theorem 5 — Required Secrets Completeness (Positive):
/// Whenever `spec_ready_to_deploy(spec)` holds, the deployment spec is structurally
/// valid AND every required core, external-S3, and email secret is present.
pub proof fn theorem_required_secrets_completeness(spec: FlyDeploySpec)
    requires
        spec_ready_to_deploy(spec),
    ensures
        spec_deploy_spec_valid(spec),
        spec.secrets.has_fly_api_token,
        spec.secrets.has_google_client_id,
        spec.secrets.has_google_client_secret,
        spec.blob_backend == BlobBackendKind::S3 ==> match spec.s3_provider {
            Some(S3ProviderKind::Tigris) => true,
            Some(S3ProviderKind::AwsS3) => spec_s3_manual_secrets_present(spec.secrets),
            Some(S3ProviderKind::CloudflareR2) | Some(S3ProviderKind::CustomS3) => {
                spec.has_https_s3_endpoint && spec_s3_manual_secrets_present(spec.secrets)
            }
            None => false,
        },
        spec.email_provider != EmailProviderKind::Noop ==> (
            spec.secrets.has_email_credentials && spec.secrets.has_email_from
        ),
{
}

/// Theorem 5b — Missing Any Required Secret Unconditionally Blocks Deployment (Negative):
/// Missing Fly API token, Google OAuth credentials, external S3 bucket/keys
/// (`AwsS3` / `CloudflareR2` / `CustomS3`), or email credentials/sender
/// (`Smtp` / `Resend` / `SendGrid` / `Mailgun`) ALWAYS forces `!spec_ready_to_deploy(spec)`.
pub proof fn theorem_missing_any_required_secret_blocks_deploy(spec: FlyDeploySpec)
    requires
        !spec.secrets.has_fly_api_token
            || !spec.secrets.has_google_client_id
            || !spec.secrets.has_google_client_secret
            || (spec.blob_backend == BlobBackendKind::S3
                && match spec.s3_provider {
                    None => true,
                    Some(S3ProviderKind::Tigris) => false,
                    Some(S3ProviderKind::AwsS3)
                    | Some(S3ProviderKind::CloudflareR2)
                    | Some(S3ProviderKind::CustomS3) => !spec_s3_manual_secrets_present(spec.secrets),
                })
            || (spec.email_provider != EmailProviderKind::Noop
                && (!spec.secrets.has_email_credentials || !spec.secrets.has_email_from)),
    ensures
        !spec_ready_to_deploy(spec),
{
}

/// Concrete Negative Corollary 5c:
/// Explicitly proves four high-risk misconfigurations ALWAYS yield `!spec_ready_to_deploy`:
/// 1. Missing `GOOGLE_CLIENT_SECRET`
/// 2. `AwsS3` without manual S3 access/secret keys
/// 3. `CloudflareR2` without an HTTPS endpoint URL
/// 4. `Resend` or `Mailgun` without email API credentials
pub proof fn theorem_concrete_missing_secret_scenarios_blocked(
    s_no_google: FlyDeploySpec,
    s_aws_no_keys: FlyDeploySpec,
    s_r2_no_https: FlyDeploySpec,
    s_mailgun_no_key: FlyDeploySpec,
)
    requires
        !s_no_google.secrets.has_google_client_secret,
        s_aws_no_keys.blob_backend == BlobBackendKind::S3
            && s_aws_no_keys.s3_provider == Some(S3ProviderKind::AwsS3)
            && (!s_aws_no_keys.secrets.has_s3_access_key || !s_aws_no_keys.secrets.has_s3_secret_key),
        s_r2_no_https.blob_backend == BlobBackendKind::S3
            && s_r2_no_https.s3_provider == Some(S3ProviderKind::CloudflareR2)
            && !s_r2_no_https.has_https_s3_endpoint,
        (s_mailgun_no_key.email_provider == EmailProviderKind::Resend
            || s_mailgun_no_key.email_provider == EmailProviderKind::Mailgun)
            && !s_mailgun_no_key.secrets.has_email_credentials,
    ensures
        !spec_ready_to_deploy(s_no_google),
        !spec_ready_to_deploy(s_aws_no_keys),
        !spec_ready_to_deploy(s_r2_no_https),
        !spec_ready_to_deploy(s_mailgun_no_key),
{
}

// ============================================================================
// Verified Executable End-to-End Scenarios
// ============================================================================

/// Verified executable proof exercising Tigris auto-provisioning, Cloudflare R2
/// HTTPS endpoint & manual key enforcement, discrete VM memory tiers, quota
/// hierarchy enforcement, split-brain HA rejection, and Mailgun/Resend secret checks.
pub fn verified_fly_deploy_readiness_scenarios() -> (all_checks_passed: bool)
    ensures
        all_checks_passed == true,
{
    let core_and_email_only = FlySecretPresence {
        has_fly_api_token: true,
        has_google_client_id: true,
        has_google_client_secret: true,
        has_s3_bucket: false,
        has_s3_access_key: false,
        has_s3_secret_key: false,
        has_email_credentials: true,
        has_email_from: true,
    };

    // 1. Tigris S3 + Mailgun: manual S3 keys NOT required (auto-provisioned by `fly storage create`) => READY!
    let valid_tigris_mailgun = FlyDeploySpec {
        uses_local_encrypted_volume: true,
        machine_count: 1,
        ha_enabled: false,
        volume_size_gb: 20,
        vm_memory_mb: 512,
        max_single_asset_bytes: 52_428_800,      // 50 MiB
        max_group_bytes: 104_857_600,            // 100 MiB > 64 MiB
        default_user_quota_bytes: 1_073_741_824, // 1 GiB
        force_https: true,
        secure_cookies: true,
        dev_email_api_enabled: false,
        blob_backend: BlobBackendKind::S3,
        s3_provider: Some(S3ProviderKind::Tigris),
        has_https_s3_endpoint: false,
        email_provider: EmailProviderKind::Mailgun,
        secrets: core_and_email_only,
    };
    let tigris_ready = is_ready_to_deploy(valid_tigris_mailgun);
    assert(tigris_ready == true);

    // 2. Cloudflare R2 with HTTPS endpoint + manual S3 keys => READY!
    let mut valid_r2 = valid_tigris_mailgun;
    valid_r2.s3_provider = Some(S3ProviderKind::CloudflareR2);
    valid_r2.has_https_s3_endpoint = true;
    valid_r2.secrets.has_s3_bucket = true;
    valid_r2.secrets.has_s3_access_key = true;
    valid_r2.secrets.has_s3_secret_key = true;
    let r2_ready = is_ready_to_deploy(valid_r2);
    assert(r2_ready == true);

    // 3. Cloudflare R2 without HTTPS endpoint => MUST FAIL!
    let mut r2_no_https = valid_r2;
    r2_no_https.has_https_s3_endpoint = false;
    let r2_no_https_ready = is_ready_to_deploy(r2_no_https);
    assert(r2_no_https_ready == false);

    // 4. S3 backend with `s3_provider == None` => MUST FAIL!
    let mut s3_no_provider = valid_r2;
    s3_no_provider.s3_provider = None;
    let s3_no_provider_ready = is_ready_to_deploy(s3_no_provider);
    assert(s3_no_provider_ready == false);

    // 5. External AWS S3 without manual S3 secret key => MUST FAIL!
    let mut aws_no_key = valid_r2;
    aws_no_key.s3_provider = Some(S3ProviderKind::AwsS3);
    aws_no_key.secrets.has_s3_secret_key = false;
    let aws_no_key_ready = is_ready_to_deploy(aws_no_key);
    assert(aws_no_key_ready == false);

    // 6. Non-discrete VM memory tier (e.g. 768 MiB not in {256, 512, 1024, 2048}) => MUST FAIL!
    let mut bad_mem_tier = valid_tigris_mailgun;
    bad_mem_tier.vm_memory_mb = 768;
    let bad_mem_ready = is_ready_to_deploy(bad_mem_tier);
    assert(bad_mem_ready == false);

    // 7. Inverted quota hierarchy (`max_group_bytes < max_single_asset_bytes`) => MUST FAIL!
    let mut bad_quota = valid_tigris_mailgun;
    bad_quota.max_group_bytes = 10_000_000;
    let bad_quota_ready = is_ready_to_deploy(bad_quota);
    assert(bad_quota_ready == false);

    // 8. HA enabled (split-brain risk on `/data`) => MUST FAIL!
    let mut split_brain = valid_tigris_mailgun;
    split_brain.ha_enabled = true;
    let ha_ready = is_ready_to_deploy(split_brain);
    assert(ha_ready == false);

    tigris_ready
        && r2_ready
        && !r2_no_https_ready
        && !s3_no_provider_ready
        && !aws_no_key_ready
        && !bad_mem_ready
        && !bad_quota_ready
        && !ha_ready
}

} // verus!

fn main() {}
