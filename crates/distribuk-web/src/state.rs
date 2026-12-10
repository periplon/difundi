use std::path::PathBuf;
use std::sync::Arc;

use distribuk_application::{
    AssetUseCases, AuditUseCases, AuthUseCases, ClockPort, ComplianceUseCases, DeployUseCases,
    DownloadUseCases, EmailCaptureReadPort, ShareUseCases, UserQuotaUseCases,
};
use distribuk_domain::{ComplianceJurisdiction, Locale, QuotaConfig};

use crate::extractors::TrustedProxyCidr;
use crate::rate_limit::{RateLimitConfig, ShardedRateLimiter};

/// HTTP adapter configuration injected from the composition root (`distribuk-server`).
#[derive(Debug, Clone)]
pub struct WebConfig {
    pub public_base_url: String,
    pub frontend_dir: PathBuf,
    pub secure_cookies: bool,
    pub session_ttl_secs: u64,
    pub blob_backend_name: String,
    pub email_provider_name: String,
    pub quota_config: QuotaConfig,
    pub rate_limits: RateLimitConfig,
    pub trusted_proxies: Vec<String>,
    pub enable_dev_email_api: bool,
    pub default_jurisdiction: ComplianceJurisdiction,
    pub default_locale: Locale,
    pub fly_region: Option<String>,
}

/// Shared Axum router state holding strictly inbound use-case trait objects and read ports.
/// Never depends on any concrete infrastructure adapter crate.
#[derive(Clone)]
pub struct AppState {
    pub auth: Arc<dyn AuthUseCases>,
    pub assets: Arc<dyn AssetUseCases>,
    pub shares: Arc<dyn ShareUseCases>,
    pub downloads: Arc<dyn DownloadUseCases>,
    pub audit: Arc<dyn AuditUseCases>,
    pub quotas: Arc<dyn UserQuotaUseCases>,
    pub compliance: Arc<dyn ComplianceUseCases>,
    pub deploy: Arc<dyn DeployUseCases>,
    pub clock: Arc<dyn ClockPort>,
    pub email_capture: Option<Arc<dyn EmailCaptureReadPort>>,
    pub config: Arc<WebConfig>,
    pub trusted_proxies: Arc<Vec<TrustedProxyCidr>>,
    pub rate_limiter: Arc<ShardedRateLimiter>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        auth: Arc<dyn AuthUseCases>,
        assets: Arc<dyn AssetUseCases>,
        shares: Arc<dyn ShareUseCases>,
        downloads: Arc<dyn DownloadUseCases>,
        audit: Arc<dyn AuditUseCases>,
        quotas: Arc<dyn UserQuotaUseCases>,
        compliance: Arc<dyn ComplianceUseCases>,
        deploy: Arc<dyn DeployUseCases>,
        clock: Arc<dyn ClockPort>,
        email_capture: Option<Arc<dyn EmailCaptureReadPort>>,
        config: WebConfig,
    ) -> Self {
        let rate_limiter = Arc::new(ShardedRateLimiter::new(config.rate_limits.clone()));
        let parsed_proxies = config
            .trusted_proxies
            .iter()
            .filter_map(|raw| match TrustedProxyCidr::parse(raw) {
                Ok(cidr) => Some(cidr),
                Err(err) => {
                    tracing::warn!(entry = %raw, error = %err, "ignoring invalid trusted_proxy entry");
                    None
                }
            })
            .collect();
        Self {
            auth,
            assets,
            shares,
            downloads,
            audit,
            quotas,
            compliance,
            deploy,
            clock,
            email_capture,
            config: Arc::new(config),
            trusted_proxies: Arc::new(parsed_proxies),
            rate_limiter,
        }
    }

    pub fn is_dev_email_api_enabled(&self) -> bool {
        self.email_capture.is_some() && self.config.enable_dev_email_api
    }

    pub fn share_url(&self, token: &str) -> String {
        format!(
            "{}/s/{token}",
            self.config.public_base_url.trim_end_matches('/')
        )
    }
}
