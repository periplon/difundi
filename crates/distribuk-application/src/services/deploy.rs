use distribuk_domain::{
    DeployBlobBackend, DeployEmailProvider, DeployS3Provider, FLY_ALLOWED_MEMORY_MB,
    FLY_MAX_VOLUME_SIZE_GB, FLY_MEMORY_FLOOR_GROUP_THRESHOLD_BYTES, FLY_MIN_VOLUME_SIZE_GB,
    FlyDeployPlan, FlyRegion, QuotaConfig, all_fly_secret_references,
};

use crate::error::AppResult;
use crate::use_cases::{
    DeployUseCases, FlyDeployDefaultsDto, FlyDeployPlanResult, GenerateFlyPlanCommand,
};

pub const DISTRIBUK_REPOSITORY_URL: &str = "https://github.com/periplon/distribuk";
pub const FLY_GITHUB_ACTIONS_WORKFLOW_URL: &str =
    "https://github.com/periplon/distribuk/actions/workflows/fly-deploy.yml";

/// Pure hexagonal application service for Fly.io deployment planning, defaults,
/// secret checklists, and sanitized `fly.toml` / CLI command generation.
#[derive(Debug, Clone, Default)]
pub struct DeployService;

impl DeployService {
    pub fn new() -> Self {
        Self
    }
}

impl DeployUseCases for DeployService {
    fn get_fly_defaults(&self) -> FlyDeployDefaultsDto {
        FlyDeployDefaultsDto {
            default_app_name: "distribuk-vault".into(),
            default_region: FlyRegion::Fra,
            default_volume_size_gb: 5,
            min_volume_size_gb: FLY_MIN_VOLUME_SIZE_GB,
            max_volume_size_gb: FLY_MAX_VOLUME_SIZE_GB,
            default_vm_memory_mb: 512,
            allowed_vm_memory_mb: FLY_ALLOWED_MEMORY_MB.to_vec(),
            memory_floor_group_threshold_bytes: FLY_MEMORY_FLOOR_GROUP_THRESHOLD_BYTES,
            default_auto_stop_machines: "off".into(),
            default_blob_backend: DeployBlobBackend::LocalFs,
            default_s3_provider: DeployS3Provider::Tigris,
            default_email_provider: DeployEmailProvider::Noop,
            default_quotas: QuotaConfig::default(),
            regions: FlyRegion::all_info(),
            s3_providers: DeployS3Provider::all_info(),
            repository_url: DISTRIBUK_REPOSITORY_URL.into(),
            github_actions_workflow_url: FLY_GITHUB_ACTIONS_WORKFLOW_URL.into(),
            secrets_reference: all_fly_secret_references(),
        }
    }

    fn generate_fly_plan(&self, cmd: GenerateFlyPlanCommand) -> AppResult<FlyDeployPlanResult> {
        let plan = FlyDeployPlan::from_request(cmd)?;
        let fly_toml = plan.render_fly_toml();
        let cli_commands = plan.render_cli_commands();
        let oauth_redirect_uri = plan.oauth_redirect_uri.clone();
        let required_secrets = plan.required_secrets.clone();

        Ok(FlyDeployPlanResult {
            plan,
            fly_toml,
            oauth_redirect_uri,
            required_secrets,
            cli_commands,
            github_actions_workflow_url: FLY_GITHUB_ACTIONS_WORKFLOW_URL.into(),
            repository_url: DISTRIBUK_REPOSITORY_URL.into(),
        })
    }
}
