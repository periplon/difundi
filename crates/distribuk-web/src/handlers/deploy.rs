use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use distribuk_application::{FlyDeployDefaultsDto, FlyDeployPlanResult, GenerateFlyPlanCommand};

use crate::error::ApiError;
use crate::state::AppState;

/// `GET /api/deploy/fly/defaults`
///
/// Public endpoint returning supported Fly.io regions, S3 provider presets, default
/// quotas/memory/volume sizing, GitHub Actions workflow link, and secrets reference.
pub async fn get_fly_defaults(State(state): State<AppState>) -> Json<FlyDeployDefaultsDto> {
    Json(state.deploy.get_fly_defaults())
}

/// `POST /api/deploy/fly/plan`
///
/// Validates Fly.io deployment parameters against domain safety, memory floor, quota,
/// S3, and injection-prevention invariants, returning a production-hardened plan,
/// sanitized `fly.toml`, OAuth2 redirect URI, secrets checklist, and CLI commands.
pub async fn generate_fly_plan(
    State(state): State<AppState>,
    Json(cmd): Json<GenerateFlyPlanCommand>,
) -> Result<(StatusCode, Json<FlyDeployPlanResult>), ApiError> {
    let result = state.deploy.generate_fly_plan(cmd)?;
    Ok((StatusCode::OK, Json(result)))
}
