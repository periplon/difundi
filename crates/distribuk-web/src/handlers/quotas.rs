use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use distribuk_domain::{Email, QuotaOverride, UserQuotaStatus};

use crate::dto::{QuotaOverridesListResponse, SetQuotaOverrideRequest};
use crate::error::ApiError;
use crate::extractors::{ClientIp, RequireAdmin, RequireAuth};
use crate::state::AppState;

/// `GET /api/quota`
pub async fn get_my_quota(
    State(state): State<AppState>,
    auth: RequireAuth,
) -> Result<Json<UserQuotaStatus>, ApiError> {
    let status = state.quotas.get_my_quota(&auth.principal()).await?;
    Ok(Json(status))
}

/// `GET /api/admin/quotas`
pub async fn list_admin_quotas(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
) -> Result<Json<QuotaOverridesListResponse>, ApiError> {
    let overrides = state
        .quotas
        .list_quota_overrides(&admin.principal())
        .await?;
    Ok(Json(QuotaOverridesListResponse { overrides }))
}

/// `PUT /api/admin/quotas/{email}`
pub async fn set_admin_quota(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ClientIp(ip): ClientIp,
    Path(raw_email): Path<String>,
    Json(req): Json<SetQuotaOverrideRequest>,
) -> Result<Json<QuotaOverride>, ApiError> {
    let email = Email::parse(&raw_email)?;
    let saved = state
        .quotas
        .set_user_quota_override(&admin.principal(), email, req.limit_bytes, Some(&ip))
        .await?;
    Ok(Json(saved))
}

/// `DELETE /api/admin/quotas/{email}`
pub async fn delete_admin_quota(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    ClientIp(ip): ClientIp,
    Path(raw_email): Path<String>,
) -> Result<StatusCode, ApiError> {
    let email = Email::parse(&raw_email)?;
    state
        .quotas
        .remove_user_quota_override(&admin.principal(), email, Some(&ip))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
