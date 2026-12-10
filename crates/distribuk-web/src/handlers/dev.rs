use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;

use crate::dto::DevEmailsListResponse;
use crate::error::ApiError;
use crate::extractors::RequireAdmin;
use crate::state::AppState;

/// `GET /api/dev/emails` — mounted ONLY when `file_capture` + `enable_dev_email_api` are enabled,
/// and strictly gated behind `RequireAdmin`.
pub async fn list_dev_emails(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<Json<DevEmailsListResponse>, ApiError> {
    let port = state.email_capture.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Email capture inspection is not enabled.",
        )
    })?;
    let emails = port.list_captured_emails().await?;
    Ok(Json(DevEmailsListResponse { emails }))
}

/// `DELETE /api/dev/emails` — mounted ONLY when `file_capture` + `enable_dev_email_api` are enabled,
/// gated behind `RequireAdmin` and CSRF protection.
pub async fn clear_dev_emails(
    State(state): State<AppState>,
    _admin: RequireAdmin,
) -> Result<StatusCode, ApiError> {
    let port = state.email_capture.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Email capture inspection is not enabled.",
        )
    })?;
    port.clear_captured_emails().await?;
    Ok(StatusCode::NO_CONTENT)
}
