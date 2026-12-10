use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Serialize;

use crate::dto::PublicConfigResponse;
use crate::error::ApiError;
use crate::state::AppState;

#[derive(Serialize)]
pub struct HealthPayload {
    pub status: &'static str,
    pub version: &'static str,
    pub blob_backend: String,
    pub email_provider: String,
    pub pq_kem: &'static str,
    pub pq_sig: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fly_region: Option<String>,
}

/// `GET /api/health`
pub async fn health(State(state): State<AppState>) -> Json<HealthPayload> {
    Json(HealthPayload {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        blob_backend: state.config.blob_backend_name.clone(),
        email_provider: state.config.email_provider_name.clone(),
        pq_kem: "ML-KEM-1024+X25519",
        pq_sig: "ML-DSA-65",
        fly_region: state.config.fly_region.clone(),
    })
}

/// `GET /api/config/public`
pub async fn public_config(State(state): State<AppState>) -> Json<PublicConfigResponse> {
    Json(PublicConfigResponse {
        max_single_asset_bytes: state.config.quota_config.max_single_asset_bytes,
        max_group_bytes: state.config.quota_config.max_group_bytes,
        default_user_quota_bytes: state.config.quota_config.default_user_quota_bytes,
        email_capture_enabled: state.is_dev_email_api_enabled(),
        otp_shares_enabled: state.config.email_provider_name != "noop",
    })
}

/// Fallback for unmatched `/api/*` routes — returns structured JSON `404 NOT_FOUND`
/// instead of falling through to the SPA `index.html` fallback.
pub async fn api_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "The requested API endpoint does not exist.",
    )
}

/// `GET /` — serves `frontend/index.html`.
pub async fn serve_index(State(state): State<AppState>) -> Result<Response, ApiError> {
    serve_html_file(&state, "index.html", false).await
}

/// `GET /privacy` — serves standalone public `frontend/privacy.html` (Google OAuth2 verification).
pub async fn serve_privacy_page(State(state): State<AppState>) -> Result<Response, ApiError> {
    serve_html_file(&state, "privacy.html", false).await
}

/// `GET /privacy-policy` — permanent redirect to `/privacy`.
pub async fn redirect_to_privacy() -> Redirect {
    Redirect::permanent("/privacy")
}

/// `GET /terms` — serves standalone public `frontend/terms.html` (Google OAuth2 verification).
pub async fn serve_terms_page(State(state): State<AppState>) -> Result<Response, ApiError> {
    serve_html_file(&state, "terms.html", false).await
}

/// `GET /terms-of-service` — permanent redirect to `/terms`.
pub async fn redirect_to_terms() -> Redirect {
    Redirect::permanent("/terms")
}

/// `GET /s/{share_token}` — serves `frontend/index.html` with `Cache-Control: no-store`.
pub async fn serve_share_portal(State(state): State<AppState>) -> Result<Response, ApiError> {
    serve_html_file(&state, "index.html", true).await
}

async fn serve_html_file(
    state: &AppState,
    filename: &str,
    no_store: bool,
) -> Result<Response, ApiError> {
    let file_path = state.config.frontend_dir.join(filename);
    let html = tokio::fs::read_to_string(&file_path).await.map_err(|_| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Frontend {filename} not found."),
        )
    })?;
    let mut resp = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response();
    if no_store {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    Ok(resp)
}
