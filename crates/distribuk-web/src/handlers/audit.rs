use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use distribuk_domain::{AuditEventType, AuditPage, AuditQueryFilter, AuditVerificationReport};
use serde::Deserialize;

use crate::error::ApiError;
use crate::extractors::{ClientIp, RequireAuth};
use crate::state::AppState;

#[derive(Deserialize, Default)]
pub struct AuditListQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub event_type: Option<AuditEventType>,
    pub target_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct AuditExportQuery {
    pub format: Option<String>,
    pub event_type: Option<AuditEventType>,
    pub target_id: Option<String>,
}

/// `GET /api/audit`
pub async fn list_audit(
    State(state): State<AppState>,
    auth: RequireAuth,
    Query(query): Query<AuditListQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    let filter = AuditQueryFilter {
        limit: query.limit.unwrap_or(50).clamp(1, 500),
        offset: query.offset.unwrap_or(0),
        event_type: query.event_type,
        target_id: query.target_id.filter(|s| !s.trim().is_empty()),
        scope_user_id: None,
        scoped_target_ids: None,
    };
    let page = state
        .audit
        .list_audit_entries(&auth.principal(), filter)
        .await?;
    Ok(Json(page))
}

/// `GET /api/audit/verify`
pub async fn verify_audit(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
) -> Result<Json<AuditVerificationReport>, ApiError> {
    let report = state
        .audit
        .verify_audit_log(&auth.principal(), Some(&ip))
        .await?;
    Ok(Json(report))
}

/// `GET /api/audit/export?format=json|csv`
pub async fn export_audit(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Query(query): Query<AuditExportQuery>,
) -> Result<Response, ApiError> {
    let format = query
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();

    let filter = AuditQueryFilter {
        limit: usize::MAX,
        offset: 0,
        event_type: query.event_type,
        target_id: query.target_id.filter(|s| !s.trim().is_empty()),
        scope_user_id: None,
        scoped_target_ids: None,
    };

    match format.as_str() {
        "json" => {
            let bundle = state
                .audit
                .export_audit_json(&auth.principal(), filter, Some(&ip))
                .await?;
            let bytes = serde_json::to_vec_pretty(&bundle)
                .map_err(|e| ApiError::validation(format!("serialize proof bundle: {e}")))?;
            Ok((
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json; charset=utf-8"),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static(
                            "attachment; filename=\"distribuk-audit-proof.json\"",
                        ),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                bytes,
            )
                .into_response())
        }
        "csv" => {
            let csv = state
                .audit
                .export_audit_csv(&auth.principal(), filter, Some(&ip))
                .await?;
            Ok((
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/csv; charset=utf-8"),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"distribuk-audit.csv\""),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                ],
                csv,
            )
                .into_response())
        }
        other => Err(ApiError::validation(format!(
            "unsupported export format '{other}' (expected 'json' or 'csv')"
        ))),
    }
}
