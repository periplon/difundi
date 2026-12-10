use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{any, delete, get, patch, post, put};
use tower_http::services::{ServeDir, ServeFile};

use crate::handlers::{
    assets, audit, auth, compliance, dev, portal, quotas, shares, system,
};
use crate::middleware::{
    csrf_protection, rate_limit, request_id_and_tracing, security_headers,
};
use crate::state::AppState;

const DEFAULT_JSON_BODY_LIMIT_BYTES: usize = 1_048_576; // 1 MiB
const UPLOAD_MULTIPART_OVERHEAD_BYTES: usize = 1_048_576; // 1 MiB
const MIN_TEXT_JSON_OVERHEAD_BYTES: u64 = 64 * 1024; // 64 KiB

/// Builds the complete Distribuk Axum `Router` with all REST API endpoints,
/// share download portal, static frontend serving, and defense-in-depth middleware stack.
pub fn build_router(state: AppState) -> Router {
    let upload_limit = state
        .config
        .quota_config
        .max_single_asset_bytes
        .saturating_add(UPLOAD_MULTIPART_OVERHEAD_BYTES as u64)
        .min(usize::MAX as u64) as usize;

    // Allow 2x JSON-escaping headroom (quotes/newlines/backslashes double in JSON encoding)
    // plus fixed JSON envelope overhead; exact plaintext UTF-8 length is still strictly
    // enforced against `max_single_asset_bytes` by `QuotaPolicy::check_upload`.
    let text_upload_limit = state
        .config
        .quota_config
        .max_single_asset_bytes
        .saturating_mul(2)
        .saturating_add(MIN_TEXT_JSON_OVERHEAD_BYTES)
        .min(usize::MAX as u64) as usize;

    // Upload routes get dedicated body size limits aligned with max_single_asset_bytes.
    let upload_router = Router::new()
        .route("/api/assets", post(assets::upload_asset))
        .layer(DefaultBodyLimit::max(upload_limit));

    let text_upload_router = Router::new()
        .route("/api/assets/text", post(assets::create_text_asset))
        .layer(DefaultBodyLimit::max(text_upload_limit));

    let mut api_router = Router::new()
        // Health & Public Config
        .route("/api/health", get(system::health))
        .route("/api/config/public", get(system::public_config))
        // Authentication & Identity
        .route("/auth/google", get(auth::start_google_login))
        .route("/auth/callback", get(auth::google_callback))
        .route("/auth/logout", post(auth::logout))
        .route("/api/me", get(auth::me))
        // Assets & Groups (GET /api/assets merges cleanly with POST /api/assets in upload_router)
        .route("/api/assets", get(assets::list_assets))
        .route(
            "/api/assets/{asset_id}",
            get(assets::get_asset).delete(assets::delete_asset),
        )
        .route(
            "/api/assets/{asset_id}/download",
            get(assets::download_own_asset),
        )
        .route(
            "/api/groups",
            post(assets::create_group).get(assets::list_groups),
        )
        .route(
            "/api/groups/{group_id}",
            get(assets::get_group)
                .put(assets::update_group)
                .delete(assets::delete_group),
        )
        // Shares (Owner management + Recipient Share Portal using unified `{id}` param)
        .route(
            "/api/shares",
            post(shares::create_share).get(shares::list_shares),
        )
        .route("/api/shares/{id}", get(shares::get_share))
        .route("/api/shares/{id}/revoke", post(shares::revoke_share))
        .route("/api/shares/{id}/info", get(portal::inspect_share))
        .route(
            "/api/shares/{id}/otp/request",
            post(portal::request_share_otp),
        )
        .route(
            "/api/shares/{id}/otp/verify",
            post(portal::verify_share_otp),
        )
        .route(
            "/api/shares/{id}/verify-passphrase",
            post(portal::verify_passphrase),
        )
        .route(
            "/api/shares/{id}/download/{asset_id}",
            get(portal::download_shared_asset),
        )
        .route(
            "/api/shares/{id}/download-zip",
            get(portal::download_shared_zip),
        )
        // Audit Trail
        .route("/api/audit", get(audit::list_audit))
        .route("/api/audit/verify", get(audit::verify_audit))
        .route("/api/audit/export", get(audit::export_audit))
        // Quotas & Admin Overrides
        .route("/api/quota", get(quotas::get_my_quota))
        .route("/api/admin/quotas", get(quotas::list_admin_quotas))
        .route(
            "/api/admin/quotas/{email}",
            put(quotas::set_admin_quota).delete(quotas::delete_admin_quota),
        )
        // Compliance, CMP, Legal Notices, Abuse Reports & DSAR Privacy Rights
        .route(
            "/api/compliance/config",
            get(compliance::get_compliance_config),
        )
        .route(
            "/api/compliance/consent",
            get(compliance::get_consent_state).post(compliance::record_consent),
        )
        .route(
            "/api/compliance/consent/withdraw",
            post(compliance::withdraw_consent),
        )
        .route(
            "/api/compliance/legal/{doc}",
            get(compliance::get_legal_document),
        )
        .route(
            "/api/compliance/abuse-reports",
            post(compliance::submit_abuse_report),
        )
        .route("/api/privacy/export", get(compliance::export_personal_data))
        .route("/api/privacy/profile", patch(compliance::rectify_profile))
        .route("/api/privacy/erasure", post(compliance::execute_erasure))
        // Unmatched /api/* JSON 404 fallback (prevent SPA index.html fallthrough)
        .route("/api", any(system::api_not_found))
        .route("/api/", any(system::api_not_found))
        .route("/api/{*rest}", any(system::api_not_found))
        // Frontend index, Public Legal Pages (Google OAuth2 verification) & Share Download Portal
        .route("/", get(system::serve_index))
        .route("/privacy", get(system::serve_privacy_page))
        .route("/privacy/", get(system::redirect_to_privacy))
        .route("/privacy-policy", get(system::redirect_to_privacy))
        .route("/terms", get(system::serve_terms_page))
        .route("/terms/", get(system::redirect_to_terms))
        .route("/terms-of-service", get(system::redirect_to_terms))
        .route("/s/{share_token}", get(system::serve_share_portal))
        .layer(DefaultBodyLimit::max(DEFAULT_JSON_BODY_LIMIT_BYTES));

    // Conditionally mount Dev/E2E email capture inspection ONLY when file_capture + opt-in flag are enabled
    if state.is_dev_email_api_enabled() {
        api_router = api_router
            .route("/api/dev/emails", get(dev::list_dev_emails))
            .route("/api/dev/emails", delete(dev::clear_dev_emails));
    }

    let frontend_dir = state.config.frontend_dir.clone();
    let index_file = frontend_dir.join("index.html");
    let js_service = ServeDir::new(frontend_dir.join("js"));
    let css_service = ServeDir::new(frontend_dir.join("css"));
    let assets_service = ServeDir::new(frontend_dir.join("assets"));
    let static_service = ServeDir::new(frontend_dir).not_found_service(ServeFile::new(index_file));

    api_router
        .merge(upload_router)
        .merge(text_upload_router)
        .nest_service("/js", js_service)
        .nest_service("/css", css_service)
        .nest_service("/assets", assets_service)
        .fallback_service(static_service)
        // Middleware runs outer-to-inner (last `.layer()` added is outermost):
        // 1. request_id_and_tracing (outermost)
        // 2. security_headers
        // 3. rate_limit
        // 4. csrf_protection (innermost before handlers)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            csrf_protection,
        ))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn(request_id_and_tracing))
        .with_state(state)
}
