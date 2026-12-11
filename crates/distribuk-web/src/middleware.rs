use std::net::SocketAddr;
use std::time::Instant;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use distribuk_domain::SessionId;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::ApiError;
use crate::extractors::{SESSION_COOKIE_NAME, extract_client_ip};
use crate::state::AppState;

const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data: blob:; media-src 'self' blob:; frame-src blob:; object-src 'none'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Outer middleware: attaches `X-Request-Id` and logs request latency without leaking secrets.
pub async fn request_id_and_tracing(req: Request, next: Next) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let method = req.method().clone();
    let redacted_path = redact_secret_path(req.uri().path());
    let start = Instant::now();

    let mut response = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), val);
    }

    tracing::info!(
        request_id = %request_id,
        method = %method,
        path = %redacted_path,
        status = response.status().as_u16(),
        latency_ms = start.elapsed().as_millis() as u64,
        "http_request"
    );
    response
}

/// Injects strict defense-in-depth HTTP security headers (ARCHITECTURE.md §9.1).
pub async fn security_headers(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if state.config.secure_cookies {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

/// Sliding-window rate limiting per route group (auth / share-downloads / general API).
pub async fn rate_limit(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let addr = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ip = extract_client_ip(req.headers(), addr, &state.trusted_proxies);
    let cfg = state.rate_limiter.config();

    let decision = if path.starts_with("/auth/") {
        state
            .rate_limiter
            .check_and_record(&format!("auth:{ip}"), cfg.auth_per_minute, 60)
    } else if path == "/api/compliance/abuse-reports" && *req.method() == Method::POST {
        state.rate_limiter.check_and_record(
            &format!("abuse:{ip}"),
            cfg.abuse_reports_per_15m,
            15 * 60,
        )
    } else if path.starts_with("/api/shares/") && path.ends_with("/otp/request") {
        state.rate_limiter.check_and_record(
            &format!("otp_req_ip:{ip}"),
            cfg.otp_requests_per_ip_10m,
            10 * 60,
        )
    } else if path.starts_with("/api/shares/") && path.ends_with("/otp/verify") {
        state.rate_limiter.check_and_record(
            &format!("otp_ver_ip:{ip}"),
            cfg.otp_verify_per_ip_10m,
            10 * 60,
        )
    } else if is_share_portal_api_path(path) {
        state
            .rate_limiter
            .check_and_record(&format!("dl:{ip}"), cfg.download_per_minute, 60)
    } else if is_api_path(path) {
        state
            .rate_limiter
            .check_and_record(&format!("api:{ip}"), cfg.api_per_minute, 60)
    } else {
        Ok(())
    };

    if let Err(retry_after) = decision {
        return ApiError::rate_limited(retry_after).into_response();
    }

    next.run(req).await
}

/// Enforces `X-Distribuk-CSRF: 1` on all mutating `/api/*` and `/auth/logout` requests,
/// and when the caller holds a valid authenticated session cookie, strictly requires
/// `X-CSRF-Token` to match `session.csrf_token` in constant time (`subtle::ConstantTimeEq`).
pub async fn csrf_protection(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let is_mutating = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let path = req.uri().path();
    let requires_csrf = is_mutating && (is_api_path(path) || path == "/auth/logout");

    if requires_csrf {
        let header_ok = req
            .headers()
            .get("x-distribuk-csrf")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "1");
        if !header_ok {
            return ApiError::csrf_required().into_response();
        }

        let jar = CookieJar::from_headers(req.headers());
        if let Some(cookie) = jar.get(SESSION_COOKIE_NAME)
            && let Ok(sid) = SessionId::parse(cookie.value())
            && let Ok(Some((session, _))) = state.auth.get_session(&sid).await
        {
            let provided_token = req
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let matches = provided_token.is_some_and(|tok| {
                tok.len() == session.csrf_token.len()
                    && bool::from(tok.as_bytes().ct_eq(session.csrf_token.as_bytes()))
            });
            if !matches {
                return ApiError::csrf_required().into_response();
            }
        }
    }

    next.run(req).await
}

fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

fn is_share_portal_api_path(path: &str) -> bool {
    path.starts_with("/api/shares/")
        && (path.ends_with("/info")
            || path.ends_with("/verify-passphrase")
            || path.ends_with("/otp/request")
            || path.ends_with("/otp/verify")
            || path.ends_with("/download-zip")
            || path.contains("/download/"))
}

fn redact_secret_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/s/") {
        let prefix: String = rest.chars().take(6).collect();
        return format!("/s/{prefix}...[REDACTED]");
    }
    if let Some(rest) = path.strip_prefix("/api/shares/")
        && (rest.contains("/info")
            || rest.contains("/verify-passphrase")
            || rest.contains("/otp/")
            || rest.contains("/download"))
    {
        let mut parts = rest.splitn(2, '/');
        let tok = parts.next().unwrap_or("");
        let tail = parts.next().unwrap_or("");
        let prefix: String = tok.chars().take(6).collect();
        return format!("/api/shares/{prefix}...[REDACTED]/{tail}");
    }
    path.to_owned()
}
