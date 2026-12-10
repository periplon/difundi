use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::Cookie;
use distribuk_application::{
    ExecuteErasureCommand, RecordConsentCommand, RectifyProfileCommand, SubmitAbuseReportCommand,
};
use distribuk_domain::{AbuseReportCategory, LegalDocumentKind, Locale};
use serde::Deserialize;

use crate::dto::UserDto;
use crate::error::ApiError;
use crate::extractors::{
    CONSENT_COOKIE_NAME, ClientIp, LOCALE_COOKIE_NAME, OptionalAuth, PeerAddr, RequireAuth,
    SESSION_COOKIE_NAME, detect_gpc, extract_consent_id, resolve_jurisdiction, resolve_locale,
};
use crate::state::AppState;

const CONSENT_COOKIE_MAX_AGE_SECS: u64 = 31_536_000; // 365 days

#[derive(Deserialize, Default)]
pub struct ComplianceQuery {
    pub lang: Option<String>,
    pub jurisdiction: Option<String>,
}

#[derive(Deserialize)]
pub struct RecordConsentRequest {
    pub preferences: bool,
    pub diagnostics: bool,
    pub jurisdiction: Option<String>,
    #[serde(default)]
    pub gpc_signal: bool,
    pub locale: Option<String>,
}

#[derive(Deserialize)]
pub struct RectifyProfileRequest {
    pub display_name: Option<String>,
    pub preferred_locale: Option<String>,
    pub marketing_opt_in: Option<bool>,
    pub terms_accepted_version: Option<u32>,
}

#[derive(Deserialize)]
pub struct ExecuteErasureRequest {
    pub confirm_email: String,
    pub reason: Option<String>,
}

#[derive(Deserialize)]
pub struct SubmitAbuseReportRequest {
    pub target_url_or_token: String,
    pub category: AbuseReportCategory,
    pub description: String,
    pub reporter_email: Option<String>,
}

fn attach_compliance_headers(resp: &mut Response, locale: Locale) {
    if let Ok(lang) = HeaderValue::from_str(locale.as_str()) {
        resp.headers_mut().insert(header::CONTENT_LANGUAGE, lang);
    }
    resp.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Accept-Language, Cookie, Sec-GPC"),
    );
}

fn build_consent_cookie(consent_id: &str, secure: bool) -> Result<Cookie<'static>, ApiError> {
    let secure_attr = if secure { "; Secure" } else { "" };
    let raw = format!(
        "{CONSENT_COOKIE_NAME}={consent_id}; HttpOnly; SameSite=Lax; Path=/; Max-Age={CONSENT_COOKIE_MAX_AGE_SECS}{secure_attr}"
    );
    Cookie::parse(raw).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("construct consent cookie: {e}"),
        )
    })
}

fn build_locale_cookie(locale: Locale, secure: bool) -> Result<Cookie<'static>, ApiError> {
    let secure_attr = if secure { "; Secure" } else { "" };
    let raw = format!(
        "{LOCALE_COOKIE_NAME}={}; SameSite=Lax; Path=/; Max-Age={CONSENT_COOKIE_MAX_AGE_SECS}{secure_attr}",
        locale.as_str()
    );
    Cookie::parse(raw).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("construct locale cookie: {e}"),
        )
    })
}

/// `GET /api/compliance/config`
pub async fn get_compliance_config(
    State(state): State<AppState>,
    auth: OptionalAuth,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<ComplianceQuery>,
) -> Result<Response, ApiError> {
    let gpc_detected = detect_gpc(&headers);
    let user_pref = auth.0.as_ref().and_then(|(_, u)| u.preferred_locale);
    let locale = resolve_locale(
        &headers,
        query.lang.as_deref(),
        user_pref,
        state.config.default_locale,
    );
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        query.jurisdiction.as_deref(),
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let cfg = state
        .compliance
        .get_compliance_config(jurisdiction, locale, gpc_detected)
        .await?;
    let mut resp = (StatusCode::OK, Json(cfg)).into_response();
    attach_compliance_headers(&mut resp, locale);
    Ok(resp)
}

/// `GET /api/compliance/consent`
pub async fn get_consent_state(
    State(state): State<AppState>,
    auth: OptionalAuth,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Query(query): Query<ComplianceQuery>,
) -> Result<Response, ApiError> {
    let gpc_detected = detect_gpc(&headers);
    let consent_id = extract_consent_id(&headers);
    let user_pref = auth.0.as_ref().and_then(|(_, u)| u.preferred_locale);
    let locale = resolve_locale(
        &headers,
        query.lang.as_deref(),
        user_pref,
        state.config.default_locale,
    );
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        query.jurisdiction.as_deref(),
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let view = state
        .compliance
        .get_consent_state(auth.principal().as_ref(), consent_id, jurisdiction, gpc_detected)
        .await?;
    let mut resp = (StatusCode::OK, Json(view)).into_response();
    attach_compliance_headers(&mut resp, locale);
    Ok(resp)
}

/// `POST /api/compliance/consent`
pub async fn record_consent(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    mut jar: CookieJar,
    Json(req): Json<RecordConsentRequest>,
) -> Result<Response, ApiError> {
    let gpc_detected = detect_gpc(&headers);
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        req.jurisdiction.as_deref(),
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let receipt = state
        .compliance
        .record_consent(
            auth.principal().as_ref(),
            RecordConsentCommand {
                preferences: req.preferences,
                diagnostics: req.diagnostics,
                jurisdiction,
                gpc_signal: req.gpc_signal,
                client_ip: Some(ip),
            },
            gpc_detected,
        )
        .await?;

    jar = jar.add(build_consent_cookie(
        &receipt.consent_id.to_string(),
        state.config.secure_cookies,
    )?);

    if let Some(ref raw_locale) = req.locale
        && let Some(parsed) = Locale::from_code(raw_locale)
    {
        jar = jar.add(build_locale_cookie(parsed, state.config.secure_cookies)?);
    }

    Ok((jar, (StatusCode::CREATED, Json(receipt))).into_response())
}

/// `POST /api/compliance/consent/withdraw`
pub async fn withdraw_consent(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<Response, ApiError> {
    let gpc_detected = detect_gpc(&headers);
    let consent_id = extract_consent_id(&headers);
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        None,
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let receipt = state
        .compliance
        .withdraw_consent(
            auth.principal().as_ref(),
            consent_id,
            jurisdiction,
            gpc_detected,
            Some(&ip),
        )
        .await?;

    let updated_jar = jar.add(build_consent_cookie(
        &receipt.consent_id.to_string(),
        state.config.secure_cookies,
    )?);

    Ok((updated_jar, (StatusCode::OK, Json(receipt))).into_response())
}

/// `GET /api/compliance/legal/{doc}`
pub async fn get_legal_document(
    State(state): State<AppState>,
    auth: OptionalAuth,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(query): Query<ComplianceQuery>,
) -> Result<Response, ApiError> {
    let doc = LegalDocumentKind::parse(&slug).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("Legal document '{slug}' not found."),
        )
    })?;
    let user_pref = auth.0.as_ref().and_then(|(_, u)| u.preferred_locale);
    let locale = resolve_locale(
        &headers,
        query.lang.as_deref(),
        user_pref,
        state.config.default_locale,
    );
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        query.jurisdiction.as_deref(),
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let view = state
        .compliance
        .get_legal_document(doc, locale, jurisdiction)
        .await?;
    let mut resp = (StatusCode::OK, Json(view)).into_response();
    attach_compliance_headers(&mut resp, locale);
    Ok(resp)
}

/// `POST /api/compliance/abuse-reports`
pub async fn submit_abuse_report(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(req): Json<SubmitAbuseReportRequest>,
) -> Result<(StatusCode, Json<distribuk_application::AbuseReportReceiptView>), ApiError> {
    let user_pref = auth.0.as_ref().and_then(|(_, u)| u.preferred_locale);
    let locale = resolve_locale(&headers, None, user_pref, state.config.default_locale);

    let receipt = state
        .compliance
        .submit_abuse_report(
            auth.principal().as_ref(),
            SubmitAbuseReportCommand {
                target_url_or_token: req.target_url_or_token,
                category: req.category,
                description: req.description,
                reporter_email: req.reporter_email,
                client_ip: Some(ip),
            },
            locale,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(receipt)))
}

/// `GET /api/privacy/export` — GDPR Art. 15 & 20 ML-DSA-65 signed personal data archive.
pub async fn export_personal_data(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let locale = resolve_locale(
        &headers,
        None,
        auth.user.preferred_locale,
        state.config.default_locale,
    );
    let archive = state
        .compliance
        .export_personal_data(&auth.principal(), locale, Some(&ip))
        .await?;

    let sha_hdr = HeaderValue::from_str(archive.payload_sha256.as_str()).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("invalid export sha256 header: {e}"),
        )
    })?;
    let body = serde_json::to_vec_pretty(&archive).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("serialize personal data export: {e}"),
        )
    })?;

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
                    "attachment; filename=\"distribuk-personal-data-export.json\"",
                ),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (HeaderName::from_static("x-content-sha256"), sha_hdr),
        ],
        body,
    )
        .into_response())
}

/// `PATCH /api/privacy/profile` — GDPR Art. 16 profile rectification + locale persistence.
pub async fn rectify_profile(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    PeerAddr(peer_addr): PeerAddr,
    headers: HeaderMap,
    mut jar: CookieJar,
    Json(req): Json<RectifyProfileRequest>,
) -> Result<Response, ApiError> {
    let preferred_locale = match req.preferred_locale.as_deref() {
        Some(raw) => Some(Locale::from_code(raw).ok_or_else(|| {
            ApiError::validation(format!(
                "unsupported preferred_locale '{raw}' (expected en|es|fr|de|ja|ar)"
            ))
        })?),
        None => None,
    };
    let jurisdiction = resolve_jurisdiction(
        &headers,
        peer_addr,
        None,
        &state.trusted_proxies,
        state.config.default_jurisdiction,
    );

    let updated = state
        .compliance
        .rectify_profile(
            &auth.principal(),
            RectifyProfileCommand {
                display_name: req.display_name,
                preferred_locale,
                marketing_opt_in: req.marketing_opt_in,
                terms_accepted_version: req.terms_accepted_version,
                jurisdiction,
                client_ip: Some(ip),
            },
        )
        .await?;

    if let Some(loc) = preferred_locale {
        jar = jar.add(build_locale_cookie(loc, state.config.secure_cookies)?);
    }

    Ok((jar, (StatusCode::OK, Json(UserDto::from(&updated)))).into_response())
}

/// `POST /api/privacy/erasure` — GDPR Art. 17 right-to-erasure preserving ML-DSA-65 audit chain.
pub async fn execute_erasure(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<ExecuteErasureRequest>,
) -> Result<Response, ApiError> {
    let locale = resolve_locale(
        &headers,
        None,
        auth.user.preferred_locale,
        state.config.default_locale,
    );
    let receipt = state
        .compliance
        .execute_erasure(
            &auth.principal(),
            ExecuteErasureCommand {
                confirm_email: req.confirm_email,
                reason: req.reason,
                client_ip: Some(ip),
            },
            locale,
        )
        .await?;

    let secure_attr = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let removal_str =
        format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_attr}");
    let removal = Cookie::parse(removal_str).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("construct erasure logout cookie: {e}"),
        )
    })?;
    let updated_jar = jar.add(removal);

    Ok((updated_jar, (StatusCode::OK, Json(receipt))).into_response())
}
