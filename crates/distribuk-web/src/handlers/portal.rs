use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use distribuk_application::{
    ApplicationError, DownloadAssetCommand, DownloadGroupZipCommand, InspectShareCommand,
    RequestOtpCommand, VerifyOtpCommand, VerifyPassphraseCommand,
};
use distribuk_domain::{AssetId, DomainError, Email, OTP_GRANT_TTL_SECS, ShareToken};

use crate::dto::{
    PublicShareInfoDto, RequestOtpRequest, RequestOtpResponse, VerifyOtpRequest,
    VerifyPassphraseRequest,
};
use crate::error::ApiError;
use crate::extractors::{
    ClientIp, OTP_GRANT_COOKIE_NAME, OptionalAuth, extract_otp_grant_token, resolve_locale,
};
use crate::handlers::assets::build_file_download_response;
use crate::state::AppState;

fn extract_passphrase_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-share-passphrase")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn parse_token(raw: &str) -> Result<ShareToken, ApiError> {
    ShareToken::parse(raw).map_err(|_| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            "Share not found.",
        )
    })
}

fn build_otp_grant_cookie(
    share_token: &ShareToken,
    grant_token: &str,
    secure: bool,
) -> String {
    let mut cookie = format!(
        "{OTP_GRANT_COOKIE_NAME}={grant_token}; HttpOnly; SameSite=Lax; Path=/api/shares/{}; Max-Age={OTP_GRANT_TTL_SECS}",
        share_token.as_str()
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

/// `GET /api/shares/{id}/info`
pub async fn inspect_share(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(raw_token): Path<String>,
) -> Result<Response, ApiError> {
    let token = parse_token(&raw_token)?;
    let otp_grant_token = extract_otp_grant_token(&headers);
    let passphrase = extract_passphrase_header(&headers).filter(|p| !p.trim().is_empty());

    if passphrase.is_some()
        && let Err(retry_after) = state
            .rate_limiter
            .check_passphrase_lockout(&ip, token.as_str())
    {
        return Err(ApiError::rate_limited(retry_after));
    }

    let supplied_passphrase = passphrase.is_some();
    let info = state
        .downloads
        .inspect_share(InspectShareCommand {
            token: token.clone(),
            caller: auth.principal(),
            otp_grant_token,
            passphrase,
            client_ip: Some(ip.clone()),
        })
        .await?;

    let dto = PublicShareInfoDto::from(info);
    if supplied_passphrase
        && dto.requires_passphrase
        && dto.access_granted
        && dto.lifecycle_state == "active"
    {
        if dto.passphrase_verified {
            state
                .rate_limiter
                .reset_passphrase_failures(&ip, token.as_str());
        } else {
            state
                .rate_limiter
                .record_passphrase_failure(&ip, token.as_str());
        }
    }

    let mut response = (StatusCode::OK, Json(dto)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `POST /api/shares/{id}/otp/request`
pub async fn request_share_otp(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(raw_token): Path<String>,
    Json(req): Json<RequestOtpRequest>,
) -> Result<Json<RequestOtpResponse>, ApiError> {
    let token = parse_token(&raw_token)?;
    let email = Email::parse(&req.email)?;
    let locale = resolve_locale(&headers, None, None, state.config.default_locale);

    let res = state
        .downloads
        .request_share_otp(RequestOtpCommand {
            token,
            email,
            locale,
            client_ip: Some(ip),
        })
        .await?;

    Ok(Json(RequestOtpResponse {
        sent: res.sent,
        cooldown_secs: res.cooldown_secs,
        expires_in_secs: res.expires_in_secs,
    }))
}

/// `POST /api/shares/{id}/otp/verify`
pub async fn verify_share_otp(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    Path(raw_token): Path<String>,
    Json(req): Json<VerifyOtpRequest>,
) -> Result<Response, ApiError> {
    let token = parse_token(&raw_token)?;
    let email = Email::parse(&req.email)?;

    let verified = state
        .downloads
        .verify_share_otp(VerifyOtpCommand {
            token: token.clone(),
            email,
            code: req.code,
            caller: auth.principal(),
            client_ip: Some(ip),
        })
        .await?;

    let cookie_val = build_otp_grant_cookie(
        &token,
        verified.grant.token.as_str(),
        state.config.secure_cookies,
    );
    let mut response = (StatusCode::OK, Json(PublicShareInfoDto::from(verified.share_info)))
        .into_response();
    if let Ok(hdr) = HeaderValue::from_str(&cookie_val) {
        response.headers_mut().append(header::SET_COOKIE, hdr);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// `POST /api/shares/{id}/verify-passphrase`
pub async fn verify_passphrase(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(raw_token): Path<String>,
    Json(req): Json<VerifyPassphraseRequest>,
) -> Result<Response, ApiError> {
    let token = parse_token(&raw_token)?;
    let otp_grant_token = extract_otp_grant_token(&headers);

    if let Err(retry_after) = state
        .rate_limiter
        .check_passphrase_lockout(&ip, token.as_str())
    {
        return Err(ApiError::rate_limited(retry_after));
    }

    let result = state
        .downloads
        .verify_share_passphrase(VerifyPassphraseCommand {
            token: token.clone(),
            passphrase: req.passphrase,
            caller: auth.principal(),
            otp_grant_token,
            client_ip: Some(ip.clone()),
        })
        .await;

    match result {
        Ok(info) => {
            state
                .rate_limiter
                .reset_passphrase_failures(&ip, token.as_str());
            let mut response = (StatusCode::OK, Json(PublicShareInfoDto::from(info))).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            Ok(response)
        }
        Err(ApplicationError::Domain(DomainError::InvalidPassphrase)) => {
            state
                .rate_limiter
                .record_passphrase_failure(&ip, token.as_str());
            Err(ApiError::from(DomainError::InvalidPassphrase))
        }
        Err(err) => Err(ApiError::from(err)),
    }
}

/// `GET /api/shares/{id}/download/{asset_id}`
pub async fn download_shared_asset(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path((raw_token, asset_id)): Path<(String, AssetId)>,
) -> Result<Response, ApiError> {
    let token = parse_token(&raw_token)?;
    let otp_grant_token = extract_otp_grant_token(&headers);
    let passphrase = extract_passphrase_header(&headers);

    if passphrase.is_some()
        && let Err(retry_after) = state
            .rate_limiter
            .check_passphrase_lockout(&ip, token.as_str())
    {
        return Err(ApiError::rate_limited(retry_after));
    }

    let result = state
        .downloads
        .download_asset(DownloadAssetCommand {
            token: token.clone(),
            asset_id,
            caller: auth.principal(),
            otp_grant_token,
            passphrase,
            client_ip: Some(ip.clone()),
        })
        .await;

    match result {
        Ok(file) => Ok(build_file_download_response(file)),
        Err(ApplicationError::Domain(DomainError::InvalidPassphrase)) => {
            state
                .rate_limiter
                .record_passphrase_failure(&ip, token.as_str());
            Err(ApiError::from(DomainError::InvalidPassphrase))
        }
        Err(err) => Err(ApiError::from(err)),
    }
}

/// `GET /api/shares/{id}/download-zip`
pub async fn download_shared_zip(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(raw_token): Path<String>,
) -> Result<Response, ApiError> {
    let token = parse_token(&raw_token)?;
    let otp_grant_token = extract_otp_grant_token(&headers);
    let passphrase = extract_passphrase_header(&headers);

    if passphrase.is_some()
        && let Err(retry_after) = state
            .rate_limiter
            .check_passphrase_lockout(&ip, token.as_str())
    {
        return Err(ApiError::rate_limited(retry_after));
    }

    let result = state
        .downloads
        .download_group_zip(DownloadGroupZipCommand {
            token: token.clone(),
            caller: auth.principal(),
            otp_grant_token,
            passphrase,
            client_ip: Some(ip.clone()),
        })
        .await;

    match result {
        Ok(file) => Ok(build_file_download_response(file)),
        Err(ApplicationError::Domain(DomainError::InvalidPassphrase)) => {
            state
                .rate_limiter
                .record_passphrase_failure(&ip, token.as_str());
            Err(ApiError::from(DomainError::InvalidPassphrase))
        }
        Err(err) => Err(ApiError::from(err)),
    }
}
