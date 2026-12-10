use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use distribuk_application::{
    ApplicationError, DownloadAssetCommand, DownloadGroupZipCommand, InspectShareCommand,
    VerifyPassphraseCommand,
};
use distribuk_domain::{AssetId, DomainError, ShareToken};

use crate::dto::{PublicShareInfoDto, VerifyPassphraseRequest};
use crate::error::ApiError;
use crate::extractors::{ClientIp, OptionalAuth};
use crate::handlers::assets::build_file_download_response;
use crate::state::AppState;

fn extract_passphrase_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-share-passphrase")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn parse_token(raw: &str) -> Result<ShareToken, ApiError> {
    ShareToken::parse(raw)
        .map_err(|_| ApiError::new(axum::http::StatusCode::NOT_FOUND, "NOT_FOUND", "Share not found."))
}

/// `GET /api/shares/{id}/info`
pub async fn inspect_share(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Path(raw_token): Path<String>,
) -> Result<Json<PublicShareInfoDto>, ApiError> {
    let token = parse_token(&raw_token)?;
    let passphrase = extract_passphrase_header(&headers)
        .filter(|p| !p.trim().is_empty());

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
            passphrase,
            client_ip: Some(ip.clone()),
        })
        .await?;

    if supplied_passphrase && info.requires_passphrase {
        if info.passphrase_verified {
            state
                .rate_limiter
                .reset_passphrase_failures(&ip, token.as_str());
        } else {
            state
                .rate_limiter
                .record_passphrase_failure(&ip, token.as_str());
        }
    }

    Ok(Json(PublicShareInfoDto::from(info)))
}

/// `POST /api/shares/{id}/verify-passphrase`
pub async fn verify_passphrase(
    State(state): State<AppState>,
    auth: OptionalAuth,
    ClientIp(ip): ClientIp,
    Path(raw_token): Path<String>,
    Json(req): Json<VerifyPassphraseRequest>,
) -> Result<Json<PublicShareInfoDto>, ApiError> {
    let token = parse_token(&raw_token)?;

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
            client_ip: Some(ip.clone()),
        })
        .await;

    match result {
        Ok(info) => {
            state
                .rate_limiter
                .reset_passphrase_failures(&ip, token.as_str());
            Ok(Json(PublicShareInfoDto::from(info)))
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
