use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use distribuk_application::CreateShareCommand;
use distribuk_domain::ShareId;

use crate::dto::{CreateShareRequest, RevokeShareRequest, ShareDto, SharesListResponse};
use crate::error::ApiError;
use crate::extractors::{ClientIp, RequireAuth};
use crate::state::AppState;

/// `POST /api/shares`
pub async fn create_share(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Json(req): Json<CreateShareRequest>,
) -> Result<(StatusCode, Json<ShareDto>), ApiError> {
    let share = state
        .shares
        .create_share(CreateShareCommand {
            caller: auth.principal(),
            target: req.target,
            title: req.title,
            access_policy: req.access_policy,
            passphrase: req.passphrase,
            expiration_policy: req.expiration_policy,
            notify_owner_on_download: req.notify_owner_on_download,
            send_invite_emails: req.send_invite_emails,
            client_ip: Some(ip),
        })
        .await?;

    let url = state.share_url(share.token.as_str());
    let now = state.clock.now();
    Ok((
        StatusCode::CREATED,
        Json(ShareDto::from_share(share, now, url)),
    ))
}

/// `GET /api/shares`
pub async fn list_shares(
    State(state): State<AppState>,
    auth: RequireAuth,
) -> Result<Json<SharesListResponse>, ApiError> {
    let shares = state.shares.list_shares(&auth.principal()).await?;
    let now = state.clock.now();
    let dtos = shares
        .into_iter()
        .map(|s| {
            let url = state.share_url(s.token.as_str());
            ShareDto::from_share(s, now, url)
        })
        .collect();
    Ok(Json(SharesListResponse { shares: dtos }))
}

/// `GET /api/shares/{id}`
pub async fn get_share(
    State(state): State<AppState>,
    auth: RequireAuth,
    Path(raw_id): Path<String>,
) -> Result<Json<ShareDto>, ApiError> {
    let share_id: ShareId = raw_id
        .parse()
        .map_err(|_| ApiError::validation("share_id must be a valid UUID"))?;
    let share = state.shares.get_share(&auth.principal(), share_id).await?;
    let url = state.share_url(share.token.as_str());
    Ok(Json(ShareDto::from_share(share, state.clock.now(), url)))
}

/// `POST /api/shares/{id}/revoke`
pub async fn revoke_share(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Path(raw_id): Path<String>,
    body: Option<Json<RevokeShareRequest>>,
) -> Result<Json<ShareDto>, ApiError> {
    let share_id: ShareId = raw_id
        .parse()
        .map_err(|_| ApiError::validation("share_id must be a valid UUID"))?;
    let reason = body.and_then(|Json(b)| b.reason);
    let share = state
        .shares
        .revoke_share(&auth.principal(), share_id, reason, Some(&ip))
        .await?;
    let url = state.share_url(share.token.as_str());
    Ok(Json(ShareDto::from_share(share, state.clock.now(), url)))
}
