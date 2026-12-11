use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use distribuk_application::{
    CreateGroupCommand, DownloadedFile, UpdateGroupCommand, UploadAssetCommand,
};
use distribuk_domain::{
    AssetId, GroupId, TextAssetContentType, resolve_text_asset_filename,
};
use serde::Deserialize;
use serde_json::json;

use crate::dto::{
    AssetDto, AssetsListResponse, CreateTextAssetRequest, GroupDetailDto, GroupDto,
    GroupMutationRequest, GroupsListResponse,
};
use crate::error::ApiError;
use crate::extractors::{ClientIp, RequireAuth};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct ListAssetsQuery {
    pub group_id: Option<GroupId>,
}

#[derive(Deserialize, Default)]
pub struct DeleteGroupQuery {
    #[serde(default)]
    pub delete_assets: bool,
}

/// `POST /api/assets` (multipart/form-data: `file` + optional `group_id`)
pub async fn upload_asset(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<AssetDto>), ApiError> {
    let mut raw_filename: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut group_id: Option<GroupId> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::validation(format!("invalid multipart payload: {e}")))?
    {
        let field_name = field.name().unwrap_or_default().to_owned();
        match field_name.as_str() {
            "file" => {
                raw_filename = field.file_name().map(str::to_owned);
                content_type = field.content_type().map(str::to_owned);
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::validation(format!("failed reading uploaded file: {e}")))?;
                file_bytes = Some(data.to_vec());
            }
            "group_id" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| ApiError::validation(format!("invalid group_id field: {e}")))?;
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    let parsed: GroupId = trimmed
                        .parse()
                        .map_err(|_| ApiError::validation("group_id must be a valid UUID"))?;
                    group_id = Some(parsed);
                }
            }
            _ => {}
        }
    }

    let bytes = file_bytes.ok_or_else(|| ApiError::validation("missing required 'file' field"))?;
    let filename = raw_filename
        .filter(|n| !n.trim().is_empty())
        .ok_or_else(|| ApiError::validation("uploaded file must include a non-empty filename"))?;

    let asset = state
        .assets
        .upload_asset(UploadAssetCommand {
            caller: auth.principal(),
            raw_filename: filename,
            content_type,
            group_id,
            bytes,
            client_ip: Some(ip),
        })
        .await?;

    Ok((StatusCode::CREATED, Json(AssetDto::from(asset))))
}

/// `POST /api/assets/text` (application/json: `{ filename?, content, content_type?, group_id? }`)
pub async fn create_text_asset(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    payload: Result<Json<CreateTextAssetRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssetDto>), ApiError> {
    let Json(req) = match payload {
        Ok(json_body) => json_body,
        Err(JsonRejection::BytesRejection(ref bytes_err))
            if bytes_err.status() == StatusCode::PAYLOAD_TOO_LARGE =>
        {
            let max_bytes = state.config.quota_config.max_single_asset_bytes;
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SINGLE_ASSET_TOO_LARGE",
                format!(
                    "Pasted text request exceeds the maximum allowed payload size ({max_bytes} bytes)."
                ),
            )
            .with_details(json!({ "max_bytes": max_bytes })));
        }
        Err(err) => {
            return Err(ApiError::validation(format!(
                "invalid JSON text asset payload: {err}"
            )));
        }
    };

    let content_type = TextAssetContentType::parse(req.content_type.as_deref())?;
    let filename =
        resolve_text_asset_filename(req.filename.as_deref(), content_type, state.clock.now())?;
    let bytes = req.content.into_bytes();

    let asset = state
        .assets
        .upload_asset(UploadAssetCommand {
            caller: auth.principal(),
            raw_filename: filename.as_str().to_owned(),
            content_type: Some(content_type.as_mime().to_owned()),
            group_id: req.group_id,
            bytes,
            client_ip: Some(ip),
        })
        .await?;

    Ok((StatusCode::CREATED, Json(AssetDto::from(asset))))
}

/// `GET /api/assets`
pub async fn list_assets(
    State(state): State<AppState>,
    auth: RequireAuth,
    Query(query): Query<ListAssetsQuery>,
) -> Result<Json<AssetsListResponse>, ApiError> {
    let assets = state
        .assets
        .list_assets(&auth.principal(), query.group_id)
        .await?;
    Ok(Json(AssetsListResponse {
        assets: assets.into_iter().map(AssetDto::from).collect(),
    }))
}

/// `GET /api/assets/{asset_id}`
pub async fn get_asset(
    State(state): State<AppState>,
    auth: RequireAuth,
    Path(asset_id): Path<AssetId>,
) -> Result<Json<AssetDto>, ApiError> {
    let asset = state.assets.get_asset(&auth.principal(), asset_id).await?;
    Ok(Json(AssetDto::from(asset)))
}

/// `GET /api/assets/{asset_id}/download`
pub async fn download_own_asset(
    State(state): State<AppState>,
    auth: RequireAuth,
    Path(asset_id): Path<AssetId>,
) -> Result<Response, ApiError> {
    let file = state
        .assets
        .download_own_asset(&auth.principal(), asset_id)
        .await?;
    Ok(build_file_download_response(file))
}

/// `DELETE /api/assets/{asset_id}`
pub async fn delete_asset(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Path(asset_id): Path<AssetId>,
) -> Result<StatusCode, ApiError> {
    state
        .assets
        .delete_asset(&auth.principal(), asset_id, Some(&ip))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/groups`
pub async fn create_group(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Json(req): Json<GroupMutationRequest>,
) -> Result<(StatusCode, Json<GroupDto>), ApiError> {
    let group = state
        .assets
        .create_group(CreateGroupCommand {
            caller: auth.principal(),
            name: req.name,
            description: req.description,
            asset_ids: req.asset_ids,
            client_ip: Some(ip),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(GroupDto::from(group))))
}

/// `GET /api/groups`
pub async fn list_groups(
    State(state): State<AppState>,
    auth: RequireAuth,
) -> Result<Json<GroupsListResponse>, ApiError> {
    let groups = state.assets.list_groups(&auth.principal()).await?;
    Ok(Json(GroupsListResponse {
        groups: groups.into_iter().map(GroupDto::from).collect(),
    }))
}

/// `GET /api/groups/{group_id}`
pub async fn get_group(
    State(state): State<AppState>,
    auth: RequireAuth,
    Path(group_id): Path<GroupId>,
) -> Result<Json<GroupDetailDto>, ApiError> {
    let detail = state.assets.get_group(&auth.principal(), group_id).await?;
    Ok(Json(GroupDetailDto::from(detail)))
}

/// `PUT /api/groups/{group_id}`
pub async fn update_group(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Path(group_id): Path<GroupId>,
    Json(req): Json<GroupMutationRequest>,
) -> Result<Json<GroupDto>, ApiError> {
    let updated = state
        .assets
        .update_group(UpdateGroupCommand {
            caller: auth.principal(),
            group_id,
            name: req.name,
            description: req.description,
            asset_ids: req.asset_ids,
            client_ip: Some(ip),
        })
        .await?;
    Ok(Json(GroupDto::from(updated)))
}

/// `DELETE /api/groups/{group_id}`
pub async fn delete_group(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    Path(group_id): Path<GroupId>,
    Query(query): Query<DeleteGroupQuery>,
) -> Result<StatusCode, ApiError> {
    state
        .assets
        .delete_group(&auth.principal(), group_id, query.delete_assets, Some(&ip))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Builds a binary download response with `Content-Disposition`, `X-Content-SHA256`, and `Cache-Control: no-store`.
pub fn build_file_download_response(file: DownloadedFile) -> Response {
    let safe_ascii = sanitize_header_filename(&file.filename);
    let encoded_utf8 = percent_encode_filename(&file.filename);
    let content_disposition =
        format!("attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{encoded_utf8}");

    let preview_verified =
        distribuk_domain::PreviewPolicy::verify_magic_bytes(&file.content_type, &file.bytes);

    let mut resp = (StatusCode::OK, file.bytes).into_response();
    let headers = resp.headers_mut();
    if let Ok(ct) = HeaderValue::from_str(&file.content_type) {
        headers.insert(header::CONTENT_TYPE, ct);
    } else {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Ok(cd) = HeaderValue::from_str(&content_disposition) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    if let Ok(sha) = HeaderValue::from_str(file.sha256.as_str()) {
        headers.insert(HeaderName::from_static("x-content-sha256"), sha);
    }
    headers.insert(
        HeaderName::from_static("x-distribuk-preview-verified"),
        HeaderValue::from_static(if preview_verified { "1" } else { "0" }),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn sanitize_header_filename(name: &str) -> String {
    let out: String = name
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .filter(|c| !matches!(c, '"' | '\\' | ';' | '/'))
        .collect();
    if out.trim().is_empty() {
        "download.bin".to_owned()
    } else {
        out
    }
}

fn percent_encode_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        let ok = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if ok {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
