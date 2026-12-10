use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::Cookie;
use serde::Deserialize;

use crate::dto::{MeResponse, UserDto};
use crate::error::ApiError;
use crate::extractors::{ClientIp, OptionalAuth, RequireAuth, SESSION_COOKIE_NAME};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct GoogleLoginQuery {
    pub return_to: Option<String>,
}

#[derive(Deserialize)]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// `GET /auth/google?return_to=/...`
pub async fn start_google_login(
    State(state): State<AppState>,
    Query(query): Query<GoogleLoginQuery>,
) -> Result<Redirect, ApiError> {
    let auth_url = state.auth.start_google_login(query.return_to).await?;
    Ok(Redirect::to(&auth_url))
}

/// `GET /auth/callback?code=...&state=...`
pub async fn google_callback(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    jar: CookieJar,
    Query(query): Query<OAuthCallbackQuery>,
) -> Result<Response, ApiError> {
    if let Some(err) = query.error {
        let code = if err.trim() == "access_denied" {
            "access_denied"
        } else {
            "oauth_failed"
        };
        return Ok(Redirect::to(&format!("/?auth_error={code}")).into_response());
    }

    let code = query.code.unwrap_or_default();
    let oauth_state = query.state.unwrap_or_default();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());

    let result = state
        .auth
        .complete_google_callback(&code, &oauth_state, user_agent, Some(&ip))
        .await?;

    let secure_attr = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let cookie_str = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Lax; Path=/; Max-Age={}{secure_attr}",
        result.session.id.as_str(),
        state.config.session_ttl_secs
    );
    let cookie = Cookie::parse(cookie_str).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("construct session cookie: {e}"),
        )
    })?;

    let updated_jar = jar.add(cookie);
    Ok((updated_jar, Redirect::to(&result.return_to)).into_response())
}

/// `POST /auth/logout`
pub async fn logout(
    State(state): State<AppState>,
    auth: RequireAuth,
    ClientIp(ip): ClientIp,
    jar: CookieJar,
) -> Result<Response, ApiError> {
    state.auth.logout(&auth.session.id, Some(&ip)).await?;

    let secure_attr = if state.config.secure_cookies {
        "; Secure"
    } else {
        ""
    };
    let removal_str = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_attr}"
    );
    let removal = Cookie::parse(removal_str).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            format!("construct logout cookie: {e}"),
        )
    })?;

    let updated_jar = jar.add(removal);
    Ok((updated_jar, StatusCode::NO_CONTENT).into_response())
}

/// `GET /api/me`
pub async fn me(OptionalAuth(opt): OptionalAuth) -> Json<MeResponse> {
    match opt {
        Some((session, user)) => Json(MeResponse {
            authenticated: true,
            user: Some(UserDto::from(&user)),
            csrf_token: Some(session.csrf_token),
        }),
        None => Json(MeResponse {
            authenticated: false,
            user: None,
            csrf_token: None,
        }),
    }
}
