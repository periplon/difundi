use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use distribuk_domain::{
    AuthenticatedPrincipal, ComplianceJurisdiction, ConsentId, DomainError, Locale, OtpGrantToken,
    Session, SessionId, User,
};

use crate::error::ApiError;
use crate::state::AppState;

pub const SESSION_COOKIE_NAME: &str = "distribuk_session";
pub const OTP_GRANT_COOKIE_NAME: &str = "distribuk_otp_grant";
pub const CONSENT_COOKIE_NAME: &str = "distribuk_consent_id";
pub const LOCALE_COOKIE_NAME: &str = "distribuk_locale";
pub const JURISDICTION_COOKIE_NAME: &str = "distribuk_jurisdiction";

/// Extracts an optional share-scoped `OtpGrantToken` from the `distribuk_otp_grant` cookie.
pub fn extract_otp_grant_token(headers: &HeaderMap) -> Option<OtpGrantToken> {
    let jar = CookieJar::from_headers(headers);
    let raw = jar.get(OTP_GRANT_COOKIE_NAME)?.value();
    OtpGrantToken::parse(raw).ok()
}

/// Returns `true` iff the HTTP request asserts Global Privacy Control (`Sec-GPC: 1`).
pub fn detect_gpc(headers: &HeaderMap) -> bool {
    headers
        .get("sec-gpc")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("1")
}

/// Extracts an optional `ConsentId` UUID from the `distribuk_consent_id` cookie.
pub fn extract_consent_id(headers: &HeaderMap) -> Option<ConsentId> {
    let jar = CookieJar::from_headers(headers);
    let raw = jar.get(CONSENT_COOKIE_NAME)?.value();
    raw.parse().ok()
}

/// Resolves the request's regulatory jurisdiction safely:
/// 1. ONLY if `peer_ip` matches `trusted_proxies`, inspects `CF-IPCountry` then `X-Country-Code`.
/// 2. Optional `?jurisdiction=` query param or `distribuk_jurisdiction` cookie.
/// 3. Configured default (`GlobalStrict`).
pub fn resolve_jurisdiction(
    headers: &HeaderMap,
    connect_info: Option<SocketAddr>,
    query_override: Option<&str>,
    trusted_proxies: &[TrustedProxyCidr],
    default_jurisdiction: ComplianceJurisdiction,
) -> ComplianceJurisdiction {
    let peer_ip = connect_info
        .map(|addr| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if is_trusted_proxy(peer_ip, trusted_proxies) {
        for hdr in ["cf-ipcountry", "x-country-code"] {
            if let Some(code) = headers.get(hdr).and_then(|v| v.to_str().ok())
                && let Some(j) = ComplianceJurisdiction::from_country_code(code)
            {
                return j;
            }
        }
    }

    if let Some(j) = query_override.and_then(ComplianceJurisdiction::parse) {
        return j;
    }

    let jar = CookieJar::from_headers(headers);
    if let Some(cookie_val) = jar.get(JURISDICTION_COOKIE_NAME).map(|c| c.value())
        && let Some(j) = ComplianceJurisdiction::parse(cookie_val)
    {
        return j;
    }

    default_jurisdiction
}

/// Resolves the request's effective UI/legal/email `Locale` following the 5-level priority order.
pub fn resolve_locale(
    headers: &HeaderMap,
    query_lang: Option<&str>,
    user_preferred: Option<Locale>,
    default_locale: Locale,
) -> Locale {
    let jar = CookieJar::from_headers(headers);
    let cookie_lang = jar.get(LOCALE_COOKIE_NAME).map(|c| c.value().to_owned());
    let accept_lang = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    Locale::negotiate(
        query_lang,
        user_preferred,
        cookie_lang.as_deref(),
        accept_lang,
        default_locale,
    )
}

/// Optional peer `SocketAddr` extractor (returns `None` in direct `oneshot` tests).
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for PeerAddr {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

/// Parsed IP or CIDR range representing a trusted reverse proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxyCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl TrustedProxyCidr {
    /// Parses either a single IP (`"127.0.0.1"`, `"::1"`) or CIDR (`"10.0.0.0/8"`, `"fc00::/7"`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if let Some((ip_part, mask_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid trusted proxy IP '{ip_part}': {e}"))?;
            let max_bits = match ip {
                IpAddr::V4(_) => 32u8,
                IpAddr::V6(_) => 128u8,
            };
            let prefix_len: u8 = mask_part
                .trim()
                .parse()
                .map_err(|e| format!("invalid trusted proxy CIDR mask '{mask_part}': {e}"))?;
            if prefix_len > max_bits {
                return Err(format!(
                    "trusted proxy CIDR prefix /{prefix_len} exceeds max /{max_bits}"
                ));
            }
            Ok(Self {
                network: ip,
                prefix_len,
            })
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|e| format!("invalid trusted proxy IP '{trimmed}': {e}"))?;
            let prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self {
                network: ip,
                prefix_len,
            })
        }
    }

    pub fn matches(&self, candidate: IpAddr) -> bool {
        match (self.network, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

pub fn is_trusted_proxy(ip: IpAddr, trusted_proxies: &[TrustedProxyCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.matches(ip))
}

/// Extracts the authenticated client IP securely:
/// - Defaults strictly to the direct TCP peer IP (`connect_info`).
/// - ONLY inspects `Fly-Client-IP`, `X-Forwarded-For` (right-to-left skipping trusted proxies),
///   or `X-Real-IP` when the direct peer IP matches a configured trusted proxy.
pub fn extract_client_ip(
    headers: &HeaderMap,
    connect_info: Option<SocketAddr>,
    trusted_proxies: &[TrustedProxyCidr],
) -> String {
    let peer_ip = connect_info
        .map(|addr| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if !is_trusted_proxy(peer_ip, trusted_proxies) {
        return peer_ip.to_string();
    }

    if let Some(fly_ip) = headers
        .get("fly-client-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        return fly_ip.to_string();
    }

    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        for raw_hop in xff.rsplit(',') {
            let trimmed = raw_hop.trim();
            if let Ok(hop_ip) = trimmed.parse::<IpAddr>()
                && !is_trusted_proxy(hop_ip, trusted_proxies)
            {
                return hop_ip.to_string();
            }
        }
    }

    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<IpAddr>().ok())
    {
        return real_ip.to_string();
    }

    peer_ip.to_string()
}

/// Client IP extractor honoring `AppState`'s configured `trusted_proxies`.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(extract_client_ip(
            &parts.headers,
            addr,
            &state.trusted_proxies,
        )))
    }
}

/// Optional authenticated session extractor. Never fails on missing/expired sessions.
#[derive(Debug, Clone)]
pub struct OptionalAuth(pub Option<(Session, User)>);

impl OptionalAuth {
    pub fn principal(&self) -> Option<AuthenticatedPrincipal> {
        self.0.as_ref().map(|(_, u)| u.as_principal())
    }
}

impl FromRequestParts<AppState> for OptionalAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        let Some(cookie) = jar.get(SESSION_COOKIE_NAME) else {
            return Ok(Self(None));
        };
        let Ok(session_id) = SessionId::parse(cookie.value()) else {
            return Ok(Self(None));
        };
        let resolved = state.auth.get_session(&session_id).await?;
        Ok(Self(resolved))
    }
}

/// Strict authenticated user extractor returning `401 AUTHENTICATION_REQUIRED` when unauthenticated.
#[derive(Debug, Clone)]
pub struct RequireAuth {
    pub session: Session,
    pub user: User,
}

impl RequireAuth {
    pub fn principal(&self) -> AuthenticatedPrincipal {
        self.user.as_principal()
    }
}

impl FromRequestParts<AppState> for RequireAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let OptionalAuth(opt) = OptionalAuth::from_request_parts(parts, state).await?;
        match opt {
            Some((session, user)) => Ok(Self { session, user }),
            None => Err(ApiError::from(DomainError::AuthenticationRequired)),
        }
    }
}

/// Strict administrator extractor returning `403 ACCESS_DENIED` for non-admin sessions.
#[derive(Debug, Clone)]
pub struct RequireAdmin(pub RequireAuth);

impl FromRequestParts<AppState> for RequireAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let auth = RequireAuth::from_request_parts(parts, state).await?;
        if !auth.user.is_admin {
            return Err(ApiError::from(DomainError::AccessDenied));
        }
        Ok(Self(auth))
    }
}
