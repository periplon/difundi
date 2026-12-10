use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;
use difundi_domain::{AuthenticatedPrincipal, DomainError, Session, SessionId, User};

use crate::error::ApiError;
use crate::state::AppState;

pub const SESSION_COOKIE_NAME: &str = "difundi_session";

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
/// - ONLY inspects `X-Forwarded-For` (right-to-left skipping trusted proxies) or `X-Real-IP`
///   when the direct peer IP matches a configured trusted proxy.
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
