use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use distribuk_domain::{
    AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome, Email, OAuthPendingState, Session,
    SessionId, User, UserId,
};

use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, ClockPort, CryptoPort, IdGeneratorPort, MetadataStorePort, OAuthProviderPort,
};
use crate::use_cases::{AuthCallbackResult, AuthUseCases};

const OAUTH_STATE_TTL_SECS: i64 = 600; // 10 minutes

/// Configuration parameters for `AuthService`.
#[derive(Debug, Clone)]
pub struct AuthServiceConfig {
    pub session_ttl_secs: u64,
    pub admin_emails: HashSet<Email>,
}

/// Application service implementing Google OAuth2 Authorization Code + PKCE & session lifecycle.
pub struct AuthService {
    oauth: Arc<dyn OAuthProviderPort>,
    metadata: Arc<dyn MetadataStorePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    config: AuthServiceConfig,
}

impl AuthService {
    pub fn new(
        oauth: Arc<dyn OAuthProviderPort>,
        metadata: Arc<dyn MetadataStorePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
        config: AuthServiceConfig,
    ) -> Self {
        Self {
            oauth,
            metadata,
            crypto,
            audit,
            clock,
            ids,
            config,
        }
    }
}

#[async_trait]
impl AuthUseCases for AuthService {
    async fn start_google_login(&self, return_to: Option<String>) -> AppResult<String> {
        let now = self.clock.now();
        let state = self.ids.new_secure_token();
        let nonce = self.ids.new_secure_token();
        // RFC 7636 PKCE verifier (64-86 url-safe chars via 2x 256-bit tokens or single 43-char 256-bit token;
        // 43 chars of base64url(32 random bytes) is strictly RFC 7636 compliant: 43..=128 chars!)
        let pkce_verifier = format!("{}{}", self.ids.new_secure_token(), &self.ids.new_secure_token()[..21]);
        let challenge_digest = self.crypto.sha256_bytes(pkce_verifier.as_bytes());
        let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);

        let sanitized_return_to = OAuthPendingState::sanitize_return_to(return_to.as_deref());
        let pending = OAuthPendingState {
            state: state.clone(),
            pkce_verifier,
            nonce: nonce.clone(),
            return_to: sanitized_return_to,
            created_at: now,
            expires_at: now + Duration::seconds(OAUTH_STATE_TTL_SECS),
        };
        self.metadata.put_oauth_state(&pending).await?;
        self.oauth
            .build_authorization_url(&state, &code_challenge, &nonce)
    }

    async fn complete_google_callback(
        &self,
        code: &str,
        state: &str,
        user_agent: Option<&str>,
        client_ip: Option<&str>,
    ) -> AppResult<AuthCallbackResult> {
        if code.trim().is_empty() || state.trim().is_empty() {
            return Err(ApplicationError::Auth(
                "missing OAuth2 code or state parameter".into(),
            ));
        }

        let pending = self
            .metadata
            .take_oauth_state(state)
            .await?
            .ok_or_else(|| ApplicationError::Auth("invalid or already-used OAuth2 state".into()))?;

        let now = self.clock.now();
        if pending.is_expired(now) {
            return Err(ApplicationError::Auth("OAuth2 login state has expired".into()));
        }

        let userinfo = self
            .oauth
            .exchange_code_for_userinfo(code, &pending.pkce_verifier)
            .await?;

        if !userinfo.email_verified {
            return Err(ApplicationError::Auth(
                "Google account email address is not verified".into(),
            ));
        }

        let sanitized_avatar = sanitize_avatar_url(userinfo.avatar_url);
        let is_admin = self.config.admin_emails.contains(&userinfo.email);
        let existing = match self.metadata.get_user_by_google_sub(&userinfo.sub).await? {
            Some(user) => Some(user),
            None => self.metadata.get_user_by_email(&userinfo.email).await?,
        };

        let user = match existing {
            Some(mut u) => {
                u.google_sub = userinfo.sub;
                u.email = userinfo.email;
                u.display_name = userinfo.display_name;
                u.avatar_url = sanitized_avatar;
                u.is_admin = is_admin;
                u.last_login_at = now;
                u
            }
            None => User {
                id: UserId::from_uuid(self.ids.new_uuid()),
                google_sub: userinfo.sub,
                email: userinfo.email,
                display_name: userinfo.display_name,
                avatar_url: sanitized_avatar,
                is_admin,
                created_at: now,
                last_login_at: now,
                preferred_locale: None,
                marketing_opt_in: false,
                terms_accepted_version: None,
                terms_accepted_at: None,
                privacy_accepted_version: None,
            },
        };
        self.metadata.upsert_user(&user).await?;

        let session_id = SessionId::parse(self.ids.new_secure_token())?;
        let csrf_token = self.ids.new_secure_token();
        let ttl_secs = i64::try_from(self.config.session_ttl_secs).unwrap_or(86_400);
        let user_agent_hash = user_agent
            .filter(|ua| !ua.is_empty())
            .map(|ua| self.crypto.sha256_hex(ua.as_bytes()));

        let session = Session {
            id: session_id,
            user_id: user.id,
            user_email: user.email.clone(),
            is_admin: user.is_admin,
            csrf_token,
            created_at: now,
            expires_at: now + Duration::seconds(ttl_secs),
            last_seen_at: now,
            user_agent_hash,
        };
        self.metadata.put_session(&session).await?;

        let mut metadata = BTreeMap::new();
        metadata.insert("is_admin".into(), user.is_admin.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::UserLoggedIn,
                actor: AuditActor {
                    user_id: Some(user.id),
                    email: Some(user.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("user".into()),
                target_id: Some(user.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata,
            })
            .await?;

        let return_to = pending.return_to.unwrap_or_else(|| "/".to_owned());
        Ok(AuthCallbackResult {
            session,
            user,
            return_to,
        })
    }

    async fn get_session(&self, session_id: &SessionId) -> AppResult<Option<(Session, User)>> {
        let Some(session) = self.metadata.get_session(session_id).await? else {
            return Ok(None);
        };
        if session.is_expired(self.clock.now()) {
            let _ = self.metadata.delete_session(session_id).await;
            return Ok(None);
        }
        let Some(user) = self.metadata.get_user_by_id(session.user_id).await? else {
            let _ = self.metadata.delete_session(session_id).await;
            return Ok(None);
        };
        Ok(Some((session, user)))
    }

    async fn logout(&self, session_id: &SessionId, client_ip: Option<&str>) -> AppResult<()> {
        let existing = self.metadata.get_session(session_id).await?;
        self.metadata.delete_session(session_id).await?;

        if let Some(session) = existing {
            self.audit
                .append(AuditEntryDraft {
                    event_type: AuditEventType::UserLoggedOut,
                    actor: AuditActor {
                        user_id: Some(session.user_id),
                        email: Some(session.user_email),
                        ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                    },
                    target_type: Some("user".into()),
                    target_id: Some(session.user_id.to_string()),
                    outcome: AuditOutcome::Success,
                    metadata: BTreeMap::new(),
                })
                .await?;
        }
        Ok(())
    }

    async fn purge_expired_auth_artifacts(&self) -> AppResult<(u64, u64)> {
        let now = self.clock.now();
        let purged_sessions = self.metadata.purge_expired_sessions(now).await?;
        let purged_states = self.metadata.purge_expired_oauth_states(now).await?;
        Ok((purged_sessions, purged_states))
    }
}

/// Accepts only `https://` URLs (or `http://localhost` / `http://127.0.0.1` for local dev);
/// rejects `javascript:`, `data:`, arbitrary `http://`, whitespace, or control chars.
fn sanitize_avatar_url(raw: Option<String>) -> Option<String> {
    let url = raw?.trim().to_owned();
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let lower = url.to_ascii_lowercase();
    let allowed = lower.starts_with("https://")
        || lower.starts_with("http://localhost/")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://127.0.0.1/")
        || lower.starts_with("http://127.0.0.1:");
    if allowed { Some(url) } else { None }
}
