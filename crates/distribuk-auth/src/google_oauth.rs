use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use distribuk_application::{AppResult, ApplicationError, OAuthProviderPort, OAuthUserInfo};
use distribuk_domain::Email;
use reqwest::Client;
use serde::Deserialize;

pub const DEFAULT_GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";

/// Configuration for `GoogleOAuth2Adapter`.
/// All three endpoints are configurable for both production Google OAuth2 and local E2E mocks.
#[derive(Clone)]
pub struct GoogleOAuth2Config {
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
}

impl fmt::Debug for GoogleOAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleOAuth2Config")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("auth_url", &self.auth_url)
            .field("token_url", &self.token_url)
            .field("userinfo_url", &self.userinfo_url)
            .finish()
    }
}

impl GoogleOAuth2Config {
    pub fn with_google_defaults(
        client_id: String,
        client_secret: String,
        redirect_uri: String,
    ) -> Self {
        Self {
            client_id,
            client_secret,
            redirect_uri,
            auth_url: DEFAULT_GOOGLE_AUTH_URL.to_owned(),
            token_url: DEFAULT_GOOGLE_TOKEN_URL.to_owned(),
            userinfo_url: DEFAULT_GOOGLE_USERINFO_URL.to_owned(),
        }
    }
}

/// Real Google OAuth2 Authorization Code + PKCE (S256) outbound adapter.
pub struct GoogleOAuth2Adapter {
    config: GoogleOAuth2Config,
    client: Client,
}

impl GoogleOAuth2Adapter {
    pub fn new(config: GoogleOAuth2Config) -> AppResult<Self> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ApplicationError::Auth(format!("init OAuth HTTP client: {e}")))?;
        Ok(Self { config, client })
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct UserInfoResponse {
    sub: String,
    email: String,
    #[serde(default)]
    email_verified: bool,
    name: Option<String>,
    picture: Option<String>,
}

#[async_trait]
impl OAuthProviderPort for GoogleOAuth2Adapter {
    fn build_authorization_url(
        &self,
        state: &str,
        code_challenge: &str,
        nonce: &str,
    ) -> AppResult<String> {
        if self.config.client_id.trim().is_empty() {
            return Err(ApplicationError::Auth(
                "Google OAuth2 client_id is not configured".into(),
            ));
        }

        let params = [
            ("client_id", self.config.client_id.as_str()),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", "openid email profile"),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", code_challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ];

        let query = params
            .iter()
            .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let sep = if self.config.auth_url.contains('?') {
            "&"
        } else {
            "?"
        };
        Ok(format!("{}{sep}{query}", self.config.auth_url))
    }

    async fn exchange_code_for_userinfo(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> AppResult<OAuthUserInfo> {
        let form_params = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
            ("code_verifier", code_verifier),
        ];

        let token_resp = self
            .client
            .post(&self.config.token_url)
            .form(&form_params)
            .send()
            .await
            .map_err(|e| ApplicationError::Auth(format!("OAuth2 token request failed: {e}")))?;

        if !token_resp.status().is_success() {
            let status = token_resp.status();
            let body = token_resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Auth(format!(
                "OAuth2 token exchange failed ({status}): {body}"
            )));
        }

        let token_data: TokenResponse = token_resp.json().await.map_err(|e| {
            ApplicationError::Auth(format!("parse OAuth2 token response: {e}"))
        })?;
        if token_data.access_token.trim().is_empty() {
            return Err(ApplicationError::Auth(
                "OAuth2 token response contained empty access_token".into(),
            ));
        }

        let userinfo_resp = self
            .client
            .get(&self.config.userinfo_url)
            .bearer_auth(&token_data.access_token)
            .send()
            .await
            .map_err(|e| ApplicationError::Auth(format!("OAuth2 userinfo request failed: {e}")))?;

        if !userinfo_resp.status().is_success() {
            let status = userinfo_resp.status();
            let body = userinfo_resp.text().await.unwrap_or_default();
            return Err(ApplicationError::Auth(format!(
                "OAuth2 userinfo request failed ({status}): {body}"
            )));
        }

        let profile: UserInfoResponse = userinfo_resp.json().await.map_err(|e| {
            ApplicationError::Auth(format!("parse OAuth2 userinfo response: {e}"))
        })?;

        if profile.sub.trim().is_empty() {
            return Err(ApplicationError::Auth(
                "OAuth2 userinfo response missing sub claim".into(),
            ));
        }
        if !profile.email_verified {
            return Err(ApplicationError::Auth(
                "OAuth2 account email is not verified".into(),
            ));
        }

        let email = Email::parse(&profile.email)?;
        let display_name = profile
            .name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| email.as_str().to_owned());

        Ok(OAuthUserInfo {
            sub: profile.sub,
            email,
            email_verified: true,
            display_name,
            avatar_url: profile.picture.filter(|u| !u.trim().is_empty()),
        })
    }
}

/// RFC 3986 percent-encoding for OAuth2 query parameters.
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved =
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
