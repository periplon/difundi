//! Google OAuth2 Authorization Code + PKCE outbound adapter, `SystemClock`,
//! and `RandomIdGenerator`.

pub mod google_oauth;
pub mod runtime;

pub use google_oauth::{
    DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_TOKEN_URL, DEFAULT_GOOGLE_USERINFO_URL,
    GoogleOAuth2Adapter, GoogleOAuth2Config,
};
pub use runtime::{RandomIdGenerator, SystemClock};

#[cfg(test)]
mod tests;
