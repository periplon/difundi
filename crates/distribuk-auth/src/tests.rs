use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use distribuk_application::{
    AppResult, ApplicationError, ClockPort, CryptoPort, IdGeneratorPort, OAuthProviderPort,
    PqSignature,
};
use distribuk_domain::Sha256Hex;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::{GoogleOAuth2Adapter, GoogleOAuth2Config, RandomIdGenerator, SystemClock};

struct MockOAuthState {
    expected_challenge: String,
    email_verified: Mutex<bool>,
}

#[tokio::test]
async fn google_oauth_pkce_flow_and_unverified_email_rejection() {
    let verifier = "pkce_verifier_with_at_least_43_url_safe_characters_123456";
    let challenge = {
        let mut h = Sha256::new();
        h.update(verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(h.finalize())
    };

    let state = Arc::new(MockOAuthState {
        expected_challenge: challenge.clone(),
        email_verified: Mutex::new(true),
    });

    let app = Router::new()
        .route(
            "/token",
            post(
                |State(st): State<Arc<MockOAuthState>>,
                 Form(params): Form<HashMap<String, String>>| async move {
                    assert_eq!(params.get("grant_type").map(String::as_str), Some("authorization_code"));
                    assert_eq!(params.get("code").map(String::as_str), Some("mock-auth-code"));
                    assert_eq!(params.get("client_id").map(String::as_str), Some("cid-1"));
                    assert_eq!(params.get("client_secret").map(String::as_str), Some("csec-1"));
                    let got_verifier = params.get("code_verifier").unwrap();
                    let mut h = Sha256::new();
                    h.update(got_verifier.as_bytes());
                    let recomputed = URL_SAFE_NO_PAD.encode(h.finalize());
                    assert_eq!(recomputed, st.expected_challenge);

                    (
                        StatusCode::OK,
                        Json(json!({ "access_token": "mock-access-token", "token_type": "Bearer" })),
                    )
                },
            ),
        )
        .route(
            "/userinfo",
            get(
                |State(st): State<Arc<MockOAuthState>>, headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer mock-access-token")
                    );
                    let verified = *st.email_verified.lock().unwrap();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "sub": "google-sub-999",
                            "email": "Alice@Acme.COM",
                            "email_verified": verified,
                            "name": "Alice Smith",
                            "picture": "https://example.com/alice.png"
                        })),
                    )
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let adapter = GoogleOAuth2Adapter::new(GoogleOAuth2Config {
        client_id: "cid-1".into(),
        client_secret: "csec-1".into(),
        redirect_uri: "http://localhost:8080/auth/callback".into(),
        auth_url: format!("http://{addr}/auth"),
        token_url: format!("http://{addr}/token"),
        userinfo_url: format!("http://{addr}/userinfo"),
    })
    .unwrap();

    let url = adapter
        .build_authorization_url("state-abc", &challenge, "nonce-xyz")
        .unwrap();
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("scope=openid%20email%20profile"));
    assert!(url.contains("state=state-abc"));
    assert!(url.contains("nonce=nonce-xyz"));

    // Verified email succeeds
    let info = adapter
        .exchange_code_for_userinfo("mock-auth-code", verifier)
        .await
        .unwrap();
    assert_eq!(info.sub, "google-sub-999");
    assert_eq!(info.email.as_str(), "alice@acme.com");
    assert!(info.email_verified);
    assert_eq!(info.display_name, "Alice Smith");

    // Unverified email MUST be rejected
    *state.email_verified.lock().unwrap() = false;
    let err = adapter
        .exchange_code_for_userinfo("mock-auth-code", verifier)
        .await;
    assert!(matches!(err, Err(ApplicationError::Auth(_))));

    server.abort();
}

struct DummyCrypto;
impl CryptoPort for DummyCrypto {
    fn encrypt_envelope(&self, p: &[u8], _a: &[u8]) -> AppResult<Vec<u8>> { Ok(p.to_vec()) }
    fn decrypt_envelope(&self, e: &[u8], _a: &[u8]) -> AppResult<Vec<u8>> { Ok(e.to_vec()) }
    fn sign_pq(&self, _m: &[u8]) -> AppResult<PqSignature> { unreachable!() }
    fn verify_pq(&self, _m: &[u8], _s: &PqSignature, _pk: &[u8]) -> AppResult<bool> { Ok(true) }
    fn signing_public_key_bytes(&self) -> Vec<u8> { vec![] }
    fn signing_public_key_b64(&self) -> String { String::new() }
    fn signing_key_id(&self) -> String { String::new() }
    fn hash_passphrase(&self, p: &str) -> AppResult<String> { Ok(p.to_owned()) }
    fn verify_passphrase(&self, p: &str, h: &str) -> AppResult<bool> { Ok(p == h) }
    fn sha256_bytes(&self, _d: &[u8]) -> [u8; 32] { [0u8; 32] }
    fn sha256_hex(&self, _d: &[u8]) -> Sha256Hex { Sha256Hex::zero() }
    fn hash_ip(&self, _ip: &str) -> Sha256Hex { Sha256Hex::zero() }
    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>> {
        Ok((0..len).map(|i| (i as u8).wrapping_mul(17).wrapping_add(3)).collect())
    }
    fn generate_otp_code(&self) -> AppResult<String> { Ok("123456".into()) }
    fn hash_otp(&self, _id: distribuk_domain::OtpChallengeId, _code: &str) -> Sha256Hex { Sha256Hex::zero() }
    fn verify_otp(&self, _id: distribuk_domain::OtpChallengeId, _code: &str, _expected: &Sha256Hex) -> bool { true }
}

#[test]
fn system_clock_and_random_id_generator_work() {
    let t1 = SystemClock.now();
    assert!(t1.timestamp() > 1_700_000_000);

    let id_gen = RandomIdGenerator::new(Arc::new(DummyCrypto));
    let u1 = id_gen.new_uuid();
    let u2 = id_gen.new_uuid();
    assert_ne!(u1, u2);
    assert_eq!(id_gen.new_secure_token().len(), 43);
    assert_eq!(id_gen.new_pkce_verifier().len(), 64);
}
