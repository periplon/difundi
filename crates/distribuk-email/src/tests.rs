use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use distribuk_application::{
    AppResult, ApplicationError, ClockPort, CryptoPort, EmailCaptureReadPort, EmailPort,
    IdGeneratorPort, PqSignature,
};
use distribuk_domain::{Email, EmailCategory, EmailMessage, Sha256Hex};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::{
    FileCaptureEmailAdapter, MailgunEmailAdapter, NoopEmailAdapter, ResendEmailAdapter,
    SendGridEmailAdapter,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "distribuk-email-test-{label}-{}-{}",
            std::process::id(),
            Uuid::from_u128(rand_seed())
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rand_seed() -> u128 {
    static S: AtomicU64 = AtomicU64::new(100);
    S.fetch_add(1, Ordering::SeqCst) as u128
}

struct FixedClock(DateTime<Utc>);
impl ClockPort for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct SeqIds(AtomicU64);
impl IdGeneratorPort for SeqIds {
    fn new_uuid(&self) -> Uuid {
        Uuid::from_u128(self.0.fetch_add(1, Ordering::SeqCst) as u128)
    }
    fn new_secure_token(&self) -> String {
        URL_SAFE_NO_PAD.encode([7u8; 32])
    }
}

struct MockCrypto;
impl CryptoPort for MockCrypto {
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(b"EMAL");
        out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        out.extend_from_slice(aad);
        out.extend(plaintext.iter().map(|b| b ^ 0x5C));
        Ok(out)
    }
    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        if envelope_bytes.len() < 8 || &envelope_bytes[..4] != b"EMAL" {
            return Err(ApplicationError::Crypto("invalid envelope".into()));
        }
        let aad_len = u32::from_be_bytes(envelope_bytes[4..8].try_into().unwrap()) as usize;
        if &envelope_bytes[8..8 + aad_len] != aad {
            return Err(ApplicationError::Crypto("aad mismatch".into()));
        }
        Ok(envelope_bytes[8 + aad_len..].iter().map(|b| b ^ 0x5C).collect())
    }
    fn sign_pq(&self, _message: &[u8]) -> AppResult<PqSignature> {
        Ok(PqSignature {
            algorithm: "ML-DSA-65".into(),
            signature_bytes: vec![1],
            signature_b64: STANDARD.encode([1u8]),
            signer_key_id: "0000".into(),
        })
    }
    fn verify_pq(&self, _m: &[u8], _s: &PqSignature, _pk: &[u8]) -> AppResult<bool> {
        Ok(true)
    }
    fn signing_public_key_bytes(&self) -> Vec<u8> {
        vec![1]
    }
    fn signing_public_key_b64(&self) -> String {
        STANDARD.encode([1u8])
    }
    fn signing_key_id(&self) -> String {
        "0000".into()
    }
    fn hash_passphrase(&self, p: &str) -> AppResult<String> {
        Ok(p.to_owned())
    }
    fn verify_passphrase(&self, p: &str, h: &str) -> AppResult<bool> {
        Ok(p == h)
    }
    fn sha256_bytes(&self, data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().into()
    }
    fn sha256_hex(&self, data: &[u8]) -> Sha256Hex {
        Sha256Hex::parse(hex::encode(self.sha256_bytes(data))).unwrap()
    }
    fn hash_ip(&self, ip: &str) -> Sha256Hex {
        self.sha256_hex(ip.as_bytes())
    }
    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>> {
        Ok(vec![0; len])
    }
    fn generate_otp_code(&self) -> AppResult<String> {
        Ok("123456".into())
    }
    fn hash_otp(&self, id: distribuk_domain::OtpChallengeId, code: &str) -> Sha256Hex {
        self.sha256_hex(format!("otp:{id}:{code}").as_bytes())
    }
    fn verify_otp(&self, id: distribuk_domain::OtpChallengeId, code: &str, expected: &Sha256Hex) -> bool {
        self.hash_otp(id, code) == *expected
    }
}

fn sample_message() -> EmailMessage {
    EmailMessage {
        to: Email::parse("recipient@example.com").unwrap(),
        subject: "Secure Share Invite".into(),
        text_body: "Open your Distribuk link".into(),
        html_body: "<p>Open your Distribuk link</p>".into(),
        category: EmailCategory::ShareInvite,
    }
}

#[tokio::test]
async fn file_capture_encrypts_on_disk_and_supports_list_and_clear() {
    let dir = TempDir::new("capture");
    let clock = Arc::new(FixedClock(Utc.with_ymd_and_hms(2026, 12, 10, 14, 0, 0).unwrap()));
    let ids = Arc::new(SeqIds(AtomicU64::new(1)));
    let adapter = FileCaptureEmailAdapter::new(
        &dir.0,
        "Distribuk <noreply@distribuk.local>".into(),
        Arc::new(MockCrypto),
        clock,
        ids,
    )
    .unwrap();

    adapter.send(sample_message()).await.unwrap();

    // Verify file on disk does NOT contain plaintext email subject or recipient
    let files: Vec<_> = fs::read_dir(dir.0.join("mail_capture"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1);
    let raw = fs::read(&files[0]).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("recipient@example.com"));
    assert!(!String::from_utf8_lossy(&raw).contains("Secure Share Invite"));

    let captured = adapter.list_captured_emails().await.unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].to.as_str(), "recipient@example.com");
    assert_eq!(captured[0].subject, "Secure Share Invite");
    assert_eq!(captured[0].category, EmailCategory::ShareInvite);

    adapter.clear_captured_emails().await.unwrap();
    assert!(adapter.list_captured_emails().await.unwrap().is_empty());

    NoopEmailAdapter.send(sample_message()).await.unwrap();
}

#[derive(Default)]
struct CaptureHttpState {
    resend: Mutex<Vec<(String, serde_json::Value)>>,
    sendgrid: Mutex<Vec<(String, serde_json::Value)>>,
    mailgun: Mutex<Vec<(String, String)>>,
}

#[tokio::test]
async fn resend_sendgrid_and_mailgun_http_payloads_against_mock_server() {
    let state = Arc::new(CaptureHttpState::default());

    let app = Router::new()
        .route(
            "/emails",
            post(
                |State(st): State<Arc<CaptureHttpState>>,
                 headers: HeaderMap,
                 body: axum::Json<serde_json::Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    st.resend.lock().unwrap().push((auth, body.0));
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/v3/mail/send",
            post(
                |State(st): State<Arc<CaptureHttpState>>,
                 headers: HeaderMap,
                 body: axum::Json<serde_json::Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    st.sendgrid.lock().unwrap().push((auth, body.0));
                    StatusCode::ACCEPTED
                },
            ),
        )
        .route(
            "/v3/mg.example.com/messages",
            post(
                |State(st): State<Arc<CaptureHttpState>>,
                 headers: HeaderMap,
                 body: String| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    st.mailgun.lock().unwrap().push((auth, body));
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let resend = ResendEmailAdapter::new(
        "Distribuk <noreply@distribuk.local>".into(),
        "re_test_key".into(),
        base.clone(),
    )
    .unwrap();
    resend.send(sample_message()).await.unwrap();

    let sendgrid = SendGridEmailAdapter::new(
        "Distribuk <noreply@distribuk.local>".into(),
        "sg_test_key".into(),
        base.clone(),
    )
    .unwrap();
    sendgrid.send(sample_message()).await.unwrap();

    let mailgun = MailgunEmailAdapter::new(
        "Distribuk <noreply@distribuk.local>".into(),
        "mg_test_key".into(),
        "mg.example.com".into(),
        base,
    )
    .unwrap();
    mailgun.send(sample_message()).await.unwrap();

    let r = state.resend.lock().unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].0, "Bearer re_test_key");
    assert_eq!(r[0].1["to"][0], "recipient@example.com");

    let sg = state.sendgrid.lock().unwrap();
    assert_eq!(sg.len(), 1);
    assert_eq!(sg[0].0, "Bearer sg_test_key");
    assert_eq!(sg[0].1["from"]["email"], "noreply@distribuk.local");
    assert_eq!(sg[0].1["from"]["name"], "Distribuk");
    assert_eq!(
        sg[0].1["personalizations"][0]["to"][0]["email"],
        "recipient@example.com"
    );

    let mg = state.mailgun.lock().unwrap();
    assert_eq!(mg.len(), 1);
    assert!(mg[0].0.starts_with("Basic "));
    assert!(mg[0].1.contains("recipient@example.com"));
    assert!(mg[0].1.contains("Secure Share Invite"));

    server.abort();
}
