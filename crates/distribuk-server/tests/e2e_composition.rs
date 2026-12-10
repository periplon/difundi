use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use distribuk_server::{DistribukConfig, compose_application};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "distribuk-server-e2e-{label}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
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

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[tokio::test]
async fn full_composition_root_real_pq_crypto_and_zero_plaintext_on_disk() {
    // 1. Boot local mock OAuth2 server for real GoogleOAuth2Adapter exchange
    let oauth_app = Router::new()
        .route(
            "/token",
            post(|Form(params): Form<HashMap<String, String>>| async move {
                assert_eq!(params.get("code").map(String::as_str), Some("e2e-code"));
                assert!(params.get("code_verifier").is_some_and(|v| v.len() >= 43));
                (
                    StatusCode::OK,
                    Json(json!({ "access_token": "e2e-access-token" })),
                )
            }),
        )
        .route(
            "/userinfo",
            get(|| async {
                Json(json!({
                    "sub": "google-sub-e2e-1",
                    "email": "ceo-secret-owner@quantum-corp.example",
                    "email_verified": true,
                    "name": "Quantum CEO"
                }))
            }),
        );
    let oauth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oauth_addr = oauth_listener.local_addr().unwrap();
    let oauth_server = tokio::spawn(async move {
        axum::serve(oauth_listener, oauth_app).await.unwrap();
    });

    // 2. Compose full Distribuk application with real PQ crypto & plain-file encrypted storage
    let tmp = TempDir::new("full-pq");
    let mut cfg = DistribukConfig::default();
    cfg.storage.data_dir = tmp.0.clone();
    cfg.storage.blob_backend = "local_fs".into();
    cfg.email.provider = "file_capture".into();
    cfg.server.enable_dev_email_api = true;
    cfg.server.frontend_dir = PathBuf::from("../../frontend");
    cfg.auth.admin_emails = vec!["ceo-secret-owner@quantum-corp.example".into()];
    cfg.auth.google.client_id = "e2e-client-id".into();
    cfg.auth.google.client_secret = "e2e-client-secret".into();
    cfg.auth.google.auth_url = format!("http://{oauth_addr}/auth");
    cfg.auth.google.token_url = format!("http://{oauth_addr}/token");
    cfg.auth.google.userinfo_url = format!("http://{oauth_addr}/userinfo");
    cfg.quotas
        .overrides
        .insert("vip-partner@quantum-corp.example".into(), 2_147_483_648);

    let composed = compose_application(cfg).await.unwrap();
    let app = composed.router;

    // 3. Health check confirms ML-KEM-1024+X25519 and ML-DSA-65
    let health_resp = app
        .clone()
        .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health = body_json(health_resp).await;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["pq_kem"], "ML-KEM-1024+X25519");
    assert_eq!(health["pq_sig"], "ML-DSA-65");
    assert_eq!(health["blob_backend"], "local_fs");
    assert_eq!(health["email_provider"], "file_capture");

    // 4. Complete real PKCE OAuth2 login flow
    let login_resp = app
        .clone()
        .oneshot(Request::get("/auth/google").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    let auth_loc = login_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let state_param = auth_loc
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let cb_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/auth/callback?code=e2e-code&state={state_param}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    let session_cookie = cb_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Fetch CSRF token from /api/me for authenticated mutating requests
    let me_resp = app
        .clone()
        .oneshot(
            Request::get("/api/me")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let csrf_token = body_json(me_resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 5. Upload confidential file
    let secret_filename = "merger-blueprint-confidential-991.txt";
    let secret_payload = "SUPER_SECRET_POST_QUANTUM_MERGER_PAYLOAD_XYZ987";
    let secret_passphrase = "UltraSecretPassphrase!2026";
    let boundary = "----e2e-boundary";
    let multipart = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"{secret_filename}\"\r\n\
         Content-Type: text/plain\r\n\r\n\
         {secret_payload}\r\n\
         --{boundary}--\r\n"
    );
    let up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/assets")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(multipart))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::CREATED);
    let asset_id = body_json(up_resp).await["id"].as_str().unwrap().to_owned();

    // 6. Create passphrase-protected burn-after-read share with invite email
    let share_req = json!({
        "target": { "type": "single_asset", "asset_id": asset_id },
        "title": "Board Merger Pack",
        "access_policy": {
            "type": "specific_emails",
            "emails": ["ceo-secret-owner@quantum-corp.example"]
        },
        "passphrase": secret_passphrase,
        "expiration_policy": { "max_downloads": 1 },
        "notify_owner_on_download": true,
        "send_invite_emails": true
    });
    let sh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/shares")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(share_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sh_resp.status(), StatusCode::CREATED);
    let share_token = body_json(sh_resp).await["token"].as_str().unwrap().to_owned();

    // 7. Download shared asset with Argon2id passphrase verification & PQ decryption
    let dl_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download/{asset_id}"))
                .header(header::COOKIE, &session_cookie)
                .header("x-share-passphrase", secret_passphrase)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), secret_payload.as_bytes());

    // 8. Verify real ML-DSA-65 signed audit chain + exported proof bundle
    let verify_resp = app
        .clone()
        .oneshot(
            Request::get("/api/audit/verify")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let verify_json = body_json(verify_resp).await;
    assert_eq!(verify_json["valid"], true);
    assert!(verify_json["entries_verified"].as_u64().unwrap() >= 4);

    let emails_resp = app
        .clone()
        .oneshot(
            Request::get("/api/dev/emails")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(emails_resp.status(), StatusCode::OK);
    let emails_json = body_json(emails_resp).await;
    // ShareInvite + DownloadReceipt + ShareExpiredAlert = 3 encrypted captured emails
    assert_eq!(emails_json["emails"].as_array().unwrap().len(), 3);

    // 9. Disk audit: ZERO DB files, every .enc starts with b"DSTB", ZERO plaintext leaks!
    let mut all_files = Vec::new();
    collect_files_recursive(&tmp.0, &mut all_files);

    let mut enc_count = 0usize;
    for path in &all_files {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(
            !name.ends_with(".db")
                && !name.ends_with(".sqlite")
                && !name.ends_with(".sqlite3")
                && !name.ends_with(".redb")
                && !name.ends_with(".sled"),
            "database file MUST NOT exist on disk: {}",
            path.display()
        );

        let raw = fs::read(path).unwrap();
        assert!(
            !raw.starts_with(b"SQLite format 3"),
            "SQLite magic MUST NOT exist on disk: {}",
            path.display()
        );

        if name.ends_with(".enc") {
            enc_count += 1;
            assert!(
                raw.starts_with(b"DSTB"),
                "encrypted file {} MUST start with DSTB PQ envelope magic",
                path.display()
            );
            let lossy = String::from_utf8_lossy(&raw);
            for forbidden in [
                secret_filename,
                secret_payload,
                secret_passphrase,
                "ceo-secret-owner@quantum-corp.example",
                "vip-partner@quantum-corp.example",
                "Board Merger Pack",
            ] {
                assert!(
                    !lossy.contains(forbidden),
                    "plaintext secret '{forbidden}' leaked into {}",
                    path.display()
                );
            }
        }
    }
    assert!(
        enc_count >= 10,
        "expected >= 10 PQ-encrypted .enc files on disk, found {enc_count}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode = fs::metadata(tmp.0.join("keys/master.key.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    oauth_server.abort();
}

#[tokio::test]
async fn compliance_dsar_erasure_pq_encrypted_files_and_valid_audit_chain() {
    use std::sync::Arc;
    use distribuk_application::AuditLogPort;
    use distribuk_application::audit_helpers::verify_personal_data_export;
    use distribuk_auth::{RandomIdGenerator, SystemClock};
    use distribuk_crypto::PqCryptoAdapter;
    use distribuk_domain::PersonalDataExportArchive;
    use distribuk_storage::EncryptedFileAuditLog;

    let oauth_app = Router::new()
        .route(
            "/token",
            post(|Form(_params): Form<HashMap<String, String>>| async move {
                (
                    StatusCode::OK,
                    Json(json!({ "access_token": "dsar-token" })),
                )
            }),
        )
        .route(
            "/userinfo",
            get(|| async {
                Json(json!({
                    "sub": "google-sub-dsar-1",
                    "email": "gdpr-subject@privacy-corp.example",
                    "email_verified": true,
                    "name": "Privacy Subject"
                }))
            }),
        );
    let oauth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oauth_addr = oauth_listener.local_addr().unwrap();
    let oauth_server = tokio::spawn(async move {
        axum::serve(oauth_listener, oauth_app).await.unwrap();
    });

    let tmp = TempDir::new("compliance-dsar");
    let mut cfg = DistribukConfig::default();
    cfg.storage.data_dir = tmp.0.clone();
    cfg.storage.blob_backend = "local_fs".into();
    cfg.email.provider = "file_capture".into();
    cfg.server.enable_dev_email_api = true;
    cfg.server.frontend_dir = PathBuf::from("../../frontend");
    cfg.auth.google.client_id = "dsar-cid".into();
    cfg.auth.google.client_secret = "dsar-csec".into();
    cfg.auth.google.auth_url = format!("http://{oauth_addr}/auth");
    cfg.auth.google.token_url = format!("http://{oauth_addr}/token");
    cfg.auth.google.userinfo_url = format!("http://{oauth_addr}/userinfo");

    let composed = compose_application(cfg).await.unwrap();
    let app = composed.router;

    // 1. Login user
    let login_resp = app
        .clone()
        .oneshot(Request::get("/auth/google").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let loc = login_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let state_param = loc.split("state=").nth(1).unwrap().split('&').next().unwrap();
    let cb_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/auth/callback?code=c1&state={state_param}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let session_cookie = cb_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let me_resp = app
        .clone()
        .oneshot(
            Request::get("/api/me")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let csrf_token = body_json(me_resp).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Record consent (with Sec-GPC: 1 forcing opt-out)
    let consent_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/consent")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header("sec-gpc", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"preferences":true,"diagnostics":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(consent_resp.status(), StatusCode::CREATED);
    let consent_json = body_json(consent_resp).await;
    assert_eq!(consent_json["preferences"]["preferences"], false);
    assert_eq!(consent_json["gpc_honored"], true);

    // 3. Submit EU DSA abuse report
    let abuse_secret = "CONFIDENTIAL_ABUSE_DESCRIPTION_TOKEN_777";
    let abuse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/abuse-reports")
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "target_url_or_token": "https://distribuk.local/s/bad-link",
                        "category": "illegal_content",
                        "description": abuse_secret,
                        "reporter_email": "dsa-reporter@watchdog.example"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(abuse_resp.status(), StatusCode::CREATED);

    // 4. Rectify profile to Arabic (ar)
    let rect_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/privacy/profile")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"display_name":"Rectified Name","preferred_locale":"ar","terms_accepted_version":1}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rect_resp.status(), StatusCode::OK);
    let rect_set_cookie = rect_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(rect_set_cookie.contains("distribuk_locale=ar"));

    // 5. Upload an asset & export ML-DSA-65 signed personal data archive
    let boundary = "----dsar-up";
    let mp = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"dsar-file.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n\
         dsar-personal-bytes\r\n\
         --{boundary}--\r\n"
    );
    let up = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/assets")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(mp))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);

    let export_resp = app
        .clone()
        .oneshot(
            Request::get("/api/privacy/export")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    assert!(export_resp.headers().contains_key("x-content-sha256"));
    let export_bytes = axum::body::to_bytes(export_resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let archive: PersonalDataExportArchive = serde_json::from_slice(&export_bytes).unwrap();
    assert_eq!(archive.assets.len(), 1);
    assert_eq!(archive.consents.len(), 1);

    // Verify ML-DSA-65 signature on the personal data export offline with real PqCryptoAdapter
    let pq = Arc::new(PqCryptoAdapter::load_or_generate(&tmp.0.join("keys/master.key.json")).unwrap());
    assert!(verify_personal_data_export(pq.as_ref(), &archive).unwrap());

    // 6. Execute GDPR Art. 17 erasure
    let erase_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/privacy/erasure")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"confirm_email":"gdpr-subject@privacy-corp.example","reason":"GDPR test"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(erase_resp.status(), StatusCode::OK);
    let erase_cookie = erase_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(erase_cookie.contains("Max-Age=0"));
    let erase_json = body_json(erase_resp).await;
    assert_eq!(erase_json["erased"], true);
    assert_eq!(erase_json["erased_assets"], 1);
    assert_eq!(erase_json["erased_sessions"], 1);

    // 7. Verify consents/*.consent.enc and abuse_reports/*.report.enc are DSTB PQ-encrypted with zero plaintext leaks!
    let mut consent_files = Vec::new();
    collect_files_recursive(&tmp.0.join("consents"), &mut consent_files);
    assert_eq!(consent_files.len(), 1);
    let raw_consent = fs::read(&consent_files[0]).unwrap();
    assert!(raw_consent.starts_with(b"DSTB"));
    assert!(!String::from_utf8_lossy(&raw_consent).contains("gdpr-subject"));

    let mut report_files = Vec::new();
    collect_files_recursive(&tmp.0.join("abuse_reports"), &mut report_files);
    assert_eq!(report_files.len(), 1);
    let raw_report = fs::read(&report_files[0]).unwrap();
    assert!(raw_report.starts_with(b"DSTB"));
    let report_lossy = String::from_utf8_lossy(&raw_report);
    assert!(!report_lossy.contains(abuse_secret));
    assert!(!report_lossy.contains("dsa-reporter@watchdog.example"));

    // 8. Verify real ML-DSA-65 audit chain remains 100% VALID after erasure!
    let audit_log = EncryptedFileAuditLog::new(
        &tmp.0,
        pq.clone(),
        Arc::new(SystemClock),
        Arc::new(RandomIdGenerator::new(pq)),
    )
    .unwrap();
    let chain_report = audit_log.verify_chain().await.unwrap();
    assert!(chain_report.valid, "audit chain errors: {:?}", chain_report.errors);
    assert!(chain_report.entries_verified >= 6);

    oauth_server.abort();
}
