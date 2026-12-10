use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::put;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use distribuk_application::audit_helpers::{PQ_SIGNATURE_ALGORITHM, verify_signed_proof_bundle};
use distribuk_application::{
    AppResult, ApplicationError, AuditLogPort, BlobStoragePort, ClockPort, CryptoPort,
    IdGeneratorPort, MetadataStorePort, PqSignature,
};
use distribuk_domain::{
    AccessPolicy, Asset, AssetId, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome,
    AuditQueryFilter, Email, ExpirationPolicy, OAuthPendingState, SafeFilename, Session, SessionId,
    Sha256Hex, Share, ShareId, ShareTarget, ShareToken, User, UserId,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::{
    EncryptedFileAuditLog, EncryptedFileMetadataStore, LocalFsBlobStorage, S3BlobStorage, S3Config,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let mut p = std::env::temp_dir();
        p.push(format!(
            "distribuk-storage-test-{}-{}-{}",
            label,
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&p).unwrap();
        Self { path: p }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TestClock(DateTime<Utc>);
impl ClockPort for TestClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct TestIds(AtomicU64);
impl IdGeneratorPort for TestIds {
    fn new_uuid(&self) -> Uuid {
        Uuid::from_u128(self.0.fetch_add(1, Ordering::SeqCst) as u128)
    }

    fn new_secure_token(&self) -> String {
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

struct MockCrypto {
    pub_key: Vec<u8>,
    key_id: String,
}

impl MockCrypto {
    fn new() -> Self {
        let pub_key = b"mock-ml-dsa-65-pubkey-bytes".to_vec();
        let mut h = Sha256::new();
        h.update(&pub_key);
        let key_id = hex::encode(&h.finalize()[..16]);
        Self { pub_key, key_id }
    }
}

impl CryptoPort for MockCrypto {
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(b"MOCK");
        out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        out.extend_from_slice(aad);
        let masked: Vec<u8> = plaintext.iter().map(|b| b ^ 0xA5).collect();
        out.extend_from_slice(&masked);
        let tag = self.sha256_bytes(&out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        if envelope_bytes.len() < 40 || &envelope_bytes[..4] != b"MOCK" {
            return Err(ApplicationError::Crypto("invalid mock envelope".into()));
        }
        let body = &envelope_bytes[..envelope_bytes.len() - 32];
        let tag = &envelope_bytes[envelope_bytes.len() - 32..];
        if self.sha256_bytes(body).as_slice() != tag {
            return Err(ApplicationError::Crypto("ciphertext tag tampered".into()));
        }
        let aad_len = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
        if body.len() < 8 + aad_len || &body[8..8 + aad_len] != aad {
            return Err(ApplicationError::Crypto("AAD mismatch".into()));
        }
        Ok(body[8 + aad_len..].iter().map(|b| b ^ 0xA5).collect())
    }

    fn sign_pq(&self, message: &[u8]) -> AppResult<PqSignature> {
        let mut h = Sha256::new();
        h.update(&self.pub_key);
        h.update(message);
        let sig_bytes = h.finalize().to_vec();
        Ok(PqSignature {
            algorithm: PQ_SIGNATURE_ALGORITHM.into(),
            signature_b64: STANDARD.encode(&sig_bytes),
            signature_bytes: sig_bytes,
            signer_key_id: self.key_id.clone(),
        })
    }

    fn verify_pq(
        &self,
        message: &[u8],
        signature: &PqSignature,
        public_key_bytes: &[u8],
    ) -> AppResult<bool> {
        let mut h = Sha256::new();
        h.update(public_key_bytes);
        h.update(message);
        let expected = h.finalize();
        Ok(signature.signature_bytes.as_slice() == expected.as_slice())
    }

    fn signing_public_key_bytes(&self) -> Vec<u8> {
        self.pub_key.clone()
    }

    fn signing_public_key_b64(&self) -> String {
        STANDARD.encode(&self.pub_key)
    }

    fn signing_key_id(&self) -> String {
        self.key_id.clone()
    }

    fn hash_passphrase(&self, passphrase: &str) -> AppResult<String> {
        Ok(format!("mock:{passphrase}"))
    }

    fn verify_passphrase(&self, passphrase: &str, phc_hash: &str) -> AppResult<bool> {
        Ok(phc_hash == format!("mock:{passphrase}"))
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
        self.sha256_hex(format!("salt|{ip}").as_bytes())
    }

    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>> {
        Ok(vec![0x42; len])
    }
}

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap()
}

#[tokio::test]
async fn metadata_store_roundtrip_encrypted_on_disk_and_oauth_consume_once() {
    let dir = TempDir::new("meta");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let store = EncryptedFileMetadataStore::new(&dir.path, Arc::clone(&crypto)).unwrap();
    let now = fixed_time();

    let user = User {
        id: UserId::from_uuid(Uuid::from_u128(1)),
        google_sub: "google-sub-123".into(),
        email: Email::parse("alice@acme.com").unwrap(),
        display_name: "Alice".into(),
        avatar_url: None,
        is_admin: true,
        created_at: now,
        last_login_at: now,
        preferred_locale: None,
        marketing_opt_in: false,
        terms_accepted_version: None,
        terms_accepted_at: None,
        privacy_accepted_version: None,
    };
    store.upsert_user(&user).await.unwrap();

    // Ensure plaintext email does NOT appear on disk
    let raw_user_file = fs::read(dir.path.join("users").join(format!("{}.user.enc", user.id))).unwrap();
    assert!(!String::from_utf8_lossy(&raw_user_file).contains("alice@acme.com"));

    assert_eq!(store.get_user_by_id(user.id).await.unwrap(), Some(user.clone()));
    assert_eq!(
        store.get_user_by_google_sub("google-sub-123").await.unwrap(),
        Some(user.clone())
    );
    assert_eq!(
        store.get_user_by_email(&user.email).await.unwrap(),
        Some(user.clone())
    );

    // Session filename must be hashed (raw token must NOT appear in filenames)
    let raw_sid = "RawSecretSessionToken_0123456789abcdefghijklm";
    let sid = SessionId::parse(raw_sid).unwrap();
    let session = Session {
        id: sid.clone(),
        user_id: user.id,
        user_email: user.email.clone(),
        is_admin: true,
        csrf_token: "csrf-token-value".into(),
        created_at: now,
        expires_at: now + chrono::Duration::hours(1),
        last_seen_at: now,
        user_agent_hash: None,
    };
    store.put_session(&session).await.unwrap();
    for entry in fs::read_dir(dir.path.join("sessions")).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.contains(raw_sid));
    }
    assert_eq!(store.get_session(&sid).await.unwrap(), Some(session));

    // OAuth state is strictly consume-once
    let pending = OAuthPendingState {
        state: "state-token-xyz".into(),
        pkce_verifier: "verifier-xyz".into(),
        nonce: "nonce-xyz".into(),
        return_to: Some("/dashboard".into()),
        created_at: now,
        expires_at: now + chrono::Duration::minutes(10),
    };
    store.put_oauth_state(&pending).await.unwrap();
    assert_eq!(
        store.take_oauth_state("state-token-xyz").await.unwrap(),
        Some(pending)
    );
    assert_eq!(store.take_oauth_state("state-token-xyz").await.unwrap(), None);

    // Quota overrides
    store.set_quota_override(&user.email, 9_999_999).await.unwrap();
    assert_eq!(store.get_quota_override(&user.email).await.unwrap(), Some(9_999_999));
    store.remove_quota_override(&user.email).await.unwrap();
    assert_eq!(store.get_quota_override(&user.email).await.unwrap(), None);

    // Asset roundtrip
    let asset = Asset {
        id: AssetId::from_uuid(Uuid::from_u128(42)),
        owner_id: user.id,
        group_id: None,
        filename: SafeFilename::parse("deck.pdf").unwrap(),
        content_type: "application/pdf".into(),
        size_bytes: 123,
        encrypted_size_bytes: 200,
        sha256: Sha256Hex::zero(),
        blob_key: "blobs/1/42.blob.enc".into(),
        created_at: now,
        deleted_at: None,
    };
    store.put_asset(&asset).await.unwrap();
    assert_eq!(store.list_assets_by_owner(user.id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn metadata_store_atomic_share_update_under_concurrency() {
    let dir = TempDir::new("atomic-share");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let store = Arc::new(EncryptedFileMetadataStore::new(&dir.path, crypto).unwrap());
    let now = fixed_time();

    let share = Share {
        id: ShareId::from_uuid(Uuid::from_u128(500)),
        token: ShareToken::parse("ConcurrentShareToken_0123456789abcdefghijklm").unwrap(),
        owner_id: UserId::from_uuid(Uuid::from_u128(1)),
        owner_email: Email::parse("owner@acme.com").unwrap(),
        target: ShareTarget::single_asset(AssetId::from_uuid(Uuid::from_u128(2))),
        title: Some("Concurrency Test".into()),
        access_policy: AccessPolicy::PublicLink,
        passphrase_hash: None,
        expiration_policy: ExpirationPolicy {
            max_downloads: Some(16),
            ..Default::default()
        },
        notify_owner_on_download: false,
        send_invite_emails: false,
        created_at: now,
        total_downloads: 0,
        downloads_by_recipient: BTreeMap::new(),
        last_download_at: None,
        revoked_at: None,
        revoked_reason: None,
        expiry_notified_at: None,
    };
    store.put_share(&share).await.unwrap();

    // 20 concurrent tasks try to consume from a share with max_downloads = 16
    let mut handles = Vec::new();
    for i in 0..20u64 {
        let store_c = Arc::clone(&store);
        let share_id = share.id;
        handles.push(tokio::spawn(async move {
            store_c
                .update_share_atomic(
                    share_id,
                    Box::new(move |s| {
                        s.record_download(now, format!("anon:{i}"))?;
                        Ok(())
                    }),
                )
                .await
        }));
    }

    let mut successes = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(_) => successes += 1,
            Err(_) => failures += 1,
        }
    }

    assert_eq!(successes, 16);
    assert_eq!(failures, 4);
    let final_share = store.get_share_by_id(share.id).await.unwrap().unwrap();
    assert_eq!(final_share.total_downloads, 16);
}

#[tokio::test]
async fn audit_log_chain_verification_proof_export_and_tamper_detection() {
    let dir = TempDir::new("audit");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let clock: Arc<dyn ClockPort> = Arc::new(TestClock(fixed_time()));
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(TestIds(AtomicU64::new(1)));
    let log = EncryptedFileAuditLog::new(&dir.path, Arc::clone(&crypto), clock, ids).unwrap();

    for i in 0..3 {
        let mut meta = BTreeMap::new();
        meta.insert("index".into(), i.to_string());
        let entry = log
            .append(AuditEntryDraft {
                event_type: AuditEventType::AssetUploaded,
                actor: AuditActor {
                    user_id: Some(UserId::from_uuid(Uuid::from_u128(1))),
                    email: Some(Email::parse("owner@acme.com").unwrap()),
                    ip_hash: Some(crypto.hash_ip("127.0.0.1")),
                },
                target_type: Some("asset".into()),
                target_id: Some(format!("asset-{i}")),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await
            .unwrap();
        assert_eq!(entry.sequence, (i + 1) as u64);
    }

    let report = log.verify_chain().await.unwrap();
    assert!(report.valid);
    assert_eq!(report.entries_verified, 3);
    assert_eq!(report.first_sequence, Some(1));
    assert_eq!(report.last_sequence, Some(3));

    // Export signed JSON proof bundle and verify offline
    let bundle = log
        .export_proof_bundle(AuditQueryFilter::default())
        .await
        .unwrap();
    assert!(bundle.chain_verified);
    assert_eq!(bundle.total_entries, 3);
    assert!(verify_signed_proof_bundle(crypto.as_ref(), &bundle).unwrap());

    // Tamper test 1: flip a bit in entry 2 ciphertext -> verify_chain MUST fail
    let entry2_path = dir.path.join("audit").join("entries").join("000000000002.audit.enc");
    let original_bytes = fs::read(&entry2_path).unwrap();
    let mut tampered = original_bytes.clone();
    tampered[20] ^= 0xFF;
    fs::write(&entry2_path, &tampered).unwrap();

    let tampered_report = log.verify_chain().await.unwrap();
    assert!(!tampered_report.valid);
    assert!(!tampered_report.errors.is_empty());

    // Restore entry 2, then delete entry 3 -> verify_chain MUST catch missing tail via head.audit.enc!
    fs::write(&entry2_path, &original_bytes).unwrap();
    assert!(log.verify_chain().await.unwrap().valid);

    let entry3_path = dir.path.join("audit").join("entries").join("000000000003.audit.enc");
    fs::remove_file(&entry3_path).unwrap();
    let missing_report = log.verify_chain().await.unwrap();
    assert!(!missing_report.valid);
    assert!(
        missing_report
            .errors
            .iter()
            .any(|e| e.reason.contains("missing audit entry"))
    );
}

#[tokio::test]
async fn local_blob_storage_roundtrip_and_path_traversal_rejection() {
    let dir = TempDir::new("local-blob");
    let blobs = LocalFsBlobStorage::new(&dir.path).unwrap();

    let key = "blobs/user-1/asset-1.blob.enc";
    assert!(!blobs.exists_blob(key).await.unwrap());
    blobs.put_blob(key, b"encrypted-pq-payload".to_vec()).await.unwrap();
    assert!(blobs.exists_blob(key).await.unwrap());
    assert_eq!(blobs.get_blob(key).await.unwrap(), b"encrypted-pq-payload");

    // Ensure normalized path lives directly at {data_dir}/blobs/user-1/asset-1.blob.enc
    assert!(dir.path.join("blobs/user-1/asset-1.blob.enc").exists());

    blobs.delete_blob(key).await.unwrap();
    assert!(!blobs.exists_blob(key).await.unwrap());

    // Path traversal keys must all be rejected
    for bad_key in [
        "../outside.enc",
        "blobs/../../etc/passwd",
        "/etc/passwd",
        "blobs\\windows\\path",
        "blobs//double-slash.enc",
        "",
    ] {
        assert!(blobs.put_blob(bad_key, vec![1]).await.is_err(), "expected error for {bad_key}");
    }
}

#[derive(Default)]
struct MockS3State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    auth_headers: Mutex<Vec<String>>,
}

#[tokio::test]
async fn s3_blob_storage_sigv4_put_head_get_delete_against_mock_server() {
    let state = Arc::new(MockS3State::default());

    let app = Router::new()
        .route(
            "/{bucket}/{*key}",
            put(
                |State(st): State<Arc<MockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST/20261210/us-east-1/s3/aws4_request"));
                    assert!(headers.contains_key("x-amz-date"));
                    assert!(headers.contains_key("x-amz-content-sha256"));
                    assert_eq!(
                        headers.get("x-amz-security-token").and_then(|v| v.to_str().ok()),
                        Some("sess-tok-1")
                    );
                    st.auth_headers.lock().unwrap().push(auth);
                    st.objects
                        .lock()
                        .unwrap()
                        .insert(format!("{bucket}/{key}"), body.to_vec());
                    StatusCode::OK
                },
            )
            .get(
                |State(st): State<Arc<MockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    assert!(headers.contains_key("authorization"));
                    match st.objects.lock().unwrap().get(&format!("{bucket}/{key}")).cloned() {
                        Some(data) => (StatusCode::OK, data),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                },
            )
            .head(
                |State(st): State<Arc<MockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    assert!(headers.contains_key("authorization"));
                    if st.objects.lock().unwrap().contains_key(&format!("{bucket}/{key}")) {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                },
            )
            .delete(
                |State(st): State<Arc<MockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap| async move {
                    assert!(headers.contains_key("authorization"));
                    st.objects.lock().unwrap().remove(&format!("{bucket}/{key}"));
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let clock: Arc<dyn ClockPort> = Arc::new(TestClock(fixed_time()));
    let s3 = S3BlobStorage::new(
        S3Config {
            bucket: "distribuk-test".into(),
            region: "us-east-1".into(),
            endpoint_url: Some(format!("http://{addr}")),
            prefix: Some("env/".into()),
            force_path_style: true,
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET_TEST_KEY".into(),
            session_token: Some("sess-tok-1".into()),
        },
        clock,
    )
    .unwrap();

    let key = "blobs/user-1/asset-9.blob.enc";
    assert!(!s3.exists_blob(key).await.unwrap());
    s3.put_blob(key, b"DSTB-encrypted-s3-blob".to_vec()).await.unwrap();
    assert!(s3.exists_blob(key).await.unwrap());
    assert_eq!(s3.get_blob(key).await.unwrap(), b"DSTB-encrypted-s3-blob");
    s3.delete_blob(key).await.unwrap();
    assert!(!s3.exists_blob(key).await.unwrap());
    assert_eq!(s3.backend_name(), "s3");
    assert_eq!(state.auth_headers.lock().unwrap().len(), 1);

    server.abort();
}
