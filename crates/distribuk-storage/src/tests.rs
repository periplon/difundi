use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query as AxumQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use distribuk_application::audit_helpers::{PQ_SIGNATURE_ALGORITHM, verify_signed_proof_bundle};
use distribuk_application::{
    AppResult, ApplicationError, ArchivedSegmentHead, AuditArchivePort, AuditArchiveRunOptions,
    AuditArchiveStoragePort, AuditLogPort, AuditSegmentPutOptions, BlobStoragePort, ClockPort,
    ConditionalPutOutcome, CryptoPort, IdGeneratorPort, MetadataStorePort, ObjectLockMode,
    PqSignature,
};
use distribuk_domain::{
    AccessPolicy, Asset, AssetId, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome,
    AuditQueryFilter, AuditVerificationDepth, Email, ExpirationPolicy, OAuthPendingState,
    SafeFilename, Session, SessionId, Sha256Hex, Share, ShareId, ShareTarget, ShareToken, User,
    UserId,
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

    fn generate_otp_code(&self) -> AppResult<String> {
        Ok("654321".into())
    }

    fn hash_otp(&self, id: distribuk_domain::OtpChallengeId, code: &str) -> Sha256Hex {
        self.sha256_hex(format!("otp:{id}:{code}").as_bytes())
    }

    fn verify_otp(
        &self,
        id: distribuk_domain::OtpChallengeId,
        code: &str,
        expected: &Sha256Hex,
    ) -> bool {
        self.hash_otp(id, code) == *expected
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

#[test]
fn md5_rfc1321_matches_all_official_test_vectors() {
    let vectors = [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (input, expected_hex) in vectors {
        let digest = crate::s3_blob::md5_rfc1321(input.as_bytes());
        assert_eq!(hex::encode(digest), expected_hex, "MD5 mismatch for {input:?}");
    }
}

#[derive(Default)]
struct ArchiveMockS3State {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    captured_put_headers: Mutex<Vec<HashMap<String, String>>>,
}

#[tokio::test]
async fn s3_audit_archive_port_conditional_put_object_lock_tigris_and_list_v2() {
    let state = Arc::new(ArchiveMockS3State::default());

    let app = Router::new()
        .route(
            "/{bucket}",
            get(
                |State(st): State<Arc<ArchiveMockS3State>>,
                 AxumPath(bucket): AxumPath<String>,
                 AxumQuery(params): AxumQuery<HashMap<String, String>>,
                 headers: HeaderMap| async move {
                    assert_eq!(params.get("list-type").map(String::as_str), Some("2"));
                    assert_eq!(
                        headers
                            .get("x-tigris-consistent")
                            .and_then(|v| v.to_str().ok()),
                        Some("true")
                    );
                    let prefix = params.get("prefix").cloned().unwrap_or_default();
                    let bucket_prefix = format!("{bucket}/");
                    let mut keys: Vec<String> = st
                        .objects
                        .lock()
                        .unwrap()
                        .keys()
                        .filter_map(|k| k.strip_prefix(&bucket_prefix))
                        .filter(|k| k.starts_with(&prefix))
                        .map(str::to_owned)
                        .collect();
                    keys.sort();

                    // Paginate 1 key per page to exercise continuation-token handling
                    let start: usize = params
                        .get("continuation-token")
                        .and_then(|t| t.parse().ok())
                        .unwrap_or(0);
                    let slice = if start < keys.len() {
                        &keys[start..start + 1]
                    } else {
                        &[]
                    };
                    let is_truncated = start + 1 < keys.len();
                    let mut xml = String::from(
                        r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
                    );
                    for key in slice {
                        xml.push_str(&format!("<Contents><Key>{key}</Key></Contents>"));
                    }
                    xml.push_str(&format!(
                        "<IsTruncated>{}</IsTruncated>",
                        if is_truncated { "true" } else { "false" }
                    ));
                    if is_truncated {
                        xml.push_str(&format!(
                            "<NextContinuationToken>{}</NextContinuationToken>",
                            start + 1
                        ));
                    }
                    xml.push_str("</ListBucketResult>");
                    (StatusCode::OK, xml)
                },
            ),
        )
        .route(
            "/{bucket}/{*key}",
            put(
                |State(st): State<Arc<ArchiveMockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>,
                 headers: HeaderMap,
                 body: Bytes| async move {
                    let full = format!("{bucket}/{key}");
                    let map: HashMap<String, String> = headers
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str()
                                .ok()
                                .map(|val| (k.as_str().to_owned(), val.to_owned()))
                        })
                        .collect();
                    st.captured_put_headers.lock().unwrap().push(map);

                    let mut objs = st.objects.lock().unwrap();
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("*")
                        && objs.contains_key(&full)
                    {
                        return StatusCode::PRECONDITION_FAILED;
                    }
                    objs.insert(full, body.to_vec());
                    StatusCode::OK
                },
            )
            .head(
                |State(st): State<Arc<ArchiveMockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>| async move {
                    let full = format!("{bucket}/{key}");
                    match st.objects.lock().unwrap().get(&full) {
                        Some(data) => (
                            StatusCode::OK,
                            [
                                ("content-length", data.len().to_string()),
                                ("etag", "\"abc123\"".to_owned()),
                            ],
                        ),
                        None => (
                            StatusCode::NOT_FOUND,
                            [("content-length", "0".to_owned()), ("etag", String::new())],
                        ),
                    }
                },
            )
            .get(
                |State(st): State<Arc<ArchiveMockS3State>>,
                 AxumPath((bucket, key)): AxumPath<(String, String)>| async move {
                    let full = format!("{bucket}/{key}");
                    match st.objects.lock().unwrap().get(&full).cloned() {
                        Some(data) => (StatusCode::OK, data),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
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
            bucket: "audit-bucket".into(),
            region: "auto".into(),
            endpoint_url: Some(format!("http://{addr}")),
            prefix: Some("distribuk/".into()),
            force_path_style: true,
            access_key_id: "AKIA_AUDIT".into(),
            secret_access_key: "SECRET_AUDIT".into(),
            session_token: None,
        },
        clock,
    )
    .unwrap()
    .with_tigris_consistent(true);

    let key1 = "audit/segments/000000000001-000000000010.segment.enc";
    let key2 = "audit/segments/000000000011-000000000020.segment.enc";
    let opts = AuditSegmentPutOptions {
        object_lock_mode: Some(ObjectLockMode::Compliance),
        retain_until: Some(fixed_time() + Duration::days(30)),
    };

    assert_eq!(
        s3.put_segment_if_none_match(key1, b"segment-one-bytes".to_vec(), &opts)
            .await
            .unwrap(),
        ConditionalPutOutcome::Created
    );
    // Second conditional PUT on same key must return AlreadyExists (HTTP 412)
    assert_eq!(
        s3.put_segment_if_none_match(key1, b"other-bytes".to_vec(), &opts)
            .await
            .unwrap(),
        ConditionalPutOutcome::AlreadyExists
    );
    assert_eq!(
        s3.put_segment_if_none_match(key2, b"segment-two-bytes".to_vec(), &opts)
            .await
            .unwrap(),
        ConditionalPutOutcome::Created
    );

    // Verify Object Lock, Content-MD5, If-None-Match, and X-Tigris-Consistent headers were signed & sent
    let first_put = state.captured_put_headers.lock().unwrap()[0].clone();
    assert_eq!(first_put.get("if-none-match").map(String::as_str), Some("*"));
    assert_eq!(
        first_put.get("x-tigris-consistent").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        first_put.get("x-amz-object-lock-mode").map(String::as_str),
        Some("COMPLIANCE")
    );
    assert_eq!(
        first_put
            .get("x-amz-object-lock-retain-until-date")
            .map(String::as_str),
        Some("2027-01-09T12:00:00Z")
    );
    assert_eq!(
        first_put.get("content-md5").map(String::as_str),
        Some(
            STANDARD
                .encode(crate::s3_blob::md5_rfc1321(b"segment-one-bytes"))
                .as_str()
        )
    );
    let auth = first_put.get("authorization").unwrap();
    assert!(auth.contains("content-md5;host;if-none-match;x-amz-content-sha256;x-amz-date;x-amz-object-lock-mode;x-amz-object-lock-retain-until-date;x-tigris-consistent"));

    // HEAD, GET, and multi-page ListObjectsV2
    let head = s3.head_segment(key1).await.unwrap();
    assert!(head.exists);
    assert_eq!(head.content_length, Some(17));
    assert_eq!(s3.get_segment(key1).await.unwrap(), b"segment-one-bytes");
    let listed = s3.list_segments("audit/segments/").await.unwrap();
    assert_eq!(listed, vec![key1.to_owned(), key2.to_owned()]);
    assert_eq!(s3.archive_backend_name(), "s3-tigris");

    server.abort();
}

struct MutableClock(Mutex<DateTime<Utc>>);
impl MutableClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self(Mutex::new(start))
    }
    fn advance(&self, delta: Duration) {
        let mut g = self.0.lock().unwrap();
        *g += delta;
    }
}
impl ClockPort for MutableClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
struct InMemoryAuditArchive {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    get_count: AtomicU64,
    put_count: AtomicU64,
    head_count: AtomicU64,
}

impl InMemoryAuditArchive {
    fn gets(&self) -> u64 {
        self.get_count.load(Ordering::SeqCst)
    }
    fn tamper_byte(&self, key: &str, idx: usize) {
        let mut g = self.objects.lock().unwrap();
        let data = g.get_mut(key).expect("segment exists");
        data[idx] ^= 0xFF;
    }
    fn remove_key(&self, key: &str) {
        self.objects.lock().unwrap().remove(key);
    }
}

#[async_trait::async_trait]
impl AuditArchiveStoragePort for InMemoryAuditArchive {
    async fn put_segment_if_none_match(
        &self,
        key: &str,
        encrypted_bytes: Vec<u8>,
        _options: &AuditSegmentPutOptions,
    ) -> AppResult<ConditionalPutOutcome> {
        self.put_count.fetch_add(1, Ordering::SeqCst);
        let mut g = self.objects.lock().unwrap();
        if g.contains_key(key) {
            return Ok(ConditionalPutOutcome::AlreadyExists);
        }
        g.insert(key.to_owned(), encrypted_bytes);
        Ok(ConditionalPutOutcome::Created)
    }

    async fn get_segment(&self, key: &str) -> AppResult<Vec<u8>> {
        self.get_count.fetch_add(1, Ordering::SeqCst);
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| ApplicationError::NotFound(format!("segment {key}")))
    }

    async fn head_segment(&self, key: &str) -> AppResult<ArchivedSegmentHead> {
        self.head_count.fetch_add(1, Ordering::SeqCst);
        let g = self.objects.lock().unwrap();
        match g.get(key) {
            Some(bytes) => Ok(ArchivedSegmentHead {
                exists: true,
                content_length: Some(bytes.len() as u64),
                etag: Some("\"mem\"".into()),
            }),
            None => Ok(ArchivedSegmentHead {
                exists: false,
                content_length: None,
                etag: None,
            }),
        }
    }

    async fn list_segments(&self, prefix: &str) -> AppResult<Vec<String>> {
        let mut keys: Vec<String> = self
            .objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect();
        keys.sort();
        Ok(keys)
    }

    fn archive_backend_name(&self) -> &'static str {
        "in-memory-archive"
    }
}

#[tokio::test]
async fn audit_log_segmented_archival_pruning_fast_and_deep_verify_and_tamper_detection() {
    let dir = TempDir::new("audit-segmented");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let clock_impl = Arc::new(MutableClock::new(fixed_time()));
    let clock: Arc<dyn ClockPort> = clock_impl.clone();
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(TestIds(AtomicU64::new(1)));
    let archive = Arc::new(InMemoryAuditArchive::default());

    let log = EncryptedFileAuditLog::new(&dir.path, Arc::clone(&crypto), clock, ids)
        .unwrap()
        .with_archive_storage(archive.clone());

    let make_draft = |tag: &str| AuditEntryDraft {
        event_type: AuditEventType::AssetUploaded,
        actor: AuditActor {
            user_id: Some(UserId::from_uuid(Uuid::from_u128(101))),
            email: Some(Email::parse("alice@acme.test").unwrap()),
            ip_hash: Some(crypto.hash_ip("10.0.0.1")),
        },
        target_type: Some("asset".into()),
        target_id: Some(tag.into()),
        outcome: AuditOutcome::Success,
        metadata: BTreeMap::from([("tag".into(), tag.into())]),
    };

    // Append 3 old entries at T0
    for i in 1..=3 {
        let e = log.append(make_draft(&format!("old-{i}"))).await.unwrap();
        assert_eq!(e.sequence, i);
    }

    // Advance 10 days and append 2 hot entries (seq 4, 5)
    clock_impl.advance(Duration::days(10));
    for i in 4..=5 {
        let e = log.append(make_draft(&format!("hot-{i}"))).await.unwrap();
        assert_eq!(e.sequence, i);
    }

    // Archive entries older than 7 days -> seals seq 1..=3 into segment 1 and prunes local files 1..=3
    let cutoff = clock_impl.now() - Duration::days(7);
    let res1 = log
        .archive_older_than(cutoff, &AuditArchiveRunOptions::default())
        .await
        .unwrap();
    let cp1 = res1.checkpoint.expect("checkpoint 1 created");
    assert_eq!(cp1.checkpoint_index, 1);
    assert_eq!(cp1.from_sequence, 1);
    assert_eq!(cp1.to_sequence, 3);
    assert_eq!(res1.entries_archived, 3);
    assert_eq!(res1.local_files_pruned, 3);

    // Local disk must have pruned 1..=3 while retaining 4..=5
    for seq in 1..=3 {
        assert!(!dir
            .path
            .join("audit/entries")
            .join(format!("{seq:012}.audit.enc"))
            .exists());
    }
    for seq in 4..=5 {
        assert!(dir
            .path
            .join("audit/entries")
            .join(format!("{seq:012}.audit.enc"))
            .exists());
    }

    // Fast verify performs ZERO S3 GETs while verifying checkpoints + hot suffix
    let gets_before_fast = archive.gets();
    let fast = log
        .verify_chain_with_depth(AuditVerificationDepth::Fast)
        .await
        .unwrap();
    assert!(fast.valid, "fast verify errors: {:?}", fast.errors);
    assert_eq!(archive.gets(), gets_before_fast);
    assert!(!fast.deep_verified);
    assert_eq!(fast.checkpoints_verified, 1);
    assert_eq!(fast.archived_segments_count, 1);
    assert_eq!(fast.archived_segments_verified, 0);
    assert_eq!(fast.archived_entries_covered, 3);
    assert_eq!(fast.hot_entries_verified, 2);
    assert_eq!(fast.last_sequence, Some(5));

    // Deep verify downloads segment 1 (1 S3 GET) and verifies all 5 entries end-to-end
    let deep = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(deep.valid, "deep verify errors: {:?}", deep.errors);
    assert!(deep.deep_verified);
    assert_eq!(archive.gets(), gets_before_fast + 1);
    assert_eq!(deep.archived_segments_verified, 1);
    assert_eq!(deep.archived_entries_verified, 3);
    assert_eq!(deep.hot_entries_verified, 2);
    assert_eq!(deep.entries_verified, 5);

    // Hot-only query performs ZERO S3 GETs and reports archived_total = 3
    let gets_before_hot_q = archive.gets();
    let hot_page = log.query(AuditQueryFilter::default()).await.unwrap();
    assert_eq!(archive.gets(), gets_before_hot_q);
    assert_eq!(hot_page.total, 2);
    assert_eq!(hot_page.archived_total, 3);
    assert!(!hot_page.includes_archived);
    assert_eq!(hot_page.entries.len(), 2);
    assert_eq!(hot_page.entries[0].sequence, 5);
    assert_eq!(hot_page.entries[1].sequence, 4);

    // Archived-inclusive query returns all 5 entries newest-first (5..=1)
    let all_page = log
        .query(AuditQueryFilter {
            include_archived: true,
            ..AuditQueryFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(all_page.total, 5);
    assert!(all_page.includes_archived);
    let seqs: Vec<u64> = all_page.entries.iter().map(|e| e.sequence).collect();
    assert_eq!(seqs, vec![5, 4, 3, 2, 1]);

    // Proof bundle export with include_archived=true verifies offline across all 5 entries
    let bundle = log
        .export_proof_bundle(AuditQueryFilter {
            limit: usize::MAX,
            include_archived: true,
            ..AuditQueryFilter::default()
        })
        .await
        .unwrap();
    assert!(bundle.chain_verified);
    assert_eq!(bundle.total_entries, 5);
    assert!(verify_signed_proof_bundle(crypto.as_ref(), &bundle).unwrap());

    // Archive remaining 2 hot entries (seq 4..=5) leaving hot directory completely empty!
    clock_impl.advance(Duration::days(10));
    let res2 = log
        .archive_older_than(clock_impl.now() - Duration::days(7), &AuditArchiveRunOptions::default())
        .await
        .unwrap();
    assert_eq!(res2.entries_archived, 2);
    assert_eq!(res2.local_files_pruned, 2);

    // Append seq 6 after 100% of prior entries were archived & pruned -> chain remains unbroken
    let e6 = log.append(make_draft("post-full-archive-6")).await.unwrap();
    assert_eq!(e6.sequence, 6);
    let deep2 = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(deep2.valid, "deep2 errors: {:?}", deep2.errors);
    assert_eq!(deep2.archived_segments_verified, 2);
    assert_eq!(deep2.archived_entries_verified, 5);
    assert_eq!(deep2.hot_entries_verified, 1);
    assert_eq!(deep2.entries_verified, 6);

    // Tampering with S3 segment 1 ciphertext MUST be caught by deep verification
    archive.tamper_byte(&cp1.segment_key, 12);
    let tampered_deep = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(!tampered_deep.valid);
    assert!(
        tampered_deep
            .errors
            .iter()
            .any(|e| e.reason.contains("tamper") || e.reason.contains("digest"))
    );

    // Missing S3 segment MUST also be caught by deep verification
    archive.remove_key(&cp1.segment_key);
    let missing_deep = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(!missing_deep.valid);
    assert!(
        missing_deep
            .errors
            .iter()
            .any(|e| e.reason.contains("failed to fetch archived segment"))
    );
}

#[tokio::test]
async fn audit_log_archival_412_idempotent_recovery_and_crash_resume() {
    let dir = TempDir::new("audit-crash-resume");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let clock_impl = Arc::new(MutableClock::new(fixed_time()));
    let clock: Arc<dyn ClockPort> = clock_impl.clone();
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(TestIds(AtomicU64::new(100)));
    let archive = Arc::new(InMemoryAuditArchive::default());

    let log = EncryptedFileAuditLog::new(&dir.path, Arc::clone(&crypto), clock, ids)
        .unwrap()
        .with_archive_storage(archive.clone());

    for i in 1..=2 {
        log.append(AuditEntryDraft {
            event_type: AuditEventType::UserLoggedIn,
            actor: AuditActor::default(),
            target_type: Some("session".into()),
            target_id: Some(format!("s-{i}")),
            outcome: AuditOutcome::Success,
            metadata: BTreeMap::new(),
        })
        .await
        .unwrap();
    }

    clock_impl.advance(Duration::days(10));
    let cutoff = clock_impl.now() - Duration::days(7);

    // Pre-populate S3 with a valid sealed segment for 1..=2 (simulating a crash right after S3 PUT
    // succeeded before local checkpoints.audit.enc was written!).
    let entries = log
        .query(AuditQueryFilter::default())
        .await
        .unwrap()
        .entries
        .into_iter()
        .rev()
        .collect::<Vec<_>>();
    let digest = distribuk_application::audit_helpers::compute_segment_entries_digest(
        crypto.as_ref(),
        &entries,
    );
    let sealed = distribuk_domain::SealedAuditSegment {
        version: distribuk_domain::AUDIT_SEGMENT_FORMAT_VERSION,
        from_sequence: 1,
        to_sequence: 2,
        prev_entry_hash: Sha256Hex::zero(),
        first_entry_hash: entries[0].entry_hash.clone(),
        last_entry_hash: entries[1].entry_hash.clone(),
        entries_digest_sha256: digest,
        sealed_at: fixed_time(),
        entries,
    };
    let seg_key = distribuk_domain::audit_segment_key(1, 2);
    let pre_uploaded = crypto
        .encrypt_envelope(
            &serde_json::to_vec(&sealed).unwrap(),
            b"distribuk:v1:audit:segment:1-2",
        )
        .unwrap();
    archive
        .objects
        .lock()
        .unwrap()
        .insert(seg_key.clone(), pre_uploaded);

    // Archival encounters 412 AlreadyExists, decrypts & verifies remote entries match local,
    // adopts the immutable remote object, writes checkpoint, and prunes local files 1..=2.
    let res = log
        .archive_older_than(cutoff, &AuditArchiveRunOptions::default())
        .await
        .unwrap();
    assert!(res.resumed_from_existing_segment);
    assert_eq!(res.bytes_uploaded, 0);
    assert_eq!(res.entries_archived, 2);
    assert_eq!(res.local_files_pruned, 2);

    // Simulate a leftover unpruned local file <= last_cp_seq from an interrupted prune:
    // verify_chain must NOT false-positive, and next archival run must clean it up!
    fs::write(
        dir.path.join("audit/entries/000000000001.audit.enc"),
        b"leftover",
    )
    .unwrap();
    let report = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(report.valid, "leftover pruned file should not break verify: {:?}", report.errors);

    let cleanup = log
        .archive_older_than(cutoff, &AuditArchiveRunOptions::default())
        .await
        .unwrap();
    assert!(cleanup.checkpoint.is_none());
    assert_eq!(cleanup.local_files_pruned, 1);
    assert!(!dir.path.join("audit/entries/000000000001.audit.enc").exists());

    // Simulate a conflicting/tampered existing segment in S3 on 412 recovery -> must reject!
    clock_impl.advance(Duration::days(10));
    log.append(AuditEntryDraft {
        event_type: AuditEventType::UserLoggedIn,
        actor: AuditActor::default(),
        target_type: Some("session".into()),
        target_id: Some("s-3".into()),
        outcome: AuditOutcome::Success,
        metadata: BTreeMap::new(),
    })
    .await
    .unwrap();
    clock_impl.advance(Duration::days(10));
    let cutoff2 = clock_impl.now() - Duration::days(7);
    let bad_seg_key = distribuk_domain::audit_segment_key(3, 3);
    archive
        .objects
        .lock()
        .unwrap()
        .insert(bad_seg_key.clone(), b"corrupted-preexisting-object".to_vec());
    let err = log
        .archive_older_than(cutoff2, &AuditArchiveRunOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ApplicationError::IntegrityMismatch(_) | ApplicationError::Crypto(_)
    ));
}

#[tokio::test]
async fn audit_log_min_max_chunking_rollback_detection_scoped_query_and_fail_closed_export() {
    let dir = TempDir::new("audit-hardening");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let clock_impl = Arc::new(MutableClock::new(fixed_time()));
    let clock: Arc<dyn ClockPort> = clock_impl.clone();
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(TestIds(AtomicU64::new(500)));
    let archive = Arc::new(InMemoryAuditArchive::default());

    let log = EncryptedFileAuditLog::new(&dir.path, Arc::clone(&crypto), clock, ids)
        .unwrap()
        .with_archive_storage(archive.clone());

    let alice_id = UserId::from_uuid(Uuid::from_u128(10));
    let bob_id = UserId::from_uuid(Uuid::from_u128(20));

    // Append 5 entries alternating Alice and Bob
    for i in 1..=5 {
        let uid = if i % 2 == 1 { alice_id } else { bob_id };
        log.append(AuditEntryDraft {
            event_type: AuditEventType::AssetUploaded,
            actor: AuditActor {
                user_id: Some(uid),
                email: None,
                ip_hash: None,
            },
            target_type: Some("asset".into()),
            target_id: Some(format!("a-{i}")),
            outcome: AuditOutcome::Success,
            metadata: BTreeMap::new(),
        })
        .await
        .unwrap();
    }

    clock_impl.advance(Duration::days(10));
    let cutoff = clock_impl.now() - Duration::days(7);

    // 1. min_entries_per_segment deferral: 5 < 6 -> seals nothing
    let deferred = log
        .archive_older_than(
            cutoff,
            &AuditArchiveRunOptions {
                min_entries_per_segment: 6,
                ..AuditArchiveRunOptions::default()
            },
        )
        .await
        .unwrap();
    assert!(deferred.checkpoint.is_none());
    assert_eq!(deferred.entries_archived, 0);

    // 2. max_entries_per_segment = 2 chunks 1..=2 then 3..=4
    let opts2 = AuditArchiveRunOptions {
        max_entries_per_segment: 2,
        min_entries_per_segment: 1,
        ..AuditArchiveRunOptions::default()
    };
    let s1 = log.archive_older_than(cutoff, &opts2).await.unwrap();
    assert_eq!(s1.checkpoint.as_ref().unwrap().from_sequence, 1);
    assert_eq!(s1.checkpoint.as_ref().unwrap().to_sequence, 2);
    let s2 = log.archive_older_than(cutoff, &opts2).await.unwrap();
    assert_eq!(s2.checkpoint.as_ref().unwrap().from_sequence, 3);
    assert_eq!(s2.checkpoint.as_ref().unwrap().to_sequence, 4);

    // 3. Non-admin scoped query(include_archived=true) sees ONLY Bob's archived entries (seq 2, 4)
    //    and receives archived_total == 0 (no global cardinality leak)
    let bob_page = log
        .query(AuditQueryFilter {
            scope_user_id: Some(bob_id),
            scoped_target_ids: Some(vec![]),
            include_archived: true,
            ..AuditQueryFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(bob_page.archived_total, 0);
    let bob_seqs: Vec<u64> = bob_page.entries.iter().map(|e| e.sequence).collect();
    assert_eq!(bob_seqs, vec![4, 2]);

    // 4. Rollback guard on append(): overwrite head.audit.enc with rolled-back sequence 1 -> append MUST fail!
    let orig_head = fs::read(dir.path.join("audit/head.audit.enc")).unwrap();
    let rolled_back_head = crypto
        .encrypt_envelope(
            br#"{"last_sequence":1,"last_hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
            b"distribuk:v1:audit:head",
        )
        .unwrap();
    fs::write(dir.path.join("audit/head.audit.enc"), &rolled_back_head).unwrap();
    let rollback_append = log
        .append(AuditEntryDraft {
            event_type: AuditEventType::UserLoggedIn,
            actor: AuditActor::default(),
            target_type: None,
            target_id: None,
            outcome: AuditOutcome::Success,
            metadata: BTreeMap::new(),
        })
        .await;
    assert!(matches!(
        rollback_append,
        Err(ApplicationError::IntegrityMismatch(_))
    ));
    // Restore head.audit.enc
    fs::write(dir.path.join("audit/head.audit.enc"), &orig_head).unwrap();

    // 5. Full local wipe rollback detection via S3 ListObjectsV2 during Deep verify
    let saved_cp = fs::read(dir.path.join("audit/checkpoints.audit.enc")).unwrap();
    let saved_e5 = fs::read(dir.path.join("audit/entries/000000000005.audit.enc")).unwrap();
    fs::remove_file(dir.path.join("audit/checkpoints.audit.enc")).unwrap();
    fs::remove_file(dir.path.join("audit/head.audit.enc")).unwrap();
    fs::remove_file(dir.path.join("audit/entries/000000000005.audit.enc")).unwrap();

    let wiped_deep = log
        .verify_chain_with_depth(AuditVerificationDepth::Deep)
        .await
        .unwrap();
    assert!(!wiped_deep.valid);
    assert!(
        wiped_deep
            .errors
            .iter()
            .any(|e| e.reason.contains("rollback detected"))
    );

    // Restore local files and confirm export_proof_bundle fails closed on S3 tamper
    fs::write(dir.path.join("audit/checkpoints.audit.enc"), &saved_cp).unwrap();
    fs::write(dir.path.join("audit/head.audit.enc"), &orig_head).unwrap();
    fs::write(dir.path.join("audit/entries/000000000005.audit.enc"), &saved_e5).unwrap();

    archive.tamper_byte(&s1.checkpoint.unwrap().segment_key, 8);
    let export_err = log
        .export_proof_bundle(AuditQueryFilter {
            limit: usize::MAX,
            include_archived: true,
            ..AuditQueryFilter::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(export_err, ApplicationError::IntegrityMismatch(_)));
}

#[tokio::test]
async fn encrypted_metadata_store_otp_challenges_grants_aad_tamper_and_purge() {
    use distribuk_application::OtpChallengeWrite;
    use distribuk_domain::{OtpChallenge, OtpChallengeId, OtpGrantToken, OtpShareGrant};

    let dir = TempDir::new("otp-storage");
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto::new());
    let store = EncryptedFileMetadataStore::new(&dir.path, crypto.clone()).unwrap();
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();

    let share_a = ShareId::from_uuid(Uuid::new_v4());
    let share_b = ShareId::from_uuid(Uuid::new_v4());
    let email_bob = Email::parse("bob@partner.test").unwrap();
    let email_carol = Email::parse("carol@partner.test").unwrap();
    let cid1 = OtpChallengeId::from_uuid(Uuid::new_v4());
    let cid2 = OtpChallengeId::from_uuid(Uuid::new_v4());
    let hmac1 = crypto.hash_otp(cid1, "123456");
    let hmac2 = crypto.hash_otp(cid2, "654321");

    // 1. Create and rotate OTP challenges under otp_{share_id}.lock
    let ch_bob = OtpChallenge::new(cid1, share_a, email_bob.clone(), hmac1.clone(), now);
    let ch_bob_clone = ch_bob.clone();
    store
        .mutate_otp_challenge(
            share_a,
            &email_bob,
            Box::new(move |existing| {
                assert!(existing.is_none());
                Ok(OtpChallengeWrite::Write(ch_bob_clone))
            }),
        )
        .await
        .unwrap();

    let ch_carol = OtpChallenge::new(cid2, share_b, email_carol.clone(), hmac2.clone(), now);
    let ch_carol_clone = ch_carol.clone();
    store
        .mutate_otp_challenge(
            share_b,
            &email_carol,
            Box::new(move |_| Ok(OtpChallengeWrite::Write(ch_carol_clone))),
        )
        .await
        .unwrap();

    // Verify encrypted filenames use hashed stem (zero raw share_id or email in path)
    let otp_files: Vec<String> = fs::read_dir(dir.path.join("otp_challenges"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(otp_files.len(), 2);
    for fname in &otp_files {
        assert!(fname.ends_with(".otp.enc"));
        assert!(!fname.contains(&share_a.to_string()));
        assert!(!fname.contains("bob"));
    }

    // 2. Put, get, and AAD-swap tamper detection on grants
    let tok_a = OtpGrantToken::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let tok_b = OtpGrantToken::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let grant_a = OtpShareGrant::new(tok_a.clone(), share_a, email_bob.clone(), now);
    let grant_b = OtpShareGrant::new(tok_b.clone(), share_b, email_carol.clone(), now);
    store.put_otp_grant(&grant_a).await.unwrap();
    store.put_otp_grant(&grant_b).await.unwrap();

    let loaded_a = store.get_otp_grant(&tok_a).await.unwrap().unwrap();
    assert_eq!(loaded_a.share_id, share_a);
    assert_eq!(loaded_a.email, email_bob);

    // File-swap attack across otp_grants/*.grant.enc MUST fail AAD verification
    let grant_files: Vec<PathBuf> = fs::read_dir(dir.path.join("otp_grants"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(grant_files.len(), 2);
    let bytes_0 = fs::read(&grant_files[0]).unwrap();
    let bytes_1 = fs::read(&grant_files[1]).unwrap();
    fs::write(&grant_files[0], &bytes_1).unwrap();
    let swap_err_a = store.get_otp_grant(&tok_a).await;
    let swap_err_b = store.get_otp_grant(&tok_b).await;
    assert!(
        swap_err_a.is_err() || swap_err_b.is_err(),
        "swapped .grant.enc file must fail AAD authentication"
    );
    // Restore original file before continuing
    fs::write(&grant_files[0], &bytes_0).unwrap();

    // 3. Per-share artifact deletion removes ONLY share_a's challenge & grant
    let (removed_ch, removed_gr) = store.delete_otp_artifacts_for_share(share_a).await.unwrap();
    assert_eq!(removed_ch, 1);
    assert_eq!(removed_gr, 1);
    assert!(store.get_otp_grant(&tok_a).await.unwrap().is_none());
    assert!(store.get_otp_grant(&tok_b).await.unwrap().is_some());

    // 4. Expired challenge & grant purging cleans share_b after TTL
    let far_future = now + Duration::seconds(3600);
    let purged_ch = store.purge_expired_otp_challenges(far_future).await.unwrap();
    let purged_gr = store.purge_expired_otp_grants(far_future).await.unwrap();
    assert_eq!(purged_ch, 1);
    assert_eq!(purged_gr, 1);
    assert!(store.get_otp_grant(&tok_b).await.unwrap().is_none());
}
