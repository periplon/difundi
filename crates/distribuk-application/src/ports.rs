use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use distribuk_domain::{
    AbuseReport, AbuseReportId, Asset, AssetGroup, AssetId, AuditArchiveResult, AuditEntry,
    AuditEntryDraft, AuditPage, AuditQueryFilter, AuditSegmentCheckpoint, AuditVerificationDepth,
    AuditVerificationReport, CapturedEmailRecord, ConsentId, ConsentRecord, Email, EmailMessage,
    GroupId, OAuthPendingState, OtpChallenge, OtpChallengeId, OtpGrantToken, OtpShareGrant,
    QuotaOverride, Session, SessionId, Sha256Hex, Share, ShareId, ShareToken,
    SignedAuditProofBundle, User, UserId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::AppResult;

/// Post-quantum digital signature envelope (FIPS 204 ML-DSA-65).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqSignature {
    pub algorithm: String,
    pub signature_bytes: Vec<u8>,
    pub signature_b64: String,
    pub signer_key_id: String,
}

/// Verified user profile returned by an OAuth2/OIDC provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthUserInfo {
    pub sub: String,
    pub email: Email,
    pub email_verified: bool,
    pub display_name: String,
    pub avatar_url: Option<String>,
}

/// RAII handle representing an acquired exclusive lock (e.g., per-user `fs2` quota lock).
/// Dropping this handle releases the underlying lock.
pub trait LockGuard: Send + Sync {}

/// 1. Post-quantum & symmetric cryptography outbound port.
///
/// Implemented by `distribuk-crypto` using:
/// - Hybrid PQ Envelope (`PqEnvelopeV1`): ML-KEM-1024 (FIPS 203) + X25519 + HKDF-SHA256 + AES-256-GCM
/// - Digital Signatures: ML-DSA-65 (FIPS 204)
/// - Passphrases: Argon2id v19 with constant-time verification
/// - Hashing: SHA-256 & salted IP SHA-256
pub trait CryptoPort: Send + Sync + 'static {
    /// Encrypts `plaintext` into a `PqEnvelopeV1` bound to `aad`.
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>>;

    /// Decrypts a `PqEnvelopeV1` verifying both header integrity and `aad`.
    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>>;

    /// Signs `message` with FIPS 204 ML-DSA-65 using Distribuk's audit context (`b"distribuk-audit-v1"`).
    fn sign_pq(&self, message: &[u8]) -> AppResult<PqSignature>;

    /// Verifies an ML-DSA-65 signature over `message` using the supplied raw public key bytes.
    fn verify_pq(
        &self,
        message: &[u8],
        signature: &PqSignature,
        public_key_bytes: &[u8],
    ) -> AppResult<bool>;

    /// Returns the raw ML-DSA-65 public verification key bytes (1,952 bytes).
    fn signing_public_key_bytes(&self) -> Vec<u8>;

    /// Returns the standard base64-encoded ML-DSA-65 public verification key.
    fn signing_public_key_b64(&self) -> String;

    /// Returns the 32-character lowercase hex SHA-256 fingerprint of the ML-DSA-65 verification key.
    fn signing_key_id(&self) -> String;

    /// Hashes a share passphrase using Argon2id (standard PHC string format).
    fn hash_passphrase(&self, passphrase: &str) -> AppResult<String>;

    /// Verifies a share passphrase against an Argon2id PHC hash in constant time.
    fn verify_passphrase(&self, passphrase: &str, phc_hash: &str) -> AppResult<bool>;

    /// Computes raw 32-byte SHA-256 digest of `data`.
    fn sha256_bytes(&self, data: &[u8]) -> [u8; 32];

    /// Computes 64-character lowercase hex SHA-256 digest of `data`.
    fn sha256_hex(&self, data: &[u8]) -> Sha256Hex;

    /// Computes salted SHA-256 hash of a client IP address using the server's secret IP salt.
    fn hash_ip(&self, ip: &str) -> Sha256Hex;

    /// Generates `len` cryptographically secure random bytes.
    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>>;

    /// Generates a cryptographically uniform 6-digit numeric OTP (`"000000"..="999999"`)
    /// via CSPRNG rejection sampling (zero modulo bias).
    fn generate_otp_code(&self) -> AppResult<String>;

    /// Keyed HMAC-SHA256 digest binding `challenge_id` and `code` under the server's 256-bit OTP subkey.
    fn hash_otp(&self, challenge_id: OtpChallengeId, code: &str) -> Sha256Hex;

    /// Constant-time verification of `code` against `expected_hmac`.
    fn verify_otp(&self, challenge_id: OtpChallengeId, code: &str, expected_hmac: &Sha256Hex) -> bool;
}

/// 2. Configurable encrypted blob storage outbound port (LocalFS or S3-compatible).
#[async_trait]
pub trait BlobStoragePort: Send + Sync + 'static {
    async fn put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> AppResult<()>;
    async fn get_blob(&self, key: &str) -> AppResult<Vec<u8>>;
    async fn delete_blob(&self, key: &str) -> AppResult<()>;
    async fn exists_blob(&self, key: &str) -> AppResult<bool>;
    fn backend_name(&self) -> &'static str;
}

/// Atomic mutation callback executed while holding an exclusive per-share lock.
pub type ShareUpdater = Box<dyn FnOnce(&mut Share) -> AppResult<()> + Send>;

/// Explicit disk persistence action returned by an atomic `OtpChallenge` mutation closure.
pub enum OtpChallengeWrite {
    KeepUnchanged,
    Write(OtpChallenge),
    Delete,
}

/// Atomic mutation callback executed while holding an exclusive per-share OTP lock (`locks/otp_{share_id}.lock`).
pub type OtpChallengeMutator =
    Box<dyn FnOnce(Option<OtpChallenge>) -> AppResult<OtpChallengeWrite> + Send>;

/// 3. Encrypted plain-file metadata persistence outbound port (ZERO database).
#[async_trait]
pub trait MetadataStorePort: Send + Sync + 'static {
    // Users
    async fn upsert_user(&self, user: &User) -> AppResult<()>;
    async fn get_user_by_id(&self, id: UserId) -> AppResult<Option<User>>;
    async fn get_user_by_google_sub(&self, google_sub: &str) -> AppResult<Option<User>>;
    async fn get_user_by_email(&self, email: &Email) -> AppResult<Option<User>>;
    async fn delete_user(&self, id: UserId) -> AppResult<()>;

    // Assets
    async fn put_asset(&self, asset: &Asset) -> AppResult<()>;
    async fn get_asset(&self, id: AssetId) -> AppResult<Option<Asset>>;
    async fn list_assets_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Asset>>;
    async fn delete_asset(&self, id: AssetId) -> AppResult<()>;

    // Asset Groups
    async fn put_group(&self, group: &AssetGroup) -> AppResult<()>;
    async fn get_group(&self, id: GroupId) -> AppResult<Option<AssetGroup>>;
    async fn list_groups_by_owner(&self, owner_id: UserId) -> AppResult<Vec<AssetGroup>>;
    async fn delete_group(&self, id: GroupId) -> AppResult<()>;

    // Shares
    async fn put_share(&self, share: &Share) -> AppResult<()>;
    async fn get_share_by_id(&self, id: ShareId) -> AppResult<Option<Share>>;
    async fn get_share_by_token(&self, token: &ShareToken) -> AppResult<Option<Share>>;
    async fn list_shares_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Share>>;
    async fn list_all_shares(&self) -> AppResult<Vec<Share>>;
    async fn delete_share(&self, id: ShareId) -> AppResult<()>;
    /// Acquires an exclusive lock for `share_id`, reads the decrypted `Share`, runs `updater`,
    /// atomically persists the updated `Share` if `updater` returns `Ok(())`, and returns it.
    async fn update_share_atomic(&self, share_id: ShareId, updater: ShareUpdater)
        -> AppResult<Share>;

    // Sessions
    async fn put_session(&self, session: &Session) -> AppResult<()>;
    async fn get_session(&self, id: &SessionId) -> AppResult<Option<Session>>;
    async fn delete_session(&self, id: &SessionId) -> AppResult<()>;
    async fn delete_sessions_for_user(&self, user_id: UserId) -> AppResult<u64>;
    async fn purge_expired_sessions(&self, now: DateTime<Utc>) -> AppResult<u64>;

    // OAuth Pending States (atomic consume-once)
    async fn put_oauth_state(&self, state: &OAuthPendingState) -> AppResult<()>;
    async fn take_oauth_state(&self, state: &str) -> AppResult<Option<OAuthPendingState>>;
    async fn purge_expired_oauth_states(&self, now: DateTime<Utc>) -> AppResult<u64>;

    // Quotas & Per-User Quota Locking
    async fn get_quota_override(&self, email: &Email) -> AppResult<Option<u64>>;
    async fn set_quota_override(&self, email: &Email, limit_bytes: u64) -> AppResult<()>;
    async fn remove_quota_override(&self, email: &Email) -> AppResult<()>;
    async fn list_quota_overrides(&self) -> AppResult<Vec<QuotaOverride>>;
    async fn acquire_user_quota_lock(&self, user_id: UserId) -> AppResult<Box<dyn LockGuard>>;

    // Consents (CMP & GDPR Art. 7(1))
    async fn save_consent(&self, record: &ConsentRecord) -> AppResult<()>;
    async fn get_consent(&self, id: ConsentId) -> AppResult<Option<ConsentRecord>>;
    async fn list_consents_by_user(&self, user_id: UserId) -> AppResult<Vec<ConsentRecord>>;
    async fn anonymize_consents_for_user(&self, user_id: UserId) -> AppResult<u64>;

    // Abuse Reports (EU DSA Art. 16)
    async fn save_abuse_report(&self, report: &AbuseReport) -> AppResult<()>;
    async fn get_abuse_report(&self, id: AbuseReportId) -> AppResult<Option<AbuseReport>>;
    async fn list_abuse_reports(&self) -> AppResult<Vec<AbuseReport>>;

    // Email OTP Challenges & Share-Scoped Grants
    async fn mutate_otp_challenge(
        &self,
        share_id: ShareId,
        email: &Email,
        mutator: OtpChallengeMutator,
    ) -> AppResult<()>;
    async fn put_otp_grant(&self, grant: &OtpShareGrant) -> AppResult<()>;
    async fn get_otp_grant(&self, token: &OtpGrantToken) -> AppResult<Option<OtpShareGrant>>;
    async fn delete_otp_grant(&self, token: &OtpGrantToken) -> AppResult<()>;
    async fn delete_otp_artifacts_for_share(&self, share_id: ShareId) -> AppResult<(u64, u64)>;
    async fn purge_expired_otp_challenges(&self, now: DateTime<Utc>) -> AppResult<u64>;
    async fn purge_expired_otp_grants(&self, now: DateTime<Utc>) -> AppResult<u64>;
}

/// 4. Tamper-evident hash-chained & ML-DSA-65-signed audit log outbound port.
#[async_trait]
pub trait AuditLogPort: Send + Sync + 'static {
    async fn append(&self, draft: AuditEntryDraft) -> AppResult<AuditEntry>;
    async fn query(&self, filter: AuditQueryFilter) -> AppResult<AuditPage>;
    async fn verify_chain(&self) -> AppResult<AuditVerificationReport>;
    /// Verifies the audit chain at the requested depth (`Fast` = checkpoints + hot entries;
    /// `Deep` = checkpoints + all archived S3 segments + hot entries).
    async fn verify_chain_with_depth(
        &self,
        _depth: AuditVerificationDepth,
    ) -> AppResult<AuditVerificationReport> {
        self.verify_chain().await
    }
    async fn export_proof_bundle(
        &self,
        filter: AuditQueryFilter,
    ) -> AppResult<SignedAuditProofBundle>;
    async fn export_csv(&self, filter: AuditQueryFilter) -> AppResult<String>;
}

/// S3 Object Lock retention mode for immutable cold audit segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObjectLockMode {
    Governance,
    Compliance,
}

impl ObjectLockMode {
    pub const fn as_header_value(self) -> &'static str {
        match self {
            Self::Governance => "GOVERNANCE",
            Self::Compliance => "COMPLIANCE",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GOVERNANCE" => Some(Self::Governance),
            "COMPLIANCE" => Some(Self::Compliance),
            _ => None,
        }
    }
}

/// Per-object S3/Tigris upload options for immutable sealed audit segments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditSegmentPutOptions {
    pub object_lock_mode: Option<ObjectLockMode>,
    pub retain_until: Option<DateTime<Utc>>,
}

/// Outcome of an atomic conditional `PUT` (`If-None-Match: *`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalPutOutcome {
    Created,
    AlreadyExists,
}

/// Metadata returned by `HEAD` against an archived audit segment in S3/Tigris.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedSegmentHead {
    pub exists: bool,
    pub content_length: Option<u64>,
    pub etag: Option<String>,
}

/// 4b. Dedicated cold object storage outbound port for immutable PQ-encrypted audit segments.
///
/// Separated from [`BlobStoragePort`] so user blobs remain GDPR Art. 17 deletable while
/// audit segments can optionally target an immutable WORM/Object-Lock bucket or prefix.
#[async_trait]
pub trait AuditArchiveStoragePort: Send + Sync + 'static {
    /// Atomically uploads `encrypted_bytes` with `If-None-Match: *`.
    /// Returns [`ConditionalPutOutcome::AlreadyExists`] on HTTP 412 (or S3 409 ConditionalRequestConflict).
    async fn put_segment_if_none_match(
        &self,
        key: &str,
        encrypted_bytes: Vec<u8>,
        options: &AuditSegmentPutOptions,
    ) -> AppResult<ConditionalPutOutcome>;

    async fn get_segment(&self, key: &str) -> AppResult<Vec<u8>>;

    async fn head_segment(&self, key: &str) -> AppResult<ArchivedSegmentHead>;

    /// Lists relative object keys under `prefix` (e.g., `"audit/segments/"`) via `ListObjectsV2`.
    async fn list_segments(&self, prefix: &str) -> AppResult<Vec<String>>;

    fn archive_backend_name(&self) -> &'static str;
}

/// Configuration for a single segment archival run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditArchiveRunOptions {
    pub max_entries_per_segment: usize,
    pub min_entries_per_segment: usize,
    pub object_lock_mode: Option<ObjectLockMode>,
    pub object_lock_retention_days: Option<u32>,
}

impl Default for AuditArchiveRunOptions {
    fn default() -> Self {
        Self {
            max_entries_per_segment: distribuk_domain::DEFAULT_MAX_AUDIT_ENTRIES_PER_SEGMENT,
            min_entries_per_segment: 1,
            object_lock_mode: None,
            object_lock_retention_days: None,
        }
    }
}

/// 4c. Secondary outbound port for sealing expired local hot audit entries to cold S3 segments
/// and pruning them locally once cryptographically checkpointed.
#[async_trait]
pub trait AuditArchivePort: Send + Sync + 'static {
    async fn archive_older_than(
        &self,
        cutoff: DateTime<Utc>,
        options: &AuditArchiveRunOptions,
    ) -> AppResult<AuditArchiveResult>;

    async fn list_checkpoints(&self) -> AppResult<Vec<AuditSegmentCheckpoint>>;
}

/// 5. Configurable outbound email delivery port.
#[async_trait]
pub trait EmailPort: Send + Sync + 'static {
    async fn send(&self, message: EmailMessage) -> AppResult<()>;
    fn provider_name(&self) -> &'static str;
}

/// 6. Optional dev/E2E read port implemented only by `FileCaptureEmailAdapter`.
#[async_trait]
pub trait EmailCaptureReadPort: Send + Sync + 'static {
    async fn list_captured_emails(&self) -> AppResult<Vec<CapturedEmailRecord>>;
    async fn clear_captured_emails(&self) -> AppResult<()>;
}

/// 7. Configurable OAuth2 Authorization Code + PKCE outbound port.
#[async_trait]
pub trait OAuthProviderPort: Send + Sync + 'static {
    fn build_authorization_url(
        &self,
        state: &str,
        code_challenge: &str,
        nonce: &str,
    ) -> AppResult<String>;

    async fn exchange_code_for_userinfo(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> AppResult<OAuthUserInfo>;
}

/// 8. Deterministic UTC clock port.
pub trait ClockPort: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
}

/// 9. Deterministic / CSPRNG identifier & secret token generator port.
pub trait IdGeneratorPort: Send + Sync + 'static {
    fn new_uuid(&self) -> Uuid;
    /// Generates a 256-bit (43-char base64url no-pad) cryptographically secure token.
    fn new_secure_token(&self) -> String;
}

/// Boxed CPU-intensive closure executed on a dedicated blocking worker pool.
pub type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

/// 10. Optional blocking-pool executor port so CPU-heavy Argon2id, PQ KEM/AEAD, and ZIP
/// compression never starve async runtime worker threads while keeping `distribuk-application`
/// completely runtime-agnostic.
#[async_trait]
pub trait BlockingExecutorPort: Send + Sync + 'static {
    async fn run_blocking(&self, job: BlockingJob) -> AppResult<()>;
}

/// Default inline blocking executor used in pure unit tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct InlineBlockingExecutor;

#[async_trait]
impl BlockingExecutorPort for InlineBlockingExecutor {
    async fn run_blocking(&self, job: BlockingJob) -> AppResult<()> {
        job();
        Ok(())
    }
}

/// Runs a fallible CPU-bound closure on the injected [`BlockingExecutorPort`].
pub async fn run_blocking_task<T, F>(executor: &dyn BlockingExecutorPort, f: F) -> AppResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> AppResult<T> + Send + 'static,
{
    let slot: Arc<Mutex<Option<AppResult<T>>>> = Arc::new(Mutex::new(None));
    let slot_writer = Arc::clone(&slot);
    executor
        .run_blocking(Box::new(move || {
            let outcome = f();
            *slot_writer.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
        }))
        .await?;
    slot.lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| {
            crate::error::ApplicationError::Internal("blocking task produced no result".into())
        })?
}
