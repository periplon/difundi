use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use difundi_domain::{
    AccessPolicy, Asset, AssetGroup, AssetId, AuditEntry, AuditEntryDraft, AuditEntryId,
    AuditEventType, AuditPage, AuditQueryFilter, AuditVerificationError, AuditVerificationReport,
    AuthenticatedPrincipal, Domain, DomainError, Email, EmailCategory, EmailMessage,
    ExpirationPolicy, GroupId, OAuthPendingState, QuotaConfig, QuotaOverride, Session, SessionId,
    Sha256Hex, Share, ShareId, ShareLifecycleState, ShareTarget, ShareToken,
    SignedAuditProofBundle, User, UserId,
};
use uuid::Uuid;
use zip::ZipArchive;

use crate::audit_helpers::{
    PQ_SIGNATURE_ALGORITHM, build_signed_proof_bundle, compute_audit_entry_hash, format_audit_csv,
    verify_signed_proof_bundle,
};
use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlobStoragePort, ClockPort, CryptoPort, EmailPort, IdGeneratorPort, LockGuard,
    MetadataStorePort, OAuthProviderPort, OAuthUserInfo, PqSignature, ShareUpdater,
};
use crate::services::{
    AssetService, AuditService, AuthService, AuthServiceConfig, DownloadService, ShareService,
    UserQuotaService,
};
use crate::use_cases::{
    AssetUseCases, AuditUseCases, AuthUseCases, CreateGroupCommand, CreateShareCommand,
    DownloadAssetCommand, DownloadGroupZipCommand, DownloadUseCases, InspectShareCommand,
    ShareUseCases, UpdateGroupCommand, UploadAssetCommand, UserQuotaUseCases,
    VerifyPassphraseCommand,
};

// ============================================================================
// Pure In-Memory Test Fakes + Deterministic FakeClock
// ============================================================================

struct FakeClock {
    now: Mutex<DateTime<Utc>>,
}

impl FakeClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Mutex::new(start),
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().unwrap();
        *guard += delta;
    }
}

impl ClockPort for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }
}

struct FakeIdGenerator {
    seq: AtomicU64,
}

impl FakeIdGenerator {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
        }
    }
}

impl IdGeneratorPort for FakeIdGenerator {
    fn new_uuid(&self) -> Uuid {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        Uuid::from_u128(n as u128)
    }

    fn new_secure_token(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        for (i, b) in bytes[8..].iter_mut().enumerate() {
            *b = ((n as usize + i * 31) % 251) as u8;
        }
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

/// Deterministic test crypto fake (real FIPS 203/204 + X25519 + AES-GCM + Argon2id lives in `difundi-crypto`).
struct FakeCrypto {
    pub_key: Vec<u8>,
    key_id: String,
}

impl FakeCrypto {
    fn new() -> Self {
        let pub_key = b"fake-ml-dsa-65-public-key-material".to_vec();
        let key_id = Self::to_hex(&Self::deterministic_digest(&pub_key)).as_str()[..32].to_owned();
        Self { pub_key, key_id }
    }

    /// Simple deterministic 32-byte digest for pure unit testing without adding crypto crates to domain/app.
    fn deterministic_digest(data: &[u8]) -> [u8; 32] {
        let mut state = [0u64; 4];
        state[0] = 0x6a09e667f3bcc908;
        state[1] = 0xbb67ae8584caa73b;
        state[2] = 0x3c6ef372fe94f82b;
        state[3] = 0xa54ff53a5f1d36f1;
        for (idx, &b) in data.iter().enumerate() {
            let lane = idx % 4;
            state[lane] = state[lane]
                .wrapping_mul(0x100000001b3)
                .wrapping_add(b as u64 ^ (idx as u64));
            state[(lane + 1) % 4] ^= state[lane].rotate_left(13);
        }
        let len = data.len() as u64;
        for s in &mut state {
            *s = s.wrapping_mul(0x9e3779b97f4a7c15) ^ len;
        }
        let mut out = [0u8; 32];
        for (i, s) in state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&s.to_be_bytes());
        }
        out
    }

    fn to_hex(bytes: &[u8; 32]) -> Sha256Hex {
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        Sha256Hex::parse(s).unwrap()
    }
}

impl CryptoPort for FakeCrypto {
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(b"FAKE");
        out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        out.extend_from_slice(aad);
        let masked: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5A).collect();
        out.extend_from_slice(&masked);
        Ok(out)
    }

    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        if envelope_bytes.len() < 8 || &envelope_bytes[..4] != b"FAKE" {
            return Err(ApplicationError::Crypto("invalid fake envelope".into()));
        }
        let aad_len = u32::from_be_bytes(envelope_bytes[4..8].try_into().unwrap()) as usize;
        if envelope_bytes.len() < 8 + aad_len {
            return Err(ApplicationError::Crypto("truncated fake envelope".into()));
        }
        if &envelope_bytes[8..8 + aad_len] != aad {
            return Err(ApplicationError::Crypto("AAD mismatch".into()));
        }
        Ok(envelope_bytes[8 + aad_len..]
            .iter()
            .map(|b| b ^ 0x5A)
            .collect())
    }

    fn sign_pq(&self, message: &[u8]) -> AppResult<PqSignature> {
        let mut sig_input = self.pub_key.clone();
        sig_input.extend_from_slice(message);
        let sig_bytes = Self::deterministic_digest(&sig_input).to_vec();
        let sig_b64 = STANDARD.encode(&sig_bytes);
        Ok(PqSignature {
            algorithm: PQ_SIGNATURE_ALGORITHM.to_owned(),
            signature_bytes: sig_bytes,
            signature_b64: sig_b64,
            signer_key_id: self.key_id.clone(),
        })
    }

    fn verify_pq(
        &self,
        message: &[u8],
        signature: &PqSignature,
        public_key_bytes: &[u8],
    ) -> AppResult<bool> {
        let mut sig_input = public_key_bytes.to_vec();
        sig_input.extend_from_slice(message);
        let expected = Self::deterministic_digest(&sig_input);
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
        Ok(format!("fake-argon2id:{passphrase}"))
    }

    fn verify_passphrase(&self, passphrase: &str, phc_hash: &str) -> AppResult<bool> {
        Ok(phc_hash == format!("fake-argon2id:{passphrase}"))
    }

    fn sha256_bytes(&self, data: &[u8]) -> [u8; 32] {
        Self::deterministic_digest(data)
    }

    fn sha256_hex(&self, data: &[u8]) -> Sha256Hex {
        Self::to_hex(&Self::deterministic_digest(data))
    }

    fn hash_ip(&self, ip: &str) -> Sha256Hex {
        let salted = format!("test-salt|{ip}");
        self.sha256_hex(salted.as_bytes())
    }

    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>> {
        Ok((0..len).map(|i| (i % 256) as u8).collect())
    }
}

struct NoopLockGuard;
impl LockGuard for NoopLockGuard {}

#[derive(Default)]
struct InMemoryBlobStorage {
    blobs: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait]
impl BlobStoragePort for InMemoryBlobStorage {
    async fn put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> AppResult<()> {
        self.blobs
            .lock()
            .unwrap()
            .insert(key.to_owned(), encrypted_bytes);
        Ok(())
    }

    async fn get_blob(&self, key: &str) -> AppResult<Vec<u8>> {
        self.blobs
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| ApplicationError::NotFound(format!("blob {key}")))
    }

    async fn delete_blob(&self, key: &str) -> AppResult<()> {
        self.blobs.lock().unwrap().remove(key);
        Ok(())
    }

    async fn exists_blob(&self, key: &str) -> AppResult<bool> {
        Ok(self.blobs.lock().unwrap().contains_key(key))
    }

    fn backend_name(&self) -> &'static str {
        "in_memory_test"
    }
}

#[derive(Default)]
struct InMemoryMetadataStore {
    users: Mutex<HashMap<UserId, User>>,
    assets: Mutex<HashMap<AssetId, Asset>>,
    groups: Mutex<HashMap<GroupId, AssetGroup>>,
    shares: Mutex<HashMap<ShareId, Share>>,
    sessions: Mutex<HashMap<SessionId, Session>>,
    oauth_states: Mutex<HashMap<String, OAuthPendingState>>,
    quotas: Mutex<BTreeMap<Email, u64>>,
}

#[async_trait]
impl MetadataStorePort for InMemoryMetadataStore {
    async fn upsert_user(&self, user: &User) -> AppResult<()> {
        self.users.lock().unwrap().insert(user.id, user.clone());
        Ok(())
    }

    async fn get_user_by_id(&self, id: UserId) -> AppResult<Option<User>> {
        Ok(self.users.lock().unwrap().get(&id).cloned())
    }

    async fn get_user_by_google_sub(&self, google_sub: &str) -> AppResult<Option<User>> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| u.google_sub == google_sub)
            .cloned())
    }

    async fn get_user_by_email(&self, email: &Email) -> AppResult<Option<User>> {
        Ok(self
            .users
            .lock()
            .unwrap()
            .values()
            .find(|u| &u.email == email)
            .cloned())
    }

    async fn put_asset(&self, asset: &Asset) -> AppResult<()> {
        self.assets.lock().unwrap().insert(asset.id, asset.clone());
        Ok(())
    }

    async fn get_asset(&self, id: AssetId) -> AppResult<Option<Asset>> {
        Ok(self.assets.lock().unwrap().get(&id).cloned())
    }

    async fn list_assets_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Asset>> {
        Ok(self
            .assets
            .lock()
            .unwrap()
            .values()
            .filter(|a| a.owner_id == owner_id)
            .cloned()
            .collect())
    }

    async fn delete_asset(&self, id: AssetId) -> AppResult<()> {
        self.assets.lock().unwrap().remove(&id);
        Ok(())
    }

    async fn put_group(&self, group: &AssetGroup) -> AppResult<()> {
        self.groups.lock().unwrap().insert(group.id, group.clone());
        Ok(())
    }

    async fn get_group(&self, id: GroupId) -> AppResult<Option<AssetGroup>> {
        Ok(self.groups.lock().unwrap().get(&id).cloned())
    }

    async fn list_groups_by_owner(&self, owner_id: UserId) -> AppResult<Vec<AssetGroup>> {
        Ok(self
            .groups
            .lock()
            .unwrap()
            .values()
            .filter(|g| g.owner_id == owner_id)
            .cloned()
            .collect())
    }

    async fn delete_group(&self, id: GroupId) -> AppResult<()> {
        self.groups.lock().unwrap().remove(&id);
        Ok(())
    }

    async fn put_share(&self, share: &Share) -> AppResult<()> {
        self.shares.lock().unwrap().insert(share.id, share.clone());
        Ok(())
    }

    async fn get_share_by_id(&self, id: ShareId) -> AppResult<Option<Share>> {
        Ok(self.shares.lock().unwrap().get(&id).cloned())
    }

    async fn get_share_by_token(&self, token: &ShareToken) -> AppResult<Option<Share>> {
        Ok(self
            .shares
            .lock()
            .unwrap()
            .values()
            .find(|s| &s.token == token)
            .cloned())
    }

    async fn list_shares_by_owner(&self, owner_id: UserId) -> AppResult<Vec<Share>> {
        Ok(self
            .shares
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner_id == owner_id)
            .cloned()
            .collect())
    }

    async fn list_all_shares(&self) -> AppResult<Vec<Share>> {
        Ok(self.shares.lock().unwrap().values().cloned().collect())
    }

    async fn delete_share(&self, id: ShareId) -> AppResult<()> {
        self.shares.lock().unwrap().remove(&id);
        Ok(())
    }

    async fn update_share_atomic(
        &self,
        share_id: ShareId,
        updater: ShareUpdater,
    ) -> AppResult<Share> {
        let mut guard = self.shares.lock().unwrap();
        let existing = guard
            .get(&share_id)
            .cloned()
            .ok_or_else(|| ApplicationError::NotFound(format!("share {share_id}")))?;
        let mut candidate = existing;
        updater(&mut candidate)?;
        guard.insert(share_id, candidate.clone());
        Ok(candidate)
    }

    async fn put_session(&self, session: &Session) -> AppResult<()> {
        self.sessions
            .lock()
            .unwrap()
            .insert(session.id.clone(), session.clone());
        Ok(())
    }

    async fn get_session(&self, id: &SessionId) -> AppResult<Option<Session>> {
        Ok(self.sessions.lock().unwrap().get(id).cloned())
    }

    async fn delete_session(&self, id: &SessionId) -> AppResult<()> {
        self.sessions.lock().unwrap().remove(id);
        Ok(())
    }

    async fn purge_expired_sessions(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let mut guard = self.sessions.lock().unwrap();
        let before = guard.len();
        guard.retain(|_, s| !s.is_expired(now));
        Ok((before - guard.len()) as u64)
    }

    async fn put_oauth_state(&self, state: &OAuthPendingState) -> AppResult<()> {
        self.oauth_states
            .lock()
            .unwrap()
            .insert(state.state.clone(), state.clone());
        Ok(())
    }

    async fn take_oauth_state(&self, state: &str) -> AppResult<Option<OAuthPendingState>> {
        Ok(self.oauth_states.lock().unwrap().remove(state))
    }

    async fn purge_expired_oauth_states(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let mut guard = self.oauth_states.lock().unwrap();
        let before = guard.len();
        guard.retain(|_, s| !s.is_expired(now));
        Ok((before - guard.len()) as u64)
    }

    async fn get_quota_override(&self, email: &Email) -> AppResult<Option<u64>> {
        Ok(self.quotas.lock().unwrap().get(email).copied())
    }

    async fn set_quota_override(&self, email: &Email, limit_bytes: u64) -> AppResult<()> {
        self.quotas.lock().unwrap().insert(email.clone(), limit_bytes);
        Ok(())
    }

    async fn remove_quota_override(&self, email: &Email) -> AppResult<()> {
        self.quotas.lock().unwrap().remove(email);
        Ok(())
    }

    async fn list_quota_overrides(&self) -> AppResult<Vec<QuotaOverride>> {
        Ok(self
            .quotas
            .lock()
            .unwrap()
            .iter()
            .map(|(email, &limit_bytes)| QuotaOverride {
                email: email.clone(),
                limit_bytes,
            })
            .collect())
    }

    async fn acquire_user_quota_lock(&self, _user_id: UserId) -> AppResult<Box<dyn LockGuard>> {
        Ok(Box::new(NoopLockGuard))
    }
}

struct InMemoryAuditLog {
    entries: Mutex<Vec<AuditEntry>>,
    crypto: Arc<dyn CryptoPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
}

impl InMemoryAuditLog {
    fn new(
        crypto: Arc<dyn CryptoPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
    ) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            crypto,
            clock,
            ids,
        }
    }
}

#[async_trait]
impl AuditLogPort for InMemoryAuditLog {
    async fn append(&self, draft: AuditEntryDraft) -> AppResult<AuditEntry> {
        let mut entries = self.entries.lock().unwrap();
        let sequence = (entries.len() as u64) + 1;
        let prev_hash = entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(Sha256Hex::zero);

        let entry_id = AuditEntryId::from_uuid(self.ids.new_uuid());
        let timestamp = self.clock.now();
        let payload = difundi_domain::CanonicalAuditPayload {
            sequence,
            id: entry_id,
            timestamp,
            event_type: draft.event_type,
            actor_user_id: draft.actor.user_id,
            actor_email: draft.actor.email.clone(),
            actor_ip_hash: draft.actor.ip_hash.clone(),
            target_type: draft.target_type.clone(),
            target_id: draft.target_id.clone(),
            outcome: draft.outcome,
            metadata: draft.metadata.clone(),
            prev_hash: prev_hash.clone(),
        };
        let (hash_bytes, entry_hash) = compute_audit_entry_hash(self.crypto.as_ref(), &payload)?;
        let sig = self.crypto.sign_pq(&hash_bytes)?;

        let entry = AuditEntry {
            sequence,
            id: entry_id,
            timestamp,
            event_type: draft.event_type,
            actor_user_id: draft.actor.user_id,
            actor_email: draft.actor.email,
            actor_ip_hash: draft.actor.ip_hash,
            target_type: draft.target_type,
            target_id: draft.target_id,
            outcome: draft.outcome,
            metadata: draft.metadata,
            prev_hash,
            entry_hash,
            signature_alg: sig.algorithm,
            signature_b64: sig.signature_b64,
            signer_key_id: sig.signer_key_id,
        };
        entries.push(entry.clone());
        Ok(entry)
    }

    async fn query(&self, filter: AuditQueryFilter) -> AppResult<AuditPage> {
        let entries = self.entries.lock().unwrap();
        let matched: Vec<AuditEntry> = entries
            .iter()
            .filter(|e| filter.matches(e))
            .cloned()
            .collect();
        let total = matched.len() as u64;
        let paged = matched
            .into_iter()
            .skip(filter.offset)
            .take(filter.limit)
            .collect();
        Ok(AuditPage {
            entries: paged,
            total,
            signer_key_id: self.crypto.signing_key_id(),
        })
    }

    async fn verify_chain(&self) -> AppResult<AuditVerificationReport> {
        let entries = self.entries.lock().unwrap();
        let pub_key = self.crypto.signing_public_key_bytes();
        let mut errors = Vec::new();
        let mut expected_prev = Sha256Hex::zero();

        for (idx, entry) in entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.sequence != expected_seq {
                errors.push(AuditVerificationError {
                    sequence: Some(entry.sequence),
                    reason: format!("expected sequence {expected_seq}"),
                });
            }
            if entry.prev_hash != expected_prev {
                errors.push(AuditVerificationError {
                    sequence: Some(entry.sequence),
                    reason: "prev_hash mismatch".into(),
                });
            }
            let (hash_bytes, recomputed) =
                compute_audit_entry_hash(self.crypto.as_ref(), &entry.to_canonical_payload())?;
            if recomputed != entry.entry_hash {
                errors.push(AuditVerificationError {
                    sequence: Some(entry.sequence),
                    reason: "entry_hash mismatch".into(),
                });
            }
            let sig_bytes = STANDARD.decode(&entry.signature_b64).unwrap_or_default();
            let sig = PqSignature {
                algorithm: entry.signature_alg.clone(),
                signature_bytes: sig_bytes,
                signature_b64: entry.signature_b64.clone(),
                signer_key_id: entry.signer_key_id.clone(),
            };
            if !self.crypto.verify_pq(&hash_bytes, &sig, &pub_key)? {
                errors.push(AuditVerificationError {
                    sequence: Some(entry.sequence),
                    reason: "signature invalid".into(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }

        Ok(AuditVerificationReport {
            valid: errors.is_empty(),
            entries_verified: entries.len() as u64,
            signer_key_id: self.crypto.signing_key_id(),
            ml_dsa_65_public_key_b64: self.crypto.signing_public_key_b64(),
            first_sequence: entries.first().map(|e| e.sequence),
            last_sequence: entries.last().map(|e| e.sequence),
            errors,
        })
    }

    async fn export_proof_bundle(
        &self,
        filter: AuditQueryFilter,
    ) -> AppResult<SignedAuditProofBundle> {
        let report = self.verify_chain().await?;
        let page = self.query(filter).await?;
        build_signed_proof_bundle(
            self.crypto.as_ref(),
            self.clock.now(),
            report.valid,
            page.entries,
        )
    }

    async fn export_csv(&self, filter: AuditQueryFilter) -> AppResult<String> {
        let page = self.query(filter).await?;
        Ok(format_audit_csv(&page.entries))
    }
}

#[derive(Default)]
struct InMemoryEmailPort {
    sent: Mutex<Vec<EmailMessage>>,
}

impl InMemoryEmailPort {
    fn messages(&self) -> Vec<EmailMessage> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl EmailPort for InMemoryEmailPort {
    async fn send(&self, message: EmailMessage) -> AppResult<()> {
        self.sent.lock().unwrap().push(message);
        Ok(())
    }

    fn provider_name(&self) -> &'static str {
        "in_memory_test"
    }
}

struct FakeOAuthProvider {
    userinfo: Mutex<OAuthUserInfo>,
}

impl FakeOAuthProvider {
    fn new(email: &str, sub: &str, email_verified: bool) -> Self {
        Self {
            userinfo: Mutex::new(OAuthUserInfo {
                sub: sub.to_owned(),
                email: Email::parse(email).unwrap(),
                email_verified,
                display_name: "Alice Owner".to_owned(),
                avatar_url: Some("https://example.com/avatar.png".to_owned()),
            }),
        }
    }
}

#[async_trait]
impl OAuthProviderPort for FakeOAuthProvider {
    fn build_authorization_url(
        &self,
        state: &str,
        code_challenge: &str,
        nonce: &str,
    ) -> AppResult<String> {
        Ok(format!(
            "https://oauth.test/auth?state={state}&code_challenge={code_challenge}&nonce={nonce}"
        ))
    }

    async fn exchange_code_for_userinfo(
        &self,
        _code: &str,
        code_verifier: &str,
    ) -> AppResult<OAuthUserInfo> {
        assert!(code_verifier.len() >= 43);
        Ok(self.userinfo.lock().unwrap().clone())
    }
}

// ============================================================================
// Test Harness
// ============================================================================

struct TestHarness {
    clock: Arc<FakeClock>,
    crypto: Arc<FakeCrypto>,
    blobs: Arc<InMemoryBlobStorage>,
    metadata: Arc<InMemoryMetadataStore>,
    audit_log: Arc<InMemoryAuditLog>,
    email: Arc<InMemoryEmailPort>,
    auth_service: AuthService,
    asset_service: AssetService,
    share_service: ShareService,
    download_service: DownloadService,
    audit_service: AuditService,
    quota_service: UserQuotaService,
}

impl TestHarness {
    fn new(quota_config: QuotaConfig) -> Self {
        let start = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
        let clock = Arc::new(FakeClock::new(start));
        let ids = Arc::new(FakeIdGenerator::new());
        let crypto = Arc::new(FakeCrypto::new());
        let blobs = Arc::new(InMemoryBlobStorage::default());
        let metadata = Arc::new(InMemoryMetadataStore::default());
        let audit_log = Arc::new(InMemoryAuditLog::new(
            crypto.clone(),
            clock.clone(),
            ids.clone(),
        ));
        let email = Arc::new(InMemoryEmailPort::default());
        let oauth = Arc::new(FakeOAuthProvider::new("admin@acme.com", "sub-admin-1", true));

        let mut admin_emails = HashSet::new();
        admin_emails.insert(Email::parse("admin@acme.com").unwrap());

        let auth_service = AuthService::new(
            oauth,
            metadata.clone(),
            crypto.clone(),
            audit_log.clone(),
            clock.clone(),
            ids.clone(),
            AuthServiceConfig {
                session_ttl_secs: 3600,
                admin_emails,
            },
        );
        let asset_service = AssetService::new(
            metadata.clone(),
            blobs.clone(),
            crypto.clone(),
            audit_log.clone(),
            clock.clone(),
            ids.clone(),
            quota_config,
        );
        let share_service = ShareService::new(
            metadata.clone(),
            crypto.clone(),
            audit_log.clone(),
            email.clone(),
            clock.clone(),
            ids.clone(),
            "https://difundi.example.com".into(),
        );
        let download_service = DownloadService::new(
            metadata.clone(),
            blobs.clone(),
            crypto.clone(),
            audit_log.clone(),
            email.clone(),
            clock.clone(),
        );
        let audit_service = AuditService::new(audit_log.clone(), metadata.clone(), crypto.clone());
        let quota_service = UserQuotaService::new(
            metadata.clone(),
            audit_log.clone(),
            crypto.clone(),
            quota_config,
        );

        Self {
            clock,
            crypto,
            blobs,
            metadata,
            audit_log,
            email,
            auth_service,
            asset_service,
            share_service,
            download_service,
            audit_service,
            quota_service,
        }
    }
}

fn user_principal(seed: u128, email: &str, is_admin: bool) -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        user_id: UserId::from_uuid(Uuid::from_u128(seed)),
        email: Email::parse(email).unwrap(),
        display_name: email.split('@').next().unwrap().to_owned(),
        is_admin,
    }
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn auth_flow_pkce_consume_once_session_expiry_and_logout() {
    let h = TestHarness::new(QuotaConfig::default());

    // Open redirect must be sanitized away to "/"
    let url = h
        .auth_service
        .start_google_login(Some("https://evil.example/steal".into()))
        .await
        .unwrap();
    let state = url
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap()
        .to_owned();

    let cb = h
        .auth_service
        .complete_google_callback("auth-code-123", &state, Some("TestBrowser/1.0"), Some("1.2.3.4"))
        .await
        .unwrap();
    assert_eq!(cb.return_to, "/");
    assert!(cb.user.is_admin);
    assert_eq!(cb.user.email.as_str(), "admin@acme.com");

    // Replaying the same OAuth state MUST fail
    assert!(
        h.auth_service
            .complete_google_callback("auth-code-123", &state, None, None)
            .await
            .is_err()
    );

    // Valid session retrieves user
    let loaded = h.auth_service.get_session(&cb.session.id).await.unwrap();
    assert!(loaded.is_some());

    // Advancing clock past session TTL invalidates session
    h.clock.advance(Duration::seconds(3601));
    assert!(
        h.auth_service
            .get_session(&cb.session.id)
            .await
            .unwrap()
            .is_none()
    );

    // Fresh login + explicit logout
    let url2 = h
        .auth_service
        .start_google_login(Some("/dashboard".into()))
        .await
        .unwrap();
    let state2 = url2
        .split("state=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let cb2 = h
        .auth_service
        .complete_google_callback("code-2", state2, None, None)
        .await
        .unwrap();
    assert_eq!(cb2.return_to, "/dashboard");
    h.auth_service.logout(&cb2.session.id, Some("1.2.3.4")).await.unwrap();
    assert!(
        h.auth_service
            .get_session(&cb2.session.id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn asset_upload_quota_enforcement_integrity_and_delete_cleanup() {
    let h = TestHarness::new(QuotaConfig {
        max_single_asset_bytes: 100,
        max_group_bytes: 150,
        default_user_quota_bytes: 180,
    });
    let owner = user_principal(100, "owner@acme.com", false);

    // Single asset exceeding 100 bytes rejected
    let too_big = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "huge.bin".into(),
            content_type: None,
            group_id: None,
            bytes: vec![1u8; 101],
            client_ip: Some("10.0.0.1".into()),
        })
        .await;
    assert!(matches!(
        too_big,
        Err(ApplicationError::Domain(DomainError::SingleAssetTooLarge { .. }))
    ));

    // Upload 80-byte file succeeds
    let a1 = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "../secret/report.txt".into(),
            content_type: Some("text/plain; charset=utf-8".into()),
            group_id: None,
            bytes: vec![b'A'; 80],
            client_ip: Some("10.0.0.1".into()),
        })
        .await
        .unwrap();
    assert_eq!(a1.filename.as_str(), "report.txt");
    assert_eq!(a1.content_type, "text/plain");

    // Upload another 80 bytes -> 160 total (within 180 user quota)
    let a2 = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "notes.txt".into(),
            content_type: Some("text/plain".into()),
            group_id: None,
            bytes: vec![b'B'; 80],
            client_ip: None,
        })
        .await
        .unwrap();

    // Third 30-byte upload -> 190 > 180 user quota rejected!
    let quota_hit = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "extra.txt".into(),
            content_type: None,
            group_id: None,
            bytes: vec![b'C'; 30],
            client_ip: None,
        })
        .await;
    assert!(matches!(
        quota_hit,
        Err(ApplicationError::Domain(DomainError::UserQuotaExceeded { .. }))
    ));

    // Group containing both 80-byte files (160 > 150 max_group_bytes) rejected!
    let group_too_big = h
        .asset_service
        .create_group(CreateGroupCommand {
            caller: owner.clone(),
            name: "Big Pack".into(),
            description: None,
            asset_ids: vec![a1.id, a2.id],
            client_ip: None,
        })
        .await;
    assert!(matches!(
        group_too_big,
        Err(ApplicationError::Domain(DomainError::GroupQuotaExceeded { .. }))
    ));

    // Tampered blob triggers IntegrityMismatch on owner download
    let owner_dl = h.asset_service.download_own_asset(&owner, a1.id).await.unwrap();
    assert_eq!(owner_dl.bytes, vec![b'A'; 80]);

    let tampered_blob = h
        .crypto
        .encrypt_envelope(&[b'X'; 80], format!("blob:{}", a1.id).as_bytes())
        .unwrap();
    h.blobs.put_blob(&a1.blob_key, tampered_blob).await.unwrap();
    assert!(matches!(
        h.asset_service.download_own_asset(&owner, a1.id).await,
        Err(ApplicationError::IntegrityMismatch(_))
    ));

    // Deleting a1 frees 80 bytes of user quota
    h.asset_service.delete_asset(&owner, a1.id, None).await.unwrap();
    let status = h.quota_service.get_my_quota(&owner).await.unwrap();
    assert_eq!(status.used_bytes, 80);
    assert_eq!(status.remaining_bytes, 100);
}

#[tokio::test]
async fn share_passphrase_burn_after_read_invites_and_alerts() {
    let h = TestHarness::new(QuotaConfig::default());
    let owner = user_principal(10, "owner@acme.com", false);
    let recipient = user_principal(20, "alice@partner.org", false);
    let intruder = user_principal(30, "mallory@evil.org", false);

    let asset = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "board-deck.pdf".into(),
            content_type: Some("application/pdf".into()),
            group_id: None,
            bytes: b"PDF-CONTENT-BYTES".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();

    let secret_passphrase = "correct-horse-battery-staple";
    let share = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::single_asset(asset.id),
            title: Some("Board Deck <Q4>".into()),
            access_policy: AccessPolicy::SpecificEmails {
                emails: vec![recipient.email.clone()],
            },
            passphrase: Some(secret_passphrase.into()),
            expiration_policy: ExpirationPolicy {
                max_downloads: Some(1),
                ..Default::default()
            },
            notify_owner_on_download: true,
            send_invite_emails: true,
            client_ip: None,
        })
        .await
        .unwrap();

    // Invite email sent, HTML-escaped, and NEVER contains passphrase!
    let msgs = h.email.messages();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].category, EmailCategory::ShareInvite);
    assert_eq!(msgs[0].to, recipient.email);
    assert!(!msgs[0].text_body.contains(secret_passphrase));
    assert!(!msgs[0].html_body.contains(secret_passphrase));
    assert!(msgs[0].html_body.contains("&lt;Q4&gt;"));

    // Inspect without passphrase does NOT reveal assets
    let locked_info = h
        .download_service
        .inspect_share(InspectShareCommand {
            token: share.token.clone(),
            caller: Some(recipient.clone()),
            passphrase: None,
            client_ip: Some("203.0.113.5".into()),
        })
        .await
        .unwrap();
    assert!(locked_info.access_granted);
    assert!(locked_info.requires_passphrase);
    assert!(!locked_info.passphrase_verified);
    assert!(locked_info.assets.is_empty());

    // Wrong passphrase denied, audited, and alerts owner (rate-limited on rapid repeat)
    let bad_pw = h
        .download_service
        .verify_share_passphrase(VerifyPassphraseCommand {
            token: share.token.clone(),
            passphrase: "wrong-password".into(),
            caller: Some(recipient.clone()),
            client_ip: Some("203.0.113.5".into()),
        })
        .await;
    assert!(matches!(
        bad_pw,
        Err(ApplicationError::Domain(DomainError::InvalidPassphrase))
    ));
    // Second rapid unauthorized attempt by intruder is blocked and alert is cooldown-suppressed
    let intruder_attempt = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share.token.clone(),
            asset_id: asset.id,
            caller: Some(intruder.clone()),
            passphrase: Some(secret_passphrase.into()),
            client_ip: Some("198.51.100.9".into()),
        })
        .await;
    assert!(matches!(
        intruder_attempt,
        Err(ApplicationError::Domain(DomainError::AccessDenied))
    ));
    let alert_count = h
        .email
        .messages()
        .iter()
        .filter(|m| m.category == EmailCategory::UnauthorizedAccessAlert)
        .count();
    assert_eq!(alert_count, 1);

    // Correct passphrase unlocks metadata
    let unlocked = h
        .download_service
        .verify_share_passphrase(VerifyPassphraseCommand {
            token: share.token.clone(),
            passphrase: secret_passphrase.into(),
            caller: Some(recipient.clone()),
            client_ip: None,
        })
        .await
        .unwrap();
    assert!(unlocked.passphrase_verified);
    assert_eq!(unlocked.assets.len(), 1);
    assert_eq!(unlocked.assets[0].filename.as_str(), "board-deck.pdf");

    // 1st download succeeds (Burn-After-Read)
    let dl = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share.token.clone(),
            asset_id: asset.id,
            caller: Some(recipient.clone()),
            passphrase: Some(secret_passphrase.into()),
            client_ip: Some("203.0.113.5".into()),
        })
        .await
        .unwrap();
    assert_eq!(dl.bytes, b"PDF-CONTENT-BYTES");

    // Both DownloadReceipt and ShareExpiredAlert emailed to owner
    let msgs_after = h.email.messages();
    assert!(msgs_after.iter().any(|m| m.category == EmailCategory::DownloadReceipt));
    assert!(msgs_after.iter().any(|m| m.category == EmailCategory::ShareExpiredAlert));

    // 2nd download MUST fail with ShareExhausted
    let dl2 = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share.token.clone(),
            asset_id: asset.id,
            caller: Some(recipient.clone()),
            passphrase: Some(secret_passphrase.into()),
            client_ip: None,
        })
        .await;
    assert!(matches!(
        dl2,
        Err(ApplicationError::Domain(DomainError::ShareExhausted))
    ));
}

#[tokio::test]
async fn group_zip_download_deduplicates_filenames_and_counts_as_one_download() {
    let h = TestHarness::new(QuotaConfig::default());
    let owner = user_principal(10, "owner@acme.com", false);
    let alice = user_principal(20, "alice@acme.com", false);
    let bob = user_principal(21, "bob@acme.com", false);

    let a1 = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "summary.txt".into(),
            content_type: Some("text/plain".into()),
            group_id: None,
            bytes: b"first-summary".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();
    let a2 = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "summary.txt".into(),
            content_type: Some("text/plain".into()),
            group_id: None,
            bytes: b"second-summary".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();

    let group = h
        .asset_service
        .create_group(CreateGroupCommand {
            caller: owner.clone(),
            name: "Q4 Bundle".into(),
            description: Some("All Q4 docs".into()),
            asset_ids: vec![a1.id, a2.id],
            client_ip: None,
        })
        .await
        .unwrap();

    // Update group metadata preserves assets
    let updated_group = h
        .asset_service
        .update_group(UpdateGroupCommand {
            caller: owner.clone(),
            group_id: group.id,
            name: "Q4 Final Bundle".into(),
            description: Some("Updated".into()),
            asset_ids: vec![a1.id, a2.id],
            client_ip: None,
        })
        .await
        .unwrap();
    assert_eq!(updated_group.total_size_bytes, 27);

    let share = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::asset_group(group.id),
            title: None,
            access_policy: AccessPolicy::AllowedDomains {
                domains: vec![Domain::parse("acme.com").unwrap()],
            },
            passphrase: None,
            expiration_policy: ExpirationPolicy {
                max_downloads: Some(2),
                max_downloads_per_recipient: Some(1),
                ..Default::default()
            },
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await
        .unwrap();

    let zip_file = h
        .download_service
        .download_group_zip(DownloadGroupZipCommand {
            token: share.token.clone(),
            caller: Some(alice.clone()),
            passphrase: None,
            client_ip: None,
        })
        .await
        .unwrap();
    assert_eq!(zip_file.filename, "Q4 Final Bundle.zip");
    assert_eq!(zip_file.content_type, "application/zip");

    // Inspect ZIP archive contents
    let mut archive = ZipArchive::new(Cursor::new(&zip_file.bytes)).unwrap();
    assert_eq!(archive.len(), 2);
    let mut contents = HashMap::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let mut buf = String::new();
        entry.read_to_string(&mut buf).unwrap();
        contents.insert(entry.name().unwrap().into_owned(), buf);
    }
    assert_eq!(contents.get("summary.txt").map(String::as_str), Some("first-summary"));
    assert_eq!(
        contents.get("summary (2).txt").map(String::as_str),
        Some("second-summary")
    );

    // Alice hit per-recipient limit of 1
    let alice_second = h
        .download_service
        .download_group_zip(DownloadGroupZipCommand {
            token: share.token.clone(),
            caller: Some(alice.clone()),
            passphrase: None,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        alice_second,
        Err(ApplicationError::Domain(
            DomainError::RecipientDownloadLimitReached
        ))
    ));

    // Bob can still download (consumes 2nd and final slot)
    h.download_service
        .download_group_zip(DownloadGroupZipCommand {
            token: share.token.clone(),
            caller: Some(bob.clone()),
            passphrase: None,
            client_ip: None,
        })
        .await
        .unwrap();

    let final_share = h.share_service.get_share(&owner, share.id).await.unwrap();
    assert_eq!(final_share.total_downloads, 2);
    assert_eq!(
        final_share.lifecycle_state(h.clock.now()),
        ShareLifecycleState::Exhausted
    );
}

#[tokio::test]
async fn reaper_notifies_expired_shares_once_and_audit_proof_and_csv_verify() {
    let h = TestHarness::new(QuotaConfig::default());
    let admin = user_principal(1, "admin@acme.com", true);
    let owner = user_principal(2, "owner@acme.com", false);

    // Admin sets custom quota override; non-admin rejected
    assert!(matches!(
        h.quota_service
            .set_user_quota_override(&owner, owner.email.clone(), 5_000_000, None)
            .await,
        Err(ApplicationError::Forbidden(_))
    ));
    h.quota_service
        .set_user_quota_override(&admin, owner.email.clone(), 5_000_000, None)
        .await
        .unwrap();
    let quota_status = h.quota_service.get_my_quota(&owner).await.unwrap();
    assert_eq!(quota_status.limit_bytes, 5_000_000);
    assert!(quota_status.is_custom_override);

    let asset = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "time-limited.txt".into(),
            content_type: None,
            group_id: None,
            bytes: b"expiring payload".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();

    let expires_at = h.clock.now() + Duration::hours(1);
    let _share = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::single_asset(asset.id),
            title: Some("Expiring Share".into()),
            access_policy: AccessPolicy::PublicLink,
            passphrase: None,
            expiration_policy: ExpirationPolicy {
                expires_at: Some(expires_at),
                ..Default::default()
            },
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await
        .unwrap();

    // Before expiration, reaper notifies 0
    assert_eq!(h.share_service.reap_expired_shares().await.unwrap(), 0);

    // Advance past expires_at -> reaper notifies 1, second run notifies 0 (idempotent!)
    h.clock.advance(Duration::hours(2));
    assert_eq!(h.share_service.reap_expired_shares().await.unwrap(), 1);
    assert_eq!(h.share_service.reap_expired_shares().await.unwrap(), 0);
    assert_eq!(
        h.email
            .messages()
            .iter()
            .filter(|m| m.category == EmailCategory::ShareExpiredAlert)
            .count(),
        1
    );

    // Verify audit chain integrity — returned report includes the newly appended AuditVerified entry!
    let report = h.audit_service.verify_audit_log(&admin, None).await.unwrap();
    assert!(report.valid);
    assert!(report.entries_verified >= 5);
    let admin_page_after_verify = h
        .audit_service
        .list_audit_entries(&admin, AuditQueryFilter::default())
        .await
        .unwrap();
    assert_eq!(report.entries_verified, admin_page_after_verify.total);
    assert_eq!(report.last_sequence, Some(admin_page_after_verify.total));

    // Export JSON proof bundle and verify its bundle signature offline
    let bundle = h
        .audit_service
        .export_audit_json(&admin, AuditQueryFilter::default(), None)
        .await
        .unwrap();
    assert!(bundle.chain_verified);
    assert!(verify_signed_proof_bundle(h.crypto.as_ref(), &bundle).unwrap());

    // Owner scoped listing hides admin-only QuotaOverrideUpdated entries unless targeting them
    let owner_page = h
        .audit_service
        .list_audit_entries(&owner, AuditQueryFilter::default())
        .await
        .unwrap();
    assert!(owner_page
        .entries
        .iter()
        .all(|e| e.event_type != AuditEventType::QuotaOverrideUpdated));
    assert!(owner_page
        .entries
        .iter()
        .any(|e| e.event_type == AuditEventType::ShareExpired));

    // Export CSV has RFC 4180 header and rows
    let csv = h
        .audit_service
        .export_audit_csv(&admin, AuditQueryFilter::default(), None)
        .await
        .unwrap();
    assert!(csv.starts_with("sequence,id,timestamp,event_type,outcome,"));
    assert!(csv.contains("asset_uploaded"));
    assert!(csv.contains("share_expired"));

    // Clean up admin override
    h.quota_service
        .remove_user_quota_override(&admin, owner.email.clone(), None)
        .await
        .unwrap();
    assert!(h.quota_service.list_quota_overrides(&admin).await.unwrap().is_empty());

    // Tampering with an audit entry MUST be detected by verify_audit_log
    {
        let mut entries = h.audit_log.entries.lock().unwrap();
        entries[0].metadata.insert("tampered".into(), "true".into());
    }
    let tampered_report = h.audit_service.verify_audit_log(&admin, None).await.unwrap();
    assert!(!tampered_report.valid);
    assert!(!tampered_report.errors.is_empty());

    // Purge expired auth artifacts removes stale sessions/states cleanly
    let (purged_sessions, purged_states) =
        h.auth_service.purge_expired_auth_artifacts().await.unwrap();
    assert_eq!(purged_sessions, 0);
    assert_eq!(purged_states, 0);
    assert!(h.metadata.list_all_shares().await.unwrap().len() == 1);
}

#[tokio::test]
async fn security_regressions_csv_injection_group_reassignment_and_proof_bundle_tamper() {
    let h = TestHarness::new(QuotaConfig::default());
    let owner = user_principal(77, "owner@acme.com", true);
    let intruder = user_principal(88, "intruder@evil.org", false);

    // 1. 0-byte upload rejected
    let zero_err = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "empty.txt".into(),
            content_type: None,
            group_id: None,
            bytes: vec![],
            client_ip: None,
        })
        .await;
    assert!(matches!(
        zero_err,
        Err(ApplicationError::Domain(DomainError::Validation(_)))
    ));

    // 2. Multi-group asset reassignment detaches asset cleanly from old group
    let a1 = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "moved.txt".into(),
            content_type: None,
            group_id: None,
            bytes: b"1234567890".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();
    let g1 = h
        .asset_service
        .create_group(CreateGroupCommand {
            caller: owner.clone(),
            name: "Group 1".into(),
            description: None,
            asset_ids: vec![a1.id],
            client_ip: None,
        })
        .await
        .unwrap();
    assert_eq!(g1.total_size_bytes, 10);

    let g2 = h
        .asset_service
        .create_group(CreateGroupCommand {
            caller: owner.clone(),
            name: "Group 2".into(),
            description: None,
            asset_ids: vec![a1.id],
            client_ip: None,
        })
        .await
        .unwrap();
    assert_eq!(g2.total_size_bytes, 10);
    let g1_after = h.asset_service.get_group(&owner, g1.id).await.unwrap();
    assert!(g1_after.group.asset_ids.is_empty());
    assert_eq!(g1_after.group.total_size_bytes, 0);

    // 3. inspect_share logs UnauthorizedAccessAttempt for disallowed authenticated caller
    let share = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::single_asset(a1.id),
            title: Some("Restricted".into()),
            access_policy: AccessPolicy::SpecificEmails {
                emails: vec![Email::parse("allowed@acme.com").unwrap()],
            },
            passphrase: Some("secret-1".into()),
            expiration_policy: ExpirationPolicy::default(),
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await
        .unwrap();

    let denied_inspect = h
        .download_service
        .inspect_share(InspectShareCommand {
            token: share.token.clone(),
            caller: Some(intruder.clone()),
            passphrase: Some("wrong-pw".into()),
            client_ip: Some("198.51.100.1".into()),
        })
        .await
        .unwrap();
    assert!(!denied_inspect.access_granted);
    assert!(!denied_inspect.passphrase_verified);
    let audit_page = h
        .audit_service
        .list_audit_entries(&owner, AuditQueryFilter::default())
        .await
        .unwrap();
    assert!(
        audit_page
            .entries
            .iter()
            .any(|e| e.event_type == AuditEventType::UnauthorizedAccessAttempt)
    );
    assert!(
        audit_page
            .entries
            .iter()
            .any(|e| e.event_type == AuditEventType::PassphraseFailed)
    );

    // 4. CSV formula injection neutralization
    for payload in ["=CMD|' /C calc'!A0", "+1234", "-admin@x.com", "@SUM(A1:A2)", "\tTAB"] {
        let mut entry = audit_page.entries[0].clone();
        entry.target_id = Some(payload.into());
        let csv = format_audit_csv(&[entry]);
        assert!(
            csv.contains(&format!("\"'{payload}\"")),
            "expected neutralized formula for {payload:?} in CSV: {csv}"
        );
    }

    // 5. verify_signed_proof_bundle catches tampered inner entry even if bundle signature were somehow re-signed
    let valid_bundle = h
        .audit_service
        .export_audit_json(&owner, AuditQueryFilter::default(), None)
        .await
        .unwrap();
    assert!(verify_signed_proof_bundle(h.crypto.as_ref(), &valid_bundle).unwrap());

    let mut tampered_entries = valid_bundle.entries.clone();
    tampered_entries[0].metadata.insert("evil".into(), "1".into());
    let re_signed_tampered = build_signed_proof_bundle(
        h.crypto.as_ref(),
        h.clock.now(),
        true,
        tampered_entries,
    )
    .unwrap();
    assert!(
        !verify_signed_proof_bundle(h.crypto.as_ref(), &re_signed_tampered).unwrap(),
        "inner entry tampering MUST be rejected by verify_signed_proof_bundle"
    );
}
