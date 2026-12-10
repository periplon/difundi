use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, TimeZone, Utc};
use distribuk_domain::{
    AbuseReport, AbuseReportCategory, AbuseReportId, AccessPolicy, Asset, AssetGroup, AssetId,
    AuditEntry, AuditEntryDraft, AuditEntryId, AuditEventType, AuditPage, AuditQueryFilter,
    AuditVerificationError, AuditVerificationReport, AuthenticatedPrincipal,
    ComplianceJurisdiction, ConsentId, ConsentRecord, DataControllerInfo, Domain, DomainError,
    Email, EmailCategory, EmailMessage, ExpirationPolicy, GroupId, LegalDocumentKind, Locale,
    OAuthPendingState, QuotaConfig, QuotaOverride, Session, SessionId, Sha256Hex, Share, ShareId,
    ShareLifecycleState, ShareTarget, ShareToken, SignedAuditProofBundle, User, UserId,
};
use uuid::Uuid;
use zip::ZipArchive;

use crate::audit_helpers::{
    PQ_SIGNATURE_ALGORITHM, build_signed_proof_bundle, compute_audit_entry_hash, format_audit_csv,
    verify_personal_data_export, verify_signed_proof_bundle,
};
use crate::email_templates::{
    build_abuse_report_receipt_email, build_account_erased_email, build_download_receipt_email,
    build_personal_data_exported_email, build_share_expired_email, build_share_invite_email,
    build_unauthorized_access_email,
};
use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlobStoragePort, ClockPort, CryptoPort, EmailPort, IdGeneratorPort, LockGuard,
    MetadataStorePort, OAuthProviderPort, OAuthUserInfo, PqSignature, ShareUpdater,
};
use crate::services::{
    AssetService, AuditService, AuthService, AuthServiceConfig, ComplianceService,
    ComplianceServiceConfig, DownloadService, ShareService, UserQuotaService,
};
use crate::use_cases::{
    AssetUseCases, AuditUseCases, AuthUseCases, ComplianceUseCases, CreateGroupCommand,
    CreateShareCommand, DownloadAssetCommand, DownloadGroupZipCommand, DownloadUseCases,
    ExecuteErasureCommand, InspectShareCommand, RecordConsentCommand, RectifyProfileCommand,
    ShareUseCases, SubmitAbuseReportCommand, UpdateGroupCommand, UploadAssetCommand,
    UserQuotaUseCases, VerifyPassphraseCommand,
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

/// Deterministic test crypto fake (real FIPS 203/204 + X25519 + AES-GCM + Argon2id lives in `distribuk-crypto`).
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

    fn generate_otp_code(&self) -> AppResult<String> {
        Ok("482917".into())
    }

    fn hash_otp(&self, challenge_id: distribuk_domain::OtpChallengeId, code: &str) -> Sha256Hex {
        self.sha256_hex(format!("fake-otp:{challenge_id}:{code}").as_bytes())
    }

    fn verify_otp(
        &self,
        challenge_id: distribuk_domain::OtpChallengeId,
        code: &str,
        expected_hmac: &Sha256Hex,
    ) -> bool {
        self.hash_otp(challenge_id, code) == *expected_hmac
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
    consents: Mutex<HashMap<ConsentId, ConsentRecord>>,
    abuse_reports: Mutex<HashMap<AbuseReportId, AbuseReport>>,
    otp_challenges: Mutex<HashMap<(ShareId, Email), distribuk_domain::OtpChallenge>>,
    otp_grants: Mutex<HashMap<distribuk_domain::OtpGrantToken, distribuk_domain::OtpShareGrant>>,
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

    async fn delete_user(&self, id: UserId) -> AppResult<()> {
        self.users.lock().unwrap().remove(&id);
        Ok(())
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

    async fn delete_sessions_for_user(&self, user_id: UserId) -> AppResult<u64> {
        let mut guard = self.sessions.lock().unwrap();
        let before = guard.len();
        guard.retain(|_, s| s.user_id != user_id);
        Ok((before - guard.len()) as u64)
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

    async fn save_consent(&self, record: &ConsentRecord) -> AppResult<()> {
        self.consents
            .lock()
            .unwrap()
            .insert(record.id, record.clone());
        Ok(())
    }

    async fn get_consent(&self, id: ConsentId) -> AppResult<Option<ConsentRecord>> {
        Ok(self.consents.lock().unwrap().get(&id).cloned())
    }

    async fn list_consents_by_user(&self, user_id: UserId) -> AppResult<Vec<ConsentRecord>> {
        Ok(self
            .consents
            .lock()
            .unwrap()
            .values()
            .filter(|c| c.subject_user_id == Some(user_id))
            .cloned()
            .collect())
    }

    async fn anonymize_consents_for_user(&self, user_id: UserId) -> AppResult<u64> {
        let mut guard = self.consents.lock().unwrap();
        let mut count = 0u64;
        for rec in guard.values_mut() {
            if rec.subject_user_id == Some(user_id) {
                rec.subject_user_id = None;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn save_abuse_report(&self, report: &AbuseReport) -> AppResult<()> {
        self.abuse_reports
            .lock()
            .unwrap()
            .insert(report.id, report.clone());
        Ok(())
    }

    async fn get_abuse_report(&self, id: AbuseReportId) -> AppResult<Option<AbuseReport>> {
        Ok(self.abuse_reports.lock().unwrap().get(&id).cloned())
    }

    async fn list_abuse_reports(&self) -> AppResult<Vec<AbuseReport>> {
        Ok(self.abuse_reports.lock().unwrap().values().cloned().collect())
    }

    async fn mutate_otp_challenge(
        &self,
        share_id: ShareId,
        email: &Email,
        mutator: crate::OtpChallengeMutator,
    ) -> AppResult<()> {
        let mut guard = self.otp_challenges.lock().unwrap();
        let key = (share_id, email.clone());
        let existing = guard.get(&key).cloned();
        match mutator(existing)? {
            crate::OtpChallengeWrite::KeepUnchanged => Ok(()),
            crate::OtpChallengeWrite::Write(updated) => {
                guard.insert(key, updated);
                Ok(())
            }
            crate::OtpChallengeWrite::Delete => {
                guard.remove(&key);
                Ok(())
            }
        }
    }

    async fn put_otp_grant(&self, grant: &distribuk_domain::OtpShareGrant) -> AppResult<()> {
        self.otp_grants
            .lock()
            .unwrap()
            .insert(grant.token.clone(), grant.clone());
        Ok(())
    }

    async fn get_otp_grant(
        &self,
        token: &distribuk_domain::OtpGrantToken,
    ) -> AppResult<Option<distribuk_domain::OtpShareGrant>> {
        Ok(self.otp_grants.lock().unwrap().get(token).cloned())
    }

    async fn delete_otp_grant(&self, token: &distribuk_domain::OtpGrantToken) -> AppResult<()> {
        self.otp_grants.lock().unwrap().remove(token);
        Ok(())
    }

    async fn delete_otp_artifacts_for_share(&self, share_id: ShareId) -> AppResult<(u64, u64)> {
        let mut cg = self.otp_challenges.lock().unwrap();
        let cb = cg.len();
        cg.retain(|(sid, _), _| *sid != share_id);
        let mut gg = self.otp_grants.lock().unwrap();
        let gb = gg.len();
        gg.retain(|_, g| g.share_id != share_id);
        Ok(((cb - cg.len()) as u64, (gb - gg.len()) as u64))
    }

    async fn purge_expired_otp_challenges(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let mut cg = self.otp_challenges.lock().unwrap();
        let before = cg.len();
        cg.retain(|_, c| !c.can_be_purged(now));
        Ok((before - cg.len()) as u64)
    }

    async fn purge_expired_otp_grants(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let mut gg = self.otp_grants.lock().unwrap();
        let before = gg.len();
        gg.retain(|_, g| !g.is_expired(now));
        Ok((before - gg.len()) as u64)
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
        let payload = distribuk_domain::CanonicalAuditPayload {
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
            archived_total: 0,
            includes_archived: filter.include_archived,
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

        Ok(AuditVerificationReport::unarchived(
            errors.is_empty(),
            entries.len() as u64,
            self.crypto.signing_key_id(),
            self.crypto.signing_public_key_b64(),
            entries.first().map(|e| e.sequence),
            entries.last().map(|e| e.sequence),
            errors,
        ))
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
    compliance_service: ComplianceService,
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
            "https://distribuk.example.com".into(),
        );
        let download_service = DownloadService::new(
            metadata.clone(),
            blobs.clone(),
            crypto.clone(),
            audit_log.clone(),
            email.clone(),
            clock.clone(),
            ids.clone(),
        );
        let audit_service = AuditService::new(audit_log.clone(), metadata.clone(), crypto.clone());
        let quota_service = UserQuotaService::new(
            metadata.clone(),
            audit_log.clone(),
            crypto.clone(),
            quota_config,
        );
        let compliance_service = ComplianceService::new(
            metadata.clone(),
            blobs.clone(),
            crypto.clone(),
            audit_log.clone(),
            email.clone(),
            clock.clone(),
            ids.clone(),
            ComplianceServiceConfig {
                default_jurisdiction: ComplianceJurisdiction::GlobalStrict,
                default_locale: Locale::En,
                policy_version: 1,
                terms_version: 2,
                cookie_policy_version: 1,
                effective_date: "2026-12-10".into(),
                controller: DataControllerInfo {
                    name: "Distribuk Test Operator".into(),
                    address: "Berlin, Germany".into(),
                    registration_id: "HRB 1".into(),
                    dpo_name: "DPO".into(),
                    dpo_email: "dpo@distribuk.test".into(),
                    supervisory_authority: "BfDI".into(),
                    data_residency_region: "eu-central-1".into(),
                    retention_max_days: 365,
                },
                session_ttl_secs: 3600,
                quota_config,
                blob_backend_name: "in_memory_test".into(),
                email_provider_name: "in_memory_test".into(),
            },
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
            compliance_service,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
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
            otp_grant_token: None,
            passphrase: Some("secret-1".into()),
            client_ip: Some("198.51.100.1".into()),
        })
        .await
        .unwrap();
    assert!(!denied_inspect.access_granted);
    // Security: unauthorized callers must never be able to verify or probe the passphrase.
    assert!(!denied_inspect.passphrase_verified);

    // Authorized caller supplying a wrong passphrase records PassphraseFailed.
    let allowed_wrong_pw = h
        .download_service
        .inspect_share(InspectShareCommand {
            token: share.token.clone(),
            caller: Some(owner.clone()),
            otp_grant_token: None,
            passphrase: Some("wrong-pw".into()),
            client_ip: Some("198.51.100.2".into()),
        })
        .await
        .unwrap();
    assert!(allowed_wrong_pw.access_granted);
    assert!(!allowed_wrong_pw.passphrase_verified);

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

#[test]
fn all_seven_email_templates_render_across_all_six_locales_with_rtl_and_html_escaping() {
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let recip = Email::parse("user@example.com").unwrap();
    let owner = Email::parse("owner@example.com").unwrap();
    let xss = "<script>alert(1)</script>";
    let mut invite_subjects = HashSet::new();

    for locale in Locale::ALL {
        let dir_attr = if locale == Locale::Ar {
            "dir=\"rtl\""
        } else {
            "dir=\"ltr\""
        };
        let lang_attr = format!("lang=\"{}\"", locale.as_str());

        let msgs = [
            build_share_invite_email(
                locale,
                recip.clone(),
                xss,
                &owner,
                xss,
                "https://distribuk.test/s/tok",
                &ExpirationPolicy::default(),
                true,
            ),
            build_download_receipt_email(locale, owner.clone(), xss, "anon", now, 1, Some(3)),
            build_share_expired_email(locale, owner.clone(), xss, "exhausted", now),
            build_unauthorized_access_email(locale, owner.clone(), xss, "bad_pw", "actor", now),
            build_personal_data_exported_email(locale, recip.clone(), xss, now, "iphash", "sha"),
            build_account_erased_email(locale, recip.clone(), xss, now, 2, 1, 1),
            build_abuse_report_receipt_email(
                locale,
                recip.clone(),
                AbuseReportId::from_uuid(Uuid::from_u128(99)),
                AbuseReportCategory::IllegalContent,
                now,
            ),
        ];

        invite_subjects.insert(msgs[0].subject.clone());

        for msg in msgs {
            assert!(!msg.subject.is_empty());
            assert!(!msg.text_body.is_empty());
            assert!(msg.html_body.contains(&lang_attr));
            assert!(msg.html_body.contains(dir_attr));
            assert!(
                !msg.html_body.contains("<script>"),
                "HTML email must escape script tags for {locale:?}"
            );
        }
    }
    assert_eq!(invite_subjects.len(), 6, "all 6 locales must have distinct subjects");
}

#[tokio::test]
async fn compliance_gpc_dsar_export_rectification_erasure_and_retention_ceiling() {
    let h = TestHarness::new(QuotaConfig::default());

    // 1. Login to create persisted user + session
    let login_url = h.auth_service.start_google_login(None).await.unwrap();
    let state = login_url.split("state=").nth(1).unwrap().split('&').next().unwrap();
    let cb = h
        .auth_service
        .complete_google_callback("code-1", state, None, Some("10.0.0.5"))
        .await
        .unwrap();
    let caller = cb.user.as_principal();

    // 2. GPC dominance on record_consent forces non-essential categories to false
    let receipt = h
        .compliance_service
        .record_consent(
            Some(&caller),
            RecordConsentCommand {
                preferences: true,
                diagnostics: true,
                jurisdiction: ComplianceJurisdiction::UsCa,
                gpc_signal: false,
                client_ip: Some("10.0.0.5".into()),
            },
            true, // Sec-GPC: 1 detected!
        )
        .await
        .unwrap();
    assert!(receipt.preferences.necessary);
    assert!(!receipt.preferences.preferences);
    assert!(!receipt.preferences.diagnostics);
    assert!(receipt.gpc_honored);

    // 3. Rectify profile (marketing_opt_in: true rejected; valid rectification sets locale & terms)
    let bad_mkt = h
        .compliance_service
        .rectify_profile(
            &caller,
            RectifyProfileCommand {
                marketing_opt_in: Some(true),
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(bad_mkt, Err(ApplicationError::Domain(DomainError::Validation(_)))));

    let rectified = h
        .compliance_service
        .rectify_profile(
            &caller,
            RectifyProfileCommand {
                display_name: Some("Alice Localized".into()),
                preferred_locale: Some(Locale::Ar),
                marketing_opt_in: Some(false),
                terms_accepted_version: Some(2),
                jurisdiction: ComplianceJurisdiction::EuEea,
                client_ip: Some("10.0.0.5".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(rectified.display_name, "Alice Localized");
    assert_eq!(rectified.preferred_locale, Some(Locale::Ar));
    assert_eq!(rectified.terms_accepted_version, Some(2));

    // 4. Upload asset + create group + share, then test retention ceiling enforcement
    let asset = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: caller.clone(),
            raw_filename: "personal.pdf".into(),
            content_type: Some("application/pdf".into()),
            group_id: None,
            bytes: b"personal-doc-content".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();

    let strict_share_svc = ShareService::new(
        h.metadata.clone(),
        h.crypto.clone(),
        h.audit_log.clone(),
        h.email.clone(),
        h.clock.clone(),
        Arc::new(FakeIdGenerator::new()),
        "https://distribuk.example.com".into(),
    )
    .with_retention_policy(30, false);

    // Over-ceiling expiry rejected with RetentionLimitExceeded
    let over_ret = strict_share_svc
        .create_share(CreateShareCommand {
            caller: caller.clone(),
            target: ShareTarget::single_asset(asset.id),
            title: Some("Too Long".into()),
            access_policy: AccessPolicy::PublicLink,
            passphrase: None,
            expiration_policy: ExpirationPolicy {
                expires_at: Some(h.clock.now() + Duration::days(31)),
                ..Default::default()
            },
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        over_ret,
        Err(ApplicationError::Domain(DomainError::RetentionLimitExceeded { max_retention_days: 30 }))
    ));

    // Open-ended share automatically capped to 30 days
    let capped_share = strict_share_svc
        .create_share(CreateShareCommand {
            caller: caller.clone(),
            target: ShareTarget::single_asset(asset.id),
            title: Some("Capped Share".into()),
            access_policy: AccessPolicy::PublicLink,
            passphrase: Some("pw123".into()),
            expiration_policy: ExpirationPolicy::default(),
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await
        .unwrap();
    assert_eq!(
        capped_share.expiration_policy.expires_at,
        Some(h.clock.now() + Duration::days(30))
    );

    // 5. DSAR signed data export verifies cryptographically and excludes passphrase_hash
    let archive = h
        .compliance_service
        .export_personal_data(&caller, Locale::En, Some("10.0.0.5"))
        .await
        .unwrap();
    assert!(verify_personal_data_export(h.crypto.as_ref(), &archive).unwrap());
    assert_eq!(archive.profile.preferred_locale, Locale::Ar);
    assert_eq!(archive.assets.len(), 1);
    assert_eq!(archive.shares.len(), 1);
    assert!(archive.shares[0].has_passphrase);
    assert_eq!(archive.consents.len(), 1);

    // 6. EU DSA Abuse Report submission & localized receipt email
    let abuse = h
        .compliance_service
        .submit_abuse_report(
            None,
            SubmitAbuseReportCommand {
                target_url_or_token: "https://distribuk.example/s/abc".into(),
                category: AbuseReportCategory::Copyright,
                description: "Copyright infringement notice with full factual details.".into(),
                reporter_email: Some("reporter@legal.org".into()),
                client_ip: Some("203.0.113.1".into()),
            },
            Locale::De,
        )
        .await
        .unwrap();
    assert_eq!(abuse.status.as_str(), "received");
    assert!(
        h.email
            .messages()
            .iter()
            .any(|m| m.category == EmailCategory::AbuseReportReceipt && m.html_body.contains("lang=\"de\""))
    );

    // 7. Legal document retrieval works for all 6 kinds
    let privacy_doc = h
        .compliance_service
        .get_legal_document(LegalDocumentKind::Privacy, Locale::Ja, ComplianceJurisdiction::Jp)
        .await
        .unwrap();
    assert_eq!(privacy_doc.title, "プライバシー通知");
    assert!(!privacy_doc.sections.is_empty());

    // 8. GDPR Art. 17 Erasure deletes all user data, anonymizes consents, keeps ML-DSA-65 chain 100% VALID!
    let wrong_confirm = h
        .compliance_service
        .execute_erasure(
            &caller,
            ExecuteErasureCommand {
                confirm_email: "wrong@acme.com".into(),
                reason: None,
                client_ip: None,
            },
            Locale::Ar,
        )
        .await;
    assert!(wrong_confirm.is_err());

    let erasure = h
        .compliance_service
        .execute_erasure(
            &caller,
            ExecuteErasureCommand {
                confirm_email: "ADMIN@ACME.COM".into(),
                reason: Some("Closing account".into()),
                client_ip: Some("10.0.0.5".into()),
            },
            Locale::En,
        )
        .await
        .unwrap();
    assert!(erasure.erased);
    assert_eq!(erasure.erased_assets, 1);
    assert_eq!(erasure.erased_shares, 1);
    assert_eq!(erasure.erased_sessions, 1);
    assert!(erasure.confirmation_email_sent);

    // User, asset, blob, share, session are all GONE; consent record is anonymized (subject_user_id = None)
    assert!(h.metadata.get_user_by_id(caller.user_id).await.unwrap().is_none());
    assert!(h.metadata.list_assets_by_owner(caller.user_id).await.unwrap().is_empty());
    assert!(!h.blobs.exists_blob(&asset.blob_key).await.unwrap());
    assert!(h.metadata.list_shares_by_owner(caller.user_id).await.unwrap().is_empty());
    assert!(h.metadata.get_session(&cb.session.id).await.unwrap().is_none());
    assert!(h.metadata.list_consents_by_user(caller.user_id).await.unwrap().is_empty());
    let stored_consent = h.metadata.get_consent(receipt.consent_id).await.unwrap().unwrap();
    assert_eq!(stored_consent.subject_user_id, None);

    // ML-DSA-65 audit chain remains 100% VALID and PersonalDataErased entry carries actor_email = None!
    let verify_after = h.audit_log.verify_chain().await.unwrap();
    assert!(verify_after.valid);
    let erased_entry = h
        .audit_log
        .entries
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.event_type == AuditEventType::PersonalDataErased)
        .cloned()
        .unwrap();
    assert!(erased_entry.actor_email.is_none());
}

#[tokio::test]
async fn consent_subject_ownership_blocks_cross_user_read_and_withdrawal() {
    let h = TestHarness::new(QuotaConfig::default());
    let user_a = user_principal(101, "alice@acme.com", false);
    let user_b = user_principal(102, "bob@acme.com", false);

    // User A records consent with preferences=true, diagnostics=true
    let receipt_a = h
        .compliance_service
        .record_consent(
            Some(&user_a),
            RecordConsentCommand {
                preferences: true,
                diagnostics: true,
                jurisdiction: ComplianceJurisdiction::EuEea,
                gpc_signal: false,
                client_ip: Some("10.0.0.1".into()),
            },
            false,
        )
        .await
        .unwrap();
    assert!(receipt_a.preferences.preferences);
    assert!(receipt_a.preferences.diagnostics);

    // User B passing User A's consent_id cookie MUST NOT see User A's consent record
    let state_b = h
        .compliance_service
        .get_consent_state(
            Some(&user_b),
            Some(receipt_a.consent_id),
            ComplianceJurisdiction::EuEea,
            false,
        )
        .await
        .unwrap();
    assert!(!state_b.has_record);
    assert_eq!(state_b.consent_id, None);
    assert!(!state_b.preferences.preferences);
    assert!(!state_b.preferences.diagnostics);

    // Anonymous caller passing User A's consent_id cookie MUST NOT see User A's consent record
    let state_anon = h
        .compliance_service
        .get_consent_state(
            None,
            Some(receipt_a.consent_id),
            ComplianceJurisdiction::EuEea,
            false,
        )
        .await
        .unwrap();
    assert!(!state_anon.has_record);
    assert_eq!(state_anon.consent_id, None);

    // User B attempting withdraw_consent with User A's consent_id creates a separate record for User B
    // and MUST leave User A's consent record untouched and unwithdrawn!
    let withdraw_b = h
        .compliance_service
        .withdraw_consent(
            Some(&user_b),
            Some(receipt_a.consent_id),
            ComplianceJurisdiction::EuEea,
            false,
            Some("10.0.0.2"),
        )
        .await
        .unwrap();
    assert_ne!(withdraw_b.consent_id, receipt_a.consent_id);

    // Anonymous caller attempting withdraw_consent with User A's consent_id also leaves User A untouched!
    let withdraw_anon = h
        .compliance_service
        .withdraw_consent(
            None,
            Some(receipt_a.consent_id),
            ComplianceJurisdiction::EuEea,
            false,
            Some("10.0.0.3"),
        )
        .await
        .unwrap();
    assert_ne!(withdraw_anon.consent_id, receipt_a.consent_id);

    let stored_a = h
        .metadata
        .get_consent(receipt_a.consent_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored_a.withdrawn);
    assert!(stored_a.preferences);
    assert!(stored_a.diagnostics);
    assert_eq!(stored_a.subject_user_id, Some(user_a.user_id));

    // User A can still read their own intact consent
    let state_a = h
        .compliance_service
        .get_consent_state(
            Some(&user_a),
            Some(receipt_a.consent_id),
            ComplianceJurisdiction::EuEea,
            false,
        )
        .await
        .unwrap();
    assert!(state_a.has_record);
    assert_eq!(state_a.consent_id, Some(receipt_a.consent_id));
    assert!(!state_a.withdrawn);
    assert!(state_a.preferences.preferences);
}

#[tokio::test]
async fn all_six_legal_documents_localized_across_all_six_locales_and_cookie_catalog_accurate() {
    let h = TestHarness::new(QuotaConfig::default());

    // Verify cookie catalog accuracy
    let cfg = h
        .compliance_service
        .get_compliance_config(ComplianceJurisdiction::EuEea, Locale::En, false)
        .await
        .unwrap();
    let a11y_entry = cfg
        .cookie_catalog
        .iter()
        .find(|c| c.name == "distribuk_a11y_prefs")
        .expect("distribuk_a11y_prefs must be in cookie catalog");
    assert_eq!(a11y_entry.storage, "local_storage");
    assert_eq!(a11y_entry.category, "necessary");

    let juris_entry = cfg
        .cookie_catalog
        .iter()
        .find(|c| c.name == "distribuk_jurisdiction")
        .expect("distribuk_jurisdiction must be in cookie catalog");
    assert_eq!(juris_entry.storage, "cookie");
    assert_eq!(juris_entry.category, "necessary");
    assert_eq!(juris_entry.max_age_secs, Some(31_536_000));

    // Verify all 6 legal docs x 6 locales have fully localized, distinct headings & body paragraphs
    for doc in [
        LegalDocumentKind::Privacy,
        LegalDocumentKind::Terms,
        LegalDocumentKind::Cookies,
        LegalDocumentKind::Impressum,
        LegalDocumentKind::Accessibility,
        LegalDocumentKind::Subprocessors,
    ] {
        let mut distinct_headings = HashSet::new();
        let mut distinct_first_paragraphs = HashSet::new();
        for locale in Locale::ALL {
            let view = h
                .compliance_service
                .get_legal_document(doc, locale, ComplianceJurisdiction::EuEea)
                .await
                .unwrap();
            assert!(!view.title.is_empty());
            assert!(!view.sections.is_empty());
            assert_eq!(view.dir, locale.dir());
            for sec in &view.sections {
                assert!(!sec.heading.is_empty());
                assert!(!sec.paragraphs.is_empty());
                assert!(sec.paragraphs.iter().all(|p| !p.is_empty()));
            }
            distinct_headings.insert(view.sections[0].heading.clone());
            distinct_first_paragraphs.insert(view.sections[0].paragraphs[0].clone());
        }
        assert_eq!(
            distinct_headings.len(),
            6,
            "all 6 locales must have distinct localized section headings for {doc:?}"
        );
        assert_eq!(
            distinct_first_paragraphs.len(),
            6,
            "all 6 locales must have distinct localized body paragraphs for {doc:?}"
        );
    }

    // Spot-check German Impressum & Arabic Privacy Policy native prose
    let de_impressum = h
        .compliance_service
        .get_legal_document(
            LegalDocumentKind::Impressum,
            Locale::De,
            ComplianceJurisdiction::EuEea,
        )
        .await
        .unwrap();
    assert_eq!(de_impressum.title, "Impressum (DDG §5)");
    assert!(de_impressum.sections[0].heading.contains("Anbieterkennzeichnung"));
    assert!(de_impressum.sections[0].paragraphs[0].starts_with("Diensteanbieter:"));

    let ar_privacy = h
        .compliance_service
        .get_legal_document(
            LegalDocumentKind::Privacy,
            Locale::Ar,
            ComplianceJurisdiction::GlobalStrict,
        )
        .await
        .unwrap();
    assert_eq!(ar_privacy.title, "إشعار الخصوصية");
    assert!(ar_privacy.sections[0].heading.contains("مراقب البيانات"));
    assert!(ar_privacy.sections[0].paragraphs[0].contains("مراقب البيانات:"));

    // Verify Google OAuth2 Limited Use & revocation sections exist across all 6 locales
    for locale in Locale::ALL {
        let priv_doc = h
            .compliance_service
            .get_legal_document(
                LegalDocumentKind::Privacy,
                locale,
                ComplianceJurisdiction::GlobalStrict,
            )
            .await
            .unwrap();
        assert!(
            priv_doc.sections.iter().any(|s| s.id == "google_oauth_data"),
            "missing google_oauth_data in {locale:?}"
        );
        assert!(
            priv_doc
                .sections
                .iter()
                .any(|s| s.id == "google_limited_use"
                    && s.paragraphs
                        .iter()
                        .any(|p| p.contains("api-services-user-data-policy"))),
            "missing Google API Services User Data Policy link in {locale:?}"
        );
        assert!(
            priv_doc
                .sections
                .iter()
                .any(|s| s.id == "revocation_and_deletion"
                    && s.paragraphs
                        .iter()
                        .any(|p| p.contains("myaccount.google.com/permissions"))),
            "missing Google revocation link in {locale:?}"
        );
    }
    let en_privacy = h
        .compliance_service
        .get_legal_document(
            LegalDocumentKind::Privacy,
            Locale::En,
            ComplianceJurisdiction::GlobalStrict,
        )
        .await
        .unwrap();
    assert_eq!(en_privacy.title, "Privacy Policy");
}

#[tokio::test]
async fn email_otp_share_full_security_invariants_and_2fa_orthogonality() {
    use crate::email_templates::build_share_otp_email;
    use crate::{RequestOtpCommand, VerifyOtpCommand};
    use distribuk_domain::{OTP_RESEND_COOLDOWN_SECS, OTP_TTL_SECS};

    let h = TestHarness::new(QuotaConfig::default());
    let owner = user_principal(10, "owner@acme.test", false);
    let asset = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "otp-secret.txt".into(),
            content_type: Some("text/plain".into()),
            group_id: None,
            bytes: b"TOP-SECRET-OTP-PAYLOAD".to_vec(),
            client_ip: None,
        })
        .await
        .unwrap();

    // 1. Restricted EmailOtp (allowed_emails + allowed_domains) + invite dispatch
    let partner = Email::parse("partner@external.org").unwrap();
    let domain_peer = Email::parse("colleague@trusted.org").unwrap();
    let outsider = Email::parse("eve@outsider.org").unwrap();

    let share_a = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::SingleAsset { asset_id: asset.id },
            title: Some("Partner OTP Pack".into()),
            access_policy: AccessPolicy::EmailOtp {
                allowed_emails: vec![partner.clone()],
                allowed_domains: vec![Domain::parse("trusted.org").unwrap()],
            },
            passphrase: None,
            expiration_policy: ExpirationPolicy {
                max_downloads: Some(5),
                max_downloads_per_recipient: Some(1),
                ..Default::default()
            },
            notify_owner_on_download: true,
            send_invite_emails: true,
            client_ip: None,
        })
        .await
        .unwrap();

    // Invite email sent to allowed_emails (without any OTP code)
    assert!(
        h.email
            .messages()
            .iter()
            .any(|m| m.category == EmailCategory::ShareInvite && m.to == partner)
    );

    // Anti-enumeration: outsider gets IDENTICAL Ok response, ZERO OTP email sent, UnauthorizedAccessAttempt audited
    let outsider_res = h
        .download_service
        .request_share_otp(RequestOtpCommand {
            token: share_a.token.clone(),
            email: outsider.clone(),
            locale: Locale::En,
            client_ip: Some("198.51.100.2".into()),
        })
        .await
        .unwrap();
    assert!(outsider_res.sent);
    assert_eq!(outsider_res.cooldown_secs, OTP_RESEND_COOLDOWN_SECS as u64);
    assert_eq!(outsider_res.expires_in_secs, OTP_TTL_SECS as u64);
    assert!(
        !h.email
            .messages()
            .iter()
            .any(|m| m.category == EmailCategory::ShareOtpCode && m.to == outsider)
    );
    // Synthetic cooldown also blocks rapid repeat by outsider (uniform anti-enumeration!)
    let outsider_repeat = h
        .download_service
        .request_share_otp(RequestOtpCommand {
            token: share_a.token.clone(),
            email: outsider.clone(),
            locale: Locale::En,
            client_ip: Some("198.51.100.2".into()),
        })
        .await;
    assert!(matches!(
        outsider_repeat,
        Err(ApplicationError::Domain(DomainError::OtpCooldownActive { .. }))
    ));

    // Permitted partner receives identical Ok response AND real OTP email
    let partner_res = h
        .download_service
        .request_share_otp(RequestOtpCommand {
            token: share_a.token.clone(),
            email: partner.clone(),
            locale: Locale::En,
            client_ip: Some("203.0.113.10".into()),
        })
        .await
        .unwrap();
    assert_eq!(partner_res, outsider_res);
    let otp_msg = h
        .email
        .messages()
        .into_iter()
        .find(|m| m.category == EmailCategory::ShareOtpCode && m.to == partner)
        .expect("OTP email dispatched to permitted partner");
    assert!(otp_msg.text_body.contains("482917"));

    // Cooldown enforced on immediate resend for partner
    let resend_early = h
        .download_service
        .request_share_otp(RequestOtpCommand {
            token: share_a.token.clone(),
            email: partner.clone(),
            locale: Locale::En,
            client_ip: Some("203.0.113.10".into()),
        })
        .await;
    assert!(matches!(
        resend_early,
        Err(ApplicationError::Domain(DomainError::OtpCooldownActive { .. }))
    ));

    // Wrong code fails with InvalidOtp; correct code succeeds and mints share-scoped grant
    let bad_otp = h
        .download_service
        .verify_share_otp(VerifyOtpCommand {
            token: share_a.token.clone(),
            email: partner.clone(),
            code: "000000".into(),
            caller: None,
            client_ip: Some("203.0.113.10".into()),
        })
        .await;
    assert!(matches!(
        bad_otp,
        Err(ApplicationError::Domain(DomainError::InvalidOtp))
    ));

    let verified = h
        .download_service
        .verify_share_otp(VerifyOtpCommand {
            token: share_a.token.clone(),
            email: partner.clone(),
            code: "482917".into(),
            caller: None,
            client_ip: Some("203.0.113.10".into()),
        })
        .await
        .unwrap();
    assert!(verified.share_info.otp_verified);
    assert!(verified.share_info.access_granted);
    assert_eq!(verified.share_info.assets.len(), 1);

    // Single-use replay of the same code is rejected
    let replay = h
        .download_service
        .verify_share_otp(VerifyOtpCommand {
            token: share_a.token.clone(),
            email: partner.clone(),
            code: "482917".into(),
            caller: None,
            client_ip: Some("203.0.113.10".into()),
        })
        .await;
    assert!(matches!(
        replay,
        Err(ApplicationError::Domain(DomainError::InvalidOtp))
    ));

    // Download succeeds once (attributed to partner@external.org), 2nd hits per-recipient limit 1
    let dl = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share_a.token.clone(),
            asset_id: asset.id,
            caller: None,
            otp_grant_token: Some(verified.grant.token.clone()),
            passphrase: None,
            client_ip: Some("203.0.113.10".into()),
        })
        .await
        .unwrap();
    assert_eq!(dl.bytes, b"TOP-SECRET-OTP-PAYLOAD");
    let dl_second = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share_a.token.clone(),
            asset_id: asset.id,
            caller: None,
            otp_grant_token: Some(verified.grant.token.clone()),
            passphrase: None,
            client_ip: Some("203.0.113.10".into()),
        })
        .await;
    assert!(matches!(
        dl_second,
        Err(ApplicationError::Domain(
            DomainError::RecipientDownloadLimitReached
        ))
    ));

    // 2. Open EmailOtp + Orthogonal Passphrase + 5-attempt lockout + cross-share grant isolation
    let share_b = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::SingleAsset { asset_id: asset.id },
            title: Some("Open 2FA Share".into()),
            access_policy: AccessPolicy::EmailOtp {
                allowed_emails: vec![],
                allowed_domains: vec![],
            },
            passphrase: Some("2FA-Secret!".into()),
            expiration_policy: ExpirationPolicy::default(),
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await
        .unwrap();

    // Grant from share_a CANNOT unlock share_b
    let cross_share = h
        .download_service
        .download_asset(DownloadAssetCommand {
            token: share_b.token.clone(),
            asset_id: asset.id,
            caller: None,
            otp_grant_token: Some(verified.grant.token.clone()),
            passphrase: Some("2FA-Secret!".into()),
            client_ip: None,
        })
        .await;
    assert!(matches!(
        cross_share,
        Err(ApplicationError::Domain(DomainError::OtpRequired))
    ));

    // Any email works on Open EmailOtp; 5 failed attempts permanently lock out even the real code
    h.download_service
        .request_share_otp(RequestOtpCommand {
            token: share_b.token.clone(),
            email: domain_peer.clone(),
            locale: Locale::Ar,
            client_ip: None,
        })
        .await
        .unwrap();
    for attempt in 1..=5 {
        let res = h
            .download_service
            .verify_share_otp(VerifyOtpCommand {
                token: share_b.token.clone(),
                email: domain_peer.clone(),
                code: "999999".into(),
                caller: None,
                client_ip: None,
            })
            .await;
        if attempt < 5 {
            assert!(matches!(
                res,
                Err(ApplicationError::Domain(DomainError::InvalidOtp))
            ));
        } else {
            assert!(matches!(
                res,
                Err(ApplicationError::Domain(DomainError::OtpLockedOut))
            ));
        }
    }
    // Even the real code is rejected after lockout
    let after_lock = h
        .download_service
        .verify_share_otp(VerifyOtpCommand {
            token: share_b.token.clone(),
            email: domain_peer.clone(),
            code: "482917".into(),
            caller: None,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        after_lock,
        Err(ApplicationError::Domain(DomainError::OtpLockedOut))
    ));

    // 3. Localized ShareOtpCode email renders cleanly across all 6 locales with BiDi isolation
    for locale in Locale::ALL {
        let msg = build_share_otp_email(locale, partner.clone(), "Board <Deck>", "123456", 10);
        assert_eq!(msg.category, EmailCategory::ShareOtpCode);
        assert!(msg.text_body.contains("123456"));
        assert!(msg.html_body.contains("123456"));
        assert!(msg.html_body.contains("Board &lt;Deck&gt;"));
        assert!(msg.html_body.contains("dir=\"ltr\""));
    }

    // 4. noop email provider rejects creating EmailOtp shares
    struct FakeNoopEmail;
    #[async_trait]
    impl EmailPort for FakeNoopEmail {
        async fn send(&self, _msg: EmailMessage) -> AppResult<()> {
            Ok(())
        }
        fn provider_name(&self) -> &'static str {
            "noop"
        }
    }
    let noop_shares = ShareService::new(
        h.metadata.clone(),
        h.crypto.clone(),
        h.audit_log.clone(),
        Arc::new(FakeNoopEmail),
        h.clock.clone(),
        h.audit_log.ids.clone(),
        "https://distribuk.example.com".into(),
    );
    let noop_err = noop_shares
        .create_share(CreateShareCommand {
            caller: owner,
            target: ShareTarget::SingleAsset { asset_id: asset.id },
            title: None,
            access_policy: AccessPolicy::EmailOtp {
                allowed_emails: vec![],
                allowed_domains: vec![],
            },
            passphrase: None,
            expiration_policy: ExpirationPolicy::default(),
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: None,
        })
        .await;
    assert!(matches!(
        noop_err,
        Err(ApplicationError::Domain(
            DomainError::EmailProviderRequiredForOtp
        ))
    ));
}

#[tokio::test]
async fn email_otp_anti_enumeration_oracle_quota_rollback_and_pre_otp_passphrase_guard() {
    use crate::{RequestOtpCommand, VerifyOtpCommand};

    let h = TestHarness::new(QuotaConfig::default());
    let owner = user_principal(11, "owner@acme.com", false);
    let asset = h
        .asset_service
        .upload_asset(UploadAssetCommand {
            caller: owner.clone(),
            raw_filename: "secret.txt".into(),
            content_type: Some("text/plain".into()),
            bytes: b"classified-2fa-payload".to_vec(),
            group_id: None,
            client_ip: Some("10.0.0.1".into()),
        })
        .await
        .unwrap();

    // Restricted EmailOtp + Passphrase 2FA share with tight hourly quota = 2
    let downloads = DownloadService::new(
        h.metadata.clone(),
        h.blobs.clone(),
        h.crypto.clone(),
        h.audit_log.clone(),
        h.email.clone(),
        h.clock.clone(),
        h.audit_log.ids.clone(),
    )
    .with_otp_share_hourly_limit(2);

    let share = h
        .share_service
        .create_share(CreateShareCommand {
            caller: owner.clone(),
            target: ShareTarget::SingleAsset { asset_id: asset.id },
            title: Some("Oracle & Quota Guard Share".into()),
            access_policy: AccessPolicy::EmailOtp {
                allowed_emails: vec![Email::parse("allowed@partner.com").unwrap()],
                allowed_domains: vec![],
            },
            passphrase: Some("CorrectSecondFactor99!".into()),
            expiration_policy: ExpirationPolicy::default(),
            notify_owner_on_download: false,
            send_invite_emails: false,
            client_ip: Some("10.0.0.1".into()),
        })
        .await
        .unwrap();

    // 1. Pre-OTP inspect_share MUST NOT verify/leak passphrase_verified before OTP passes!
    let pre_otp_info = downloads
        .inspect_share(InspectShareCommand {
            token: share.token.clone(),
            caller: None,
            otp_grant_token: None,
            passphrase: Some("CorrectSecondFactor99!".into()),
            client_ip: Some("10.0.0.2".into()),
        })
        .await
        .unwrap();
    assert!(!pre_otp_info.access_granted);
    assert!(!pre_otp_info.passphrase_verified);
    assert!(pre_otp_info.assets.is_empty());

    // 2. Cooldown-rejected retries MUST NOT burn the share's hourly quota (limit = 2).
    let unpermitted = Email::parse("outsider@evil.com").unwrap();
    downloads
        .request_share_otp(RequestOtpCommand {
            token: share.token.clone(),
            email: unpermitted.clone(),
            locale: Locale::En,
            client_ip: Some("10.0.0.3".into()),
        })
        .await
        .unwrap();
    // Hammer 5 rapid retries inside cooldown -> all return OtpCooldownActive and release slot!
    for _ in 0..5 {
        let err = downloads
            .request_share_otp(RequestOtpCommand {
                token: share.token.clone(),
                email: unpermitted.clone(),
                locale: Locale::En,
                client_ip: Some("10.0.0.3".into()),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ApplicationError::Domain(DomainError::OtpCooldownActive { .. })
        ));
    }
    // Legitimate recipient STILL succeeds because slot #2 was not burned by cooldown retries!
    let allowed = Email::parse("allowed@partner.com").unwrap();
    downloads
        .request_share_otp(RequestOtpCommand {
            token: share.token.clone(),
            email: allowed.clone(),
            locale: Locale::En,
            client_ip: Some("10.0.0.4".into()),
        })
        .await
        .unwrap();

    // 3. Anti-enumeration parity on verify_share_otp: BOTH allowed and unpermitted emails
    //    must return InvalidOtp on attempts 1..4 and OtpLockedOut on attempt 5!
    for attempt in 1..=5 {
        let err_allowed = downloads
            .verify_share_otp(VerifyOtpCommand {
                token: share.token.clone(),
                email: allowed.clone(),
                code: "000000".into(),
                caller: None,
                client_ip: Some("10.0.0.4".into()),
            })
            .await
            .unwrap_err();
        let err_unpermitted = downloads
            .verify_share_otp(VerifyOtpCommand {
                token: share.token.clone(),
                email: unpermitted.clone(),
                code: "000000".into(),
                caller: None,
                client_ip: Some("10.0.0.3".into()),
            })
            .await
            .unwrap_err();
        if attempt < 5 {
            assert!(matches!(
                err_allowed,
                ApplicationError::Domain(DomainError::InvalidOtp)
            ));
            assert!(matches!(
                err_unpermitted,
                ApplicationError::Domain(DomainError::InvalidOtp)
            ));
        } else {
            assert!(matches!(
                err_allowed,
                ApplicationError::Domain(DomainError::OtpLockedOut)
            ));
            assert!(matches!(
                err_unpermitted,
                ApplicationError::Domain(DomainError::OtpLockedOut)
            ));
        }
    }

    // 4. Post-TTL expiry parity: after 10 minutes, BOTH permitted and unpermitted return OtpExpired!
    h.clock.advance(Duration::seconds(601));
    let exp_allowed = downloads
        .verify_share_otp(VerifyOtpCommand {
            token: share.token.clone(),
            email: allowed.clone(),
            code: "123456".into(),
            caller: None,
            client_ip: Some("10.0.0.4".into()),
        })
        .await
        .unwrap_err();
    let exp_unpermitted = downloads
        .verify_share_otp(VerifyOtpCommand {
            token: share.token.clone(),
            email: unpermitted.clone(),
            code: "123456".into(),
            caller: None,
            client_ip: Some("10.0.0.3".into()),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        exp_allowed,
        ApplicationError::Domain(DomainError::OtpExpired)
    ));
    assert!(matches!(
        exp_unpermitted,
        ApplicationError::Domain(DomainError::OtpExpired)
    ));
}
