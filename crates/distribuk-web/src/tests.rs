use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeZone, Utc};
use distribuk_application::audit_helpers::{
    PQ_SIGNATURE_ALGORITHM, build_signed_proof_bundle, compute_audit_entry_hash, format_audit_csv,
};
use distribuk_application::{
    AppResult, ApplicationError, AssetService, AuditLogPort, AuditService, AuthService,
    AuthServiceConfig, BlobStoragePort, ClockPort, ComplianceService, ComplianceServiceConfig,
    CryptoPort, DownloadService, EmailCaptureReadPort, EmailPort, IdGeneratorPort,
    LockGuard, MetadataStorePort, OAuthProviderPort, OAuthUserInfo, PqSignature, ShareService,
    ShareUpdater, UserQuotaService,
};
use distribuk_domain::{
    AbuseReport, AbuseReportId, Asset, AssetGroup, AssetId, AuditEntry, AuditEntryDraft,
    AuditEntryId, AuditPage, AuditQueryFilter, AuditVerificationReport, CapturedEmailRecord,
    ComplianceJurisdiction, ConsentId, ConsentRecord, DataControllerInfo, Email, EmailMessage,
    GroupId, Locale, OAuthPendingState, QuotaConfig, QuotaOverride, Session, SessionId, Sha256Hex,
    Share, ShareId, ShareToken, SignedAuditProofBundle, User, UserId,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{AppState, RateLimitConfig, WebConfig, build_router};

// ============================================================================
// Lightweight In-Memory Port Fakes (strictly zero infra adapter deps)
// ============================================================================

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
        let n = self.0.fetch_add(1, Ordering::SeqCst);
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

struct MockCrypto;
impl CryptoPort for MockCrypto {
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        let mut out = Vec::new();
        out.extend_from_slice(&(aad.len() as u32).to_be_bytes());
        out.extend_from_slice(aad);
        out.extend(plaintext.iter().map(|b| b ^ 0x33));
        Ok(out)
    }
    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        let aad_len = u32::from_be_bytes(envelope_bytes[..4].try_into().unwrap()) as usize;
        if &envelope_bytes[4..4 + aad_len] != aad {
            return Err(ApplicationError::Crypto("aad mismatch".into()));
        }
        Ok(envelope_bytes[4 + aad_len..].iter().map(|b| b ^ 0x33).collect())
    }
    fn sign_pq(&self, message: &[u8]) -> AppResult<PqSignature> {
        let sig = self.sha256_bytes(message).to_vec();
        Ok(PqSignature {
            algorithm: PQ_SIGNATURE_ALGORITHM.into(),
            signature_b64: STANDARD.encode(&sig),
            signature_bytes: sig,
            signer_key_id: self.signing_key_id(),
        })
    }
    fn verify_pq(&self, m: &[u8], s: &PqSignature, _pk: &[u8]) -> AppResult<bool> {
        Ok(s.signature_bytes.as_slice() == self.sha256_bytes(m).as_slice())
    }
    fn signing_public_key_bytes(&self) -> Vec<u8> {
        b"web-test-pubkey".to_vec()
    }
    fn signing_public_key_b64(&self) -> String {
        STANDARD.encode(self.signing_public_key_bytes())
    }
    fn signing_key_id(&self) -> String {
        "deadbeef01234567deadbeef01234567".into()
    }
    fn hash_passphrase(&self, p: &str) -> AppResult<String> {
        Ok(format!("mock:{p}"))
    }
    fn verify_passphrase(&self, p: &str, h: &str) -> AppResult<bool> {
        Ok(h == format!("mock:{p}"))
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
        Ok(vec![1; len])
    }
    fn generate_otp_code(&self) -> AppResult<String> {
        Ok("314159".into())
    }
    fn hash_otp(&self, id: distribuk_domain::OtpChallengeId, code: &str) -> Sha256Hex {
        self.sha256_hex(format!("web-otp:{id}:{code}").as_bytes())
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

struct DummyLock;
impl LockGuard for DummyLock {}

#[derive(Default)]
struct MemBlobs(Mutex<HashMap<String, Vec<u8>>>);
#[async_trait]
impl BlobStoragePort for MemBlobs {
    async fn put_blob(&self, k: &str, b: Vec<u8>) -> AppResult<()> {
        self.0.lock().unwrap().insert(k.to_owned(), b);
        Ok(())
    }
    async fn get_blob(&self, k: &str) -> AppResult<Vec<u8>> {
        self.0
            .lock()
            .unwrap()
            .get(k)
            .cloned()
            .ok_or_else(|| ApplicationError::NotFound(k.to_owned()))
    }
    async fn delete_blob(&self, k: &str) -> AppResult<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
    async fn exists_blob(&self, k: &str) -> AppResult<bool> {
        Ok(self.0.lock().unwrap().contains_key(k))
    }
    fn backend_name(&self) -> &'static str {
        "local_fs"
    }
}

#[derive(Default)]
struct MemMeta {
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
impl MetadataStorePort for MemMeta {
    async fn upsert_user(&self, u: &User) -> AppResult<()> {
        self.users.lock().unwrap().insert(u.id, u.clone());
        Ok(())
    }
    async fn get_user_by_id(&self, id: UserId) -> AppResult<Option<User>> {
        Ok(self.users.lock().unwrap().get(&id).cloned())
    }
    async fn get_user_by_google_sub(&self, sub: &str) -> AppResult<Option<User>> {
        Ok(self.users.lock().unwrap().values().find(|u| u.google_sub == sub).cloned())
    }
    async fn get_user_by_email(&self, email: &Email) -> AppResult<Option<User>> {
        Ok(self.users.lock().unwrap().values().find(|u| &u.email == email).cloned())
    }
    async fn delete_user(&self, id: UserId) -> AppResult<()> {
        self.users.lock().unwrap().remove(&id);
        Ok(())
    }
    async fn put_asset(&self, a: &Asset) -> AppResult<()> {
        self.assets.lock().unwrap().insert(a.id, a.clone());
        Ok(())
    }
    async fn get_asset(&self, id: AssetId) -> AppResult<Option<Asset>> {
        Ok(self.assets.lock().unwrap().get(&id).cloned())
    }
    async fn list_assets_by_owner(&self, oid: UserId) -> AppResult<Vec<Asset>> {
        Ok(self.assets.lock().unwrap().values().filter(|a| a.owner_id == oid).cloned().collect())
    }
    async fn delete_asset(&self, id: AssetId) -> AppResult<()> {
        self.assets.lock().unwrap().remove(&id);
        Ok(())
    }
    async fn put_group(&self, g: &AssetGroup) -> AppResult<()> {
        self.groups.lock().unwrap().insert(g.id, g.clone());
        Ok(())
    }
    async fn get_group(&self, id: GroupId) -> AppResult<Option<AssetGroup>> {
        Ok(self.groups.lock().unwrap().get(&id).cloned())
    }
    async fn list_groups_by_owner(&self, oid: UserId) -> AppResult<Vec<AssetGroup>> {
        Ok(self.groups.lock().unwrap().values().filter(|g| g.owner_id == oid).cloned().collect())
    }
    async fn delete_group(&self, id: GroupId) -> AppResult<()> {
        self.groups.lock().unwrap().remove(&id);
        Ok(())
    }
    async fn put_share(&self, s: &Share) -> AppResult<()> {
        self.shares.lock().unwrap().insert(s.id, s.clone());
        Ok(())
    }
    async fn get_share_by_id(&self, id: ShareId) -> AppResult<Option<Share>> {
        Ok(self.shares.lock().unwrap().get(&id).cloned())
    }
    async fn get_share_by_token(&self, t: &ShareToken) -> AppResult<Option<Share>> {
        Ok(self.shares.lock().unwrap().values().find(|s| &s.token == t).cloned())
    }
    async fn list_shares_by_owner(&self, oid: UserId) -> AppResult<Vec<Share>> {
        Ok(self.shares.lock().unwrap().values().filter(|s| s.owner_id == oid).cloned().collect())
    }
    async fn list_all_shares(&self) -> AppResult<Vec<Share>> {
        Ok(self.shares.lock().unwrap().values().cloned().collect())
    }
    async fn delete_share(&self, id: ShareId) -> AppResult<()> {
        self.shares.lock().unwrap().remove(&id);
        Ok(())
    }
    async fn update_share_atomic(&self, id: ShareId, u: ShareUpdater) -> AppResult<Share> {
        let mut g = self.shares.lock().unwrap();
        let mut s = g.get(&id).cloned().ok_or_else(|| ApplicationError::NotFound(id.to_string()))?;
        u(&mut s)?;
        g.insert(id, s.clone());
        Ok(s)
    }
    async fn put_session(&self, s: &Session) -> AppResult<()> {
        self.sessions.lock().unwrap().insert(s.id.clone(), s.clone());
        Ok(())
    }
    async fn get_session(&self, id: &SessionId) -> AppResult<Option<Session>> {
        Ok(self.sessions.lock().unwrap().get(id).cloned())
    }
    async fn delete_session(&self, id: &SessionId) -> AppResult<()> {
        self.sessions.lock().unwrap().remove(id);
        Ok(())
    }
    async fn delete_sessions_for_user(&self, uid: UserId) -> AppResult<u64> {
        let mut g = self.sessions.lock().unwrap();
        let before = g.len();
        g.retain(|_, s| s.user_id != uid);
        Ok((before - g.len()) as u64)
    }
    async fn purge_expired_sessions(&self, _n: DateTime<Utc>) -> AppResult<u64> {
        Ok(0)
    }
    async fn put_oauth_state(&self, st: &OAuthPendingState) -> AppResult<()> {
        self.oauth_states.lock().unwrap().insert(st.state.clone(), st.clone());
        Ok(())
    }
    async fn take_oauth_state(&self, st: &str) -> AppResult<Option<OAuthPendingState>> {
        Ok(self.oauth_states.lock().unwrap().remove(st))
    }
    async fn purge_expired_oauth_states(&self, _n: DateTime<Utc>) -> AppResult<u64> {
        Ok(0)
    }
    async fn get_quota_override(&self, e: &Email) -> AppResult<Option<u64>> {
        Ok(self.quotas.lock().unwrap().get(e).copied())
    }
    async fn set_quota_override(&self, e: &Email, b: u64) -> AppResult<()> {
        self.quotas.lock().unwrap().insert(e.clone(), b);
        Ok(())
    }
    async fn remove_quota_override(&self, e: &Email) -> AppResult<()> {
        self.quotas.lock().unwrap().remove(e);
        Ok(())
    }
    async fn list_quota_overrides(&self) -> AppResult<Vec<QuotaOverride>> {
        Ok(self.quotas.lock().unwrap().iter().map(|(e, &l)| QuotaOverride { email: e.clone(), limit_bytes: l }).collect())
    }
    async fn acquire_user_quota_lock(&self, _u: UserId) -> AppResult<Box<dyn LockGuard>> {
        Ok(Box::new(DummyLock))
    }
    async fn save_consent(&self, r: &ConsentRecord) -> AppResult<()> {
        self.consents.lock().unwrap().insert(r.id, r.clone());
        Ok(())
    }
    async fn get_consent(&self, id: ConsentId) -> AppResult<Option<ConsentRecord>> {
        Ok(self.consents.lock().unwrap().get(&id).cloned())
    }
    async fn list_consents_by_user(&self, uid: UserId) -> AppResult<Vec<ConsentRecord>> {
        Ok(self
            .consents
            .lock()
            .unwrap()
            .values()
            .filter(|c| c.subject_user_id == Some(uid))
            .cloned()
            .collect())
    }
    async fn anonymize_consents_for_user(&self, uid: UserId) -> AppResult<u64> {
        let mut g = self.consents.lock().unwrap();
        let mut n = 0;
        for c in g.values_mut() {
            if c.subject_user_id == Some(uid) {
                c.subject_user_id = None;
                n += 1;
            }
        }
        Ok(n)
    }
    async fn save_abuse_report(&self, r: &AbuseReport) -> AppResult<()> {
        self.abuse_reports.lock().unwrap().insert(r.id, r.clone());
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
        mutator: distribuk_application::OtpChallengeMutator,
    ) -> AppResult<()> {
        let mut g = self.otp_challenges.lock().unwrap();
        let key = (share_id, email.clone());
        let current = g.get(&key).cloned();
        match mutator(current)? {
            distribuk_application::OtpChallengeWrite::KeepUnchanged => Ok(()),
            distribuk_application::OtpChallengeWrite::Write(ch) => {
                g.insert(key, ch);
                Ok(())
            }
            distribuk_application::OtpChallengeWrite::Delete => {
                g.remove(&key);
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
        let b = cg.len();
        cg.retain(|_, c| !c.can_be_purged(now));
        Ok((b - cg.len()) as u64)
    }
    async fn purge_expired_otp_grants(&self, now: DateTime<Utc>) -> AppResult<u64> {
        let mut gg = self.otp_grants.lock().unwrap();
        let b = gg.len();
        gg.retain(|_, g| !g.is_expired(now));
        Ok((b - gg.len()) as u64)
    }
}

struct MemAudit {
    entries: Mutex<Vec<AuditEntry>>,
    crypto: Arc<dyn CryptoPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
}
#[async_trait]
impl AuditLogPort for MemAudit {
    async fn append(&self, draft: AuditEntryDraft) -> AppResult<AuditEntry> {
        let mut g = self.entries.lock().unwrap();
        let seq = (g.len() as u64) + 1;
        let prev = g.last().map(|e| e.entry_hash.clone()).unwrap_or_else(Sha256Hex::zero);
        let id = AuditEntryId::from_uuid(self.ids.new_uuid());
        let ts = self.clock.now();
        let payload = distribuk_domain::CanonicalAuditPayload {
            sequence: seq,
            id,
            timestamp: ts,
            event_type: draft.event_type,
            actor_user_id: draft.actor.user_id,
            actor_email: draft.actor.email.clone(),
            actor_ip_hash: draft.actor.ip_hash.clone(),
            target_type: draft.target_type.clone(),
            target_id: draft.target_id.clone(),
            outcome: draft.outcome,
            metadata: draft.metadata.clone(),
            prev_hash: prev.clone(),
        };
        let (hb, eh) = compute_audit_entry_hash(self.crypto.as_ref(), &payload)?;
        let sig = self.crypto.sign_pq(&hb)?;
        let entry = AuditEntry {
            sequence: seq,
            id,
            timestamp: ts,
            event_type: draft.event_type,
            actor_user_id: draft.actor.user_id,
            actor_email: draft.actor.email,
            actor_ip_hash: draft.actor.ip_hash,
            target_type: draft.target_type,
            target_id: draft.target_id,
            outcome: draft.outcome,
            metadata: draft.metadata,
            prev_hash: prev,
            entry_hash: eh,
            signature_alg: sig.algorithm,
            signature_b64: sig.signature_b64,
            signer_key_id: sig.signer_key_id,
        };
        g.push(entry.clone());
        Ok(entry)
    }
    async fn query(&self, filter: AuditQueryFilter) -> AppResult<AuditPage> {
        let g = self.entries.lock().unwrap();
        let matched: Vec<_> = g.iter().rev().filter(|e| filter.matches(e)).cloned().collect();
        let total = matched.len() as u64;
        let entries = matched.into_iter().skip(filter.offset).take(filter.limit).collect();
        Ok(AuditPage {
            entries,
            total,
            signer_key_id: self.crypto.signing_key_id(),
            archived_total: 0,
            includes_archived: filter.include_archived,
        })
    }
    async fn verify_chain(&self) -> AppResult<AuditVerificationReport> {
        let g = self.entries.lock().unwrap();
        Ok(AuditVerificationReport::unarchived(
            true,
            g.len() as u64,
            self.crypto.signing_key_id(),
            self.crypto.signing_public_key_b64(),
            g.first().map(|e| e.sequence),
            g.last().map(|e| e.sequence),
            vec![],
        ))
    }
    async fn export_proof_bundle(&self, filter: AuditQueryFilter) -> AppResult<SignedAuditProofBundle> {
        let g = self.entries.lock().unwrap();
        let matched: Vec<_> = g.iter().filter(|e| filter.matches(e)).cloned().collect();
        build_signed_proof_bundle(self.crypto.as_ref(), self.clock.now(), true, matched)
    }
    async fn export_csv(&self, filter: AuditQueryFilter) -> AppResult<String> {
        let g = self.entries.lock().unwrap();
        let matched: Vec<_> = g.iter().filter(|e| filter.matches(e)).cloned().collect();
        Ok(format_audit_csv(&matched))
    }
}

struct MemEmail {
    records: Mutex<Vec<CapturedEmailRecord>>,
    clock: Arc<dyn ClockPort>,
}
#[async_trait]
impl EmailPort for MemEmail {
    async fn send(&self, m: EmailMessage) -> AppResult<()> {
        self.records.lock().unwrap().push(CapturedEmailRecord {
            id: Uuid::new_v4(),
            captured_at: self.clock.now(),
            from: "Distribuk <noreply@distribuk.local>".into(),
            to: m.to,
            subject: m.subject,
            text_body: m.text_body,
            html_body: m.html_body,
            category: m.category,
        });
        Ok(())
    }
    fn provider_name(&self) -> &'static str {
        "file_capture"
    }
}
#[async_trait]
impl EmailCaptureReadPort for MemEmail {
    async fn list_captured_emails(&self) -> AppResult<Vec<CapturedEmailRecord>> {
        Ok(self.records.lock().unwrap().clone())
    }
    async fn clear_captured_emails(&self) -> AppResult<()> {
        self.records.lock().unwrap().clear();
        Ok(())
    }
}

struct FakeOAuth;
#[async_trait]
impl OAuthProviderPort for FakeOAuth {
    fn build_authorization_url(&self, state: &str, cc: &str, nonce: &str) -> AppResult<String> {
        Ok(format!("https://oauth.local/auth?state={state}&cc={cc}&nonce={nonce}"))
    }
    async fn exchange_code_for_userinfo(&self, code: &str, _v: &str) -> AppResult<OAuthUserInfo> {
        if code == "non-admin-code" {
            return Ok(OAuthUserInfo {
                sub: "sub-bob".into(),
                email: Email::parse("bob@partner.test").unwrap(),
                email_verified: true,
                display_name: "Bob".into(),
                avatar_url: None,
            });
        }
        Ok(OAuthUserInfo {
            sub: "sub-1".into(),
            email: Email::parse("owner@acme.com").unwrap(),
            email_verified: true,
            display_name: "Owner".into(),
            avatar_url: None,
        })
    }
}

fn build_test_app(rate_limits: RateLimitConfig, enable_email_capture: bool) -> axum::Router {
    build_test_app_with_options(rate_limits, enable_email_capture, vec![], None)
}

fn build_test_app_with_proxies(
    rate_limits: RateLimitConfig,
    enable_email_capture: bool,
    trusted_proxies: Vec<String>,
) -> axum::Router {
    build_test_app_with_options(rate_limits, enable_email_capture, trusted_proxies, None)
}

fn build_test_app_with_options(
    rate_limits: RateLimitConfig,
    enable_email_capture: bool,
    trusted_proxies: Vec<String>,
    fly_region: Option<String>,
) -> axum::Router {
    build_test_app_with_quotas(
        rate_limits,
        enable_email_capture,
        trusted_proxies,
        fly_region,
        QuotaConfig::default(),
    )
}

fn build_test_app_with_quotas(
    rate_limits: RateLimitConfig,
    enable_email_capture: bool,
    trusted_proxies: Vec<String>,
    fly_region: Option<String>,
    quota_config: QuotaConfig,
) -> axum::Router {
    let clock: Arc<dyn ClockPort> = Arc::new(FixedClock(
        Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap(),
    ));
    let ids: Arc<dyn IdGeneratorPort> = Arc::new(SeqIds(AtomicU64::new(1)));
    let crypto: Arc<dyn CryptoPort> = Arc::new(MockCrypto);
    let blobs: Arc<dyn BlobStoragePort> = Arc::new(MemBlobs::default());
    let meta: Arc<dyn MetadataStorePort> = Arc::new(MemMeta::default());
    let audit_log: Arc<dyn AuditLogPort> = Arc::new(MemAudit {
        entries: Mutex::new(Vec::new()),
        crypto: Arc::clone(&crypto),
        clock: Arc::clone(&clock),
        ids: Arc::clone(&ids),
    });
    let mem_email = Arc::new(MemEmail {
        records: Mutex::new(Vec::new()),
        clock: Arc::clone(&clock),
    });
    let email_port: Arc<dyn EmailPort> = mem_email.clone();
    let email_capture: Option<Arc<dyn EmailCaptureReadPort>> = if enable_email_capture {
        Some(mem_email)
    } else {
        None
    };

    let mut admins = HashSet::new();
    admins.insert(Email::parse("owner@acme.com").unwrap());

    let auth = Arc::new(AuthService::new(
        Arc::new(FakeOAuth),
        Arc::clone(&meta),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&clock),
        Arc::clone(&ids),
        AuthServiceConfig {
            session_ttl_secs: 3600,
            admin_emails: admins,
        },
    ));
    let assets = Arc::new(AssetService::new(
        Arc::clone(&meta),
        Arc::clone(&blobs),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&clock),
        Arc::clone(&ids),
        quota_config,
    ));
    let shares = Arc::new(ShareService::new(
        Arc::clone(&meta),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&email_port),
        Arc::clone(&clock),
        Arc::clone(&ids),
        "http://localhost:8080".into(),
    ));
    let downloads = Arc::new(DownloadService::new(
        Arc::clone(&meta),
        Arc::clone(&blobs),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&email_port),
        Arc::clone(&clock),
        Arc::clone(&ids),
    ));
    let audit = Arc::new(AuditService::new(
        Arc::clone(&audit_log),
        Arc::clone(&meta),
        Arc::clone(&crypto),
    ));
    let quotas = Arc::new(UserQuotaService::new(
        Arc::clone(&meta),
        Arc::clone(&audit_log),
        Arc::clone(&crypto),
        quota_config,
    ));
    let compliance = Arc::new(ComplianceService::new(
        Arc::clone(&meta),
        Arc::clone(&blobs),
        Arc::clone(&crypto),
        Arc::clone(&audit_log),
        Arc::clone(&email_port),
        Arc::clone(&clock),
        Arc::clone(&ids),
        ComplianceServiceConfig {
            default_jurisdiction: ComplianceJurisdiction::GlobalStrict,
            default_locale: Locale::En,
            policy_version: 1,
            terms_version: 1,
            cookie_policy_version: 1,
            effective_date: "2026-12-10".into(),
            controller: DataControllerInfo {
                name: "Distribuk Web Test".into(),
                address: "Test Addr".into(),
                registration_id: "REG-1".into(),
                dpo_name: "DPO".into(),
                dpo_email: "dpo@distribuk.local".into(),
                supervisory_authority: "BfDI".into(),
                data_residency_region: "local".into(),
                retention_max_days: 365,
            },
            session_ttl_secs: 3600,
            quota_config,
            blob_backend_name: "local_fs".into(),
            email_provider_name: "file_capture".into(),
        },
    ));

    let state = AppState::new(
        auth,
        assets,
        shares,
        downloads,
        audit,
        quotas,
        compliance,
        clock,
        email_capture,
        WebConfig {
            public_base_url: "http://localhost:8080".into(),
            frontend_dir: PathBuf::from("../../frontend"),
            secure_cookies: false,
            session_ttl_secs: 3600,
            blob_backend_name: "local_fs".into(),
            email_provider_name: "file_capture".into(),
            quota_config,
            rate_limits,
            trusted_proxies,
            enable_dev_email_api: enable_email_capture,
            default_jurisdiction: ComplianceJurisdiction::GlobalStrict,
            default_locale: Locale::En,
            fly_region,
        },
    );
    build_router(state)
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_security_headers_csrf_and_full_http_lifecycle() {
    let app = build_test_app(RateLimitConfig::default(), true);

    // 1. Health & Security Headers
    let resp = app
        .clone()
        .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(resp.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert!(resp.headers().contains_key("content-security-policy"));
    assert!(resp.headers().contains_key("x-request-id"));
    let health = body_json(resp).await;
    assert_eq!(health["status"], "ok");
    assert_eq!(health["pq_sig"], "ML-DSA-65");

    // 2. CSRF rejection on mutating request without X-Distribuk-CSRF: 1
    let csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/shares")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csrf_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(csrf_resp).await["error"]["code"], "CSRF_REQUIRED");

    // 3. OAuth2 start + callback -> session cookie
    let login_resp = app
        .clone()
        .oneshot(
            Request::get("/auth/google?return_to=/dashboard")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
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
            Request::get(format!("/auth/callback?code=ok-code&state={state_param}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(cb_resp.headers().get(header::LOCATION).unwrap(), "/dashboard");
    let set_cookie = cb_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let session_cookie = set_cookie.split(';').next().unwrap().to_owned();

    // 4. GET /api/me returns authenticated user + csrf_token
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
    let me_json = body_json(me_resp).await;
    assert_eq!(me_json["authenticated"], true);
    assert!(
        me_json["user"]["preferred_locale"].is_null(),
        "newly signed-in user without explicit profile locale must return preferred_locale: null"
    );
    let csrf_token = me_json["csrf_token"].as_str().unwrap().to_owned();

    // 5. Upload an asset via multipart/form-data
    let boundary = "----distribuk-test-boundary";
    let multipart_body = format!(
        "--{boundary}\r\n\
         Content-Disposition: form-data; name=\"file\"; filename=\"secret.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n\
         hello post-quantum world\r\n\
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
                .body(Body::from(multipart_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::CREATED);
    let asset_json = body_json(up_resp).await;
    let asset_id = asset_json["id"].as_str().unwrap().to_owned();

    // 6. Create Burn-After-Read + Passphrase-protected PublicLink share
    let create_share_body = json!({
        "target": { "type": "single_asset", "asset_id": asset_id },
        "title": "Secret Brief",
        "access_policy": { "type": "public_link" },
        "passphrase": "hunter2-pq",
        "expiration_policy": { "max_downloads": 1 },
        "notify_owner_on_download": true,
        "send_invite_emails": false
    });
    // Authenticated mutating request WITHOUT X-CSRF-Token MUST be rejected (403 CSRF_REQUIRED)
    let missing_csrf_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/shares")
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_share_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_csrf_tok.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(missing_csrf_tok).await["error"]["code"], "CSRF_REQUIRED");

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
                .body(Body::from(create_share_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sh_resp.status(), StatusCode::CREATED);
    let sh_json = body_json(sh_resp).await;
    let token = sh_json["token"].as_str().unwrap().to_owned();
    let share_id = sh_json["id"].as_str().unwrap().to_owned();
    assert_eq!(sh_json["lifecycle_state"], "active");
    assert_eq!(sh_json["requires_passphrase"], true);

    // 7. Inspect without passphrase hides assets
    let info_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{token}/info"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);
    let info_json = body_json(info_resp).await;
    assert_eq!(info_json["assets"].as_array().unwrap().len(), 0);

    // 8. Wrong passphrase returns 403 INVALID_PASSPHRASE
    let wrong_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/shares/{token}/verify-passphrase"))
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"passphrase":"wrong"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_pw.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(wrong_pw).await["error"]["code"], "INVALID_PASSPHRASE");

    // 9. Download with correct passphrase succeeds, 2nd download returns 410 SHARE_EXHAUSTED
    let dl1 = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{token}/download/{asset_id}"))
                .header("x-share-passphrase", "hunter2-pq")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl1.status(), StatusCode::OK);
    assert!(dl1.headers().contains_key("x-content-sha256"));
    assert_eq!(dl1.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let dl_bytes = axum::body::to_bytes(dl1.into_body(), 1024).await.unwrap();
    assert_eq!(dl_bytes.as_ref(), b"hello post-quantum world");

    let dl2 = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{token}/download/{asset_id}"))
                .header("x-share-passphrase", "hunter2-pq")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl2.status(), StatusCode::GONE);
    assert_eq!(body_json(dl2).await["error"]["code"], "SHARE_EXHAUSTED");

    // 10. Revoke share, inspect audit verify + CSV export, and inspect /api/dev/emails (admin-only!)
    let rev = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/shares/{share_id}/revoke"))
                .header(header::COOKIE, &session_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf_token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"reason":"cleanup"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev.status(), StatusCode::OK);
    assert_eq!(body_json(rev).await["lifecycle_state"], "revoked");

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
    assert_eq!(body_json(verify_resp).await["valid"], true);

    let csv_resp = app
        .clone()
        .oneshot(
            Request::get("/api/audit/export?format=csv")
                .header(header::COOKIE, &session_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let csv_text = String::from_utf8(
        axum::body::to_bytes(csv_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(csv_text.starts_with("sequence,id,timestamp,"));

    // Unauthenticated /api/dev/emails MUST be rejected (401)
    let unauth_emails = app
        .clone()
        .oneshot(Request::get("/api/dev/emails").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth_emails.status(), StatusCode::UNAUTHORIZED);

    // Admin authenticated /api/dev/emails succeeds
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
    assert!(!emails_json["emails"].as_array().unwrap().is_empty());
}

#[test]
fn trusted_proxy_client_ip_extraction_blocks_xff_spoofing() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use axum::http::HeaderMap;
    use crate::extractors::{TrustedProxyCidr, extract_client_ip};

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        "198.51.100.99, 10.0.0.5".parse().unwrap(),
    );
    let direct_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 12345));

    // With empty trusted_proxies, XFF is completely ignored!
    assert_eq!(extract_client_ip(&headers, direct_peer, &[]), "203.0.113.7");

    // When peer is in trusted proxy CIDR 10.0.0.0/8, walk right-to-left skipping trusted hops
    let proxy_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443));
    let cidrs = vec![TrustedProxyCidr::parse("10.0.0.0/8").unwrap()];
    assert_eq!(
        extract_client_ip(&headers, proxy_peer, &cidrs),
        "198.51.100.99"
    );

    // CF-IPCountry spoofing ignored when peer is untrusted; honored only from trusted proxy!
    let mut country_headers = HeaderMap::new();
    country_headers.insert("cf-ipcountry", "US".parse().unwrap());
    assert_eq!(
        crate::extractors::resolve_jurisdiction(
            &country_headers,
            direct_peer,
            None,
            &cidrs,
            ComplianceJurisdiction::GlobalStrict,
        ),
        ComplianceJurisdiction::GlobalStrict
    );
    assert_eq!(
        crate::extractors::resolve_jurisdiction(
            &country_headers,
            proxy_peer,
            None,
            &cidrs,
            ComplianceJurisdiction::GlobalStrict,
        ),
        ComplianceJurisdiction::UsCa
    );
}

#[tokio::test]
async fn compliance_cmp_gpc_legal_abuse_and_dsar_http_endpoints() {
    let app = build_test_app(RateLimitConfig::default(), true);

    // 1. GET /api/compliance/config with Sec-GPC: 1 and Arabic ?lang=ar
    let cfg_resp = app
        .clone()
        .oneshot(
            Request::get("/api/compliance/config?lang=ar&jurisdiction=eu_eea")
                .header("sec-gpc", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cfg_resp.status(), StatusCode::OK);
    assert_eq!(cfg_resp.headers().get(header::CONTENT_LANGUAGE).unwrap(), "ar");
    let cfg = body_json(cfg_resp).await;
    assert_eq!(cfg["resolved_locale"], "ar");
    assert_eq!(cfg["resolved_dir"], "rtl");
    assert_eq!(cfg["jurisdiction"], "eu_eea");
    assert_eq!(cfg["gpc_detected"], true);
    assert_eq!(cfg["gpc_honored"], true);

    // 2. POST /api/compliance/consent with Sec-GPC: 1 forces preferences/diagnostics=false
    let consent_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/consent")
                .header("x-distribuk-csrf", "1")
                .header("sec-gpc", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"preferences":true,"diagnostics":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(consent_resp.status(), StatusCode::CREATED);
    let consent_cookie = consent_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let consent_json = body_json(consent_resp).await;
    assert_eq!(consent_json["preferences"]["necessary"], true);
    assert_eq!(consent_json["preferences"]["preferences"], false);
    assert_eq!(consent_json["preferences"]["diagnostics"], false);
    assert_eq!(consent_json["gpc_honored"], true);

    // 3. POST /api/compliance/consent/withdraw marks withdrawn
    let withdraw_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/consent/withdraw")
                .header(header::COOKIE, &consent_cookie)
                .header("x-distribuk-csrf", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(withdraw_resp.status(), StatusCode::OK);
    assert_eq!(body_json(withdraw_resp).await["withdrawn"], true);

    // 4. GET /api/compliance/legal/impressum?lang=de
    let legal_resp = app
        .clone()
        .oneshot(
            Request::get("/api/compliance/legal/impressum?lang=de")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(legal_resp.status(), StatusCode::OK);
    let legal_json = body_json(legal_resp).await;
    assert_eq!(legal_json["title"], "Impressum (DDG §5)");
    assert!(
        legal_json["sections"][0]["heading"]
            .as_str()
            .unwrap()
            .contains("Anbieterkennzeichnung")
    );

    // Unknown legal doc -> 404
    let missing_legal = app
        .clone()
        .oneshot(
            Request::get("/api/compliance/legal/nonexistent")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_legal.status(), StatusCode::NOT_FOUND);

    // 5. POST /api/compliance/abuse-reports
    let abuse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/compliance/abuse-reports")
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"target_url_or_token":"https://distribuk.local/s/abc","category":"malware","description":"Suspected malicious payload shared via link.","reporter_email":"sec@example.org"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(abuse_resp.status(), StatusCode::CREATED);
    assert_eq!(body_json(abuse_resp).await["status"], "received");
}

#[tokio::test]
async fn rate_limiting_enforces_429_with_retry_after() {
    let app = build_test_app(
        RateLimitConfig {
            api_per_minute: 2,
            auth_per_minute: 2,
            download_per_minute: 2,
            passphrase_failures_per_15m: 2,
            abuse_reports_per_15m: 2,
            ..RateLimitConfig::default()
        },
        false,
    );

    for _ in 0..2 {
        let r = app
            .clone()
            .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    let limited = app
        .clone()
        .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(body_json(limited).await["error"]["code"], "RATE_LIMITED");
}

#[tokio::test]
async fn trusted_proxy_jurisdiction_cannot_be_downgraded_on_consent_post() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use axum::extract::ConnectInfo;

    let app = build_test_app_with_proxies(
        RateLimitConfig::default(),
        false,
        vec!["10.0.0.0/8".into()],
    );

    let mut req = Request::builder()
        .method(Method::POST)
        .uri("/api/compliance/consent")
        .header("x-distribuk-csrf", "1")
        .header("cf-ipcountry", "DE")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"preferences":true,"diagnostics":false,"jurisdiction":"us_ca"}"#,
        ))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        443,
    )));

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let json = body_json(resp).await;
    assert_eq!(
        json["jurisdiction"], "eu_eea",
        "trusted proxy CF-IPCountry: DE MUST take precedence over body jurisdiction downgrade to us_ca"
    );
}

#[test]
fn fly_client_ip_honored_behind_trusted_fly_proxy_and_ignored_when_untrusted() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use axum::http::HeaderMap;
    use crate::extractors::{TrustedProxyCidr, extract_client_ip};

    let mut headers = HeaderMap::new();
    headers.insert("fly-client-ip", "203.0.113.42".parse().unwrap());
    headers.insert("x-forwarded-for", "198.51.100.77, 172.16.0.1".parse().unwrap());

    let fly_cidrs = vec![
        TrustedProxyCidr::parse("172.16.0.0/12").unwrap(),
        TrustedProxyCidr::parse("fdaa::/16").unwrap(),
    ];

    // Direct untrusted peer MUST ignore Fly-Client-IP and X-Forwarded-For!
    let untrusted_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 54321));
    assert_eq!(
        extract_client_ip(&headers, untrusted_peer, &fly_cidrs),
        "198.51.100.9"
    );

    // Trusted Fly IPv4 internal proxy honors Fly-Client-IP first (before XFF)
    let fly_v4_peer = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), 443));
    assert_eq!(
        extract_client_ip(&headers, fly_v4_peer, &fly_cidrs),
        "203.0.113.42"
    );

    // Trusted Fly 6PN IPv6 proxy (`fdaa::1`) also honors Fly-Client-IP
    let fly_v6_peer = Some(SocketAddr::new(
        IpAddr::V6("fdaa::1".parse::<Ipv6Addr>().unwrap()),
        443,
    ));
    assert_eq!(
        extract_client_ip(&headers, fly_v6_peer, &fly_cidrs),
        "203.0.113.42"
    );
}

#[tokio::test]
async fn health_endpoint_reports_fly_region_and_deploy_api_removed() {
    let app = build_test_app_with_options(
        RateLimitConfig::default(),
        false,
        vec![],
        Some("fra".into()),
    );

    // 1. GET /api/health reports fly_region when running on Fly.io
    let health_resp = app
        .clone()
        .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health = body_json(health_resp).await;
    assert_eq!(health["fly_region"], "fra");

    // 2. Removed in-app Fly.io deploy endpoints and unmatched /api paths return structured JSON 404
    // with full defense-in-depth security headers (never falling through to index.html)
    for api_path in ["/api", "/api/", "/api/deploy/fly/defaults"] {
        let resp = app
            .clone()
            .oneshot(Request::get(api_path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path: {api_path}");
        assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert!(resp.headers().get(header::CONTENT_SECURITY_POLICY).is_some());
        assert_eq!(body_json(resp).await["error"]["code"], "NOT_FOUND");
    }

    // 3. POST /api/deploy/fly/plan without CSRF is rejected uniformly with 403 CSRF_REQUIRED;
    // with CSRF it returns 404 NOT_FOUND
    let no_csrf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/deploy/fly/plan")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"app_name":"distribuk"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(no_csrf_resp).await["error"]["code"], "CSRF_REQUIRED");

    let plan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/deploy/fly/plan")
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"app_name":"distribuk"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(plan_resp).await["error"]["code"], "NOT_FOUND");

    // 4. Removed static JS module /js/deploy.js returns 404 Not Found (not index.html)
    let deploy_js_resp = app
        .clone()
        .oneshot(Request::get("/js/deploy.js").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(deploy_js_resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn google_oauth_production_pages_logo_and_cancel_redirect() {
    let app = build_test_app(RateLimitConfig::default(), false);

    // 1. Raw HTML Homepage (no-JS crawler check): must expose Distribuk, /privacy, and /terms
    let home_resp = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(home_resp.status(), StatusCode::OK);
    assert_eq!(
        home_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    let home_html = String::from_utf8(
        axum::body::to_bytes(home_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(home_html.contains("Distribuk"));
    assert!(home_html.contains("href=\"/privacy\""));
    assert!(home_html.contains("href=\"/terms\""));

    // 2. Dedicated Public Privacy Policy (/privacy) & alias/trailing-slash 308 redirects
    let privacy_resp = app
        .clone()
        .oneshot(Request::get("/privacy").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(privacy_resp.status(), StatusCode::OK);
    assert_eq!(
        privacy_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        privacy_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        privacy_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert!(
        privacy_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    let privacy_html = String::from_utf8(
        axum::body::to_bytes(privacy_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(privacy_html.contains("<h1 id=\"legal-h1\" class=\"legal-h1\">Privacy Policy</h1>"));
    assert!(privacy_html.contains("Google API Services User Data Policy"));
    assert!(privacy_html.contains("Limited Use"));
    assert!(privacy_html.contains("myaccount.google.com/permissions"));
    assert!(privacy_html.contains("openid"));
    assert!(!privacy_html.contains(".local"));
    assert!(!privacy_html.contains("Configure in distribuk.toml"));

    for alias in ["/privacy-policy", "/privacy/"] {
        let alias_resp = app
            .clone()
            .oneshot(Request::get(alias).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(alias_resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(alias_resp.headers().get(header::LOCATION).unwrap(), "/privacy");
    }

    // 3. Dedicated Public Terms of Service (/terms) & alias/trailing-slash 308 redirects
    let terms_resp = app
        .clone()
        .oneshot(Request::get("/terms").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(terms_resp.status(), StatusCode::OK);
    assert_eq!(
        terms_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    let terms_html = String::from_utf8(
        axum::body::to_bytes(terms_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(terms_html.contains("<h1 id=\"legal-h1\" class=\"legal-h1\">Terms of Service</h1>"));
    assert!(terms_html.contains("Acceptable Use Policy"));
    assert!(terms_html.contains("EU DSA Art. 16"));
    assert!(!terms_html.contains(".local"));

    for alias in ["/terms-of-service", "/terms/"] {
        let alias_resp = app
            .clone()
            .oneshot(Request::get(alias).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(alias_resp.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(alias_resp.headers().get(header::LOCATION).unwrap(), "/terms");
    }

    // 4. Google OAuth2 App Logo PNG: served at /assets/google-oauth-logo-120x120.png,
    // valid PNG signature, exact 120x120 IHDR dimensions, security headers, and <= 1 MB.
    let logo_resp = app
        .clone()
        .oneshot(
            Request::get("/assets/google-oauth-logo-120x120.png")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logo_resp.status(), StatusCode::OK);
    assert_eq!(
        logo_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        logo_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let logo_bytes = axum::body::to_bytes(logo_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(logo_bytes.len() <= 1_000_000, "OAuth logo must be <= 1 MB");
    assert_eq!(&logo_bytes[0..8], b"\x89PNG\r\n\x1a\n", "valid PNG signature");
    assert_eq!(&logo_bytes[12..16], b"IHDR");
    let width = u32::from_be_bytes(logo_bytes[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(logo_bytes[20..24].try_into().unwrap());
    assert_eq!((width, height), (120, 120), "OAuth logo must be 120x120 px");

    // 5. Google OAuth2 cancellation & hostile error inputs redirect strictly to closed-set codes
    let cancel_resp = app
        .clone()
        .oneshot(
            Request::get("/auth/callback?error=access_denied")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        cancel_resp.headers().get(header::LOCATION).unwrap(),
        "/?auth_error=access_denied"
    );

    for hostile in [
        "/auth/callback?error=access_denied%0d%0aSet-Cookie:%20pwn=1",
        "/auth/callback?error=https://evil.example",
        "/auth/callback?error=%3Cscript%3Ealert(1)%3C/script%3E",
        "/auth/callback?error=",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::get(hostile).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "/?auth_error=oauth_failed"
        );
    }
}

async fn login_with_code(app: &axum::Router, code: &str) -> String {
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
            Request::get(format!("/auth/callback?code={code}&state={state_param}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::SEE_OTHER);
    cb_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn audit_http_verify_deep_requires_admin_and_include_archived_query_parses() {
    let app = build_test_app(RateLimitConfig::default(), false);
    let admin_cookie = login_with_code(&app, "ok-code").await;
    let user_cookie = login_with_code(&app, "non-admin-code").await;

    // 1. Admin GET /api/audit/verify?deep=true -> 200 OK
    let admin_deep = app
        .clone()
        .oneshot(
            Request::get("/api/audit/verify?deep=true")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_deep.status(), StatusCode::OK);
    let admin_json = body_json(admin_deep).await;
    assert_eq!(admin_json["valid"], true);

    // 2. Non-admin GET /api/audit/verify?deep=true -> 403 FORBIDDEN
    let user_deep = app
        .clone()
        .oneshot(
            Request::get("/api/audit/verify?deep=true")
                .header(header::COOKIE, &user_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_deep.status(), StatusCode::FORBIDDEN);

    // 3. Non-admin fast verify (default / ?deep=false) -> 200 OK
    let user_fast = app
        .clone()
        .oneshot(
            Request::get("/api/audit/verify?deep=false")
                .header(header::COOKIE, &user_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_fast.status(), StatusCode::OK);

    // 4. GET /api/audit?include_archived=true|false & GET /api/audit/export?format=json&include_archived=false
    let list_inc = app
        .clone()
        .oneshot(
            Request::get("/api/audit?include_archived=true")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_inc.status(), StatusCode::OK);
    let list_json = body_json(list_inc).await;
    assert_eq!(list_json["includes_archived"], true);

    let export_hot = app
        .clone()
        .oneshot(
            Request::get("/api/audit/export?format=json&include_archived=false")
                .header(header::COOKIE, &admin_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_hot.status(), StatusCode::OK);
}

async fn login_with_csrf(app: &axum::Router, code: &str) -> (String, String) {
    let cookie = login_with_code(app, code).await;
    let me_resp = app
        .clone()
        .oneshot(
            Request::get("/api/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json = body_json(me_resp).await;
    let csrf = me_json["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

#[tokio::test]
async fn create_text_asset_full_lifecycle_share_zip_and_audit_parity() {
    let app = build_test_app(RateLimitConfig::default(), false);

    // 1. Unauthenticated -> 401
    let unauth = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"content":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let (cookie, csrf) = login_with_csrf(&app, "ok-code").await;

    // 2. Missing X-CSRF-Token -> 403 CSRF_REQUIRED
    let no_csrf = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"content":"hi"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(no_csrf).await["error"]["code"], "CSRF_REQUIRED");

    // 3. Default filename & MIME with multi-byte UTF-8 content
    let utf8_text = "Hello 🌍\n日本語 · مرحبا\n";
    let expected_bytes = utf8_text.as_bytes();
    let expected_sha = {
        let mut h = Sha256::new();
        h.update(expected_bytes);
        hex::encode(h.finalize())
    };
    let created_default = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "content": utf8_text }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_default.status(), StatusCode::CREATED);
    let default_json = body_json(created_default).await;
    assert_eq!(default_json["filename"], "note-20261210-120000.txt");
    assert_eq!(default_json["content_type"], "text/plain");
    assert_eq!(default_json["size_bytes"], expected_bytes.len() as u64);
    assert_eq!(default_json["sha256"], expected_sha);
    let asset1_id = default_json["id"].as_str().unwrap().to_owned();

    // 4. Download own text asset -> exact bytes + strict security headers
    let dl_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/assets/{asset1_id}/download"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    assert_eq!(dl_resp.headers().get("x-content-sha256").unwrap(), &expected_sha);
    assert_eq!(dl_resp.headers().get(header::CONTENT_TYPE).unwrap(), "text/plain");
    assert!(
        dl_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"note-20261210-120000.txt\"")
    );
    assert_eq!(
        dl_resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(dl_resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(dl_bytes.as_ref(), expected_bytes);

    // 5. Bare title + text/markdown; charset=utf-8 + group assignment -> share group -> download ZIP
    let grp_resp = app
        .clone()
        .oneshot(
            Request::post("/api/groups")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": "Runbooks", "asset_ids": [asset1_id] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grp_resp.status(), StatusCode::CREATED);
    let group_id = body_json(grp_resp).await["id"].as_str().unwrap().to_owned();

    let md_content = "# Runbook\n\nStep 1: Verify SHA-256.\n";
    let md_resp = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "filename": "API Runbook",
                        "content": md_content,
                        "content_type": "text/markdown; charset=utf-8",
                        "group_id": group_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(md_resp.status(), StatusCode::CREATED);
    let md_json = body_json(md_resp).await;
    assert_eq!(md_json["filename"], "API Runbook.md");
    assert_eq!(md_json["content_type"], "text/markdown");
    assert_eq!(md_json["group_id"], group_id);

    // Share group and download ZIP
    let share_resp = app
        .clone()
        .oneshot(
            Request::post("/api/shares")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target": { "type": "asset_group", "group_id": group_id },
                        "access_policy": { "type": "public_link" },
                        "expiration_policy": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::CREATED);
    let share_token = body_json(share_resp).await["token"].as_str().unwrap().to_owned();

    let zip_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download-zip"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let zip_bytes = axum::body::to_bytes(zip_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(zip_bytes.starts_with(b"PK\x03\x04"), "valid ZIP header");

    // Audit chain contains asset_uploaded and verifies cleanly
    let audit_resp = app
        .clone()
        .oneshot(
            Request::get("/api/audit?event_type=asset_uploaded")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    assert_eq!(body_json(audit_resp).await["total"], 2);
}

#[tokio::test]
async fn create_text_asset_rejects_empty_unsafe_mime_bad_filename_and_foreign_group() {
    let app = build_test_app(RateLimitConfig::default(), false);
    let (owner_cookie, owner_csrf) = login_with_csrf(&app, "ok-code").await;
    let (bob_cookie, bob_csrf) = login_with_csrf(&app, "non-admin-code").await;

    // Create a group owned by Bob
    let bob_grp = app
        .clone()
        .oneshot(
            Request::post("/api/groups")
                .header(header::COOKIE, &bob_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &bob_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Bob Private","asset_ids":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_grp.status(), StatusCode::CREATED);
    let bob_group_id = body_json(bob_grp).await["id"].as_str().unwrap().to_owned();

    // Validation rejections -> 400 VALIDATION_ERROR
    for payload in [
        serde_json::json!({ "content": "" }),
        serde_json::json!({ "content": "<b>hi</b>", "content_type": "text/html" }),
        serde_json::json!({ "content": "<svg/>", "content_type": "image/svg+xml" }),
        serde_json::json!({ "content": "hi", "content_type": "text/plain; charset=utf-7" }),
        serde_json::json!({ "content": "hi", "filename": "../../.." }),
        serde_json::json!({ "content": "hi", "filename": "evil.html" }),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/assets/text")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-distribuk-csrf", "1")
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "failed for {payload}");
        assert_eq!(body_json(resp).await["error"]["code"], "VALIDATION_ERROR");
    }

    // Invalid JSON syntax -> 400 VALIDATION_ERROR JSON envelope
    let bad_json = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &owner_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-valid-json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(bad_json).await["error"]["code"], "VALIDATION_ERROR");

    // Nonexistent group -> 404 NOT_FOUND
    let missing_grp = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &owner_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "content": "hello",
                        "group_id": "00000000-0000-0000-0000-000000009999"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_grp.status(), StatusCode::NOT_FOUND);

    // Foreign user's group -> 403 ACCESS_DENIED
    let foreign_grp = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &owner_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "content": "hello",
                        "group_id": bob_group_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign_grp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn create_text_asset_large_payload_body_limit_and_quota_enforcement() {
    // 1. Default quotas (50 MiB): a 1.5 MiB text paste exceeds DEFAULT_JSON_BODY_LIMIT_BYTES (1 MiB)
    //    but succeeds via dedicated `text_upload_router`.
    let big_app = build_test_app(RateLimitConfig::default(), false);
    let (big_cookie, big_csrf) = login_with_csrf(&big_app, "ok-code").await;
    let large_text = "x".repeat(1_500_000);
    let large_resp = big_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &big_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &big_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "filename": "large-log.txt", "content": large_text })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(large_resp.status(), StatusCode::CREATED);
    assert_eq!(body_json(large_resp).await["size_bytes"], 1_500_000);

    // 1b. JSON-escaped payload (~1.5 MiB plaintext with quotes/newlines -> ~3.0 MiB JSON wire body)
    // still succeeds when <= max_single_asset_bytes (2 MiB) thanks to 2x JSON-escape headroom
    let escaped_text = "\"\n".repeat(750_000);
    let escaped_resp = big_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &big_cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &big_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "filename": "escaped.csv", "content": escaped_text, "content_type": "text/csv" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(escaped_resp.status(), StatusCode::CREATED);
    assert_eq!(body_json(escaped_resp).await["size_bytes"], 1_500_000);

    // 2. Small quotas: verify single-asset quota, transport body-limit JSON 413, group quota, user quota, CSRF & Content-Type
    let small_app = build_test_app_with_quotas(
        RateLimitConfig::default(),
        false,
        vec![],
        None,
        QuotaConfig {
            max_single_asset_bytes: 1024,
            max_group_bytes: 1500,
            default_user_quota_bytes: 2048,
        },
    );
    let (cookie, csrf) = login_with_csrf(&small_app, "ok-code").await;

    // Missing X-Distribuk-CSRF header -> 403 CSRF_REQUIRED
    let no_csrf = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "content": "hi" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(no_csrf).await["error"]["code"], "CSRF_REQUIRED");

    // Missing Content-Type: application/json -> structured JSON 400 VALIDATION_ERROR
    let missing_ct = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .body(Body::from(serde_json::json!({ "content": "hi" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_ct.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(missing_ct).await["error"]["code"], "VALIDATION_ERROR");

    // 1025-byte content -> 413 SINGLE_ASSET_TOO_LARGE
    let over_single = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "content": "a".repeat(1025) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_single.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        body_json(over_single).await["error"]["code"],
        "SINGLE_ASSET_TOO_LARGE"
    );

    // Wire body exceeding text_upload_limit (1024*2 + 65536 = 67584) -> structured JSON 413
    let over_wire = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "content": "b".repeat(80_000) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_wire.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        body_json(over_wire).await["error"]["code"],
        "SINGLE_ASSET_TOO_LARGE"
    );

    // Create a group (limit 1500B), paste 1000B into it (OK), then paste 600B into it -> 413 GROUP_QUOTA_EXCEEDED
    let grp_resp = small_app
        .clone()
        .oneshot(
            Request::post("/api/groups")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": "Small Group", "asset_ids": [] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grp_resp.status(), StatusCode::CREATED);
    let grp_id = body_json(grp_resp).await["id"].as_str().unwrap().to_owned();

    let in_group_ok = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "filename": "chunk-0.txt",
                        "content": "c".repeat(1000),
                        "group_id": grp_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(in_group_ok.status(), StatusCode::CREATED);

    let over_group = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "filename": "chunk-group-over.txt",
                        "content": "g".repeat(600),
                        "group_id": grp_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_group.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        body_json(over_group).await["error"]["code"],
        "GROUP_QUOTA_EXCEEDED"
    );

    // Second standalone 1000B paste succeeds (2000B total <= 2048B user quota);
    // third 100B paste exceeds 2048B user quota -> 413 USER_QUOTA_EXCEEDED
    let second_ok = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "filename": "chunk-1.txt",
                        "content": "c".repeat(1000),
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second_ok.status(), StatusCode::CREATED);

    let over_user = small_app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "content": "d".repeat(100) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_user.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        body_json(over_user).await["error"]["code"],
        "USER_QUOTA_EXCEEDED"
    );
}

#[tokio::test]
async fn email_otp_http_endpoints_scoped_cookie_2fa_and_anti_enumeration() {
    let app = build_test_app(RateLimitConfig::default(), true);
    let (cookie, csrf) = login_with_csrf(&app, "ok-code").await;

    // 1. /api/config/public exposes otp_shares_enabled = true (non-noop email provider)
    let cfg_resp = app
        .clone()
        .oneshot(Request::get("/api/config/public").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(cfg_resp.status(), StatusCode::OK);
    assert_eq!(body_json(cfg_resp).await["otp_shares_enabled"], true);

    // 2. Owner creates a text asset and an EmailOtp + Passphrase share restricted to partner@ext.test
    let asset_resp = app
        .clone()
        .oneshot(
            Request::post("/api/assets/text")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "filename": "otp-doc.txt",
                        "content": "OTP-HTTP-SECRET-CONTENT"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asset_resp.status(), StatusCode::CREATED);
    let asset_id = body_json(asset_resp).await["id"].as_str().unwrap().to_owned();

    let share_resp = app
        .clone()
        .oneshot(
            Request::post("/api/shares")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target": { "type": "single_asset", "asset_id": asset_id },
                        "title": "HTTP OTP 2FA Share",
                        "access_policy": {
                            "type": "email_otp",
                            "allowed_emails": ["partner@ext.test"],
                            "allowed_domains": []
                        },
                        "passphrase": "SecondFactor2026!",
                        "expiration_policy": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::CREATED);
    let share_token = body_json(share_resp).await["token"].as_str().unwrap().to_owned();

    // 3. Unauthenticated /info reports requires_email_otp=true, requires_authentication=false, assets=[]
    let info_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/info"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);
    let info_json = body_json(info_resp).await;
    assert_eq!(info_json["requires_email_otp"], true);
    assert_eq!(info_json["requires_authentication"], false);
    assert_eq!(info_json["otp_verified"], false);
    assert_eq!(info_json["assets"].as_array().unwrap().len(), 0);

    // 4. CSRF required on /otp/request
    let no_csrf = app
        .clone()
        .oneshot(
            Request::post(format!("/api/shares/{share_token}/otp/request"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": "partner@ext.test" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 5. Anti-enumeration: outsider and allowed email get identical 200 JSON payload
    let outsider_req = app
        .clone()
        .oneshot(
            Request::post(format!("/api/shares/{share_token}/otp/request"))
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": "eve@outsider.test" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(outsider_req.status(), StatusCode::OK);
    let outsider_body = body_json(outsider_req).await;

    let partner_req = app
        .clone()
        .oneshot(
            Request::post(format!("/api/shares/{share_token}/otp/request"))
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": "partner@ext.test" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(partner_req.status(), StatusCode::OK);
    let partner_body = body_json(partner_req).await;
    assert_eq!(outsider_body, partner_body);
    assert_eq!(partner_body["sent"], true);

    // 6. Verify OTP sets HttpOnly SameSite=Lax Path=/api/shares/{token} cookie and keeps assets gated on passphrase
    let verify_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/shares/{share_token}/otp/verify"))
                .header("x-distribuk-csrf", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": "partner@ext.test", "code": "314159" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(verify_resp.status(), StatusCode::OK);
    let set_cookie = verify_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.starts_with("distribuk_otp_grant="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains(&format!("Path=/api/shares/{share_token}")));
    let otp_cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

    let verify_json = body_json(verify_resp).await;
    assert_eq!(verify_json["otp_verified"], true);
    assert_eq!(verify_json["otp_verified_email"], "partner@ext.test");
    assert_eq!(verify_json["requires_passphrase"], true);
    assert_eq!(verify_json["passphrase_verified"], false);
    assert_eq!(verify_json["assets"].as_array().unwrap().len(), 0);

    // 7. Download without passphrase -> 401 PASSPHRASE_REQUIRED; with OTP cookie + passphrase -> 200 OK
    let dl_no_pw = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download/{asset_id}"))
                .header(header::COOKIE, &otp_cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_no_pw.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(dl_no_pw).await["error"]["code"], "PASSPHRASE_REQUIRED");

    let dl_ok = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download/{asset_id}"))
                .header(header::COOKIE, &otp_cookie_pair)
                .header("x-share-passphrase", "SecondFactor2026!")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_ok.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(dl_ok.into_body(), usize::MAX).await.unwrap();
    assert_eq!(body_bytes.as_ref(), b"OTP-HTTP-SECRET-CONTENT");
}

#[tokio::test]
async fn asset_preview_csp_dto_magic_byte_header_and_burn_after_read_guardrails() {
    let app = build_test_app(RateLimitConfig::default(), false);
    let (cookie, csrf) = login_with_csrf(&app, "ok-code").await;

    // 1. Verify hardened CSP header includes blob: for img/media/frame + object-src 'none'
    //    while strictly preserving script-src 'self' and frame-ancestors 'none'.
    let home = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let csp = home
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'"), "CSP must lock script-src to 'self': {csp}");
    assert!(!csp.contains("script-src 'self' blob:"), "script-src must never allow blob:");
    assert!(csp.contains("img-src 'self' https: data: blob:"), "CSP img-src: {csp}");
    assert!(csp.contains("media-src 'self' blob:"), "CSP media-src: {csp}");
    assert!(csp.contains("frame-src blob:"), "CSP frame-src: {csp}");
    assert!(csp.contains("object-src 'none'"), "CSP object-src: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP frame-ancestors: {csp}");
    assert!(csp.contains("base-uri 'self'"), "CSP base-uri: {csp}");
    assert!(csp.contains("form-action 'self'"), "CSP form-action: {csp}");

    // Helper to upload multipart bytes with explicit content type
    let upload_file = |app: axum::Router,
                       cookie: String,
                       csrf: String,
                       filename: &'static str,
                       mime: &'static str,
                       bytes: &'static [u8]| async move {
        let boundary = "----DistribukPreviewTestBoundary";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let resp = app
            .oneshot(
                Request::post("/api/assets")
                    .header(header::COOKIE, cookie)
                    .header("x-distribuk-csrf", "1")
                    .header("x-csrf-token", csrf)
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        body_json(resp).await
    };

    // 2. Upload valid PNG, spoofed HTML-as-PDF polyglot, active HTML XSS, active SVG XSS, and .bin
    let png_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "valid.png",
        "image/png",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01",
    )
    .await;
    assert_eq!(png_json["preview"]["supported"], true);
    assert_eq!(png_json["preview"]["kind"], "image");

    let spoofed_pdf_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "spoofed.pdf",
        "application/pdf",
        b"<html><script>alert(1)</script>%PDF-1.4\n",
    )
    .await;
    assert_eq!(spoofed_pdf_json["preview"]["supported"], true);
    assert_eq!(spoofed_pdf_json["preview"]["kind"], "pdf");

    let html_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "report.html",
        "text/html",
        b"<!doctype html><h1>Sandboxed</h1><script>window.__xss=1</script>",
    )
    .await;
    assert_eq!(html_json["preview"]["supported"], true);
    assert_eq!(html_json["preview"]["kind"], "sandboxed_html");

    let xhtml_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "xss.xhtml",
        "application/xhtml+xml",
        b"<html xmlns='http://www.w3.org/1999/xhtml'><script>window.__xss=1</script></html>",
    )
    .await;
    assert_eq!(xhtml_json["preview"]["supported"], false);
    assert_eq!(xhtml_json["preview"]["kind"], "none");
    assert_eq!(xhtml_json["preview"]["reason"], "active_content_blocked");

    let svg_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "xss.svg",
        "image/svg+xml",
        b"<svg onload='window.__xss=1'></svg>",
    )
    .await;
    assert_eq!(svg_json["preview"]["supported"], false);
    assert_eq!(svg_json["preview"]["reason"], "active_content_blocked");

    let bin_json = upload_file(
        app.clone(),
        cookie.clone(),
        csrf.clone(),
        "fw.bin",
        "application/octet-stream",
        &[0xDE, 0xAD, 0xBE, 0xEF],
    )
    .await;
    assert_eq!(bin_json["preview"]["supported"], false);
    assert_eq!(bin_json["preview"]["reason"], "unsupported_mime_type");

    // 3. Owner download emits X-Distribuk-Preview-Verified: 1 for valid PNG and 0 for spoofed HTML-as-PDF
    //    while keeping Content-Disposition: attachment & X-Content-Type-Options: nosniff.
    let png_id = png_json["id"].as_str().unwrap();
    let png_dl = app
        .clone()
        .oneshot(
            Request::get(format!("/api/assets/{png_id}/download"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(png_dl.status(), StatusCode::OK);
    assert_eq!(png_dl.headers().get("x-distribuk-preview-verified").unwrap(), "1");
    assert_eq!(png_dl.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(png_dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("attachment;"));
    assert_eq!(png_dl.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    // Non-owner MUST be blocked with 403 Forbidden from downloading/previewing owner asset
    let other_cookie = login_with_code(&app, "non-admin-code").await;
    let foreign_dl = app
        .clone()
        .oneshot(
            Request::get(format!("/api/assets/{png_id}/download"))
                .header(header::COOKIE, &other_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(foreign_dl.status(), StatusCode::FORBIDDEN);

    // Valid UTF-8 text/html download emits X-Distribuk-Preview-Verified: 1 while STILL
    // enforcing Content-Disposition: attachment + X-Content-Type-Options: nosniff + no-store.
    let html_dl = app
        .clone()
        .oneshot(
            Request::get(format!("/api/assets/{}/download", html_json["id"].as_str().unwrap()))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_dl.status(), StatusCode::OK);
    assert_eq!(html_dl.headers().get("x-distribuk-preview-verified").unwrap(), "1");
    assert_eq!(html_dl.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert!(html_dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("attachment;"));
    assert_eq!(html_dl.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    // Active XHTML, SVG, and opaque binary downloads MUST emit X-Distribuk-Preview-Verified: 0
    for blocked_id in [
        xhtml_json["id"].as_str().unwrap(),
        svg_json["id"].as_str().unwrap(),
        bin_json["id"].as_str().unwrap(),
    ] {
        let blocked_dl = app
            .clone()
            .oneshot(
                Request::get(format!("/api/assets/{blocked_id}/download"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_dl.status(), StatusCode::OK);
        assert_eq!(blocked_dl.headers().get("x-distribuk-preview-verified").unwrap(), "0");
        assert_eq!(blocked_dl.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    }

    let spoofed_id = spoofed_pdf_json["id"].as_str().unwrap();
    let spoofed_dl = app
        .clone()
        .oneshot(
            Request::get(format!("/api/assets/{spoofed_id}/download"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spoofed_dl.status(), StatusCode::OK);
    assert_eq!(
        spoofed_dl.headers().get("x-distribuk-preview-verified").unwrap(),
        "0",
        "HTML-prepended %PDF- polyglot must fail magic-byte verification header"
    );

    // 4. Burn-After-Read share exposes `preview` capability in PublicShareInfo and strictly exhausts after 1 fetch
    let share_resp = app
        .clone()
        .oneshot(
            Request::post("/api/shares")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target": { "type": "single_asset", "asset_id": png_id },
                        "title": "Burn Preview PNG",
                        "access_policy": { "type": "public_link" },
                        "expiration_policy": { "max_downloads": 1 }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(share_resp.status(), StatusCode::CREATED);
    let share_token = body_json(share_resp).await["token"].as_str().unwrap().to_owned();

    let info_resp = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/info"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);
    let info_json = body_json(info_resp).await;
    assert_eq!(info_json["assets"][0]["preview"]["supported"], true);
    assert_eq!(info_json["assets"][0]["preview"]["kind"], "image");

    let dl1 = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download/{png_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl1.status(), StatusCode::OK);
    assert_eq!(dl1.headers().get("x-distribuk-preview-verified").unwrap(), "1");

    let dl2 = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{share_token}/download/{png_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl2.status(), StatusCode::GONE);

    // 5. Passphrase-locked share MUST hide assets & preview metadata until passphrase is verified
    let locked_share_resp = app
        .clone()
        .oneshot(
            Request::post("/api/shares")
                .header(header::COOKIE, &cookie)
                .header("x-distribuk-csrf", "1")
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "target": { "type": "single_asset", "asset_id": png_id },
                        "title": "Locked Preview PNG",
                        "access_policy": { "type": "public_link" },
                        "passphrase": "PreviewLock2026!",
                        "expiration_policy": {}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_share_resp.status(), StatusCode::CREATED);
    let locked_token = body_json(locked_share_resp).await["token"].as_str().unwrap().to_owned();
    let locked_info = app
        .clone()
        .oneshot(
            Request::get(format!("/api/shares/{locked_token}/info"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_info.status(), StatusCode::OK);
    let locked_json = body_json(locked_info).await;
    assert_eq!(locked_json["requires_passphrase"], true);
    assert_eq!(locked_json["assets"].as_array().unwrap().len(), 0);
}
