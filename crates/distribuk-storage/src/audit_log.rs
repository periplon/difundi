use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use distribuk_application::audit_helpers::{
    build_signed_proof_bundle, compute_audit_entry_hash, format_audit_csv,
};
use distribuk_application::{
    AppResult, ApplicationError, AuditLogPort, ClockPort, CryptoPort, IdGeneratorPort, PqSignature,
};
use distribuk_domain::{
    AuditEntry, AuditEntryDraft, AuditEntryId, AuditPage, AuditQueryFilter,
    AuditVerificationError, AuditVerificationReport, CanonicalAuditPayload, Sha256Hex,
    SignedAuditProofBundle,
};
use serde::{Deserialize, Serialize};

use crate::atomic_io::{
    atomic_write_file, ensure_dir, lock_exclusive, lock_shared, read_file_optional,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditHead {
    last_sequence: u64,
    last_hash: Sha256Hex,
}

impl Default for AuditHead {
    fn default() -> Self {
        Self {
            last_sequence: 0,
            last_hash: Sha256Hex::zero(),
        }
    }
}

/// Append-only, hash-chained, ML-DSA-65-signed, PQ-encrypted plain-file audit log.
pub struct EncryptedFileAuditLog {
    data_dir: PathBuf,
    crypto: Arc<dyn CryptoPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
}

impl EncryptedFileAuditLog {
    pub fn new(
        data_dir: impl Into<PathBuf>,
        crypto: Arc<dyn CryptoPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
    ) -> AppResult<Self> {
        let data_dir = data_dir.into();
        ensure_dir(&data_dir, true)?;
        ensure_dir(&data_dir.join("locks"), true)?;
        ensure_dir(&data_dir.join("audit"), true)?;
        ensure_dir(&data_dir.join("audit").join("entries"), true)?;
        Ok(Self {
            data_dir,
            crypto,
            clock,
            ids,
        })
    }

    fn lock_path(&self) -> PathBuf {
        self.data_dir.join("locks").join("audit.lock")
    }

    fn head_path(data_dir: &Path) -> PathBuf {
        data_dir.join("audit").join("head.audit.enc")
    }

    fn entries_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("audit").join("entries")
    }

    fn entry_path(data_dir: &Path, sequence: u64) -> PathBuf {
        Self::entries_dir(data_dir).join(format!("{sequence:012}.audit.enc"))
    }

    fn head_aad() -> &'static [u8] {
        b"distribuk:v1:audit:head"
    }

    fn entry_aad(sequence: u64) -> Vec<u8> {
        format!("distribuk:v1:audit:{sequence}").into_bytes()
    }

    fn read_head(data_dir: &Path, crypto: &dyn CryptoPort) -> AppResult<Option<AuditHead>> {
        let path = Self::head_path(data_dir);
        let Some(enc) = read_file_optional(&path)? else {
            return Ok(None);
        };
        let pt = crypto.decrypt_envelope(&enc, Self::head_aad())?;
        let head = serde_json::from_slice(&pt)
            .map_err(|e| ApplicationError::Storage(format!("deserialize audit head: {e}")))?;
        Ok(Some(head))
    }

    fn write_head(data_dir: &Path, crypto: &dyn CryptoPort, head: &AuditHead) -> AppResult<()> {
        let json = serde_json::to_vec(head)
            .map_err(|e| ApplicationError::Storage(format!("serialize audit head: {e}")))?;
        let enc = crypto.encrypt_envelope(&json, Self::head_aad())?;
        atomic_write_file(&Self::head_path(data_dir), &enc)
    }

    fn read_entry(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
        sequence: u64,
    ) -> AppResult<Option<AuditEntry>> {
        let path = Self::entry_path(data_dir, sequence);
        let Some(enc) = read_file_optional(&path)? else {
            return Ok(None);
        };
        let pt = crypto.decrypt_envelope(&enc, &Self::entry_aad(sequence))?;
        let entry = serde_json::from_slice(&pt)
            .map_err(|e| ApplicationError::Storage(format!("deserialize audit entry {sequence}: {e}")))?;
        Ok(Some(entry))
    }

    fn scan_sequence_files(data_dir: &Path) -> AppResult<(Vec<u64>, Vec<String>)> {
        let mut seqs = Vec::new();
        let mut unexpected = Vec::new();
        let dir = Self::entries_dir(data_dir);
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((seqs, unexpected)),
            Err(e) => {
                return Err(ApplicationError::Storage(format!(
                    "read_dir {}: {e}",
                    dir.display()
                )));
            }
        };

        for item in entries {
            let item = item.map_err(|e| {
                ApplicationError::Storage(format!("read audit entries dir: {e}"))
            })?;
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                unexpected.push("<non-utf8 filename>".into());
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if let Some(stem) = name.strip_suffix(".audit.enc")
                && stem.len() == 12
                && let Ok(seq) = stem.parse::<u64>()
                && seq >= 1
            {
                seqs.push(seq);
            } else {
                unexpected.push(name);
            }
        }
        seqs.sort_unstable();
        Ok((seqs, unexpected))
    }

    fn load_all_entries_chronological(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
    ) -> AppResult<Vec<AuditEntry>> {
        let (seqs, _) = Self::scan_sequence_files(data_dir)?;
        let mut entries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            if let Some(entry) = Self::read_entry(data_dir, crypto, seq)? {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    fn verify_chain_sync(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
    ) -> AppResult<AuditVerificationReport> {
        let mut errors = Vec::new();
        let (file_seqs, unexpected_files) = Self::scan_sequence_files(data_dir)?;
        for name in unexpected_files {
            errors.push(AuditVerificationError {
                sequence: None,
                reason: format!("unexpected file in audit entries directory: {name}"),
            });
        }

        let head = match Self::read_head(data_dir, crypto) {
            Ok(h) => h,
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: None,
                    reason: format!("failed to decrypt/parse head.audit.enc: {err}"),
                });
                None
            }
        };

        let highest_file_seq = file_seqs.last().copied().unwrap_or(0);
        let head_seq = head.as_ref().map(|h| h.last_sequence).unwrap_or(0);
        let expected_total = highest_file_seq.max(head_seq);

        if expected_total == 0 {
            if let Some(ref h) = head
                && h.last_hash != Sha256Hex::zero()
            {
                errors.push(AuditVerificationError {
                    sequence: Some(0),
                    reason: "genesis audit head last_hash is not all zeros".into(),
                });
            }
            return Ok(AuditVerificationReport {
                valid: errors.is_empty(),
                entries_verified: 0,
                signer_key_id: crypto.signing_key_id(),
                ml_dsa_65_public_key_b64: crypto.signing_public_key_b64(),
                first_sequence: None,
                last_sequence: None,
                errors,
            });
        }

        let pub_key = crypto.signing_public_key_bytes();
        let expected_signer_key_id = crypto.signing_key_id();
        let mut expected_prev = Sha256Hex::zero();
        let mut verified_count = 0u64;
        let mut first_sequence = None;
        let mut last_sequence = None;

        for seq in 1..=expected_total {
            let entry = match Self::read_entry(data_dir, crypto, seq) {
                Ok(Some(e)) => e,
                Ok(None) => {
                    errors.push(AuditVerificationError {
                        sequence: Some(seq),
                        reason: format!("missing audit entry file for sequence {seq}"),
                    });
                    continue;
                }
                Err(err) => {
                    errors.push(AuditVerificationError {
                        sequence: Some(seq),
                        reason: format!("failed to decrypt/parse audit entry {seq}: {err}"),
                    });
                    continue;
                }
            };

            if first_sequence.is_none() {
                first_sequence = Some(entry.sequence);
            }
            last_sequence = Some(entry.sequence);

            let mut entry_valid = true;
            if entry.sequence != seq {
                entry_valid = false;
                errors.push(AuditVerificationError {
                    sequence: Some(seq),
                    reason: format!(
                        "sequence number mismatch: file expects {seq}, payload has {}",
                        entry.sequence
                    ),
                });
            }
            if entry.signer_key_id != expected_signer_key_id {
                entry_valid = false;
                errors.push(AuditVerificationError {
                    sequence: Some(seq),
                    reason: format!(
                        "signer_key_id mismatch at sequence {seq}: expected {}, found {}",
                        expected_signer_key_id, entry.signer_key_id
                    ),
                });
            }
            if entry.prev_hash != expected_prev {
                entry_valid = false;
                errors.push(AuditVerificationError {
                    sequence: Some(seq),
                    reason: format!(
                        "prev_hash linkage broken at sequence {seq}: expected {}, found {}",
                        expected_prev, entry.prev_hash
                    ),
                });
            }

            match compute_audit_entry_hash(crypto, &entry.to_canonical_payload()) {
                Ok((hash_bytes, recomputed_hex)) => {
                    if recomputed_hex != entry.entry_hash {
                        entry_valid = false;
                        errors.push(AuditVerificationError {
                            sequence: Some(seq),
                            reason: format!("entry_hash tampered at sequence {seq}"),
                        });
                    }
                    match STANDARD.decode(&entry.signature_b64) {
                        Ok(sig_bytes) => {
                            let sig = PqSignature {
                                algorithm: entry.signature_alg.clone(),
                                signature_bytes: sig_bytes,
                                signature_b64: entry.signature_b64.clone(),
                                signer_key_id: entry.signer_key_id.clone(),
                            };
                            match crypto.verify_pq(&hash_bytes, &sig, &pub_key) {
                                Ok(true) => {}
                                Ok(false) => {
                                    entry_valid = false;
                                    errors.push(AuditVerificationError {
                                        sequence: Some(seq),
                                        reason: format!(
                                            "ML-DSA-65 signature verification failed at sequence {seq}"
                                        ),
                                    });
                                }
                                Err(err) => {
                                    entry_valid = false;
                                    errors.push(AuditVerificationError {
                                        sequence: Some(seq),
                                        reason: format!(
                                            "ML-DSA-65 verification error at sequence {seq}: {err}"
                                        ),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            entry_valid = false;
                            errors.push(AuditVerificationError {
                                sequence: Some(seq),
                                reason: format!(
                                    "invalid base64 signature at sequence {seq}: {err}"
                                ),
                            });
                        }
                    }
                }
                Err(err) => {
                    entry_valid = false;
                    errors.push(AuditVerificationError {
                        sequence: Some(seq),
                        reason: format!("failed to compute canonical hash at sequence {seq}: {err}"),
                    });
                }
            }

            expected_prev = entry.entry_hash.clone();
            if entry_valid {
                verified_count += 1;
            }
        }

        if let Some(h) = head {
            if h.last_sequence != expected_total {
                errors.push(AuditVerificationError {
                    sequence: Some(h.last_sequence),
                    reason: format!(
                        "audit head sequence ({}) does not match entries count ({expected_total})",
                        h.last_sequence
                    ),
                });
            }
            if h.last_hash != expected_prev {
                errors.push(AuditVerificationError {
                    sequence: Some(h.last_sequence),
                    reason: "audit head last_hash does not match latest entry_hash".into(),
                });
            }
        } else {
            errors.push(AuditVerificationError {
                sequence: None,
                reason: "head.audit.enc is missing while audit entries exist".into(),
            });
        }

        Ok(AuditVerificationReport {
            valid: errors.is_empty(),
            entries_verified: verified_count,
            signer_key_id: crypto.signing_key_id(),
            ml_dsa_65_public_key_b64: crypto.signing_public_key_b64(),
            first_sequence,
            last_sequence,
            errors,
        })
    }

    async fn run_blocking<F, T>(f: F) -> AppResult<T>
    where
        F: FnOnce() -> AppResult<T> + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| ApplicationError::Internal(format!("blocking audit task failed: {e}")))?
    }
}

#[async_trait]
impl AuditLogPort for EncryptedFileAuditLog {
    async fn append(&self, draft: AuditEntryDraft) -> AppResult<AuditEntry> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);
        let clock = Arc::clone(&self.clock);
        let ids = Arc::clone(&self.ids);

        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let head = Self::read_head(&data_dir, crypto.as_ref())?.unwrap_or_default();
            let sequence = head.last_sequence.checked_add(1).ok_or_else(|| {
                ApplicationError::Internal("audit sequence counter overflow".into())
            })?;
            let next_entry_path = Self::entry_path(&data_dir, sequence);
            if next_entry_path.exists() {
                return Err(ApplicationError::Conflict(format!(
                    "refusing to overwrite existing orphaned audit entry at sequence {sequence}"
                )));
            }

            let entry_id = AuditEntryId::from_uuid(ids.new_uuid());
            let timestamp = clock.now();
            let payload = CanonicalAuditPayload {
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
                prev_hash: head.last_hash.clone(),
            };

            let (hash_bytes, entry_hash) = compute_audit_entry_hash(crypto.as_ref(), &payload)?;
            let sig = crypto.sign_pq(&hash_bytes)?;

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
                prev_hash: head.last_hash,
                entry_hash: entry_hash.clone(),
                signature_alg: sig.algorithm,
                signature_b64: sig.signature_b64,
                signer_key_id: sig.signer_key_id,
            };

            let entry_json = serde_json::to_vec(&entry)
                .map_err(|e| ApplicationError::Storage(format!("serialize audit entry: {e}")))?;
            let entry_enc = crypto.encrypt_envelope(&entry_json, &Self::entry_aad(sequence))?;
            atomic_write_file(&Self::entry_path(&data_dir, sequence), &entry_enc)?;

            let next_head = AuditHead {
                last_sequence: sequence,
                last_hash: entry_hash,
            };
            Self::write_head(&data_dir, crypto.as_ref(), &next_head)?;
            Ok(entry)
        })
        .await
    }

    async fn query(&self, filter: AuditQueryFilter) -> AppResult<AuditPage> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let all = Self::load_all_entries_chronological(&data_dir, crypto.as_ref())?;
            // Return newest-first for dashboard/API browsing
            let matched: Vec<AuditEntry> = all
                .into_iter()
                .rev()
                .filter(|e| filter.matches(e))
                .collect();
            let total = matched.len() as u64;
            let entries = matched
                .into_iter()
                .skip(filter.offset)
                .take(filter.limit)
                .collect();
            Ok(AuditPage {
                entries,
                total,
                signer_key_id: crypto.signing_key_id(),
            })
        })
        .await
    }

    async fn verify_chain(&self) -> AppResult<AuditVerificationReport> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::verify_chain_sync(&data_dir, crypto.as_ref())
        })
        .await
    }

    async fn export_proof_bundle(
        &self,
        filter: AuditQueryFilter,
    ) -> AppResult<SignedAuditProofBundle> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);
        let clock = Arc::clone(&self.clock);

        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let report = Self::verify_chain_sync(&data_dir, crypto.as_ref())?;
            let all = Self::load_all_entries_chronological(&data_dir, crypto.as_ref())?;
            let entries: Vec<AuditEntry> = all
                .into_iter()
                .filter(|e| filter.matches(e))
                .collect();
            build_signed_proof_bundle(crypto.as_ref(), clock.now(), report.valid, entries)
        })
        .await
    }

    async fn export_csv(&self, filter: AuditQueryFilter) -> AppResult<String> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let all = Self::load_all_entries_chronological(&data_dir, crypto.as_ref())?;
            let entries: Vec<AuditEntry> = all
                .into_iter()
                .filter(|e| filter.matches(e))
                .collect();
            Ok(format_audit_csv(&entries))
        })
        .await
    }
}
