use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration, Utc};
use distribuk_application::audit_helpers::{
    build_signed_proof_bundle, compute_audit_checkpoint_hash, compute_audit_entry_hash,
    compute_segment_entries_digest, format_audit_csv,
};
use distribuk_application::{
    AppResult, ApplicationError, AuditArchivePort, AuditArchiveRunOptions,
    AuditArchiveStoragePort, AuditLogPort, AuditSegmentPutOptions, ClockPort,
    ConditionalPutOutcome, CryptoPort, IdGeneratorPort, PqSignature,
};
use distribuk_domain::{
    AUDIT_CHECKPOINT_FORMAT_VERSION, AUDIT_SEGMENT_FORMAT_VERSION, AuditArchiveResult, AuditEntry,
    AuditEntryDraft, AuditEntryId, AuditPage, AuditQueryFilter, AuditSegmentCheckpoint,
    AuditVerificationDepth, AuditVerificationError, AuditVerificationReport,
    CanonicalAuditCheckpointPayload, CanonicalAuditPayload, MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES,
    SealedAuditSegment, Sha256Hex, SignedAuditProofBundle, audit_segment_key,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::atomic_io::{
    atomic_write_file, ensure_dir, lock_exclusive, lock_shared, read_file_optional,
    remove_file_if_exists,
};

/// Soft plaintext byte budget during segment selection so serialized JSON + PQ envelope
/// overhead stays comfortably under `MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES` (32 MiB).
const SEALED_SEGMENT_PLAINTEXT_BUDGET_BYTES: usize = 28 * 1024 * 1024;

const PENDING_ARCHIVE_FORMAT_VERSION: u8 = 1;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditCheckpointStore {
    version: u8,
    checkpoints: Vec<AuditSegmentCheckpoint>,
}

impl Default for AuditCheckpointStore {
    fn default() -> Self {
        Self {
            version: AUDIT_CHECKPOINT_FORMAT_VERSION,
            checkpoints: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingAuditArchive {
    version: u8,
    from_sequence: u64,
    to_sequence: u64,
    segment_key: String,
    segment_ciphertext_sha256: Sha256Hex,
    segment_ciphertext_bytes: u64,
    entries_digest_sha256: Sha256Hex,
    sealed_at: DateTime<Utc>,
}

struct LocalVerificationSnapshot {
    report: AuditVerificationReport,
    checkpoints: Vec<AuditSegmentCheckpoint>,
    checkpoints_valid: bool,
    hot_entries_verified: u64,
}

/// Append-only, hash-chained, ML-DSA-65-signed, PQ-encrypted plain-file audit log
/// with optional crash-safe hot/cold S3/Tigris segment archival.
pub struct EncryptedFileAuditLog {
    data_dir: PathBuf,
    crypto: Arc<dyn CryptoPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    archive_storage: Option<Arc<dyn AuditArchiveStoragePort>>,
    archive_mutex: Arc<AsyncMutex<()>>,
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
            archive_storage: None,
            archive_mutex: Arc::new(AsyncMutex::new(())),
        })
    }

    /// Attaches a cold S3/Tigris object storage adapter for segmented archival, deep chain
    /// verification, and historical archived queries/exports.
    pub fn with_archive_storage(
        mut self,
        archive_storage: Arc<dyn AuditArchiveStoragePort>,
    ) -> Self {
        self.archive_storage = Some(archive_storage);
        self
    }

    fn lock_path(&self) -> PathBuf {
        self.data_dir.join("locks").join("audit.lock")
    }

    fn archive_lock_path(&self) -> PathBuf {
        self.data_dir.join("locks").join("audit_archive.lock")
    }

    fn head_path(data_dir: &Path) -> PathBuf {
        data_dir.join("audit").join("head.audit.enc")
    }

    fn checkpoints_path(data_dir: &Path) -> PathBuf {
        data_dir.join("audit").join("checkpoints.audit.enc")
    }

    fn pending_archive_path(data_dir: &Path) -> PathBuf {
        data_dir.join("audit").join("pending_archive.audit.enc")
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

    fn checkpoints_aad() -> &'static [u8] {
        b"distribuk:v1:audit:checkpoints"
    }

    fn pending_archive_aad() -> &'static [u8] {
        b"distribuk:v1:audit:pending_archive"
    }

    fn entry_aad(sequence: u64) -> Vec<u8> {
        format!("distribuk:v1:audit:{sequence}").into_bytes()
    }

    fn segment_aad(from_sequence: u64, to_sequence: u64) -> Vec<u8> {
        format!("distribuk:v1:audit:segment:{from_sequence}-{to_sequence}").into_bytes()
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

    fn read_checkpoints(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
    ) -> AppResult<AuditCheckpointStore> {
        let path = Self::checkpoints_path(data_dir);
        let Some(enc) = read_file_optional(&path)? else {
            return Ok(AuditCheckpointStore::default());
        };
        let pt = crypto.decrypt_envelope(&enc, Self::checkpoints_aad())?;
        let store: AuditCheckpointStore = serde_json::from_slice(&pt).map_err(|e| {
            ApplicationError::Storage(format!("deserialize audit checkpoints: {e}"))
        })?;
        if store.version != AUDIT_CHECKPOINT_FORMAT_VERSION {
            return Err(ApplicationError::IntegrityMismatch(format!(
                "unsupported audit checkpoint store version {}",
                store.version
            )));
        }
        Ok(store)
    }

    fn write_checkpoints(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
        store: &AuditCheckpointStore,
    ) -> AppResult<()> {
        let json = serde_json::to_vec(store)
            .map_err(|e| ApplicationError::Storage(format!("serialize audit checkpoints: {e}")))?;
        let enc = crypto.encrypt_envelope(&json, Self::checkpoints_aad())?;
        atomic_write_file(&Self::checkpoints_path(data_dir), &enc)
    }

    fn read_pending_archive(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
    ) -> AppResult<Option<PendingAuditArchive>> {
        let path = Self::pending_archive_path(data_dir);
        let Some(enc) = read_file_optional(&path)? else {
            return Ok(None);
        };
        let pt = crypto.decrypt_envelope(&enc, Self::pending_archive_aad())?;
        let pending: PendingAuditArchive = serde_json::from_slice(&pt).map_err(|e| {
            ApplicationError::Storage(format!("deserialize pending audit archive: {e}"))
        })?;
        if pending.version != PENDING_ARCHIVE_FORMAT_VERSION {
            return Err(ApplicationError::IntegrityMismatch(format!(
                "unsupported pending audit archive version {}",
                pending.version
            )));
        }
        Ok(Some(pending))
    }

    fn write_pending_archive(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
        pending: &PendingAuditArchive,
    ) -> AppResult<()> {
        let json = serde_json::to_vec(pending).map_err(|e| {
            ApplicationError::Storage(format!("serialize pending audit archive: {e}"))
        })?;
        let enc = crypto.encrypt_envelope(&json, Self::pending_archive_aad())?;
        atomic_write_file(&Self::pending_archive_path(data_dir), &enc)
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
        let entry = serde_json::from_slice(&pt).map_err(|e| {
            ApplicationError::Storage(format!("deserialize audit entry {sequence}: {e}"))
        })?;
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
            let item = item
                .map_err(|e| ApplicationError::Storage(format!("read audit entries dir: {e}")))?;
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

    /// Loads hot local entries strictly above `after_sequence` in ascending sequence order.
    fn load_hot_entries_chronological(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
        after_sequence: u64,
    ) -> AppResult<Vec<AuditEntry>> {
        let (seqs, _) = Self::scan_sequence_files(data_dir)?;
        let mut out = Vec::with_capacity(seqs.len());
        for seq in seqs {
            if seq <= after_sequence {
                continue;
            }
            if let Some(entry) = Self::read_entry(data_dir, crypto, seq)? {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Verifies a single audit entry's sequence, signer key ID, `prev_hash`, canonical SHA-256
    /// `entry_hash`, and ML-DSA-65 signature. Returns `true` if all checks passed.
    fn verify_single_entry(
        entry: &AuditEntry,
        expected_seq: u64,
        expected_prev: &Sha256Hex,
        expected_signer_key_id: &str,
        pub_key: &[u8],
        crypto: &dyn CryptoPort,
        errors: &mut Vec<AuditVerificationError>,
    ) -> bool {
        let mut entry_valid = true;

        if entry.sequence != expected_seq {
            errors.push(AuditVerificationError {
                sequence: Some(expected_seq),
                reason: format!(
                    "entry sequence mismatch: expected {expected_seq}, got {}",
                    entry.sequence
                ),
            });
            entry_valid = false;
        }
        if entry.signer_key_id != expected_signer_key_id {
            errors.push(AuditVerificationError {
                sequence: Some(expected_seq),
                reason: format!(
                    "signer_key_id mismatch: expected {}, got {}",
                    expected_signer_key_id, entry.signer_key_id
                ),
            });
            entry_valid = false;
        }
        if &entry.prev_hash != expected_prev {
            errors.push(AuditVerificationError {
                sequence: Some(expected_seq),
                reason: format!(
                    "hash chain broken at sequence {expected_seq}: prev_hash does not match predecessor"
                ),
            });
            entry_valid = false;
        }

        match compute_audit_entry_hash(crypto, &entry.to_canonical_payload()) {
            Ok((hash_bytes, recomputed_hex)) => {
                if recomputed_hex != entry.entry_hash {
                    errors.push(AuditVerificationError {
                        sequence: Some(expected_seq),
                        reason: format!(
                            "canonical SHA-256 entry_hash mismatch at sequence {expected_seq}"
                        ),
                    });
                    entry_valid = false;
                }
                match STANDARD.decode(&entry.signature_b64) {
                    Ok(sig_bytes) => {
                        let sig = PqSignature {
                            algorithm: entry.signature_alg.clone(),
                            signature_bytes: sig_bytes,
                            signature_b64: entry.signature_b64.clone(),
                            signer_key_id: entry.signer_key_id.clone(),
                        };
                        match crypto.verify_pq(&hash_bytes, &sig, pub_key) {
                            Ok(true) => {}
                            Ok(false) => {
                                errors.push(AuditVerificationError {
                                    sequence: Some(expected_seq),
                                    reason: format!(
                                        "ML-DSA-65 signature invalid at sequence {expected_seq}"
                                    ),
                                });
                                entry_valid = false;
                            }
                            Err(err) => {
                                errors.push(AuditVerificationError {
                                    sequence: Some(expected_seq),
                                    reason: format!(
                                        "ML-DSA-65 verification error at sequence {expected_seq}: {err}"
                                    ),
                                });
                                entry_valid = false;
                            }
                        }
                    }
                    Err(err) => {
                        errors.push(AuditVerificationError {
                            sequence: Some(expected_seq),
                            reason: format!(
                                "invalid signature base64 at sequence {expected_seq}: {err}"
                            ),
                        });
                        entry_valid = false;
                    }
                }
            }
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: Some(expected_seq),
                    reason: format!("compute canonical entry hash failed: {err}"),
                });
                entry_valid = false;
            }
        }

        entry_valid
    }

    /// Verifies a slice of signed checkpoints for 1-based contiguity, genesis anchor,
    /// `prev_checkpoint_hash`, `prev_entry_hash`, canonical SHA-256 `checkpoint_hash`, and
    /// ML-DSA-65 signature. Returns `(checkpoints_verified, last_seq, last_entry_hash, last_cp_hash)`.
    fn verify_checkpoints_slice(
        checkpoints: &[AuditSegmentCheckpoint],
        expected_signer_key_id: &str,
        pub_key: &[u8],
        crypto: &dyn CryptoPort,
        errors: &mut Vec<AuditVerificationError>,
    ) -> (u64, u64, Sha256Hex, Sha256Hex) {
        let mut expected_next_seq: Option<u64> = Some(1);
        let mut expected_prev_cp_hash = Sha256Hex::zero();
        let mut expected_prev_entry_hash = Sha256Hex::zero();
        let mut verified_count: u64 = 0;

        for (idx, cp) in checkpoints.iter().enumerate() {
            let expected_index = (idx as u64) + 1;
            let mut cp_valid = true;

            if cp.version != AUDIT_CHECKPOINT_FORMAT_VERSION {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} has unsupported version {}",
                        cp.version
                    ),
                });
                cp_valid = false;
            }
            if cp.checkpoint_index != expected_index {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint index mismatch: expected {expected_index}, got {}",
                        cp.checkpoint_index
                    ),
                });
                cp_valid = false;
            }
            if expected_next_seq != Some(cp.from_sequence) {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} sequence gap or overlap: expected from_sequence {:?}, got {}",
                        expected_next_seq, cp.from_sequence
                    ),
                });
                cp_valid = false;
            }
            if cp.to_sequence < cp.from_sequence {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} has inverted range {}..={}",
                        cp.from_sequence, cp.to_sequence
                    ),
                });
                cp_valid = false;
            } else {
                let expected_count = cp
                    .to_sequence
                    .checked_sub(cp.from_sequence)
                    .and_then(|d| d.checked_add(1));
                if expected_count != Some(cp.entry_count) {
                    errors.push(AuditVerificationError {
                        sequence: Some(cp.from_sequence),
                        reason: format!(
                            "checkpoint #{expected_index} entry_count mismatch: expected {:?}, got {}",
                            expected_count, cp.entry_count
                        ),
                    });
                    cp_valid = false;
                }
            }
            let expected_key = audit_segment_key(cp.from_sequence, cp.to_sequence);
            if cp.segment_key != expected_key {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} segment_key mismatch: expected {expected_key}, got {}",
                        cp.segment_key
                    ),
                });
                cp_valid = false;
            }
            if cp.segment_ciphertext_bytes == 0 {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!("checkpoint #{expected_index} has zero segment_ciphertext_bytes"),
                });
                cp_valid = false;
            }
            if cp.prev_checkpoint_hash != expected_prev_cp_hash {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} prev_checkpoint_hash does not match predecessor"
                    ),
                });
                cp_valid = false;
            }
            if cp.prev_entry_hash != expected_prev_entry_hash {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} prev_entry_hash does not match predecessor last_entry_hash"
                    ),
                });
                cp_valid = false;
            }
            if cp.signer_key_id != expected_signer_key_id {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "checkpoint #{expected_index} signer_key_id mismatch: expected {expected_signer_key_id}, got {}",
                        cp.signer_key_id
                    ),
                });
                cp_valid = false;
            }

            match compute_audit_checkpoint_hash(crypto, &cp.to_canonical_payload()) {
                Ok((hash_bytes, recomputed_hex)) => {
                    if recomputed_hex != cp.checkpoint_hash {
                        errors.push(AuditVerificationError {
                            sequence: Some(cp.from_sequence),
                            reason: format!(
                                "checkpoint #{expected_index} canonical SHA-256 checkpoint_hash mismatch"
                            ),
                        });
                        cp_valid = false;
                    }
                    match STANDARD.decode(&cp.signature_b64) {
                        Ok(sig_bytes) => {
                            let sig = PqSignature {
                                algorithm: cp.signature_alg.clone(),
                                signature_bytes: sig_bytes,
                                signature_b64: cp.signature_b64.clone(),
                                signer_key_id: cp.signer_key_id.clone(),
                            };
                            match crypto.verify_pq(&hash_bytes, &sig, pub_key) {
                                Ok(true) => {}
                                Ok(false) => {
                                    errors.push(AuditVerificationError {
                                        sequence: Some(cp.from_sequence),
                                        reason: format!(
                                            "checkpoint #{expected_index} ML-DSA-65 signature invalid"
                                        ),
                                    });
                                    cp_valid = false;
                                }
                                Err(err) => {
                                    errors.push(AuditVerificationError {
                                        sequence: Some(cp.from_sequence),
                                        reason: format!(
                                            "checkpoint #{expected_index} ML-DSA-65 verification error: {err}"
                                        ),
                                    });
                                    cp_valid = false;
                                }
                            }
                        }
                        Err(err) => {
                            errors.push(AuditVerificationError {
                                sequence: Some(cp.from_sequence),
                                reason: format!(
                                    "checkpoint #{expected_index} invalid signature base64: {err}"
                                ),
                            });
                            cp_valid = false;
                        }
                    }
                }
                Err(err) => {
                    errors.push(AuditVerificationError {
                        sequence: Some(cp.from_sequence),
                        reason: format!(
                            "checkpoint #{expected_index} canonical hash computation failed: {err}"
                        ),
                    });
                    cp_valid = false;
                }
            }

            if cp_valid {
                verified_count += 1;
            }
            expected_prev_cp_hash = cp.checkpoint_hash.clone();
            expected_prev_entry_hash = cp.last_entry_hash.clone();
            expected_next_seq = cp.to_sequence.checked_add(1);
        }

        let last_seq = checkpoints.last().map(|c| c.to_sequence).unwrap_or(0);
        (
            verified_count,
            last_seq,
            expected_prev_entry_hash,
            expected_prev_cp_hash,
        )
    }

    /// Synchronously verifies local checkpoints, hot local entries, and `head.audit.enc`.
    /// Must be called under `lock_shared(&lock)`.
    fn verify_local_snapshot_sync(
        data_dir: &Path,
        crypto: &dyn CryptoPort,
    ) -> AppResult<LocalVerificationSnapshot> {
        let mut errors = Vec::new();
        let (file_seqs, unexpected) = Self::scan_sequence_files(data_dir)?;
        for bad in unexpected {
            errors.push(AuditVerificationError {
                sequence: None,
                reason: format!("unexpected file in audit/entries directory: {bad}"),
            });
        }

        let checkpoints = match Self::read_checkpoints(data_dir, crypto) {
            Ok(store) => store.checkpoints,
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: None,
                    reason: format!("failed to decrypt or parse checkpoints.audit.enc: {err}"),
                });
                Vec::new()
            }
        };

        let head = match Self::read_head(data_dir, crypto) {
            Ok(h) => h,
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: None,
                    reason: format!("failed to decrypt or parse head.audit.enc: {err}"),
                });
                None
            }
        };

        let expected_signer_key_id = crypto.signing_key_id();
        let pub_key = crypto.signing_public_key_bytes();

        let errors_before_cps = errors.len();
        let (checkpoints_verified, last_cp_seq, mut expected_prev, _last_cp_hash) =
            Self::verify_checkpoints_slice(
                &checkpoints,
                &expected_signer_key_id,
                &pub_key,
                crypto,
                &mut errors,
            );
        let checkpoints_valid = errors.len() == errors_before_cps;

        let head_seq = head.as_ref().map(|h| h.last_sequence).unwrap_or(0);
        if let Some(ref h) = head
            && h.last_sequence < last_cp_seq
        {
            errors.push(AuditVerificationError {
                sequence: Some(h.last_sequence),
                reason: format!(
                    "audit head rollback detected: head sequence ({}) is behind last archived checkpoint ({last_cp_seq})",
                    h.last_sequence
                ),
            });
        }

        // Crash-resume safety: ignore leftover local entry files `seq <= last_cp_seq` if a
        // previous archival run crashed mid-prune after committing `checkpoints.audit.enc`.
        let hot_file_seqs: Vec<u64> = file_seqs
            .into_iter()
            .filter(|&seq| seq > last_cp_seq)
            .collect();

        let expected_total = hot_file_seqs
            .last()
            .copied()
            .unwrap_or(0)
            .max(head_seq)
            .max(last_cp_seq);

        if expected_total == 0 {
            if let Some(ref h) = head
                && (h.last_sequence != 0 || h.last_hash != Sha256Hex::zero())
            {
                errors.push(AuditVerificationError {
                    sequence: Some(h.last_sequence),
                    reason: "head.audit.enc is non-zero while audit log is empty".into(),
                });
            }
            let report = AuditVerificationReport {
                valid: errors.is_empty(),
                entries_verified: 0,
                signer_key_id: expected_signer_key_id,
                ml_dsa_65_public_key_b64: crypto.signing_public_key_b64(),
                first_sequence: None,
                last_sequence: None,
                errors,
                verification_depth: AuditVerificationDepth::Fast,
                deep_verified: false,
                checkpoints_verified,
                archived_segments_count: checkpoints.len() as u64,
                archived_segments_verified: 0,
                hot_entries_verified: 0,
                archived_entries_verified: 0,
                archived_entries_covered: 0,
                last_archived_sequence: None,
            };
            return Ok(LocalVerificationSnapshot {
                report,
                checkpoints,
                checkpoints_valid,
                hot_entries_verified: 0,
            });
        }

        let first_sequence = Some(1);
        let mut last_sequence = if last_cp_seq > 0 {
            Some(last_cp_seq)
        } else {
            None
        };
        let mut hot_verified_count: u64 = 0;

        if expected_total > last_cp_seq {
            match last_cp_seq.checked_add(1) {
                Some(start_seq) => {
                    for seq in start_seq..=expected_total {
                        let entry = match Self::read_entry(data_dir, crypto, seq) {
                            Ok(Some(e)) => e,
                            Ok(None) => {
                                errors.push(AuditVerificationError {
                                    sequence: Some(seq),
                                    reason: format!(
                                        "missing audit entry file for sequence {seq}"
                                    ),
                                });
                                continue;
                            }
                            Err(err) => {
                                errors.push(AuditVerificationError {
                                    sequence: Some(seq),
                                    reason: format!(
                                        "failed to decrypt or parse audit entry {seq}: {err}"
                                    ),
                                });
                                continue;
                            }
                        };

                        let entry_valid = Self::verify_single_entry(
                            &entry,
                            seq,
                            &expected_prev,
                            &expected_signer_key_id,
                            &pub_key,
                            crypto,
                            &mut errors,
                        );
                        last_sequence = Some(entry.sequence);
                        expected_prev = entry.entry_hash.clone();
                        if entry_valid {
                            hot_verified_count += 1;
                        }
                    }
                }
                None => {
                    errors.push(AuditVerificationError {
                        sequence: Some(last_cp_seq),
                        reason: "audit sequence overflow beyond u64::MAX after last checkpoint"
                            .into(),
                    });
                }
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

        let archived_segments_count = checkpoints.len() as u64;
        let archived_entries_covered = if checkpoints_valid { last_cp_seq } else { 0 };
        let last_archived_sequence = (last_cp_seq > 0).then_some(last_cp_seq);

        let report = AuditVerificationReport {
            valid: errors.is_empty(),
            entries_verified: hot_verified_count,
            signer_key_id: expected_signer_key_id,
            ml_dsa_65_public_key_b64: crypto.signing_public_key_b64(),
            first_sequence,
            last_sequence,
            errors,
            verification_depth: AuditVerificationDepth::Fast,
            deep_verified: false,
            checkpoints_verified,
            archived_segments_count,
            archived_segments_verified: 0,
            hot_entries_verified: hot_verified_count,
            archived_entries_verified: 0,
            archived_entries_covered,
            last_archived_sequence,
        };

        Ok(LocalVerificationSnapshot {
            report,
            checkpoints,
            checkpoints_valid,
            hot_entries_verified: hot_verified_count,
        })
    }

    /// Decrypts and verifies a single cold S3 segment against its signed `AuditSegmentCheckpoint`
    /// and running predecessor `running_prev`. Returns `(decrypted_entries, entries_verified, next_prev, seg_errors)`.
    fn decrypt_and_verify_segment_sync(
        cp: &AuditSegmentCheckpoint,
        ciphertext: &[u8],
        running_prev: &Sha256Hex,
        expected_signer_key_id: &str,
        pub_key: &[u8],
        crypto: &dyn CryptoPort,
    ) -> (Vec<AuditEntry>, u64, Sha256Hex, Vec<AuditVerificationError>) {
        let mut errors = Vec::new();
        let mut next_prev = running_prev.clone();

        if ciphertext.len() as u64 != cp.segment_ciphertext_bytes {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} byte length mismatch: expected {}, got {}",
                    cp.segment_key,
                    cp.segment_ciphertext_bytes,
                    ciphertext.len()
                ),
            });
        }
        let actual_ct_sha = crypto.sha256_hex(ciphertext);
        if actual_ct_sha != cp.segment_ciphertext_sha256 {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} SHA-256 ciphertext digest mismatch (S3 tamper detected)",
                    cp.segment_key
                ),
            });
        }

        let aad = Self::segment_aad(cp.from_sequence, cp.to_sequence);
        let plaintext = match crypto.decrypt_envelope(ciphertext, &aad) {
            Ok(pt) => pt,
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "archived segment {} PQ envelope decryption failed: {err}",
                        cp.segment_key
                    ),
                });
                return (Vec::new(), 0, cp.last_entry_hash.clone(), errors);
            }
        };

        let seg: SealedAuditSegment = match serde_json::from_slice(&plaintext) {
            Ok(s) => s,
            Err(err) => {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "archived segment {} JSON deserialization failed: {err}",
                        cp.segment_key
                    ),
                });
                return (Vec::new(), 0, cp.last_entry_hash.clone(), errors);
            }
        };

        if seg.version != AUDIT_SEGMENT_FORMAT_VERSION {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} has unsupported version {}",
                    cp.segment_key, seg.version
                ),
            });
        }
        if seg.from_sequence != cp.from_sequence || seg.to_sequence != cp.to_sequence {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} sequence range {}..={} does not match checkpoint {}..={}",
                    cp.segment_key,
                    seg.from_sequence,
                    seg.to_sequence,
                    cp.from_sequence,
                    cp.to_sequence
                ),
            });
        }
        if seg.prev_entry_hash != cp.prev_entry_hash {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} prev_entry_hash does not match checkpoint",
                    cp.segment_key
                ),
            });
        }
        if seg.first_entry_hash != cp.first_entry_hash
            || seg.last_entry_hash != cp.last_entry_hash
        {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} boundary entry hashes do not match checkpoint",
                    cp.segment_key
                ),
            });
        }
        if seg.entries_digest_sha256 != cp.entries_digest_sha256 {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} entries_digest_sha256 header does not match checkpoint",
                    cp.segment_key
                ),
            });
        }
        if seg.entries.len() as u64 != cp.entry_count {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} entry count ({}) does not match checkpoint ({})",
                    cp.segment_key,
                    seg.entries.len(),
                    cp.entry_count
                ),
            });
        }

        if seg.entries.first().map(|e| &e.entry_hash) != Some(&cp.first_entry_hash) {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} first entry hash does not match checkpoint first_entry_hash",
                    cp.segment_key
                ),
            });
        }

        let mut verified_in_segment: u64 = 0;
        for (offset, entry) in seg.entries.iter().enumerate() {
            let Some(expected_seq) = cp.from_sequence.checked_add(offset as u64) else {
                errors.push(AuditVerificationError {
                    sequence: Some(cp.from_sequence),
                    reason: format!(
                        "archived segment {} sequence overflow at entry offset {offset}",
                        cp.segment_key
                    ),
                });
                break;
            };
            let ok = Self::verify_single_entry(
                entry,
                expected_seq,
                &next_prev,
                expected_signer_key_id,
                pub_key,
                crypto,
                &mut errors,
            );
            next_prev = entry.entry_hash.clone();
            if ok {
                verified_in_segment += 1;
            }
        }

        let computed_digest = compute_segment_entries_digest(crypto, &seg.entries);
        if computed_digest != cp.entries_digest_sha256 {
            errors.push(AuditVerificationError {
                sequence: Some(cp.from_sequence),
                reason: format!(
                    "archived segment {} recomputed entries_digest_sha256 mismatch",
                    cp.segment_key
                ),
            });
        }
        if next_prev != cp.last_entry_hash {
            errors.push(AuditVerificationError {
                sequence: Some(cp.to_sequence),
                reason: format!(
                    "archived segment {} terminal entry_hash does not match checkpoint last_entry_hash",
                    cp.segment_key
                ),
            });
        }

        (seg.entries, verified_in_segment, next_prev, errors)
    }

    /// Fetches, digest-checks, decrypts, and validates a cold archived segment for queries/exports.
    async fn fetch_verified_segment_entries(
        &self,
        cp: &AuditSegmentCheckpoint,
    ) -> AppResult<Vec<AuditEntry>> {
        let storage = self.archive_storage.as_ref().ok_or_else(|| {
            ApplicationError::Storage(
                "audit archive storage is not configured; cannot read archived segments".into(),
            )
        })?;
        let ciphertext = storage.get_segment(&cp.segment_key).await?;
        let crypto = Arc::clone(&self.crypto);
        let cp_clone = cp.clone();

        Self::run_blocking(move || {
            if ciphertext.len() as u64 != cp_clone.segment_ciphertext_bytes {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "archived segment {} byte length mismatch: expected {}, got {}",
                    cp_clone.segment_key,
                    cp_clone.segment_ciphertext_bytes,
                    ciphertext.len()
                )));
            }
            if crypto.sha256_hex(&ciphertext) != cp_clone.segment_ciphertext_sha256 {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "archived segment {} ciphertext SHA-256 mismatch",
                    cp_clone.segment_key
                )));
            }
            let aad = Self::segment_aad(cp_clone.from_sequence, cp_clone.to_sequence);
            let plaintext = crypto.decrypt_envelope(&ciphertext, &aad)?;
            let seg: SealedAuditSegment = serde_json::from_slice(&plaintext).map_err(|e| {
                ApplicationError::IntegrityMismatch(format!(
                    "archived segment {} JSON parse failed: {e}",
                    cp_clone.segment_key
                ))
            })?;
            if seg.version != AUDIT_SEGMENT_FORMAT_VERSION
                || seg.from_sequence != cp_clone.from_sequence
                || seg.to_sequence != cp_clone.to_sequence
                || seg.entries.len() as u64 != cp_clone.entry_count
                || seg.prev_entry_hash != cp_clone.prev_entry_hash
                || seg.first_entry_hash != cp_clone.first_entry_hash
                || seg.last_entry_hash != cp_clone.last_entry_hash
                || seg.entries_digest_sha256 != cp_clone.entries_digest_sha256
            {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "archived segment {} metadata mismatch against signed checkpoint",
                    cp_clone.segment_key
                )));
            }
            if compute_segment_entries_digest(crypto.as_ref(), &seg.entries)
                != cp_clone.entries_digest_sha256
            {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "archived segment {} entries digest mismatch",
                    cp_clone.segment_key
                )));
            }
            Ok(seg.entries)
        })
        .await
    }

    /// Signs a checkpoint payload using ML-DSA-65.
    fn sign_checkpoint(
        crypto: &dyn CryptoPort,
        payload: CanonicalAuditCheckpointPayload,
    ) -> AppResult<AuditSegmentCheckpoint> {
        let (hash_bytes, checkpoint_hash) = compute_audit_checkpoint_hash(crypto, &payload)?;
        let sig = crypto.sign_pq(&hash_bytes)?;
        Ok(AuditSegmentCheckpoint {
            version: payload.version,
            checkpoint_index: payload.checkpoint_index,
            from_sequence: payload.from_sequence,
            to_sequence: payload.to_sequence,
            entry_count: payload.entry_count,
            first_timestamp: payload.first_timestamp,
            last_timestamp: payload.last_timestamp,
            prev_checkpoint_hash: payload.prev_checkpoint_hash,
            prev_entry_hash: payload.prev_entry_hash,
            first_entry_hash: payload.first_entry_hash,
            last_entry_hash: payload.last_entry_hash,
            entries_digest_sha256: payload.entries_digest_sha256,
            segment_key: payload.segment_key,
            segment_ciphertext_sha256: payload.segment_ciphertext_sha256,
            segment_ciphertext_bytes: payload.segment_ciphertext_bytes,
            archived_at: payload.archived_at,
            signer_key_id: payload.signer_key_id,
            checkpoint_hash,
            signature_alg: sig.algorithm,
            signature_b64: sig.signature_b64,
        })
    }

    /// Commits a signed checkpoint atomically under exclusive `audit.lock` and prunes the
    /// newly archived local entry files `from_seq..=to_seq`.
    #[allow(clippy::too_many_arguments)]
    async fn commit_checkpoint_and_prune(
        &self,
        expected_cp_count: usize,
        expected_last_cp_seq: u64,
        expected_last_cp_hash: Sha256Hex,
        checkpoint: AuditSegmentCheckpoint,
    ) -> AppResult<u64> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        Self::run_blocking(move || {
            let _guard = lock_exclusive(&lock)?;
            let mut store = Self::read_checkpoints(&data_dir, crypto.as_ref())?;
            let current_last_seq = store
                .checkpoints
                .last()
                .map(|c| c.to_sequence)
                .unwrap_or(0);
            let current_last_hash = store
                .checkpoints
                .last()
                .map(|c| c.checkpoint_hash.clone())
                .unwrap_or_else(Sha256Hex::zero);

            if store.checkpoints.len() != expected_cp_count
                || current_last_seq != expected_last_cp_seq
                || current_last_hash != expected_last_cp_hash
            {
                return Err(ApplicationError::Conflict(
                    "audit checkpoints changed concurrently during archival".into(),
                ));
            }

            let from_seq = checkpoint.from_sequence;
            let to_seq = checkpoint.to_sequence;
            store.checkpoints.push(checkpoint);
            // Single atomic commit point: checkpoints.audit.enc is fsynced + renamed before ANY unlink.
            Self::write_checkpoints(&data_dir, crypto.as_ref(), &store)?;
            remove_file_if_exists(&Self::pending_archive_path(&data_dir))?;

            let mut pruned: u64 = 0;
            for seq in from_seq..=to_seq {
                let path = Self::entry_path(&data_dir, seq);
                if path.exists() {
                    remove_file_if_exists(&path)?;
                    pruned += 1;
                }
            }
            if let Ok(dir_file) = File::open(Self::entries_dir(&data_dir)) {
                let _ = dir_file.sync_all();
            }
            Ok(pruned)
        })
        .await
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
impl AuditArchivePort for EncryptedFileAuditLog {
    async fn archive_older_than(
        &self,
        cutoff: DateTime<Utc>,
        options: &AuditArchiveRunOptions,
    ) -> AppResult<AuditArchiveResult> {
        let storage = self.archive_storage.as_ref().ok_or_else(|| {
            ApplicationError::Storage("audit archive storage is not configured".into())
        })?;
        if options.max_entries_per_segment == 0 {
            return Err(ApplicationError::Storage(
                "max_entries_per_segment must be at least 1".into(),
            ));
        }
        if options.min_entries_per_segment == 0 {
            return Err(ApplicationError::Storage(
                "min_entries_per_segment must be at least 1".into(),
            ));
        }
        if options.object_lock_mode.is_some()
            && options.object_lock_retention_days.unwrap_or(0) == 0
        {
            return Err(ApplicationError::Storage(
                "object_lock_retention_days must be >= 1 when object_lock_mode is set".into(),
            ));
        }

        // Phase 0: Serialize archivers (in-process + OS advisory lock). NEVER blocks append/query/verify!
        let _async_guard = self.archive_mutex.lock().await;
        let archive_lock_path = self.archive_lock_path();
        let _os_archive_guard =
            Self::run_blocking(move || lock_exclusive(&archive_lock_path)).await?;

        // Crash-resume pre-flight under brief exclusive audit.lock:
        // 1. Clean up any leftover local files <= last_cp_seq from an interrupted prune.
        // 2. Inspect pending_archive.audit.enc if a prior upload crashed before checkpoint commit.
        let data_dir_p0 = self.data_dir.clone();
        let lock_p0 = self.lock_path();
        let crypto_p0 = Arc::clone(&self.crypto);

        let (resumed_pruned, pending_opt, expected_cp_count, last_cp_seq, last_cp_hash, expected_prev_entry_hash) =
            Self::run_blocking(move || {
                let _guard = lock_exclusive(&lock_p0)?;
                let store = Self::read_checkpoints(&data_dir_p0, crypto_p0.as_ref())?;

                // Validate existing checkpoint chain before appending anything on top of it.
                let mut cp_errors = Vec::new();
                let (_, last_seq, prev_entry_hash, last_cp_hash) = Self::verify_checkpoints_slice(
                    &store.checkpoints,
                    &crypto_p0.signing_key_id(),
                    &crypto_p0.signing_public_key_bytes(),
                    crypto_p0.as_ref(),
                    &mut cp_errors,
                );
                if !cp_errors.is_empty() {
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "refusing to archive on top of invalid checkpoints: {}",
                        cp_errors[0].reason
                    )));
                }

                let mut pruned_leftovers: u64 = 0;
                if last_seq > 0 {
                    let (seqs, _) = Self::scan_sequence_files(&data_dir_p0)?;
                    for seq in seqs {
                        if seq <= last_seq {
                            remove_file_if_exists(&Self::entry_path(&data_dir_p0, seq))?;
                            pruned_leftovers += 1;
                        }
                    }
                    if pruned_leftovers > 0
                        && let Ok(dir_file) = File::open(Self::entries_dir(&data_dir_p0))
                    {
                        let _ = dir_file.sync_all();
                    }
                }

                let pending = match Self::read_pending_archive(&data_dir_p0, crypto_p0.as_ref())? {
                    Some(p) if p.to_sequence <= last_seq => {
                        remove_file_if_exists(&Self::pending_archive_path(&data_dir_p0))?;
                        None
                    }
                    Some(p)
                        if last_seq.checked_add(1) == Some(p.from_sequence)
                            && p.to_sequence >= p.from_sequence
                            && p.segment_ciphertext_bytes > 0
                            && p.segment_key
                                == audit_segment_key(p.from_sequence, p.to_sequence) =>
                    {
                        Some(p)
                    }
                    Some(_) => {
                        remove_file_if_exists(&Self::pending_archive_path(&data_dir_p0))?;
                        None
                    }
                    None => None,
                };

                Ok((
                    pruned_leftovers,
                    pending,
                    store.checkpoints.len(),
                    last_seq,
                    last_cp_hash,
                    prev_entry_hash,
                ))
            })
            .await?;

        // If a prior crash left a live pending_archive intent, check S3 before starting a new window.
        if let Some(pending) = pending_opt {
            let head = storage.head_segment(&pending.segment_key).await?;
            if !head.exists {
                let pending_path = Self::pending_archive_path(&self.data_dir);
                Self::run_blocking(move || remove_file_if_exists(&pending_path)).await?;
            } else {
                let remote_bytes = storage.get_segment(&pending.segment_key).await?;
                let remote_len = remote_bytes.len() as u64;
                if let Some(head_len) = head.content_length
                    && head_len != remote_len
                {
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "pending archived segment {} HEAD content-length ({head_len}) does not match GET length ({remote_len})",
                        pending.segment_key
                    )));
                }
                let data_dir_r = self.data_dir.clone();
                let lock_r = self.lock_path();
                let crypto_r = Arc::clone(&self.crypto);
                let clock_r = Arc::clone(&self.clock);
                let prev_entry_hash_r = expected_prev_entry_hash.clone();
                let last_cp_hash_r = last_cp_hash.clone();

                let checkpoint = Self::run_blocking(move || {
                    let actual_remote_sha = crypto_r.sha256_hex(&remote_bytes);
                    let aad = Self::segment_aad(pending.from_sequence, pending.to_sequence);
                    let pt = crypto_r.decrypt_envelope(&remote_bytes, &aad)?;
                    let remote_seg: SealedAuditSegment = serde_json::from_slice(&pt).map_err(|e| {
                        ApplicationError::IntegrityMismatch(format!(
                            "pending archived segment {} JSON invalid: {e}",
                            pending.segment_key
                        ))
                    })?;

                    let expected_count = pending
                        .to_sequence
                        .checked_sub(pending.from_sequence)
                        .and_then(|d| d.checked_add(1));
                    if remote_seg.version != AUDIT_SEGMENT_FORMAT_VERSION
                        || remote_seg.from_sequence != pending.from_sequence
                        || remote_seg.to_sequence != pending.to_sequence
                        || expected_count != Some(remote_seg.entries.len() as u64)
                    {
                        return Err(ApplicationError::IntegrityMismatch(format!(
                            "pending archived segment {} header/count mismatch on resume",
                            pending.segment_key
                        )));
                    }

                    // Snapshot head under short shared lock, then read & validate local entries unlocked.
                    let local_head_seq = {
                        let _guard = lock_shared(&lock_r)?;
                        Self::read_head(&data_dir_r, crypto_r.as_ref())?
                            .map(|h| h.last_sequence)
                            .unwrap_or(0)
                    };
                    if local_head_seq < pending.to_sequence {
                        return Err(ApplicationError::IntegrityMismatch(format!(
                            "audit head ({local_head_seq}) is behind pending archived segment {} (to_sequence {})",
                            pending.segment_key, pending.to_sequence
                        )));
                    }

                    let expected_signer_key_id = crypto_r.signing_key_id();
                    let pub_key = crypto_r.signing_public_key_bytes();
                    let mut running_prev = prev_entry_hash_r.clone();
                    let mut validation_errors = Vec::new();
                    let mut local_entries = Vec::with_capacity(remote_seg.entries.len());
                    for seq in pending.from_sequence..=pending.to_sequence {
                        let entry = Self::read_entry(&data_dir_r, crypto_r.as_ref(), seq)?
                            .ok_or_else(|| {
                                ApplicationError::IntegrityMismatch(format!(
                                    "missing local audit entry {seq} during pending archive resume"
                                ))
                            })?;
                        let ok = Self::verify_single_entry(
                            &entry,
                            seq,
                            &running_prev,
                            &expected_signer_key_id,
                            &pub_key,
                            crypto_r.as_ref(),
                            &mut validation_errors,
                        );
                        if !ok {
                            let reason = validation_errors
                                .first()
                                .map(|e| e.reason.clone())
                                .unwrap_or_else(|| {
                                    format!("invalid local audit entry {seq} during resume")
                                });
                            return Err(ApplicationError::IntegrityMismatch(reason));
                        }
                        running_prev = entry.entry_hash.clone();
                        local_entries.push(entry);
                    }

                    let first = local_entries.first().ok_or_else(|| {
                        ApplicationError::IntegrityMismatch("empty pending segment".into())
                    })?;
                    let last = local_entries.last().ok_or_else(|| {
                        ApplicationError::IntegrityMismatch("empty pending segment".into())
                    })?;
                    let recomputed_digest =
                        compute_segment_entries_digest(crypto_r.as_ref(), &local_entries);

                    if remote_seg.prev_entry_hash != prev_entry_hash_r
                        || remote_seg.first_entry_hash != first.entry_hash
                        || remote_seg.last_entry_hash != last.entry_hash
                        || remote_seg.entries_digest_sha256 != recomputed_digest
                        || remote_seg.entries_digest_sha256 != pending.entries_digest_sha256
                        || remote_seg.entries != local_entries
                    {
                        return Err(ApplicationError::IntegrityMismatch(format!(
                            "pending archived segment {} entries/hashes do not match local log",
                            pending.segment_key
                        )));
                    }

                    // Record actual immutable S3 ciphertext digest/length (tolerates randomized
                    // PqEnvelopeV1 re-encryption across prior 412 recovery + crash without wedging).
                    let payload = CanonicalAuditCheckpointPayload {
                        version: AUDIT_CHECKPOINT_FORMAT_VERSION,
                        checkpoint_index: (expected_cp_count as u64) + 1,
                        from_sequence: pending.from_sequence,
                        to_sequence: pending.to_sequence,
                        entry_count: local_entries.len() as u64,
                        first_timestamp: first.timestamp,
                        last_timestamp: last.timestamp,
                        prev_checkpoint_hash: last_cp_hash_r,
                        prev_entry_hash: prev_entry_hash_r,
                        first_entry_hash: first.entry_hash.clone(),
                        last_entry_hash: last.entry_hash.clone(),
                        entries_digest_sha256: recomputed_digest,
                        segment_key: pending.segment_key,
                        segment_ciphertext_sha256: actual_remote_sha,
                        segment_ciphertext_bytes: remote_len,
                        archived_at: clock_r.now(),
                        signer_key_id: expected_signer_key_id,
                    };
                    Self::sign_checkpoint(crypto_r.as_ref(), payload)
                })
                .await?;

                let entries_archived = checkpoint.entry_count;
                let pruned = self
                    .commit_checkpoint_and_prune(
                        expected_cp_count,
                        last_cp_seq,
                        last_cp_hash,
                        checkpoint.clone(),
                    )
                    .await?;
                return Ok(AuditArchiveResult {
                    checkpoint: Some(checkpoint),
                    entries_archived,
                    local_files_pruned: resumed_pruned.saturating_add(pruned),
                    bytes_uploaded: 0,
                    resumed_from_existing_segment: true,
                });
            }
        }

        // Phase 1: Contiguous prefix selection, full local validation & byte-budgeted sealing.
        // Snapshot `head` under brief shared lock, then release `audit.lock` before PQ decryption,
        // ML-DSA-65 verification, and segment sealing so live `append()` writers are never stalled.
        let data_dir_p1 = self.data_dir.clone();
        let lock_p1 = self.lock_path();
        let crypto_p1 = Arc::clone(&self.crypto);
        let clock_p1 = Arc::clone(&self.clock);
        let max_entries = options.max_entries_per_segment;
        let min_entries = options.min_entries_per_segment;
        let expected_prev_p1 = expected_prev_entry_hash.clone();

        let prepared = Self::run_blocking(move || {
            let head_opt = {
                let _guard = lock_shared(&lock_p1)?;
                Self::read_head(&data_dir_p1, crypto_p1.as_ref())?
            };
            // `audit.lock` is released immediately! Entries `<= head.last_sequence` are immutable
            // and `archive_mutex` + `audit_archive.lock` serialize all archivers.
            let Some(head) = head_opt else {
                if last_cp_seq > 0 {
                    return Err(ApplicationError::IntegrityMismatch(
                        "audit head.audit.enc is missing while archived checkpoints exist".into(),
                    ));
                }
                return Ok(None);
            };
            if head.last_sequence < last_cp_seq {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "audit head rollback detected: head sequence ({}) is behind last archived checkpoint ({last_cp_seq})",
                    head.last_sequence
                )));
            }
            if head.last_sequence == last_cp_seq {
                if head.last_hash != expected_prev_p1 {
                    return Err(ApplicationError::IntegrityMismatch(
                        "audit head last_hash does not match final archived checkpoint".into(),
                    ));
                }
                return Ok(None);
            }
            let start_seq = last_cp_seq.checked_add(1).ok_or_else(|| {
                ApplicationError::Internal("audit sequence overflow beyond u64::MAX".into())
            })?;

            let expected_signer_key_id = crypto_p1.signing_key_id();
            let pub_key = crypto_p1.signing_public_key_bytes();
            let mut running_prev = expected_prev_p1.clone();
            let mut selected = Vec::new();
            let mut estimated_plaintext_bytes: usize = 512;
            let mut validation_errors = Vec::new();

            for seq in start_seq..=head.last_sequence {
                if selected.len() >= max_entries {
                    break;
                }
                let entry_path = Self::entry_path(&data_dir_p1, seq);
                let Some(entry_enc) = read_file_optional(&entry_path)? else {
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "missing hot audit entry {seq} during archival selection"
                    )));
                };
                let entry_pt = crypto_p1.decrypt_envelope(&entry_enc, &Self::entry_aad(seq))?;
                let entry: AuditEntry = serde_json::from_slice(&entry_pt).map_err(|e| {
                    ApplicationError::Storage(format!("deserialize audit entry {seq}: {e}"))
                })?;

                // Strict contiguous prefix: stop at the first entry newer than or equal to cutoff.
                if entry.timestamp >= cutoff {
                    break;
                }

                // Respect byte budget before packing into a single segment (always allow >= 1 entry).
                let entry_est = entry_pt.len().saturating_add(16);
                if !selected.is_empty()
                    && estimated_plaintext_bytes.saturating_add(entry_est)
                        > SEALED_SEGMENT_PLAINTEXT_BUDGET_BYTES
                {
                    break;
                }

                let ok = Self::verify_single_entry(
                    &entry,
                    seq,
                    &running_prev,
                    &expected_signer_key_id,
                    &pub_key,
                    crypto_p1.as_ref(),
                    &mut validation_errors,
                );
                if !ok {
                    let reason = validation_errors
                        .first()
                        .map(|e| e.reason.clone())
                        .unwrap_or_else(|| format!("invalid audit entry at sequence {seq}"));
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "refusing to archive corrupted audit entry {seq}: {reason}"
                    )));
                }

                running_prev = entry.entry_hash.clone();
                estimated_plaintext_bytes = estimated_plaintext_bytes.saturating_add(entry_est);
                selected.push(entry);
            }

            if selected.is_empty() || selected.len() < min_entries {
                return Ok(None);
            }

            // Seal & encrypt, automatically bisecting if ciphertext exceeds the 32 MiB cap
            // (so archival never stalls permanently regardless of entry metadata size).
            let sealed_at = clock_p1.now();
            let (segment_key, ciphertext, entries_digest_sha256) = loop {
                let first = &selected[0];
                let last = &selected[selected.len() - 1];
                let from_seq = first.sequence;
                let to_seq = last.sequence;
                let digest = compute_segment_entries_digest(crypto_p1.as_ref(), &selected);
                let key = audit_segment_key(from_seq, to_seq);

                let sealed = SealedAuditSegment {
                    version: AUDIT_SEGMENT_FORMAT_VERSION,
                    from_sequence: from_seq,
                    to_sequence: to_seq,
                    prev_entry_hash: expected_prev_p1.clone(),
                    first_entry_hash: first.entry_hash.clone(),
                    last_entry_hash: last.entry_hash.clone(),
                    entries_digest_sha256: digest.clone(),
                    sealed_at,
                    entries: selected.clone(),
                };
                let seg_json = serde_json::to_vec(&sealed).map_err(|e| {
                    ApplicationError::Storage(format!("serialize sealed audit segment: {e}"))
                })?;
                let aad = Self::segment_aad(from_seq, to_seq);
                let ct = crypto_p1.encrypt_envelope(&seg_json, &aad)?;
                if ct.len() <= MAX_AUDIT_SEGMENT_CIPHERTEXT_BYTES {
                    break (key, ct, digest);
                }
                if selected.len() <= 1 {
                    return Err(ApplicationError::Storage(format!(
                        "single audit entry at sequence {from_seq} exceeds 32 MiB segment limit ({} bytes)",
                        ct.len()
                    )));
                }
                selected.truncate(selected.len() / 2);
            };

            let from_seq = selected[0].sequence;
            let to_seq = selected[selected.len() - 1].sequence;
            let ct_sha256 = crypto_p1.sha256_hex(&ciphertext);
            let ct_bytes = ciphertext.len() as u64;

            let pending = PendingAuditArchive {
                version: PENDING_ARCHIVE_FORMAT_VERSION,
                from_sequence: from_seq,
                to_sequence: to_seq,
                segment_key: segment_key.clone(),
                segment_ciphertext_sha256: ct_sha256.clone(),
                segment_ciphertext_bytes: ct_bytes,
                entries_digest_sha256: entries_digest_sha256.clone(),
                sealed_at,
            };
            Self::write_pending_archive(&data_dir_p1, crypto_p1.as_ref(), &pending)?;

            Ok(Some((
                selected,
                segment_key,
                ciphertext,
                ct_sha256,
                ct_bytes,
                entries_digest_sha256,
                sealed_at,
            )))
        })
        .await?;

        let Some((
            selected,
            segment_key,
            ciphertext,
            local_ct_sha256,
            local_ct_bytes,
            entries_digest_sha256,
            local_sealed_at,
        )) = prepared
        else {
            return Ok(AuditArchiveResult {
                checkpoint: None,
                entries_archived: 0,
                local_files_pruned: resumed_pruned,
                bytes_uploaded: 0,
                resumed_from_existing_segment: false,
            });
        };

        let from_seq = selected[0].sequence;
        let to_seq = selected[selected.len() - 1].sequence;

        // Phase 2: Crash-Safe S3 Commit Protocol (ZERO `audit.lock` held; live appends proceed freely!)
        let put_opts = if let Some(mode) = options.object_lock_mode {
            let days = i64::from(options.object_lock_retention_days.unwrap_or(1));
            let retain_until = Duration::try_days(days)
                .and_then(|d| self.clock.now().checked_add_signed(d))
                .ok_or_else(|| {
                    ApplicationError::Storage(
                        "object_lock_retention_days exceeds supported DateTime range".into(),
                    )
                })?;
            AuditSegmentPutOptions {
                object_lock_mode: Some(mode),
                retain_until: Some(retain_until),
            }
        } else {
            AuditSegmentPutOptions::default()
        };

        let put_outcome = storage
            .put_segment_if_none_match(&segment_key, ciphertext, &put_opts)
            .await?;

        let (final_ct_sha256, final_ct_bytes, bytes_uploaded, resumed_from_existing) =
            match put_outcome {
                ConditionalPutOutcome::Created => {
                    (local_ct_sha256, local_ct_bytes, local_ct_bytes, false)
                }
                ConditionalPutOutcome::AlreadyExists => {
                    // Idempotent 412 recovery: verify remote object either matches our exact
                    // ciphertext OR decrypts to the exact same `selected` entries (handling
                    // randomized PqEnvelopeV1 re-encryption across process restarts).
                    let remote_bytes = storage.get_segment(&segment_key).await?;
                    let crypto_v = Arc::clone(&self.crypto);
                    let data_dir_v = self.data_dir.clone();
                    let local_sha_v = local_ct_sha256.clone();
                    let expected_prev_v = expected_prev_entry_hash.clone();
                    let expected_digest_v = entries_digest_sha256.clone();
                    let selected_v = selected.clone();
                    let seg_key_v = segment_key.clone();

                    let (remote_sha, remote_len) = Self::run_blocking(move || {
                        let remote_len = remote_bytes.len() as u64;
                        let remote_sha = crypto_v.sha256_hex(&remote_bytes);
                        if remote_sha == local_sha_v && remote_len == local_ct_bytes {
                            return Ok((remote_sha, remote_len));
                        }
                        let aad = Self::segment_aad(from_seq, to_seq);
                        let pt = crypto_v.decrypt_envelope(&remote_bytes, &aad)?;
                        let remote_seg: SealedAuditSegment =
                            serde_json::from_slice(&pt).map_err(|e| {
                                ApplicationError::IntegrityMismatch(format!(
                                    "existing S3 segment {seg_key_v} JSON invalid on 412 recovery: {e}"
                                ))
                            })?;
                        if remote_seg.version != AUDIT_SEGMENT_FORMAT_VERSION
                            || remote_seg.from_sequence != from_seq
                            || remote_seg.to_sequence != to_seq
                            || remote_seg.prev_entry_hash != expected_prev_v
                            || remote_seg.first_entry_hash != selected_v[0].entry_hash
                            || remote_seg.last_entry_hash
                                != selected_v[selected_v.len() - 1].entry_hash
                            || remote_seg.entries_digest_sha256 != expected_digest_v
                            || remote_seg.entries != selected_v
                        {
                            return Err(ApplicationError::IntegrityMismatch(format!(
                                "existing S3 segment {seg_key_v} differs from local audit entries on 412 recovery"
                            )));
                        }
                        // Reconcile pending_archive.audit.enc to the adopted immutable S3 digest
                        // so a crash before checkpoint commit stays consistent.
                        let updated_pending = PendingAuditArchive {
                            version: PENDING_ARCHIVE_FORMAT_VERSION,
                            from_sequence: from_seq,
                            to_sequence: to_seq,
                            segment_key: seg_key_v,
                            segment_ciphertext_sha256: remote_sha.clone(),
                            segment_ciphertext_bytes: remote_len,
                            entries_digest_sha256: expected_digest_v,
                            sealed_at: local_sealed_at,
                        };
                        Self::write_pending_archive(
                            &data_dir_v,
                            crypto_v.as_ref(),
                            &updated_pending,
                        )?;
                        Ok((remote_sha, remote_len))
                    })
                    .await?;

                    (remote_sha, remote_len, 0u64, true)
                }
            };

        // Mandatory HEAD confirmation after PUT/412-recovery before committing checkpoint.
        let head = storage.head_segment(&segment_key).await?;
        if !head.exists {
            return Err(ApplicationError::IntegrityMismatch(format!(
                "S3 HEAD verification failed: uploaded segment {segment_key} is not visible"
            )));
        }
        if let Some(len) = head.content_length
            && len != final_ct_bytes
        {
            return Err(ApplicationError::IntegrityMismatch(format!(
                "S3 HEAD content-length mismatch for {segment_key}: expected {final_ct_bytes}, got {len}"
            )));
        }

        // Sign the checkpoint (unlocked, in blocking pool).
        let crypto_sign = Arc::clone(&self.crypto);
        let archived_at = self.clock.now();
        let first_ts = selected[0].timestamp;
        let last_ts = selected[selected.len() - 1].timestamp;
        let first_hash = selected[0].entry_hash.clone();
        let last_hash = selected[selected.len() - 1].entry_hash.clone();
        let entry_count = selected.len() as u64;
        let prev_cp_hash_sign = last_cp_hash.clone();
        let prev_entry_hash_sign = expected_prev_entry_hash;
        let segment_key_sign = segment_key;

        let checkpoint = Self::run_blocking(move || {
            let payload = CanonicalAuditCheckpointPayload {
                version: AUDIT_CHECKPOINT_FORMAT_VERSION,
                checkpoint_index: (expected_cp_count as u64) + 1,
                from_sequence: from_seq,
                to_sequence: to_seq,
                entry_count,
                first_timestamp: first_ts,
                last_timestamp: last_ts,
                prev_checkpoint_hash: prev_cp_hash_sign,
                prev_entry_hash: prev_entry_hash_sign,
                first_entry_hash: first_hash,
                last_entry_hash: last_hash,
                entries_digest_sha256,
                segment_key: segment_key_sign,
                segment_ciphertext_sha256: final_ct_sha256,
                segment_ciphertext_bytes: final_ct_bytes,
                archived_at,
                signer_key_id: crypto_sign.signing_key_id(),
            };
            Self::sign_checkpoint(crypto_sign.as_ref(), payload)
        })
        .await?;

        // Phase 3: Atomic local checkpoint commit + local pruning (brief exclusive `audit.lock`).
        let pruned = self
            .commit_checkpoint_and_prune(
                expected_cp_count,
                last_cp_seq,
                last_cp_hash,
                checkpoint.clone(),
            )
            .await?;

        Ok(AuditArchiveResult {
            checkpoint: Some(checkpoint),
            entries_archived: entry_count,
            local_files_pruned: resumed_pruned.saturating_add(pruned),
            bytes_uploaded,
            resumed_from_existing_segment: resumed_from_existing,
        })
    }

    async fn list_checkpoints(&self) -> AppResult<Vec<AuditSegmentCheckpoint>> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);
        Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Ok(Self::read_checkpoints(&data_dir, crypto.as_ref())?.checkpoints)
        })
        .await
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
            let head_opt = Self::read_head(&data_dir, crypto.as_ref())?;
            let store = Self::read_checkpoints(&data_dir, crypto.as_ref())?;
            if let Some(last_cp) = store.checkpoints.last() {
                let Some(ref h) = head_opt else {
                    return Err(ApplicationError::IntegrityMismatch(
                        "refusing to append audit entry: head.audit.enc is missing while archived checkpoints exist".into(),
                    ));
                };
                if h.last_sequence < last_cp.to_sequence {
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "refusing to append audit entry: audit head rollback detected (head sequence {} < last archived checkpoint {})",
                        h.last_sequence, last_cp.to_sequence
                    )));
                }
                if h.last_sequence == last_cp.to_sequence && h.last_hash != last_cp.last_entry_hash
                {
                    return Err(ApplicationError::IntegrityMismatch(
                        "refusing to append audit entry: audit head last_hash does not match final archived checkpoint".into(),
                    ));
                }
            }
            let head = head_opt.unwrap_or_default();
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

        // Snapshot local checkpoints + hot entries under brief shared lock, then release!
        let (checkpoints, hot_entries, signer_key_id) = Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let store = Self::read_checkpoints(&data_dir, crypto.as_ref())?;
            let last_cp_seq = store
                .checkpoints
                .last()
                .map(|c| c.to_sequence)
                .unwrap_or(0);
            let hot =
                Self::load_hot_entries_chronological(&data_dir, crypto.as_ref(), last_cp_seq)?;
            Ok((store.checkpoints, hot, crypto.signing_key_id()))
        })
        .await?;

        let archived_total = checkpoints.last().map(|c| c.to_sequence).unwrap_or(0);
        // Never leak global system-wide archived sequence counts to non-admin scoped callers.
        let visible_archived_total = if filter.scope_user_id.is_some() {
            0
        } else {
            archived_total
        };

        if !filter.include_archived || checkpoints.is_empty() {
            let matched: Vec<AuditEntry> = hot_entries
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
            return Ok(AuditPage {
                entries,
                total,
                signer_key_id,
                archived_total: visible_archived_total,
                includes_archived: filter.include_archived,
            });
        }

        // Optimization: when no content predicate is active, use checkpoint entry counts to
        // skip straight to the exact cold segments covering [offset, offset + limit).
        let has_content_filter = filter.event_type.is_some()
            || filter.target_id.is_some()
            || filter.scope_user_id.is_some();

        if !has_content_filter {
            let total = (hot_entries.len() as u64).saturating_add(archived_total);
            let mut entries = Vec::new();
            let mut remaining_skip = filter.offset;
            let mut remaining_take = filter.limit;

            for entry in hot_entries.into_iter().rev() {
                if remaining_take == 0 {
                    break;
                }
                if remaining_skip > 0 {
                    remaining_skip -= 1;
                    continue;
                }
                entries.push(entry);
                remaining_take -= 1;
            }

            if remaining_take > 0 {
                for cp in checkpoints.iter().rev() {
                    if remaining_take == 0 {
                        break;
                    }
                    let seg_len = usize::try_from(cp.entry_count).unwrap_or(usize::MAX);
                    if remaining_skip >= seg_len {
                        remaining_skip -= seg_len;
                        continue;
                    }
                    let seg_entries = self.fetch_verified_segment_entries(cp).await?;
                    for entry in seg_entries.into_iter().rev() {
                        if remaining_take == 0 {
                            break;
                        }
                        if remaining_skip > 0 {
                            remaining_skip -= 1;
                            continue;
                        }
                        entries.push(entry);
                        remaining_take -= 1;
                    }
                }
            }

            return Ok(AuditPage {
                entries,
                total,
                signer_key_id,
                archived_total: visible_archived_total,
                includes_archived: true,
            });
        }

        // Filtered query across hot + archived segments (newest-first).
        let mut matched: Vec<AuditEntry> = hot_entries
            .into_iter()
            .rev()
            .filter(|e| filter.matches(e))
            .collect();
        for cp in checkpoints.iter().rev() {
            let seg_entries = self.fetch_verified_segment_entries(cp).await?;
            for entry in seg_entries.into_iter().rev() {
                if filter.matches(&entry) {
                    matched.push(entry);
                }
            }
        }
        let total = matched.len() as u64;
        let entries = matched
            .into_iter()
            .skip(filter.offset)
            .take(filter.limit)
            .collect();
        Ok(AuditPage {
            entries,
            total,
            signer_key_id,
            archived_total: visible_archived_total,
            includes_archived: true,
        })
    }

    async fn verify_chain(&self) -> AppResult<AuditVerificationReport> {
        self.verify_chain_with_depth(AuditVerificationDepth::Fast)
            .await
    }

    async fn verify_chain_with_depth(
        &self,
        depth: AuditVerificationDepth,
    ) -> AppResult<AuditVerificationReport> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        // Short shared lock for local snapshot, then release before any S3 network I/O!
        let snapshot = Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            Self::verify_local_snapshot_sync(&data_dir, crypto.as_ref())
        })
        .await?;

        if depth == AuditVerificationDepth::Fast {
            return Ok(snapshot.report);
        }

        let mut report = snapshot.report;
        report.verification_depth = AuditVerificationDepth::Deep;
        report.deep_verified = true;

        // Cross-check WORM S3 bucket via ListObjectsV2 to detect full local rollback/truncation
        // (e.g. if an attacker wiped or rolled back local checkpoints + head + hot entries).
        if let Some(storage) = self.archive_storage.as_ref() {
            match storage.list_segments("audit/segments/").await {
                Ok(remote_keys) => {
                    let local_tip_seq = report.last_sequence.unwrap_or(0);
                    for key in remote_keys {
                        if let Some((_from, to)) = parse_audit_segment_key(&key)
                            && to > local_tip_seq
                        {
                            report.errors.push(AuditVerificationError {
                                sequence: Some(to),
                                reason: format!(
                                    "local audit log rollback detected: S3 archive contains segment {key} reaching sequence {to}, ahead of local head ({local_tip_seq})"
                                ),
                            });
                        }
                    }
                }
                Err(err) => {
                    report.errors.push(AuditVerificationError {
                        sequence: None,
                        reason: format!(
                            "failed to list archived segments in S3 during deep verification: {err}"
                        ),
                    });
                }
            }
        }

        if snapshot.checkpoints.is_empty() {
            report.valid = report.errors.is_empty() && snapshot.checkpoints_valid;
            return Ok(report);
        }

        let Some(storage) = self.archive_storage.as_ref() else {
            report.errors.push(AuditVerificationError {
                sequence: snapshot.checkpoints.first().map(|c| c.from_sequence),
                reason: "deep verification requires configured audit archive storage".into(),
            });
            report.valid = false;
            return Ok(report);
        };

        let expected_signer_key_id = self.crypto.signing_key_id();
        let pub_key = self.crypto.signing_public_key_bytes();
        let mut running_prev = Sha256Hex::zero();
        let mut archived_entries_verified: u64 = 0;
        let mut archived_segments_verified: u64 = 0;

        for cp in &snapshot.checkpoints {
            let ciphertext = match storage.get_segment(&cp.segment_key).await {
                Ok(bytes) => bytes,
                Err(err) => {
                    report.errors.push(AuditVerificationError {
                        sequence: Some(cp.from_sequence),
                        reason: format!(
                            "failed to fetch archived segment {} from S3: {err}",
                            cp.segment_key
                        ),
                    });
                    running_prev = cp.last_entry_hash.clone();
                    continue;
                }
            };

            let cp_clone = cp.clone();
            let prev_clone = running_prev.clone();
            let signer_clone = expected_signer_key_id.clone();
            let pub_clone = pub_key.clone();
            let crypto_seg = Arc::clone(&self.crypto);

            let (_entries, verified_in_seg, next_prev, seg_errors) =
                Self::run_blocking(move || {
                    Ok(Self::decrypt_and_verify_segment_sync(
                        &cp_clone,
                        &ciphertext,
                        &prev_clone,
                        &signer_clone,
                        &pub_clone,
                        crypto_seg.as_ref(),
                    ))
                })
                .await?;

            archived_entries_verified = archived_entries_verified.saturating_add(verified_in_seg);
            if seg_errors.is_empty() {
                archived_segments_verified = archived_segments_verified.saturating_add(1);
            } else {
                report.errors.extend(seg_errors);
            }
            running_prev = next_prev;
        }

        if let Some(last_cp) = snapshot.checkpoints.last()
            && running_prev != last_cp.last_entry_hash
        {
            report.errors.push(AuditVerificationError {
                sequence: Some(last_cp.to_sequence),
                reason:
                    "archived chain terminal hash does not match final checkpoint last_entry_hash"
                        .into(),
            });
        }

        report.archived_segments_verified = archived_segments_verified;
        report.archived_entries_verified = archived_entries_verified;
        report.entries_verified = archived_entries_verified
            .saturating_add(snapshot.hot_entries_verified);
        report.valid = report.errors.is_empty() && snapshot.checkpoints_valid;
        Ok(report)
    }

    async fn export_proof_bundle(
        &self,
        filter: AuditQueryFilter,
    ) -> AppResult<SignedAuditProofBundle> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        // Short shared lock: verify local checkpoints + hot entries and snapshot hot entries.
        let (snapshot, hot_entries) = Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let snap = Self::verify_local_snapshot_sync(&data_dir, crypto.as_ref())?;
            let last_cp_seq = snap
                .checkpoints
                .last()
                .map(|c| c.to_sequence)
                .unwrap_or(0);
            let hot =
                Self::load_hot_entries_chronological(&data_dir, crypto.as_ref(), last_cp_seq)?;
            Ok((snap, hot))
        })
        .await?;

        let chain_verified = snapshot.report.valid;
        let mut entries = Vec::new();

        if filter.include_archived && !snapshot.checkpoints.is_empty() {
            let storage = self.archive_storage.as_ref().ok_or_else(|| {
                ApplicationError::Storage(
                    "audit archive storage is not configured; cannot export archived entries"
                        .into(),
                )
            })?;
            let expected_signer_key_id = self.crypto.signing_key_id();
            let pub_key = self.crypto.signing_public_key_bytes();
            let mut running_prev = Sha256Hex::zero();

            for cp in &snapshot.checkpoints {
                let ciphertext = storage.get_segment(&cp.segment_key).await?;
                let cp_clone = cp.clone();
                let prev_clone = running_prev.clone();
                let signer_clone = expected_signer_key_id.clone();
                let pub_clone = pub_key.clone();
                let crypto_seg = Arc::clone(&self.crypto);

                let (seg_entries, _verified, next_prev, seg_errors) =
                    Self::run_blocking(move || {
                        Ok(Self::decrypt_and_verify_segment_sync(
                            &cp_clone,
                            &ciphertext,
                            &prev_clone,
                            &signer_clone,
                            &pub_clone,
                            crypto_seg.as_ref(),
                        ))
                    })
                    .await?;

                if !seg_errors.is_empty() {
                    let reason = seg_errors
                        .first()
                        .map(|e| e.reason.clone())
                        .unwrap_or_else(|| {
                            format!("archived segment {} failed integrity verification", cp.segment_key)
                        });
                    return Err(ApplicationError::IntegrityMismatch(format!(
                        "refusing to export audit proof bundle: {reason}"
                    )));
                }
                running_prev = next_prev;
                for entry in seg_entries {
                    if filter.matches(&entry) {
                        entries.push(entry);
                    }
                }
            }
            if let Some(last_cp) = snapshot.checkpoints.last()
                && running_prev != last_cp.last_entry_hash
            {
                return Err(ApplicationError::IntegrityMismatch(
                    "refusing to export audit proof bundle: archived terminal hash does not match final checkpoint".into(),
                ));
            }
        }

        for entry in hot_entries {
            if filter.matches(&entry) {
                entries.push(entry);
            }
        }

        let crypto_b = Arc::clone(&self.crypto);
        let exported_at = self.clock.now();
        Self::run_blocking(move || {
            build_signed_proof_bundle(crypto_b.as_ref(), exported_at, chain_verified, entries)
        })
        .await
    }

    async fn export_csv(&self, filter: AuditQueryFilter) -> AppResult<String> {
        let data_dir = self.data_dir.clone();
        let lock = self.lock_path();
        let crypto = Arc::clone(&self.crypto);

        let (checkpoints, hot_entries) = Self::run_blocking(move || {
            let _guard = lock_shared(&lock)?;
            let store = Self::read_checkpoints(&data_dir, crypto.as_ref())?;
            let last_cp_seq = store
                .checkpoints
                .last()
                .map(|c| c.to_sequence)
                .unwrap_or(0);
            let hot =
                Self::load_hot_entries_chronological(&data_dir, crypto.as_ref(), last_cp_seq)?;
            Ok((store.checkpoints, hot))
        })
        .await?;

        let mut entries = Vec::new();
        if filter.include_archived {
            for cp in &checkpoints {
                let seg_entries = self.fetch_verified_segment_entries(cp).await?;
                for entry in seg_entries {
                    if filter.matches(&entry) {
                        entries.push(entry);
                    }
                }
            }
        }
        for entry in hot_entries {
            if filter.matches(&entry) {
                entries.push(entry);
            }
        }
        Ok(format_audit_csv(&entries))
    }
}

/// Parses a canonical archived segment key (`audit/segments/{from:012}-{to:012}.segment.enc`)
/// into `(from_sequence, to_sequence)`.
fn parse_audit_segment_key(key: &str) -> Option<(u64, u64)> {
    let trimmed = key.trim_start_matches('/');
    let rest = trimmed.strip_prefix("audit/segments/")?;
    let stem = rest.strip_suffix(".segment.enc")?;
    let (from_str, to_str) = stem.split_once('-')?;
    if from_str.len() != 12 || to_str.len() != 12 {
        return None;
    }
    let from = from_str.parse::<u64>().ok()?;
    let to = to_str.parse::<u64>().ok()?;
    (from >= 1 && to >= from).then_some((from, to))
}
