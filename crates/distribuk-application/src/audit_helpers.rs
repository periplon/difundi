use chrono::{DateTime, Utc};
use distribuk_domain::{
    AuditEntry, CanonicalAuditCheckpointPayload, CanonicalAuditPayload,
    CanonicalAuditProofBundlePayload, CanonicalPersonalDataExportPayload,
    PersonalDataExportArchive, Sha256Hex, SignedAuditProofBundle,
};

use crate::error::{AppResult, ApplicationError};
use crate::ports::{CryptoPort, PqSignature};

/// Domain separation prefix for canonical audit entry SHA-256 hashing (Section 5.3).
pub const AUDIT_HASH_DOMAIN_PREFIX: &[u8] = b"distribuk-audit-v1|";

/// Domain separation prefix for canonical audit proof bundle SHA-256 hashing.
pub const AUDIT_BUNDLE_DOMAIN_PREFIX: &[u8] = b"distribuk-audit-bundle-v1|";

/// Domain separation prefix for canonical audit segment checkpoint SHA-256 hashing.
pub const AUDIT_CHECKPOINT_DOMAIN_PREFIX: &[u8] = b"distribuk-audit-checkpoint-v1|";

/// Domain separation prefix for deterministic ordered segment entry-hash commitment.
pub const AUDIT_SEGMENT_ENTRIES_DOMAIN_PREFIX: &[u8] = b"distribuk-audit-segment-entries-v1|";

/// Domain separation prefix for canonical DSAR personal data export SHA-256 hashing.
pub const DSAR_EXPORT_DOMAIN_PREFIX: &[u8] = b"distribuk-dsar-export-v1|";

/// Post-quantum signature algorithm identifier stored on audit entries.
pub const PQ_SIGNATURE_ALGORITHM: &str = "ML-DSA-65";

/// Computes `SHA-256(b"distribuk-dsar-export-v1|" || canonical_json(payload))`.
pub fn compute_dsar_export_hash(
    crypto: &dyn CryptoPort,
    payload: &CanonicalPersonalDataExportPayload,
) -> AppResult<([u8; 32], Sha256Hex)> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| ApplicationError::Internal(format!("serialize dsar export payload: {e}")))?;
    let mut preimage = Vec::with_capacity(DSAR_EXPORT_DOMAIN_PREFIX.len() + json_bytes.len());
    preimage.extend_from_slice(DSAR_EXPORT_DOMAIN_PREFIX);
    preimage.extend_from_slice(&json_bytes);
    Ok((crypto.sha256_bytes(&preimage), crypto.sha256_hex(&preimage)))
}

/// Offline cryptographic verifier for a GDPR Art. 15/20 `PersonalDataExportArchive`.
pub fn verify_personal_data_export(
    crypto: &dyn CryptoPort,
    archive: &PersonalDataExportArchive,
) -> AppResult<bool> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let pubkey_bytes = STANDARD
        .decode(&archive.ml_dsa_65_public_key_b64)
        .map_err(|e| ApplicationError::Crypto(format!("invalid public key base64: {e}")))?;
    let pubkey_hash = crypto.sha256_hex(&pubkey_bytes);
    if archive.signer_key_id.as_str() != &pubkey_hash.as_str()[..32] {
        return Ok(false);
    }
    let (raw_hash, hex_hash) = compute_dsar_export_hash(crypto, &archive.to_canonical_payload())?;
    if hex_hash != archive.payload_sha256 {
        return Ok(false);
    }
    let sig_bytes = STANDARD
        .decode(&archive.export_signature_b64)
        .map_err(|e| ApplicationError::Crypto(format!("invalid signature base64: {e}")))?;
    let sig = PqSignature {
        algorithm: archive.signature_alg.clone(),
        signature_bytes: sig_bytes,
        signature_b64: archive.export_signature_b64.clone(),
        signer_key_id: archive.signer_key_id.clone(),
    };
    crypto.verify_pq(&raw_hash, &sig, &pubkey_bytes)
}

/// Computes `SHA-256(b"distribuk-audit-v1|" || canonical_json(payload))` as both raw 32 bytes and lowercase hex.
pub fn compute_audit_entry_hash(
    crypto: &dyn CryptoPort,
    payload: &CanonicalAuditPayload,
) -> AppResult<([u8; 32], Sha256Hex)> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| ApplicationError::Internal(format!("serialize canonical audit payload: {e}")))?;
    let mut preimage = Vec::with_capacity(AUDIT_HASH_DOMAIN_PREFIX.len() + json_bytes.len());
    preimage.extend_from_slice(AUDIT_HASH_DOMAIN_PREFIX);
    preimage.extend_from_slice(&json_bytes);
    let raw = crypto.sha256_bytes(&preimage);
    let hex = crypto.sha256_hex(&preimage);
    Ok((raw, hex))
}

/// Computes a domain-separated SHA-256 digest committing to the ordered `entry_hash` sequence
/// of all entries in a sealed audit segment.
pub fn compute_segment_entries_digest(
    crypto: &dyn CryptoPort,
    entries: &[AuditEntry],
) -> Sha256Hex {
    let capacity = AUDIT_SEGMENT_ENTRIES_DOMAIN_PREFIX.len() + entries.len() * 65;
    let mut preimage = Vec::with_capacity(capacity);
    preimage.extend_from_slice(AUDIT_SEGMENT_ENTRIES_DOMAIN_PREFIX);
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            preimage.push(b'|');
        }
        preimage.extend_from_slice(entry.entry_hash.as_str().as_bytes());
    }
    crypto.sha256_hex(&preimage)
}

/// Computes `SHA-256(b"distribuk-audit-checkpoint-v1|" || canonical_json(payload))` as both
/// raw 32 bytes (signed with ML-DSA-65) and 64-char lowercase hex.
pub fn compute_audit_checkpoint_hash(
    crypto: &dyn CryptoPort,
    payload: &CanonicalAuditCheckpointPayload,
) -> AppResult<([u8; 32], Sha256Hex)> {
    let json_bytes = serde_json::to_vec(payload).map_err(|e| {
        ApplicationError::Internal(format!("serialize canonical audit checkpoint payload: {e}"))
    })?;
    let mut preimage = Vec::with_capacity(AUDIT_CHECKPOINT_DOMAIN_PREFIX.len() + json_bytes.len());
    preimage.extend_from_slice(AUDIT_CHECKPOINT_DOMAIN_PREFIX);
    preimage.extend_from_slice(&json_bytes);
    let raw = crypto.sha256_bytes(&preimage);
    let hex = crypto.sha256_hex(&preimage);
    Ok((raw, hex))
}

/// Computes `SHA-256(b"distribuk-audit-bundle-v1|" || canonical_json(payload))` raw 32 bytes.
pub fn compute_proof_bundle_digest(
    crypto: &dyn CryptoPort,
    payload: &CanonicalAuditProofBundlePayload,
) -> AppResult<[u8; 32]> {
    let json_bytes = serde_json::to_vec(payload)
        .map_err(|e| ApplicationError::Internal(format!("serialize audit proof bundle: {e}")))?;
    let mut preimage = Vec::with_capacity(AUDIT_BUNDLE_DOMAIN_PREFIX.len() + json_bytes.len());
    preimage.extend_from_slice(AUDIT_BUNDLE_DOMAIN_PREFIX);
    preimage.extend_from_slice(&json_bytes);
    Ok(crypto.sha256_bytes(&preimage))
}

#[derive(serde::Serialize)]
struct CanonicalAuditProofBundlePayloadRef<'a> {
    exported_at: DateTime<Utc>,
    signer_key_id: &'a str,
    ml_dsa_65_public_key_b64: &'a str,
    chain_verified: bool,
    total_entries: u64,
    entries: &'a [AuditEntry],
}

/// Builds and signs a `SignedAuditProofBundle` using `CryptoPort::sign_pq` without cloning `entries`.
pub fn build_signed_proof_bundle(
    crypto: &dyn CryptoPort,
    exported_at: DateTime<Utc>,
    chain_verified: bool,
    entries: Vec<AuditEntry>,
) -> AppResult<SignedAuditProofBundle> {
    let signer_key_id = crypto.signing_key_id();
    let ml_dsa_65_public_key_b64 = crypto.signing_public_key_b64();
    let total_entries = entries.len() as u64;

    let payload_ref = CanonicalAuditProofBundlePayloadRef {
        exported_at,
        signer_key_id: &signer_key_id,
        ml_dsa_65_public_key_b64: &ml_dsa_65_public_key_b64,
        chain_verified,
        total_entries,
        entries: &entries,
    };

    let json_bytes = serde_json::to_vec(&payload_ref)
        .map_err(|e| ApplicationError::Internal(format!("serialize audit proof bundle: {e}")))?;
    let mut preimage = Vec::with_capacity(AUDIT_BUNDLE_DOMAIN_PREFIX.len() + json_bytes.len());
    preimage.extend_from_slice(AUDIT_BUNDLE_DOMAIN_PREFIX);
    preimage.extend_from_slice(&json_bytes);
    let digest = crypto.sha256_bytes(&preimage);
    let sig = crypto.sign_pq(&digest)?;

    Ok(SignedAuditProofBundle {
        exported_at,
        signer_key_id,
        ml_dsa_65_public_key_b64,
        chain_verified,
        total_entries,
        entries,
        bundle_signature_b64: sig.signature_b64,
    })
}

/// Verifies a `SignedAuditProofBundle` thoroughly:
/// 1. Validates `bundle.signer_key_id` equals the 32-char lowercase hex SHA-256[..16] fingerprint
///    of `ml_dsa_65_public_key_b64`.
/// 2. Verifies the bundle-level ML-DSA-65 signature over the canonical bundle digest.
/// 3. Verifies every included entry's `signer_key_id`, canonical SHA-256 `entry_hash`, and
///    ML-DSA-65 signature via `CryptoPort::verify_pq`.
/// 4. If the entries form a contiguous chain starting at sequence 1, verifies `prev_hash` linkage
///    from the all-zero genesis hash.
pub fn verify_signed_proof_bundle(
    crypto: &dyn CryptoPort,
    bundle: &SignedAuditProofBundle,
) -> AppResult<bool> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let pubkey_bytes = STANDARD
        .decode(&bundle.ml_dsa_65_public_key_b64)
        .map_err(|e| ApplicationError::Crypto(format!("invalid public key base64: {e}")))?;
    let pubkey_hash = crypto.sha256_hex(&pubkey_bytes);
    let expected_key_id = &pubkey_hash.as_str()[..32];
    if bundle.signer_key_id != expected_key_id {
        return Ok(false);
    }

    let sig_bytes = STANDARD
        .decode(&bundle.bundle_signature_b64)
        .map_err(|e| ApplicationError::Crypto(format!("invalid signature base64: {e}")))?;

    let payload = bundle.to_canonical_payload();
    let digest = compute_proof_bundle_digest(crypto, &payload)?;
    let sig = PqSignature {
        algorithm: PQ_SIGNATURE_ALGORITHM.to_owned(),
        signature_bytes: sig_bytes,
        signature_b64: bundle.bundle_signature_b64.clone(),
        signer_key_id: bundle.signer_key_id.clone(),
    };
    if !crypto.verify_pq(&digest, &sig, &pubkey_bytes)? {
        return Ok(false);
    }

    if bundle.total_entries != bundle.entries.len() as u64 {
        return Ok(false);
    }

    let mut prev_seq_and_hash: Option<(u64, Sha256Hex)> = None;

    for entry in &bundle.entries {
        if entry.signer_key_id != bundle.signer_key_id {
            return Ok(false);
        }
        if entry.sequence == 1 && entry.prev_hash != distribuk_domain::Sha256Hex::zero() {
            return Ok(false);
        }
        if let Some((prev_seq, ref prev_hash)) = prev_seq_and_hash
            && prev_seq.checked_add(1) == Some(entry.sequence)
            && &entry.prev_hash != prev_hash
        {
            return Ok(false);
        }
        let (hash_bytes, recomputed_hex) =
            compute_audit_entry_hash(crypto, &entry.to_canonical_payload())?;
        if recomputed_hex != entry.entry_hash {
            return Ok(false);
        }
        let entry_sig_bytes = match STANDARD.decode(&entry.signature_b64) {
            Ok(b) => b,
            Err(_) => return Ok(false),
        };
        let entry_sig = PqSignature {
            algorithm: entry.signature_alg.clone(),
            signature_bytes: entry_sig_bytes,
            signature_b64: entry.signature_b64.clone(),
            signer_key_id: entry.signer_key_id.clone(),
        };
        if !crypto.verify_pq(&hash_bytes, &entry_sig, &pubkey_bytes)? {
            return Ok(false);
        }
        prev_seq_and_hash = Some((entry.sequence, entry.entry_hash.clone()));
    }

    Ok(true)
}

/// Escapes a single CSV field according to RFC 4180 and neutralizes spreadsheet formula injection
/// (fields starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'`).
fn csv_escape(field: &str) -> String {
    let formula_risk = matches!(
        field.as_bytes().first().copied(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')
    );
    let neutralized;
    let effective = if formula_risk {
        neutralized = format!("'{field}");
        neutralized.as_str()
    } else {
        field
    };

    let needs_quotes = formula_risk
        || effective.contains(',')
        || effective.contains('"')
        || effective.contains('\n')
        || effective.contains('\r');
    if !needs_quotes {
        return effective.to_owned();
    }
    let mut out = String::with_capacity(effective.len() + 2);
    out.push('"');
    for ch in effective.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Formats a list of `AuditEntry` records as an RFC 4180 CSV document.
pub fn format_audit_csv(entries: &[AuditEntry]) -> String {
    let mut csv = String::from(
        "sequence,id,timestamp,event_type,outcome,actor_user_id,actor_email,actor_ip_hash,target_type,target_id,prev_hash,entry_hash,signature_alg,signer_key_id,signature_b64,metadata_json\r\n",
    );

    for entry in entries {
        let metadata_json = serde_json::to_string(&entry.metadata).unwrap_or_else(|_| "{}".into());
        let fields = [
            entry.sequence.to_string(),
            entry.id.to_string(),
            entry.timestamp.to_rfc3339(),
            entry.event_type.as_str().to_owned(),
            entry.outcome.as_str().to_owned(),
            entry
                .actor_user_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            entry
                .actor_email
                .as_ref()
                .map(|e| e.as_str().to_owned())
                .unwrap_or_default(),
            entry
                .actor_ip_hash
                .as_ref()
                .map(|h| h.as_str().to_owned())
                .unwrap_or_default(),
            entry.target_type.clone().unwrap_or_default(),
            entry.target_id.clone().unwrap_or_default(),
            entry.prev_hash.as_str().to_owned(),
            entry.entry_hash.as_str().to_owned(),
            entry.signature_alg.clone(),
            entry.signer_key_id.clone(),
            entry.signature_b64.clone(),
            metadata_json,
        ];

        for (idx, field) in fields.iter().enumerate() {
            if idx > 0 {
                csv.push(',');
            }
            csv.push_str(&csv_escape(field));
        }
        csv.push_str("\r\n");
    }

    csv
}
