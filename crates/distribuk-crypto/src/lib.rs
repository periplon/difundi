//! Post-Quantum cryptography outbound adapter (`CryptoPort`) for Distribuk.
//!
//! Provides:
//! - [`MasterKeyMaterial`]: ML-KEM-1024 (FIPS 203), X25519, ML-DSA-65 (FIPS 204), and 256-bit IP
//!   hashing salt with `ZeroizeOnDrop` memory hygiene and atomic `0600` persistence.
//! - [`PqCryptoAdapter`]: Implements `distribuk_application::ports::CryptoPort` with hybrid
//!   post-quantum `PqEnvelopeV1` encryption, ML-DSA-65 digital signatures, Argon2id passphrase
//!   hashing, SHA-256 / HMAC-SHA256 hashing, and OS CSPRNG byte generation.

mod adapter;
mod envelope;
mod error;
mod keys;

pub use adapter::{AUDIT_SIG_CONTEXT, PQ_KEM_NAME, PQ_SIG_NAME, PqCryptoAdapter};
pub use envelope::{
    AES_GCM_NONCE_LEN, AES_GCM_TAG_LEN, DEK_LEN, ENVELOPE_FLAGS_MLKEM1024_X25519_AES256GCM,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC, ENVELOPE_MIN_LEN, ENVELOPE_VERSION, HEADER_PREFIX_LEN,
    ML_KEM_1024_CT_LEN, WRAPPED_DEK_LEN, X25519_PK_LEN,
};
pub use error::CryptoError;
pub use keys::{IP_HASH_SALT_LEN, MASTER_KEY_ID_LEN, MasterKeyMaterial, SIGNING_KEY_ID_BYTES_LEN};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use distribuk_application::CryptoPort;

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let adapter = PqCryptoAdapter::generate_ephemeral().expect("ephemeral adapter");
        let suffix = hex::encode(adapter.generate_random_bytes(8).expect("rng"));
        std::env::temp_dir().join(format!("distribuk-crypto-test-{label}-{suffix}"))
    }

    #[test]
    fn envelope_roundtrip_empty_small_and_1mib() {
        let adapter = PqCryptoAdapter::generate_ephemeral().expect("generate ephemeral");
        assert_eq!(adapter.pq_kem_name(), "ML-KEM-1024+X25519");
        assert_eq!(adapter.pq_sig_name(), "ML-DSA-65");

        // 1. Empty payload
        let aad_empty = b"blob:empty";
        let enc_empty = adapter
            .encrypt_envelope(b"", aad_empty)
            .expect("encrypt empty");
        assert_eq!(enc_empty.len(), ENVELOPE_MIN_LEN);
        assert_eq!(&enc_empty[..4], b"DSTB");
        let dec_empty = adapter
            .decrypt_envelope(&enc_empty, aad_empty)
            .expect("decrypt empty");
        assert!(dec_empty.is_empty());

        // 2. Small JSON payload
        let json_payload = br#"{"asset_id":"550e8400-e29b-41d4-a716-446655440000","secret":"top-secret-distribuk-payload"}"#;
        let aad_json = b"asset:550e8400-e29b-41d4-a716-446655440000";
        let enc_json = adapter
            .encrypt_envelope(json_payload, aad_json)
            .expect("encrypt json");
        assert_eq!(&enc_json[..4], b"DSTB");
        assert_eq!(enc_json[4], ENVELOPE_VERSION);
        assert_eq!(enc_json[5], ENVELOPE_FLAGS_MLKEM1024_X25519_AES256GCM);
        assert_eq!(enc_json.len(), ENVELOPE_MIN_LEN + json_payload.len());
        // Ciphertext must contain NO plaintext substring.
        assert!(
            !enc_json
                .windows(b"top-secret".len())
                .any(|w| w == b"top-secret"),
            "ciphertext must not leak plaintext substring"
        );
        assert!(
            !enc_json
                .windows(b"asset_id".len())
                .any(|w| w == b"asset_id"),
            "ciphertext must not leak JSON keys"
        );
        let dec_json = adapter
            .decrypt_envelope(&enc_json, aad_json)
            .expect("decrypt json");
        assert_eq!(dec_json, json_payload);

        // Encrypting the same plaintext twice produces distinct ciphertexts (fresh KEM + ephemeral X25519 + DEK + nonces).
        let enc_json_2 = adapter
            .encrypt_envelope(json_payload, aad_json)
            .expect("encrypt json second time");
        assert_ne!(enc_json, enc_json_2);

        // 3. Large 1 MiB blob
        let large_blob: Vec<u8> = (0..(1024 * 1024))
            .map(|i| ((i * 31 + 17) & 0xff) as u8)
            .collect();
        let aad_large = b"blob:large-1mib";
        let enc_large = adapter
            .encrypt_envelope(&large_blob, aad_large)
            .expect("encrypt 1 MiB blob");
        assert_eq!(&enc_large[..4], b"DSTB");
        assert_eq!(enc_large.len(), ENVELOPE_MIN_LEN + large_blob.len());
        let dec_large = adapter
            .decrypt_envelope(&enc_large, aad_large)
            .expect("decrypt 1 MiB blob");
        assert_eq!(dec_large, large_blob);
    }

    #[test]
    fn envelope_bit_flips_fail_decryption_everywhere() {
        let adapter = PqCryptoAdapter::generate_ephemeral().expect("ephemeral");
        let plaintext = b"classified post-quantum protected document contents";
        let aad = b"blob:tamper-test";
        let original = adapter
            .encrypt_envelope(plaintext, aad)
            .expect("encrypt original");

        // Byte offsets matching the exact PqEnvelopeV1 binary layout:
        // [0..4] magic, [4] version, [5] flags, [6..14] key_id,
        // [14..1582] ML-KEM-1024 ct, [1582..1614] X25519 pk, [1614..1626] wrap_nonce,
        // [1626..1674] wrapped_dek + tag, [1674..1686] payload_nonce,
        // [1686..1686+N] payload ciphertext, [1686+N..1686+N+16] payload GCM tag.
        let tamper_offsets = [
            ("magic", 0),
            ("version", 4),
            ("flags", 5),
            ("key_id", 6),
            ("ml_kem_ct_start", 14),
            ("ml_kem_ct_mid", 800),
            ("ml_kem_ct_end", 1581),
            ("x25519_pk", 1582),
            ("wrap_nonce", 1614),
            ("wrapped_dek_body", 1626),
            ("wrapped_dek_tag", 1673),
            ("payload_nonce", 1674),
            ("payload_ciphertext", ENVELOPE_HEADER_LEN),
            ("payload_tag", original.len() - 1),
        ];

        for (label, idx) in tamper_offsets {
            let mut mutated = original.clone();
            mutated[idx] ^= 0x01;
            let res = adapter.decrypt_envelope(&mutated, aad);
            assert!(
                res.is_err(),
                "bit-flip at {label} (offset {idx}) MUST fail decryption"
            );
        }

        // Truncated envelope must fail.
        assert!(adapter.decrypt_envelope(&original[..100], aad).is_err());
        assert!(
            adapter
                .decrypt_envelope(&original[..ENVELOPE_MIN_LEN - 1], aad)
                .is_err()
        );
    }

    #[test]
    fn envelope_wrong_aad_and_wrong_keypair_fail() {
        let adapter_a = PqCryptoAdapter::generate_ephemeral().expect("adapter A");
        let adapter_b = PqCryptoAdapter::generate_ephemeral().expect("adapter B");

        let plaintext = b"entity-bound confidential record";
        let aad_a = b"share:11111111-1111-1111-1111-111111111111";
        let aad_b = b"share:22222222-2222-2222-2222-222222222222";

        let ciphertext = adapter_a
            .encrypt_envelope(plaintext, aad_a)
            .expect("encrypt with A");

        // Ciphertext substitution attack (wrong AAD) must fail.
        assert!(
            adapter_a.decrypt_envelope(&ciphertext, aad_b).is_err(),
            "wrong AAD MUST fail decryption"
        );
        assert!(
            adapter_a.decrypt_envelope(&ciphertext, b"").is_err(),
            "empty AAD MUST fail decryption"
        );

        // Wrong keypair must fail.
        assert!(
            adapter_b.decrypt_envelope(&ciphertext, aad_a).is_err(),
            "wrong keypair MUST fail decryption"
        );

        // Even if an attacker overwrites key_id in the header to match adapter_b, decryption MUST fail.
        let mut spoofed = ciphertext.clone();
        spoofed[6..14].copy_from_slice(&adapter_b.master_key().key_id_bytes());
        assert!(
            adapter_b.decrypt_envelope(&spoofed, aad_a).is_err(),
            "spoofed key_id with wrong keypair MUST fail decryption"
        );
    }

    #[test]
    fn ml_dsa_65_sign_verify_and_tamper_detection() {
        let adapter = PqCryptoAdapter::generate_ephemeral().expect("adapter");
        let other = PqCryptoAdapter::generate_ephemeral().expect("other adapter");

        let pk = adapter.signing_public_key_bytes();
        assert_eq!(pk.len(), fips204::ml_dsa_65::PK_LEN);
        assert_eq!(adapter.signing_key_id().len(), 32);
        assert!(!adapter.signing_public_key_b64().is_empty());

        let msg = b"distribuk-audit-entry-hash-0001";
        let sig = adapter.sign_pq(msg).expect("sign_pq");
        assert_eq!(sig.algorithm, PQ_SIG_NAME);
        assert_eq!(sig.signature_bytes.len(), fips204::ml_dsa_65::SIG_LEN);
        assert_eq!(sig.signer_key_id, adapter.signing_key_id());

        // Valid verification succeeds.
        assert!(adapter.verify_pq(msg, &sig, &pk).expect("verify valid"));

        // Bit-flip on message must return false.
        let mut tampered_msg = msg.to_vec();
        tampered_msg[0] ^= 0x80;
        assert!(
            !adapter
                .verify_pq(&tampered_msg, &sig, &pk)
                .expect("verify tampered msg")
        );

        // Bit-flip on signature bytes (and updated b64) must return false.
        let mut tampered_sig = sig.clone();
        tampered_sig.signature_bytes[42] ^= 0x01;
        tampered_sig.signature_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &tampered_sig.signature_bytes,
        );
        assert!(
            !adapter
                .verify_pq(msg, &tampered_sig, &pk)
                .expect("verify tampered sig")
        );

        // Bit-flip on signature_bytes alone without updating signature_b64 must also return false.
        let mut tampered_sig_bytes_only = sig.clone();
        tampered_sig_bytes_only.signature_bytes[0] ^= 0x01;
        assert!(
            !adapter
                .verify_pq(msg, &tampered_sig_bytes_only, &pk)
                .expect("verify tampered sig bytes only")
        );

        // Wrong public key must return false.
        let other_pk = other.signing_public_key_bytes();
        assert!(
            !adapter
                .verify_pq(msg, &sig, &other_pk)
                .expect("verify wrong pk")
        );

        // Wrong algorithm label must return false.
        let mut wrong_alg = sig.clone();
        wrong_alg.algorithm = "Ed25519".into();
        assert!(
            !adapter
                .verify_pq(msg, &wrong_alg, &pk)
                .expect("verify wrong alg")
        );
    }

    #[test]
    fn argon2id_passphrase_hash_and_verify() {
        let adapter = PqCryptoAdapter::generate_ephemeral().expect("adapter");
        let passphrase = "correct-horse-quantum-battery-staple!";

        let hash_1 = adapter.hash_passphrase(passphrase).expect("hash 1");
        let hash_2 = adapter.hash_passphrase(passphrase).expect("hash 2");

        assert!(hash_1.starts_with("$argon2id$"));
        assert!(hash_2.starts_with("$argon2id$"));
        // Unique random salts produce different PHC strings.
        assert_ne!(hash_1, hash_2);

        assert!(
            adapter
                .verify_passphrase(passphrase, &hash_1)
                .expect("verify correct 1")
        );
        assert!(
            adapter
                .verify_passphrase(passphrase, &hash_2)
                .expect("verify correct 2")
        );
        assert!(
            !adapter
                .verify_passphrase("wrong-passphrase", &hash_1)
                .expect("verify wrong")
        );
        assert!(
            adapter
                .verify_passphrase(passphrase, "not-a-valid-phc-string")
                .is_err()
        );
    }

    #[test]
    fn hashing_ip_hmac_and_csprng() {
        let adapter_a = PqCryptoAdapter::generate_ephemeral().expect("adapter A");
        let adapter_b = PqCryptoAdapter::generate_ephemeral().expect("adapter B");

        // Known SHA-256 test vector for "abc".
        let sha_abc = adapter_a.sha256_hex(b"abc");
        assert_eq!(
            sha_abc.as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(adapter_a.sha256_bytes(b"abc").len(), 32);

        // HMAC-SHA256 IP hashing is deterministic per server salt and distinct across salts/IPs.
        let ip1_a1 = adapter_a.hash_ip("203.0.113.42");
        let ip1_a2 = adapter_a.hash_ip("203.0.113.42");
        let ip2_a = adapter_a.hash_ip("203.0.113.43");
        let ip1_b = adapter_b.hash_ip("203.0.113.42");
        assert_eq!(ip1_a1, ip1_a2);
        assert_ne!(ip1_a1, ip2_a);
        assert_ne!(ip1_a1, ip1_b);

        // CSPRNG byte generation.
        let r0 = adapter_a.generate_random_bytes(0).expect("rng 0");
        assert!(r0.is_empty());
        let r1 = adapter_a.generate_random_bytes(48).expect("rng 48");
        let r2 = adapter_a.generate_random_bytes(48).expect("rng 48 again");
        assert_eq!(r1.len(), 48);
        assert_ne!(r1, r2);
    }

    #[test]
    fn master_key_persistence_and_permissions() {
        let dir = unique_temp_dir("master-key");
        let key_path = dir.join("keys").join("master.key.json");

        // First call generates and persists the master key.
        let adapter_1 = PqCryptoAdapter::load_or_generate(&key_path).expect("first load_or_generate");
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&key_path)
                .expect("key file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "master.key.json must have 0600 permissions");

            let dir_mode = fs::metadata(key_path.parent().expect("parent"))
                .expect("keys dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "keys directory must have 0700 permissions");
        }

        let plaintext = b"persisted master key cross-restart decryption check";
        let aad = b"user:persisted";
        let ct = adapter_1
            .encrypt_envelope(plaintext, aad)
            .expect("encrypt with adapter 1");
        let sig = adapter_1.sign_pq(b"audit-entry-1").expect("sign with adapter 1");
        let ip_hash_1 = adapter_1.hash_ip("198.51.100.7");

        // Second call reloads identical keys from disk.
        let adapter_2 = PqCryptoAdapter::load_or_generate(&key_path).expect("second load_or_generate");
        assert_eq!(adapter_1.key_id(), adapter_2.key_id());
        assert_eq!(adapter_1.signing_key_id(), adapter_2.signing_key_id());
        assert_eq!(
            adapter_1.signing_public_key_bytes(),
            adapter_2.signing_public_key_bytes()
        );
        assert_eq!(ip_hash_1, adapter_2.hash_ip("198.51.100.7"));

        // Ciphertext encrypted before restart decrypts cleanly after reload.
        let pt = adapter_2
            .decrypt_envelope(&ct, aad)
            .expect("decrypt with reloaded adapter");
        assert_eq!(pt, plaintext);

        // Signature created before restart verifies cleanly after reload.
        assert!(
            adapter_2
                .verify_pq(b"audit-entry-1", &sig, &adapter_2.signing_public_key_bytes())
                .expect("verify signature after reload")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_corrupted_master_key_file_and_low_order_x25519_point() {
        // 1. Tampering with key_id in master.key.json must fail reload.
        let dir = unique_temp_dir("corrupt-key");
        let key_path = dir.join("master.key.json");
        let adapter = PqCryptoAdapter::load_or_generate(&key_path).expect("initial generate");

        let mut json_val: serde_json::Value =
            serde_json::from_slice(&fs::read(&key_path).expect("read key file"))
                .expect("parse key json");
        json_val["key_id"] = serde_json::Value::String("0000000000000000".into());
        fs::write(&key_path, serde_json::to_vec(&json_val).expect("serialize"))
            .expect("overwrite tampered key");
        assert!(
            PqCryptoAdapter::load_or_generate(&key_path).is_err(),
            "corrupted key_id in master.key.json MUST fail to load"
        );
        let _ = fs::remove_dir_all(&dir);

        // 2. Low-order all-zero X25519 ephemeral public key MUST be rejected.
        let mut ct = adapter
            .encrypt_envelope(b"small-subgroup-test", b"aad")
            .expect("encrypt");
        ct[1582..1614].fill(0u8);
        assert!(
            adapter.decrypt_envelope(&ct, b"aad").is_err(),
            "all-zero X25519 ephemeral public key MUST fail decryption"
        );

        // 3. Verify signature_b64-only PqSignature (as reconstructed from persisted JSON audit entries).
        let msg = b"audit-json-b64-only";
        let full_sig = adapter.sign_pq(msg).expect("sign");
        let b64_only_sig = distribuk_application::PqSignature {
            algorithm: full_sig.algorithm.clone(),
            signature_bytes: Vec::new(),
            signature_b64: full_sig.signature_b64.clone(),
            signer_key_id: full_sig.signer_key_id.clone(),
        };
        assert!(
            adapter
                .verify_pq(msg, &b64_only_sig, &adapter.signing_public_key_bytes())
                .expect("verify b64-only sig")
        );
    }

    #[test]
    fn rejects_mismatched_ml_kem_keypair_on_load() {
        let dir = unique_temp_dir("mlkem-mismatch");
        let key_path_a = dir.join("a.key.json");
        let key_path_b = dir.join("b.key.json");

        let _adapter_a = PqCryptoAdapter::load_or_generate(&key_path_a).expect("generate A");
        let _adapter_b = PqCryptoAdapter::load_or_generate(&key_path_b).expect("generate B");

        // Splice B's ML-KEM-1024 decapsulation key into A's master key file (leaving A's EK and key_id intact).
        let mut json_a: serde_json::Value =
            serde_json::from_slice(&fs::read(&key_path_a).expect("read A")).expect("parse A");
        let json_b: serde_json::Value =
            serde_json::from_slice(&fs::read(&key_path_b).expect("read B")).expect("parse B");
        json_a["ml_kem_1024_dk_b64"] = json_b["ml_kem_1024_dk_b64"].clone();

        fs::write(&key_path_a, serde_json::to_vec(&json_a).expect("serialize A"))
            .expect("write mismatched A");

        let err = PqCryptoAdapter::load_or_generate(&key_path_a)
            .expect_err("mismatched ML-KEM-1024 EK/DK pair MUST be rejected on load");
        assert!(
            err.to_string().contains("ML-KEM-1024"),
            "unexpected error message: {err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_overly_permissive_master_key_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir("perm-check");
        let key_path = dir.join("master.key.json");
        let _adapter = PqCryptoAdapter::load_or_generate(&key_path).expect("generate initial");

        // World-readable 0644 MUST be rejected.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        let err = PqCryptoAdapter::load_or_generate(&key_path)
            .expect_err("world-readable 0644 master.key.json MUST be rejected");
        assert!(
            err.to_string().contains("0644"),
            "error should report insecure mode: {err}"
        );

        // Group-readable 0640 MUST also be rejected.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o640))
            .expect("chmod 0640");
        assert!(
            PqCryptoAdapter::load_or_generate(&key_path).is_err(),
            "group-readable 0640 master.key.json MUST be rejected"
        );

        // Restoring 0600 allows loading again.
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        assert!(PqCryptoAdapter::load_or_generate(&key_path).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_first_boot_converges_on_single_master_key() {
        let dir = unique_temp_dir("concurrent-boot");
        let key_path = dir.join("keys").join("master.key.json");

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = key_path.clone();
                std::thread::spawn(move || {
                    let adapter = PqCryptoAdapter::load_or_generate(&p).expect("load_or_generate");
                    (adapter.key_id().to_owned(), adapter.signing_key_id())
                })
            })
            .collect();

        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect();
        let first = &results[0];
        for r in &results[1..] {
            assert_eq!(r, first, "all concurrent bootstrappers must converge on one key");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn otp_code_generation_hmac_binding_and_key_reload_determinism() {
        let dir = unique_temp_dir("otp-hmac");
        let key_path = dir.join("keys").join("master.key.json");

        let adapter1 = PqCryptoAdapter::load_or_generate(&key_path).expect("generate master key");
        // Verify master.key.json stays v1 backward-compatible (no new persisted otp key field).
        let raw_json = fs::read_to_string(&key_path).expect("read master.key.json");
        assert!(raw_json.contains("\"version\": 1"));
        assert!(!raw_json.contains("otp_hmac_key"));

        // Generate 256 codes and confirm 6 ASCII digits + diversity.
        let mut unique_codes = std::collections::HashSet::new();
        for _ in 0..256 {
            let code = adapter1.generate_otp_code().expect("generate_otp_code");
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
            unique_codes.insert(code);
        }
        assert!(unique_codes.len() > 240, "CSPRNG OTP codes must be well-distributed");

        // Constant-time HMAC binding to challenge_id + deterministic reload across restarts.
        let cid1 = distribuk_domain::OtpChallengeId::from_uuid(uuid::Uuid::new_v4());
        let cid2 = distribuk_domain::OtpChallengeId::from_uuid(uuid::Uuid::new_v4());
        let code = "004291";
        let digest = adapter1.hash_otp(cid1, code);
        assert!(adapter1.verify_otp(cid1, code, &digest));
        assert!(!adapter1.verify_otp(cid1, "004292", &digest));
        assert!(
            !adapter1.verify_otp(cid2, code, &digest),
            "HMAC must be cryptographically bound to challenge_id"
        );

        let adapter2 = PqCryptoAdapter::load_or_generate(&key_path).expect("reload master key");
        assert_eq!(
            adapter2.hash_otp(cid1, code),
            digest,
            "HKDF-derived otp_hmac_key must be deterministic across reloads"
        );
        assert!(adapter2.verify_otp(cid1, code, &digest));

        // Different master key must NOT verify the digest.
        let other = PqCryptoAdapter::generate_ephemeral().expect("ephemeral");
        assert!(!other.verify_otp(cid1, code, &digest));

        let _ = fs::remove_dir_all(&dir);
    }
}
