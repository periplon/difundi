use aes_gcm::aead::{Aead, Generate, KeyInit, Nonce, Payload};
use aes_gcm::Aes256Gcm;
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, SerDes as KemSerDes};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::{MASTER_KEY_ID_LEN, MasterKeyMaterial};

/// 4-byte magic prefix identifying a Distribuk `PqEnvelopeV1` binary blob.
pub const ENVELOPE_MAGIC: &[u8; 4] = b"DSTB";

/// Envelope binary format version (`0x01`).
pub const ENVELOPE_VERSION: u8 = 0x01;

/// Cipher suite flags: `0x01` = ML-KEM-1024 + X25519 + AES-256-GCM.
pub const ENVELOPE_FLAGS_MLKEM1024_X25519_AES256GCM: u8 = 0x01;

/// Length in bytes of an ML-KEM-1024 ciphertext (1,568 bytes).
pub const ML_KEM_1024_CT_LEN: usize = ml_kem_1024::CT_LEN;

/// Length in bytes of an ephemeral X25519 public key (32 bytes).
pub const X25519_PK_LEN: usize = 32;

/// Length in bytes of an AES-256-GCM nonce (12 bytes).
pub const AES_GCM_NONCE_LEN: usize = 12;

/// Length in bytes of an AES-256-GCM authentication tag (16 bytes).
pub const AES_GCM_TAG_LEN: usize = 16;

/// Length in bytes of the ephemeral AES-256 Data Encryption Key (32 bytes).
pub const DEK_LEN: usize = 32;

/// Length in bytes of the wrapped DEK + GCM tag (48 bytes).
pub const WRAPPED_DEK_LEN: usize = DEK_LEN + AES_GCM_TAG_LEN;

/// Fixed byte length of the authenticated header prefix before the wrapped DEK:
/// `magic(4) + version(1) + flags(1) + key_id(8) + ml_kem_ct(1568) + x25519_pk(32) + wrap_nonce(12) = 1626`.
pub const HEADER_PREFIX_LEN: usize =
    4 + 1 + 1 + MASTER_KEY_ID_LEN + ML_KEM_1024_CT_LEN + X25519_PK_LEN + AES_GCM_NONCE_LEN;

/// Total fixed header length preceding the encrypted payload ciphertext:
/// `header_prefix(1626) + wrapped_dek(48) + payload_nonce(12) = 1686`.
pub const ENVELOPE_HEADER_LEN: usize = HEADER_PREFIX_LEN + WRAPPED_DEK_LEN + AES_GCM_NONCE_LEN;

/// Minimum valid envelope size (empty plaintext still carries a 16-byte GCM payload tag).
pub const ENVELOPE_MIN_LEN: usize = ENVELOPE_HEADER_LEN + AES_GCM_TAG_LEN;

/// Domain-separated HKDF-SHA256 salt for hybrid KEM KEK derivation.
const HKDF_SALT: &[u8] = b"distribuk-pq-hybrid-kem-v1";

// Fixed byte offsets within `PqEnvelopeV1`.
const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_FLAGS: usize = 5;
const OFF_KEY_ID: usize = 6;
const OFF_ML_KEM_CT: usize = OFF_KEY_ID + MASTER_KEY_ID_LEN;
const OFF_X25519_PK: usize = OFF_ML_KEM_CT + ML_KEM_1024_CT_LEN;
const OFF_WRAP_NONCE: usize = OFF_X25519_PK + X25519_PK_LEN;
const OFF_WRAPPED_DEK: usize = OFF_WRAP_NONCE + AES_GCM_NONCE_LEN;
const OFF_PAYLOAD_NONCE: usize = OFF_WRAPPED_DEK + WRAPPED_DEK_LEN;
const OFF_PAYLOAD: usize = OFF_PAYLOAD_NONCE + AES_GCM_NONCE_LEN;

/// Encrypts `plaintext` into a `PqEnvelopeV1` bound to `aad`.
///
/// Format:
/// - `[0..4]`     Magic: `b"DSTB"`
/// - `[4]`        Version: `0x01`
/// - `[5]`        Flags: `0x01` (ML-KEM-1024 + X25519 + AES-256-GCM)
/// - `[6..14]`    Key ID (8 bytes)
/// - `[14..1582]` ML-KEM-1024 ciphertext (1,568 bytes)
/// - `[1582..1614]` Ephemeral X25519 public key (32 bytes)
/// - `[1614..1626]` Wrap nonce (12 bytes)
/// - `[1626..1674]` Wrapped DEK + GCM tag (48 bytes)
/// - `[1674..1686]` Payload nonce (12 bytes)
/// - `[1686..]`   Encrypted payload + GCM tag (`N + 16` bytes)
pub fn encrypt_envelope_v1(
    master: &MasterKeyMaterial,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    // 1. ML-KEM-1024 encapsulation against master public encapsulation key.
    let (ss_mlkem, ct_mlkem) = master
        .ml_kem_ek
        .try_encaps()
        .map_err(|e| CryptoError::Encryption(format!("ML-KEM-1024 encaps failed: {e}")))?;
    let ss_mlkem_bytes = Zeroizing::new(ss_mlkem.into_bytes());
    let ct_mlkem_bytes = ct_mlkem.into_bytes();

    // 2. Ephemeral X25519 ECDH against master static X25519 public key.
    let eph_sk = EphemeralSecret::random();
    let eph_pk = X25519PublicKey::from(&eph_sk);
    let ss_x25519 = eph_sk.diffie_hellman(&master.x25519_pk);
    if !ss_x25519.was_contributory() {
        return Err(CryptoError::Encryption(
            "non-contributory X25519 shared secret".into(),
        ));
    }

    // 3. Derive 256-bit KEK via HKDF-SHA256(ikm = ss_mlkem || ss_x25519, salt, info = key_id || aad).
    let key_id = master.key_id_bytes();
    let kek = derive_kek(&ss_mlkem_bytes, ss_x25519.as_bytes(), &key_id, aad)?;

    // 4. Generate random 256-bit DEK and fresh 96-bit nonces.
    let dek = Zeroizing::new(
        <[u8; DEK_LEN]>::try_generate()
            .map_err(|e| CryptoError::Rng(format!("DEK RNG failure: {e}")))?,
    );
    let wrap_nonce_bytes = <[u8; AES_GCM_NONCE_LEN]>::try_generate()
        .map_err(|e| CryptoError::Rng(format!("wrap nonce RNG failure: {e}")))?;
    let payload_nonce_bytes = <[u8; AES_GCM_NONCE_LEN]>::try_generate()
        .map_err(|e| CryptoError::Rng(format!("payload nonce RNG failure: {e}")))?;

    // 5. Assemble the authenticated header prefix (`[0..HEADER_PREFIX_LEN]`).
    let mut envelope = Vec::with_capacity(ENVELOPE_HEADER_LEN + plaintext.len() + AES_GCM_TAG_LEN);
    envelope.extend_from_slice(ENVELOPE_MAGIC);
    envelope.push(ENVELOPE_VERSION);
    envelope.push(ENVELOPE_FLAGS_MLKEM1024_X25519_AES256GCM);
    envelope.extend_from_slice(&key_id);
    envelope.extend_from_slice(&ct_mlkem_bytes);
    envelope.extend_from_slice(eph_pk.as_bytes());
    envelope.extend_from_slice(&wrap_nonce_bytes);
    debug_assert_eq!(envelope.len(), HEADER_PREFIX_LEN);

    // Build combined AAD = header_prefix || aad.
    let mut combined_aad = Vec::with_capacity(HEADER_PREFIX_LEN + aad.len());
    combined_aad.extend_from_slice(&envelope[..HEADER_PREFIX_LEN]);
    combined_aad.extend_from_slice(aad);

    // 6. Wrap DEK with AES-256-GCM(KEK, wrap_nonce, DEK, aad = header_prefix || aad).
    let kek_cipher = Aes256Gcm::new_from_slice(&kek[..])
        .map_err(|e| CryptoError::Encryption(format!("KEK cipher init: {e}")))?;
    let wrap_nonce = Nonce::<Aes256Gcm>::from(wrap_nonce_bytes);
    let wrapped_dek = kek_cipher
        .encrypt(
            &wrap_nonce,
            Payload {
                msg: &dek[..],
                aad: &combined_aad,
            },
        )
        .map_err(|_| CryptoError::Encryption("DEK wrapping failed".into()))?;
    if wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(CryptoError::Encryption("unexpected wrapped DEK size".into()));
    }

    // 7. Encrypt payload with AES-256-GCM(DEK, payload_nonce, plaintext, aad = header_prefix || aad).
    let dek_cipher = Aes256Gcm::new_from_slice(&dek[..])
        .map_err(|e| CryptoError::Encryption(format!("DEK cipher init: {e}")))?;
    let payload_nonce = Nonce::<Aes256Gcm>::from(payload_nonce_bytes);
    let ciphertext = dek_cipher
        .encrypt(
            &payload_nonce,
            Payload {
                msg: plaintext,
                aad: &combined_aad,
            },
        )
        .map_err(|_| CryptoError::Encryption("payload encryption failed".into()))?;

    envelope.extend_from_slice(&wrapped_dek);
    envelope.extend_from_slice(&payload_nonce_bytes);
    envelope.extend_from_slice(&ciphertext);

    Ok(envelope)
}

/// Decrypts and authenticates a `PqEnvelopeV1` binary envelope using `master` and expected `aad`.
pub fn decrypt_envelope_v1(
    master: &MasterKeyMaterial,
    envelope_bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if envelope_bytes.len() < ENVELOPE_MIN_LEN {
        return Err(CryptoError::Decryption(
            "envelope shorter than minimum valid length".into(),
        ));
    }

    if &envelope_bytes[OFF_MAGIC..OFF_VERSION] != ENVELOPE_MAGIC {
        return Err(CryptoError::Decryption("invalid envelope magic".into()));
    }
    if envelope_bytes[OFF_VERSION] != ENVELOPE_VERSION {
        return Err(CryptoError::Decryption(format!(
            "unsupported envelope version: 0x{:02x}",
            envelope_bytes[OFF_VERSION]
        )));
    }
    if envelope_bytes[OFF_FLAGS] != ENVELOPE_FLAGS_MLKEM1024_X25519_AES256GCM {
        return Err(CryptoError::Decryption(format!(
            "unsupported envelope flags: 0x{:02x}",
            envelope_bytes[OFF_FLAGS]
        )));
    }

    let key_id_slice = &envelope_bytes[OFF_KEY_ID..OFF_ML_KEM_CT];
    let expected_key_id = master.key_id_bytes();
    if !bool::from(key_id_slice.ct_eq(&expected_key_id)) {
        return Err(CryptoError::Decryption(
            "envelope key_id does not match active master key".into(),
        ));
    }

    // Parse fixed-size fields.
    let mut ct_bytes = [0u8; ML_KEM_1024_CT_LEN];
    ct_bytes.copy_from_slice(&envelope_bytes[OFF_ML_KEM_CT..OFF_X25519_PK]);
    let ct_mlkem = ml_kem_1024::CipherText::try_from_bytes(ct_bytes)
        .map_err(|e| CryptoError::Decryption(format!("invalid ML-KEM-1024 ciphertext: {e}")))?;

    let mut eph_pk_bytes = [0u8; X25519_PK_LEN];
    eph_pk_bytes.copy_from_slice(&envelope_bytes[OFF_X25519_PK..OFF_WRAP_NONCE]);
    let eph_pk = X25519PublicKey::from(eph_pk_bytes);

    let mut wrap_nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    wrap_nonce_bytes.copy_from_slice(&envelope_bytes[OFF_WRAP_NONCE..OFF_WRAPPED_DEK]);

    let wrapped_dek = &envelope_bytes[OFF_WRAPPED_DEK..OFF_PAYLOAD_NONCE];

    let mut payload_nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    payload_nonce_bytes.copy_from_slice(&envelope_bytes[OFF_PAYLOAD_NONCE..OFF_PAYLOAD]);

    let ciphertext = &envelope_bytes[OFF_PAYLOAD..];

    // 1. ML-KEM-1024 decapsulation.
    let ss_mlkem = master
        .ml_kem_dk
        .try_decaps(&ct_mlkem)
        .map_err(|e| CryptoError::Decryption(format!("ML-KEM-1024 decaps failed: {e}")))?;
    let ss_mlkem_bytes = Zeroizing::new(ss_mlkem.into_bytes());

    // 2. X25519 ECDH with contributory check (rejects small-subgroup / low-order points).
    let ss_x25519 = master.x25519_sk.diffie_hellman(&eph_pk);
    if !ss_x25519.was_contributory() {
        return Err(CryptoError::Decryption(
            "non-contributory X25519 ephemeral public key".into(),
        ));
    }

    // 3. Re-derive KEK via HKDF-SHA256.
    let kek = derive_kek(&ss_mlkem_bytes, ss_x25519.as_bytes(), &expected_key_id, aad)?;

    // Build combined AAD = header_prefix || aad.
    let mut combined_aad = Vec::with_capacity(HEADER_PREFIX_LEN + aad.len());
    combined_aad.extend_from_slice(&envelope_bytes[..HEADER_PREFIX_LEN]);
    combined_aad.extend_from_slice(aad);

    // 4. Unwrap and authenticate the 256-bit DEK.
    let kek_cipher = Aes256Gcm::new_from_slice(&kek[..])
        .map_err(|e| CryptoError::Decryption(format!("KEK cipher init: {e}")))?;
    let wrap_nonce = Nonce::<Aes256Gcm>::from(wrap_nonce_bytes);
    let dek = Zeroizing::new(
        kek_cipher
            .decrypt(
                &wrap_nonce,
                Payload {
                    msg: wrapped_dek,
                    aad: &combined_aad,
                },
            )
            .map_err(|_| CryptoError::Decryption("DEK authentication failed".into()))?,
    );
    if dek.len() != DEK_LEN {
        return Err(CryptoError::Decryption("unwrapped DEK length mismatch".into()));
    }

    // 5. Decrypt and authenticate the payload.
    let dek_cipher = Aes256Gcm::new_from_slice(&dek[..])
        .map_err(|e| CryptoError::Decryption(format!("DEK cipher init: {e}")))?;
    let payload_nonce = Nonce::<Aes256Gcm>::from(payload_nonce_bytes);
    let plaintext = dek_cipher
        .decrypt(
            &payload_nonce,
            Payload {
                msg: ciphertext,
                aad: &combined_aad,
            },
        )
        .map_err(|_| CryptoError::Decryption("payload authentication failed".into()))?;

    Ok(plaintext)
}

fn derive_kek(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    key_id: &[u8; MASTER_KEY_ID_LEN],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_mlkem);
    ikm[32..].copy_from_slice(ss_x25519);

    let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm[..]);
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand_multi_info(&[&key_id[..], aad], &mut kek[..])
        .map_err(|_| CryptoError::Encryption("HKDF-SHA256 expand failed".into()))?;

    Ok(kek)
}
