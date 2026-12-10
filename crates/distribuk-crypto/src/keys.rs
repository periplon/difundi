use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use aes_gcm::aead::Generate;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps as KemDecaps, Encaps as KemEncaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as _};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CryptoError;

/// Length in bytes of the envelope `key_id` fingerprint (first 8 bytes of SHA-256 of master KEM public keys).
pub const MASTER_KEY_ID_LEN: usize = 8;

/// Length in bytes of the ML-DSA-65 signing key fingerprint (16 bytes -> 32 lowercase hex chars).
pub const SIGNING_KEY_ID_BYTES_LEN: usize = 16;

/// Length in bytes of the server IP hashing HMAC secret salt.
pub const IP_HASH_SALT_LEN: usize = 32;

/// Length in bytes of the HKDF-derived Email OTP HMAC secret key.
pub const OTP_HMAC_KEY_LEN: usize = 32;

const MASTER_SUBKEY_HKDF_SALT: &[u8] = b"distribuk-master-subkeys-v1";
const OTP_HMAC_SUBKEY_INFO: &[u8] = b"distribuk:v1:otp-hmac-key";

/// Master key material holding all post-quantum & hybrid cryptographic identities for a Distribuk node.
///
/// Sensitive secret fields are zeroized automatically when dropped (`ZeroizeOnDrop`).
#[derive(ZeroizeOnDrop)]
pub struct MasterKeyMaterial {
    pub(crate) ml_kem_ek: ml_kem_1024::EncapsKey,
    pub(crate) ml_kem_dk: ml_kem_1024::DecapsKey,
    pub(crate) x25519_pk: X25519PublicKey,
    // `x25519_dalek::StaticSecret` implements `ZeroizeOnDrop` via its own `Drop` impl.
    #[zeroize(skip)]
    pub(crate) x25519_sk: X25519StaticSecret,
    pub(crate) ml_dsa_pk: ml_dsa_65::PublicKey,
    pub(crate) ml_dsa_sk: ml_dsa_65::PrivateKey,
    pub(crate) ip_hash_salt: Zeroizing<[u8; IP_HASH_SALT_LEN]>,
    pub(crate) otp_hmac_key: Zeroizing<[u8; OTP_HMAC_KEY_LEN]>,

    #[zeroize(skip)]
    pub(crate) ml_dsa_pk_bytes: Vec<u8>,
    #[zeroize(skip)]
    pub(crate) ml_dsa_pk_b64: String,
    #[zeroize(skip)]
    pub(crate) key_id_bytes: [u8; MASTER_KEY_ID_LEN],
    #[zeroize(skip)]
    pub(crate) key_id_hex: String,
    #[zeroize(skip)]
    pub(crate) signing_key_id: String,
}

impl fmt::Debug for MasterKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeyMaterial")
            .field("key_id", &self.key_id_hex)
            .field("signing_key_id", &self.signing_key_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// On-disk JSON representation of `master.key.json`.
///
/// Implements `ZeroizeOnDrop` so base64-encoded private key strings are wiped from memory after
/// serialization or deserialization.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct MasterKeyFile {
    version: u8,
    key_id: String,
    ml_kem_1024_ek_b64: String,
    ml_kem_1024_dk_b64: String,
    x25519_pk_b64: String,
    x25519_sk_b64: String,
    ml_dsa_65_pk_b64: String,
    ml_dsa_65_sk_b64: String,
    ip_hash_salt_b64: String,
}

impl MasterKeyMaterial {
    /// Generates a fresh, ephemeral set of master keys using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let (ml_kem_ek, ml_kem_dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| CryptoError::KeyGeneration(format!("ML-KEM-1024 keygen: {e}")))?;

        let x25519_sk_bytes = Zeroizing::new(
            <[u8; 32]>::try_generate()
                .map_err(|e| CryptoError::Rng(format!("X25519 keygen RNG: {e}")))?,
        );
        let x25519_sk = X25519StaticSecret::from(*x25519_sk_bytes);
        let x25519_pk = X25519PublicKey::from(&x25519_sk);

        let (ml_dsa_pk, ml_dsa_sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| CryptoError::KeyGeneration(format!("ML-DSA-65 keygen: {e}")))?;

        let ip_hash_salt = Zeroizing::new(
            <[u8; IP_HASH_SALT_LEN]>::try_generate()
                .map_err(|e| CryptoError::Rng(format!("IP salt RNG: {e}")))?,
        );

        Ok(Self::assemble(
            ml_kem_ek,
            ml_kem_dk,
            x25519_pk,
            x25519_sk,
            ml_dsa_pk,
            ml_dsa_sk,
            ip_hash_salt,
        ))
    }

    /// Loads `master.key.json` from `key_path` if it exists, or atomically generates and persists
    /// a new master key file with strict `0600` permissions (and `0700` parent directory on Unix).
    ///
    /// Uses non-overwriting atomic link creation so concurrent first-boot callers converge onto a
    /// single master key rather than clobbering each other.
    pub fn load_or_generate(key_path: &Path) -> Result<Self, CryptoError> {
        if let Some(parent) = key_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_secure_dir(parent)?;
        }

        match File::open(key_path) {
            Ok(file) => Self::load_from_open_file(key_path, file),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let material = Self::generate()?;
                match material.save_atomically_if_absent(key_path)? {
                    PersistOutcome::Created => Ok(material),
                    PersistOutcome::AlreadyExists => Self::load_from_file(key_path),
                }
            }
            Err(err) => Err(CryptoError::KeyPersistence(format!(
                "failed to open {}: {err}",
                key_path.display()
            ))),
        }
    }

    /// Returns the 16-character lowercase hex master KEM key identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id_hex
    }

    /// Returns the raw 8-byte master KEM key identifier embedded in `PqEnvelopeV1` headers.
    pub fn key_id_bytes(&self) -> [u8; MASTER_KEY_ID_LEN] {
        self.key_id_bytes
    }

    /// Returns the 32-character lowercase hex SHA-256 fingerprint of the ML-DSA-65 public key.
    pub fn signing_key_id(&self) -> &str {
        &self.signing_key_id
    }

    /// Returns the raw ML-DSA-65 public verification key bytes (1,952 bytes).
    pub fn signing_public_key_bytes(&self) -> &[u8] {
        &self.ml_dsa_pk_bytes
    }

    /// Returns the standard base64-encoded ML-DSA-65 public verification key.
    pub fn signing_public_key_b64(&self) -> &str {
        &self.ml_dsa_pk_b64
    }

    /// Returns the 32-byte server IP hashing secret salt.
    pub(crate) fn ip_hash_salt(&self) -> &[u8; IP_HASH_SALT_LEN] {
        &self.ip_hash_salt
    }

    /// Returns the 32-byte HKDF-derived Email OTP HMAC subkey.
    pub(crate) fn otp_hmac_key(&self) -> &[u8; OTP_HMAC_KEY_LEN] {
        &self.otp_hmac_key
    }

    fn assemble(
        ml_kem_ek: ml_kem_1024::EncapsKey,
        ml_kem_dk: ml_kem_1024::DecapsKey,
        x25519_pk: X25519PublicKey,
        x25519_sk: X25519StaticSecret,
        ml_dsa_pk: ml_dsa_65::PublicKey,
        ml_dsa_sk: ml_dsa_65::PrivateKey,
        ip_hash_salt: Zeroizing<[u8; IP_HASH_SALT_LEN]>,
    ) -> Self {
        let ml_kem_ek_bytes = ml_kem_ek.clone().into_bytes();
        let key_id_bytes = compute_master_key_id(&ml_kem_ek_bytes, x25519_pk.as_bytes());
        let key_id_hex = hex::encode(key_id_bytes);

        let ml_dsa_pk_arr = ml_dsa_pk.clone().into_bytes();
        let ml_dsa_pk_bytes = ml_dsa_pk_arr.to_vec();
        let ml_dsa_pk_b64 = BASE64.encode(&ml_dsa_pk_bytes);
        let signing_key_id = compute_signing_key_id(&ml_dsa_pk_bytes);

        // Deterministically derive a domain-separated 256-bit OTP HMAC subkey from master secret entropy
        // without changing the on-disk `master.key.json` v1 schema.
        let mut ikm = Zeroizing::new([0u8; 64]);
        let x25519_secret_bytes = Zeroizing::new(x25519_sk.to_bytes());
        ikm[..32].copy_from_slice(&*x25519_secret_bytes);
        ikm[32..].copy_from_slice(&*ip_hash_salt);
        let hk = Hkdf::<Sha256>::new(Some(MASTER_SUBKEY_HKDF_SALT), &*ikm);
        let mut otp_hmac_key = Zeroizing::new([0u8; OTP_HMAC_KEY_LEN]);
        hk.expand(OTP_HMAC_SUBKEY_INFO, &mut *otp_hmac_key)
            .expect("HKDF-SHA256 output length (32 bytes) is always valid");

        Self {
            ml_kem_ek,
            ml_kem_dk,
            x25519_pk,
            x25519_sk,
            ml_dsa_pk,
            ml_dsa_sk,
            ip_hash_salt,
            otp_hmac_key,
            ml_dsa_pk_bytes,
            ml_dsa_pk_b64,
            key_id_bytes,
            key_id_hex,
            signing_key_id,
        }
    }

    fn load_from_file(key_path: &Path) -> Result<Self, CryptoError> {
        let file = File::open(key_path).map_err(|e| {
            CryptoError::KeyPersistence(format!("failed to open {}: {e}", key_path.display()))
        })?;
        Self::load_from_open_file(key_path, file)
    }

    fn load_from_open_file(key_path: &Path, mut file: File) -> Result<Self, CryptoError> {
        let metadata = file.metadata().map_err(|e| {
            CryptoError::KeyPersistence(format!(
                "failed to inspect metadata for {}: {e}",
                key_path.display()
            ))
        })?;
        if !metadata.is_file() {
            return Err(CryptoError::KeyPersistence(format!(
                "{} is not a regular file",
                key_path.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            if (mode & 0o077) != 0 {
                return Err(CryptoError::KeyPersistence(format!(
                    "refusing to load {} with overly permissive mode {:04o}; expected 0600",
                    key_path.display(),
                    mode & 0o777
                )));
            }
        }

        let mut raw_bytes = Zeroizing::new(Vec::new());
        file.read_to_end(&mut raw_bytes).map_err(|e| {
            CryptoError::KeyPersistence(format!("failed to read {}: {e}", key_path.display()))
        })?;

        let parsed: MasterKeyFile = serde_json::from_slice(&raw_bytes).map_err(|e| {
            CryptoError::InvalidKeyMaterial(format!(
                "failed to parse {}: {e}",
                key_path.display()
            ))
        })?;

        if parsed.version != 1 {
            return Err(CryptoError::InvalidKeyMaterial(format!(
                "unsupported master key version: {}",
                parsed.version
            )));
        }

        let ek_arr: [u8; ml_kem_1024::EK_LEN] =
            decode_b64_fixed(&parsed.ml_kem_1024_ek_b64, "ml_kem_1024_ek_b64")?;
        let dk_arr: Zeroizing<[u8; ml_kem_1024::DK_LEN]> = Zeroizing::new(decode_b64_fixed(
            &parsed.ml_kem_1024_dk_b64,
            "ml_kem_1024_dk_b64",
        )?);
        let x25519_pk_arr: [u8; 32] = decode_b64_fixed(&parsed.x25519_pk_b64, "x25519_pk_b64")?;
        let x25519_sk_arr: Zeroizing<[u8; 32]> =
            Zeroizing::new(decode_b64_fixed(&parsed.x25519_sk_b64, "x25519_sk_b64")?);
        let dsa_pk_arr: [u8; ml_dsa_65::PK_LEN] =
            decode_b64_fixed(&parsed.ml_dsa_65_pk_b64, "ml_dsa_65_pk_b64")?;
        let dsa_sk_arr: Zeroizing<[u8; ml_dsa_65::SK_LEN]> = Zeroizing::new(decode_b64_fixed(
            &parsed.ml_dsa_65_sk_b64,
            "ml_dsa_65_sk_b64",
        )?);
        let ip_hash_salt: Zeroizing<[u8; IP_HASH_SALT_LEN]> = Zeroizing::new(decode_b64_fixed(
            &parsed.ip_hash_salt_b64,
            "ip_hash_salt_b64",
        )?);

        let ml_kem_ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid ML-KEM-1024 EK: {e}")))?;
        let ml_kem_dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
            .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid ML-KEM-1024 DK: {e}")))?;
        verify_ml_kem_keypair_consistency(&ml_kem_ek, &ml_kem_dk)?;

        let x25519_sk = X25519StaticSecret::from(*x25519_sk_arr);
        let derived_x25519_pk = X25519PublicKey::from(&x25519_sk);
        if !bool::from(derived_x25519_pk.as_bytes().ct_eq(&x25519_pk_arr)) {
            return Err(CryptoError::InvalidKeyMaterial(
                "X25519 public key does not match secret key".into(),
            ));
        }

        let ml_dsa_pk = ml_dsa_65::PublicKey::try_from_bytes(dsa_pk_arr)
            .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid ML-DSA-65 PK: {e}")))?;
        let ml_dsa_sk = ml_dsa_65::PrivateKey::try_from_bytes(*dsa_sk_arr)
            .map_err(|e| CryptoError::InvalidKeyMaterial(format!("invalid ML-DSA-65 SK: {e}")))?;
        let derived_dsa_pk_bytes = ml_dsa_sk.get_public_key().into_bytes();
        if !bool::from(derived_dsa_pk_bytes.ct_eq(&dsa_pk_arr)) {
            return Err(CryptoError::InvalidKeyMaterial(
                "ML-DSA-65 public key does not match private key".into(),
            ));
        }

        let expected_key_id = hex::encode(compute_master_key_id(&ek_arr, &x25519_pk_arr));
        if !bool::from(parsed.key_id.as_bytes().ct_eq(expected_key_id.as_bytes())) {
            return Err(CryptoError::InvalidKeyMaterial(
                "master key_id does not match public key fingerprint".into(),
            ));
        }

        Ok(Self::assemble(
            ml_kem_ek,
            ml_kem_dk,
            derived_x25519_pk,
            x25519_sk,
            ml_dsa_pk,
            ml_dsa_sk,
            ip_hash_salt,
        ))
    }

    fn save_atomically_if_absent(&self, key_path: &Path) -> Result<PersistOutcome, CryptoError> {
        let ek_bytes = self.ml_kem_ek.clone().into_bytes();
        let dk_bytes = Zeroizing::new(self.ml_kem_dk.clone().into_bytes());
        let dsa_sk_bytes = Zeroizing::new(self.ml_dsa_sk.clone().into_bytes());
        let x25519_sk_bytes = Zeroizing::new(self.x25519_sk.to_bytes());

        let file_model = MasterKeyFile {
            version: 1,
            key_id: self.key_id_hex.clone(),
            ml_kem_1024_ek_b64: BASE64.encode(ek_bytes),
            ml_kem_1024_dk_b64: BASE64.encode(&dk_bytes[..]),
            x25519_pk_b64: BASE64.encode(self.x25519_pk.as_bytes()),
            x25519_sk_b64: BASE64.encode(&x25519_sk_bytes[..]),
            ml_dsa_65_pk_b64: self.ml_dsa_pk_b64.clone(),
            ml_dsa_65_sk_b64: BASE64.encode(&dsa_sk_bytes[..]),
            ip_hash_salt_b64: BASE64.encode(&self.ip_hash_salt[..]),
        };

        let serialized = Zeroizing::new(serde_json::to_vec_pretty(&file_model).map_err(|e| {
            CryptoError::KeyPersistence(format!("failed to serialize master key: {e}"))
        })?);

        let parent = key_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let filename = key_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("master.key.json");

        let rand_suffix = <[u8; 8]>::try_generate()
            .map_err(|e| CryptoError::Rng(format!("temp filename RNG: {e}")))?;
        let tmp_path = parent.join(format!(".{filename}.tmp.{}", hex::encode(rand_suffix)));

        let write_result = (|| -> Result<PersistOutcome, CryptoError> {
            let mut file = create_secure_file(&tmp_path)?;
            file.write_all(&serialized).map_err(|e| {
                CryptoError::KeyPersistence(format!("failed writing temp master key: {e}"))
            })?;
            file.sync_all().map_err(|e| {
                CryptoError::KeyPersistence(format!("failed syncing temp master key: {e}"))
            })?;
            drop(file);

            // Atomically publish `key_path` ONLY if absent (`hard_link` never overwrites an existing file).
            match fs::hard_link(&tmp_path, key_path) {
                Ok(()) => {
                    let _ = fs::remove_file(&tmp_path);
                    if let Ok(dir) = File::open(parent) {
                        let _ = dir.sync_all();
                    }
                    Ok(PersistOutcome::Created)
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&tmp_path);
                    Ok(PersistOutcome::AlreadyExists)
                }
                Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                    // Rare fallback for filesystems without hard-link support.
                    if key_path.exists() {
                        let _ = fs::remove_file(&tmp_path);
                        return Ok(PersistOutcome::AlreadyExists);
                    }
                    fs::rename(&tmp_path, key_path).map_err(|e| {
                        CryptoError::KeyPersistence(format!(
                            "failed renaming temp master key to {}: {e}",
                            key_path.display()
                        ))
                    })?;
                    if let Ok(dir) = File::open(parent) {
                        let _ = dir.sync_all();
                    }
                    Ok(PersistOutcome::Created)
                }
                Err(err) => Err(CryptoError::KeyPersistence(format!(
                    "failed linking temp master key to {}: {err}",
                    key_path.display()
                ))),
            }
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result
    }
}

enum PersistOutcome {
    Created,
    AlreadyExists,
}

fn verify_ml_kem_keypair_consistency(
    ek: &ml_kem_1024::EncapsKey,
    dk: &ml_kem_1024::DecapsKey,
) -> Result<(), CryptoError> {
    let (ss_enc, ct) = ek.try_encaps().map_err(|e| {
        CryptoError::InvalidKeyMaterial(format!("ML-KEM-1024 consistency encaps failed: {e}"))
    })?;
    let ss_dec = dk.try_decaps(&ct).map_err(|e| {
        CryptoError::InvalidKeyMaterial(format!("ML-KEM-1024 consistency decaps failed: {e}"))
    })?;
    let ss_enc_bytes = Zeroizing::new(ss_enc.into_bytes());
    let ss_dec_bytes = Zeroizing::new(ss_dec.into_bytes());
    if !bool::from(ss_enc_bytes.ct_eq(&ss_dec_bytes[..])) {
        return Err(CryptoError::InvalidKeyMaterial(
            "ML-KEM-1024 encapsulation key does not match decapsulation key".into(),
        ));
    }
    Ok(())
}

fn compute_master_key_id(
    ml_kem_ek_bytes: &[u8; ml_kem_1024::EK_LEN],
    x25519_pk_bytes: &[u8; 32],
) -> [u8; MASTER_KEY_ID_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(ml_kem_ek_bytes);
    hasher.update(x25519_pk_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; MASTER_KEY_ID_LEN];
    out.copy_from_slice(&digest[..MASTER_KEY_ID_LEN]);
    out
}

fn compute_signing_key_id(ml_dsa_pk_bytes: &[u8]) -> String {
    let digest = Sha256::digest(ml_dsa_pk_bytes);
    hex::encode(&digest[..SIGNING_KEY_ID_BYTES_LEN])
}

fn decode_b64_fixed<const N: usize>(b64: &str, field: &str) -> Result<[u8; N], CryptoError> {
    let decoded = Zeroizing::new(BASE64.decode(b64).map_err(|e| {
        CryptoError::InvalidKeyMaterial(format!("invalid base64 for {field}: {e}"))
    })?);
    if decoded.len() != N {
        return Err(CryptoError::InvalidKeyMaterial(format!(
            "invalid length for {field}: expected {N} bytes, got {}",
            decoded.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn ensure_secure_dir(dir: &Path) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    CryptoError::KeyPersistence(format!(
                        "failed creating key directory {}: {e}",
                        dir.display()
                    ))
                })?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            CryptoError::KeyPersistence(format!(
                "failed setting 0700 permissions on {}: {e}",
                dir.display()
            ))
        })?;
    }

    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| {
            CryptoError::KeyPersistence(format!(
                "failed creating key directory {}: {e}",
                dir.display()
            ))
        })?;
    }

    Ok(())
}

fn create_secure_file(path: &Path) -> Result<File, CryptoError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let file = opts.open(path).map_err(|e| {
            CryptoError::KeyPersistence(format!("failed creating {}: {e}", path.display()))
        })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                CryptoError::KeyPersistence(format!(
                    "failed setting 0600 permissions on {}: {e}",
                    path.display()
                ))
            })?;
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        opts.open(path).map_err(|e| {
            CryptoError::KeyPersistence(format!("failed creating {}: {e}", path.display()))
        })
    }
}
