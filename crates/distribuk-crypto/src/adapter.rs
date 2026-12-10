use std::path::Path;

use aes_gcm::aead::Generate;
use argon2::{
    Argon2,
    password_hash::{Error as PasswordHashError, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use distribuk_application::{AppResult, ApplicationError, CryptoPort, PqSignature};
use distribuk_domain::{OtpChallengeId, Sha256Hex};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as _, Verifier as _};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac as _};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::envelope::{decrypt_envelope_v1, encrypt_envelope_v1};
use crate::error::CryptoError;
use crate::keys::MasterKeyMaterial;

/// Canonical identifier for Distribuk's hybrid post-quantum KEM suite.
pub const PQ_KEM_NAME: &str = "ML-KEM-1024+X25519";

/// Canonical identifier for Distribuk's post-quantum digital signature suite.
pub const PQ_SIG_NAME: &str = "ML-DSA-65";

/// Domain separation context string passed to FIPS 204 ML-DSA-65 signing & verification.
pub const AUDIT_SIG_CONTEXT: &[u8] = b"distribuk-audit-v1";

type HmacSha256 = Hmac<Sha256>;

/// Production post-quantum cryptography adapter implementing [`CryptoPort`].
///
/// Combines:
/// - **Hybrid Envelope Encryption (`PqEnvelopeV1`)**: ML-KEM-1024 (FIPS 203) + X25519 + HKDF-SHA256 + AES-256-GCM
/// - **Post-Quantum Signatures**: ML-DSA-65 (FIPS 204) with context `b"distribuk-audit-v1"`
/// - **Passphrase Hashing**: Argon2id v19 (PHC format) with constant-time verification
/// - **Hashing & Privacy**: SHA-256 and HMAC-SHA256 keyed IP hashing
#[derive(Debug)]
pub struct PqCryptoAdapter {
    master: MasterKeyMaterial,
}

impl PqCryptoAdapter {
    /// Loads master keys from `key_path` if present, or atomically generates and persists them
    /// with strict `0600` permissions (and `0700` parent directory on Unix).
    pub fn load_or_generate(key_path: &Path) -> Result<Self, ApplicationError> {
        let master = MasterKeyMaterial::load_or_generate(key_path)?;
        Ok(Self { master })
    }

    /// Generates an in-memory ephemeral master keypair (ideal for isolated unit tests).
    pub fn generate_ephemeral() -> Result<Self, ApplicationError> {
        let master = MasterKeyMaterial::generate()?;
        Ok(Self { master })
    }

    /// Wraps an already loaded [`MasterKeyMaterial`] instance.
    pub fn from_master_key(master: MasterKeyMaterial) -> Self {
        Self { master }
    }

    /// Returns a reference to the underlying [`MasterKeyMaterial`].
    pub fn master_key(&self) -> &MasterKeyMaterial {
        &self.master
    }

    /// Returns the hybrid post-quantum KEM suite name (`"ML-KEM-1024+X25519"`).
    pub fn pq_kem_name(&self) -> &'static str {
        PQ_KEM_NAME
    }

    /// Returns the post-quantum digital signature suite name (`"ML-DSA-65"`).
    pub fn pq_sig_name(&self) -> &'static str {
        PQ_SIG_NAME
    }

    /// Returns the 16-character lowercase hex master KEM key ID.
    pub fn key_id(&self) -> &str {
        self.master.key_id()
    }
}

impl CryptoPort for PqCryptoAdapter {
    fn encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        encrypt_envelope_v1(&self.master, plaintext, aad).map_err(ApplicationError::from)
    }

    fn decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> AppResult<Vec<u8>> {
        decrypt_envelope_v1(&self.master, envelope_bytes, aad).map_err(ApplicationError::from)
    }

    fn sign_pq(&self, message: &[u8]) -> AppResult<PqSignature> {
        let sig_arr = self
            .master
            .ml_dsa_sk
            .try_sign(message, AUDIT_SIG_CONTEXT)
            .map_err(|e| CryptoError::Signing(format!("ML-DSA-65 signing failed: {e}")))?;

        let signature_bytes = sig_arr.to_vec();
        let signature_b64 = BASE64.encode(&signature_bytes);

        Ok(PqSignature {
            algorithm: PQ_SIG_NAME.to_owned(),
            signature_bytes,
            signature_b64,
            signer_key_id: self.master.signing_key_id().to_owned(),
        })
    }

    fn verify_pq(
        &self,
        message: &[u8],
        signature: &PqSignature,
        public_key_bytes: &[u8],
    ) -> AppResult<bool> {
        if signature.algorithm != PQ_SIG_NAME {
            return Ok(false);
        }

        if public_key_bytes.len() != ml_dsa_65::PK_LEN {
            return Ok(false);
        }
        let mut pk_arr = [0u8; ml_dsa_65::PK_LEN];
        pk_arr.copy_from_slice(public_key_bytes);

        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return Ok(false);
        };

        // Resolve raw signature bytes; if both `signature_bytes` and `signature_b64` are populated,
        // verify they agree so tampering with either field is rejected.
        let raw_sig: Vec<u8> = match (
            signature.signature_bytes.is_empty(),
            signature.signature_b64.is_empty(),
        ) {
            (false, false) => {
                let Ok(decoded_b64) = BASE64.decode(&signature.signature_b64) else {
                    return Ok(false);
                };
                if decoded_b64.len() != signature.signature_bytes.len()
                    || !bool::from(decoded_b64.ct_eq(&signature.signature_bytes))
                {
                    return Ok(false);
                }
                signature.signature_bytes.clone()
            }
            (false, true) => signature.signature_bytes.clone(),
            (true, false) => {
                let Ok(decoded_b64) = BASE64.decode(&signature.signature_b64) else {
                    return Ok(false);
                };
                decoded_b64
            }
            (true, true) => return Ok(false),
        };

        if raw_sig.len() != ml_dsa_65::SIG_LEN {
            return Ok(false);
        }
        let mut sig_arr = [0u8; ml_dsa_65::SIG_LEN];
        sig_arr.copy_from_slice(&raw_sig);

        Ok(pk.verify(message, &sig_arr, AUDIT_SIG_CONTEXT))
    }

    fn signing_public_key_bytes(&self) -> Vec<u8> {
        self.master.signing_public_key_bytes().to_vec()
    }

    fn signing_public_key_b64(&self) -> String {
        self.master.signing_public_key_b64().to_owned()
    }

    fn signing_key_id(&self) -> String {
        self.master.signing_key_id().to_owned()
    }

    fn hash_passphrase(&self, passphrase: &str) -> AppResult<String> {
        let hash = Argon2::default()
            .hash_password(passphrase.as_bytes())
            .map_err(|e| CryptoError::PassphraseHash(format!("Argon2id hash failed: {e}")))?;
        Ok(hash.to_string())
    }

    fn verify_passphrase(&self, passphrase: &str, phc_hash: &str) -> AppResult<bool> {
        let parsed = PasswordHash::new(phc_hash)
            .map_err(|e| CryptoError::PassphraseHash(format!("invalid PHC hash: {e}")))?;

        match Argon2::default().verify_password(passphrase.as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(PasswordHashError::PasswordInvalid) => Ok(false),
            Err(e) => Err(CryptoError::PassphraseHash(format!(
                "Argon2id verification error: {e}"
            ))
            .into()),
        }
    }

    fn sha256_bytes(&self, data: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(data);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn sha256_hex(&self, data: &[u8]) -> Sha256Hex {
        let hex_digest = hex::encode(self.sha256_bytes(data));
        Sha256Hex::parse(hex_digest).expect("SHA-256 hex digest is always 64 lowercase hex chars")
    }

    fn hash_ip(&self, ip: &str) -> Sha256Hex {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(self.master.ip_hash_salt())
            .expect("HMAC-SHA256 accepts any 32-byte key");
        mac.update(ip.as_bytes());
        let tag = mac.finalize().into_bytes();
        let hex_digest = hex::encode(tag);
        Sha256Hex::parse(hex_digest).expect("HMAC-SHA256 hex digest is always 64 lowercase hex chars")
    }

    fn generate_random_bytes(&self, len: usize) -> AppResult<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = Zeroizing::new(
                <[u8; 32]>::try_generate()
                    .map_err(|e| CryptoError::Rng(format!("CSPRNG failed: {e}")))?,
            );
            let remaining = len - out.len();
            let take = remaining.min(chunk.len());
            out.extend_from_slice(&chunk[..take]);
        }
        Ok(out)
    }

    fn generate_otp_code(&self) -> AppResult<String> {
        const OTP_SPACE: u32 = 1_000_000;
        // Exact largest multiple of 1_000_000 below 2^32 (4_294_000_000) for zero modulo bias.
        const REJECTION_LIMIT: u32 = 4_294_000_000;
        loop {
            let buf = Zeroizing::new(
                <[u8; 4]>::try_generate()
                    .map_err(|e| CryptoError::Rng(format!("OTP CSPRNG failed: {e}")))?,
            );
            let n = u32::from_be_bytes(*buf);
            if n < REJECTION_LIMIT {
                return Ok(format!("{:06}", n % OTP_SPACE));
            }
        }
    }

    fn hash_otp(&self, challenge_id: OtpChallengeId, code: &str) -> Sha256Hex {
        let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(self.master.otp_hmac_key())
            .expect("HMAC-SHA256 accepts any 32-byte key");
        mac.update(b"distribuk:v1:otp:");
        mac.update(challenge_id.as_uuid().as_bytes());
        mac.update(b":");
        mac.update(code.as_bytes());
        let tag = mac.finalize().into_bytes();
        let hex_digest = hex::encode(tag);
        Sha256Hex::parse(hex_digest)
            .expect("HMAC-SHA256 hex digest is always 64 lowercase hex chars")
    }

    fn verify_otp(
        &self,
        challenge_id: OtpChallengeId,
        code: &str,
        expected_hmac: &Sha256Hex,
    ) -> bool {
        let computed = self.hash_otp(challenge_id, code);
        bool::from(
            computed
                .as_str()
                .as_bytes()
                .ct_eq(expected_hmac.as_str().as_bytes()),
        )
    }
}
