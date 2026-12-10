use distribuk_application::ApplicationError;
use thiserror::Error;

/// Internal and exported cryptographic error variants for `distribuk-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("random number generator failure: {0}")]
    Rng(String),

    #[error("key generation failed: {0}")]
    KeyGeneration(String),

    #[error("master key persistence error: {0}")]
    KeyPersistence(String),

    #[error("invalid master key format: {0}")]
    InvalidKeyMaterial(String),

    #[error("envelope encryption failed: {0}")]
    Encryption(String),

    #[error("envelope decryption failed: {0}")]
    Decryption(String),

    #[error("post-quantum signing failed: {0}")]
    Signing(String),

    #[error("passphrase hashing error: {0}")]
    PassphraseHash(String),
}

impl From<CryptoError> for ApplicationError {
    fn from(err: CryptoError) -> Self {
        ApplicationError::Crypto(err.to_string())
    }
}
