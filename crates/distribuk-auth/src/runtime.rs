use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use distribuk_application::{ClockPort, CryptoPort, IdGeneratorPort};
use uuid::Uuid;

/// Real UTC system clock implementing `ClockPort`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl ClockPort for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Cryptographically secure ID & 256-bit capability token generator implementing `IdGeneratorPort`.
pub struct RandomIdGenerator {
    crypto: Arc<dyn CryptoPort>,
}

impl RandomIdGenerator {
    pub fn new(crypto: Arc<dyn CryptoPort>) -> Self {
        Self { crypto }
    }

    /// Generates an RFC 7636 PKCE verifier (64 url-safe characters from 48 CSPRNG bytes).
    pub fn new_pkce_verifier(&self) -> String {
        let bytes = self.random_bytes_exact(48);
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn random_bytes_exact(&self, len: usize) -> Vec<u8> {
        if let Ok(bytes) = self.crypto.generate_random_bytes(len)
            && bytes.len() == len
        {
            return bytes;
        }
        // Defensive fallback using OS-CSPRNG UUID v4 entropy if CryptoPort fails unexpectedly
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(Uuid::new_v4().as_bytes());
        }
        out.truncate(len);
        out
    }
}

impl IdGeneratorPort for RandomIdGenerator {
    fn new_uuid(&self) -> Uuid {
        Uuid::new_v4()
    }

    /// Generates a 256-bit (43-character base64url no-pad) CSPRNG secret token.
    fn new_secure_token(&self) -> String {
        let bytes = self.random_bytes_exact(32);
        URL_SAFE_NO_PAD.encode(bytes)
    }
}
