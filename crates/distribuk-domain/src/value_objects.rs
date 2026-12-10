use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::error::DomainError;

macro_rules! define_uuid_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }

        impl From<$name> for Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s)
                    .map(Self)
                    .map_err(|e| DomainError::Validation(format!("invalid {}: {e}", stringify!($name))))
            }
        }
    };
}

define_uuid_id!(UserId, "Strongly typed user identifier.");
define_uuid_id!(AssetId, "Strongly typed asset identifier.");
define_uuid_id!(GroupId, "Strongly typed asset group identifier.");
define_uuid_id!(ShareId, "Strongly typed share identifier.");
define_uuid_id!(AuditEntryId, "Strongly typed audit entry identifier.");
define_uuid_id!(OtpChallengeId, "Strongly typed Email OTP challenge identifier.");

fn validate_secret_token(raw: &str, kind: &str) -> Result<String, DomainError> {
    if raw.len() < 32 || raw.len() > 128 {
        return Err(DomainError::InvalidToken(format!(
            "{kind} must be between 32 and 128 characters"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(DomainError::InvalidToken(format!(
            "{kind} must contain only base64url characters"
        )));
    }
    Ok(raw.to_owned())
}

/// High-entropy 256-bit CSPRNG session bearer token (43-char base64url).
/// Never printed in plaintext by `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        validate_secret_token(raw.as_ref(), "session id").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for SessionId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// High-entropy 256-bit CSPRNG share-scoped OTP access grant token (43-char base64url).
/// Never printed in plaintext by `Debug`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct OtpGrantToken(String);

impl OtpGrantToken {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        validate_secret_token(raw.as_ref(), "otp grant token").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OtpGrantToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpGrantToken([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for OtpGrantToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Unguessable 256-bit CSPRNG capability token for public share links (`/s/{token}`).
/// Redacted in `Debug` output to prevent secret leakage in logs.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ShareToken(String);

impl ShareToken {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        validate_secret_token(raw.as_ref(), "share token").map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ShareToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = &self.0[..self.0.len().min(6)];
        write!(f, "ShareToken({prefix}...[REDACTED])")
    }
}

impl<'de> Deserialize<'de> for ShareToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated, normalized (trimmed & lowercased) DNS domain name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Domain(String);

impl Domain {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let trimmed = raw.as_ref().trim().trim_start_matches('@').to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(DomainError::InvalidDomain(
                "domain must be 1..=253 characters".into(),
            ));
        }
        if !trimmed.contains('.') {
            return Err(DomainError::InvalidDomain(
                "domain must contain at least one dot".into(),
            ));
        }
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DomainError::InvalidDomain(
                    "domain labels must be 1..=63 characters".into(),
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::InvalidDomain(
                    "domain labels cannot start or end with '-'".into(),
                ));
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(DomainError::InvalidDomain(
                    "domain contains invalid characters".into(),
                ));
            }
        }
        Ok(Self(trimmed))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Domain {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for Domain {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated, normalized (trimmed & lowercased) email address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Email(String);

impl Email {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let normalized = raw.as_ref().trim().to_ascii_lowercase();
        if normalized.is_empty() || normalized.len() > 254 {
            return Err(DomainError::InvalidEmail(
                "email must be 1..=254 characters".into(),
            ));
        }
        let mut parts = normalized.split('@');
        let local = parts
            .next()
            .ok_or_else(|| DomainError::InvalidEmail("missing local part".into()))?;
        let domain = parts
            .next()
            .ok_or_else(|| DomainError::InvalidEmail("missing '@' separator".into()))?;
        if parts.next().is_some() {
            return Err(DomainError::InvalidEmail(
                "email must contain exactly one '@'".into(),
            ));
        }
        if local.is_empty() || local.len() > 64 {
            return Err(DomainError::InvalidEmail(
                "local part must be 1..=64 characters".into(),
            ));
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err(DomainError::InvalidEmail(
                "local part has invalid dot placement".into(),
            ));
        }
        if !local
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'\\' | b',' | b';' | b':'))
        {
            return Err(DomainError::InvalidEmail(
                "local part contains invalid characters".into(),
            ));
        }
        Domain::parse(domain).map_err(|_| DomainError::InvalidEmail("invalid email domain".into()))?;
        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the lowercased domain part after `@`.
    pub fn domain(&self) -> &str {
        self.0
            .split_once('@')
            .map(|(_, d)| d)
            .unwrap_or_default()
    }
}

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Email {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for Email {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Sanitized single-component filename stripped of path traversal, separators, and control characters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SafeFilename(String);

impl SafeFilename {
    /// Sanitizes and validates a user-provided filename.
    /// Rejects empty, path-traversal-only, control-only, or >255-char filenames.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let input = raw.as_ref();
        // Extract basename after any '/' or '\\' path separators.
        let basename = input
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default();

        // Strip NUL bytes, control chars, Unicode Bidi format controls (RLO/isolates),
        // and collapse path traversal tokens.
        let mut cleaned = String::with_capacity(basename.len());
        for ch in basename.chars() {
            if ch == '\0'
                || ch.is_control()
                || ch == '/'
                || ch == '\\'
                || matches!(
                    ch,
                    '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
            {
                continue;
            }
            cleaned.push(ch);
        }

        while cleaned.contains("..") {
            cleaned = cleaned.replace("..", "");
        }

        let trimmed = cleaned.trim_matches(|c: char| c.is_whitespace() || c == '.');
        if trimmed.is_empty() {
            return Err(DomainError::InvalidFilename(
                "filename is empty after sanitization".into(),
            ));
        }
        if trimmed.eq_ignore_ascii_case("unnamed.bin") && input.trim().is_empty() {
            return Err(DomainError::InvalidFilename(
                "fallback filename is not permitted".into(),
            ));
        }
        if trimmed.chars().count() > 255 {
            return Err(DomainError::InvalidFilename(
                "filename exceeds 255 characters".into(),
            ));
        }

        Ok(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SafeFilename {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SafeFilename {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Validated 64-character lowercase hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let s = raw.as_ref();
        if s.len() != 64 {
            return Err(DomainError::InvalidSha256(
                "sha256 hex digest must be exactly 64 characters".into(),
            ));
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(DomainError::InvalidSha256(
                "sha256 hex digest must contain only lowercase hex characters".into(),
            ));
        }
        Ok(Self(s.to_owned()))
    }

    /// Returns the all-zeros genesis hash (`"0000...0000"`) used as `prev_hash` for audit entry 1.
    pub fn zero() -> Self {
        Self("0".repeat(64))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Sha256Hex {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Overflow-safe byte count wrapper.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ByteSize(u64);

impl ByteSize {
    pub const ZERO: Self = Self(0);

    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(DomainError::ArithmeticOverflow)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(DomainError::ArithmeticOverflow)
    }

    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self(self.0.saturating_sub(rhs.0))
    }
}

impl From<u64> for ByteSize {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<ByteSize> for u64 {
    fn from(value: ByteSize) -> Self {
        value.0
    }
}
