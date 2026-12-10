use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::value_objects::{Email, OtpChallengeId, OtpGrantToken, Sha256Hex, ShareId};

/// Number of decimal digits in an Email OTP verification code.
pub const OTP_CODE_DIGITS: usize = 6;
/// Lifetime of an issued Email OTP challenge in seconds (10 minutes).
pub const OTP_TTL_SECS: i64 = 600;
/// Maximum failed verification attempts before a challenge is permanently locked out.
pub const OTP_MAX_ATTEMPTS: u32 = 5;
/// Minimum cooldown between consecutive OTP sends for the same `(share_id, email)` (60 seconds).
pub const OTP_RESEND_COOLDOWN_SECS: i64 = 60;
/// Lifetime of a share-scoped OTP access grant issued after successful verification (30 minutes).
pub const OTP_GRANT_TTL_SECS: i64 = 1800;
/// Sliding window duration for per-`(share_id, email)` send cap (10 minutes).
pub const OTP_EMAIL_SEND_WINDOW_SECS: i64 = 600;
/// Maximum OTP sends per `(share_id, email)` within `OTP_EMAIL_SEND_WINDOW_SECS`.
pub const OTP_MAX_SENDS_PER_EMAIL_WINDOW: usize = 3;
/// Sliding window duration for per-`share_id` global send cap (1 hour).
pub const OTP_SHARE_SEND_WINDOW_SECS: i64 = 3600;
/// Maximum OTP sends per `share_id` across all emails within `OTP_SHARE_SEND_WINDOW_SECS`.
pub const OTP_MAX_SENDS_PER_SHARE_WINDOW: usize = 20;

/// Validates a user-submitted 6-digit numeric OTP code (trims outer whitespace).
pub fn validate_otp_code(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.len() != OTP_CODE_DIGITS || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::Validation(format!(
            "OTP code must be exactly {OTP_CODE_DIGITS} numeric digits"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Persistent, single-use Email OTP verification challenge bound to a `(share_id, email)`.
///
/// Plaintext OTP codes are NEVER persisted; only the keyed HMAC-SHA256 bound to `id` is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpChallenge {
    pub id: OtpChallengeId,
    pub share_id: ShareId,
    pub email: Email,
    /// Keyed HMAC-SHA256(`otp_hmac_key`, `"distribuk:v1:otp:" || challenge_id || ":" || code`).
    pub code_hmac: Sha256Hex,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_sent_at: DateTime<Utc>,
    /// Timestamps of sends within the sliding `OTP_EMAIL_SEND_WINDOW_SECS` window (survives restarts).
    #[serde(default)]
    pub recent_send_timestamps: Vec<DateTime<Utc>>,
    pub attempts: u32,
    pub max_attempts: u32,
    pub consumed_at: Option<DateTime<Utc>>,
}

impl OtpChallenge {
    /// Creates a brand-new `OtpChallenge` initialized at `now`.
    pub fn new(
        id: OtpChallengeId,
        share_id: ShareId,
        email: Email,
        code_hmac: Sha256Hex,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            id,
            share_id,
            email,
            code_hmac,
            created_at: now,
            expires_at: now + Duration::seconds(OTP_TTL_SECS),
            last_sent_at: now,
            recent_send_timestamps: vec![now],
            attempts: 0,
            max_attempts: OTP_MAX_ATTEMPTS,
            consumed_at: None,
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    pub const fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }

    pub const fn is_locked_out(&self) -> bool {
        self.attempts >= self.max_attempts
    }

    /// Computes how many seconds a caller must wait before another OTP may be sent for this
    /// `(share_id, email)`, taking into account both the 60s resend cooldown and the
    /// 3-sends-per-10-minute sliding window. Returns `0` when resending is allowed now.
    pub fn resend_retry_after_secs(&self, now: DateTime<Utc>) -> u64 {
        let elapsed_since_last = now.signed_duration_since(self.last_sent_at).num_seconds();
        let cooldown_rem = if elapsed_since_last < OTP_RESEND_COOLDOWN_SECS {
            (OTP_RESEND_COOLDOWN_SECS - elapsed_since_last.max(0)).max(1) as u64
        } else {
            0
        };

        let mut active_sends: Vec<DateTime<Utc>> = self
            .recent_send_timestamps
            .iter()
            .copied()
            .filter(|ts| now.signed_duration_since(*ts).num_seconds() < OTP_EMAIL_SEND_WINDOW_SECS)
            .collect();
        active_sends.sort_unstable();

        let window_rem = if active_sends.len() >= OTP_MAX_SENDS_PER_EMAIL_WINDOW {
            let oldest_idx = active_sends.len() - OTP_MAX_SENDS_PER_EMAIL_WINDOW;
            let elapsed_oldest = now
                .signed_duration_since(active_sends[oldest_idx])
                .num_seconds();
            (OTP_EMAIL_SEND_WINDOW_SECS - elapsed_oldest.max(0)).max(1) as u64
        } else {
            0
        };

        cooldown_rem.max(window_rem)
    }

    pub fn can_resend(&self, now: DateTime<Utc>) -> bool {
        self.resend_retry_after_secs(now) == 0
    }

    pub fn prune_send_window(&mut self, now: DateTime<Utc>) {
        self.recent_send_timestamps.retain(|ts| {
            now.signed_duration_since(*ts).num_seconds() < OTP_EMAIL_SEND_WINDOW_SECS
        });
    }

    /// Rotates the challenge in place for a newly issued OTP code, preserving the sliding
    /// send-window history while cryptographically invalidating the prior code via `new_id`.
    pub fn rotate_for_resend(
        &mut self,
        new_id: OtpChallengeId,
        new_code_hmac: Sha256Hex,
        now: DateTime<Utc>,
    ) {
        self.prune_send_window(now);
        self.recent_send_timestamps.push(now);
        self.id = new_id;
        self.code_hmac = new_code_hmac;
        self.created_at = now;
        self.last_sent_at = now;
        self.expires_at = now + Duration::seconds(OTP_TTL_SECS);
        self.attempts = 0;
        self.max_attempts = OTP_MAX_ATTEMPTS;
        self.consumed_at = None;
    }

    /// Increments failed attempt count saturating at `max_attempts` and returns remaining attempts.
    pub fn record_failed_attempt(&mut self) -> u32 {
        self.attempts = self.attempts.saturating_add(1).min(self.max_attempts);
        self.max_attempts.saturating_sub(self.attempts)
    }

    pub fn mark_consumed(&mut self, now: DateTime<Utc>) {
        self.consumed_at = Some(now);
    }

    /// Returns `true` only once the challenge has expired AND its send-rate-limit window
    /// has completely elapsed, so background cleanup never weakens cooldown enforcement.
    pub fn can_be_purged(&self, now: DateTime<Utc>) -> bool {
        self.is_expired(now) && self.resend_retry_after_secs(now) == 0
    }
}

/// Share-scoped, time-limited access grant minted upon successful Email OTP verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpShareGrant {
    pub token: OtpGrantToken,
    pub share_id: ShareId,
    pub email: Email,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl OtpShareGrant {
    pub fn new(
        token: OtpGrantToken,
        share_id: ShareId,
        email: Email,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            token,
            share_id,
            email,
            created_at: now,
            expires_at: now + Duration::seconds(OTP_GRANT_TTL_SECS),
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    pub fn is_valid_for_share(&self, share_id: ShareId, now: DateTime<Utc>) -> bool {
        self.share_id == share_id && !self.is_expired(now)
    }
}
