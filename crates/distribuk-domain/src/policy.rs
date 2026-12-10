use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::entities::{AuthenticatedPrincipal, Share};
use crate::error::DomainError;
use crate::value_objects::{Domain, Email};

/// Multi-mode expiration policy (strict logical AND across all configured rules).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpirationPolicy {
    /// Cannot download strictly before this timestamp.
    pub available_from: Option<DateTime<Utc>>,
    /// Cannot download at or after this timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Maximum total successful downloads across all recipients (`Some(1)` = Burn-After-Read).
    pub max_downloads: Option<u64>,
    /// Maximum successful downloads per distinct recipient identity.
    pub max_downloads_per_recipient: Option<u64>,
    /// Expires if no download occurs within N seconds since activation or last download.
    pub inactivity_duration_secs: Option<u64>,
}

impl ExpirationPolicy {
    /// Validates all domain invariants on the expiration policy.
    pub fn validate(&self) -> Result<(), DomainError> {
        if let (Some(start), Some(end)) = (self.available_from, self.expires_at)
            && start >= end
        {
            return Err(DomainError::InvalidExpirationPolicy(
                "available_from must be strictly earlier than expires_at".into(),
            ));
        }
        if let Some(max_total) = self.max_downloads
            && max_total == 0
        {
            return Err(DomainError::InvalidExpirationPolicy(
                "max_downloads must be at least 1".into(),
            ));
        }
        if let Some(max_per_recipient) = self.max_downloads_per_recipient
            && max_per_recipient == 0
        {
            return Err(DomainError::InvalidExpirationPolicy(
                "max_downloads_per_recipient must be at least 1".into(),
            ));
        }
        if let (Some(max_total), Some(max_per_recipient)) =
            (self.max_downloads, self.max_downloads_per_recipient)
            && max_per_recipient > max_total
        {
            return Err(DomainError::InvalidExpirationPolicy(
                "max_downloads_per_recipient cannot exceed max_downloads".into(),
            ));
        }
        if let Some(inactivity_secs) = self.inactivity_duration_secs
            && inactivity_secs == 0
        {
            return Err(DomainError::InvalidExpirationPolicy(
                "inactivity_duration_secs must be at least 1".into(),
            ));
        }
        Ok(())
    }
}

/// Deterministic lifecycle state of a `Share` evaluated at a specific UTC timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ShareLifecycleState {
    Active,
    Scheduled { available_from: DateTime<Utc> },
    ExpiredByTime,
    ExpiredByInactivity,
    Exhausted,
    Revoked,
}

impl ShareLifecycleState {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::ExpiredByTime | Self::ExpiredByInactivity | Self::Exhausted | Self::Revoked
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Scheduled { .. } => "scheduled",
            Self::ExpiredByTime => "expired_by_time",
            Self::ExpiredByInactivity => "expired_by_inactivity",
            Self::Exhausted => "exhausted",
            Self::Revoked => "revoked",
        }
    }
}

/// Access control policy orthogonal to optional passphrase protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AccessPolicy {
    /// Anyone possessing the 256-bit `ShareToken`.
    PublicLink,
    /// Any authenticated Google OAuth2 user.
    AuthenticatedAny,
    /// Only the listed authenticated email addresses (plus the share owner).
    SpecificEmails { emails: Vec<Email> },
    /// Only authenticated users whose email domain matches one of the listed domains (plus the share owner).
    AllowedDomains { domains: Vec<Domain> },
    /// Recipient proves inbox ownership via a 6-digit one-time email code (no Google account required).
    /// When both `allowed_emails` and `allowed_domains` are empty, any valid verified email is permitted;
    /// otherwise the email must match `allowed_emails` OR its domain must match `allowed_domains`.
    EmailOtp {
        #[serde(default)]
        allowed_emails: Vec<Email>,
        #[serde(default)]
        allowed_domains: Vec<Domain>,
    },
}

impl AccessPolicy {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::PublicLink | Self::AuthenticatedAny | Self::EmailOtp { .. } => Ok(()),
            Self::SpecificEmails { emails } => {
                if emails.is_empty() {
                    return Err(DomainError::InvalidAccessPolicy(
                        "specific_emails policy requires at least one email address".into(),
                    ));
                }
                Ok(())
            }
            Self::AllowedDomains { domains } => {
                if domains.is_empty() {
                    return Err(DomainError::InvalidAccessPolicy(
                        "allowed_domains policy requires at least one domain".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    pub const fn policy_type(&self) -> &'static str {
        match self {
            Self::PublicLink => "public_link",
            Self::AuthenticatedAny => "authenticated_any",
            Self::SpecificEmails { .. } => "specific_emails",
            Self::AllowedDomains { .. } => "allowed_domains",
            Self::EmailOtp { .. } => "email_otp",
        }
    }

    /// Returns `true` iff the share requires a Google OAuth2 authenticated session.
    /// `PublicLink` and `EmailOtp` do NOT require Google OAuth2 sign-in.
    pub const fn requires_authentication(&self) -> bool {
        matches!(
            self,
            Self::AuthenticatedAny | Self::SpecificEmails { .. } | Self::AllowedDomains { .. }
        )
    }

    pub const fn requires_email_otp(&self) -> bool {
        matches!(self, Self::EmailOtp { .. })
    }

    /// Checks whether `email` is permitted to request/verify an OTP under an `EmailOtp` policy.
    /// Returns `false` for non-`EmailOtp` policies.
    pub fn is_email_permitted_for_otp(&self, email: &Email) -> bool {
        match self {
            Self::EmailOtp {
                allowed_emails,
                allowed_domains,
            } => {
                if allowed_emails.is_empty() && allowed_domains.is_empty() {
                    return true;
                }
                if allowed_emails.contains(email) {
                    return true;
                }
                let domain = email.domain();
                allowed_domains.iter().any(|d| d.as_str() == domain)
            }
            _ => false,
        }
    }
}

impl Share {
    /// Computes the anchor timestamp used to evaluate inactivity expiration.
    pub fn inactivity_anchor(&self) -> DateTime<Utc> {
        match self.last_download_at {
            Some(last) => last,
            None => self
                .expiration_policy
                .available_from
                .map_or(self.created_at, |af| af.max(self.created_at)),
        }
    }

    /// Deterministic lifecycle state evaluation in strict priority order:
    /// 1. Manual revocation
    /// 2. Scheduled start window (`available_from`)
    /// 3. Explicit expiration time (`expires_at`)
    /// 4. Total download limit (`max_downloads`)
    /// 5. Inactivity timeout (`inactivity_duration_secs`)
    /// 6. Active
    pub fn lifecycle_state(&self, now: DateTime<Utc>) -> ShareLifecycleState {
        if self.revoked_at.is_some() {
            return ShareLifecycleState::Revoked;
        }
        if let Some(start) = self.expiration_policy.available_from
            && now < start
        {
            return ShareLifecycleState::Scheduled {
                available_from: start,
            };
        }
        if let Some(exp) = self.expiration_policy.expires_at
            && now >= exp
        {
            return ShareLifecycleState::ExpiredByTime;
        }
        if let Some(limit) = self.expiration_policy.max_downloads
            && self.total_downloads >= limit
        {
            return ShareLifecycleState::Exhausted;
        }
        if let Some(inactivity_secs) = self.expiration_policy.inactivity_duration_secs {
            let anchor = self.inactivity_anchor();
            let elapsed_secs = now.signed_duration_since(anchor).num_seconds();
            if elapsed_secs >= 0 && (elapsed_secs as u64) >= inactivity_secs {
                return ShareLifecycleState::ExpiredByInactivity;
            }
        }
        ShareLifecycleState::Active
    }

    /// Ensures the share is currently `Active`, returning the exact domain error otherwise.
    pub fn check_lifecycle_active(&self, now: DateTime<Utc>) -> Result<(), DomainError> {
        match self.lifecycle_state(now) {
            ShareLifecycleState::Active => Ok(()),
            ShareLifecycleState::Revoked => Err(DomainError::ShareRevoked),
            ShareLifecycleState::Scheduled { available_from } => {
                Err(DomainError::ShareNotYetAvailable { available_from })
            }
            ShareLifecycleState::ExpiredByTime => Err(DomainError::ShareExpiredByTime),
            ShareLifecycleState::ExpiredByInactivity => Err(DomainError::ShareExpiredByInactivity),
            ShareLifecycleState::Exhausted => Err(DomainError::ShareExhausted),
        }
    }

    /// Evaluates whether `caller` (and/or an OTP-verified email grant) satisfies the share's `AccessPolicy`.
    /// Note: Passphrase verification is evaluated separately via `requires_passphrase()`.
    pub fn check_access(
        &self,
        caller: Option<&AuthenticatedPrincipal>,
        otp_verified_email: Option<&Email>,
    ) -> Result<(), DomainError> {
        if caller.map(|c| c.user_id) == Some(self.owner_id) {
            return Ok(());
        }
        match &self.access_policy {
            AccessPolicy::PublicLink => Ok(()),
            AccessPolicy::AuthenticatedAny => {
                if caller.is_some() {
                    Ok(())
                } else {
                    Err(DomainError::AuthenticationRequired)
                }
            }
            AccessPolicy::SpecificEmails { emails } => {
                let principal = caller.ok_or(DomainError::AuthenticationRequired)?;
                if emails.contains(&principal.email) {
                    Ok(())
                } else {
                    Err(DomainError::AccessDenied)
                }
            }
            AccessPolicy::AllowedDomains { domains } => {
                let principal = caller.ok_or(DomainError::AuthenticationRequired)?;
                let caller_domain = principal.email.domain();
                if domains.iter().any(|d| d.as_str() == caller_domain) {
                    Ok(())
                } else {
                    Err(DomainError::AccessDenied)
                }
            }
            AccessPolicy::EmailOtp { .. } => {
                let verified = otp_verified_email.ok_or(DomainError::OtpRequired)?;
                if self.access_policy.is_email_permitted_for_otp(verified) {
                    Ok(())
                } else {
                    Err(DomainError::AccessDenied)
                }
            }
        }
    }

    /// Evaluates whether `recipient_key` has remaining download capacity under `max_downloads_per_recipient`.
    pub fn check_recipient_limit(&self, recipient_key: &str) -> Result<(), DomainError> {
        if let Some(cap) = self.expiration_policy.max_downloads_per_recipient {
            let count = self
                .downloads_by_recipient
                .get(recipient_key)
                .copied()
                .unwrap_or(0);
            if count >= cap {
                return Err(DomainError::RecipientDownloadLimitReached);
            }
        }
        Ok(())
    }

    /// Full pure authorization gate combining lifecycle state, access policy, passphrase flag,
    /// and optional per-recipient download limit.
    pub fn can_access(
        &self,
        now: DateTime<Utc>,
        caller: Option<&AuthenticatedPrincipal>,
        otp_verified_email: Option<&Email>,
        recipient_key: Option<&str>,
        passphrase_verified: bool,
    ) -> Result<(), DomainError> {
        self.check_lifecycle_active(now)?;
        self.check_access(caller, otp_verified_email)?;
        if self.requires_passphrase() && !passphrase_verified {
            return Err(DomainError::PassphraseRequired);
        }
        if let Some(key) = recipient_key {
            self.check_recipient_limit(key)?;
        }
        Ok(())
    }

    /// Records a single successful download with overflow-safe counter increments.
    pub fn record_download(
        &mut self,
        now: DateTime<Utc>,
        recipient_key: String,
    ) -> Result<(), DomainError> {
        self.check_lifecycle_active(now)?;
        self.check_recipient_limit(&recipient_key)?;

        let next_total = self
            .total_downloads
            .checked_add(1)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let current_recipient = self
            .downloads_by_recipient
            .get(&recipient_key)
            .copied()
            .unwrap_or(0);
        let next_recipient = current_recipient
            .checked_add(1)
            .ok_or(DomainError::ArithmeticOverflow)?;

        self.total_downloads = next_total;
        self.downloads_by_recipient
            .insert(recipient_key, next_recipient);
        self.last_download_at = Some(self.last_download_at.map_or(now, |prev| prev.max(now)));
        Ok(())
    }

    pub const fn requires_passphrase(&self) -> bool {
        self.passphrase_hash.is_some()
    }

    pub fn remaining_downloads(&self) -> Option<u64> {
        self.expiration_policy
            .max_downloads
            .map(|limit| limit.saturating_sub(self.total_downloads))
    }

    pub fn is_owner(&self, caller: Option<&AuthenticatedPrincipal>) -> bool {
        caller.map(|c| c.user_id) == Some(self.owner_id)
    }
}
