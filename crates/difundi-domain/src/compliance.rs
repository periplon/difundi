use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit::AuditEntry;
use crate::entities::{Asset, AssetGroup, ShareTarget};
use crate::error::DomainError;
use crate::i18n::Locale;
use crate::policy::{AccessPolicy, ExpirationPolicy};
use crate::value_objects::{Email, Sha256Hex, ShareId, UserId};

/// Strongly typed UUID wrapper for persisted GDPR Art. 7(1) consent records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConsentId(Uuid);

impl ConsentId {
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for ConsentId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl fmt::Display for ConsentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for ConsentId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| DomainError::Validation(format!("invalid ConsentId: {e}")))
    }
}

/// Strongly typed UUID wrapper for EU DSA Art. 16 / DMCA abuse reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AbuseReportId(Uuid);

impl AbuseReportId {
    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub const fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for AbuseReportId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl fmt::Display for AbuseReportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for AbuseReportId {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| DomainError::Validation(format!("invalid AbuseReportId: {e}")))
    }
}

/// Multi-country regulatory compliance jurisdiction profile.
/// Mirrors `formal/compliance_and_consent.rs::ComplianceJurisdiction` 1-to-1.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceJurisdiction {
    /// EU/EEA: GDPR + ePrivacy / German TDDDG §25 + DDG §5 Impressum + EU DSA Art. 16 + EAA
    EuEea,
    /// United Kingdom: UK GDPR + PECR + DPA 2018
    Uk,
    /// United States / California: CCPA / CPRA + Global Privacy Control (`Sec-GPC: 1`) + ADA
    UsCa,
    /// Brazil: LGPD (Lei nº 13.709/2018)
    Br,
    /// Japan: APPI
    Jp,
    /// Switzerland: FADP / revDSG (2023)
    Ch,
    /// Canada: PIPEDA + Quebec Law 25
    Ca,
    /// Strictest superset of all supported regulatory regimes (safe default)
    #[default]
    GlobalStrict,
}

/// Regulatory feature flags and statutory deadlines for a jurisdiction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurisdictionRules {
    pub opt_in_required: bool,
    pub ccpa_do_not_sell: bool,
    pub impressum_required: bool,
    pub dsa_reporting: bool,
    pub eaa_accessibility: bool,
    pub age_of_digital_consent: u8,
    pub dsar_response_days: u16,
    pub gpc_legally_binding: bool,
    pub frameworks: Vec<String>,
}

impl ComplianceJurisdiction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EuEea => "eu_eea",
            Self::Uk => "uk",
            Self::UsCa => "us_ca",
            Self::Br => "br",
            Self::Jp => "jp",
            Self::Ch => "ch",
            Self::Ca => "ca",
            Self::GlobalStrict => "global_strict",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "eu_eea" | "eu" | "eea" => Some(Self::EuEea),
            "uk" | "gb" => Some(Self::Uk),
            "us_ca" | "us" | "ccpa" => Some(Self::UsCa),
            "br" | "lgpd" => Some(Self::Br),
            "jp" | "appi" => Some(Self::Jp),
            "ch" | "fadp" => Some(Self::Ch),
            "ca" | "pipeda" => Some(Self::Ca),
            "global_strict" | "global" => Some(Self::GlobalStrict),
            _ => None,
        }
    }

    /// Pure mapping from ISO 3166-1 alpha-2 country codes (case-insensitive) to jurisdiction.
    pub fn from_country_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_uppercase().as_str() {
            // 27 EU member states + 3 EEA states (IS, LI, NO)
            "AT" | "BE" | "BG" | "HR" | "CY" | "CZ" | "DK" | "EE" | "FI" | "FR" | "DE" | "GR"
            | "HU" | "IE" | "IT" | "LV" | "LT" | "LU" | "MT" | "NL" | "PL" | "PT" | "RO" | "SK"
            | "SI" | "ES" | "SE" | "IS" | "LI" | "NO" => Some(Self::EuEea),
            "GB" | "UK" => Some(Self::Uk),
            "US" => Some(Self::UsCa),
            "BR" => Some(Self::Br),
            "JP" => Some(Self::Jp),
            "CH" => Some(Self::Ch),
            "CA" => Some(Self::Ca),
            _ => None,
        }
    }

    /// Mirrors `formal/compliance_and_consent.rs::is_opt_in_jurisdiction` 1-to-1.
    pub const fn is_opt_in(self) -> bool {
        match self {
            Self::UsCa => false,
            Self::EuEea
            | Self::Uk
            | Self::Br
            | Self::Jp
            | Self::Ch
            | Self::Ca
            | Self::GlobalStrict => true,
        }
    }

    pub fn jurisdiction_rules(self) -> JurisdictionRules {
        let frameworks: Vec<&'static str> = match self {
            Self::EuEea => vec![
                "GDPR (2016/679)",
                "ePrivacy / TDDDG §25",
                "DDG §5 Impressum",
                "EU DSA Art. 16",
                "EAA / EN 301 549",
            ],
            Self::Uk => vec!["UK GDPR", "PECR", "Data Protection Act 2018"],
            Self::UsCa => vec!["CCPA / CPRA", "Global Privacy Control (Sec-GPC)", "ADA"],
            Self::Br => vec!["LGPD (Lei 13.709/2018)"],
            Self::Jp => vec!["APPI"],
            Self::Ch => vec!["FADP / revDSG (2023)"],
            Self::Ca => vec!["PIPEDA", "Quebec Law 25"],
            Self::GlobalStrict => vec![
                "GDPR",
                "UK GDPR",
                "CCPA/CPRA",
                "LGPD",
                "APPI",
                "FADP",
                "PIPEDA/Law 25",
                "EU DSA Art. 16",
                "EAA / WCAG 2.2",
            ],
        };

        match self {
            Self::EuEea => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: true,
                dsa_reporting: true,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 30,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::Uk => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: false,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 13,
                dsar_response_days: 30,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::UsCa => JurisdictionRules {
                opt_in_required: false,
                ccpa_do_not_sell: true,
                impressum_required: false,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 45,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::Br => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: false,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 15,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::Jp => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: false,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 30,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::Ch => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: true,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 30,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::Ca => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: false,
                impressum_required: false,
                dsa_reporting: false,
                eaa_accessibility: true,
                age_of_digital_consent: 14,
                dsar_response_days: 30,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
            Self::GlobalStrict => JurisdictionRules {
                opt_in_required: true,
                ccpa_do_not_sell: true,
                impressum_required: true,
                dsa_reporting: true,
                eaa_accessibility: true,
                age_of_digital_consent: 16,
                dsar_response_days: 15,
                gpc_legally_binding: true,
                frameworks: frameworks.into_iter().map(str::to_owned).collect(),
            },
        }
    }
}

/// Granular cookie/storage consent categories.
/// Invariant: `necessary` is ALWAYS `true` and cannot be disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentPreferences {
    pub necessary: bool,
    pub preferences: bool,
    pub diagnostics: bool,
}

impl Default for ConsentPreferences {
    fn default() -> Self {
        Self {
            necessary: true,
            preferences: false,
            diagnostics: false,
        }
    }
}

impl ConsentPreferences {
    /// Enforces privacy-by-default and universal `Sec-GPC: 1` dominance.
    pub const fn evaluated(preferences: bool, diagnostics: bool, gpc_signal: bool) -> Self {
        if gpc_signal {
            Self {
                necessary: true,
                preferences: false,
                diagnostics: false,
            }
        } else {
            Self {
                necessary: true,
                preferences,
                diagnostics,
            }
        }
    }
}

/// Persisted GDPR Art. 7(1) proof-of-consent record stored PQ-encrypted on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub id: ConsentId,
    pub subject_user_id: Option<UserId>,
    pub subject_token_hash: Sha256Hex,
    pub jurisdiction: ComplianceJurisdiction,
    pub policy_version: u32,
    pub necessary: bool,
    pub preferences: bool,
    pub diagnostics: bool,
    pub gpc_signal: bool,
    pub withdrawn: bool,
    pub recorded_at: DateTime<Utc>,
    pub withdrawn_at: Option<DateTime<Utc>>,
}

impl ConsentRecord {
    /// Transitions this consent record to withdrawn, unconditionally disabling non-essential
    /// categories (mirrors `formal/compliance_and_consent.rs::withdraw_consent`).
    pub fn withdraw(&mut self, now: DateTime<Utc>) {
        self.necessary = true;
        self.preferences = false;
        self.diagnostics = false;
        self.withdrawn = true;
        self.withdrawn_at = Some(now);
    }
}

/// Effective processing permissions computed for an incoming request.
/// Mirrors `formal/compliance_and_consent.rs::EffectiveConsent` 1-to-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveConsent {
    pub necessary: bool,
    pub preferences: bool,
    pub diagnostics: bool,
    pub allow_data_sharing: bool,
    pub gpc_honored: bool,
    pub requires_consent_prompt: bool,
}

impl EffectiveConsent {
    pub const fn to_preferences(self) -> ConsentPreferences {
        ConsentPreferences {
            necessary: self.necessary,
            preferences: self.preferences,
            diagnostics: self.diagnostics,
        }
    }
}

/// Master regulatory consent evaluator mirroring `formal/compliance_and_consent.rs::effective_processing` 1-to-1.
///
/// Guarantees:
/// 1. `necessary` is ALWAYS `true`.
/// 2. **GPC Dominance**: Whenever `request_gpc || rec.gpc_signal`, `preferences == false`,
///    `diagnostics == false`, `allow_data_sharing == false`, and `gpc_honored == true` across EVERY jurisdiction.
/// 3. **Policy-Version Invalidation**: If `rec.policy_version != current_policy_version`, stale consent is
///    invalidated (`requires_consent_prompt == true`, all non-essential disabled).
/// 4. **Withdrawal Soundness**: If `rec.withdrawn == true`, all non-essential processing is disabled.
/// 5. **Opt-In Soundness**: For opt-in jurisdictions with `None`, all non-essential processing is denied.
pub fn effective_processing(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    record: Option<&ConsentRecord>,
) -> EffectiveConsent {
    let rec_gpc = record.is_some_and(|r| r.gpc_signal);
    let gpc_active = request_gpc || rec_gpc;
    let missing_or_stale = match record {
        None => true,
        Some(rec) => rec.policy_version != current_policy_version,
    };

    if gpc_active {
        return EffectiveConsent {
            necessary: true,
            preferences: false,
            diagnostics: false,
            allow_data_sharing: false,
            gpc_honored: true,
            requires_consent_prompt: missing_or_stale,
        };
    }

    match record {
        None => {
            if jurisdiction.is_opt_in() {
                EffectiveConsent {
                    necessary: true,
                    preferences: false,
                    diagnostics: false,
                    allow_data_sharing: false,
                    gpc_honored: false,
                    requires_consent_prompt: true,
                }
            } else {
                EffectiveConsent {
                    necessary: true,
                    preferences: true,
                    diagnostics: false,
                    allow_data_sharing: false,
                    gpc_honored: false,
                    requires_consent_prompt: true,
                }
            }
        }
        Some(rec) => {
            if rec.policy_version != current_policy_version {
                EffectiveConsent {
                    necessary: true,
                    preferences: false,
                    diagnostics: false,
                    allow_data_sharing: false,
                    gpc_honored: false,
                    requires_consent_prompt: true,
                }
            } else if rec.withdrawn {
                EffectiveConsent {
                    necessary: true,
                    preferences: false,
                    diagnostics: false,
                    allow_data_sharing: false,
                    gpc_honored: false,
                    requires_consent_prompt: false,
                }
            } else {
                EffectiveConsent {
                    necessary: true,
                    preferences: rec.preferences,
                    diagnostics: rec.diagnostics,
                    allow_data_sharing: false,
                    gpc_honored: false,
                    requires_consent_prompt: false,
                }
            }
        }
    }
}

/// Pure, overflow-safe regulatory data retention ceiling validator mirroring
/// `formal/compliance_and_consent.rs::validate_retention` 1-to-1.
pub struct RetentionPolicy;

impl RetentionPolicy {
    /// Validates a requested UTC Unix timestamp (`requested_expires_at`) against `now` and an
    /// optional retention ceiling `max_retention_secs` using checked `u64` arithmetic.
    ///
    /// - `max_retention_secs == Some(0)` -> `Err(DomainError::Validation(...))`
    /// - `max_retention_secs == Some(limit)`:
    ///   - `ceiling = now.checked_add(limit)` (overflow -> `Err(DomainError::ArithmeticOverflow)`)
    ///   - `requested == None` -> `Ok(Some(ceiling))` (caps open-ended share to legal ceiling)
    ///   - `requested <= now` -> `Err(DomainError::InvalidExpirationPolicy(...))`
    ///   - `requested > ceiling` -> `Err(DomainError::RetentionLimitExceeded { max_retention_days })`
    ///   - `now < requested <= ceiling` -> `Ok(Some(requested))`
    /// - `max_retention_secs == None`:
    ///   - `requested == None` -> `Ok(None)`
    ///   - `requested <= now` -> `Err(DomainError::InvalidExpirationPolicy(...))`
    ///   - `requested > now` -> `Ok(Some(requested))`
    pub fn validate_retention(
        now_secs: u64,
        requested_expires_at_secs: Option<u64>,
        max_retention_secs: Option<u64>,
    ) -> Result<Option<u64>, DomainError> {
        match max_retention_secs {
            Some(limit) => {
                if limit == 0 {
                    return Err(DomainError::Validation(
                        "max_retention_secs must be greater than 0 when configured".into(),
                    ));
                }
                let ceiling = now_secs
                    .checked_add(limit)
                    .ok_or(DomainError::ArithmeticOverflow)?;
                match requested_expires_at_secs {
                    None => Ok(Some(ceiling)),
                    Some(req) => {
                        if req <= now_secs {
                            Err(DomainError::InvalidExpirationPolicy(
                                "expires_at must be strictly in the future".into(),
                            ))
                        } else if req > ceiling {
                            let max_days = limit.div_ceil(86_400);
                            Err(DomainError::RetentionLimitExceeded {
                                max_retention_days: max_days,
                            })
                        } else {
                            Ok(Some(req))
                        }
                    }
                }
            }
            None => match requested_expires_at_secs {
                None => Ok(None),
                Some(req) => {
                    if req <= now_secs {
                        Err(DomainError::InvalidExpirationPolicy(
                            "expires_at must be strictly in the future".into(),
                        ))
                    } else {
                        Ok(Some(req))
                    }
                }
            },
        }
    }

    /// Applies the configured `max_retention_days` (where `0` = unlimited) to an `ExpirationPolicy`.
    pub fn enforce_on_expiration_policy(
        policy: &mut ExpirationPolicy,
        now: DateTime<Utc>,
        max_retention_days: u64,
        auto_clamp: bool,
    ) -> Result<(), DomainError> {
        if max_retention_days == 0 {
            return policy.validate();
        }
        let max_secs = max_retention_days
            .checked_mul(86_400)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let now_secs = u64::try_from(now.timestamp()).map_err(|_| DomainError::ArithmeticOverflow)?;
        let requested_secs = match policy.expires_at {
            Some(dt) => Some(u64::try_from(dt.timestamp()).map_err(|_| {
                DomainError::InvalidExpirationPolicy("expires_at must be strictly in the future".into())
            })?),
            None => None,
        };

        let ceiling_days = i64::try_from(max_retention_days)
            .map_err(|_| DomainError::ArithmeticOverflow)?;
        let ceiling_dt = now
            .checked_add_signed(Duration::days(ceiling_days))
            .ok_or(DomainError::ArithmeticOverflow)?;

        match Self::validate_retention(now_secs, requested_secs, Some(max_secs)) {
            Ok(Some(_)) => {
                if policy.expires_at.is_none() {
                    policy.expires_at = Some(ceiling_dt);
                }
            }
            Ok(None) => {}
            Err(DomainError::RetentionLimitExceeded { .. }) if auto_clamp => {
                policy.expires_at = Some(ceiling_dt);
            }
            Err(DomainError::RetentionLimitExceeded { .. }) => {
                return Err(DomainError::RetentionLimitExceeded { max_retention_days });
            }
            Err(err) => return Err(err),
        }

        // Sub-second precision guard: `timestamp()` truncates nanoseconds, so check full `DateTime<Utc>`.
        if let Some(exp) = policy.expires_at {
            if exp <= now {
                return Err(DomainError::InvalidExpirationPolicy(
                    "expires_at must be strictly in the future".into(),
                ));
            }
            if exp > ceiling_dt {
                if auto_clamp {
                    policy.expires_at = Some(ceiling_dt);
                } else {
                    return Err(DomainError::RetentionLimitExceeded { max_retention_days });
                }
            }
        }

        policy.validate()
    }
}

/// EU DSA Art. 16 / DMCA notice-and-action abuse report category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbuseReportCategory {
    IllegalContent,
    Copyright,
    PrivacyViolation,
    Malware,
    Other,
}

impl AbuseReportCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IllegalContent => "illegal_content",
            Self::Copyright => "copyright",
            Self::PrivacyViolation => "privacy_violation",
            Self::Malware => "malware",
            Self::Other => "other",
        }
    }
}

/// Lifecycle status of an abuse report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbuseReportStatus {
    Received,
    UnderReview,
    Resolved,
}

impl AbuseReportStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::UnderReview => "under_review",
            Self::Resolved => "resolved",
        }
    }
}

/// Persisted EU DSA Art. 16 notice-and-action abuse report (PQ-encrypted plain file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseReport {
    pub id: AbuseReportId,
    pub target_url_or_token: String,
    pub category: AbuseReportCategory,
    pub description: String,
    pub reporter_email: Option<Email>,
    pub reporter_user_id: Option<UserId>,
    pub reporter_ip_hash: Sha256Hex,
    pub status: AbuseReportStatus,
    pub locale: Locale,
    pub received_at: DateTime<Utc>,
}

impl AbuseReport {
    pub fn validate_target(raw: &str) -> Result<String, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.chars().count() > 512 {
            return Err(DomainError::Validation(
                "target_url_or_token must be 1..=512 characters".into(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(DomainError::Validation(
                "target_url_or_token cannot contain control characters".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }

    pub fn validate_description(raw: &str) -> Result<String, DomainError> {
        let trimmed = raw.trim();
        let len = trimmed.chars().count();
        if !(10..=4000).contains(&len) {
            return Err(DomainError::Validation(
                "description must be 10..=4000 characters".into(),
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(DomainError::Validation(
                "description contains disallowed control characters".into(),
            ));
        }
        Ok(trimmed.to_owned())
    }
}

/// Legal document slugs served by `GET /api/compliance/legal/{doc}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegalDocumentKind {
    Privacy,
    Terms,
    Cookies,
    Impressum,
    Accessibility,
    Subprocessors,
}

impl LegalDocumentKind {
    pub fn parse(slug: &str) -> Option<Self> {
        match slug.trim().to_ascii_lowercase().as_str() {
            "privacy" => Some(Self::Privacy),
            "terms" => Some(Self::Terms),
            "cookies" => Some(Self::Cookies),
            "impressum" => Some(Self::Impressum),
            "accessibility" => Some(Self::Accessibility),
            "subprocessors" => Some(Self::Subprocessors),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Privacy => "privacy",
            Self::Terms => "terms",
            Self::Cookies => "cookies",
            Self::Impressum => "impressum",
            Self::Accessibility => "accessibility",
            Self::Subprocessors => "subprocessors",
        }
    }
}

/// Configured Data Controller & DPO identity disclosed in CMP and legal notices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataControllerInfo {
    pub name: String,
    pub address: String,
    pub registration_id: String,
    pub dpo_name: String,
    pub dpo_email: String,
    pub supervisory_authority: String,
    pub data_residency_region: String,
    pub retention_max_days: u64,
}

/// Transparent cookie & client-storage entry disclosed by `/api/compliance/config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieCatalogEntry {
    pub name: String,
    pub category: String,
    pub storage: String,
    pub max_age_secs: Option<u64>,
    pub http_only: bool,
    pub same_site: String,
    pub purpose_key: String,
}

/// Sanitized user profile snapshot inside a DSAR personal data export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedProfile {
    pub id: UserId,
    pub email: Email,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_admin: bool,
    pub preferred_locale: Locale,
    pub marketing_opt_in: bool,
    pub terms_accepted_version: Option<u32>,
    pub terms_accepted_at: Option<DateTime<Utc>>,
    pub privacy_accepted_version: Option<u32>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
}

/// Sanitized quota snapshot inside a DSAR personal data export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedQuota {
    pub used_bytes: u64,
    pub limit_bytes: u64,
    pub remaining_bytes: u64,
    pub is_custom_override: bool,
}

/// Sanitized share record inside a DSAR personal data export (NEVER includes `passphrase_hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedShare {
    pub id: ShareId,
    pub target: ShareTarget,
    pub title: Option<String>,
    pub access_policy: AccessPolicy,
    pub has_passphrase: bool,
    pub expiration_policy: ExpirationPolicy,
    pub created_at: DateTime<Utc>,
    pub total_downloads: u64,
    pub last_download_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
}

/// Deterministic canonical payload hashed & signed with ML-DSA-65 for DSAR export archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPersonalDataExportPayload {
    pub schema_version: u32,
    pub exported_at: DateTime<Utc>,
    pub controller: DataControllerInfo,
    pub profile: ExportedProfile,
    pub quota: ExportedQuota,
    pub assets: Vec<Asset>,
    pub groups: Vec<AssetGroup>,
    pub shares: Vec<ExportedShare>,
    pub consents: Vec<ConsentRecord>,
    pub audit_entries: Vec<AuditEntry>,
}

/// Complete GDPR Art. 15/20 ML-DSA-65 signed personal data export archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalDataExportArchive {
    pub schema_version: u32,
    pub exported_at: DateTime<Utc>,
    pub controller: DataControllerInfo,
    pub profile: ExportedProfile,
    pub quota: ExportedQuota,
    pub assets: Vec<Asset>,
    pub groups: Vec<AssetGroup>,
    pub shares: Vec<ExportedShare>,
    pub consents: Vec<ConsentRecord>,
    pub audit_entries: Vec<AuditEntry>,
    pub payload_sha256: Sha256Hex,
    pub signature_alg: String,
    pub signer_key_id: String,
    pub ml_dsa_65_public_key_b64: String,
    pub export_signature_b64: String,
}

impl PersonalDataExportArchive {
    pub fn to_canonical_payload(&self) -> CanonicalPersonalDataExportPayload {
        CanonicalPersonalDataExportPayload {
            schema_version: self.schema_version,
            exported_at: self.exported_at,
            controller: self.controller.clone(),
            profile: self.profile.clone(),
            quota: self.quota.clone(),
            assets: self.assets.clone(),
            groups: self.groups.clone(),
            shares: self.shares.clone(),
            consents: self.consents.clone(),
            audit_entries: self.audit_entries.clone(),
        }
    }
}
