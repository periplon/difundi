use std::collections::BTreeMap;

use chrono::{DateTime, Duration, TimeZone, Utc};
use uuid::Uuid;

use crate::{
    AccessPolicy, Asset, AssetGroup, AssetId, AuthenticatedPrincipal, ByteSize, Domain,
    DomainError, Email, ExpirationPolicy, OAuthPendingState, QuotaConfig, QuotaPolicy,
    SafeFilename, SessionId, Sha256Hex, Share, ShareId, ShareLifecycleState, ShareTarget,
    ShareToken, UserId,
};

fn ts(year: i32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, hour, min, sec)
        .single()
        .expect("valid timestamp")
}

fn principal(id_seed: u128, email: &str, is_admin: bool) -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        user_id: UserId::from_uuid(Uuid::from_u128(id_seed)),
        email: Email::parse(email).expect("valid email"),
        display_name: "Test User".into(),
        is_admin,
    }
}

fn base_share(created_at: DateTime<Utc>) -> Share {
    Share {
        id: ShareId::from_uuid(Uuid::from_u128(10)),
        token: ShareToken::parse("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG").unwrap(),
        owner_id: UserId::from_uuid(Uuid::from_u128(1)),
        owner_email: Email::parse("owner@example.com").unwrap(),
        target: ShareTarget::single_asset(AssetId::from_uuid(Uuid::from_u128(100))),
        title: Some("Quarterly Report".into()),
        access_policy: AccessPolicy::PublicLink,
        passphrase_hash: None,
        expiration_policy: ExpirationPolicy::default(),
        notify_owner_on_download: true,
        send_invite_emails: false,
        created_at,
        total_downloads: 0,
        downloads_by_recipient: BTreeMap::new(),
        last_download_at: None,
        revoked_at: None,
        revoked_reason: None,
        expiry_notified_at: None,
    }
}

#[test]
fn value_object_email_and_domain_validation() {
    let email = Email::parse("  Alice.Smith+tag@Acme.Example.COM  ").unwrap();
    assert_eq!(email.as_str(), "alice.smith+tag@acme.example.com");
    assert_eq!(email.domain(), "acme.example.com");

    assert!(Email::parse("missing-at.com").is_err());
    assert!(Email::parse("a@b@c.com").is_err());
    assert!(Email::parse("@example.com").is_err());
    assert!(Email::parse("user@localhost").is_err());
    assert!(Email::parse(".leading@example.com").is_err());
    assert!(Email::parse("double..dot@example.com").is_err());
    assert!(Email::parse("bad char@example.com").is_err());

    let domain = Domain::parse("  @Sub.ACME-Corp.io ").unwrap();
    assert_eq!(domain.as_str(), "sub.acme-corp.io");
    assert!(Domain::parse("nodot").is_err());
    assert!(Domain::parse("-bad.example.com").is_err());
    assert!(Domain::parse("bad-.example.com").is_err());
    assert!(Domain::parse("bad..example.com").is_err());
}

#[test]
fn value_object_safe_filename_strips_traversal_and_control_chars() {
    let f = SafeFilename::parse("../../etc/passwd").unwrap();
    assert_eq!(f.as_str(), "passwd");

    let f2 = SafeFilename::parse("C:\\Users\\mallory\\..\\report\0\n.pdf").unwrap();
    assert_eq!(f2.as_str(), "report.pdf");

    let f3 = SafeFilename::parse("quarterly..report.pdf").unwrap();
    assert_eq!(f3.as_str(), "quarterlyreport.pdf");

    assert!(SafeFilename::parse("").is_err());
    assert!(SafeFilename::parse("   ").is_err());
    assert!(SafeFilename::parse("../../..").is_err());
    assert!(SafeFilename::parse("/\0\r\n").is_err());
    assert!(SafeFilename::parse("a".repeat(256)).is_err());
    assert!(SafeFilename::parse("a".repeat(255)).is_ok());
}

#[test]
fn value_object_tokens_redact_debug_output() {
    let raw_session = "SecretSessionTokenValue_0123456789abcdefghijk";
    let sid = SessionId::parse(raw_session).unwrap();
    let dbg_sid = format!("{sid:?}");
    assert!(!dbg_sid.contains(raw_session));
    assert!(dbg_sid.contains("REDACTED"));

    let raw_share = "SecretShareTokenValue_0123456789abcdefghijklm";
    let token = ShareToken::parse(raw_share).unwrap();
    let dbg_tok = format!("{token:?}");
    assert!(!dbg_tok.contains(raw_share));
    assert!(dbg_tok.contains("REDACTED"));

    assert!(SessionId::parse("short").is_err());
    assert!(ShareToken::parse("bad/char+not+url+safe+0123456789abcdef").is_err());
}

#[test]
fn value_object_sha256_and_bytesize() {
    let zero = Sha256Hex::zero();
    assert_eq!(zero.as_str().len(), 64);
    assert!(Sha256Hex::parse("a".repeat(64)).is_ok());
    assert!(Sha256Hex::parse("A".repeat(64)).is_err());
    assert!(Sha256Hex::parse("g".repeat(64)).is_err());
    assert!(Sha256Hex::parse("a".repeat(63)).is_err());

    assert_eq!(
        ByteSize::new(10).checked_add(ByteSize::new(20)).unwrap(),
        ByteSize::new(30)
    );
    assert_eq!(
        ByteSize::new(u64::MAX).checked_add(ByteSize::new(1)),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        ByteSize::new(5).checked_sub(ByteSize::new(10)),
        Err(DomainError::ArithmeticOverflow)
    );
    assert_eq!(
        ByteSize::new(5).saturating_sub(ByteSize::new(10)),
        ByteSize::ZERO
    );
}

#[test]
fn sanitize_return_to_blocks_open_redirects() {
    assert_eq!(
        OAuthPendingState::sanitize_return_to(Some("/dashboard?tab=shares")),
        Some("/dashboard?tab=shares".into())
    );
    assert_eq!(
        OAuthPendingState::sanitize_return_to(Some("https://evil.com/phish")),
        None
    );
    assert_eq!(
        OAuthPendingState::sanitize_return_to(Some("//evil.com/phish")),
        None
    );
    assert_eq!(
        OAuthPendingState::sanitize_return_to(Some("/\\evil.com")),
        None
    );
    assert_eq!(
        OAuthPendingState::sanitize_return_to(Some("/bad\r\nheader")),
        None
    );
    assert_eq!(OAuthPendingState::sanitize_return_to(Some("")), None);
}

#[test]
fn sanitize_content_type_rejects_injection() {
    assert_eq!(
        Asset::sanitize_content_type(Some("application/pdf; charset=utf-8")),
        "application/pdf"
    );
    assert_eq!(
        Asset::sanitize_content_type(Some("text/plain\r\nX-Injected: 1")),
        "application/octet-stream"
    );
    assert_eq!(
        Asset::sanitize_content_type(None),
        "application/octet-stream"
    );
    assert!(AssetGroup::validate_name("Q4 Financial Pack").is_ok());
    assert!(AssetGroup::validate_name("   ").is_err());
}

#[test]
fn expiration_policy_validation_enforces_all_invariants() {
    let t0 = ts(2026, 12, 10, 10, 0, 0);
    let t1 = ts(2026, 12, 10, 11, 0, 0);

    // Valid full policy
    let valid = ExpirationPolicy {
        available_from: Some(t0),
        expires_at: Some(t1),
        max_downloads: Some(5),
        max_downloads_per_recipient: Some(2),
        inactivity_duration_secs: Some(3600),
    };
    assert!(valid.validate().is_ok());

    // available_from >= expires_at
    assert!(matches!(
        ExpirationPolicy {
            available_from: Some(t1),
            expires_at: Some(t1),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));
    assert!(matches!(
        ExpirationPolicy {
            available_from: Some(t1),
            expires_at: Some(t0),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));

    // max_downloads == 0
    assert!(matches!(
        ExpirationPolicy {
            max_downloads: Some(0),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));

    // max_downloads_per_recipient == 0
    assert!(matches!(
        ExpirationPolicy {
            max_downloads_per_recipient: Some(0),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));

    // max_downloads_per_recipient > max_downloads
    assert!(matches!(
        ExpirationPolicy {
            max_downloads: Some(2),
            max_downloads_per_recipient: Some(3),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));

    // inactivity_duration_secs == 0
    assert!(matches!(
        ExpirationPolicy {
            inactivity_duration_secs: Some(0),
            ..Default::default()
        }
        .validate(),
        Err(DomainError::InvalidExpirationPolicy(_))
    ));
}

#[test]
fn share_lifecycle_all_six_modes_and_priority_order() {
    let created = ts(2026, 12, 10, 10, 0, 0);
    let start = created + Duration::hours(1);
    let expires = created + Duration::hours(5);

    let mut share = base_share(created);
    share.expiration_policy = ExpirationPolicy {
        available_from: Some(start),
        expires_at: Some(expires),
        max_downloads: Some(2),
        max_downloads_per_recipient: Some(1),
        inactivity_duration_secs: Some(3600), // 1 hour
    };

    // 1. Before available_from => Scheduled
    assert_eq!(
        share.lifecycle_state(created + Duration::minutes(30)),
        ShareLifecycleState::Scheduled {
            available_from: start
        }
    );

    // 2. Exactly at available_from => Active (inactivity anchor is available_from = 11:00)
    assert_eq!(share.lifecycle_state(start), ShareLifecycleState::Active);

    // 3. 59m59s after start => still Active
    assert_eq!(
        share.lifecycle_state(start + Duration::seconds(3599)),
        ShareLifecycleState::Active
    );

    // 4. 60m after start with no download => ExpiredByInactivity
    assert_eq!(
        share.lifecycle_state(start + Duration::seconds(3600)),
        ShareLifecycleState::ExpiredByInactivity
    );

    // 5. Record a download at start + 30m: resets inactivity anchor to 11:30!
    let dl1_time = start + Duration::minutes(30);
    share.record_download(dl1_time, "email:alice@example.com".into()).unwrap();
    assert_eq!(share.total_downloads, 1);
    assert_eq!(share.remaining_downloads(), Some(1));
    // Now at 12:15 (45m after dl1, 75m after start) it is STILL Active!
    assert_eq!(
        share.lifecycle_state(dl1_time + Duration::minutes(45)),
        ShareLifecycleState::Active
    );
    // Per-recipient cap hit for alice, but bob is still allowed!
    assert_eq!(
        share.check_recipient_limit("email:alice@example.com"),
        Err(DomainError::RecipientDownloadLimitReached)
    );
    assert!(share.check_recipient_limit("email:bob@example.com").is_ok());

    // 6. Second download by bob exhausts max_downloads = 2 => Exhausted
    let dl2_time = dl1_time + Duration::minutes(45);
    share.record_download(dl2_time, "email:bob@example.com".into()).unwrap();
    assert_eq!(share.lifecycle_state(dl2_time), ShareLifecycleState::Exhausted);
    assert_eq!(share.remaining_downloads(), Some(0));

    // 7. At expires_at, ExpiredByTime takes priority over Exhausted
    assert_eq!(share.lifecycle_state(expires), ShareLifecycleState::ExpiredByTime);

    // 8. Revocation takes highest priority over EVERYTHING (even Scheduled or ExpiredByTime)
    share.revoked_at = Some(created + Duration::minutes(5));
    assert_eq!(share.lifecycle_state(created), ShareLifecycleState::Revoked);
    assert_eq!(share.lifecycle_state(expires), ShareLifecycleState::Revoked);
}

#[test]
fn share_inactivity_handles_huge_duration_and_past_available_from() {
    let created = ts(2026, 12, 10, 10, 0, 0);
    let mut share = base_share(created);
    share.expiration_policy.available_from = Some(created - Duration::hours(2));
    share.expiration_policy.inactivity_duration_secs = Some(60);

    // Anchor must be max(available_from, created_at) == created_at
    assert_eq!(share.inactivity_anchor(), created);
    assert_eq!(
        share.lifecycle_state(created + Duration::seconds(59)),
        ShareLifecycleState::Active
    );
    assert_eq!(
        share.lifecycle_state(created + Duration::seconds(60)),
        ShareLifecycleState::ExpiredByInactivity
    );

    // Huge u64::MAX must never overflow or falsely expire
    share.expiration_policy.inactivity_duration_secs = Some(u64::MAX);
    assert_eq!(
        share.lifecycle_state(created + Duration::days(3650)),
        ShareLifecycleState::Active
    );
}

#[test]
fn share_burn_after_read_single_download() {
    let created = ts(2026, 12, 10, 10, 0, 0);
    let mut share = base_share(created);
    share.expiration_policy.max_downloads = Some(1);

    assert_eq!(share.lifecycle_state(created), ShareLifecycleState::Active);
    share.record_download(created, "anon:abc".into()).unwrap();
    assert_eq!(share.lifecycle_state(created), ShareLifecycleState::Exhausted);
    assert_eq!(
        share.record_download(created, "anon:def".into()),
        Err(DomainError::ShareExhausted)
    );

    // 1st download at t+10m, 2nd download with slightly earlier clock skew -> last_download_at stays monotonic!
    let mut mono_share = base_share(created);
    mono_share.expiration_policy.max_downloads = Some(5);
    let t_late = created + Duration::minutes(10);
    let t_skew = created + Duration::minutes(9);
    mono_share.record_download(t_late, "anon:1".into()).unwrap();
    mono_share.record_download(t_skew, "anon:2".into()).unwrap();
    assert_eq!(mono_share.last_download_at, Some(t_late));
}

#[test]
fn access_policy_all_four_modes_owner_bypass_and_passphrase() {
    let created = ts(2026, 12, 10, 10, 0, 0);
    let owner = principal(1, "owner@example.com", false);
    let alice = principal(2, "alice@acme.com", false);
    let bob = principal(3, "bob@other.org", false);

    // 1. PublicLink
    let mut share = base_share(created);
    share.access_policy = AccessPolicy::PublicLink;
    assert!(share.can_access(created, None, None, false).is_ok());

    // 2. AuthenticatedAny
    share.access_policy = AccessPolicy::AuthenticatedAny;
    assert_eq!(
        share.can_access(created, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&bob), None, false).is_ok());

    // 3. SpecificEmails
    share.access_policy = AccessPolicy::SpecificEmails {
        emails: vec![Email::parse("alice@acme.com").unwrap()],
    };
    assert_eq!(
        share.can_access(created, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, false).is_ok());
    assert_eq!(
        share.can_access(created, Some(&bob), None, false),
        Err(DomainError::AccessDenied)
    );
    // Owner always passes access policy check
    assert!(share.can_access(created, Some(&owner), None, false).is_ok());

    // 4. AllowedDomains
    share.access_policy = AccessPolicy::AllowedDomains {
        domains: vec![Domain::parse("acme.com").unwrap()],
    };
    assert_eq!(
        share.can_access(created, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, false).is_ok());
    assert_eq!(
        share.can_access(created, Some(&bob), None, false),
        Err(DomainError::AccessDenied)
    );
    assert!(share.can_access(created, Some(&owner), None, false).is_ok());

    // 5. Orthogonal Passphrase requirement
    share.passphrase_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$salt$hash".into());
    assert_eq!(
        share.can_access(created, Some(&alice), None, false),
        Err(DomainError::PassphraseRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, true).is_ok());

    // AccessPolicy validation rejects empty lists
    assert!(AccessPolicy::SpecificEmails { emails: vec![] }.validate().is_err());
    assert!(AccessPolicy::AllowedDomains { domains: vec![] }.validate().is_err());
}

#[test]
fn quota_invariants_and_overflow_safety() {
    let cfg = QuotaConfig {
        max_single_asset_bytes: 50,
        max_group_bytes: 100,
        default_user_quota_bytes: 200,
    };

    // Exact boundaries succeed
    assert!(QuotaPolicy::check_upload(50, Some(50), 150, 200, &cfg).is_ok());

    // 0-byte asset is rejected
    assert!(matches!(
        QuotaPolicy::check_upload(0, None, 0, 200, &cfg),
        Err(DomainError::Validation(_))
    ));

    // Single asset too large
    assert_eq!(
        QuotaPolicy::check_upload(51, None, 0, 200, &cfg),
        Err(DomainError::SingleAssetTooLarge {
            size_bytes: 51,
            max_bytes: 50,
        })
    );

    // Group quota exceeded
    assert_eq!(
        QuotaPolicy::check_upload(30, Some(71), 0, 200, &cfg),
        Err(DomainError::GroupQuotaExceeded {
            current_bytes: 71,
            added_bytes: 30,
            max_bytes: 100,
        })
    );

    // Group u64 overflow safely rejected
    assert_eq!(
        QuotaPolicy::check_group_addition(u64::MAX, 1, &cfg),
        Err(DomainError::GroupQuotaExceeded {
            current_bytes: u64::MAX,
            added_bytes: 1,
            max_bytes: 100,
        })
    );

    // User quota exceeded
    assert_eq!(
        QuotaPolicy::check_upload(50, None, 151, 200, &cfg),
        Err(DomainError::UserQuotaExceeded {
            used_bytes: 151,
            added_bytes: 50,
            limit_bytes: 200,
        })
    );

    // User quota u64 overflow safely rejected
    assert_eq!(
        QuotaPolicy::check_user_quota(u64::MAX, 1, u64::MAX),
        Err(DomainError::UserQuotaExceeded {
            used_bytes: u64::MAX,
            added_bytes: 1,
            limit_bytes: u64::MAX,
        })
    );

    // Group total helper
    assert_eq!(QuotaPolicy::check_group_total(&[40, 30, 30], &cfg), Ok(100));
    assert!(QuotaPolicy::check_group_total(&[40, 30, 31], &cfg).is_err());

    // Status computation with custom override
    let status = QuotaPolicy::compute_status(
        UserId::from_uuid(Uuid::from_u128(1)),
        Email::parse("vip@example.com").unwrap(),
        120,
        Some(500),
        &cfg,
    );
    assert_eq!(status.limit_bytes, 500);
    assert_eq!(status.remaining_bytes, 380);
    assert!(status.is_custom_override);
}

#[test]
fn locale_parsing_accept_language_rtl_and_negotiation() {
    use crate::{Locale, TextDirection};

    assert_eq!(Locale::ALL.len(), 6);
    for locale in Locale::ALL {
        assert_eq!(Locale::from_code(locale.code()), Some(locale));
        assert_eq!(locale.is_rtl(), locale == Locale::Ar);
        assert_eq!(
            locale.direction(),
            if locale == Locale::Ar {
                TextDirection::Rtl
            } else {
                TextDirection::Ltr
            }
        );
    }

    assert_eq!(Locale::from_code("es-MX"), Some(Locale::Es));
    assert_eq!(Locale::from_code("ar_SA"), Some(Locale::Ar));
    assert_eq!(Locale::from_code("DE-ch"), Some(Locale::De));
    assert_eq!(Locale::from_code("zh-CN"), None);

    // RFC 9110 weighted Accept-Language parsing
    assert_eq!(
        Locale::parse_accept_language("pt-BR;q=0.9, ja-JP;q=0.7, en-US;q=0.8"),
        Some(Locale::En)
    );
    assert_eq!(
        Locale::parse_accept_language("fr-CA;q=0, de-DE;q=0.5, es;q=0.9"),
        Some(Locale::Es)
    );
    assert_eq!(
        Locale::parse_accept_language("ar;q=1.0, en;q=0.9"),
        Some(Locale::Ar)
    );
    assert_eq!(Locale::parse_accept_language("en;q=invalid"), None);

    // 5-level priority order
    assert_eq!(
        Locale::negotiate(Some("ja"), Some(Locale::Fr), Some("de"), Some("es"), Locale::En),
        Locale::Ja
    );
    assert_eq!(
        Locale::negotiate(Some("zz"), Some(Locale::Fr), Some("de"), Some("es"), Locale::En),
        Locale::Fr
    );
    assert_eq!(
        Locale::negotiate(None, None, Some("de"), Some("es"), Locale::En),
        Locale::De
    );
    assert_eq!(
        Locale::negotiate(None, None, None, Some("ar-EG,en;q=0.5"), Locale::En),
        Locale::Ar
    );
    assert_eq!(
        Locale::negotiate(None, None, None, None, Locale::Es),
        Locale::Es
    );
}

#[test]
fn compliance_jurisdiction_gpc_dominance_withdrawal_and_policy_invalidation() {
    use crate::{
        ComplianceJurisdiction, ConsentId, ConsentPreferences, ConsentRecord, effective_processing,
    };

    assert_eq!(
        ComplianceJurisdiction::from_country_code("de"),
        Some(ComplianceJurisdiction::EuEea)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("NO"),
        Some(ComplianceJurisdiction::EuEea)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("GB"),
        Some(ComplianceJurisdiction::Uk)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("US"),
        Some(ComplianceJurisdiction::UsCa)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("BR"),
        Some(ComplianceJurisdiction::Br)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("JP"),
        Some(ComplianceJurisdiction::Jp)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("CH"),
        Some(ComplianceJurisdiction::Ch)
    );
    assert_eq!(
        ComplianceJurisdiction::from_country_code("CA"),
        Some(ComplianceJurisdiction::Ca)
    );
    assert_eq!(ComplianceJurisdiction::from_country_code("XX"), None);

    // Opt-in jurisdictions deny non-essential with no record
    let eu_none = effective_processing(ComplianceJurisdiction::EuEea, 1, false, None);
    assert!(eu_none.necessary && !eu_none.preferences && !eu_none.diagnostics && eu_none.requires_consent_prompt);

    // UsCa without GPC permits preferences (opt-out) but denies diagnostics/sharing
    let us_none = effective_processing(ComplianceJurisdiction::UsCa, 1, false, None);
    assert!(us_none.necessary && us_none.preferences && !us_none.diagnostics && !us_none.allow_data_sharing);

    // GPC overrides UsCa AND opted-in EU record unconditionally!
    let now = ts(2026, 12, 10, 12, 0, 0);
    let mut rec = ConsentRecord {
        id: ConsentId::from_uuid(Uuid::from_u128(1)),
        subject_user_id: None,
        subject_token_hash: Sha256Hex::zero(),
        jurisdiction: ComplianceJurisdiction::EuEea,
        policy_version: 1,
        necessary: true,
        preferences: true,
        diagnostics: true,
        gpc_signal: false,
        withdrawn: false,
        recorded_at: now,
        withdrawn_at: None,
    };

    let eu_opted_in = effective_processing(ComplianceJurisdiction::EuEea, 1, false, Some(&rec));
    assert!(eu_opted_in.preferences && eu_opted_in.diagnostics && !eu_opted_in.requires_consent_prompt);

    let gpc_override = effective_processing(ComplianceJurisdiction::EuEea, 1, true, Some(&rec));
    assert!(!gpc_override.preferences && !gpc_override.diagnostics && !gpc_override.allow_data_sharing && gpc_override.gpc_honored);

    let us_gpc = effective_processing(ComplianceJurisdiction::UsCa, 1, true, None);
    assert!(!us_gpc.preferences && !us_gpc.diagnostics && us_gpc.gpc_honored);

    // Policy version bump invalidates stale consent
    let stale = effective_processing(ComplianceJurisdiction::EuEea, 2, false, Some(&rec));
    assert!(!stale.preferences && !stale.diagnostics && stale.requires_consent_prompt);

    // Withdrawal disables all non-essential categories
    rec.withdraw(now);
    let withdrawn = effective_processing(ComplianceJurisdiction::EuEea, 1, false, Some(&rec));
    assert!(!withdrawn.preferences && !withdrawn.diagnostics && !withdrawn.allow_data_sharing);

    // Evaluated helper enforces GPC & necessary=true
    let eval_gpc = ConsentPreferences::evaluated(true, true, true);
    assert!(eval_gpc.necessary && !eval_gpc.preferences && !eval_gpc.diagnostics);
}

#[test]
fn retention_policy_caps_rejects_and_prevents_overflow() {
    use crate::RetentionPolicy;

    let now = 1_700_000_000u64;
    let limit = 30 * 86_400u64;

    // None caps to now + limit
    assert_eq!(
        RetentionPolicy::validate_retention(now, None, Some(limit)),
        Ok(Some(now + limit))
    );
    // Within ceiling accepted
    assert_eq!(
        RetentionPolicy::validate_retention(now, Some(now + 100), Some(limit)),
        Ok(Some(now + 100))
    );
    // Exceeding ceiling rejected
    assert_eq!(
        RetentionPolicy::validate_retention(now, Some(now + limit + 1), Some(limit)),
        Err(DomainError::RetentionLimitExceeded {
            max_retention_days: 30
        })
    );
    // Overflow safely rejected
    assert_eq!(
        RetentionPolicy::validate_retention(u64::MAX - 10, None, Some(20)),
        Err(DomainError::ArithmeticOverflow)
    );
    // ExpirationPolicy helper caps None and rejects > ceiling when auto_clamp == false
    let now_dt = ts(2026, 12, 10, 12, 0, 0);
    let mut pol = ExpirationPolicy::default();
    RetentionPolicy::enforce_on_expiration_policy(&mut pol, now_dt, 30, false).unwrap();
    assert_eq!(pol.expires_at, Some(now_dt + Duration::days(30)));

    let mut over = ExpirationPolicy {
        expires_at: Some(now_dt + Duration::days(31)),
        ..Default::default()
    };
    assert_eq!(
        RetentionPolicy::enforce_on_expiration_policy(&mut over, now_dt, 30, false),
        Err(DomainError::RetentionLimitExceeded {
            max_retention_days: 30
        })
    );
    // With auto_clamp == true, clamps to ceiling cleanly
    RetentionPolicy::enforce_on_expiration_policy(&mut over, now_dt, 30, true).unwrap();
    assert_eq!(over.expires_at, Some(now_dt + Duration::days(30)));

    // Sub-second nanosecond excess above ceiling is strictly rejected!
    let mut subsec_over = ExpirationPolicy {
        expires_at: Some(now_dt + Duration::days(30) + Duration::nanoseconds(1)),
        ..Default::default()
    };
    assert_eq!(
        RetentionPolicy::enforce_on_expiration_policy(&mut subsec_over, now_dt, 30, false),
        Err(DomainError::RetentionLimitExceeded {
            max_retention_days: 30
        })
    );
}

#[test]
fn fly_app_name_and_custom_domain_reject_injection_attempts() {
    use crate::{
        DeployBlobBackend, DeployEmailProvider, FlyAppName, FlyDeployPlan, FlyDeployRequest,
        FlyRegion,
    };

    assert_eq!(FlyAppName::parse("distribuk-vault").unwrap().as_str(), "distribuk-vault");
    assert_eq!(FlyAppName::parse("a1b").unwrap().as_str(), "a1b");

    for bad in [
        "ab",
        "-leading",
        "trailing-",
        "UpperCase",
        "double--hyphen",
        "app\"evil",
        "app\n[evil]",
        "app;rm -rf /",
        "app$(whoami)",
        "app`id`",
        "app with spaces",
        &"a".repeat(64),
    ] {
        assert!(
            FlyAppName::parse(bad).is_err(),
            "expected invalid FlyAppName for {bad:?}"
        );
    }

    // Region suggested jurisdiction mapping
    assert_eq!(FlyRegion::Fra.suggested_jurisdiction(), crate::ComplianceJurisdiction::EuEea);
    assert_eq!(FlyRegion::Ams.suggested_jurisdiction(), crate::ComplianceJurisdiction::EuEea);
    assert_eq!(FlyRegion::Lhr.suggested_jurisdiction(), crate::ComplianceJurisdiction::Uk);
    assert_eq!(FlyRegion::Sjc.suggested_jurisdiction(), crate::ComplianceJurisdiction::UsCa);
    assert_eq!(FlyRegion::Gru.suggested_jurisdiction(), crate::ComplianceJurisdiction::Br);
    assert_eq!(FlyRegion::Nrt.suggested_jurisdiction(), crate::ComplianceJurisdiction::Jp);
    assert_eq!(FlyRegion::Yyz.suggested_jurisdiction(), crate::ComplianceJurisdiction::Ca);
    assert_eq!(FlyRegion::Iad.suggested_jurisdiction(), crate::ComplianceJurisdiction::GlobalStrict);

    // Custom domain injection attempts MUST be rejected
    for bad_domain in [
        "https://evil.com",
        "evil.com/path",
        "evil.com:8080",
        "evil.com\"\n[env]",
        "localhost",
        "-bad.example.com",
        "bad.123",
    ] {
        let req = FlyDeployRequest {
            app_name: "distribuk-prod".into(),
            primary_region: FlyRegion::Fra,
            volume_size_gb: 5,
            vm_memory_mb: 512,
            auto_stop_machines: "off".into(),
            blob_backend: DeployBlobBackend::LocalFs,
            s3_provider: None,
            s3_bucket: None,
            s3_region: None,
            s3_endpoint_url: None,
            s3_prefix: None,
            s3_force_path_style: false,
            email_provider: DeployEmailProvider::Noop,
            compliance_jurisdiction: None,
            max_single_asset_bytes: 100 * 1024 * 1024,
            max_group_bytes: 500 * 1024 * 1024,
            default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
            admin_emails: vec![],
            custom_domain: Some(bad_domain.into()),
        };
        assert!(
            FlyDeployPlan::from_request(req).is_err(),
            "expected invalid custom_domain for {bad_domain:?}"
        );
    }
}

#[test]
fn fly_deploy_plan_enforces_memory_floor_s3_providers_and_renders_valid_toml() {
    use crate::{
        ComplianceJurisdiction, DeployBlobBackend, DeployEmailProvider, DeployS3Provider,
        FlyDeployPlan, FlyDeployRequest, FlyRegion,
    };

    // 1. 256 MB VM rejected when max_group_bytes > 64 MiB
    let low_mem_req = FlyDeployRequest {
        app_name: "distribuk-small".into(),
        primary_region: FlyRegion::Iad,
        volume_size_gb: 5,
        vm_memory_mb: 256,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::LocalFs,
        s3_provider: None,
        s3_bucket: None,
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: None,
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Noop,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 32 * 1024 * 1024,
        max_group_bytes: 65 * 1024 * 1024,
        default_user_quota_bytes: 512 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    };
    assert!(FlyDeployPlan::from_request(low_mem_req).is_err());

    // 256 MB VM accepted when max_group_bytes <= 64 MiB
    let small_group_req = FlyDeployRequest {
        app_name: "distribuk-tiny".into(),
        primary_region: FlyRegion::Iad,
        volume_size_gb: 1,
        vm_memory_mb: 256,
        auto_stop_machines: "stop".into(),
        blob_backend: DeployBlobBackend::LocalFs,
        s3_provider: None,
        s3_bucket: None,
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: None,
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Noop,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 16 * 1024 * 1024,
        max_group_bytes: 64 * 1024 * 1024,
        default_user_quota_bytes: 256 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    };
    let tiny_plan = FlyDeployPlan::from_request(small_group_req).unwrap();
    assert_eq!(tiny_plan.machine_count, 1);
    assert!(!tiny_plan.ha);
    assert!(tiny_plan.force_https);
    assert!(tiny_plan.secure_cookies);
    assert!(!tiny_plan.dev_email_api_enabled);
    assert_eq!(tiny_plan.public_base_url, "https://distribuk-tiny.fly.dev");
    assert_eq!(tiny_plan.oauth_redirect_uri, "https://distribuk-tiny.fly.dev/auth/callback");

    // 2. Fly.io Tigris S3 auto-sets region="auto" and emits `fly storage create --app ...`
    let tigris_plan = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-tigris".into(),
        primary_region: FlyRegion::Fra,
        volume_size_gb: 5,
        vm_memory_mb: 1024,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::Tigris),
        s3_bucket: None,
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: Some("vault/blobs/".into()),
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Resend,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec!["admin@example.com".into()],
        custom_domain: Some("share.example.com".into()),
    })
    .unwrap();
    assert_eq!(tigris_plan.compliance_jurisdiction, ComplianceJurisdiction::EuEea);
    assert_eq!(tigris_plan.public_base_url, "https://share.example.com");
    assert_eq!(tigris_plan.oauth_redirect_uri, "https://share.example.com/auth/callback");
    let tigris_s3 = tigris_plan.s3.as_ref().unwrap();
    assert_eq!(tigris_s3.region, "auto");
    assert!(tigris_s3.auto_provisioned_by_tigris);
    assert!(tigris_plan.required_secrets.iter().any(|s| s.name == "BUCKET_NAME"));
    assert!(tigris_plan.required_secrets.iter().any(|s| s.name == "AWS_ENDPOINT_URL_S3"));
    assert!(tigris_plan.required_secrets.iter().any(|s| s.name == "DISTRIBUK_RESEND_API_KEY"));

    let tigris_cmds = tigris_plan.render_cli_commands();
    assert_eq!(
        tigris_cmds.fly_storage_cmd.as_deref(),
        Some("fly storage create --app distribuk-tigris")
    );
    assert!(tigris_cmds.fly_deploy_cmd.contains("--ha=false"));
    assert!(!tigris_cmds.fly_secrets_cmd.contains("BUCKET_NAME"));

    let toml_out = tigris_plan.render_fly_toml();
    assert!(toml_out.contains("app = \"distribuk-tigris\""));
    assert!(toml_out.contains("primary_region = \"fra\""));
    assert!(toml_out.contains("DISTRIBUK_BLOB_BACKEND = \"s3\""));
    assert!(toml_out.contains("DISTRIBUK_S3_REGION = \"auto\""));
    assert!(toml_out.contains("DISTRIBUK_S3_PREFIX = \"vault/blobs/\""));
    assert!(toml_out.contains("DISTRIBUK_SECURE_COOKIES = \"true\""));
    assert!(toml_out.contains("DISTRIBUK_ENABLE_DEV_EMAIL_API = \"false\""));
    assert!(toml_out.contains("force_https = true"));
    assert!(toml_out.contains("path = \"/api/health\""));
    assert!(toml_out.contains("memory = \"1024mb\""));

    // 3. Cloudflare R2 requires https:// endpoint_url and bucket
    let r2_missing_endpoint = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-r2".into(),
        primary_region: FlyRegion::Lhr,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::CloudflareR2),
        s3_bucket: Some("distribuk-r2-blobs".into()),
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: None,
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Mailgun,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    });
    assert!(r2_missing_endpoint.is_err());

    let r2_http_endpoint = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-r2".into(),
        primary_region: FlyRegion::Lhr,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::CloudflareR2),
        s3_bucket: Some("distribuk-r2-blobs".into()),
        s3_region: Some("auto".into()),
        s3_endpoint_url: Some("http://insecure.r2.cloudflarestorage.com".into()),
        s3_prefix: None,
        s3_force_path_style: true,
        email_provider: DeployEmailProvider::Mailgun,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    });
    assert!(r2_http_endpoint.is_err());

    let r2_ok = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-r2".into(),
        primary_region: FlyRegion::Lhr,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::CloudflareR2),
        s3_bucket: Some("distribuk-r2-blobs".into()),
        s3_region: Some("auto".into()),
        s3_endpoint_url: Some("https://acct123.r2.cloudflarestorage.com".into()),
        s3_prefix: Some("prod/".into()),
        s3_force_path_style: true,
        email_provider: DeployEmailProvider::Mailgun,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    })
    .unwrap();
    assert!(r2_ok.required_secrets.iter().any(|s| s.name == "DISTRIBUK_S3_BUCKET"));
    assert!(r2_ok.required_secrets.iter().any(|s| s.name == "DISTRIBUK_S3_ACCESS_KEY_ID"));
    assert!(r2_ok.required_secrets.iter().any(|s| s.name == "DISTRIBUK_S3_SECRET_ACCESS_KEY"));
    assert!(r2_ok.required_secrets.iter().any(|s| s.name == "DISTRIBUK_S3_SESSION_TOKEN" && !s.required));
    assert!(r2_ok.required_secrets.iter().any(|s| s.name == "DISTRIBUK_MAILGUN_DOMAIN"));
    let r2_toml = r2_ok.render_fly_toml();
    assert!(r2_toml.contains("DISTRIBUK_S3_ENDPOINT_URL = \"https://acct123.r2.cloudflarestorage.com\""));
    assert!(r2_toml.contains("DISTRIBUK_S3_FORCE_PATH_STYLE = \"true\""));
    assert!(r2_toml.contains("DISTRIBUK_TRUSTED_PROXIES = \"172.16.0.0/12,10.0.0.0/8,fdaa::/16\""));
    assert!(r2_ok.render_cli_commands().fly_storage_cmd.is_none());
}

#[test]
fn fly_deploy_script_cli_commands_match_scripts_fly_deploy_sh_flags_exactly() {
    use crate::{
        DeployBlobBackend, DeployEmailProvider, DeployS3Provider, FlyDeployPlan, FlyDeployRequest,
        FlyRegion,
    };

    // 1. local_fs
    let local_plan = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-local".into(),
        primary_region: FlyRegion::Ams,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::LocalFs,
        s3_provider: None,
        s3_bucket: None,
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: None,
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Noop,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    })
    .unwrap();
    let local_cmd = local_plan.render_cli_commands().deploy_script_cmd;
    assert_eq!(
        local_cmd,
        "./scripts/fly-deploy.sh --app distribuk-local --region ams --volume-gb 5 --blob-backend local_fs --email-provider noop --compliance-jurisdiction eu_eea --config fly.toml"
    );
    assert!(!local_cmd.contains("--memory"));
    assert!(!local_cmd.contains("--jurisdiction "));

    // 2. tigris with custom domain
    let tigris_plan = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-tigris".into(),
        primary_region: FlyRegion::Fra,
        volume_size_gb: 10,
        vm_memory_mb: 1024,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::Tigris),
        s3_bucket: None,
        s3_region: None,
        s3_endpoint_url: None,
        s3_prefix: Some("vault/".into()),
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Resend,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: Some("share.example.com".into()),
    })
    .unwrap();
    assert_eq!(
        tigris_plan.render_cli_commands().deploy_script_cmd,
        "./scripts/fly-deploy.sh --app distribuk-tigris --region fra --volume-gb 10 --blob-backend s3 --email-provider resend --compliance-jurisdiction eu_eea --s3-provider tigris --s3-region auto --s3-prefix 'vault/' --public-base-url https://share.example.com --config fly.toml"
    );

    // 3. aws_s3
    let aws_plan = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-aws".into(),
        primary_region: FlyRegion::Iad,
        volume_size_gb: 2,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::AwsS3),
        s3_bucket: Some("my-distribuk-blobs".into()),
        s3_region: Some("us-east-1".into()),
        s3_endpoint_url: None,
        s3_prefix: Some("distribuk/".into()),
        s3_force_path_style: false,
        email_provider: DeployEmailProvider::Smtp,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    })
    .unwrap();
    assert_eq!(
        aws_plan.render_cli_commands().deploy_script_cmd,
        "./scripts/fly-deploy.sh --app distribuk-aws --region iad --volume-gb 2 --blob-backend s3 --email-provider smtp --compliance-jurisdiction global_strict --s3-provider aws_s3 --s3-bucket my-distribuk-blobs --s3-region us-east-1 --s3-prefix 'distribuk/' --config fly.toml"
    );

    // 4. cloudflare_r2 -> maps to `--s3-provider r2_custom`, `--s3-endpoint-url`, `--s3-force-path-style true`
    let r2_plan = FlyDeployPlan::from_request(FlyDeployRequest {
        app_name: "distribuk-r2".into(),
        primary_region: FlyRegion::Lhr,
        volume_size_gb: 5,
        vm_memory_mb: 512,
        auto_stop_machines: "off".into(),
        blob_backend: DeployBlobBackend::S3,
        s3_provider: Some(DeployS3Provider::CloudflareR2),
        s3_bucket: Some("distribuk-r2-blobs".into()),
        s3_region: Some("auto".into()),
        s3_endpoint_url: Some("https://acct123.r2.cloudflarestorage.com".into()),
        s3_prefix: Some("prod/".into()),
        s3_force_path_style: true,
        email_provider: DeployEmailProvider::Mailgun,
        compliance_jurisdiction: None,
        max_single_asset_bytes: 100 * 1024 * 1024,
        max_group_bytes: 500 * 1024 * 1024,
        default_user_quota_bytes: 2 * 1024 * 1024 * 1024,
        admin_emails: vec![],
        custom_domain: None,
    })
    .unwrap();
    assert_eq!(
        r2_plan.render_cli_commands().deploy_script_cmd,
        "./scripts/fly-deploy.sh --app distribuk-r2 --region lhr --volume-gb 5 --blob-backend s3 --email-provider mailgun --compliance-jurisdiction uk --s3-provider r2_custom --s3-bucket distribuk-r2-blobs --s3-region auto --s3-endpoint-url 'https://acct123.r2.cloudflarestorage.com' --s3-prefix 'prod/' --s3-force-path-style true --config fly.toml"
    );
}
