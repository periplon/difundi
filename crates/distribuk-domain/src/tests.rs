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
    assert!(share.can_access(created, None, None, None, false).is_ok());

    // 2. AuthenticatedAny
    share.access_policy = AccessPolicy::AuthenticatedAny;
    assert_eq!(
        share.can_access(created, None, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&bob), None, None, false).is_ok());

    // 3. SpecificEmails
    share.access_policy = AccessPolicy::SpecificEmails {
        emails: vec![Email::parse("alice@acme.com").unwrap()],
    };
    assert_eq!(
        share.can_access(created, None, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, None, false).is_ok());
    assert_eq!(
        share.can_access(created, Some(&bob), None, None, false),
        Err(DomainError::AccessDenied)
    );
    // Owner always passes access policy check
    assert!(share.can_access(created, Some(&owner), None, None, false).is_ok());

    // 4. AllowedDomains
    share.access_policy = AccessPolicy::AllowedDomains {
        domains: vec![Domain::parse("acme.com").unwrap()],
    };
    assert_eq!(
        share.can_access(created, None, None, None, false),
        Err(DomainError::AuthenticationRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, None, false).is_ok());
    assert_eq!(
        share.can_access(created, Some(&bob), None, None, false),
        Err(DomainError::AccessDenied)
    );
    assert!(share.can_access(created, Some(&owner), None, None, false).is_ok());

    // 5. Orthogonal Passphrase requirement
    share.passphrase_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$salt$hash".into());
    assert_eq!(
        share.can_access(created, Some(&alice), None, None, false),
        Err(DomainError::PassphraseRequired)
    );
    assert!(share.can_access(created, Some(&alice), None, None, true).is_ok());

    // AccessPolicy validation rejects empty lists for SpecificEmails/AllowedDomains, allows empty for EmailOtp
    assert!(AccessPolicy::SpecificEmails { emails: vec![] }.validate().is_err());
    assert!(AccessPolicy::AllowedDomains { domains: vec![] }.validate().is_err());
    assert!(AccessPolicy::EmailOtp {
        allowed_emails: vec![],
        allowed_domains: vec![],
    }
    .validate()
    .is_ok());
}

#[test]
fn email_otp_policy_challenge_and_grant_invariants() {
    use crate::{
        OTP_EMAIL_SEND_WINDOW_SECS, OTP_GRANT_TTL_SECS, OTP_MAX_ATTEMPTS,
        OTP_RESEND_COOLDOWN_SECS, OTP_TTL_SECS, OtpChallenge, OtpChallengeId, OtpGrantToken,
        OtpShareGrant, validate_otp_code,
    };

    let created = ts(2026, 12, 10, 12, 0, 0);
    let owner = principal(1, "owner@example.com", false);
    let alice = principal(2, "alice@acme.com", false);
    let partner_email = Email::parse("partner@external.org").unwrap();
    let domain_email = Email::parse("colleague@trusted.test").unwrap();
    let outsider_email = Email::parse("eve@outsider.test").unwrap();

    // 1. Restricted EmailOtp (allowed_emails + allowed_domains)
    let mut share = base_share(created);
    share.access_policy = AccessPolicy::EmailOtp {
        allowed_emails: vec![partner_email.clone()],
        allowed_domains: vec![Domain::parse("trusted.test").unwrap()],
    };
    assert!(!share.access_policy.requires_authentication());
    assert!(share.access_policy.requires_email_otp());
    assert!(share.access_policy.is_email_permitted_for_otp(&partner_email));
    assert!(share.access_policy.is_email_permitted_for_otp(&domain_email));
    assert!(!share.access_policy.is_email_permitted_for_otp(&outsider_email));

    // Unverified caller (even authenticated non-owner Google user) gets OtpRequired
    assert_eq!(
        share.can_access(created, None, None, None, false),
        Err(DomainError::OtpRequired)
    );
    assert_eq!(
        share.can_access(created, Some(&alice), None, None, false),
        Err(DomainError::OtpRequired)
    );
    // Owner bypasses OTP requirement
    assert!(share.can_access(created, Some(&owner), None, None, false).is_ok());
    // Permitted verified emails pass; unpermitted verified email rejected
    assert!(share.can_access(created, None, Some(&partner_email), None, false).is_ok());
    assert!(share.can_access(created, None, Some(&domain_email), None, false).is_ok());
    assert_eq!(
        share.can_access(created, None, Some(&outsider_email), None, false),
        Err(DomainError::AccessDenied)
    );

    // 2. Open EmailOtp (both lists empty) + orthogonal Passphrase
    share.access_policy = AccessPolicy::EmailOtp {
        allowed_emails: vec![],
        allowed_domains: vec![],
    };
    share.passphrase_hash = Some("$argon2id$v=19$m=19456,t=2,p=1$salt$hash".into());
    assert_eq!(
        share.can_access(created, None, None, None, true),
        Err(DomainError::OtpRequired)
    );
    assert_eq!(
        share.can_access(created, None, Some(&outsider_email), None, false),
        Err(DomainError::PassphraseRequired)
    );
    assert!(share.can_access(created, None, Some(&outsider_email), None, true).is_ok());

    // 3. OTP code validation
    assert_eq!(validate_otp_code(" 042198 ").unwrap(), "042198");
    assert!(validate_otp_code("12345").is_err());
    assert!(validate_otp_code("1234567").is_err());
    assert!(validate_otp_code("12a456").is_err());

    // 4. OtpChallenge cooldown, 3/10m window, lockout, expiry, purge safety
    let hmac1 = Sha256Hex::parse("a".repeat(64)).unwrap();
    let hmac2 = Sha256Hex::parse("b".repeat(64)).unwrap();
    let cid1 = OtpChallengeId::from_uuid(Uuid::from_u128(100));
    let cid2 = OtpChallengeId::from_uuid(Uuid::from_u128(101));
    let mut challenge = OtpChallenge::new(cid1, share.id, partner_email.clone(), hmac1, created);
    assert!(!challenge.is_expired(created));
    assert!(challenge.is_expired(created + Duration::seconds(OTP_TTL_SECS)));
    assert!(!challenge.can_resend(created + Duration::seconds(OTP_RESEND_COOLDOWN_SECS - 1)));
    assert!(challenge.can_resend(created + Duration::seconds(OTP_RESEND_COOLDOWN_SECS)));

    // 5 failed attempts -> locked out
    for i in 1..=OTP_MAX_ATTEMPTS {
        let rem = challenge.record_failed_attempt();
        assert_eq!(rem, OTP_MAX_ATTEMPTS - i);
    }
    assert!(challenge.is_locked_out());

    // Resend after cooldown rotates id, resets attempts; 3 sends in 10 min blocks 4th send
    let t2 = created + Duration::seconds(60);
    challenge.rotate_for_resend(cid2, hmac2.clone(), t2);
    assert_eq!(challenge.attempts, 0);
    let t3 = created + Duration::seconds(120);
    challenge.rotate_for_resend(cid1, hmac2.clone(), t3);
    // 3rd send done at t=120s; at t=200s (>60s cooldown) 10-min window still blocks
    let t4 = created + Duration::seconds(200);
    assert!(!challenge.can_resend(t4));
    assert_eq!(challenge.resend_retry_after_secs(t4), (OTP_EMAIL_SEND_WINDOW_SECS - 200) as u64);
    // Cannot purge while rate-limit window is still active, even after marking consumed
    challenge.mark_consumed(t4);
    assert!(challenge.is_consumed());
    assert!(!challenge.can_be_purged(t4));
    assert!(challenge.can_be_purged(t3 + Duration::seconds(OTP_TTL_SECS)));

    // 5. OtpShareGrant scope, expiry & redacted Debug
    let token = OtpGrantToken::parse("A".repeat(43)).unwrap();
    assert_eq!(format!("{token:?}"), "OtpGrantToken([REDACTED])");
    let grant = OtpShareGrant::new(token, share.id, partner_email, created);
    let other_share = ShareId::from_uuid(Uuid::from_u128(999));
    assert!(grant.is_valid_for_share(share.id, created));
    assert!(!grant.is_valid_for_share(other_share, created));
    assert!(!grant.is_valid_for_share(share.id, created + Duration::seconds(OTP_GRANT_TTL_SECS)));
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
fn text_asset_content_type_allows_safe_types_and_utf8_charset() {
    use crate::TextAssetContentType;

    assert_eq!(TextAssetContentType::parse(None).unwrap(), TextAssetContentType::Plain);
    assert_eq!(TextAssetContentType::parse(Some("")).unwrap(), TextAssetContentType::Plain);
    assert_eq!(TextAssetContentType::parse(Some("   ")).unwrap(), TextAssetContentType::Plain);

    let cases = [
        ("text/plain", TextAssetContentType::Plain, "text/plain", ".txt"),
        ("TEXT/PLAIN; charset=utf-8", TextAssetContentType::Plain, "text/plain", ".txt"),
        ("text/plain; charset=\"UTF-8\"", TextAssetContentType::Plain, "text/plain", ".txt"),
        ("text/markdown", TextAssetContentType::Markdown, "text/markdown", ".md"),
        ("text/x-markdown; charset=utf-8", TextAssetContentType::Markdown, "text/markdown", ".md"),
        ("application/json", TextAssetContentType::Json, "application/json", ".json"),
        ("text/json; charset=UTF-8", TextAssetContentType::Json, "application/json", ".json"),
        ("text/csv", TextAssetContentType::Csv, "text/csv", ".csv"),
        ("application/xml", TextAssetContentType::Xml, "application/xml", ".xml"),
        ("text/xml; charset=utf-8", TextAssetContentType::Xml, "application/xml", ".xml"),
        ("text/yaml", TextAssetContentType::Yaml, "text/yaml", ".yaml"),
        ("application/yaml", TextAssetContentType::Yaml, "text/yaml", ".yaml"),
        ("application/x-yaml", TextAssetContentType::Yaml, "text/yaml", ".yaml"),
    ];

    for (raw, expected, mime, ext) in cases {
        let parsed = TextAssetContentType::parse(Some(raw)).unwrap();
        assert_eq!(parsed, expected, "failed for {raw}");
        assert_eq!(parsed.as_mime(), mime);
        assert_eq!(parsed.default_extension(), ext);
    }
}

#[test]
fn text_asset_content_type_rejects_unsafe_mimes_and_charsets() {
    use crate::TextAssetContentType;

    for bad in [
        "text/html",
        "text/html; charset=utf-8",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/javascript",
        "application/javascript",
        "application/octet-stream",
        "text/plain; charset=utf-7",
        "text/plain; charset=latin1",
        "text/plain; charset=\"utf-8",
        "text/plain; charset=\"\"utf-8\"\"",
        "text/plain; evil=1",
        "text/plain\r\nX-Injected: 1",
        "text/plain\r\n",
        "\r\n",
        "\ttext/plain",
    ] {
        assert!(
            matches!(TextAssetContentType::parse(Some(bad)), Err(DomainError::Validation(_))),
            "expected unsafe content_type '{bad}' to be rejected"
        );
    }

    // Over-long content_type (> 127 bytes) rejected upfront without reflection
    let huge_mime = format!("text/plain; {}", "a".repeat(200));
    let err = TextAssetContentType::parse(Some(&huge_mime)).unwrap_err();
    assert!(matches!(err, DomainError::Validation(_)));
    assert!(err.to_string().len() < 128);
}

#[test]
fn text_asset_filename_resolution_defaults_auto_extends_and_sanitizes() {
    use crate::{TextAssetContentType, resolve_text_asset_filename};

    let now = ts(2026, 12, 10, 12, 0, 0);

    // Blank / omitted -> timestamped default with matching extension
    assert_eq!(
        resolve_text_asset_filename(None, TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "note-20261210-120000.txt"
    );
    assert_eq!(
        resolve_text_asset_filename(Some("   "), TextAssetContentType::Json, now)
            .unwrap()
            .as_str(),
        "note-20261210-120000.json"
    );

    // Bare titles & dotted non-extensions auto-append format extension
    assert_eq!(
        resolve_text_asset_filename(Some("API Runbook"), TextAssetContentType::Markdown, now)
            .unwrap()
            .as_str(),
        "API Runbook.md"
    );
    assert_eq!(
        resolve_text_asset_filename(Some("Release v1.2 Notes"), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "Release v1.2 Notes.txt"
    );
    assert_eq!(
        resolve_text_asset_filename(Some(".hidden"), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "hidden.txt"
    );
    assert_eq!(
        resolve_text_asset_filename(Some("report."), TextAssetContentType::Csv, now)
            .unwrap()
            .as_str(),
        "report.csv"
    );

    // Explicit safe extensions preserved
    assert_eq!(
        resolve_text_asset_filename(Some("config.toml"), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "config.toml"
    );

    // Active-web extensions explicitly rejected (including trailing dots/spaces & double extensions)
    for bad_name in [
        "page.html",
        "doc.HTM",
        "xss.xhtml",
        "doc.xht",
        "ssi.shtml",
        "ssi.shtm",
        "archive.mhtml",
        "archive.mht",
        "app.hta",
        "icon.svg",
        "icon.svgz",
        "run.js",
        "mod.mjs",
        "mod.cjs",
        "evil.html .",
        "doc.txt.html",
    ] {
        assert!(
            matches!(
                resolve_text_asset_filename(Some(bad_name), TextAssetContentType::Plain, now),
                Err(DomainError::Validation(_))
            ),
            "expected '{bad_name}' to be rejected"
        );
    }

    // Safe double extension ending in .txt is allowed
    assert_eq!(
        resolve_text_asset_filename(Some("doc.html.txt"), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "doc.html.txt"
    );

    // Alternating dots/spaces are strictly idempotent and never produce empty/whitespace names
    assert!(matches!(
        resolve_text_asset_filename(Some(". ."), TextAssetContentType::Plain, now),
        Err(DomainError::InvalidFilename(_))
    ));
    let dot_space_txt =
        resolve_text_asset_filename(Some(". .txt"), TextAssetContentType::Plain, now).unwrap();
    assert_eq!(dot_space_txt.as_str(), "txt.txt");
    assert_eq!(SafeFilename::parse(dot_space_txt.as_str()).unwrap(), dot_space_txt);

    let trailing_dot_space =
        resolve_text_asset_filename(Some("notes.txt ."), TextAssetContentType::Plain, now).unwrap();
    assert_eq!(trailing_dot_space.as_str(), "notes.txt");
    assert_eq!(
        SafeFilename::parse(trailing_dot_space.as_str()).unwrap(),
        trailing_dot_space
    );

    // Unicode Bidi RLO / isolate characters stripped to prevent visual extension spoofing
    let bidi_spoof =
        resolve_text_asset_filename(Some("notes\u{202E}lmth.txt"), TextAssetContentType::Plain, now)
            .unwrap();
    assert_eq!(bidi_spoof.as_str(), "noteslmth.txt");

    // Path traversal sanitized; traversal-only / control-only rejected
    assert_eq!(
        resolve_text_asset_filename(Some("../../notes"), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str(),
        "notes.txt"
    );
    assert!(matches!(
        resolve_text_asset_filename(Some("../../.."), TextAssetContentType::Plain, now),
        Err(DomainError::InvalidFilename(_))
    ));
    assert!(matches!(
        resolve_text_asset_filename(Some("\0\r\n"), TextAssetContentType::Plain, now),
        Err(DomainError::InvalidFilename(_))
    ));

    // Length boundary (ASCII and multi-byte UTF-8): 251 + ".txt" (255 chars) succeeds; 252 + ".txt" (256 chars) fails
    let ok_251 = "a".repeat(251);
    assert_eq!(
        resolve_text_asset_filename(Some(&ok_251), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str()
            .chars()
            .count(),
        255
    );
    let over_252 = "a".repeat(252);
    assert!(matches!(
        resolve_text_asset_filename(Some(&over_252), TextAssetContentType::Plain, now),
        Err(DomainError::InvalidFilename(_))
    ));
    let ok_251_utf8 = "日".repeat(251);
    assert_eq!(
        resolve_text_asset_filename(Some(&ok_251_utf8), TextAssetContentType::Plain, now)
            .unwrap()
            .as_str()
            .chars()
            .count(),
        255
    );
    let over_252_utf8 = "日".repeat(252);
    assert!(matches!(
        resolve_text_asset_filename(Some(&over_252_utf8), TextAssetContentType::Plain, now),
        Err(DomainError::InvalidFilename(_))
    ));
}

#[test]
fn preview_policy_canonicalization_active_content_denylist_size_bounds_and_magic_bytes() {
    use crate::{
        HtmlSandboxProfile, PREVIEW_MAX_AUDIO_BYTES, PREVIEW_MAX_HTML_BYTES,
        PREVIEW_MAX_IMAGE_BYTES, PREVIEW_MAX_PDF_BYTES, PREVIEW_MAX_TEXT_BYTES,
        PREVIEW_MAX_VIDEO_BYTES, PreviewBlockReason, PreviewKind, PreviewLimits, PreviewPolicy,
    };

    // 1. Canonicalization normalizes case, strips parameters, rejects control chars & malformed values
    assert_eq!(PreviewPolicy::canonicalize_mime("TEXT/PLAIN; charset=utf-8"), "text/plain");
    assert_eq!(PreviewPolicy::canonicalize_mime("  Image/PNG ; foo=bar "), "image/png");
    assert_eq!(PreviewPolicy::canonicalize_mime("text/html\r\nX-Evil: 1"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("not-a-mime"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("a/b/c"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime(""), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("/png"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("image/"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("text/<script>"), "application/octet-stream");
    assert_eq!(PreviewPolicy::canonicalize_mime("image/png?foo=bar"), "application/octet-stream");
    let too_long_mime = format!("text/{}", "a".repeat(130));
    assert_eq!(PreviewPolicy::canonicalize_mime(&too_long_mime), "application/octet-stream");

    // 2. Non-HTML active web content MUST ALWAYS be blocked with ActiveContentBlocked (never previewable!)
    for active_mime in [
        "application/xhtml+xml",
        "image/svg+xml",
        "image/svg",
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "text/css",
        "application/xslt+xml",
        "application/x-shockwave-flash",
        "application/java-archive",
        "message/rfc822",
        "multipart/related",
        "application/hta",
    ] {
        let cap = PreviewPolicy::evaluate(active_mime, 128);
        assert!(!cap.supported, "active MIME {active_mime} must not be previewable");
        assert_eq!(cap.kind, PreviewKind::None);
        assert_eq!(cap.max_bytes, 0);
        assert_eq!(cap.reason, Some(PreviewBlockReason::ActiveContentBlocked));
        assert!(!PreviewPolicy::verify_magic_bytes(active_mime, b"<html><script>alert(1)</script></html>"));
    }

    // 2b. Sandboxed HTML (`text/html`, `text/htm`, `application/html`) resolves to PreviewKind::SandboxedHtml
    //     with mandatory strict sandbox profile, 2 MiB size ceiling, UTF-8 / NUL-free check, and fail-closed flag.
    for html_mime in ["text/html", "TEXT/HTML; charset=utf-8", "text/htm", "application/html"] {
        let cap = PreviewPolicy::evaluate(html_mime, 256);
        assert!(cap.supported, "sandboxed HTML MIME {html_mime} should be previewable");
        assert_eq!(cap.kind, PreviewKind::SandboxedHtml);
        assert_eq!(cap.max_bytes, PREVIEW_MAX_HTML_BYTES);
        assert_eq!(cap.reason, None);
        assert!(PreviewPolicy::verify_magic_bytes(html_mime, b"<!doctype html><h1>Safe</h1>"));
        assert!(!PreviewPolicy::verify_magic_bytes(html_mime, b"<h1>bad\x00nul</h1>"));
        assert!(!PreviewPolicy::verify_magic_bytes(html_mime, &[0xFF, 0xFE, 0x3C, 0x00]));
    }
    assert_eq!(
        PreviewPolicy::required_sandbox_profile(PreviewKind::SandboxedHtml),
        Some(HtmlSandboxProfile::STRICT)
    );
    assert_eq!(PreviewPolicy::required_sandbox_profile(PreviewKind::Text), None);
    let no_html_limits = PreviewLimits { allow_sandboxed_html: false, ..PreviewLimits::DEFAULT };
    let no_html = PreviewPolicy::evaluate_with_limits("text/html", 512, no_html_limits);
    assert!(!no_html.supported);
    assert_eq!(no_html.kind, PreviewKind::None);
    assert_eq!(no_html.reason, Some(PreviewBlockReason::UnsupportedMimeType));

    // 3. Unknown / binary / empty MIME types fail closed with UnsupportedMimeType
    for unsupported in ["", "application/octet-stream", "application/zip", "application/x-msdownload", "application/vnd.custom"] {
        let cap = PreviewPolicy::evaluate(unsupported, 512);
        assert!(!cap.supported, "unsupported MIME {unsupported} must fail closed");
        assert_eq!(cap.kind, PreviewKind::None);
        assert_eq!(cap.reason, Some(PreviewBlockReason::UnsupportedMimeType));
    }

    // 4. Safe allowlisted categories & exact boundary sizes (0, max, max + 1)
    let kinds_and_caps = [
        ("text/plain", PreviewKind::Text, PREVIEW_MAX_TEXT_BYTES),
        ("application/json; charset=utf-8", PreviewKind::Text, PREVIEW_MAX_TEXT_BYTES),
        ("text/markdown", PreviewKind::Text, PREVIEW_MAX_TEXT_BYTES),
        ("image/png", PreviewKind::Image, PREVIEW_MAX_IMAGE_BYTES),
        ("image/webp", PreviewKind::Image, PREVIEW_MAX_IMAGE_BYTES),
        ("audio/wav", PreviewKind::Audio, PREVIEW_MAX_AUDIO_BYTES),
        ("video/mp4", PreviewKind::Video, PREVIEW_MAX_VIDEO_BYTES),
        ("application/pdf", PreviewKind::Pdf, PREVIEW_MAX_PDF_BYTES),
        ("text/html", PreviewKind::SandboxedHtml, PREVIEW_MAX_HTML_BYTES),
    ];
    for (mime, expected_kind, max_bytes) in kinds_and_caps {
        let empty = PreviewPolicy::evaluate(mime, 0);
        assert!(!empty.supported);
        assert_eq!(empty.reason, Some(PreviewBlockReason::EmptyAsset));

        let exact = PreviewPolicy::evaluate(mime, max_bytes);
        assert!(exact.supported, "{mime} at exact max_bytes must be supported");
        assert_eq!(exact.kind, expected_kind);
        assert_eq!(exact.max_bytes, max_bytes);
        assert_eq!(exact.reason, None);

        let too_big = PreviewPolicy::evaluate(mime, max_bytes + 1);
        assert!(!too_big.supported, "{mime} above max_bytes must be denied");
        assert_eq!(too_big.kind, PreviewKind::None);
        assert_eq!(too_big.max_bytes, max_bytes);
        assert_eq!(too_big.reason, Some(PreviewBlockReason::TooLarge));
    }

    // 5. PDF disabled via PreviewLimits fails closed cleanly
    let no_pdf_limits = PreviewLimits { allow_pdf: false, ..PreviewLimits::DEFAULT };
    let no_pdf = PreviewPolicy::evaluate_with_limits("application/pdf", 1024, no_pdf_limits);
    assert!(!no_pdf.supported);
    assert_eq!(no_pdf.kind, PreviewKind::None);
    assert_eq!(no_pdf.reason, Some(PreviewBlockReason::UnsupportedMimeType));

    // 6. Magic-byte verification: positive cases + polyglot/spoof rejection
    assert!(PreviewPolicy::verify_magic_bytes("image/png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"));
    assert!(!PreviewPolicy::verify_magic_bytes("image/png", b"<svg onload=alert(1)>"));
    assert!(PreviewPolicy::verify_magic_bytes("image/jpeg", &[0xFF, 0xD8, 0xFF, 0xE0]));
    assert!(PreviewPolicy::verify_magic_bytes("image/gif", b"GIF89a\x01\x00"));
    assert!(PreviewPolicy::verify_magic_bytes("image/webp", b"RIFF\x24\x00\x00\x00WEBP"));
    assert!(PreviewPolicy::verify_magic_bytes("audio/wav", b"RIFF\x24\x00\x00\x00WAVEfmt "));
    assert!(PreviewPolicy::verify_magic_bytes("application/pdf", b"%PDF-1.4\n%..."));
    // HTML-prepended %PDF- polyglot MUST be rejected at offset 0!
    assert!(!PreviewPolicy::verify_magic_bytes("application/pdf", b"<html><script>alert(1)</script>%PDF-1.4\n"));
    assert!(!PreviewPolicy::verify_magic_bytes("application/pdf", b"PDF-CONTENT-BYTES"));
    // UTF-8 text passes; NUL bytes or invalid UTF-8 fail
    assert!(PreviewPolicy::verify_magic_bytes("application/json", br#"{"ok":true}"#));
    assert!(!PreviewPolicy::verify_magic_bytes("text/plain", b"hello\x00world"));
    assert!(!PreviewPolicy::verify_magic_bytes("text/plain", &[0xFF, 0xFE, 0xFD]));

    // ISO BMFF (AVIF, MP4, M4A): valid ftyp passes; HTML/SVG polyglots & AVIF-as-MP4 confusion rejected!
    let valid_avif = b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif";
    let valid_mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isommp41";
    let valid_m4a = b"\x00\x00\x00\x14ftypM4A \x00\x00\x00\x00M4A ";
    assert!(PreviewPolicy::verify_magic_bytes("image/avif", valid_avif));
    assert!(PreviewPolicy::verify_magic_bytes("video/mp4", valid_mp4));
    assert!(PreviewPolicy::verify_magic_bytes("audio/mp4", valid_m4a));
    // Polyglots with fake ftyp after HTML/SVG prefix MUST fail
    assert!(!PreviewPolicy::verify_magic_bytes("video/mp4", b"<!--ftyp--><html><script>alert(1)</script>"));
    assert!(!PreviewPolicy::verify_magic_bytes("audio/mp4", b"<svgftyp onload=alert(1)>"));
    assert!(!PreviewPolicy::verify_magic_bytes("image/avif", b"<!--ftypavif--><html><script>alert(1)</script>"));
    // AVIF-as-MP4 confusion MUST fail
    assert!(!PreviewPolicy::verify_magic_bytes("video/mp4", valid_avif));
    assert!(!PreviewPolicy::verify_magic_bytes("audio/mp4", valid_avif));
    assert!(!PreviewPolicy::verify_magic_bytes("image/avif", valid_mp4));

    // Additional hardened raster/audio/video signatures
    let mut valid_bmp = [0u8; 20];
    valid_bmp[0] = b'B';
    valid_bmp[1] = b'M';
    valid_bmp[10] = 14; // pixel offset = 14 (< len 20)
    assert!(PreviewPolicy::verify_magic_bytes("image/bmp", &valid_bmp));
    assert!(!PreviewPolicy::verify_magic_bytes("image/bmp", b"BM<script>alert(1)</script>"));
    assert!(PreviewPolicy::verify_magic_bytes("image/x-icon", &[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]));
    assert!(PreviewPolicy::verify_magic_bytes("audio/mpeg", b"ID3\x03\x00\x00\x00\x00\x00\x00"));
    assert!(PreviewPolicy::verify_magic_bytes("audio/mpeg", &[0xFF, 0xFB, 0x90, 0x00]));
    assert!(!PreviewPolicy::verify_magic_bytes("audio/mpeg", &[0xFF, 0xFE, 0x00, 0x00])); // UTF-16LE BOM rejected
    assert!(PreviewPolicy::verify_magic_bytes("audio/ogg", b"OggS\x00\x02"));
    assert!(PreviewPolicy::verify_magic_bytes("audio/flac", b"fLaC\x00\x00"));
    assert!(PreviewPolicy::verify_magic_bytes("audio/webm", &[0x1A, 0x45, 0xDF, 0xA3, 0x01]));
    assert!(PreviewPolicy::verify_magic_bytes("video/webm", &[0x1A, 0x45, 0xDF, 0xA3, 0x01]));
    assert!(PreviewPolicy::verify_magic_bytes("audio/aac", &[0xFF, 0xF1, 0x50, 0x80]));

    // 7. Deleted Asset returns AssetDeleted (1:1 with formal/asset_preview.rs)
    let deleted_asset = crate::Asset {
        id: crate::AssetId::from_uuid(Uuid::from_u128(99)),
        owner_id: crate::UserId::from_uuid(Uuid::from_u128(1)),
        group_id: None,
        filename: SafeFilename::parse("photo.png").unwrap(),
        content_type: "image/png".to_owned(),
        size_bytes: 1024,
        encrypted_size_bytes: 2048,
        sha256: Sha256Hex::zero(),
        blob_key: "blobs/99.enc".to_owned(),
        created_at: ts(2026, 12, 10, 12, 0, 0),
        deleted_at: Some(ts(2026, 12, 10, 13, 0, 0)),
    };
    let del_cap = deleted_asset.preview_capability();
    assert!(!del_cap.supported);
    assert_eq!(del_cap.kind, PreviewKind::None);
    assert_eq!(del_cap.reason, Some(PreviewBlockReason::AssetDeleted));
}
