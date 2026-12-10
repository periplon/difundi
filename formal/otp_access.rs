//! Formal Verification of Distribuk Email OTP Access, Challenge & Grant Invariants
//!
//! Aligned 1-to-1 with `crates/distribuk-domain/src/otp.rs` and `crates/distribuk-domain/src/policy.rs`.
//! Verifies with Verus (`--no-cheating`, zero `assume`, zero `admit`, zero `external_body`):
//! - Allowlist soundness: non-empty `allowed_emails` or `allowed_domains` NEVER permits unlisted emails/domains
//! - Open-OTP identity requirement: even with empty allowlists, anonymous callers are NEVER granted access
//! - Owner bypass: share owner always satisfies access policy without needing an OTP grant
//! - Challenge single-use consumption (`consumed == true` permanently rejects replays)
//! - Challenge expiration monotonicity (`now >= expires_at` permanently rejects)
//! - Challenge attempt lockout & overflow-free `u32` attempt increments (`attempts >= max_attempts` locks out)
//! - Wrong code hash rejection (never consumes or grants access; strictly increments `attempts`)
//! - Overflow-free resend cooldown enforcement (`now < last_sent_at + cooldown_secs` blocks resend)
//! - Grant scope & expiry binding (`grant.share_id == share.id && now < grant.expires_at`)

use vstd::prelude::*;

verus! {

/// 256-bit cryptographic digest (keyed HMAC-SHA256 of OTP code),
/// matching `Digest` in `formal/audit_chain.rs`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpDigest {
    pub w0: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
}

/// Verified constant-structure equality check for `OtpDigest`.
pub fn digest_eq(a: OtpDigest, b: OtpDigest) -> (eq: bool)
    ensures
        eq <==> (a == b),
{
    a.w0 == b.w0 && a.w1 == b.w1 && a.w2 == b.w2 && a.w3 == b.w3
}

/// Persistent single-use Email OTP challenge state bound to a share, recipient email, and rotating `challenge_id`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpChallenge {
    pub challenge_id: u64,
    pub share_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub code_hash: OtpDigest,
    pub attempts: u32,
    pub max_attempts: u32,
    pub last_sent_at: u64,
    pub cooldown_secs: u64,
    pub sends_in_window: u32,
    pub max_sends_per_window: u32,
    pub expires_at: u64,
    pub consumed: bool,
}

/// Share-bound, time-limited access grant minted upon successful OTP verification.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpShareGrant {
    pub share_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Share configuration subset for standalone OTP authorization verification.
pub struct OtpSharePolicy {
    pub share_id: u64,
    pub owner_id: u64,
    pub allowed_emails: Vec<u64>,
    pub allowed_domains: Vec<u64>,
}

/// Caller identity for OTP share authorization.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpCaller {
    pub is_authenticated: bool,
    pub user_id: u64,
    pub grant: Option<OtpShareGrant>,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum OtpIssueError {
    EmailNotPermitted,
    InvalidMaxAttempts,
    InvalidSendWindowLimit,
    InvalidTtl,
    TimestampOverflow,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum OtpVerifyError {
    WrongShare,
    AlreadyConsumed,
    Expired,
    LockedOut,
    InvalidCode,
    InvalidGrantTtl,
    GrantTimestampOverflow,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum OtpResendError {
    CooldownActive,
    SendWindowExceeded,
    DuplicateChallengeId,
    InvalidTtl,
    TimestampOverflow,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum OtpGrantError {
    MissingGrant,
    WrongShare,
    GrantExpired,
    EmailNotPermitted,
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Allowlist is open iff both `allowed_emails` and `allowed_domains` are empty.
pub open spec fn spec_allowlist_open(
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
) -> bool {
    allowed_emails.len() == 0 && allowed_domains.len() == 0
}

/// Allowlist admission predicate for Email OTP.
pub open spec fn spec_email_otp_permitted(
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
    email_id: u64,
    domain_id: u64,
) -> bool {
    spec_allowlist_open(allowed_emails, allowed_domains)
        || allowed_emails.contains(email_id)
        || allowed_domains.contains(domain_id)
}

/// Challenge well-formedness invariant (`max_attempts >= 1`, `attempts <= max_attempts`,
/// `max_sends_per_window >= 1`, `sends_in_window <= max_sends_per_window`,
/// and `last_sent_at < expires_at`).
pub open spec fn spec_challenge_wf(challenge: OtpChallenge) -> bool {
    challenge.max_attempts >= 1u32
        && challenge.attempts <= challenge.max_attempts
        && challenge.max_sends_per_window >= 1u32
        && challenge.sends_in_window <= challenge.max_sends_per_window
        && challenge.last_sent_at < challenge.expires_at
}

/// Grant well-formedness invariant.
pub open spec fn spec_grant_wf(grant: OtpShareGrant) -> bool {
    grant.issued_at < grant.expires_at
}

/// Resend cooldown predicate in unbounded mathematical naturals: `now < last_sent_at + cooldown_secs`.
pub open spec fn spec_within_resend_cooldown(
    last_sent_at: u64,
    cooldown_secs: u64,
    now: u64,
) -> bool {
    (now as nat) < (last_sent_at as nat) + (cooldown_secs as nat)
}

/// Challenge may be reissued/resent at `now` iff cooldown elapsed AND active send-window count
/// is strictly below `max_sends_per_window`. Matches `OtpChallenge::rotate_for_resend` in
/// `crates/distribuk-domain/src/otp.rs` (consumed challenges may be rotated into a fresh
/// `challenge_id` after cooldown, e.g. when a recipient's 30-min grant expires).
pub open spec fn spec_can_resend(challenge: OtpChallenge, now: u64, active_sends_in_window: u32) -> bool {
    !spec_within_resend_cooldown(challenge.last_sent_at, challenge.cooldown_secs, now)
        && active_sends_in_window < challenge.max_sends_per_window
}

/// Exact acceptance predicate for verifying an `OtpChallenge`.
/// Cryptographically binds verification to the active `challenge_id` as well as `code_hash`.
pub open spec fn spec_challenge_accepts(
    challenge: OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    now: u64,
) -> bool {
    challenge.share_id == expected_share_id
        && !challenge.consumed
        && now < challenge.expires_at
        && challenge.attempts < challenge.max_attempts
        && challenge.challenge_id == submitted_challenge_id
        && challenge.code_hash == submitted_code_hash
}

/// Grant scope & expiry validity predicate.
pub open spec fn spec_otp_grant_valid(
    grant: OtpShareGrant,
    share_id: u64,
    now: u64,
) -> bool {
    grant.share_id == share_id && now < grant.expires_at
}

/// Owner predicate.
pub open spec fn spec_is_owner(policy: &OtpSharePolicy, caller: OtpCaller) -> bool {
    caller.is_authenticated && caller.user_id == policy.owner_id
}

/// Complete Email OTP policy authorization predicate:
/// - Share owner always satisfies access policy without needing an OTP grant.
/// - Any non-owner strictly requires `Some(grant)` that is share-bound (`grant.share_id == policy.share_id`),
///   non-expired (`now < grant.expires_at`), and permitted by the allowlist.
pub open spec fn spec_email_otp_authorized(
    policy: &OtpSharePolicy,
    caller: OtpCaller,
    now: u64,
) -> bool {
    spec_is_owner(policy, caller) || match caller.grant {
        Some(grant) => {
            spec_otp_grant_valid(grant, policy.share_id, now)
                && spec_email_otp_permitted(
                    policy.allowed_emails@,
                    policy.allowed_domains@,
                    grant.email_id,
                    grant.domain_id,
                )
        }
        None => false,
    }
}

// ============================================================================
// Verified Executable Implementation (`exec fn`)
// ============================================================================

/// Verified linear search over a `Vec<u64>` allowlist (emails or domains).
pub fn contains_id(list: &Vec<u64>, target: u64) -> (found: bool)
    ensures
        found <==> list@.contains(target),
{
    let mut i: usize = 0;
    while i < list.len()
        invariant
            0 <= i <= list.len(),
            forall|j: int| 0 <= j < i ==> list@[j] != target,
        decreases list.len() - i,
    {
        if list[i] == target {
            assert(list@[i as int] == target);
            return true;
        }
        i = i + 1;
    }
    false
}

/// Verified allowlist admission evaluator matching `AccessPolicy::is_email_permitted_for_otp`.
pub fn email_otp_permitted(
    allowed_emails: &Vec<u64>,
    allowed_domains: &Vec<u64>,
    email_id: u64,
    domain_id: u64,
) -> (permitted: bool)
    ensures
        permitted <==> spec_email_otp_permitted(allowed_emails@, allowed_domains@, email_id, domain_id),
        (allowed_emails@.len() > 0 || allowed_domains@.len() > 0) ==> (
            permitted <==> (allowed_emails@.contains(email_id) || allowed_domains@.contains(domain_id))
        ),
{
    if allowed_emails.len() == 0 && allowed_domains.len() == 0 {
        return true;
    }
    contains_id(allowed_emails, email_id) || contains_id(allowed_domains, domain_id)
}

/// Overflow-free resend cooldown check matching `spec_within_resend_cooldown` over all `u64`.
pub fn is_within_resend_cooldown(
    last_sent_at: u64,
    cooldown_secs: u64,
    now: u64,
) -> (blocked: bool)
    ensures
        blocked <==> spec_within_resend_cooldown(last_sent_at, cooldown_secs, now),
{
    if now < last_sent_at {
        true
    } else {
        (now - last_sent_at) < cooldown_secs
    }
}

/// Issues a new `OtpChallenge` if `email_id`/`domain_id` is permitted by `policy` and parameters are valid.
pub fn issue_challenge(
    policy: &OtpSharePolicy,
    challenge_id: u64,
    email_id: u64,
    domain_id: u64,
    code_hash: OtpDigest,
    max_attempts: u32,
    cooldown_secs: u64,
    max_sends_per_window: u32,
    ttl_secs: u64,
    now: u64,
) -> (res: Result<OtpChallenge, OtpIssueError>)
    ensures
        match res {
            Ok(c) => {
                spec_challenge_wf(c)
                    && spec_email_otp_permitted(
                        policy.allowed_emails@,
                        policy.allowed_domains@,
                        email_id,
                        domain_id,
                    )
                    && c.challenge_id == challenge_id
                    && c.share_id == policy.share_id
                    && c.email_id == email_id
                    && c.domain_id == domain_id
                    && c.code_hash == code_hash
                    && c.attempts == 0u32
                    && c.max_attempts == max_attempts
                    && c.last_sent_at == now
                    && c.cooldown_secs == cooldown_secs
                    && c.sends_in_window == 1u32
                    && c.max_sends_per_window == max_sends_per_window
                    && (c.expires_at as nat) == (now as nat) + (ttl_secs as nat)
                    && !c.consumed
            }
            Err(OtpIssueError::EmailNotPermitted) => {
                !spec_email_otp_permitted(
                    policy.allowed_emails@,
                    policy.allowed_domains@,
                    email_id,
                    domain_id,
                )
            }
            Err(OtpIssueError::InvalidMaxAttempts) => max_attempts == 0u32,
            Err(OtpIssueError::InvalidSendWindowLimit) => max_sends_per_window == 0u32,
            Err(OtpIssueError::InvalidTtl) => ttl_secs == 0u64,
            Err(OtpIssueError::TimestampOverflow) => {
                (now as nat) + (ttl_secs as nat) > (u64::MAX as nat)
            }
        },
{
    if !email_otp_permitted(&policy.allowed_emails, &policy.allowed_domains, email_id, domain_id) {
        return Err(OtpIssueError::EmailNotPermitted);
    }
    if max_attempts == 0u32 {
        return Err(OtpIssueError::InvalidMaxAttempts);
    }
    if max_sends_per_window == 0u32 {
        return Err(OtpIssueError::InvalidSendWindowLimit);
    }
    if ttl_secs == 0u64 {
        return Err(OtpIssueError::InvalidTtl);
    }
    let expires_at = match now.checked_add(ttl_secs) {
        Some(ts) => ts,
        None => return Err(OtpIssueError::TimestampOverflow),
    };
    Ok(OtpChallenge {
        challenge_id,
        share_id: policy.share_id,
        email_id,
        domain_id,
        code_hash,
        attempts: 0u32,
        max_attempts,
        last_sent_at: now,
        cooldown_secs,
        sends_in_window: 1u32,
        max_sends_per_window,
        expires_at,
        consumed: false,
    })
}

/// Atomically verifies a submitted OTP code digest bound to `submitted_challenge_id` against `challenge`.
/// - Matches production (`crates/distribuk-application/src/services/download.rs`):
///   - On wrong digest/challenge_id: increments `attempts` without overflow, leaves `consumed == false`;
///     if `attempts` reaches `max_attempts` on this failure, immediately returns `Err(LockedOut)`,
///     else `Err(InvalidCode)`.
///   - On matching digest & challenge_id: atomically marks `consumed = true` and mints `OtpShareGrant`.
pub fn verify_challenge(
    challenge: &mut OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    grant_ttl_secs: u64,
    now: u64,
) -> (res: Result<OtpShareGrant, OtpVerifyError>)
    requires
        spec_challenge_wf(*old(challenge)),
    ensures
        spec_challenge_wf(*final(challenge)),
        match res {
            Ok(grant) => {
                spec_challenge_accepts(
                    *old(challenge),
                    expected_share_id,
                    submitted_challenge_id,
                    submitted_code_hash,
                    now,
                )
                    && final(challenge).consumed == true
                    && final(challenge).attempts == old(challenge).attempts
                    && final(challenge).challenge_id == old(challenge).challenge_id
                    && final(challenge).share_id == old(challenge).share_id
                    && final(challenge).email_id == old(challenge).email_id
                    && final(challenge).domain_id == old(challenge).domain_id
                    && final(challenge).code_hash == old(challenge).code_hash
                    && final(challenge).max_attempts == old(challenge).max_attempts
                    && final(challenge).last_sent_at == old(challenge).last_sent_at
                    && final(challenge).cooldown_secs == old(challenge).cooldown_secs
                    && final(challenge).sends_in_window == old(challenge).sends_in_window
                    && final(challenge).max_sends_per_window == old(challenge).max_sends_per_window
                    && final(challenge).expires_at == old(challenge).expires_at
                    && spec_grant_wf(grant)
                    && spec_otp_grant_valid(grant, expected_share_id, now)
                    && grant.share_id == old(challenge).share_id
                    && grant.email_id == old(challenge).email_id
                    && grant.domain_id == old(challenge).domain_id
                    && grant.issued_at == now
                    && (grant.expires_at as nat) == (now as nat) + (grant_ttl_secs as nat)
            }
            Err(OtpVerifyError::WrongShare) => {
                old(challenge).share_id != expected_share_id
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpVerifyError::AlreadyConsumed) => {
                old(challenge).consumed
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpVerifyError::Expired) => {
                !old(challenge).consumed
                    && now >= old(challenge).expires_at
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpVerifyError::LockedOut) => {
                old(challenge).share_id == expected_share_id
                    && !old(challenge).consumed
                    && now < old(challenge).expires_at
                    && final(challenge).consumed == false
                    && final(challenge).attempts == old(challenge).max_attempts
                    && final(challenge).challenge_id == old(challenge).challenge_id
                    && final(challenge).share_id == old(challenge).share_id
                    && final(challenge).email_id == old(challenge).email_id
                    && final(challenge).domain_id == old(challenge).domain_id
                    && final(challenge).code_hash == old(challenge).code_hash
                    && final(challenge).max_attempts == old(challenge).max_attempts
                    && final(challenge).last_sent_at == old(challenge).last_sent_at
                    && final(challenge).cooldown_secs == old(challenge).cooldown_secs
                    && final(challenge).sends_in_window == old(challenge).sends_in_window
                    && final(challenge).max_sends_per_window == old(challenge).max_sends_per_window
                    && final(challenge).expires_at == old(challenge).expires_at
                    && (
                        (old(challenge).attempts >= old(challenge).max_attempts
                            && *final(challenge) == *old(challenge))
                        || (old(challenge).attempts < old(challenge).max_attempts
                            && (old(challenge).challenge_id != submitted_challenge_id
                                || old(challenge).code_hash != submitted_code_hash)
                            && (old(challenge).attempts as int) + 1 == (old(challenge).max_attempts as int))
                    )
            }
            Err(OtpVerifyError::InvalidCode) => {
                old(challenge).share_id == expected_share_id
                    && !old(challenge).consumed
                    && now < old(challenge).expires_at
                    && old(challenge).attempts < old(challenge).max_attempts
                    && (old(challenge).challenge_id != submitted_challenge_id
                        || old(challenge).code_hash != submitted_code_hash)
                    && (old(challenge).attempts as int) + 1 < (old(challenge).max_attempts as int)
                    && (final(challenge).attempts as int) == (old(challenge).attempts as int) + 1
                    && final(challenge).consumed == false
                    && final(challenge).challenge_id == old(challenge).challenge_id
                    && final(challenge).share_id == old(challenge).share_id
                    && final(challenge).email_id == old(challenge).email_id
                    && final(challenge).domain_id == old(challenge).domain_id
                    && final(challenge).code_hash == old(challenge).code_hash
                    && final(challenge).max_attempts == old(challenge).max_attempts
                    && final(challenge).last_sent_at == old(challenge).last_sent_at
                    && final(challenge).cooldown_secs == old(challenge).cooldown_secs
                    && final(challenge).sends_in_window == old(challenge).sends_in_window
                    && final(challenge).max_sends_per_window == old(challenge).max_sends_per_window
                    && final(challenge).expires_at == old(challenge).expires_at
            }
            Err(OtpVerifyError::InvalidGrantTtl) => {
                spec_challenge_accepts(
                    *old(challenge),
                    expected_share_id,
                    submitted_challenge_id,
                    submitted_code_hash,
                    now,
                )
                    && grant_ttl_secs == 0u64
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpVerifyError::GrantTimestampOverflow) => {
                spec_challenge_accepts(
                    *old(challenge),
                    expected_share_id,
                    submitted_challenge_id,
                    submitted_code_hash,
                    now,
                )
                    && grant_ttl_secs >= 1u64
                    && (now as nat) + (grant_ttl_secs as nat) > (u64::MAX as nat)
                    && *final(challenge) == *old(challenge)
            }
        },
{
    if challenge.share_id != expected_share_id {
        return Err(OtpVerifyError::WrongShare);
    }
    if challenge.consumed {
        return Err(OtpVerifyError::AlreadyConsumed);
    }
    if now >= challenge.expires_at {
        return Err(OtpVerifyError::Expired);
    }
    if challenge.attempts >= challenge.max_attempts {
        return Err(OtpVerifyError::LockedOut);
    }
    if challenge.challenge_id != submitted_challenge_id
        || !digest_eq(challenge.code_hash, submitted_code_hash)
    {
        challenge.attempts = challenge.attempts + 1u32;
        if challenge.attempts >= challenge.max_attempts {
            return Err(OtpVerifyError::LockedOut);
        }
        return Err(OtpVerifyError::InvalidCode);
    }
    if grant_ttl_secs == 0u64 {
        return Err(OtpVerifyError::InvalidGrantTtl);
    }
    let grant_expires_at = match now.checked_add(grant_ttl_secs) {
        Some(ts) => ts,
        None => return Err(OtpVerifyError::GrantTimestampOverflow),
    };
    challenge.consumed = true;
    Ok(OtpShareGrant {
        share_id: challenge.share_id,
        email_id: challenge.email_id,
        domain_id: challenge.domain_id,
        issued_at: now,
        expires_at: grant_expires_at,
    })
}

/// Rotates a challenge after its resend cooldown and send-window check pass (matching
/// `OtpChallenge::rotate_for_resend` in `crates/distribuk-domain/src/otp.rs`).
/// Requires a distinct `new_challenge_id` so any prior code bound to `old(challenge).challenge_id`
/// can never verify against the rotated challenge, even if previously consumed.
pub fn resend_challenge(
    challenge: &mut OtpChallenge,
    new_challenge_id: u64,
    new_code_hash: OtpDigest,
    active_sends_in_window: u32,
    ttl_secs: u64,
    now: u64,
) -> (res: Result<(), OtpResendError>)
    requires
        spec_challenge_wf(*old(challenge)),
    ensures
        spec_challenge_wf(*final(challenge)),
        match res {
            Ok(()) => {
                spec_can_resend(*old(challenge), now, active_sends_in_window)
                    && new_challenge_id != old(challenge).challenge_id
                    && final(challenge).challenge_id == new_challenge_id
                    && final(challenge).share_id == old(challenge).share_id
                    && final(challenge).email_id == old(challenge).email_id
                    && final(challenge).domain_id == old(challenge).domain_id
                    && final(challenge).code_hash == new_code_hash
                    && final(challenge).attempts == 0u32
                    && final(challenge).max_attempts == old(challenge).max_attempts
                    && final(challenge).last_sent_at == now
                    && final(challenge).cooldown_secs == old(challenge).cooldown_secs
                    && (final(challenge).sends_in_window as int) == (active_sends_in_window as int) + 1
                    && final(challenge).max_sends_per_window == old(challenge).max_sends_per_window
                    && (final(challenge).expires_at as nat) == (now as nat) + (ttl_secs as nat)
                    && final(challenge).consumed == false
            }
            Err(OtpResendError::CooldownActive) => {
                spec_within_resend_cooldown(
                    old(challenge).last_sent_at,
                    old(challenge).cooldown_secs,
                    now,
                )
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpResendError::SendWindowExceeded) => {
                !spec_within_resend_cooldown(
                    old(challenge).last_sent_at,
                    old(challenge).cooldown_secs,
                    now,
                )
                    && active_sends_in_window >= old(challenge).max_sends_per_window
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpResendError::DuplicateChallengeId) => {
                spec_can_resend(*old(challenge), now, active_sends_in_window)
                    && new_challenge_id == old(challenge).challenge_id
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpResendError::InvalidTtl) => {
                spec_can_resend(*old(challenge), now, active_sends_in_window)
                    && new_challenge_id != old(challenge).challenge_id
                    && ttl_secs == 0u64
                    && *final(challenge) == *old(challenge)
            }
            Err(OtpResendError::TimestampOverflow) => {
                spec_can_resend(*old(challenge), now, active_sends_in_window)
                    && new_challenge_id != old(challenge).challenge_id
                    && ttl_secs >= 1u64
                    && (now as nat) + (ttl_secs as nat) > (u64::MAX as nat)
                    && *final(challenge) == *old(challenge)
            }
        },
{
    if is_within_resend_cooldown(challenge.last_sent_at, challenge.cooldown_secs, now) {
        return Err(OtpResendError::CooldownActive);
    }
    if active_sends_in_window >= challenge.max_sends_per_window {
        return Err(OtpResendError::SendWindowExceeded);
    }
    if new_challenge_id == challenge.challenge_id {
        return Err(OtpResendError::DuplicateChallengeId);
    }
    if ttl_secs == 0u64 {
        return Err(OtpResendError::InvalidTtl);
    }
    let next_exp = match now.checked_add(ttl_secs) {
        Some(ts) => ts,
        None => return Err(OtpResendError::TimestampOverflow),
    };
    challenge.challenge_id = new_challenge_id;
    challenge.code_hash = new_code_hash;
    challenge.attempts = 0u32;
    challenge.last_sent_at = now;
    challenge.sends_in_window = active_sends_in_window + 1u32;
    challenge.expires_at = next_exp;
    challenge.consumed = false;
    Ok(())
}

/// Authorizes `caller` against `policy` at timestamp `now`.
pub fn authorize_email_otp_access(
    policy: &OtpSharePolicy,
    caller: OtpCaller,
    now: u64,
) -> (res: Result<(), OtpGrantError>)
    ensures
        res.is_ok() <==> spec_email_otp_authorized(policy, caller, now),
        match res {
            Ok(()) => spec_email_otp_authorized(policy, caller, now),
            Err(OtpGrantError::MissingGrant) => {
                !spec_is_owner(policy, caller) && caller.grant.is_none()
            }
            Err(OtpGrantError::WrongShare) => {
                !spec_is_owner(policy, caller) && match caller.grant {
                    Some(g) => g.share_id != policy.share_id,
                    None => false,
                }
            }
            Err(OtpGrantError::GrantExpired) => {
                !spec_is_owner(policy, caller) && match caller.grant {
                    Some(g) => g.share_id == policy.share_id && now >= g.expires_at,
                    None => false,
                }
            }
            Err(OtpGrantError::EmailNotPermitted) => {
                !spec_is_owner(policy, caller) && match caller.grant {
                    Some(g) => {
                        g.share_id == policy.share_id
                            && now < g.expires_at
                            && !spec_email_otp_permitted(
                                policy.allowed_emails@,
                                policy.allowed_domains@,
                                g.email_id,
                                g.domain_id,
                            )
                    }
                    None => false,
                }
            }
        },
{
    if caller.is_authenticated && caller.user_id == policy.owner_id {
        return Ok(());
    }
    let grant = match caller.grant {
        Some(g) => g,
        None => return Err(OtpGrantError::MissingGrant),
    };
    if grant.share_id != policy.share_id {
        return Err(OtpGrantError::WrongShare);
    }
    if now >= grant.expires_at {
        return Err(OtpGrantError::GrantExpired);
    }
    if !email_otp_permitted(
        &policy.allowed_emails,
        &policy.allowed_domains,
        grant.email_id,
        grant.domain_id,
    ) {
        return Err(OtpGrantError::EmailNotPermitted);
    }
    Ok(())
}

// ============================================================================
// Formal Security Theorems (`proof fn`)
// ============================================================================

/// Theorem 1 — Allowlist Soundness:
/// Whenever `allowed_emails` or `allowed_domains` is non-empty, `spec_email_otp_permitted`
/// holds iff `email_id ∈ allowed_emails ∨ domain_id ∈ allowed_domains` (never permits unlisted).
pub proof fn theorem_allowlist_soundness(
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
    email_id: u64,
    domain_id: u64,
)
    requires
        allowed_emails.len() > 0 || allowed_domains.len() > 0,
    ensures
        spec_email_otp_permitted(allowed_emails, allowed_domains, email_id, domain_id)
            <==> (allowed_emails.contains(email_id) || allowed_domains.contains(domain_id)),
        (!allowed_emails.contains(email_id) && !allowed_domains.contains(domain_id))
            ==> !spec_email_otp_permitted(allowed_emails, allowed_domains, email_id, domain_id),
{
}

/// Theorem 2 — Open-OTP Identity Requirement:
/// Even when BOTH allowlists are empty, an anonymous/unverified caller (`grant.is_none()`
/// and not share owner) is NEVER granted access; any non-owner authorization strictly implies
/// a valid, non-expired, share-bound `OtpShareGrant`.
pub proof fn theorem_open_otp_requires_valid_grant(
    policy: &OtpSharePolicy,
    caller: OtpCaller,
    now: u64,
)
    requires
        policy.allowed_emails@.len() == 0 && policy.allowed_domains@.len() == 0,
        !spec_is_owner(policy, caller),
    ensures
        caller.grant.is_none() ==> !spec_email_otp_authorized(policy, caller, now),
        spec_email_otp_authorized(policy, caller, now) ==> match caller.grant {
            Some(g) => g.share_id == policy.share_id && now < g.expires_at,
            None => false,
        },
{
}

/// Theorem 3 — Owner Bypass:
/// Authenticated share owner ALWAYS satisfies the `EmailOtp` access policy without needing
/// an OTP grant (and regardless of allowlist contents).
pub proof fn theorem_owner_bypasses_otp_policy(
    policy: &OtpSharePolicy,
    owner: OtpCaller,
    now: u64,
)
    requires
        owner.is_authenticated,
        owner.user_id == policy.owner_id,
    ensures
        spec_email_otp_authorized(policy, owner, now),
{
}

/// Theorem 4a — Expired Challenge Rejection (with monotonicity):
/// Once `now >= challenge.expires_at`, the challenge is NEVER accepted at `now` or any `future >= now`.
pub proof fn theorem_expired_challenge_never_accepted(
    challenge: OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    now: u64,
    future: u64,
)
    requires
        now >= challenge.expires_at,
        future >= now,
    ensures
        !spec_challenge_accepts(challenge, expected_share_id, submitted_challenge_id, submitted_code_hash, now),
        !spec_challenge_accepts(challenge, expected_share_id, submitted_challenge_id, submitted_code_hash, future),
{
}

/// Theorem 4b — Single-Use Consumption Guarantee:
/// Any challenge with `consumed == true` is NEVER accepted a second time for any share, challenge_id, hash, or time.
pub proof fn theorem_consumed_challenge_never_accepted_twice(
    challenge: OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    now: u64,
)
    requires
        challenge.consumed,
    ensures
        !spec_challenge_accepts(challenge, expected_share_id, submitted_challenge_id, submitted_code_hash, now),
{
}

/// Theorem 4c — Lockout & Overflow-Free Attempt Increment:
/// Any failed attempt while `attempts < max_attempts` strictly increments `attempts`
/// without `u32` overflow, preserves `spec_challenge_wf`, leaves `consumed == false`,
/// and permanently locks out the challenge once `attempts == max_attempts`.
pub proof fn theorem_lockout_and_overflow_free_increment(
    before: OtpChallenge,
    after: OtpChallenge,
    expected_share_id: u64,
    wrong_hash: OtpDigest,
    now: u64,
)
    requires
        spec_challenge_wf(before),
        before.share_id == expected_share_id,
        !before.consumed,
        now < before.expires_at,
        before.attempts < before.max_attempts,
        wrong_hash != before.code_hash,
        after.challenge_id == before.challenge_id,
        after.share_id == before.share_id,
        after.email_id == before.email_id,
        after.domain_id == before.domain_id,
        after.code_hash == before.code_hash,
        after.max_attempts == before.max_attempts,
        after.last_sent_at == before.last_sent_at,
        after.cooldown_secs == before.cooldown_secs,
        after.sends_in_window == before.sends_in_window,
        after.max_sends_per_window == before.max_sends_per_window,
        after.expires_at == before.expires_at,
        after.consumed == false,
        (after.attempts as int) == (before.attempts as int) + 1,
    ensures
        !spec_challenge_accepts(before, expected_share_id, before.challenge_id, wrong_hash, now),
        (before.attempts as int) + 1 <= (u32::MAX as int),
        after.attempts > before.attempts,
        after.attempts <= after.max_attempts,
        !after.consumed,
        spec_challenge_wf(after),
        (after.attempts == after.max_attempts) ==> (
            forall|sid: u64, cid: u64, h: OtpDigest, t: u64|
                !#[trigger] spec_challenge_accepts(after, sid, cid, h, t)
        ),
{
}

pub proof fn theorem_locked_out_challenge_never_accepted(
    challenge: OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    now: u64,
)
    requires
        challenge.attempts >= challenge.max_attempts,
    ensures
        !spec_challenge_accepts(challenge, expected_share_id, submitted_challenge_id, submitted_code_hash, now),
{
}

/// Theorem 4d — Wrong Code Hash or Stale `challenge_id` Rejection:
/// Any mismatching `submitted_code_hash` OR stale `submitted_challenge_id` is NEVER accepted.
pub proof fn theorem_wrong_code_or_stale_challenge_id_never_accepted(
    challenge: OtpChallenge,
    expected_share_id: u64,
    submitted_challenge_id: u64,
    submitted_code_hash: OtpDigest,
    now: u64,
)
    requires
        submitted_challenge_id != challenge.challenge_id
            || submitted_code_hash != challenge.code_hash,
    ensures
        !spec_challenge_accepts(challenge, expected_share_id, submitted_challenge_id, submitted_code_hash, now),
{
}

/// Theorem 4e — Resend Cooldown & Send-Window Enforcement:
/// Whenever `now < last_sent_at + cooldown_secs` OR `active_sends_in_window >= max_sends_per_window`,
/// `spec_can_resend` is `false`.
pub proof fn theorem_resend_cooldown_and_window_enforcement(
    challenge: OtpChallenge,
    now: u64,
    active_sends_in_window: u32,
)
    requires
        (now as nat) < (challenge.last_sent_at as nat) + (challenge.cooldown_secs as nat)
            || active_sends_in_window >= challenge.max_sends_per_window,
    ensures
        !spec_can_resend(challenge, now, active_sends_in_window),
{
}

/// Theorem 5 — Grant Scope & Expiry Binding:
/// 1. A grant issued for `share_id_a` NEVER authorizes access to `share_id_b != share_id_a`.
/// 2. An expired grant (`now >= grant.expires_at`) NEVER authorizes access at `now` or any `future >= now`.
pub proof fn theorem_grant_scope_and_expiry_binding(
    policy_b: &OtpSharePolicy,
    caller: OtpCaller,
    grant: OtpShareGrant,
    now: u64,
    future: u64,
)
    requires
        !spec_is_owner(policy_b, caller),
        caller.grant == Some(grant),
        future >= now,
    ensures
        grant.share_id != policy_b.share_id ==> (
            !spec_otp_grant_valid(grant, policy_b.share_id, now)
                && !spec_email_otp_authorized(policy_b, caller, now)
        ),
        now >= grant.expires_at ==> (
            !spec_otp_grant_valid(grant, policy_b.share_id, now)
                && !spec_email_otp_authorized(policy_b, caller, now)
                && !spec_otp_grant_valid(grant, policy_b.share_id, future)
                && !spec_email_otp_authorized(policy_b, caller, future)
        ),
{
}

// ============================================================================
// Verified End-to-End Executable Scenarios
// ============================================================================

/// Scenario 1: Single-use challenge succeeds once, then replay with exact same code fails with `AlreadyConsumed`.
pub fn verified_single_use_challenge_flow(
    challenge: &mut OtpChallenge,
    expected_share_id: u64,
    valid_hash: OtpDigest,
    grant_ttl_secs: u64,
    now: u64,
) -> (replay_res: Result<OtpShareGrant, OtpVerifyError>)
    requires
        spec_challenge_wf(*old(challenge)),
        spec_challenge_accepts(*old(challenge), expected_share_id, old(challenge).challenge_id, valid_hash, now),
        grant_ttl_secs >= 1u64,
        (now as nat) + (grant_ttl_secs as nat) <= (u64::MAX as nat),
    ensures
        final(challenge).consumed == true,
        replay_res == Err(OtpVerifyError::AlreadyConsumed),
{
    let cid = challenge.challenge_id;
    let first = verify_challenge(challenge, expected_share_id, cid, valid_hash, grant_ttl_secs, now);
    assert(first.is_ok());
    assert(challenge.consumed == true);
    verify_challenge(challenge, expected_share_id, cid, valid_hash, grant_ttl_secs, now)
}

/// Scenario 2: Final (`max_attempts`-th) wrong attempt immediately returns `LockedOut` (matching
/// `download.rs:879-885`), and subsequent retry with the REAL code also returns `LockedOut`.
pub fn verified_wrong_code_then_lockout_flow(
    challenge: &mut OtpChallenge,
    expected_share_id: u64,
    wrong_hash: OtpDigest,
    real_hash: OtpDigest,
    grant_ttl_secs: u64,
    now: u64,
) -> (retry_res: Result<OtpShareGrant, OtpVerifyError>)
    requires
        spec_challenge_wf(*old(challenge)),
        old(challenge).share_id == expected_share_id,
        !old(challenge).consumed,
        now < old(challenge).expires_at,
        old(challenge).attempts + 1 == old(challenge).max_attempts,
        old(challenge).code_hash == real_hash,
        wrong_hash != real_hash,
    ensures
        final(challenge).attempts == final(challenge).max_attempts,
        final(challenge).consumed == false,
        retry_res == Err(OtpVerifyError::LockedOut),
{
    let cid = challenge.challenge_id;
    let wrong = verify_challenge(challenge, expected_share_id, cid, wrong_hash, grant_ttl_secs, now);
    assert(wrong == Err(OtpVerifyError::LockedOut));
    assert(challenge.attempts == challenge.max_attempts);
    verify_challenge(challenge, expected_share_id, cid, real_hash, grant_ttl_secs, now)
}

/// Scenario 3: Resend inside cooldown returns `CooldownActive`; resend at/after cooldown with
/// rotated `new_challenge_id` succeeds (even on a consumed challenge), resets attempts, and
/// permanently invalidates the previous `challenge_id`.
pub fn verified_resend_cooldown_and_rotation_flow(
    challenge: &mut OtpChallenge,
    new_challenge_id: u64,
    new_code_hash: OtpDigest,
    active_sends_in_window: u32,
    ttl_secs: u64,
    t_early: u64,
    t_ok: u64,
) -> (outcomes: (Result<(), OtpResendError>, Result<(), OtpResendError>))
    requires
        spec_challenge_wf(*old(challenge)),
        new_challenge_id != old(challenge).challenge_id,
        active_sends_in_window < old(challenge).max_sends_per_window,
        (t_early as nat) < (old(challenge).last_sent_at as nat) + (old(challenge).cooldown_secs as nat),
        (t_ok as nat) >= (old(challenge).last_sent_at as nat) + (old(challenge).cooldown_secs as nat),
        ttl_secs >= 1u64,
        (t_ok as nat) + (ttl_secs as nat) <= (u64::MAX as nat),
    ensures
        outcomes.0 == Err(OtpResendError::CooldownActive),
        outcomes.1.is_ok(),
        final(challenge).challenge_id == new_challenge_id,
        final(challenge).attempts == 0u32,
        final(challenge).consumed == false,
        final(challenge).code_hash == new_code_hash,
        final(challenge).last_sent_at == t_ok,
        spec_challenge_wf(*final(challenge)),
        !spec_challenge_accepts(
            *final(challenge),
            final(challenge).share_id,
            old(challenge).challenge_id,
            old(challenge).code_hash,
            t_ok,
        ),
{
    let early = resend_challenge(
        challenge,
        new_challenge_id,
        new_code_hash,
        active_sends_in_window,
        ttl_secs,
        t_early,
    );
    assert(early == Err(OtpResendError::CooldownActive));
    let ok = resend_challenge(
        challenge,
        new_challenge_id,
        new_code_hash,
        active_sends_in_window,
        ttl_secs,
        t_ok,
    );
    (early, ok)
}

/// Scenario 4: Grant minted for `policy_a` authorizes `policy_a` at `now`, fails `WrongShare` for `policy_b`,
/// and fails `GrantExpired` for `policy_a` at `t_exp >= grant.expires_at`.
pub fn verified_grant_scope_and_expiry_flow(
    policy_a: &OtpSharePolicy,
    policy_b: &OtpSharePolicy,
    challenge: &mut OtpChallenge,
    valid_hash: OtpDigest,
    grant_ttl_secs: u64,
    now: u64,
    t_exp: u64,
    recipient_user_id: u64,
) -> (results: (Result<(), OtpGrantError>, Result<(), OtpGrantError>, Result<(), OtpGrantError>))
    requires
        spec_challenge_wf(*old(challenge)),
        old(challenge).share_id == policy_a.share_id,
        policy_a.share_id != policy_b.share_id,
        spec_challenge_accepts(
            *old(challenge),
            policy_a.share_id,
            old(challenge).challenge_id,
            valid_hash,
            now,
        ),
        spec_email_otp_permitted(
            policy_a.allowed_emails@,
            policy_a.allowed_domains@,
            old(challenge).email_id,
            old(challenge).domain_id,
        ),
        grant_ttl_secs >= 1u64,
        (now as nat) + (grant_ttl_secs as nat) <= (u64::MAX as nat),
        (t_exp as nat) >= (now as nat) + (grant_ttl_secs as nat),
        recipient_user_id != policy_a.owner_id,
        recipient_user_id != policy_b.owner_id,
    ensures
        results.0.is_ok(),
        results.1 == Err(OtpGrantError::WrongShare),
        results.2 == Err(OtpGrantError::GrantExpired),
{
    let cid = challenge.challenge_id;
    let grant = match verify_challenge(challenge, policy_a.share_id, cid, valid_hash, grant_ttl_secs, now) {
        Ok(g) => g,
        Err(_) => {
            assert(false);
            return (Err(OtpGrantError::MissingGrant), Err(OtpGrantError::MissingGrant), Err(OtpGrantError::MissingGrant));
        }
    };
    let caller = OtpCaller {
        is_authenticated: false,
        user_id: recipient_user_id,
        grant: Some(grant),
    };
    let r_a = authorize_email_otp_access(policy_a, caller, now);
    let r_b = authorize_email_otp_access(policy_b, caller, now);
    let r_exp = authorize_email_otp_access(policy_a, caller, t_exp);
    assert(r_a.is_ok());
    (r_a, r_b, r_exp)
}

} // verus!

fn main() {}
