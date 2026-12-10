//! Formal Verification of Distribuk Expiration & Access Control Invariants
//!
//! Aligned 1-to-1 with `crates/distribuk-domain/src/policy.rs`.
//! Verifies with Verus (zero `assume`, zero `admit`, zero `external_body`):
//! - Exact production lifecycle evaluation priority (`Share::lifecycle_state`):
//!     1. `Revoked` (`revoked == true`)
//!     2. `Scheduled` (`now < available_from`)
//!     3. `ExpiredByTime` (`now >= expires_at`)
//!     4. `Exhausted` (`total_downloads >= max_downloads`)  <-- strictly BEFORE inactivity
//!     5. `ExpiredByInactivity` (`now - inactivity_anchor >= inactivity_duration_secs`)
//!     6. `Active`
//! - Exact `inactivity_anchor` semantics (`last_download_at` if set, else `max(available_from, created_at)`)
//! - Per-recipient download caps (`max_downloads_per_recipient <= max_downloads` when both set),
//!   proving `recipient_downloads >= max_downloads_per_recipient` ALWAYS denies access
//!   (`DeniedRecipientLimitReached`) and incrementing `recipient_downloads` never overflows
//! - Burn-after-read guarantee (`max_downloads == Some(1)` => at most 1 download ever)
//! - Recipient authorization (`PublicLink`, `AuthenticatedAny`, `SpecificEmails`,
//!   `AllowedDomains`, and owner override without bypassing lifecycle/passphrase/cap gates)
//! - Passphrase verification gate
//! - Overflow-safe download counter transitions and remaining-download invariants

use vstd::prelude::*;

verus! {

/// Recipient access control policy for a shared asset or asset group.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum AccessPolicy {
    /// Any holder of the 256-bit share token may access (subject to lifecycle, passphrase & caps).
    PublicLink,
    /// Any authenticated Google OAuth2 Distribuk user may access.
    AuthenticatedAny,
    /// Only authenticated users whose email is in `allowed_emails` (plus share owner) may access.
    SpecificEmails,
    /// Only authenticated users whose email domain is in `allowed_domains` (plus share owner) may access.
    AllowedDomains,
    /// Email OTP verification (open if both allowlists empty; otherwise restricted to
    /// `allowed_emails` U `allowed_domains`). Always requires a valid, non-expired,
    /// share-bound `OtpGrantContext` for non-owners.
    EmailOtp,
}

/// Share-bound, time-limited Email OTP grant context carried by a caller.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpGrantContext {
    pub share_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub expires_at: u64,
}

/// Deterministic lifecycle state of a `Share` evaluated at timestamp `now`,
/// matching `distribuk_domain::policy::ShareLifecycleState`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ShareLifecycleState {
    Active,
    Scheduled,
    ExpiredByTime,
    Exhausted,
    ExpiredByInactivity,
    Revoked,
}

/// Complete policy and runtime state of a Distribuk share.
pub struct ShareState {
    pub share_id: u64,
    pub owner_id: u64,
    pub created_at: u64,
    pub revoked: bool,
    pub available_from: Option<u64>,
    pub expires_at: Option<u64>,
    pub max_downloads: Option<u64>,
    pub max_downloads_per_recipient: Option<u64>,
    pub total_downloads: u64,
    pub inactivity_duration_secs: Option<u64>,
    pub last_download_at: Option<u64>,
    pub access_policy: AccessPolicy,
    pub allowed_emails: Vec<u64>,
    pub allowed_domains: Vec<u64>,
    pub requires_passphrase: bool,
}

/// Identity and verification context of a caller attempting to download.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct CallerContext {
    pub is_authenticated: bool,
    pub user_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub passphrase_verified: bool,
    pub otp_grant: Option<OtpGrantContext>,
}

/// Deterministic decision returned by the full access evaluator, matching
/// `Share::can_access` in `crates/distribuk-domain/src/policy.rs`.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum AccessDecision {
    Allow,
    DeniedRevoked,
    DeniedNotYetAvailable,
    DeniedExpiredByTime,
    DeniedExhausted,
    DeniedExpiredByInactivity,
    DeniedUnauthorized,
    DeniedPassphraseRequired,
    DeniedRecipientLimitReached,
}

/// Errors returned when mutating share download state.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum DownloadTransitionError {
    AccessDenied(AccessDecision),
    TotalCounterOverflow,
    RecipientCounterOverflow,
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Exact inactivity anchor matching `Share::inactivity_anchor(&self)`:
/// - `last_download_at` if a download has already occurred
/// - otherwise `max(available_from, created_at)` when `available_from` is set
/// - otherwise `created_at`
pub open spec fn spec_inactivity_anchor(share: &ShareState) -> u64 {
    match share.last_download_at {
        Some(last) => last,
        None => match share.available_from {
            Some(af) => if af >= share.created_at { af } else { share.created_at },
            None => share.created_at,
        },
    }
}

/// A share's availability window holds at timestamp `now`.
pub open spec fn spec_is_available(available_from: Option<u64>, now: u64) -> bool {
    match available_from {
        None => true,
        Some(start) => start <= now,
    }
}

/// A share has NOT passed its hard expiration timestamp at `now`.
pub open spec fn spec_not_time_expired(expires_at: Option<u64>, now: u64) -> bool {
    match expires_at {
        None => true,
        Some(exp) => now < exp,
    }
}

/// Combined time-window predicate: `available_from <= now < expires_at` (when set).
pub open spec fn spec_within_time_window(share: &ShareState, now: u64) -> bool {
    spec_is_available(share.available_from, now)
        && spec_not_time_expired(share.expires_at, now)
}

/// Total download count is strictly below `max_downloads` (when set).
pub open spec fn spec_within_download_limit(
    total_downloads: u64,
    max_downloads: Option<u64>,
) -> bool {
    match max_downloads {
        None => true,
        Some(max) => total_downloads < max,
    }
}

/// Per-recipient download count is strictly below `max_downloads_per_recipient` (when set).
pub open spec fn spec_within_recipient_limit(
    recipient_downloads: u64,
    max_downloads_per_recipient: Option<u64>,
) -> bool {
    match max_downloads_per_recipient {
        None => true,
        Some(cap) => recipient_downloads < cap,
    }
}

/// A share is idle-expired at `now` iff `inactivity_duration_secs == Some(idle)` and
/// `now >= inactivity_anchor + idle` in unbounded mathematical integers.
pub open spec fn spec_is_idle_expired(
    anchor: u64,
    inactivity_duration_secs: Option<u64>,
    now: u64,
) -> bool {
    match inactivity_duration_secs {
        None => false,
        Some(idle) => (now as int) >= (anchor as int) + (idle as int),
    }
}

/// Production-aligned lifecycle state specification in strict priority order:
/// 1. `Revoked`
/// 2. `Scheduled` (`now < available_from`)
/// 3. `ExpiredByTime` (`now >= expires_at`)
/// 4. `Exhausted` (`total_downloads >= max_downloads`)
/// 5. `ExpiredByInactivity` (`now - inactivity_anchor >= inactivity_duration_secs`)
/// 6. `Active`
pub open spec fn spec_lifecycle_state(share: &ShareState, now: u64) -> ShareLifecycleState {
    if share.revoked {
        ShareLifecycleState::Revoked
    } else if !spec_is_available(share.available_from, now) {
        ShareLifecycleState::Scheduled
    } else if !spec_not_time_expired(share.expires_at, now) {
        ShareLifecycleState::ExpiredByTime
    } else if !spec_within_download_limit(share.total_downloads, share.max_downloads) {
        ShareLifecycleState::Exhausted
    } else if spec_is_idle_expired(
        spec_inactivity_anchor(share),
        share.inactivity_duration_secs,
        now,
    ) {
        ShareLifecycleState::ExpiredByInactivity
    } else {
        ShareLifecycleState::Active
    }
}

/// Caller is the authenticated owner of the share.
pub open spec fn spec_is_owner(share: &ShareState, caller: CallerContext) -> bool {
    caller.is_authenticated && caller.user_id == share.owner_id
}

/// Email OTP allowlist predicate:
/// - Both allowlists empty => open OTP (any email/domain may verify, still requires OTP grant).
/// - Either allowlist non-empty => `email_id ∈ allowed_emails ∨ domain_id ∈ allowed_domains`.
pub open spec fn spec_email_otp_permitted(
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
    email_id: u64,
    domain_id: u64,
) -> bool {
    (allowed_emails.len() == 0 && allowed_domains.len() == 0)
        || allowed_emails.contains(email_id)
        || allowed_domains.contains(domain_id)
}

/// Share-bound, non-expired, allowlist-compliant OTP grant predicate.
pub open spec fn spec_otp_grant_authorizes_share(
    share: &ShareState,
    grant: OtpGrantContext,
    now: u64,
) -> bool {
    grant.share_id == share.share_id
        && now < grant.expires_at
        && spec_email_otp_permitted(
            share.allowed_emails@,
            share.allowed_domains@,
            grant.email_id,
            grant.domain_id,
        )
}

/// Recipient authorization predicate (with owner override for recipient policy).
pub open spec fn spec_recipient_authorized(
    share: &ShareState,
    caller: CallerContext,
    now: u64,
) -> bool {
    spec_is_owner(share, caller) || match share.access_policy {
        AccessPolicy::PublicLink => true,
        AccessPolicy::AuthenticatedAny => caller.is_authenticated,
        AccessPolicy::SpecificEmails => {
            caller.is_authenticated && share.allowed_emails@.contains(caller.email_id)
        }
        AccessPolicy::AllowedDomains => {
            caller.is_authenticated && share.allowed_domains@.contains(caller.domain_id)
        }
        AccessPolicy::EmailOtp => match caller.otp_grant {
            Some(grant) => spec_otp_grant_authorizes_share(share, grant, now),
            None => false,
        },
    }
}

/// Passphrase requirement predicate.
pub open spec fn spec_passphrase_satisfied(share: &ShareState, caller: CallerContext) -> bool {
    !share.requires_passphrase || caller.passphrase_verified
}

/// Master safety specification for whether a download is permitted,
/// matching `Share::can_access` in `crates/distribuk-domain/src/policy.rs`.
pub open spec fn spec_can_download(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
) -> bool {
    spec_lifecycle_state(share, now) == ShareLifecycleState::Active
        && spec_recipient_authorized(share, caller, now)
        && spec_passphrase_satisfied(share, caller)
        && spec_within_recipient_limit(recipient_downloads, share.max_downloads_per_recipient)
}

/// Remaining total downloads when `max_downloads` is set.
pub open spec fn spec_remaining_downloads(share: &ShareState) -> Option<nat> {
    match share.max_downloads {
        None => None,
        Some(max) => {
            if share.total_downloads <= max {
                Some((max - share.total_downloads) as nat)
            } else {
                Some(0nat)
            }
        }
    }
}

/// Remaining per-recipient downloads when `max_downloads_per_recipient` is set.
pub open spec fn spec_remaining_recipient_downloads(
    share: &ShareState,
    recipient_downloads: u64,
) -> Option<nat> {
    match share.max_downloads_per_recipient {
        None => None,
        Some(cap) => {
            if recipient_downloads <= cap {
                Some((cap - recipient_downloads) as nat)
            } else {
                Some(0nat)
            }
        }
    }
}

/// Policy and state well-formedness invariant matching `ExpirationPolicy::validate()`
/// and runtime counter bounds.
pub open spec fn spec_share_wf(share: &ShareState) -> bool {
    (match (share.available_from, share.expires_at) {
        (Some(start), Some(end)) => start < end,
        _ => true,
    })
        && (match share.max_downloads {
            Some(max) => max >= 1 && share.total_downloads <= max,
            None => true,
        })
        && (match share.max_downloads_per_recipient {
            Some(cap) => cap >= 1,
            None => true,
        })
        && (match (share.max_downloads, share.max_downloads_per_recipient) {
            (Some(max), Some(cap)) => cap <= max,
            _ => true,
        })
        && (match share.inactivity_duration_secs {
            Some(secs) => secs >= 1,
            None => true,
        })
}

/// Joint well-formedness invariant for a recipient's tracked download count.
pub open spec fn spec_recipient_wf(share: &ShareState, recipient_downloads: u64) -> bool {
    recipient_downloads <= share.total_downloads
        && match share.max_downloads_per_recipient {
            Some(cap) => recipient_downloads <= cap,
            None => true,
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

/// Computes the exact inactivity anchor timestamp matching `Share::inactivity_anchor`.
pub fn inactivity_anchor(share: &ShareState) -> (anchor: u64)
    ensures
        anchor == spec_inactivity_anchor(share),
{
    match share.last_download_at {
        Some(last) => last,
        None => match share.available_from {
            Some(af) => {
                if af >= share.created_at {
                    af
                } else {
                    share.created_at
                }
            }
            None => share.created_at,
        },
    }
}

/// Overflow-safe inactivity expiration check.
pub fn is_idle_expired(
    anchor: u64,
    inactivity_duration_secs: Option<u64>,
    now: u64,
) -> (expired: bool)
    ensures
        expired == spec_is_idle_expired(anchor, inactivity_duration_secs, now),
{
    match inactivity_duration_secs {
        None => false,
        Some(idle) => {
            if now < anchor {
                false
            } else {
                (now - anchor) >= idle
            }
        }
    }
}

/// Deterministic lifecycle state evaluator matching `Share::lifecycle_state` 1-to-1:
/// 1. `Revoked`
/// 2. `Scheduled` (`now < available_from`)
/// 3. `ExpiredByTime` (`now >= expires_at`)
/// 4. `Exhausted` (`total_downloads >= max_downloads`)
/// 5. `ExpiredByInactivity` (`now - inactivity_anchor >= inactivity_duration_secs`)
/// 6. `Active`
pub fn lifecycle_state(share: &ShareState, now: u64) -> (state: ShareLifecycleState)
    ensures
        state == spec_lifecycle_state(share, now),
        (state == ShareLifecycleState::Active) <==> (
            !share.revoked
                && spec_within_time_window(share, now)
                && spec_within_download_limit(share.total_downloads, share.max_downloads)
                && !spec_is_idle_expired(
                    spec_inactivity_anchor(share),
                    share.inactivity_duration_secs,
                    now,
                )
        ),
{
    if share.revoked {
        return ShareLifecycleState::Revoked;
    }
    if let Some(start) = share.available_from {
        if now < start {
            return ShareLifecycleState::Scheduled;
        }
    }
    if let Some(exp) = share.expires_at {
        if now >= exp {
            return ShareLifecycleState::ExpiredByTime;
        }
    }
    if let Some(max) = share.max_downloads {
        if share.total_downloads >= max {
            return ShareLifecycleState::Exhausted;
        }
    }
    let anchor = inactivity_anchor(share);
    if is_idle_expired(anchor, share.inactivity_duration_secs, now) {
        return ShareLifecycleState::ExpiredByInactivity;
    }
    ShareLifecycleState::Active
}

/// Verified Email OTP allowlist evaluator matching `AccessPolicy::is_email_permitted_for_otp`.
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

/// Verified recipient authorization evaluator matching `Share::check_access`.
pub fn is_recipient_authorized(
    share: &ShareState,
    caller: CallerContext,
    now: u64,
) -> (authorized: bool)
    ensures
        authorized == spec_recipient_authorized(share, caller, now),
{
    if caller.is_authenticated && caller.user_id == share.owner_id {
        return true;
    }
    match share.access_policy {
        AccessPolicy::PublicLink => true,
        AccessPolicy::AuthenticatedAny => caller.is_authenticated,
        AccessPolicy::SpecificEmails => {
            caller.is_authenticated && contains_id(&share.allowed_emails, caller.email_id)
        }
        AccessPolicy::AllowedDomains => {
            caller.is_authenticated && contains_id(&share.allowed_domains, caller.domain_id)
        }
        AccessPolicy::EmailOtp => match caller.otp_grant {
            Some(grant) => {
                grant.share_id == share.share_id
                    && now < grant.expires_at
                    && email_otp_permitted(
                        &share.allowed_emails,
                        &share.allowed_domains,
                        grant.email_id,
                        grant.domain_id,
                    )
            }
            None => false,
        },
    }
}

/// Full access control & expiration evaluator matching `Share::can_access` 1-to-1:
/// 1. Lifecycle state (`Revoked` > `Scheduled` > `ExpiredByTime` > `Exhausted` > `ExpiredByInactivity`)
/// 2. Access policy (`check_access`)
/// 3. Passphrase verification
/// 4. Per-recipient download limit (`max_downloads_per_recipient`)
pub fn evaluate_access(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
) -> (decision: AccessDecision)
    ensures
        (decision == AccessDecision::Allow) <==> spec_can_download(share, caller, recipient_downloads, now),
        decision == AccessDecision::DeniedRevoked ==> share.revoked,
        decision == AccessDecision::DeniedNotYetAvailable ==> (
            !share.revoked && !spec_is_available(share.available_from, now)
        ),
        decision == AccessDecision::DeniedExpiredByTime ==> (
            !share.revoked
                && spec_is_available(share.available_from, now)
                && !spec_not_time_expired(share.expires_at, now)
        ),
        decision == AccessDecision::DeniedExhausted ==> (
            !share.revoked
                && spec_within_time_window(share, now)
                && !spec_within_download_limit(share.total_downloads, share.max_downloads)
        ),
        decision == AccessDecision::DeniedExpiredByInactivity ==> (
            !share.revoked
                && spec_within_time_window(share, now)
                && spec_within_download_limit(share.total_downloads, share.max_downloads)
                && spec_is_idle_expired(
                    spec_inactivity_anchor(share),
                    share.inactivity_duration_secs,
                    now,
                )
        ),
        decision == AccessDecision::DeniedUnauthorized ==> (
            spec_lifecycle_state(share, now) == ShareLifecycleState::Active
                && !spec_recipient_authorized(share, caller, now)
        ),
        decision == AccessDecision::DeniedPassphraseRequired ==> (
            spec_lifecycle_state(share, now) == ShareLifecycleState::Active
                && spec_recipient_authorized(share, caller, now)
                && !spec_passphrase_satisfied(share, caller)
        ),
        decision == AccessDecision::DeniedRecipientLimitReached ==> (
            spec_lifecycle_state(share, now) == ShareLifecycleState::Active
                && spec_recipient_authorized(share, caller, now)
                && spec_passphrase_satisfied(share, caller)
                && !spec_within_recipient_limit(recipient_downloads, share.max_downloads_per_recipient)
        ),
{
    match lifecycle_state(share, now) {
        ShareLifecycleState::Revoked => return AccessDecision::DeniedRevoked,
        ShareLifecycleState::Scheduled => return AccessDecision::DeniedNotYetAvailable,
        ShareLifecycleState::ExpiredByTime => return AccessDecision::DeniedExpiredByTime,
        ShareLifecycleState::Exhausted => return AccessDecision::DeniedExhausted,
        ShareLifecycleState::ExpiredByInactivity => return AccessDecision::DeniedExpiredByInactivity,
        ShareLifecycleState::Active => {}
    }
    if !is_recipient_authorized(share, caller, now) {
        return AccessDecision::DeniedUnauthorized;
    }
    if share.requires_passphrase && !caller.passphrase_verified {
        return AccessDecision::DeniedPassphraseRequired;
    }
    if let Some(cap) = share.max_downloads_per_recipient {
        if recipient_downloads >= cap {
            return AccessDecision::DeniedRecipientLimitReached;
        }
    }
    AccessDecision::Allow
}

/// Boolean convenience wrapper over `evaluate_access`.
pub fn can_download(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
) -> (allowed: bool)
    ensures
        allowed <==> spec_can_download(share, caller, recipient_downloads, now),
        // Explicit Safety Theorem clauses directly on the executable API:
        allowed ==> !share.revoked,
        allowed ==> spec_within_time_window(share, now),
        allowed ==> spec_within_download_limit(share.total_downloads, share.max_downloads),
        allowed ==> !spec_is_idle_expired(
            spec_inactivity_anchor(share),
            share.inactivity_duration_secs,
            now,
        ),
        allowed ==> spec_recipient_authorized(share, caller, now),
        allowed ==> spec_passphrase_satisfied(share, caller),
        allowed ==> spec_within_recipient_limit(
            recipient_downloads,
            share.max_downloads_per_recipient,
        ),
{
    match evaluate_access(share, caller, recipient_downloads, now) {
        AccessDecision::Allow => true,
        _ => false,
    }
}

/// Compute remaining total downloads when `max_downloads` is configured.
pub fn remaining_downloads(share: &ShareState) -> (rem: Option<u64>)
    ensures
        match (rem, spec_remaining_downloads(share)) {
            (None, None) => true,
            (Some(r), Some(sr)) => (r as nat) == sr,
            _ => false,
        },
{
    match share.max_downloads {
        None => None,
        Some(max) => {
            if share.total_downloads <= max {
                Some(max - share.total_downloads)
            } else {
                Some(0)
            }
        }
    }
}

/// Permanently revoke a share.
pub fn revoke_share(share: &mut ShareState)
    requires
        spec_share_wf(old(share)),
    ensures
        final(share).revoked == true,
        spec_share_wf(final(share)),
        forall|caller: CallerContext, r_dl: u64, t: u64|
            !spec_can_download(final(share), caller, r_dl, t),
{
    share.revoked = true;
}

/// Verified download state transition matching `Share::record_download`:
/// checks full access (including lifecycle priority & per-recipient cap),
/// increments both `total_downloads` and `recipient_downloads` via `checked_add(1)`
/// without overflow, updates `last_download_at = Some(now)`, and preserves both
/// `spec_share_wf` and `spec_recipient_wf`.
pub fn record_download(
    share: &mut ShareState,
    caller: CallerContext,
    recipient_downloads: &mut u64,
    now: u64,
) -> (res: Result<(u64, u64), DownloadTransitionError>)
    requires
        spec_share_wf(old(share)),
        spec_recipient_wf(old(share), *old(recipient_downloads)),
    ensures
        spec_share_wf(final(share)),
        spec_recipient_wf(final(share), *final(recipient_downloads)),
        match res {
            Ok((new_total, new_recipient)) => {
                spec_can_download(old(share), caller, *old(recipient_downloads), now)
                    && new_total == final(share).total_downloads
                    && new_recipient == *final(recipient_downloads)
                    && (final(share).total_downloads as int) == (old(share).total_downloads as int) + 1
                    && (*final(recipient_downloads) as int) == (*old(recipient_downloads) as int) + 1
                    && final(share).last_download_at == Some(now)
                    && final(share).max_downloads == old(share).max_downloads
                    && final(share).max_downloads_per_recipient == old(share).max_downloads_per_recipient
                    && final(share).revoked == old(share).revoked
                    && final(share).available_from == old(share).available_from
                    && final(share).expires_at == old(share).expires_at
                    && final(share).inactivity_duration_secs == old(share).inactivity_duration_secs
                    && final(share).created_at == old(share).created_at
                    && final(share).share_id == old(share).share_id
                    && final(share).owner_id == old(share).owner_id
                    && final(share).access_policy == old(share).access_policy
                    && final(share).allowed_emails == old(share).allowed_emails
                    && final(share).allowed_domains == old(share).allowed_domains
                    && final(share).requires_passphrase == old(share).requires_passphrase
                    && match final(share).max_downloads {
                        Some(max) => {
                            final(share).total_downloads <= max
                                && spec_remaining_downloads(final(share)) == Some((max - new_total) as nat)
                        }
                        None => true,
                    }
                    && match final(share).max_downloads_per_recipient {
                        Some(cap) => {
                            *final(recipient_downloads) <= cap
                                && spec_remaining_recipient_downloads(final(share), new_recipient)
                                    == Some((cap - new_recipient) as nat)
                        }
                        None => true,
                    }
            }
            Err(DownloadTransitionError::AccessDenied(decision)) => {
                !spec_can_download(old(share), caller, *old(recipient_downloads), now)
                    && decision != AccessDecision::Allow
                    && *final(share) == *old(share)
                    && *final(recipient_downloads) == *old(recipient_downloads)
            }
            Err(DownloadTransitionError::TotalCounterOverflow) => {
                old(share).total_downloads == u64::MAX
                    && old(share).max_downloads.is_none()
                    && *final(share) == *old(share)
                    && *final(recipient_downloads) == *old(recipient_downloads)
            }
            Err(DownloadTransitionError::RecipientCounterOverflow) => {
                *old(recipient_downloads) == u64::MAX
                    && old(share).max_downloads_per_recipient.is_none()
                    && *final(share) == *old(share)
                    && *final(recipient_downloads) == *old(recipient_downloads)
            }
        },
{
    let decision = evaluate_access(share, caller, *recipient_downloads, now);
    match decision {
        AccessDecision::Allow => {}
        denied => {
            return Err(DownloadTransitionError::AccessDenied(denied));
        }
    }
    let next_total = match share.total_downloads.checked_add(1) {
        Some(v) => v,
        None => return Err(DownloadTransitionError::TotalCounterOverflow),
    };
    let next_recipient = match recipient_downloads.checked_add(1) {
        Some(v) => v,
        None => return Err(DownloadTransitionError::RecipientCounterOverflow),
    };

    share.total_downloads = next_total;
    *recipient_downloads = next_recipient;
    share.last_download_at = Some(now);
    Ok((next_total, next_recipient))
}

// ============================================================================
// Formal Theorems (`proof fn`)
// ============================================================================

/// Production Priority Order Theorem:
/// Proves the exact 6-level lifecycle priority order matching `Share::lifecycle_state`,
/// specifically that `Exhausted` (`total_downloads >= max_downloads`) takes strict
/// precedence over `ExpiredByInactivity` when both conditions hold simultaneously.
pub proof fn theorem_lifecycle_priority_exhausted_before_inactivity(
    share: &ShareState,
    now: u64,
)
    requires
        !share.revoked,
        spec_within_time_window(share, now),
        !spec_within_download_limit(share.total_downloads, share.max_downloads),
        spec_is_idle_expired(
            spec_inactivity_anchor(share),
            share.inactivity_duration_secs,
            now,
        ),
    ensures
        spec_lifecycle_state(share, now) == ShareLifecycleState::Exhausted,
{
}

/// Master Access Safety Theorem:
/// If `spec_can_download(share, caller, recipient_downloads, now)` holds, every
/// individual security gate (non-revocation, availability & expiry window, total
/// download limit, inactivity timeout, recipient authorization, passphrase, and
/// per-recipient download cap) is simultaneously satisfied.
pub proof fn theorem_access_safety(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        spec_can_download(share, caller, recipient_downloads, now),
    ensures
        !share.revoked,
        match share.available_from {
            Some(start) => start <= now,
            None => true,
        },
        match share.expires_at {
            Some(exp) => now < exp,
            None => true,
        },
        match share.max_downloads {
            Some(max) => share.total_downloads < max,
            None => true,
        },
        match share.inactivity_duration_secs {
            Some(idle) => (now as int) < (spec_inactivity_anchor(share) as int) + (idle as int),
            None => true,
        },
        spec_recipient_authorized(share, caller, now),
        !share.requires_passphrase || caller.passphrase_verified,
        match share.max_downloads_per_recipient {
            Some(cap) => recipient_downloads < cap,
            None => true,
        },
{
}

/// Per-Recipient Cap Enforcement & Overflow-Freedom Theorem:
/// 1. Whenever `recipient_downloads >= max_downloads_per_recipient`, access is ALWAYS denied.
/// 2. Whenever a download is allowed under `max_downloads_per_recipient == Some(cap)`,
///    incrementing `recipient_downloads` by 1 can NEVER overflow `u64` and decrements
///    remaining per-recipient downloads by exactly 1.
pub proof fn theorem_recipient_cap_enforcement_and_no_overflow(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    cap: u64,
    now: u64,
)
    requires
        spec_share_wf(share),
        share.max_downloads_per_recipient == Some(cap),
    ensures
        recipient_downloads >= cap ==> !spec_can_download(share, caller, recipient_downloads, now),
        spec_can_download(share, caller, recipient_downloads, now) ==> (
            (recipient_downloads as int) + 1 <= (u64::MAX as int)
                && (recipient_downloads as int) + 1 <= (cap as int)
                && spec_remaining_recipient_downloads(share, (recipient_downloads + 1) as u64)
                    == Some((cap - recipient_downloads - 1) as nat)
        ),
{
}

/// Burn-After-Read Theorem:
/// For any burn-after-read share (`max_downloads == Some(1)`) starting at 0
/// downloads, after a single successful download transition, the share enters
/// `Exhausted` and EVERY subsequent download attempt by ANY caller at ANY
/// timestamp is guaranteed to be denied.
pub proof fn theorem_burn_after_read(
    before: &ShareState,
    after: &ShareState,
    first_caller: CallerContext,
    first_recipient_downloads: u64,
    first_now: u64,
    next_caller: CallerContext,
    next_recipient_downloads: u64,
    next_now: u64,
)
    requires
        before.max_downloads == Some(1u64),
        before.total_downloads == 0u64,
        spec_can_download(before, first_caller, first_recipient_downloads, first_now),
        after.max_downloads == before.max_downloads,
        (after.total_downloads as int) == (before.total_downloads as int) + 1,
    ensures
        after.total_downloads == 1u64,
        spec_remaining_downloads(after) == Some(0nat),
        !spec_within_download_limit(after.total_downloads, after.max_downloads),
        spec_lifecycle_state(after, next_now) != ShareLifecycleState::Active,
        !spec_can_download(after, next_caller, next_recipient_downloads, next_now),
{
}

/// Download Counter Update & Remaining-Downloads Theorem:
/// Incrementing both `total_downloads` (when `max_downloads == Some(max)`) and
/// `recipient_downloads` (when `max_downloads_per_recipient == Some(cap)`) on an
/// allowed share can never overflow `u64` and decrements remaining downloads by 1.
pub proof fn theorem_download_counter_update_safety(
    before: &ShareState,
    after: &ShareState,
    max: u64,
    cap: u64,
    caller: CallerContext,
    r_before: u64,
    r_after: u64,
    now: u64,
)
    requires
        spec_share_wf(before),
        before.max_downloads == Some(max),
        before.max_downloads_per_recipient == Some(cap),
        spec_can_download(before, caller, r_before, now),
        after.max_downloads == Some(max),
        after.max_downloads_per_recipient == Some(cap),
        (after.total_downloads as int) == (before.total_downloads as int) + 1,
        (r_after as int) == (r_before as int) + 1,
    ensures
        cap <= max,
        (before.total_downloads as int) + 1 <= (u64::MAX as int),
        (r_before as int) + 1 <= (u64::MAX as int),
        after.total_downloads <= max,
        r_after <= cap,
        spec_remaining_downloads(before) == Some((max - before.total_downloads) as nat),
        spec_remaining_downloads(after) == Some((max - after.total_downloads) as nat),
        (max - after.total_downloads) == (max - before.total_downloads) - 1,
        spec_remaining_recipient_downloads(before, r_before) == Some((cap - r_before) as nat),
        spec_remaining_recipient_downloads(after, r_after) == Some((cap - r_after) as nat),
        (cap - r_after) == (cap - r_before) - 1,
{
}

/// Owner Override Containment Theorem:
/// Even the authenticated owner cannot bypass revocation, scheduled availability,
/// hard time expiry, download exhaustion, idle expiration, passphrase gates, or
/// per-recipient download caps.
pub proof fn theorem_owner_cannot_bypass_lifecycle_or_cap_gates(
    share: &ShareState,
    owner: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        spec_is_owner(share, owner),
        spec_lifecycle_state(share, now) != ShareLifecycleState::Active
            || !spec_passphrase_satisfied(share, owner)
            || !spec_within_recipient_limit(
                recipient_downloads,
                share.max_downloads_per_recipient,
            ),
    ensures
        spec_recipient_authorized(share, owner, now),
        !spec_can_download(share, owner, recipient_downloads, now),
{
}

/// Irreversible Time-Expiry Theorem:
/// Once a share has reached or passed `expires_at`, it remains denied for all
/// future timestamps `future >= now`.
pub proof fn theorem_time_expiry_is_monotonic(
    share: &ShareState,
    exp: u64,
    now: u64,
    future: u64,
    caller: CallerContext,
    recipient_downloads: u64,
)
    requires
        share.expires_at == Some(exp),
        now >= exp,
        future >= now,
    ensures
        !spec_can_download(share, caller, recipient_downloads, future),
{
}

/// Verified end-to-end executable scenario demonstrating burn-after-read:
/// the first download succeeds and transitions remaining downloads from 1 to 0;
/// any second download is statically proven to fail (never `Allow`).
pub fn verified_burn_after_read_transition(
    share: &mut ShareState,
    first_caller: CallerContext,
    second_caller: CallerContext,
    first_recipient_downloads: &mut u64,
    second_recipient_downloads: u64,
    t1: u64,
    t2: u64,
) -> (second_decision: AccessDecision)
    requires
        spec_share_wf(old(share)),
        spec_recipient_wf(old(share), *old(first_recipient_downloads)),
        old(share).max_downloads == Some(1u64),
        old(share).total_downloads == 0u64,
        spec_can_download(old(share), first_caller, *old(first_recipient_downloads), t1),
    ensures
        final(share).total_downloads == 1u64,
        second_decision != AccessDecision::Allow,
        !spec_can_download(final(share), second_caller, second_recipient_downloads, t2),
{
    let first = record_download(share, first_caller, first_recipient_downloads, t1);
    assert(first.is_ok());
    assert(share.total_downloads == 1u64);
    let rem = remaining_downloads(share);
    assert(rem == Some(0u64));
    evaluate_access(share, second_caller, second_recipient_downloads, t2)
}

/// Verified end-to-end executable scenario demonstrating per-recipient cap enforcement:
/// when `max_downloads_per_recipient == Some(1)` and `max_downloads == Some(5)`,
/// a recipient's first download succeeds (incrementing `recipient_downloads` from 0 to 1
/// without overflow), and that SAME recipient's immediate second attempt is guaranteed
/// denied with `DeniedRecipientLimitReached` while the share remains `Active` for others.
pub fn verified_per_recipient_cap_transition(
    share: &mut ShareState,
    caller: CallerContext,
    recipient_downloads: &mut u64,
    t1: u64,
) -> (second_decision: AccessDecision)
    requires
        spec_share_wf(old(share)),
        spec_recipient_wf(old(share), *old(recipient_downloads)),
        old(share).max_downloads == Some(5u64),
        old(share).max_downloads_per_recipient == Some(1u64),
        old(share).total_downloads == 0u64,
        *old(recipient_downloads) == 0u64,
        spec_can_download(old(share), caller, *old(recipient_downloads), t1),
    ensures
        final(share).total_downloads == 1u64,
        *final(recipient_downloads) == 1u64,
        spec_lifecycle_state(final(share), t1) == ShareLifecycleState::Active,
        second_decision == AccessDecision::DeniedRecipientLimitReached,
        !spec_can_download(final(share), caller, *final(recipient_downloads), t1),
{
    let first = record_download(share, caller, recipient_downloads, t1);
    assert(first.is_ok());
    assert(share.total_downloads == 1u64);
    assert(*recipient_downloads == 1u64);
    evaluate_access(share, caller, *recipient_downloads, t1)
}

/// Passphrase & 6-Mode Expiration Orthogonality Theorem for `EmailOtp`:
/// Even with a valid, non-expired, share-bound, allowlist-permitted OTP grant (or owner),
/// `EmailOtp` remains strictly AND-composed with `requires_passphrase` and ALL 6 expiration
/// modes (Revoked, Scheduled, ExpiredByTime, Exhausted/Burn-After-Read, ExpiredByInactivity,
/// and per-recipient cap `max_downloads_per_recipient`).
pub proof fn theorem_email_otp_passphrase_and_expiration_orthogonality(
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        share.access_policy == AccessPolicy::EmailOtp,
    ensures
        spec_can_download(share, caller, recipient_downloads, now) ==> (
            !share.revoked
                && spec_is_available(share.available_from, now)
                && spec_not_time_expired(share.expires_at, now)
                && spec_within_download_limit(share.total_downloads, share.max_downloads)
                && !spec_is_idle_expired(
                    spec_inactivity_anchor(share),
                    share.inactivity_duration_secs,
                    now,
                )
                && spec_within_recipient_limit(
                    recipient_downloads,
                    share.max_downloads_per_recipient,
                )
                && (!share.requires_passphrase || caller.passphrase_verified)
                && (spec_is_owner(share, caller) || match caller.otp_grant {
                    Some(g) => spec_otp_grant_authorizes_share(share, g, now),
                    None => false,
                })
        ),
        (spec_recipient_authorized(share, caller, now) && (
            share.revoked
                || !spec_is_available(share.available_from, now)
                || !spec_not_time_expired(share.expires_at, now)
                || !spec_within_download_limit(share.total_downloads, share.max_downloads)
                || spec_is_idle_expired(
                    spec_inactivity_anchor(share),
                    share.inactivity_duration_secs,
                    now,
                )
                || !spec_within_recipient_limit(
                    recipient_downloads,
                    share.max_downloads_per_recipient,
                )
                || (share.requires_passphrase && !caller.passphrase_verified)
        )) ==> !spec_can_download(share, caller, recipient_downloads, now),
{
}

/// Verified end-to-end executable scenario: Open `EmailOtp` + `requires_passphrase` + Burn-After-Read.
pub fn verified_email_otp_orthogonality_flow(
    share: &mut ShareState,
    anon_caller: CallerContext,
    otp_no_pass: CallerContext,
    otp_with_pass: CallerContext,
    recipient_downloads: &mut u64,
    now: u64,
) -> (decisions: (AccessDecision, AccessDecision, AccessDecision))
    requires
        spec_share_wf(old(share)),
        spec_recipient_wf(old(share), *old(recipient_downloads)),
        old(share).access_policy == AccessPolicy::EmailOtp,
        old(share).allowed_emails@.len() == 0 && old(share).allowed_domains@.len() == 0,
        old(share).requires_passphrase == true,
        old(share).max_downloads == Some(1u64),
        old(share).total_downloads == 0u64,
        spec_lifecycle_state(old(share), now) == ShareLifecycleState::Active,
        !spec_is_owner(old(share), anon_caller) && anon_caller.otp_grant.is_none() && anon_caller.passphrase_verified,
        !spec_is_owner(old(share), otp_no_pass) && !otp_no_pass.passphrase_verified,
        match otp_no_pass.otp_grant {
            Some(g) => g.share_id == old(share).share_id && now < g.expires_at,
            None => false,
        },
        !spec_is_owner(old(share), otp_with_pass) && otp_with_pass.passphrase_verified,
        match otp_with_pass.otp_grant {
            Some(g) => g.share_id == old(share).share_id && now < g.expires_at,
            None => false,
        },
        spec_within_recipient_limit(*old(recipient_downloads), old(share).max_downloads_per_recipient),
    ensures
        decisions.0 == AccessDecision::DeniedUnauthorized,
        decisions.1 == AccessDecision::DeniedPassphraseRequired,
        final(share).total_downloads == 1u64,
        decisions.2 == AccessDecision::DeniedExhausted,
{
    let d0 = evaluate_access(share, anon_caller, *recipient_downloads, now);
    let d1 = evaluate_access(share, otp_no_pass, *recipient_downloads, now);
    let dl = record_download(share, otp_with_pass, recipient_downloads, now);
    assert(dl.is_ok());
    let d2 = evaluate_access(share, otp_with_pass, *recipient_downloads, now);
    (d0, d1, d2)
}

} // verus!

fn main() {}
