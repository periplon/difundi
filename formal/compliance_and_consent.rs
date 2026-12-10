//! Formal Verification of Distribuk Multi-Country Regulatory Compliance,
//! Consent Management, Retention Ceilings, and DSAR Right-to-Erasure Invariants
//!
//! Covers regulatory regimes: GDPR / ePrivacy / TDDDG (`EuEea`), UK GDPR (`Uk`),
//! CCPA / CPRA + Global Privacy Control (`UsCa`), LGPD (`Br`), APPI (`Jp`),
//! FADP (`Ch`), PIPEDA / Québec Law 25 (`Ca`), and strictest baseline (`GlobalStrict`).
//!
//! Verifies with Verus (`--no-cheating`: zero `assume`, zero `admit`, zero `external_body`):
//! 1. Jurisdiction Opt-In Prior Consent Soundness
//! 2. Global Privacy Control (`Sec-GPC: 1`) Universal Dominance
//! 3. Consent Withdrawal & Policy-Version Invalidation
//! 4. Regulatory Retention Upper-Bound Enforcement (overflow-safe `checked_add`)
//! 5. DSAR Right-to-Erasure Soundness & Tamper-Proof Audit Chain Preservation

use vstd::prelude::*;

verus! {

// ============================================================================
// Domain Types
// ============================================================================

/// Supported regulatory compliance jurisdictions in Distribuk.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ComplianceJurisdiction {
    /// EU / EEA: GDPR, ePrivacy Directive, TDDDG, DSA (strict opt-in).
    EuEea,
    /// United Kingdom: UK GDPR, PECR (strict opt-in).
    Uk,
    /// United States / California: CCPA / CPRA + mandatory Global Privacy Control (opt-out).
    UsCa,
    /// Brazil: LGPD (strict opt-in).
    Br,
    /// Japan: APPI (strict opt-in).
    Jp,
    /// Switzerland: FADP (strict opt-in).
    Ch,
    /// Canada: PIPEDA / Québec Law 25 (strict opt-in).
    Ca,
    /// Strictest global fallback profile (strict opt-in).
    GlobalStrict,
}

/// Persisted user consent record bound to a specific policy version.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct ConsentRecord {
    pub policy_version: u32,
    pub necessary: bool,
    pub preferences: bool,
    pub diagnostics: bool,
    pub gpc_signal: bool,
    pub withdrawn: bool,
}

/// Effective processing permissions computed for an incoming request.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct EffectiveConsent {
    pub necessary: bool,
    pub preferences: bool,
    pub diagnostics: bool,
    pub allow_data_sharing: bool,
    pub gpc_honored: bool,
    pub requires_consent_prompt: bool,
}

/// Errors produced when validating a share's expiration against regulatory retention ceilings.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum RetentionError {
    InvalidRetentionCeiling,
    ExpiryNotInFuture,
    ExceedsRetentionCeiling,
    TimestampOverflow,
}

/// User data & audit state modeled for DSAR Right-to-Erasure (GDPR Art. 17 / CCPA / LGPD).
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct UserErasureState {
    pub active_blobs: u64,
    pub active_shares: u64,
    pub active_sessions: u64,
    pub pii_profile_present: bool,
    pub audit_chain_len: u64,
}

/// Receipt emitted after an atomic DSAR erasure operation.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct ErasureReceipt {
    pub blobs_purged: u64,
    pub shares_revoked: u64,
    pub sessions_terminated: u64,
    pub erasure_audit_seq: u64,
}

/// Errors returned when DSAR erasure cannot append its mandatory audit record.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ErasureError {
    AuditSequenceOverflow,
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Returns `true` for every jurisdiction requiring prior opt-in consent
/// before enabling non-essential processing categories.
pub open spec fn spec_is_opt_in_jurisdiction(jurisdiction: ComplianceJurisdiction) -> bool {
    match jurisdiction {
        ComplianceJurisdiction::UsCa => false,
        ComplianceJurisdiction::EuEea
        | ComplianceJurisdiction::Uk
        | ComplianceJurisdiction::Br
        | ComplianceJurisdiction::Jp
        | ComplianceJurisdiction::Ch
        | ComplianceJurisdiction::Ca
        | ComplianceJurisdiction::GlobalStrict => true,
    }
}

/// Returns `true` iff Global Privacy Control (`Sec-GPC: 1`) is asserted either on
/// the current HTTP request or recorded on the user's persisted `ConsentRecord`.
pub open spec fn spec_gpc_active(request_gpc: bool, record: Option<ConsentRecord>) -> bool {
    request_gpc || match record {
        Some(rec) => rec.gpc_signal,
        None => false,
    }
}

/// Returns `true` iff the consent record is absent or belongs to a different
/// (stale/superseded) policy version.
pub open spec fn spec_consent_missing_or_stale(
    current_policy_version: u32,
    record: Option<ConsentRecord>,
) -> bool {
    match record {
        None => true,
        Some(rec) => rec.policy_version != current_policy_version,
    }
}

/// Master regulatory consent evaluation specification.
///
/// Precedence rules:
/// 1. **GPC Dominance**: If `request_gpc || rec.gpc_signal`, ALL non-essential processing
///    (`preferences`, `diagnostics`) and `allow_data_sharing` are strictly disabled and
///    `gpc_honored == true` across EVERY jurisdiction.
/// 2. **Stale Policy Version**: If `Some(rec)` has `rec.policy_version != current_policy_version`,
///    stale consent is invalidated immediately (`requires_consent_prompt == true`, all
///    non-essential processing disabled).
/// 3. **Explicit Withdrawal**: If `Some(rec)` has `rec.withdrawn == true`, all non-essential
///    processing is disabled.
/// 4. **Valid Current Consent**: When `!gpc_active`, `Some(rec)`, `!rec.withdrawn`, and
///    `rec.policy_version == current_policy_version`, honor explicit `rec.preferences` and
///    `rec.diagnostics` choices (`allow_data_sharing` remains `false` by privacy-by-design).
/// 5. **No Record Yet (`None`)**:
///    - Opt-in jurisdictions (`EuEea`, `Uk`, `Br`, `Jp`, `Ch`, `Ca`, `GlobalStrict`):
///      strictly deny `preferences` and `diagnostics` and prompt for prior opt-in consent.
///    - Opt-out jurisdiction (`UsCa` CCPA/CPRA, when `!request_gpc`): permit first-party
///      `preferences`, deny `diagnostics` & `allow_data_sharing`, and show notice/prompt.
pub open spec fn spec_effective_processing(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    record: Option<ConsentRecord>,
) -> EffectiveConsent {
    let gpc_active = spec_gpc_active(request_gpc, record);
    let missing_or_stale = spec_consent_missing_or_stale(current_policy_version, record);

    if gpc_active {
        EffectiveConsent {
            necessary: true,
            preferences: false,
            diagnostics: false,
            allow_data_sharing: false,
            gpc_honored: true,
            requires_consent_prompt: missing_or_stale,
        }
    } else {
        match record {
            None => {
                if spec_is_opt_in_jurisdiction(jurisdiction) {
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
}

/// Regulatory retention bound predicate: whenever `max_retention_secs == Some(limit)`
/// with `limit > 0`, `effective_expires_at` MUST be `Some(exp)` satisfying
/// `now < exp <= now + limit` in unbounded natural numbers.
pub open spec fn spec_retention_within_ceiling(
    now: u64,
    effective_expires_at: Option<u64>,
    max_retention_secs: Option<u64>,
) -> bool {
    match max_retention_secs {
        None => match effective_expires_at {
            None => true,
            Some(exp) => now < exp,
        },
        Some(limit) => {
            limit > 0 && match effective_expires_at {
                None => false,
                Some(exp) => now < exp && (exp as nat) <= (now as nat) + (limit as nat),
            }
        }
    }
}

/// Complete DSAR Right-to-Erasure post-state predicate: zero active blobs, zero active
/// shares, zero active sessions, and PII profile scrubbed.
pub open spec fn spec_user_fully_erased(state: UserErasureState) -> bool {
    state.active_blobs == 0
        && state.active_shares == 0
        && state.active_sessions == 0
        && !state.pii_profile_present
}

// ============================================================================
// Verified Executable Implementation (`exec fn`)
// ============================================================================

/// Executable classifier for opt-in vs opt-out compliance jurisdictions.
pub fn is_opt_in_jurisdiction(jurisdiction: ComplianceJurisdiction) -> (opt_in: bool)
    ensures
        opt_in == spec_is_opt_in_jurisdiction(jurisdiction),
{
    match jurisdiction {
        ComplianceJurisdiction::UsCa => false,
        ComplianceJurisdiction::EuEea
        | ComplianceJurisdiction::Uk
        | ComplianceJurisdiction::Br
        | ComplianceJurisdiction::Jp
        | ComplianceJurisdiction::Ch
        | ComplianceJurisdiction::Ca
        | ComplianceJurisdiction::GlobalStrict => true,
    }
}

/// Verified executable evaluator for effective regulatory consent permissions.
pub fn effective_processing(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    record: Option<ConsentRecord>,
) -> (eff: EffectiveConsent)
    ensures
        eff == spec_effective_processing(jurisdiction, current_policy_version, request_gpc, record),
        eff.necessary == true,
        // Direct executable GPC dominance guarantee:
        spec_gpc_active(request_gpc, record) ==> (
            !eff.preferences
                && !eff.diagnostics
                && !eff.allow_data_sharing
                && eff.gpc_honored
        ),
        // Direct executable Opt-In soundness guarantee:
        (spec_is_opt_in_jurisdiction(jurisdiction) && (eff.preferences || eff.diagnostics)) ==> (
            match record {
                Some(rec) => {
                    !rec.withdrawn
                        && rec.policy_version == current_policy_version
                        && !request_gpc
                        && !rec.gpc_signal
                        && (eff.preferences ==> rec.preferences)
                        && (eff.diagnostics ==> rec.diagnostics)
                }
                None => false,
            }
        ),
{
    let rec_gpc = match record {
        Some(rec) => rec.gpc_signal,
        None => false,
    };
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
            if is_opt_in_jurisdiction(jurisdiction) {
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

/// Executable consent withdrawal transition: marks `withdrawn = true` and disables
/// all non-essential categories so `effective_processing` disables them under EVERY
/// jurisdiction, policy version, and GPC state.
pub fn withdraw_consent(rec: &mut ConsentRecord)
    ensures
        final(rec).withdrawn == true,
        final(rec).preferences == false,
        final(rec).diagnostics == false,
        final(rec).necessary == true,
        final(rec).policy_version == old(rec).policy_version,
        final(rec).gpc_signal == old(rec).gpc_signal,
        forall|j: ComplianceJurisdiction, ver: u32, gpc: bool| {
            let eff = #[trigger] spec_effective_processing(j, ver, gpc, Some(*final(rec)));
            !eff.preferences && !eff.diagnostics && !eff.allow_data_sharing
        },
{
    rec.necessary = true;
    rec.preferences = false;
    rec.diagnostics = false;
    rec.withdrawn = true;
}

/// Verified overflow-safe regulatory retention ceiling validator.
///
/// - When `max_retention_secs == Some(0)`, returns `Err(InvalidRetentionCeiling)`.
/// - When `max_retention_secs == Some(limit)` (`limit > 0`):
///   * Computes `ceiling = now.checked_add(limit)` (rejects overflow with `TimestampOverflow`).
///   * If `requested_expires_at == None`, caps to `Ok(Some(ceiling))`.
///   * If `requested_expires_at == Some(exp)`:
///     - `exp <= now` => `Err(ExpiryNotInFuture)`
///     - `exp > ceiling` => `Err(ExceedsRetentionCeiling)`
///     - `now < exp <= ceiling` => `Ok(Some(exp))`
/// - When `max_retention_secs == None`:
///   * `None` => `Ok(None)`
///   * `Some(exp)` with `exp <= now` => `Err(ExpiryNotInFuture)`, else `Ok(Some(exp))`.
pub fn validate_retention(
    now: u64,
    requested_expires_at: Option<u64>,
    max_retention_secs: Option<u64>,
) -> (res: Result<Option<u64>, RetentionError>)
    ensures
        match res {
            Ok(effective_exp) => {
                spec_retention_within_ceiling(now, effective_exp, max_retention_secs)
                    && match (max_retention_secs, requested_expires_at) {
                        (Some(limit), None) => {
                            limit > 0
                                && (now as nat) + (limit as nat) <= (u64::MAX as nat)
                                && effective_exp == Some((now + limit) as u64)
                        }
                        (Some(limit), Some(req)) => {
                            limit > 0
                                && now < req
                                && (req as nat) <= (now as nat) + (limit as nat)
                                && effective_exp == Some(req)
                        }
                        (None, None) => effective_exp.is_none(),
                        (None, Some(req)) => now < req && effective_exp == Some(req),
                    }
            }
            Err(RetentionError::InvalidRetentionCeiling) => {
                max_retention_secs == Some(0u64)
            }
            Err(RetentionError::TimestampOverflow) => {
                match max_retention_secs {
                    Some(limit) => limit > 0 && (now as nat) + (limit as nat) > (u64::MAX as nat),
                    None => false,
                }
            }
            Err(RetentionError::ExpiryNotInFuture) => {
                match requested_expires_at {
                    Some(req) => req <= now,
                    None => false,
                }
            }
            Err(RetentionError::ExceedsRetentionCeiling) => {
                match (max_retention_secs, requested_expires_at) {
                    (Some(limit), Some(req)) => {
                        limit > 0
                            && (now as nat) + (limit as nat) <= (u64::MAX as nat)
                            && (req as nat) > (now as nat) + (limit as nat)
                    }
                    _ => false,
                }
            }
        },
{
    match max_retention_secs {
        Some(limit) => {
            if limit == 0 {
                return Err(RetentionError::InvalidRetentionCeiling);
            }
            let ceiling = match now.checked_add(limit) {
                Some(c) => c,
                None => return Err(RetentionError::TimestampOverflow),
            };
            match requested_expires_at {
                None => Ok(Some(ceiling)),
                Some(req) => {
                    if req <= now {
                        Err(RetentionError::ExpiryNotInFuture)
                    } else if req > ceiling {
                        Err(RetentionError::ExceedsRetentionCeiling)
                    } else {
                        Ok(Some(req))
                    }
                }
            }
        }
        None => match requested_expires_at {
            None => Ok(None),
            Some(req) => {
                if req <= now {
                    Err(RetentionError::ExpiryNotInFuture)
                } else {
                    Ok(Some(req))
                }
            }
        },
    }
}

/// Verified atomic DSAR Right-to-Erasure execution.
///
/// Atomically purges all active blobs, shares, sessions, and PII profile data while
/// strictly advancing `audit_chain_len` by 1 (`checked_add(1)`). If appending the
/// erasure audit record would overflow `u64`, rolls back with no partial mutation.
pub fn execute_erasure(state: &mut UserErasureState) -> (res: Result<ErasureReceipt, ErasureError>)
    ensures
        match res {
            Ok(receipt) => {
                spec_user_fully_erased(*final(state))
                    && (final(state).audit_chain_len as nat)
                        == (old(state).audit_chain_len as nat) + 1
                    && final(state).audit_chain_len > old(state).audit_chain_len
                    && receipt.blobs_purged == old(state).active_blobs
                    && receipt.shares_revoked == old(state).active_shares
                    && receipt.sessions_terminated == old(state).active_sessions
                    && receipt.erasure_audit_seq == final(state).audit_chain_len
            }
            Err(ErasureError::AuditSequenceOverflow) => {
                old(state).audit_chain_len == u64::MAX
                    && *final(state) == *old(state)
            }
        },
{
    let next_audit_len = match state.audit_chain_len.checked_add(1) {
        Some(next) => next,
        None => return Err(ErasureError::AuditSequenceOverflow),
    };

    let receipt = ErasureReceipt {
        blobs_purged: state.active_blobs,
        shares_revoked: state.active_shares,
        sessions_terminated: state.active_sessions,
        erasure_audit_seq: next_audit_len,
    };

    state.active_blobs = 0;
    state.active_shares = 0;
    state.active_sessions = 0;
    state.pii_profile_present = false;
    state.audit_chain_len = next_audit_len;

    Ok(receipt)
}

// ============================================================================
// Formal Theorems (`proof fn`)
// ============================================================================

/// Theorem 1 — Jurisdiction Opt-In Prior Consent Soundness:
/// For EVERY opt-in jurisdiction (`EuEea`, `Uk`, `Br`, `Jp`, `Ch`, `Ca`, `GlobalStrict`),
/// non-essential processing (`preferences || diagnostics`) can ONLY be enabled when:
/// - `record` is `Some(rec)`,
/// - `!rec.withdrawn`,
/// - `rec.policy_version == current_policy_version`,
/// - `!request_gpc && !rec.gpc_signal`,
/// - and the respective explicit opt-in flag (`rec.preferences` / `rec.diagnostics`) is `true`.
pub proof fn theorem_opt_in_prior_consent_soundness(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    record: Option<ConsentRecord>,
)
    requires
        spec_is_opt_in_jurisdiction(jurisdiction),
    ensures
        ({
            let eff = spec_effective_processing(
                jurisdiction,
                current_policy_version,
                request_gpc,
                record,
            );
            (eff.preferences || eff.diagnostics) ==> match record {
                Some(rec) => {
                    !rec.withdrawn
                        && rec.policy_version == current_policy_version
                        && !request_gpc
                        && !rec.gpc_signal
                        && (eff.preferences ==> rec.preferences)
                        && (eff.diagnostics ==> rec.diagnostics)
                }
                None => false,
            }
        }),
{
}

/// Theorem 2 — Global Privacy Control (`Sec-GPC: 1`) Universal Dominance:
/// Whenever `request_gpc == true` OR the stored record carries `gpc_signal == true`,
/// ALL non-essential categories (`preferences`, `diagnostics`) and `allow_data_sharing`
/// are forced to `false` and `gpc_honored == true` across EVERY jurisdiction
/// (including `UsCa` CCPA/CPRA and `EuEea`), overriding any prior opt-in.
pub proof fn theorem_gpc_dominance(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    record: Option<ConsentRecord>,
)
    requires
        request_gpc || match record {
            Some(rec) => rec.gpc_signal,
            None => false,
        },
    ensures
        ({
            let eff = spec_effective_processing(
                jurisdiction,
                current_policy_version,
                request_gpc,
                record,
            );
            !eff.preferences
                && !eff.diagnostics
                && !eff.allow_data_sharing
                && eff.gpc_honored
        }),
{
}

/// Theorem 3a — Consent Withdrawal Soundness:
/// Any withdrawn `ConsentRecord` (`rec.withdrawn == true`) unconditionally disables
/// all non-essential categories (`preferences == false && diagnostics == false &&
/// allow_data_sharing == false`) across all jurisdictions, policy versions, and GPC states —
/// even if the stored record previously had opt-in flags set to `true`.
pub proof fn theorem_withdrawal_disables_all_non_essential(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    rec: ConsentRecord,
)
    requires
        rec.withdrawn,
    ensures
        ({
            let eff = spec_effective_processing(
                jurisdiction,
                current_policy_version,
                request_gpc,
                Some(rec),
            );
            !eff.preferences && !eff.diagnostics && !eff.allow_data_sharing
        }),
{
}

/// Theorem 3b — Policy-Version Invalidation Soundness:
/// Whenever the active policy version advances strictly past a stored record's
/// version (`current_policy_version > rec.policy_version`), the stale consent is
/// immediately invalidated across ALL jurisdictions: fresh consent is required
/// (`requires_consent_prompt == true`) and all non-essential categories are disabled
/// (`!preferences && !diagnostics && !allow_data_sharing`).
pub proof fn theorem_policy_version_invalidation(
    jurisdiction: ComplianceJurisdiction,
    current_policy_version: u32,
    request_gpc: bool,
    rec: ConsentRecord,
)
    requires
        current_policy_version > rec.policy_version,
    ensures
        ({
            let eff = spec_effective_processing(
                jurisdiction,
                current_policy_version,
                request_gpc,
                Some(rec),
            );
            eff.requires_consent_prompt
                && !eff.preferences
                && !eff.diagnostics
                && !eff.allow_data_sharing
        }),
{
}

/// Theorem 4 — Regulatory Retention Upper-Bound & Ceiling Enforcement:
/// For any positive retention ceiling `limit > 0` where `now + limit <= u64::MAX`:
/// 1. Any accepted share expiration `Some(exp)` satisfies `now < exp <= now + limit`.
/// 2. An open-ended share (`requested == None`) is capped at `now + limit`.
/// 3. Any request exceeding `now + limit` violates `spec_retention_within_ceiling`
///    and is guaranteed rejected with `ExceedsRetentionCeiling`.
pub proof fn theorem_retention_upper_bound(
    now: u64,
    limit: u64,
    requested: u64,
)
    requires
        limit > 0,
        (now as nat) + (limit as nat) <= (u64::MAX as nat),
    ensures
        spec_retention_within_ceiling(now, Some((now + limit) as u64), Some(limit)),
        !spec_retention_within_ceiling(now, None, Some(limit)),
        (requested as nat) > (now as nat) + (limit as nat)
            ==> !spec_retention_within_ceiling(now, Some(requested), Some(limit)),
{
}

/// Theorem 5 — DSAR Right-to-Erasure Soundness & Audit Chain Preservation:
/// Any valid erasure transition from `before` to `after` wipes all user PII and
/// active data (`active_blobs == 0`, `active_shares == 0`, `active_sessions == 0`,
/// `!pii_profile_present`) while strictly increasing `audit_chain_len` by 1
/// (never truncating, zeroing, or overflowing the tamper-proof audit log).
pub proof fn theorem_erasure_soundness_and_audit_preservation(
    before: UserErasureState,
    after: UserErasureState,
)
    requires
        before.audit_chain_len < u64::MAX,
        spec_user_fully_erased(after),
        (after.audit_chain_len as nat) == (before.audit_chain_len as nat) + 1,
    ensures
        after.active_blobs == 0,
        after.active_shares == 0,
        after.active_sessions == 0,
        !after.pii_profile_present,
        after.audit_chain_len > before.audit_chain_len,
        after.audit_chain_len >= 1,
{
}

// ============================================================================
// Verified Executable End-to-End Scenarios
// ============================================================================

/// Verified executable proof of consent withdrawal followed by policy bump:
/// proves that withdrawing an opted-in EU record disables all non-essential
/// processing immediately, and incrementing `policy_version` forces re-consent.
pub fn verified_withdrawal_and_policy_bump_flow(
    rec: &mut ConsentRecord,
    jurisdiction: ComplianceJurisdiction,
) -> (res: (EffectiveConsent, EffectiveConsent))
    requires
        old(rec).policy_version < u32::MAX,
    ensures
        !res.0.preferences && !res.0.diagnostics && !res.0.allow_data_sharing,
        res.1.requires_consent_prompt
            && !res.1.preferences
            && !res.1.diagnostics
            && !res.1.allow_data_sharing,
{
    let ver = rec.policy_version;
    withdraw_consent(rec);
    let after_withdraw = effective_processing(jurisdiction, ver, false, Some(*rec));
    let after_policy_bump = effective_processing(jurisdiction, ver + 1, false, Some(*rec));
    (after_withdraw, after_policy_bump)
}

/// Verified executable proof of retention capping and rejection:
/// proves that `None` caps to `now + limit`, and `now + limit + 1` is rejected
/// with `RetentionError::ExceedsRetentionCeiling`.
pub fn verified_retention_cap_and_reject(
    now: u64,
    limit: u64,
) -> (res: (Result<Option<u64>, RetentionError>, Result<Option<u64>, RetentionError>))
    requires
        limit > 0,
        (now as nat) + (limit as nat) < (u64::MAX as nat),
    ensures
        res.0 == Ok(Some((now + limit) as u64)),
        res.1 == Err(RetentionError::ExceedsRetentionCeiling),
{
    let capped = validate_retention(now, None, Some(limit));
    let over_limit = validate_retention(now, Some(now + limit + 1), Some(limit));
    (capped, over_limit)
}

/// Verified executable proof of DSAR Right-to-Erasure preserving and advancing
/// the tamper-proof audit log across an erasure transition.
pub fn verified_dsar_erasure_flow(
    state: &mut UserErasureState,
) -> (receipt: ErasureReceipt)
    requires
        old(state).audit_chain_len < u64::MAX,
    ensures
        spec_user_fully_erased(*final(state)),
        (final(state).audit_chain_len as nat) == (old(state).audit_chain_len as nat) + 1,
        receipt.erasure_audit_seq == final(state).audit_chain_len,
{
    match execute_erasure(state) {
        Ok(r) => r,
        Err(_) => {
            assert(false);
            ErasureReceipt {
                blobs_purged: 0,
                shares_revoked: 0,
                sessions_terminated: 0,
                erasure_audit_seq: 0,
            }
        }
    }
}

} // verus!

fn main() {}
