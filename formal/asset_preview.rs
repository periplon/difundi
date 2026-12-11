//! Formal Verification of Distribuk's In-Browser Asset Preview Policy & Access Invariants
//! using Verus (https://github.com/verus-lang/verus).
//!
//! Mirrors `crates/distribuk-domain/src/preview.rs` and `crates/distribuk-domain/src/policy.rs`
//! 1-to-1 and is machine-checked under `verus --no-cheating` with ZERO `assume`, ZERO `admit`,
//! and ZERO `external_body` axioms.
//!
//! Proven security & safety invariants:
//!   1. `theorem_active_content_never_browser_rendered`: XHTML, SVG, MHTML, JavaScript,
//!      plugins, and CSS/XSLT are unconditionally blocked (`ActiveContentBlocked` / `None`).
//!   2. `theorem_unknown_mime_fail_closed` (+ `theorem_pdf_disabled_fail_closed` &
//!      `theorem_html_disabled_fail_closed`): Unknown, empty, opaque binary, disabled-PDF, and
//!      disabled-HTML classes always fail closed to `PreviewKind::None`.
//!   3. `theorem_size_limit_enforced`: Zero-byte assets (`EmptyAsset`) and oversized assets
//!      (`TooLarge`) are strictly rejected; every allowed preview obeys `0 < size <= max_bytes`.
//!   4. `theorem_owner_authorization_required`: Owner preview requires authentication + exact
//!      owner match (with uniform anti-oracle `OwnerUnauthorized` denial for non-owners).
//!   5. `theorem_recipient_preview_never_bypasses_share_gates` (+ Burn-After-Read exhaustion,
//!      cached-Blob single-slot save preservation, and anti-oracle denial priority).
//!   6. `theorem_policy_determinism_and_monotonicity`: Deterministic, monotonic in positive
//!      size, and monotonic under limit widening (while still blocking active/unknown MIME).
//!   7. `theorem_sandboxed_html_isolation_mandatory` &
//!      `theorem_no_preview_permits_scripts_or_same_origin_html`: Sandboxed HTML is permitted ONLY
//!      under `HtmlSandboxProfile::strict()` (opaque origin, zero scripts, zero same-origin, zero
//!      forms/popups/top-nav, zero external network, View Source toggle available), and NO allowed
//!      `PreviewKind` ever permits script execution or same-origin HTML rendering.
//!   8. Verified 1:1 `exec`-to-`spec` correspondence (`verified_exec_matches_spec`) and
//!      end-to-end Burn-After-Read, slot-preservation, owner-isolation, and sandboxed-HTML flows.

use vstd::prelude::*;

verus! {

// =========================================================================
// Section 1: Domain Types (1:1 Mirror of `distribuk-domain/src/preview.rs`)
// =========================================================================

pub const PREVIEW_MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;
pub const PREVIEW_MAX_HTML_BYTES: u64 = 2 * 1024 * 1024;
pub const PREVIEW_MAX_IMAGE_BYTES: u64 = 20 * 1024 * 1024;
pub const PREVIEW_MAX_AUDIO_BYTES: u64 = 25 * 1024 * 1024;
pub const PREVIEW_MAX_VIDEO_BYTES: u64 = 50 * 1024 * 1024;
pub const PREVIEW_MAX_PDF_BYTES: u64 = 25 * 1024 * 1024;

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum MimeClass {
    // --- Safe previewable classes ---
    SafeRasterImage,
    SafePlainText,
    SafeStructuredText,
    SafePdf,
    SafeAudio,
    SafeVideo,
    /// Sandboxed HTML (`text/html`, `text/htm`, `application/html`), allowed ONLY under
    /// `HtmlSandboxProfile::strict()` (`<iframe sandbox="" srcdoc="...">` + zero-network CSP).
    SandboxedHtml,

    // --- Active / executable web content (ALWAYS blocked -> PreviewKind::None) ---
    ActiveMhtml,
    ActiveXhtml,
    ActiveSvg,
    ActiveJavaScript,
    ActivePlugin,
    ActiveStyleOrTransform,

    // --- Unknown, empty, malformed, or opaque binary (ALWAYS fail-closed -> PreviewKind::None) ---
    EmptyOrMissing,
    OctetStream,
    ArchiveOrBinary,
    Unknown,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum PreviewKind {
    None,
    Image,
    Text,
    Pdf,
    Audio,
    Video,
    SandboxedHtml,
}

/// Mandatory browser sandbox isolation profile required for `PreviewKind::SandboxedHtml`.
/// Mirrors `HtmlSandboxProfile` in `crates/distribuk-domain/src/preview.rs` 1:1.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct HtmlSandboxProfile {
    pub opaque_origin: bool,
    pub allow_scripts: bool,
    pub allow_same_origin: bool,
    pub allow_forms: bool,
    pub allow_popups: bool,
    pub allow_top_navigation: bool,
    pub block_external_network: bool,
    pub allow_source_view_toggle: bool,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum PreviewDenialReason {
    // Content / asset eligibility gates
    ActiveContentBlocked,
    UnsupportedMime,
    EmptyAsset,
    TooLarge,
    AssetDeleted,
    // Owner gate
    OwnerUnauthorized,
    // Recipient share gates (1:1 with `formal/expiration_and_access.rs`)
    AssetNotInShare,
    ShareRevoked,
    ShareScheduled,
    ShareExpiredByTime,
    ShareExhausted,
    ShareExpiredByInactivity,
    RecipientUnauthorized,
    PassphraseRequired,
    RecipientLimitReached,
    CounterOverflow,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct PreviewLimits {
    pub max_image_bytes: u64,
    pub max_text_bytes: u64,
    pub max_pdf_bytes: u64,
    pub max_audio_bytes: u64,
    pub max_video_bytes: u64,
    pub max_html_bytes: u64,
    pub allow_pdf: bool,
    pub allow_sandboxed_html: bool,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum PreviewDecision {
    Allowed { kind: PreviewKind, max_bytes: u64 },
    Denied { reason: PreviewDenialReason },
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct AssetMeta {
    pub asset_id: u64,
    pub owner_id: u64,
    pub mime_class: MimeClass,
    pub size_bytes: u64,
    pub is_deleted: bool,
}

#[derive(PartialEq, Eq, Clone)]
pub enum AccessPolicy {
    PublicLink,
    AuthenticatedAny,
    SpecificEmails { allowed_emails: Vec<u64> },
    AllowedDomains { allowed_domains: Vec<u64> },
    EmailOtp { allowed_emails: Vec<u64>, allowed_domains: Vec<u64> },
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct OtpGrantContext {
    pub share_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub expires_at: u64,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub enum ShareLifecycleState {
    Active,
    Scheduled,
    ExpiredByTime,
    Exhausted,
    ExpiredByInactivity,
    Revoked,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct CallerContext {
    pub is_authenticated: bool,
    pub user_id: u64,
    pub email_id: u64,
    pub domain_id: u64,
    pub passphrase_verified: bool,
    pub otp_grant: Option<OtpGrantContext>,
}

#[derive(PartialEq, Eq, Clone)]
pub struct ShareState {
    pub share_id: u64,
    pub created_at: u64,
    pub available_from: Option<u64>,
    pub expires_at: Option<u64>,
    pub max_downloads: Option<u64>,
    pub max_downloads_per_recipient: Option<u64>,
    pub inactivity_timeout_secs: Option<u64>,
    pub total_downloads: u64,
    pub last_download_at: Option<u64>,
    pub is_revoked: bool,
    pub requires_passphrase: bool,
    pub access_policy: AccessPolicy,
    pub target_asset_ids: Vec<u64>,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct PreviewFetchReceipt {
    pub kind: PreviewKind,
    pub max_bytes: u64,
    pub sandbox_profile: Option<HtmlSandboxProfile>,
    pub new_total_downloads: u64,
    pub new_recipient_downloads: u64,
    pub blob_cached_for_save: bool,
}

#[derive(PartialEq, Eq, Copy, Clone)]
pub struct RecipientPreviewSession {
    pub share_id: u64,
    pub asset_id: u64,
    pub preview_kind: PreviewKind,
    pub sandbox_profile: Option<HtmlSandboxProfile>,
    pub fetched_from_server: bool,
    pub local_save_count: u64,
}

// =========================================================================
// Section 2: Formal Specifications (`pub open spec fn`)
// =========================================================================

pub open spec fn spec_strict_html_sandbox() -> HtmlSandboxProfile {
    HtmlSandboxProfile {
        opaque_origin: true,
        allow_scripts: false,
        allow_same_origin: false,
        allow_forms: false,
        allow_popups: false,
        allow_top_navigation: false,
        block_external_network: true,
        allow_source_view_toggle: true,
    }
}

pub open spec fn spec_sandbox_profile_is_strict(profile: HtmlSandboxProfile) -> bool {
    profile.opaque_origin
        && !profile.allow_scripts
        && !profile.allow_same_origin
        && !profile.allow_forms
        && !profile.allow_popups
        && !profile.allow_top_navigation
        && profile.block_external_network
        && profile.allow_source_view_toggle
}

pub open spec fn spec_required_sandbox_profile(kind: PreviewKind) -> Option<HtmlSandboxProfile> {
    match kind {
        PreviewKind::SandboxedHtml => Some(spec_strict_html_sandbox()),
        PreviewKind::None
        | PreviewKind::Image
        | PreviewKind::Text
        | PreviewKind::Pdf
        | PreviewKind::Audio
        | PreviewKind::Video => None,
    }
}

pub open spec fn spec_preview_permits_scripts(kind: PreviewKind) -> bool {
    match kind {
        PreviewKind::SandboxedHtml => match spec_required_sandbox_profile(kind) {
            Some(profile) => profile.allow_scripts,
            None => true,
        },
        PreviewKind::None
        | PreviewKind::Image
        | PreviewKind::Text
        | PreviewKind::Pdf
        | PreviewKind::Audio
        | PreviewKind::Video => false,
    }
}

pub open spec fn spec_preview_permits_same_origin_html(kind: PreviewKind) -> bool {
    match kind {
        PreviewKind::SandboxedHtml => match spec_required_sandbox_profile(kind) {
            Some(profile) => profile.allow_same_origin || !profile.opaque_origin,
            None => true,
        },
        PreviewKind::None
        | PreviewKind::Image
        | PreviewKind::Text
        | PreviewKind::Pdf
        | PreviewKind::Audio
        | PreviewKind::Video => false,
    }
}

pub open spec fn spec_is_active_content(mime: MimeClass) -> bool {
    match mime {
        MimeClass::ActiveMhtml
        | MimeClass::ActiveXhtml
        | MimeClass::ActiveSvg
        | MimeClass::ActiveJavaScript
        | MimeClass::ActivePlugin
        | MimeClass::ActiveStyleOrTransform => true,
        _ => false,
    }
}

pub open spec fn spec_is_unknown_or_binary(mime: MimeClass) -> bool {
    match mime {
        MimeClass::EmptyOrMissing
        | MimeClass::OctetStream
        | MimeClass::ArchiveOrBinary
        | MimeClass::Unknown => true,
        _ => false,
    }
}

pub open spec fn spec_classify_mime(mime: MimeClass, limits: PreviewLimits) -> PreviewKind {
    match mime {
        MimeClass::SafeRasterImage => PreviewKind::Image,
        MimeClass::SafePlainText | MimeClass::SafeStructuredText => PreviewKind::Text,
        MimeClass::SafePdf => if limits.allow_pdf { PreviewKind::Pdf } else { PreviewKind::None },
        MimeClass::SafeAudio => PreviewKind::Audio,
        MimeClass::SafeVideo => PreviewKind::Video,
        MimeClass::SandboxedHtml => {
            if limits.allow_sandboxed_html {
                PreviewKind::SandboxedHtml
            } else {
                PreviewKind::None
            }
        }
        _ => PreviewKind::None,
    }
}

pub open spec fn spec_max_bytes_for_kind(kind: PreviewKind, limits: PreviewLimits) -> u64 {
    match kind {
        PreviewKind::None => 0,
        PreviewKind::Image => limits.max_image_bytes,
        PreviewKind::Text => limits.max_text_bytes,
        PreviewKind::Pdf => if limits.allow_pdf { limits.max_pdf_bytes } else { 0 },
        PreviewKind::Audio => limits.max_audio_bytes,
        PreviewKind::Video => limits.max_video_bytes,
        PreviewKind::SandboxedHtml => {
            if limits.allow_sandboxed_html {
                limits.max_html_bytes
            } else {
                0
            }
        }
    }
}

pub open spec fn spec_decision_kind(decision: PreviewDecision) -> PreviewKind {
    match decision {
        PreviewDecision::Allowed { kind, .. } => kind,
        PreviewDecision::Denied { .. } => PreviewKind::None,
    }
}

pub open spec fn spec_evaluate_asset_preview(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
) -> PreviewDecision {
    if spec_is_active_content(mime) {
        PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked }
    } else {
        let kind = spec_classify_mime(mime, limits);
        if kind == PreviewKind::None {
            PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime }
        } else {
            let max_bytes = spec_max_bytes_for_kind(kind, limits);
            if size_bytes == 0 {
                PreviewDecision::Denied { reason: PreviewDenialReason::EmptyAsset }
            } else if size_bytes > max_bytes {
                PreviewDecision::Denied { reason: PreviewDenialReason::TooLarge }
            } else {
                PreviewDecision::Allowed { kind, max_bytes }
            }
        }
    }
}

pub open spec fn spec_is_asset_previewable(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
) -> bool {
    let kind = spec_classify_mime(mime, limits);
    !spec_is_active_content(mime)
        && kind != PreviewKind::None
        && 0 < size_bytes
        && size_bytes <= spec_max_bytes_for_kind(kind, limits)
}

pub open spec fn spec_is_asset_owner(asset: AssetMeta, caller: CallerContext) -> bool {
    caller.is_authenticated && caller.user_id == asset.owner_id
}

pub open spec fn spec_evaluate_owner_preview(
    asset: AssetMeta,
    caller: CallerContext,
    limits: PreviewLimits,
) -> PreviewDecision {
    if !spec_is_asset_owner(asset, caller) {
        PreviewDecision::Denied { reason: PreviewDenialReason::OwnerUnauthorized }
    } else if asset.is_deleted {
        PreviewDecision::Denied { reason: PreviewDenialReason::AssetDeleted }
    } else {
        spec_evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits)
    }
}

pub open spec fn spec_can_owner_preview(
    asset: AssetMeta,
    caller: CallerContext,
    limits: PreviewLimits,
) -> bool {
    spec_is_asset_owner(asset, caller)
        && !asset.is_deleted
        && spec_is_asset_previewable(asset.mime_class, asset.size_bytes, limits)
}

// --- Share lifecycle & access specs (1:1 with `formal/expiration_and_access.rs`) ---

pub open spec fn spec_inactivity_anchor(share: &ShareState) -> u64 {
    match share.last_download_at {
        Some(ts) => ts,
        None => match share.available_from {
            Some(af) => if af > share.created_at { af } else { share.created_at },
            None => share.created_at,
        },
    }
}

pub open spec fn spec_is_available(share: &ShareState, now: u64) -> bool {
    match share.available_from {
        Some(start) => now >= start,
        None => true,
    }
}

pub open spec fn spec_not_time_expired(share: &ShareState, now: u64) -> bool {
    match share.expires_at {
        Some(end) => now < end,
        None => true,
    }
}

pub open spec fn spec_within_download_limit(share: &ShareState) -> bool {
    match share.max_downloads {
        Some(limit) => share.total_downloads < limit,
        None => true,
    }
}

pub open spec fn spec_within_recipient_limit(
    recipient_downloads: u64,
    max_per_recipient: Option<u64>,
) -> bool {
    match max_per_recipient {
        Some(limit) => recipient_downloads < limit,
        None => true,
    }
}

pub open spec fn spec_is_idle_expired(share: &ShareState, now: u64) -> bool {
    match share.inactivity_timeout_secs {
        Some(timeout) => {
            let anchor = spec_inactivity_anchor(share);
            now >= anchor + timeout
        }
        None => false,
    }
}

pub open spec fn spec_lifecycle_state(share: &ShareState, now: u64) -> ShareLifecycleState {
    if share.is_revoked {
        ShareLifecycleState::Revoked
    } else if !spec_is_available(share, now) {
        ShareLifecycleState::Scheduled
    } else if !spec_not_time_expired(share, now) {
        ShareLifecycleState::ExpiredByTime
    } else if !spec_within_download_limit(share) {
        ShareLifecycleState::Exhausted
    } else if spec_is_idle_expired(share, now) {
        ShareLifecycleState::ExpiredByInactivity
    } else {
        ShareLifecycleState::Active
    }
}

pub open spec fn spec_email_otp_permitted(
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
    email_id: u64,
    domain_id: u64,
) -> bool {
    if allowed_emails.len() == 0 && allowed_domains.len() == 0 {
        true
    } else {
        allowed_emails.contains(email_id) || allowed_domains.contains(domain_id)
    }
}

pub open spec fn spec_otp_grant_authorizes_share(
    share_id: u64,
    allowed_emails: Seq<u64>,
    allowed_domains: Seq<u64>,
    otp_grant: Option<OtpGrantContext>,
    now: u64,
) -> bool {
    match otp_grant {
        Some(grant) =>
            grant.share_id == share_id
                && now < grant.expires_at
                && spec_email_otp_permitted(
                    allowed_emails,
                    allowed_domains,
                    grant.email_id,
                    grant.domain_id,
                ),
        None => false,
    }
}

pub open spec fn spec_recipient_authorized(
    share: &ShareState,
    caller: CallerContext,
    now: u64,
) -> bool {
    match &share.access_policy {
        AccessPolicy::PublicLink => true,
        AccessPolicy::AuthenticatedAny => caller.is_authenticated,
        AccessPolicy::SpecificEmails { allowed_emails } =>
            caller.is_authenticated && allowed_emails@.contains(caller.email_id),
        AccessPolicy::AllowedDomains { allowed_domains } =>
            caller.is_authenticated && allowed_domains@.contains(caller.domain_id),
        AccessPolicy::EmailOtp { allowed_emails, allowed_domains } =>
            spec_otp_grant_authorizes_share(
                share.share_id,
                allowed_emails@,
                allowed_domains@,
                caller.otp_grant,
                now,
            ),
    }
}

pub open spec fn spec_passphrase_satisfied(share: &ShareState, caller: CallerContext) -> bool {
    !share.requires_passphrase || caller.passphrase_verified
}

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

pub open spec fn spec_remaining_downloads(share: &ShareState) -> Option<nat> {
    match share.max_downloads {
        Some(limit) => if share.total_downloads >= limit {
            Some(0nat)
        } else {
            Some((limit - share.total_downloads) as nat)
        },
        None => None,
    }
}

pub open spec fn spec_share_wf(share: &ShareState) -> bool {
    match share.max_downloads {
        Some(limit) => share.total_downloads <= limit,
        None => true,
    }
}

pub open spec fn spec_recipient_wf(share: &ShareState, recipient_downloads: u64) -> bool {
    recipient_downloads <= share.total_downloads
        && match share.max_downloads_per_recipient {
            Some(limit) => recipient_downloads <= limit,
            None => true,
        }
}

pub open spec fn spec_asset_in_share(share: &ShareState, asset: AssetMeta) -> bool {
    share.target_asset_ids@.contains(asset.asset_id)
}

pub open spec fn spec_evaluate_recipient_preview(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
) -> PreviewDecision {
    match spec_lifecycle_state(share, now) {
        ShareLifecycleState::Revoked =>
            PreviewDecision::Denied { reason: PreviewDenialReason::ShareRevoked },
        ShareLifecycleState::Scheduled =>
            PreviewDecision::Denied { reason: PreviewDenialReason::ShareScheduled },
        ShareLifecycleState::ExpiredByTime =>
            PreviewDecision::Denied { reason: PreviewDenialReason::ShareExpiredByTime },
        ShareLifecycleState::Exhausted =>
            PreviewDecision::Denied { reason: PreviewDenialReason::ShareExhausted },
        ShareLifecycleState::ExpiredByInactivity =>
            PreviewDecision::Denied { reason: PreviewDenialReason::ShareExpiredByInactivity },
        ShareLifecycleState::Active => {
            if !spec_recipient_authorized(share, caller, now) {
                PreviewDecision::Denied { reason: PreviewDenialReason::RecipientUnauthorized }
            } else if !spec_passphrase_satisfied(share, caller) {
                PreviewDecision::Denied { reason: PreviewDenialReason::PassphraseRequired }
            } else if !spec_within_recipient_limit(
                recipient_downloads,
                share.max_downloads_per_recipient,
            ) {
                PreviewDecision::Denied { reason: PreviewDenialReason::RecipientLimitReached }
            } else if !spec_asset_in_share(share, asset) {
                PreviewDecision::Denied { reason: PreviewDenialReason::AssetNotInShare }
            } else if asset.is_deleted {
                PreviewDecision::Denied { reason: PreviewDenialReason::AssetDeleted }
            } else {
                spec_evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits)
            }
        }
    }
}

pub open spec fn spec_can_recipient_preview(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
) -> bool {
    spec_can_download(share, caller, recipient_downloads, now)
        && spec_asset_in_share(share, asset)
        && !asset.is_deleted
        && spec_is_asset_previewable(asset.mime_class, asset.size_bytes, limits)
}

pub open spec fn spec_limits_le(lo: PreviewLimits, hi: PreviewLimits) -> bool {
    lo.max_image_bytes <= hi.max_image_bytes
        && lo.max_text_bytes <= hi.max_text_bytes
        && lo.max_pdf_bytes <= hi.max_pdf_bytes
        && lo.max_audio_bytes <= hi.max_audio_bytes
        && lo.max_video_bytes <= hi.max_video_bytes
        && lo.max_html_bytes <= hi.max_html_bytes
        && (lo.allow_pdf ==> hi.allow_pdf)
        && (lo.allow_sandboxed_html ==> hi.allow_sandboxed_html)
}

// =========================================================================
// Section 3: Verified Executable Implementation (1:1 with Production Code)
// =========================================================================

pub fn strict_html_sandbox() -> (profile: HtmlSandboxProfile)
    ensures
        profile == spec_strict_html_sandbox(),
        spec_sandbox_profile_is_strict(profile),
{
    HtmlSandboxProfile {
        opaque_origin: true,
        allow_scripts: false,
        allow_same_origin: false,
        allow_forms: false,
        allow_popups: false,
        allow_top_navigation: false,
        block_external_network: true,
        allow_source_view_toggle: true,
    }
}

pub fn required_sandbox_profile(kind: PreviewKind) -> (profile: Option<HtmlSandboxProfile>)
    ensures
        profile == spec_required_sandbox_profile(kind),
        (kind == PreviewKind::SandboxedHtml) ==> (match profile {
            Some(p) => spec_sandbox_profile_is_strict(p),
            None => false,
        }),
{
    match kind {
        PreviewKind::SandboxedHtml => Some(strict_html_sandbox()),
        PreviewKind::None
        | PreviewKind::Image
        | PreviewKind::Text
        | PreviewKind::Pdf
        | PreviewKind::Audio
        | PreviewKind::Video => None,
    }
}

pub fn is_active_content(mime: MimeClass) -> (active: bool)
    ensures
        active == spec_is_active_content(mime),
{
    match mime {
        MimeClass::ActiveMhtml
        | MimeClass::ActiveXhtml
        | MimeClass::ActiveSvg
        | MimeClass::ActiveJavaScript
        | MimeClass::ActivePlugin
        | MimeClass::ActiveStyleOrTransform => true,
        _ => false,
    }
}

pub fn classify_mime(mime: MimeClass, limits: PreviewLimits) -> (kind: PreviewKind)
    ensures
        kind == spec_classify_mime(mime, limits),
        spec_is_active_content(mime) ==> kind == PreviewKind::None,
        spec_is_unknown_or_binary(mime) ==> kind == PreviewKind::None,
{
    match mime {
        MimeClass::SafeRasterImage => PreviewKind::Image,
        MimeClass::SafePlainText | MimeClass::SafeStructuredText => PreviewKind::Text,
        MimeClass::SafePdf => {
            if limits.allow_pdf {
                PreviewKind::Pdf
            } else {
                PreviewKind::None
            }
        }
        MimeClass::SafeAudio => PreviewKind::Audio,
        MimeClass::SafeVideo => PreviewKind::Video,
        MimeClass::SandboxedHtml => {
            if limits.allow_sandboxed_html {
                PreviewKind::SandboxedHtml
            } else {
                PreviewKind::None
            }
        }
        _ => PreviewKind::None,
    }
}

pub fn max_bytes_for_kind(kind: PreviewKind, limits: PreviewLimits) -> (max_bytes: u64)
    ensures
        max_bytes == spec_max_bytes_for_kind(kind, limits),
{
    match kind {
        PreviewKind::None => 0,
        PreviewKind::Image => limits.max_image_bytes,
        PreviewKind::Text => limits.max_text_bytes,
        PreviewKind::Pdf => {
            if limits.allow_pdf {
                limits.max_pdf_bytes
            } else {
                0
            }
        }
        PreviewKind::Audio => limits.max_audio_bytes,
        PreviewKind::Video => limits.max_video_bytes,
        PreviewKind::SandboxedHtml => {
            if limits.allow_sandboxed_html {
                limits.max_html_bytes
            } else {
                0
            }
        }
    }
}

pub fn evaluate_asset_preview(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
) -> (decision: PreviewDecision)
    ensures
        decision == spec_evaluate_asset_preview(mime, size_bytes, limits),
        (match decision {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_is_asset_previewable(mime, size_bytes, limits),
{
    if is_active_content(mime) {
        return PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked };
    }
    let kind = classify_mime(mime, limits);
    match kind {
        PreviewKind::None => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime };
        }
        _ => {}
    }
    let max_bytes = max_bytes_for_kind(kind, limits);
    if size_bytes == 0 {
        return PreviewDecision::Denied { reason: PreviewDenialReason::EmptyAsset };
    }
    if size_bytes > max_bytes {
        return PreviewDecision::Denied { reason: PreviewDenialReason::TooLarge };
    }
    PreviewDecision::Allowed { kind, max_bytes }
}

pub fn evaluate_owner_preview(
    asset: AssetMeta,
    caller: CallerContext,
    limits: PreviewLimits,
) -> (decision: PreviewDecision)
    ensures
        decision == spec_evaluate_owner_preview(asset, caller, limits),
        (match decision {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_can_owner_preview(asset, caller, limits),
{
    if !caller.is_authenticated || caller.user_id != asset.owner_id {
        return PreviewDecision::Denied { reason: PreviewDenialReason::OwnerUnauthorized };
    }
    if asset.is_deleted {
        return PreviewDecision::Denied { reason: PreviewDenialReason::AssetDeleted };
    }
    evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits)
}

pub fn contains_id(list: &Vec<u64>, target: u64) -> (found: bool)
    ensures
        found <==> list@.contains(target),
{
    let mut i: usize = 0;
    while i < list.len()
        invariant
            i <= list.len(),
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

pub fn inactivity_anchor(share: &ShareState) -> (anchor: u64)
    ensures
        anchor == spec_inactivity_anchor(share),
{
    match share.last_download_at {
        Some(ts) => ts,
        None => match share.available_from {
            Some(af) => if af > share.created_at { af } else { share.created_at },
            None => share.created_at,
        },
    }
}

pub fn is_idle_expired(share: &ShareState, now: u64) -> (expired: bool)
    ensures
        expired == spec_is_idle_expired(share, now),
{
    match share.inactivity_timeout_secs {
        Some(timeout) => {
            let anchor = inactivity_anchor(share);
            if now < anchor {
                false
            } else {
                now - anchor >= timeout
            }
        }
        None => false,
    }
}

pub fn lifecycle_state(share: &ShareState, now: u64) -> (state: ShareLifecycleState)
    ensures
        state == spec_lifecycle_state(share, now),
{
    if share.is_revoked {
        return ShareLifecycleState::Revoked;
    }
    if let Some(start) = share.available_from {
        if now < start {
            return ShareLifecycleState::Scheduled;
        }
    }
    if let Some(end) = share.expires_at {
        if now >= end {
            return ShareLifecycleState::ExpiredByTime;
        }
    }
    if let Some(limit) = share.max_downloads {
        if share.total_downloads >= limit {
            return ShareLifecycleState::Exhausted;
        }
    }
    if is_idle_expired(share, now) {
        return ShareLifecycleState::ExpiredByInactivity;
    }
    ShareLifecycleState::Active
}

pub fn email_otp_permitted(
    allowed_emails: &Vec<u64>,
    allowed_domains: &Vec<u64>,
    email_id: u64,
    domain_id: u64,
) -> (ok: bool)
    ensures
        ok == spec_email_otp_permitted(allowed_emails@, allowed_domains@, email_id, domain_id),
{
    if allowed_emails.len() == 0 && allowed_domains.len() == 0 {
        return true;
    }
    contains_id(allowed_emails, email_id) || contains_id(allowed_domains, domain_id)
}

pub fn is_recipient_authorized(
    share: &ShareState,
    caller: CallerContext,
    now: u64,
) -> (ok: bool)
    ensures
        ok == spec_recipient_authorized(share, caller, now),
{
    match &share.access_policy {
        AccessPolicy::PublicLink => true,
        AccessPolicy::AuthenticatedAny => caller.is_authenticated,
        AccessPolicy::SpecificEmails { allowed_emails } => {
            caller.is_authenticated && contains_id(allowed_emails, caller.email_id)
        }
        AccessPolicy::AllowedDomains { allowed_domains } => {
            caller.is_authenticated && contains_id(allowed_domains, caller.domain_id)
        }
        AccessPolicy::EmailOtp { allowed_emails, allowed_domains } => {
            match caller.otp_grant {
                Some(grant) => {
                    grant.share_id == share.share_id
                        && now < grant.expires_at
                        && email_otp_permitted(
                            allowed_emails,
                            allowed_domains,
                            grant.email_id,
                            grant.domain_id,
                        )
                }
                None => false,
            }
        }
    }
}

pub fn evaluate_recipient_preview(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
) -> (decision: PreviewDecision)
    ensures
        decision == spec_evaluate_recipient_preview(
            share,
            asset,
            caller,
            recipient_downloads,
            now,
            limits,
        ),
        (match decision {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_can_recipient_preview(
            share,
            asset,
            caller,
            recipient_downloads,
            now,
            limits,
        ),
{
    match lifecycle_state(share, now) {
        ShareLifecycleState::Revoked => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::ShareRevoked };
        }
        ShareLifecycleState::Scheduled => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::ShareScheduled };
        }
        ShareLifecycleState::ExpiredByTime => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::ShareExpiredByTime };
        }
        ShareLifecycleState::Exhausted => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::ShareExhausted };
        }
        ShareLifecycleState::ExpiredByInactivity => {
            return PreviewDecision::Denied { reason: PreviewDenialReason::ShareExpiredByInactivity };
        }
        ShareLifecycleState::Active => {}
    }

    if !is_recipient_authorized(share, caller, now) {
        return PreviewDecision::Denied { reason: PreviewDenialReason::RecipientUnauthorized };
    }
    if share.requires_passphrase && !caller.passphrase_verified {
        return PreviewDecision::Denied { reason: PreviewDenialReason::PassphraseRequired };
    }
    if let Some(limit) = share.max_downloads_per_recipient {
        if recipient_downloads >= limit {
            return PreviewDecision::Denied { reason: PreviewDenialReason::RecipientLimitReached };
        }
    }
    if !contains_id(&share.target_asset_ids, asset.asset_id) {
        return PreviewDecision::Denied { reason: PreviewDenialReason::AssetNotInShare };
    }
    if asset.is_deleted {
        return PreviewDecision::Denied { reason: PreviewDenialReason::AssetDeleted };
    }
    evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits)
}

/// Atomically authorizes a recipient preview fetch and consumes 1 download slot so
/// Burn-After-Read (`max_downloads == Some(1)`) and per-recipient download caps can NEVER
/// be bypassed via preview. Denied previews leave all counters untouched.
pub fn execute_recipient_preview(
    share: &mut ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: &mut u64,
    now: u64,
    limits: PreviewLimits,
) -> (res: Result<(PreviewFetchReceipt, RecipientPreviewSession), PreviewDenialReason>)
    requires
        spec_share_wf(old(share)),
        spec_recipient_wf(old(share), *old(recipient_downloads)),
    ensures
        spec_share_wf(final(share)),
        spec_recipient_wf(final(share), *final(recipient_downloads)),
        match res {
            Ok((receipt, session)) => {
                spec_can_recipient_preview(
                    old(share),
                    asset,
                    caller,
                    *old(recipient_downloads),
                    now,
                    limits,
                )
                    && receipt.kind != PreviewKind::None
                    && receipt.kind == spec_classify_mime(asset.mime_class, limits)
                    && receipt.max_bytes == spec_max_bytes_for_kind(receipt.kind, limits)
                    && receipt.sandbox_profile == spec_required_sandbox_profile(receipt.kind)
                    && receipt.blob_cached_for_save
                    && final(share).total_downloads == old(share).total_downloads + 1
                    && *final(recipient_downloads) == *old(recipient_downloads) + 1
                    && receipt.new_total_downloads == final(share).total_downloads
                    && receipt.new_recipient_downloads == *final(recipient_downloads)
                    && final(share).last_download_at == match old(share).last_download_at {
                        Some(prev) => if prev > now { Some(prev) } else { Some(now) },
                        None => Some(now),
                    }
                    && final(share).share_id == old(share).share_id
                    && final(share).created_at == old(share).created_at
                    && final(share).available_from == old(share).available_from
                    && final(share).expires_at == old(share).expires_at
                    && final(share).max_downloads == old(share).max_downloads
                    && final(share).max_downloads_per_recipient == old(share).max_downloads_per_recipient
                    && final(share).inactivity_timeout_secs == old(share).inactivity_timeout_secs
                    && final(share).is_revoked == old(share).is_revoked
                    && final(share).requires_passphrase == old(share).requires_passphrase
                    && final(share).access_policy == old(share).access_policy
                    && final(share).target_asset_ids == old(share).target_asset_ids
                    && session.share_id == final(share).share_id
                    && session.asset_id == asset.asset_id
                    && session.preview_kind == receipt.kind
                    && session.sandbox_profile == receipt.sandbox_profile
                    && session.fetched_from_server
                    && session.local_save_count == 0
            }
            Err(reason) => {
                *final(share) == *old(share)
                    && *final(recipient_downloads) == *old(recipient_downloads)
                    && match spec_evaluate_recipient_preview(
                        old(share),
                        asset,
                        caller,
                        *old(recipient_downloads),
                        now,
                        limits,
                    ) {
                        PreviewDecision::Denied { reason: expected_reason } => {
                            reason == expected_reason
                        }
                        PreviewDecision::Allowed { .. } => {
                            reason == PreviewDenialReason::CounterOverflow
                                && (old(share).total_downloads == u64::MAX
                                    || *old(recipient_downloads) == u64::MAX)
                        }
                    }
            }
        },
{
    let decision = evaluate_recipient_preview(
        share,
        asset,
        caller,
        *recipient_downloads,
        now,
        limits,
    );
    let (kind, max_bytes) = match decision {
        PreviewDecision::Allowed { kind, max_bytes } => (kind, max_bytes),
        PreviewDecision::Denied { reason } => return Err(reason),
    };

    let next_total = match share.total_downloads.checked_add(1) {
        Some(v) => v,
        None => return Err(PreviewDenialReason::CounterOverflow),
    };
    let next_rec = match (*recipient_downloads).checked_add(1) {
        Some(v) => v,
        None => return Err(PreviewDenialReason::CounterOverflow),
    };

    share.total_downloads = next_total;
    share.last_download_at = match share.last_download_at {
        Some(prev) if prev > now => Some(prev),
        _ => Some(now),
    };
    *recipient_downloads = next_rec;

    let sandbox_profile = required_sandbox_profile(kind);
    let receipt = PreviewFetchReceipt {
        kind,
        max_bytes,
        sandbox_profile,
        new_total_downloads: next_total,
        new_recipient_downloads: next_rec,
        blob_cached_for_save: true,
    };
    let session = RecipientPreviewSession {
        share_id: share.share_id,
        asset_id: asset.asset_id,
        preview_kind: kind,
        sandbox_profile,
        fetched_from_server: true,
        local_save_count: 0,
    };
    Ok((receipt, session))
}

/// Pure client-side save from the already-fetched decrypted Blob inside the preview modal.
/// Takes NO `&mut ShareState`: statically impossible to hit the server or consume a second slot.
pub fn save_previewed_blob_locally(
    session: &mut RecipientPreviewSession,
) -> (res: Result<u64, PreviewDenialReason>)
    ensures
        match res {
            Ok(count) => {
                old(session).fetched_from_server
                    && old(session).preview_kind != PreviewKind::None
                    && final(session).local_save_count == old(session).local_save_count + 1
                    && count == final(session).local_save_count
                    && final(session).share_id == old(session).share_id
                    && final(session).asset_id == old(session).asset_id
                    && final(session).preview_kind == old(session).preview_kind
                    && final(session).sandbox_profile == old(session).sandbox_profile
                    && final(session).fetched_from_server == old(session).fetched_from_server
            }
            Err(reason) => {
                *final(session) == *old(session)
                    && if !old(session).fetched_from_server
                        || old(session).preview_kind == PreviewKind::None
                    {
                        reason == PreviewDenialReason::UnsupportedMime
                    } else {
                        reason == PreviewDenialReason::CounterOverflow
                            && old(session).local_save_count == u64::MAX
                    }
            }
        },
{
    if !session.fetched_from_server {
        return Err(PreviewDenialReason::UnsupportedMime);
    }
    match session.preview_kind {
        PreviewKind::None => return Err(PreviewDenialReason::UnsupportedMime),
        _ => {}
    }
    match session.local_save_count.checked_add(1) {
        Some(next) => {
            session.local_save_count = next;
            Ok(next)
        }
        None => Err(PreviewDenialReason::CounterOverflow),
    }
}

// =========================================================================
// Section 4: Machine-Checked Security & Safety Theorems (zero assume/admit)
// =========================================================================

/// Theorem 1: Active web content (MHTML, XHTML, SVG, JS, plugins, CSS/XSLT) is NEVER
/// classified as any previewable `PreviewKind`, and NEVER allowed for owners or recipients.
pub proof fn theorem_active_content_never_browser_rendered(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
    asset: AssetMeta,
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        spec_is_active_content(mime),
        asset.mime_class == mime,
    ensures
        spec_classify_mime(mime, limits) == PreviewKind::None,
        spec_evaluate_asset_preview(mime, size_bytes, limits)
            == (PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked }),
        spec_decision_kind(spec_evaluate_asset_preview(mime, size_bytes, limits))
            == PreviewKind::None,
        !spec_is_asset_previewable(mime, size_bytes, limits),
        !spec_can_owner_preview(asset, caller, limits),
        !spec_can_recipient_preview(share, asset, caller, recipient_downloads, now, limits),
{
}

/// Theorem 2: Empty, opaque binary, archive, and unknown MIME classes ALWAYS fail closed
/// to `PreviewKind::None` / `UnsupportedMime`.
pub proof fn theorem_unknown_mime_fail_closed(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
    asset: AssetMeta,
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        spec_is_unknown_or_binary(mime),
        asset.mime_class == mime,
    ensures
        spec_classify_mime(mime, limits) == PreviewKind::None,
        spec_evaluate_asset_preview(mime, size_bytes, limits)
            == (PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime }),
        spec_decision_kind(spec_evaluate_asset_preview(mime, size_bytes, limits))
            == PreviewKind::None,
        !spec_is_asset_previewable(mime, size_bytes, limits),
        !spec_can_owner_preview(asset, caller, limits),
        !spec_can_recipient_preview(share, asset, caller, recipient_downloads, now, limits),
{
}

/// Corollary 2b: When `allow_pdf` is false, `SafePdf` fails closed to `PreviewKind::None`.
pub proof fn theorem_pdf_disabled_fail_closed(size_bytes: u64, limits: PreviewLimits)
    requires
        !limits.allow_pdf,
    ensures
        spec_classify_mime(MimeClass::SafePdf, limits) == PreviewKind::None,
        spec_max_bytes_for_kind(PreviewKind::Pdf, limits) == 0,
        spec_evaluate_asset_preview(MimeClass::SafePdf, size_bytes, limits)
            == (PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime }),
        !spec_is_asset_previewable(MimeClass::SafePdf, size_bytes, limits),
{
}

/// Corollary 2c: When `allow_sandboxed_html` is false, `SandboxedHtml` fails closed to
/// `PreviewKind::None` / `UnsupportedMime`.
pub proof fn theorem_html_disabled_fail_closed(
    size_bytes: u64,
    limits: PreviewLimits,
    asset: AssetMeta,
    share: &ShareState,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
)
    requires
        !limits.allow_sandboxed_html,
        asset.mime_class == MimeClass::SandboxedHtml,
    ensures
        spec_classify_mime(MimeClass::SandboxedHtml, limits) == PreviewKind::None,
        spec_max_bytes_for_kind(PreviewKind::SandboxedHtml, limits) == 0,
        spec_evaluate_asset_preview(MimeClass::SandboxedHtml, size_bytes, limits)
            == (PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime }),
        !spec_is_asset_previewable(MimeClass::SandboxedHtml, size_bytes, limits),
        !spec_can_owner_preview(asset, caller, limits),
        !spec_can_recipient_preview(share, asset, caller, recipient_downloads, now, limits),
{
}

/// Theorem 3: Size-limit soundness — oversized and zero-byte assets are strictly denied,
/// and every allowed preview satisfies `0 < size_bytes <= max_bytes_for_kind(kind)`.
pub proof fn theorem_size_limit_enforced(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
)
    ensures
        ({
            let kind = spec_classify_mime(mime, limits);
            let decision = spec_evaluate_asset_preview(mime, size_bytes, limits);
            // Oversized non-active allowlisted asset -> TooLarge & None
            (!spec_is_active_content(mime)
                && kind != PreviewKind::None
                && size_bytes > spec_max_bytes_for_kind(kind, limits))
                ==> (decision == (PreviewDecision::Denied { reason: PreviewDenialReason::TooLarge })
                    && spec_decision_kind(decision) == PreviewKind::None)
        }),
        // Zero-byte asset -> never allowed
        size_bytes == 0 ==> (
            spec_decision_kind(spec_evaluate_asset_preview(mime, 0, limits)) == PreviewKind::None
                && ((!spec_is_active_content(mime)
                    && spec_classify_mime(mime, limits) != PreviewKind::None)
                    ==> spec_evaluate_asset_preview(mime, 0, limits)
                        == (PreviewDecision::Denied { reason: PreviewDenialReason::EmptyAsset }))
        ),
        // Allowed decision -> strict positive size & exact limit bound
        match spec_evaluate_asset_preview(mime, size_bytes, limits) {
            PreviewDecision::Allowed { kind, max_bytes } => {
                !spec_is_active_content(mime)
                    && kind != PreviewKind::None
                    && kind == spec_classify_mime(mime, limits)
                    && max_bytes == spec_max_bytes_for_kind(kind, limits)
                    && 0 < size_bytes
                    && size_bytes <= max_bytes
            }
            PreviewDecision::Denied { .. } => !spec_is_asset_previewable(mime, size_bytes, limits),
        },
{
}

/// Theorem 4: Owner authorization & anti-oracle uniformity — non-owners always receive
/// `OwnerUnauthorized` independent of `asset.is_deleted`, `mime_class`, or `size_bytes`.
pub proof fn theorem_owner_authorization_required(
    asset: AssetMeta,
    caller: CallerContext,
    limits: PreviewLimits,
)
    ensures
        spec_can_owner_preview(asset, caller, limits) ==> (
            caller.is_authenticated
                && caller.user_id == asset.owner_id
                && !asset.is_deleted
                && spec_is_asset_previewable(asset.mime_class, asset.size_bytes, limits)
        ),
        (!caller.is_authenticated || caller.user_id != asset.owner_id) ==> (
            spec_evaluate_owner_preview(asset, caller, limits)
                == (PreviewDecision::Denied { reason: PreviewDenialReason::OwnerUnauthorized })
                && !spec_can_owner_preview(asset, caller, limits)
        ),
{
}

/// Theorem 5a: Recipient preview NEVER bypasses any share lifecycle, access policy, OTP,
/// passphrase, per-recipient cap, target membership (anti-IDOR), or asset safety gate.
pub proof fn theorem_recipient_preview_never_bypasses_share_gates(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
)
    ensures
        spec_can_recipient_preview(share, asset, caller, recipient_downloads, now, limits) ==> (
            spec_lifecycle_state(share, now) == ShareLifecycleState::Active
                && !share.is_revoked
                && spec_is_available(share, now)
                && spec_not_time_expired(share, now)
                && spec_within_download_limit(share)
                && !spec_is_idle_expired(share, now)
                && spec_recipient_authorized(share, caller, now)
                && spec_passphrase_satisfied(share, caller)
                && spec_within_recipient_limit(
                    recipient_downloads,
                    share.max_downloads_per_recipient,
                )
                && spec_asset_in_share(share, asset)
                && !asset.is_deleted
                && spec_is_asset_previewable(asset.mime_class, asset.size_bytes, limits)
        ),
{
}

/// Theorem 5b: Burn-After-Read (`max_downloads == Some(1)`) preview atomically exhausts
/// the share so no subsequent download or preview can succeed for any caller or time.
pub proof fn theorem_burn_after_read_preview_exhausts_share(
    before: &ShareState,
    after: &ShareState,
    next_asset: AssetMeta,
    next_caller: CallerContext,
    next_recipient_downloads: u64,
    next_now: u64,
    limits: PreviewLimits,
)
    requires
        before.max_downloads == Some(1u64),
        before.total_downloads == 0,
        after.max_downloads == before.max_downloads,
        after.total_downloads == before.total_downloads + 1,
    ensures
        spec_remaining_downloads(after) == Some(0nat),
        spec_lifecycle_state(after, next_now) != ShareLifecycleState::Active,
        !spec_can_download(after, next_caller, next_recipient_downloads, next_now),
        !spec_can_recipient_preview(
            after,
            next_asset,
            next_caller,
            next_recipient_downloads,
            next_now,
            limits,
        ),
{
}

/// Theorem 5c: Preview-then-save-from-cached-Blob consumes strictly 1 server download slot
/// and preserves `spec_share_wf` and `spec_recipient_wf` regardless of local saves.
pub proof fn theorem_preview_then_save_from_blob_respects_max_downloads(
    before: &ShareState,
    after: &ShareState,
    old_rec_dl: u64,
    new_rec_dl: u64,
    asset: AssetMeta,
    caller: CallerContext,
    now: u64,
    limits: PreviewLimits,
)
    requires
        spec_share_wf(before),
        spec_recipient_wf(before, old_rec_dl),
        spec_can_recipient_preview(before, asset, caller, old_rec_dl, now, limits),
        after.max_downloads == before.max_downloads,
        after.max_downloads_per_recipient == before.max_downloads_per_recipient,
        after.total_downloads == before.total_downloads + 1,
        new_rec_dl == old_rec_dl + 1,
    ensures
        spec_share_wf(after),
        spec_recipient_wf(after, new_rec_dl),
{
}

/// Theorem 5d: Recipient anti-oracle priority — non-active / unauthorized / missing-passphrase
/// shares return identical share-level denials regardless of target asset metadata.
pub proof fn theorem_recipient_anti_oracle_priority(
    share: &ShareState,
    asset_a: AssetMeta,
    asset_b: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
)
    requires
        spec_lifecycle_state(share, now) != ShareLifecycleState::Active
            || !spec_recipient_authorized(share, caller, now)
            || !spec_passphrase_satisfied(share, caller),
    ensures
        spec_evaluate_recipient_preview(share, asset_a, caller, recipient_downloads, now, limits)
            == spec_evaluate_recipient_preview(
                share,
                asset_b,
                caller,
                recipient_downloads,
                now,
                limits,
            ),
{
}

/// Theorem 6: Determinism, positive-size monotonicity, and limit-widening monotonicity.
pub proof fn theorem_policy_determinism_and_monotonicity(
    mime: MimeClass,
    mime_eq: MimeClass,
    size_a: u64,
    size_b: u64,
    limits_lo: PreviewLimits,
    limits_hi: PreviewLimits,
)
    requires
        mime == mime_eq,
        0 < size_a,
        size_a <= size_b,
        spec_limits_le(limits_lo, limits_hi),
    ensures
        // Determinism
        spec_evaluate_asset_preview(mime, size_a, limits_lo)
            == spec_evaluate_asset_preview(mime_eq, size_a, limits_lo),
        // Positive-size monotonicity (smaller positive size stays allowed)
        spec_is_asset_previewable(mime, size_b, limits_lo)
            ==> spec_is_asset_previewable(mime, size_a, limits_lo),
        // Contrapositive: larger size stays TooLarge
        (spec_evaluate_asset_preview(mime, size_a, limits_lo)
            == (PreviewDecision::Denied { reason: PreviewDenialReason::TooLarge }))
            ==> (spec_evaluate_asset_preview(mime, size_b, limits_lo)
                == (PreviewDecision::Denied { reason: PreviewDenialReason::TooLarge })),
        // Limit-widening monotonicity
        spec_is_asset_previewable(mime, size_a, limits_lo)
            ==> spec_is_asset_previewable(mime, size_a, limits_hi),
        // Active & unknown classes remain blocked even under widened limits
        (spec_is_active_content(mime) || spec_is_unknown_or_binary(mime))
            ==> !spec_is_asset_previewable(mime, size_a, limits_hi),
{
}

/// Theorem 7: Specification decision-to-predicate iff equivalence across all 3 layers.
pub proof fn theorem_spec_decision_predicate_equivalence(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
)
    ensures
        (match spec_evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits) {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_is_asset_previewable(asset.mime_class, asset.size_bytes, limits),
        (match spec_evaluate_owner_preview(asset, caller, limits) {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_can_owner_preview(asset, caller, limits),
        (match spec_evaluate_recipient_preview(
            share,
            asset,
            caller,
            recipient_downloads,
            now,
            limits,
        ) {
            PreviewDecision::Allowed { .. } => true,
            PreviewDecision::Denied { .. } => false,
        }) <==> spec_can_recipient_preview(
            share,
            asset,
            caller,
            recipient_downloads,
            now,
            limits,
        ),
{
}

/// Theorem 8: Mandatory Sandboxed HTML isolation — whenever an HTML asset is allowed for
/// preview, it MUST yield `PreviewKind::SandboxedHtml`, satisfy `0 < size_bytes <= max_html_bytes`,
/// and require `Some(profile)` obeying `spec_sandbox_profile_is_strict(profile)`.
pub proof fn theorem_sandboxed_html_isolation_mandatory(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
)
    ensures
        (mime == MimeClass::SandboxedHtml
            && spec_is_asset_previewable(mime, size_bytes, limits)) ==> (
            limits.allow_sandboxed_html
                && spec_classify_mime(mime, limits) == PreviewKind::SandboxedHtml
                && 0 < size_bytes
                && size_bytes <= limits.max_html_bytes
                && match spec_required_sandbox_profile(spec_classify_mime(mime, limits)) {
                    Some(profile) => spec_sandbox_profile_is_strict(profile),
                    None => false,
                }
        ),
        match spec_evaluate_asset_preview(mime, size_bytes, limits) {
            PreviewDecision::Allowed { kind: PreviewKind::SandboxedHtml, max_bytes } => {
                mime == MimeClass::SandboxedHtml
                    && limits.allow_sandboxed_html
                    && max_bytes == limits.max_html_bytes
                    && 0 < size_bytes
                    && size_bytes <= max_bytes
                    && match spec_required_sandbox_profile(PreviewKind::SandboxedHtml) {
                        Some(profile) => spec_sandbox_profile_is_strict(profile),
                        None => false,
                    }
            }
            _ => true,
        },
{
}

/// Theorem 9: Universal no-script & no-same-origin-HTML safety across ALL `MimeClass`,
/// `size_bytes`, and `PreviewLimits` — NO preview decision ever permits script execution
/// or same-origin HTML rendering.
pub proof fn theorem_no_preview_permits_scripts_or_same_origin_html(
    mime: MimeClass,
    size_bytes: u64,
    limits: PreviewLimits,
)
    ensures
        !spec_preview_permits_scripts(
            spec_decision_kind(spec_evaluate_asset_preview(mime, size_bytes, limits)),
        ),
        !spec_preview_permits_same_origin_html(
            spec_decision_kind(spec_evaluate_asset_preview(mime, size_bytes, limits)),
        ),
{
}

// =========================================================================
// Section 5: Verified Executable Correspondence & End-to-End Scenarios
// =========================================================================

pub fn default_preview_limits() -> (limits: PreviewLimits)
    ensures
        limits.max_text_bytes == PREVIEW_MAX_TEXT_BYTES,
        limits.max_html_bytes == PREVIEW_MAX_HTML_BYTES,
        limits.max_image_bytes == PREVIEW_MAX_IMAGE_BYTES,
        limits.max_audio_bytes == PREVIEW_MAX_AUDIO_BYTES,
        limits.max_video_bytes == PREVIEW_MAX_VIDEO_BYTES,
        limits.max_pdf_bytes == PREVIEW_MAX_PDF_BYTES,
        limits.allow_pdf,
        limits.allow_sandboxed_html,
{
    PreviewLimits {
        max_image_bytes: PREVIEW_MAX_IMAGE_BYTES,
        max_text_bytes: PREVIEW_MAX_TEXT_BYTES,
        max_pdf_bytes: PREVIEW_MAX_PDF_BYTES,
        max_audio_bytes: PREVIEW_MAX_AUDIO_BYTES,
        max_video_bytes: PREVIEW_MAX_VIDEO_BYTES,
        max_html_bytes: PREVIEW_MAX_HTML_BYTES,
        allow_pdf: true,
        allow_sandboxed_html: true,
    }
}

/// Verified exec-to-spec correspondence harness exercising every evaluator function.
pub fn verified_exec_matches_spec(
    share: &ShareState,
    asset: AssetMeta,
    caller: CallerContext,
    recipient_downloads: u64,
    now: u64,
    limits: PreviewLimits,
)
    ensures
        spec_is_active_content(asset.mime_class)
            ==> spec_classify_mime(asset.mime_class, limits) == PreviewKind::None,
{
    let active = is_active_content(asset.mime_class);
    assert(active == spec_is_active_content(asset.mime_class));

    let kind = classify_mime(asset.mime_class, limits);
    assert(kind == spec_classify_mime(asset.mime_class, limits));

    let profile = required_sandbox_profile(kind);
    assert(profile == spec_required_sandbox_profile(kind));

    let cap = max_bytes_for_kind(kind, limits);
    assert(cap == spec_max_bytes_for_kind(kind, limits));

    let d_asset = evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits);
    assert(d_asset == spec_evaluate_asset_preview(asset.mime_class, asset.size_bytes, limits));

    let d_owner = evaluate_owner_preview(asset, caller, limits);
    assert(d_owner == spec_evaluate_owner_preview(asset, caller, limits));

    let d_rec = evaluate_recipient_preview(
        share,
        asset,
        caller,
        recipient_downloads,
        now,
        limits,
    );
    assert(d_rec == spec_evaluate_recipient_preview(
        share,
        asset,
        caller,
        recipient_downloads,
        now,
        limits,
    ));
}

/// End-to-end verified Burn-After-Read preview-then-save flow:
/// 1. First preview succeeds and atomically consumes slot 1/1.
/// 2. Local save from cached Blob succeeds with 0 extra server calls.
/// 3. Second preview attempt is deterministically rejected with `ShareExhausted`.
pub fn verified_burn_after_read_preview_and_save_flow() {
    let limits = default_preview_limits();
    let asset = AssetMeta {
        asset_id: 101,
        owner_id: 7,
        mime_class: MimeClass::SafeRasterImage,
        size_bytes: 4096,
        is_deleted: false,
    };
    let mut target_ids: Vec<u64> = Vec::new();
    target_ids.push(101);
    let mut share = ShareState {
        share_id: 55,
        created_at: 1000,
        available_from: None,
        expires_at: Some(5000),
        max_downloads: Some(1),
        max_downloads_per_recipient: Some(1),
        inactivity_timeout_secs: None,
        total_downloads: 0,
        last_download_at: None,
        is_revoked: false,
        requires_passphrase: false,
        access_policy: AccessPolicy::PublicLink,
        target_asset_ids: target_ids,
    };
    let caller = CallerContext {
        is_authenticated: false,
        user_id: 0,
        email_id: 0,
        domain_id: 0,
        passphrase_verified: false,
        otp_grant: None,
    };
    let mut rec_dl: u64 = 0;

    assert(share.target_asset_ids@[0] == 101);
    let first = execute_recipient_preview(&mut share, asset, caller, &mut rec_dl, 1500, limits);
    match first {
        Ok((receipt, mut session)) => {
            assert(receipt.new_total_downloads == 1);
            assert(receipt.blob_cached_for_save);
            assert(share.total_downloads == 1);

            let saved = save_previewed_blob_locally(&mut session);
            match saved {
                Ok(save_cnt) => {
                    assert(save_cnt == 1);
                    assert(share.total_downloads == 1);
                }
                Err(_) => {
                    assert(false);
                }
            }
        }
        Err(_) => {
            assert(false);
        }
    }

    // Second attempt MUST fail with ShareExhausted
    let second = execute_recipient_preview(&mut share, asset, caller, &mut rec_dl, 1600, limits);
    match second {
        Ok(_) => {
            assert(false);
        }
        Err(reason) => {
            assert(reason == PreviewDenialReason::ShareExhausted);
            assert(share.total_downloads == 1);
        }
    }
}

/// End-to-end verified denial slot-preservation flow:
/// Attempting to preview an unsupported binary or oversized asset on a Burn-After-Read share
/// fails without consuming the download slot (`total_downloads` remains 0).
pub fn verified_unsupported_mime_preserves_download_slot_flow() {
    let limits = default_preview_limits();
    let binary_asset = AssetMeta {
        asset_id: 202,
        owner_id: 7,
        mime_class: MimeClass::ArchiveOrBinary,
        size_bytes: 1024,
        is_deleted: false,
    };
    let huge_text_asset = AssetMeta {
        asset_id: 203,
        owner_id: 7,
        mime_class: MimeClass::SafePlainText,
        size_bytes: PREVIEW_MAX_TEXT_BYTES + 1,
        is_deleted: false,
    };
    let mut target_ids: Vec<u64> = Vec::new();
    target_ids.push(202);
    target_ids.push(203);
    let mut share = ShareState {
        share_id: 77,
        created_at: 1000,
        available_from: None,
        expires_at: Some(5000),
        max_downloads: Some(1),
        max_downloads_per_recipient: None,
        inactivity_timeout_secs: None,
        total_downloads: 0,
        last_download_at: None,
        is_revoked: false,
        requires_passphrase: false,
        access_policy: AccessPolicy::PublicLink,
        target_asset_ids: target_ids,
    };
    let caller = CallerContext {
        is_authenticated: false,
        user_id: 0,
        email_id: 0,
        domain_id: 0,
        passphrase_verified: false,
        otp_grant: None,
    };
    let mut rec_dl: u64 = 0;

    assert(share.target_asset_ids@[0] == 202);
    let r1 = execute_recipient_preview(&mut share, binary_asset, caller, &mut rec_dl, 1500, limits);
    match r1 {
        Ok(_) => assert(false),
        Err(reason) => {
            assert(reason == PreviewDenialReason::UnsupportedMime);
            assert(share.total_downloads == 0);
        }
    }

    assert(share.target_asset_ids@[1] == 203);
    let r2 = execute_recipient_preview(&mut share, huge_text_asset, caller, &mut rec_dl, 1500, limits);
    match r2 {
        Ok(_) => assert(false),
        Err(reason) => {
            assert(reason == PreviewDenialReason::TooLarge);
            assert(share.total_downloads == 0);
        }
    }
}

/// End-to-end verified owner isolation & active-content blocking flow.
pub fn verified_active_content_and_owner_isolation_flow() {
    let limits = default_preview_limits();
    let owner = CallerContext {
        is_authenticated: true,
        user_id: 42,
        email_id: 1,
        domain_id: 1,
        passphrase_verified: false,
        otp_grant: None,
    };
    let intruder = CallerContext {
        is_authenticated: true,
        user_id: 99,
        email_id: 2,
        domain_id: 2,
        passphrase_verified: false,
        otp_grant: None,
    };
    let svg_asset = AssetMeta {
        asset_id: 301,
        owner_id: 42,
        mime_class: MimeClass::ActiveSvg,
        size_bytes: 512,
        is_deleted: false,
    };
    let png_asset = AssetMeta {
        asset_id: 302,
        owner_id: 42,
        mime_class: MimeClass::SafeRasterImage,
        size_bytes: 2048,
        is_deleted: false,
    };

    let d_intruder = evaluate_owner_preview(png_asset, intruder, limits);
    assert(d_intruder == (PreviewDecision::Denied { reason: PreviewDenialReason::OwnerUnauthorized }));

    let d_svg = evaluate_owner_preview(svg_asset, owner, limits);
    assert(d_svg == (PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked }));

    let d_png = evaluate_owner_preview(png_asset, owner, limits);
    assert(d_png == (PreviewDecision::Allowed {
        kind: PreviewKind::Image,
        max_bytes: PREVIEW_MAX_IMAGE_BYTES,
    }));
}

/// End-to-end verified Sandboxed HTML isolation & Burn-After-Read flow:
/// 1. `SandboxedHtml` requires `HtmlSandboxProfile::strict()` (opaque origin, no scripts, no network).
/// 2. When `allow_sandboxed_html == false`, `SandboxedHtml` fails closed with `UnsupportedMime`.
/// 3. `ActiveMhtml` and `ActiveXhtml` remain unconditionally `ActiveContentBlocked`.
/// 4. Recipient Burn-After-Read preview of `SandboxedHtml` attaches strict profile, consumes 1 slot,
///    supports local cached-Blob save with 0 extra slots, and rejects a second preview with `ShareExhausted`.
pub fn verified_sandboxed_html_preview_and_isolation_flow() {
    let limits = default_preview_limits();
    let disabled_html_limits = PreviewLimits {
        max_image_bytes: PREVIEW_MAX_IMAGE_BYTES,
        max_text_bytes: PREVIEW_MAX_TEXT_BYTES,
        max_pdf_bytes: PREVIEW_MAX_PDF_BYTES,
        max_audio_bytes: PREVIEW_MAX_AUDIO_BYTES,
        max_video_bytes: PREVIEW_MAX_VIDEO_BYTES,
        max_html_bytes: PREVIEW_MAX_HTML_BYTES,
        allow_pdf: true,
        allow_sandboxed_html: false,
    };

    let html_asset = AssetMeta {
        asset_id: 401,
        owner_id: 42,
        mime_class: MimeClass::SandboxedHtml,
        size_bytes: 2048,
        is_deleted: false,
    };
    let mhtml_asset = AssetMeta {
        asset_id: 402,
        owner_id: 42,
        mime_class: MimeClass::ActiveMhtml,
        size_bytes: 2048,
        is_deleted: false,
    };
    let xhtml_asset = AssetMeta {
        asset_id: 403,
        owner_id: 42,
        mime_class: MimeClass::ActiveXhtml,
        size_bytes: 2048,
        is_deleted: false,
    };

    // Policy checks: disabled HTML fails closed; MHTML/XHTML remain active-content blocked
    let d_disabled = evaluate_asset_preview(MimeClass::SandboxedHtml, 2048, disabled_html_limits);
    assert(d_disabled == (PreviewDecision::Denied { reason: PreviewDenialReason::UnsupportedMime }));

    let d_mhtml = evaluate_asset_preview(mhtml_asset.mime_class, mhtml_asset.size_bytes, limits);
    assert(d_mhtml == (PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked }));

    let d_xhtml = evaluate_asset_preview(xhtml_asset.mime_class, xhtml_asset.size_bytes, limits);
    assert(d_xhtml == (PreviewDecision::Denied { reason: PreviewDenialReason::ActiveContentBlocked }));

    // Recipient Burn-After-Read preview of SandboxedHtml
    let mut target_ids: Vec<u64> = Vec::new();
    target_ids.push(401);
    let mut share = ShareState {
        share_id: 88,
        created_at: 1000,
        available_from: None,
        expires_at: Some(5000),
        max_downloads: Some(1),
        max_downloads_per_recipient: Some(1),
        inactivity_timeout_secs: None,
        total_downloads: 0,
        last_download_at: None,
        is_revoked: false,
        requires_passphrase: false,
        access_policy: AccessPolicy::PublicLink,
        target_asset_ids: target_ids,
    };
    let caller = CallerContext {
        is_authenticated: false,
        user_id: 0,
        email_id: 0,
        domain_id: 0,
        passphrase_verified: false,
        otp_grant: None,
    };
    let mut rec_dl: u64 = 0;

    assert(share.target_asset_ids@[0] == 401);
    let res = execute_recipient_preview(&mut share, html_asset, caller, &mut rec_dl, 1500, limits);
    match res {
        Ok((receipt, mut session)) => {
            assert(receipt.kind == PreviewKind::SandboxedHtml);
            assert(receipt.max_bytes == PREVIEW_MAX_HTML_BYTES);
            match receipt.sandbox_profile {
                Some(profile) => {
                    assert(profile.opaque_origin);
                    assert(!profile.allow_scripts);
                    assert(!profile.allow_same_origin);
                    assert(!profile.allow_forms);
                    assert(!profile.allow_popups);
                    assert(!profile.allow_top_navigation);
                    assert(profile.block_external_network);
                    assert(profile.allow_source_view_toggle);
                }
                None => assert(false),
            }
            assert(session.sandbox_profile == receipt.sandbox_profile);
            let saved = save_previewed_blob_locally(&mut session);
            match saved {
                Ok(cnt) => {
                    assert(cnt == 1);
                    assert(share.total_downloads == 1);
                }
                Err(_) => assert(false),
            }
        }
        Err(_) => assert(false),
    }

    let second = execute_recipient_preview(&mut share, html_asset, caller, &mut rec_dl, 1600, limits);
    match second {
        Ok(_) => assert(false),
        Err(reason) => {
            assert(reason == PreviewDenialReason::ShareExhausted);
            assert(share.total_downloads == 1);
        }
    }
}

} // verus!

fn main() {}
