//! Formal Verification of Distribuk Quota Enforcement Invariants
//!
//! Verifies with Verus (zero `assume`, zero `admit`, zero `external_body`):
//! - Single asset size limits (`0 < asset_size <= max_single_asset_bytes`)
//! - Non-empty group bundle size limits (`assets.len() > 0` and
//!   `0 < sum(assets) <= max_group_bytes`)
//! - Per-user total storage quota (`used_bytes + group_total_bytes <= quota_bytes`)
//!   using overflow-safe `u64::checked_add` arithmetic
//! - Underflow-safe quota release on asset deletion or expiration
//!   (`new_used == old_used - freed_bytes`, via `u64::checked_sub`)
//! - Preservation of the storage invariant (`used_bytes <= quota_bytes`) across
//!   all upload commits and releases

use vstd::prelude::*;

verus! {

/// Platform-level upload size policy for Distribuk.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct QuotaPolicy {
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
}

/// Per-user storage accounting state.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct UserQuotaState {
    pub used_bytes: u64,
    pub quota_bytes: u64,
}

/// Rejection reasons for quota validation and state transitions.
#[derive(PartialEq, Eq, Copy, Clone)]
pub enum QuotaError {
    EmptyAsset,
    SingleAssetTooLarge,
    EmptyGroup,
    GroupBundleTooLarge,
    UserQuotaExceeded,
    ArithmeticOverflow,
    ReleaseUnderflow,
}

// ============================================================================
// Formal Specifications (`spec fn`)
// ============================================================================

/// Exact mathematical sum of a sequence of asset sizes in unbounded `nat`.
pub open spec fn spec_sum_bytes(sizes: Seq<u64>) -> nat
    decreases sizes.len(),
{
    if sizes.len() == 0 {
        0nat
    } else {
        spec_sum_bytes(sizes.drop_last()) + (sizes.last() as nat)
    }
}

/// Single asset size validity predicate.
pub open spec fn spec_single_asset_valid(size: u64, policy: QuotaPolicy) -> bool {
    size > 0 && size <= policy.max_single_asset_bytes
}

/// Every asset in the group individually satisfies the single-asset rule.
pub open spec fn spec_all_assets_valid(sizes: Seq<u64>, policy: QuotaPolicy) -> bool {
    forall|i: int| 0 <= i < sizes.len() ==> spec_single_asset_valid(#[trigger] sizes[i], policy)
}

/// Group bundle validity predicate: non-empty, every asset valid, and total
/// mathematical byte sum does not exceed `policy.max_group_bytes`.
pub open spec fn spec_group_valid(sizes: Seq<u64>, policy: QuotaPolicy) -> bool {
    sizes.len() > 0
        && spec_all_assets_valid(sizes, policy)
        && spec_sum_bytes(sizes) <= (policy.max_group_bytes as nat)
}

/// User quota well-formedness invariant.
pub open spec fn spec_user_wf(user: UserQuotaState) -> bool {
    user.used_bytes <= user.quota_bytes
}

/// Full admission predicate for uploading a group of assets to a user's account.
pub open spec fn spec_upload_allowed(
    user: UserQuotaState,
    sizes: Seq<u64>,
    policy: QuotaPolicy,
) -> bool {
    spec_group_valid(sizes, policy)
        && (user.used_bytes as nat) + spec_sum_bytes(sizes) <= (user.quota_bytes as nat)
}

// ============================================================================
// Helper Lemmas on `spec_sum_bytes`
// ============================================================================

/// Extending a prefix `sizes.subrange(0, i)` by `sizes[i]` adds `sizes[i]` to the sum.
pub proof fn lemma_sum_bytes_extend_prefix(sizes: Seq<u64>, i: int)
    requires
        0 <= i < sizes.len(),
    ensures
        spec_sum_bytes(sizes.subrange(0, i + 1))
            == spec_sum_bytes(sizes.subrange(0, i)) + (sizes[i] as nat),
{
    let prefix_next = sizes.subrange(0, i + 1);
    let prefix_cur = sizes.subrange(0, i);
    assert(prefix_next.drop_last() =~= prefix_cur);
    assert(prefix_next.last() == sizes[i]);
}

/// A non-empty sequence of strictly positive asset sizes has a strictly positive sum.
pub proof fn lemma_sum_bytes_positive(sizes: Seq<u64>)
    requires
        sizes.len() > 0,
        forall|i: int| 0 <= i < sizes.len() ==> sizes[i] > 0,
    ensures
        spec_sum_bytes(sizes) > 0,
    decreases sizes.len(),
{
    assert(sizes.last() == sizes[sizes.len() - 1]);
    assert(sizes.last() > 0);
}

/// Every prefix sum is bounded above by the full sequence sum.
pub proof fn lemma_sum_bytes_prefix_le(sizes: Seq<u64>, k: int)
    requires
        0 <= k <= sizes.len(),
    ensures
        spec_sum_bytes(sizes.subrange(0, k)) <= spec_sum_bytes(sizes),
    decreases sizes.len() - k,
{
    if k == sizes.len() {
        assert(sizes.subrange(0, k) =~= sizes);
    } else {
        lemma_sum_bytes_extend_prefix(sizes, k);
        lemma_sum_bytes_prefix_le(sizes, k + 1);
    }
}

/// Every individual asset in a sequence has size at most the total group sum.
pub proof fn lemma_each_asset_le_total(sizes: Seq<u64>, idx: int)
    requires
        0 <= idx < sizes.len(),
    ensures
        (sizes[idx] as nat) <= spec_sum_bytes(sizes),
{
    lemma_sum_bytes_extend_prefix(sizes, idx);
    lemma_sum_bytes_prefix_le(sizes, idx + 1);
}

// ============================================================================
// Verified Executable Implementation (`exec fn`)
// ============================================================================

/// Validate a single asset's size against the platform policy.
pub fn validate_single_asset(size: u64, policy: QuotaPolicy) -> (res: Result<(), QuotaError>)
    ensures
        res.is_ok() <==> spec_single_asset_valid(size, policy),
        match res {
            Ok(()) => spec_single_asset_valid(size, policy),
            Err(QuotaError::EmptyAsset) => size == 0,
            Err(QuotaError::SingleAssetTooLarge) => size > policy.max_single_asset_bytes,
            Err(_) => false,
        },
{
    if size == 0 {
        return Err(QuotaError::EmptyAsset);
    }
    if size > policy.max_single_asset_bytes {
        return Err(QuotaError::SingleAssetTooLarge);
    }
    Ok(())
}

/// Validate a group of asset sizes and compute its exact overflow-free total byte size.
pub fn validate_group_bundle(
    assets: &Vec<u64>,
    policy: QuotaPolicy,
) -> (res: Result<u64, QuotaError>)
    ensures
        match res {
            Ok(total) => {
                spec_group_valid(assets@, policy)
                    && (total as nat) == spec_sum_bytes(assets@)
                    && total > 0
                    && total <= policy.max_group_bytes
            }
            Err(err) => {
                !spec_group_valid(assets@, policy)
                    && match err {
                        QuotaError::EmptyGroup => assets@.len() == 0,
                        QuotaError::EmptyAsset => exists|j: int| 0 <= j < assets@.len() && assets@[j] == 0,
                        QuotaError::SingleAssetTooLarge => exists|j: int| 0 <= j < assets@.len() && assets@[j] > policy.max_single_asset_bytes,
                        QuotaError::GroupBundleTooLarge => spec_sum_bytes(assets@) > (policy.max_group_bytes as nat),
                        QuotaError::ArithmeticOverflow => spec_sum_bytes(assets@) > (u64::MAX as nat),
                        _ => false,
                    }
            }
        },
{
    if assets.len() == 0 {
        return Err(QuotaError::EmptyGroup);
    }

    let mut total: u64 = 0;
    let mut i: usize = 0;
    assert(assets@.subrange(0, 0) =~= Seq::<u64>::empty());

    while i < assets.len()
        invariant
            0 <= i <= assets.len(),
            assets.len() > 0,
            (total as nat) == spec_sum_bytes(assets@.subrange(0, i as int)),
            total <= policy.max_group_bytes,
            forall|j: int| 0 <= j < i ==> spec_single_asset_valid(#[trigger] assets@[j], policy),
        decreases assets.len() - i,
    {
        let size = assets[i];
        match validate_single_asset(size, policy) {
            Err(e) => {
                assert(!spec_single_asset_valid(assets@[i as int], policy));
                return Err(e);
            }
            Ok(()) => {}
        }

        proof {
            lemma_sum_bytes_extend_prefix(assets@, i as int);
            lemma_sum_bytes_prefix_le(assets@, (i as int) + 1);
        }

        match total.checked_add(size) {
            None => {
                assert((total as nat) + (size as nat) > (u64::MAX as nat));
                assert(spec_sum_bytes(assets@) > (u64::MAX as nat));
                assert(spec_sum_bytes(assets@) > (policy.max_group_bytes as nat));
                return Err(QuotaError::ArithmeticOverflow);
            }
            Some(next_total) => {
                if next_total > policy.max_group_bytes {
                    assert(spec_sum_bytes(assets@) >= (next_total as nat));
                    assert(spec_sum_bytes(assets@) > (policy.max_group_bytes as nat));
                    return Err(QuotaError::GroupBundleTooLarge);
                }
                total = next_total;
            }
        }
        i = i + 1;
    }

    proof {
        assert(assets@.subrange(0, assets.len() as int) =~= assets@);
        lemma_sum_bytes_positive(assets@);
    }
    Ok(total)
}

/// Validate whether an upload group fits within single-asset, group-bundle,
/// and per-user total storage quotas without `u64` overflow.
/// Returns `Ok(new_used_bytes)` when admitted.
pub fn validate_upload_group(
    user: UserQuotaState,
    assets: &Vec<u64>,
    policy: QuotaPolicy,
) -> (res: Result<u64, QuotaError>)
    ensures
        match res {
            Ok(new_used) => {
                spec_upload_allowed(user, assets@, policy)
                    && (new_used as nat) == (user.used_bytes as nat) + spec_sum_bytes(assets@)
                    && new_used <= user.quota_bytes
                    && new_used > user.used_bytes
            }
            Err(_) => !spec_upload_allowed(user, assets@, policy),
        },
{
    let group_total = match validate_group_bundle(assets, policy) {
        Ok(t) => t,
        Err(e) => return Err(e),
    };

    match user.used_bytes.checked_add(group_total) {
        None => {
            // Since `used_bytes + group_total > u64::MAX >= quota_bytes`,
            // the upload strictly exceeds the user's quota.
            Err(QuotaError::ArithmeticOverflow)
        }
        Some(new_used) => {
            if new_used > user.quota_bytes {
                Err(QuotaError::UserQuotaExceeded)
            } else {
                Ok(new_used)
            }
        }
    }
}

/// Atomically validate and commit an upload group to `user.used_bytes`.
/// Preserves `spec_user_wf` on both success and failure; on failure leaves `user` unchanged.
pub fn commit_upload(
    user: &mut UserQuotaState,
    assets: &Vec<u64>,
    policy: QuotaPolicy,
) -> (res: Result<u64, QuotaError>)
    requires
        spec_user_wf(*old(user)),
    ensures
        spec_user_wf(*final(user)),
        final(user).quota_bytes == old(user).quota_bytes,
        match res {
            Ok(new_used) => {
                spec_upload_allowed(*old(user), assets@, policy)
                    && final(user).used_bytes == new_used
                    && (new_used as nat) == (old(user).used_bytes as nat) + spec_sum_bytes(assets@)
                    && final(user).used_bytes <= final(user).quota_bytes
            }
            Err(_) => {
                !spec_upload_allowed(*old(user), assets@, policy)
                    && *final(user) == *old(user)
            }
        },
{
    match validate_upload_group(*user, assets, policy) {
        Ok(new_used) => {
            user.used_bytes = new_used;
            Ok(new_used)
        }
        Err(e) => Err(e),
    }
}

/// Release storage quota upon asset deletion or expiration.
/// Uses checked subtraction so `used_bytes` can NEVER underflow; preserves `spec_user_wf`.
pub fn release_quota(
    user: &mut UserQuotaState,
    freed_bytes: u64,
) -> (res: Result<u64, QuotaError>)
    requires
        spec_user_wf(*old(user)),
    ensures
        spec_user_wf(*final(user)),
        final(user).quota_bytes == old(user).quota_bytes,
        match res {
            Ok(new_used) => {
                freed_bytes <= old(user).used_bytes
                    && final(user).used_bytes == new_used
                    && (new_used as int) == (old(user).used_bytes as int) - (freed_bytes as int)
                    && final(user).used_bytes <= old(user).used_bytes
            }
            Err(QuotaError::ReleaseUnderflow) => {
                freed_bytes > old(user).used_bytes
                    && *final(user) == *old(user)
            }
            Err(_) => false,
        },
{
    match user.used_bytes.checked_sub(freed_bytes) {
        None => Err(QuotaError::ReleaseUnderflow),
        Some(new_used) => {
            user.used_bytes = new_used;
            Ok(new_used)
        }
    }
}

/// Compute remaining available bytes for a well-formed user account (never underflows).
pub fn available_quota_bytes(user: UserQuotaState) -> (rem: u64)
    requires
        spec_user_wf(user),
    ensures
        (rem as nat) == (user.quota_bytes as nat) - (user.used_bytes as nat),
        (user.used_bytes as nat) + (rem as nat) == (user.quota_bytes as nat),
{
    user.quota_bytes - user.used_bytes
}

// ============================================================================
// Formal Theorems (`proof fn`)
// ============================================================================

/// Master Quota Enforcement Theorem:
/// No accepted upload can ever violate:
/// 1. Non-empty group requirement (`assets.len() > 0`)
/// 2. Single-asset bounds (`0 < asset_size <= max_single_asset_bytes` for every asset)
/// 3. Group bundle size limit (`0 < sum(assets) <= max_group_bytes`)
/// 4. Per-user storage quota (`used_bytes + sum(assets) <= quota_bytes`)
/// 5. Machine integer overflow freedom (`used_bytes + sum(assets) <= u64::MAX`)
pub proof fn theorem_no_accepted_upload_violates_any_quota(
    user: UserQuotaState,
    assets: Seq<u64>,
    policy: QuotaPolicy,
)
    requires
        spec_upload_allowed(user, assets, policy),
    ensures
        assets.len() > 0,
        forall|i: int| 0 <= i < assets.len() ==> (0 < assets[i] && assets[i] <= policy.max_single_asset_bytes),
        0 < spec_sum_bytes(assets) && spec_sum_bytes(assets) <= (policy.max_group_bytes as nat),
        (user.used_bytes as nat) + spec_sum_bytes(assets) <= (user.quota_bytes as nat),
        (user.used_bytes as nat) + spec_sum_bytes(assets) <= (u64::MAX as nat),
{
    lemma_sum_bytes_positive(assets);
}

/// Quota Release Safety & Round-Trip Theorem:
/// Uploading a valid group of `group_bytes` and subsequently deleting/expiring
/// that same `group_bytes` restores the user's storage accounting to its exact
/// initial value without overflow or underflow.
pub proof fn theorem_upload_then_release_restores_exact_usage(
    initial: UserQuotaState,
    after_upload: UserQuotaState,
    after_release: UserQuotaState,
    group_bytes: u64,
)
    requires
        spec_user_wf(initial),
        (initial.used_bytes as nat) + (group_bytes as nat) <= (initial.quota_bytes as nat),
        after_upload.quota_bytes == initial.quota_bytes,
        (after_upload.used_bytes as nat) == (initial.used_bytes as nat) + (group_bytes as nat),
        after_release.quota_bytes == after_upload.quota_bytes,
        (after_release.used_bytes as int) == (after_upload.used_bytes as int) - (group_bytes as int),
    ensures
        spec_user_wf(after_upload),
        spec_user_wf(after_release),
        after_release == initial,
{
}

/// Verified end-to-end executable lifecycle: commit an allowed upload, then
/// release its exact byte total on expiry/deletion and prove exact restoration.
pub fn verified_upload_and_release_lifecycle(
    user: &mut UserQuotaState,
    assets: &Vec<u64>,
    policy: QuotaPolicy,
)
    requires
        spec_user_wf(*old(user)),
        spec_upload_allowed(*old(user), assets@, policy),
    ensures
        spec_user_wf(*final(user)),
        *final(user) == *old(user),
{
    let initial_used = user.used_bytes;
    let commit_res = commit_upload(user, assets, policy);
    assert(commit_res.is_ok());
    let new_used = match commit_res {
        Ok(v) => v,
        Err(_) => {
            assert(false);
            0
        }
    };
    let freed = new_used - initial_used;
    let release_res = release_quota(user, freed);
    assert(release_res.is_ok());
}

} // verus!

fn main() {}
