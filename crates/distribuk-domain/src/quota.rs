use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::value_objects::{ByteSize, Email, UserId};

/// Default single asset size limit: 50 MiB.
pub const DEFAULT_MAX_SINGLE_ASSET_BYTES: u64 = 52_428_800;
/// Default asset group bundle size limit: 200 MiB.
pub const DEFAULT_MAX_GROUP_BYTES: u64 = 209_715_200;
/// Default per-user total storage quota: 1 GiB.
pub const DEFAULT_USER_QUOTA_BYTES: u64 = 1_073_741_824;

/// System-wide quota limits loaded from configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaConfig {
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub default_user_quota_bytes: u64,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            max_single_asset_bytes: DEFAULT_MAX_SINGLE_ASSET_BYTES,
            max_group_bytes: DEFAULT_MAX_GROUP_BYTES,
            default_user_quota_bytes: DEFAULT_USER_QUOTA_BYTES,
        }
    }
}

/// Snapshot of a user's current storage utilization and applicable limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserQuotaStatus {
    pub user_id: UserId,
    pub email: Email,
    pub used_bytes: u64,
    pub limit_bytes: u64,
    pub remaining_bytes: u64,
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub is_custom_override: bool,
}

/// Per-user quota override record managed by administrators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaOverride {
    pub email: Email,
    pub limit_bytes: u64,
}

/// Pure, overflow-safe quota invariant validators (mirrored in formal Verus proofs).
pub struct QuotaPolicy;

impl QuotaPolicy {
    /// Checks that a single asset is non-empty and fits within `max_single_asset_bytes`.
    pub fn check_single_asset(size_bytes: u64, config: &QuotaConfig) -> Result<(), DomainError> {
        if size_bytes == 0 {
            return Err(DomainError::Validation(
                "asset cannot be empty (0 bytes)".into(),
            ));
        }
        if size_bytes > config.max_single_asset_bytes {
            return Err(DomainError::SingleAssetTooLarge {
                size_bytes,
                max_bytes: config.max_single_asset_bytes,
            });
        }
        Ok(())
    }

    /// Checks that adding `added_bytes` to an existing group does not overflow or exceed `max_group_bytes`.
    pub fn check_group_addition(
        current_group_bytes: u64,
        added_bytes: u64,
        config: &QuotaConfig,
    ) -> Result<u64, DomainError> {
        let total = ByteSize::new(current_group_bytes)
            .checked_add(ByteSize::new(added_bytes))
            .map_err(|_| DomainError::GroupQuotaExceeded {
                current_bytes: current_group_bytes,
                added_bytes,
                max_bytes: config.max_group_bytes,
            })?
            .as_u64();

        if total > config.max_group_bytes {
            return Err(DomainError::GroupQuotaExceeded {
                current_bytes: current_group_bytes,
                added_bytes,
                max_bytes: config.max_group_bytes,
            });
        }
        Ok(total)
    }

    /// Computes total size of a set of group member assets with overflow checking against `max_group_bytes`.
    pub fn check_group_total(asset_sizes: &[u64], config: &QuotaConfig) -> Result<u64, DomainError> {
        let mut running = 0u64;
        for &size in asset_sizes {
            running = Self::check_group_addition(running, size, config)?;
        }
        Ok(running)
    }

    /// Checks that adding `added_bytes` to a user's current storage does not overflow or exceed `effective_user_limit`.
    pub fn check_user_quota(
        used_bytes: u64,
        added_bytes: u64,
        effective_user_limit: u64,
    ) -> Result<u64, DomainError> {
        let next_total = ByteSize::new(used_bytes)
            .checked_add(ByteSize::new(added_bytes))
            .map_err(|_| DomainError::UserQuotaExceeded {
                used_bytes,
                added_bytes,
                limit_bytes: effective_user_limit,
            })?
            .as_u64();

        if next_total > effective_user_limit {
            return Err(DomainError::UserQuotaExceeded {
                used_bytes,
                added_bytes,
                limit_bytes: effective_user_limit,
            });
        }
        Ok(next_total)
    }

    /// Evaluates all three upload invariants in strict order:
    /// 1. Single asset size limit
    /// 2. Optional group bundle size limit
    /// 3. Effective per-user total storage quota
    pub fn check_upload(
        asset_size: u64,
        current_group_bytes: Option<u64>,
        user_used_bytes: u64,
        effective_user_limit: u64,
        config: &QuotaConfig,
    ) -> Result<(), DomainError> {
        Self::check_single_asset(asset_size, config)?;
        if let Some(group_bytes) = current_group_bytes {
            Self::check_group_addition(group_bytes, asset_size, config)?;
        }
        Self::check_user_quota(user_used_bytes, asset_size, effective_user_limit)?;
        Ok(())
    }

    /// Safely sums a slice of asset sizes, returning `ArithmeticOverflow` on `u64` overflow.
    pub fn sum_bytes(sizes: &[u64]) -> Result<u64, DomainError> {
        let mut total = ByteSize::ZERO;
        for &size in sizes {
            total = total.checked_add(ByteSize::new(size))?;
        }
        Ok(total.as_u64())
    }

    /// Builds a `UserQuotaStatus` projection from current usage and optional custom override.
    pub fn compute_status(
        user_id: UserId,
        email: Email,
        used_bytes: u64,
        custom_override_bytes: Option<u64>,
        config: &QuotaConfig,
    ) -> UserQuotaStatus {
        let limit_bytes = custom_override_bytes.unwrap_or(config.default_user_quota_bytes);
        UserQuotaStatus {
            user_id,
            email,
            used_bytes,
            limit_bytes,
            remaining_bytes: limit_bytes.saturating_sub(used_bytes),
            max_single_asset_bytes: config.max_single_asset_bytes,
            max_group_bytes: config.max_group_bytes,
            is_custom_override: custom_override_bytes.is_some(),
        }
    }
}
