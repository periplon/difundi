use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use distribuk_domain::{
    Asset, AssetGroup, AssetId, AuditActor, AuditEntryDraft, AuditEventType, AuditOutcome,
    AuthenticatedPrincipal, GroupId, QuotaConfig, QuotaPolicy, SafeFilename, ShareTarget,
};

use crate::error::{AppResult, ApplicationError};
use crate::ports::{
    AuditLogPort, BlobStoragePort, BlockingExecutorPort, ClockPort, CryptoPort, IdGeneratorPort,
    InlineBlockingExecutor, MetadataStorePort, run_blocking_task,
};
use crate::use_cases::{
    AssetUseCases, CreateGroupCommand, DownloadedFile, GroupWithAssets, UpdateGroupCommand,
    UploadAssetCommand,
};

/// Application service orchestrating digital asset uploads, PQ encryption at rest,
/// quota enforcement, and asset group management.
pub struct AssetService {
    metadata: Arc<dyn MetadataStorePort>,
    blobs: Arc<dyn BlobStoragePort>,
    crypto: Arc<dyn CryptoPort>,
    audit: Arc<dyn AuditLogPort>,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdGeneratorPort>,
    blocking: Arc<dyn BlockingExecutorPort>,
    quota_config: QuotaConfig,
}

impl AssetService {
    pub fn new(
        metadata: Arc<dyn MetadataStorePort>,
        blobs: Arc<dyn BlobStoragePort>,
        crypto: Arc<dyn CryptoPort>,
        audit: Arc<dyn AuditLogPort>,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdGeneratorPort>,
        quota_config: QuotaConfig,
    ) -> Self {
        Self {
            metadata,
            blobs,
            crypto,
            audit,
            clock,
            ids,
            blocking: Arc::new(InlineBlockingExecutor),
            quota_config,
        }
    }

    pub fn with_blocking_executor(mut self, blocking: Arc<dyn BlockingExecutorPort>) -> Self {
        self.blocking = blocking;
        self
    }

    async fn detach_asset_from_old_group(
        &self,
        owner_id: distribuk_domain::UserId,
        asset_id: AssetId,
        asset_size_bytes: u64,
        old_group_id: GroupId,
        new_group_id: GroupId,
        now: chrono::DateTime<chrono::Utc>,
    ) -> AppResult<()> {
        if old_group_id == new_group_id {
            return Ok(());
        }
        if let Some(mut old_group) = self.metadata.get_group(old_group_id).await?
            && old_group.owner_id == owner_id
            && old_group.asset_ids.contains(&asset_id)
        {
            old_group.asset_ids.retain(|id| *id != asset_id);
            old_group.total_size_bytes = old_group.total_size_bytes.saturating_sub(asset_size_bytes);
            old_group.updated_at = now;
            self.metadata.put_group(&old_group).await?;
        }
        Ok(())
    }

    async fn compute_user_used_bytes(&self, owner_id: distribuk_domain::UserId) -> AppResult<u64> {
        let assets = self.metadata.list_assets_by_owner(owner_id).await?;
        let sizes: Vec<u64> = assets
            .iter()
            .filter(|a| !a.is_deleted())
            .map(|a| a.size_bytes)
            .collect();
        Ok(QuotaPolicy::sum_bytes(&sizes)?)
    }

    async fn effective_user_limit(&self, email: &distribuk_domain::Email) -> AppResult<u64> {
        Ok(self
            .metadata
            .get_quota_override(email)
            .await?
            .unwrap_or(self.quota_config.default_user_quota_bytes))
    }

    async fn load_owned_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
    ) -> AppResult<Asset> {
        let asset = self
            .metadata
            .get_asset(asset_id)
            .await?
            .filter(|a| !a.is_deleted())
            .ok_or_else(|| ApplicationError::NotFound(format!("asset {asset_id}")))?;
        if asset.owner_id != caller.user_id {
            return Err(ApplicationError::Forbidden(
                "you do not own this asset".into(),
            ));
        }
        Ok(asset)
    }

    async fn load_owned_group(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: GroupId,
    ) -> AppResult<AssetGroup> {
        let group = self
            .metadata
            .get_group(group_id)
            .await?
            .ok_or_else(|| ApplicationError::NotFound(format!("group {group_id}")))?;
        if group.owner_id != caller.user_id {
            return Err(ApplicationError::Forbidden(
                "you do not own this group".into(),
            ));
        }
        Ok(group)
    }

    fn deduplicate_asset_ids(ids: Vec<AssetId>) -> Vec<AssetId> {
        let mut seen = HashSet::new();
        ids.into_iter().filter(|id| seen.insert(*id)).collect()
    }

    async fn resolve_owned_group_assets(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_ids: &[AssetId],
    ) -> AppResult<(Vec<Asset>, u64)> {
        let mut resolved = Vec::with_capacity(asset_ids.len());
        let mut sizes = Vec::with_capacity(asset_ids.len());
        for &aid in asset_ids {
            let asset = self.load_owned_asset(caller, aid).await?;
            sizes.push(asset.size_bytes);
            resolved.push(asset);
        }
        let total_size = QuotaPolicy::check_group_total(&sizes, &self.quota_config)?;
        Ok((resolved, total_size))
    }

    async fn revoke_shares_for_target(
        &self,
        owner_id: distribuk_domain::UserId,
        target: &ShareTarget,
        reason: &str,
    ) -> AppResult<()> {
        let now = self.clock.now();
        let shares = self.metadata.list_shares_by_owner(owner_id).await?;
        for share in shares {
            if &share.target == target && share.revoked_at.is_none() {
                let reason_owned = reason.to_owned();
                let _ = self
                    .metadata
                    .update_share_atomic(
                        share.id,
                        Box::new(move |s| {
                            if s.revoked_at.is_none() {
                                s.revoked_at = Some(now);
                                s.revoked_reason = Some(reason_owned);
                            }
                            Ok(())
                        }),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl AssetUseCases for AssetService {
    async fn upload_asset(&self, cmd: UploadAssetCommand) -> AppResult<Asset> {
        let filename = SafeFilename::parse(&cmd.raw_filename)?;
        let content_type = Asset::sanitize_content_type(cmd.content_type.as_deref());
        let size_bytes = cmd.bytes.len() as u64;
        QuotaPolicy::check_single_asset(size_bytes, &self.quota_config)?;

        let asset = {
            let _quota_lock = self
                .metadata
                .acquire_user_quota_lock(cmd.caller.user_id)
                .await?;

            let mut target_group = match cmd.group_id {
                Some(gid) => Some(self.load_owned_group(&cmd.caller, gid).await?),
                None => None,
            };

            let used_bytes = self.compute_user_used_bytes(cmd.caller.user_id).await?;
            let effective_limit = self.effective_user_limit(&cmd.caller.email).await?;

            QuotaPolicy::check_upload(
                size_bytes,
                target_group.as_ref().map(|g| g.total_size_bytes),
                used_bytes,
                effective_limit,
                &self.quota_config,
            )?;

            let asset_id = AssetId::from_uuid(self.ids.new_uuid());
            let crypto = Arc::clone(&self.crypto);
            let plaintext_bytes = cmd.bytes;
            let aad = format!("blob:{asset_id}");
            let (sha256, encrypted_bytes) =
                run_blocking_task(self.blocking.as_ref(), move || {
                    let sha = crypto.sha256_hex(&plaintext_bytes);
                    let enc = crypto.encrypt_envelope(&plaintext_bytes, aad.as_bytes())?;
                    Ok((sha, enc))
                })
                .await?;
            let encrypted_size_bytes = encrypted_bytes.len() as u64;
            let blob_key = format!("blobs/{}/{}.blob.enc", cmd.caller.user_id, asset_id);

            self.blobs.put_blob(&blob_key, encrypted_bytes).await?;

            let now = self.clock.now();
            let asset = Asset {
                id: asset_id,
                owner_id: cmd.caller.user_id,
                group_id: cmd.group_id,
                filename,
                content_type,
                size_bytes,
                encrypted_size_bytes,
                sha256,
                blob_key: blob_key.clone(),
                created_at: now,
                deleted_at: None,
            };

            if let Err(err) = self.metadata.put_asset(&asset).await {
                let _ = self.blobs.delete_blob(&blob_key).await;
                return Err(err);
            }

            if let Some(ref mut group) = target_group {
                group.asset_ids.push(asset.id);
                group.total_size_bytes = QuotaPolicy::check_group_addition(
                    group.total_size_bytes,
                    asset.size_bytes,
                    &self.quota_config,
                )?;
                group.updated_at = now;
                self.metadata.put_group(group).await?;
            }

            asset
        };

        let mut audit_meta = BTreeMap::new();
        audit_meta.insert("filename".into(), asset.filename.as_str().to_owned());
        audit_meta.insert("size_bytes".into(), asset.size_bytes.to_string());
        audit_meta.insert("sha256".into(), asset.sha256.as_str().to_owned());
        audit_meta.insert("blob_backend".into(), self.blobs.backend_name().to_owned());
        if let Some(gid) = asset.group_id {
            audit_meta.insert("group_id".into(), gid.to_string());
        }

        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AssetUploaded,
                actor: AuditActor {
                    user_id: Some(cmd.caller.user_id),
                    email: Some(cmd.caller.email),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("asset".into()),
                target_id: Some(asset.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: audit_meta,
            })
            .await?;

        Ok(asset)
    }

    async fn list_assets(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: Option<GroupId>,
    ) -> AppResult<Vec<Asset>> {
        let mut assets: Vec<Asset> = self
            .metadata
            .list_assets_by_owner(caller.user_id)
            .await?
            .into_iter()
            .filter(|a| !a.is_deleted())
            .filter(|a| match group_id {
                Some(gid) => a.group_id == Some(gid),
                None => true,
            })
            .collect();
        assets.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(assets)
    }

    async fn get_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
    ) -> AppResult<Asset> {
        self.load_owned_asset(caller, asset_id).await
    }

    async fn download_own_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
    ) -> AppResult<DownloadedFile> {
        let asset = self.load_owned_asset(caller, asset_id).await?;
        let encrypted = self.blobs.get_blob(&asset.blob_key).await?;
        let crypto = Arc::clone(&self.crypto);
        let aad = format!("blob:{}", asset.id);
        let expected_sha = asset.sha256.clone();
        let aid = asset.id;
        let plaintext = run_blocking_task(self.blocking.as_ref(), move || {
            let pt = crypto.decrypt_envelope(&encrypted, aad.as_bytes())?;
            let computed = crypto.sha256_hex(&pt);
            if computed != expected_sha {
                return Err(ApplicationError::IntegrityMismatch(format!(
                    "SHA-256 mismatch for asset {aid}"
                )));
            }
            Ok(pt)
        })
        .await?;
        Ok(DownloadedFile {
            filename: asset.filename.as_str().to_owned(),
            content_type: asset.content_type,
            sha256: asset.sha256,
            bytes: plaintext,
        })
    }

    async fn delete_asset(
        &self,
        caller: &AuthenticatedPrincipal,
        asset_id: AssetId,
        client_ip: Option<&str>,
    ) -> AppResult<()> {
        let deleted_filename = {
            let _quota_lock = self.metadata.acquire_user_quota_lock(caller.user_id).await?;
            let asset = self.load_owned_asset(caller, asset_id).await?;

            // Remove asset from any groups owned by this user and recalculate group sizes.
            let groups = self.metadata.list_groups_by_owner(caller.user_id).await?;
            let now = self.clock.now();
            for mut group in groups {
                if group.asset_ids.contains(&asset_id) {
                    group.asset_ids.retain(|id| *id != asset_id);
                    group.total_size_bytes = group.total_size_bytes.saturating_sub(asset.size_bytes);
                    group.updated_at = now;
                    self.metadata.put_group(&group).await?;
                }
            }

            // Revoke any active shares targeting this single asset.
            self.revoke_shares_for_target(
                caller.user_id,
                &ShareTarget::single_asset(asset_id),
                "Underlying asset deleted by owner",
            )
            .await?;

            self.blobs.delete_blob(&asset.blob_key).await?;
            self.metadata.delete_asset(asset_id).await?;
            asset.filename.as_str().to_owned()
        };

        let mut meta = BTreeMap::new();
        meta.insert("filename".into(), deleted_filename);
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::AssetDeleted,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("asset".into()),
                target_id: Some(asset_id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(())
    }

    async fn create_group(&self, cmd: CreateGroupCommand) -> AppResult<AssetGroup> {
        let name = AssetGroup::validate_name(&cmd.name)?;
        let description = AssetGroup::validate_description(cmd.description.as_deref())?;
        let dedup_ids = Self::deduplicate_asset_ids(cmd.asset_ids);

        let group = {
            let _quota_lock = self
                .metadata
                .acquire_user_quota_lock(cmd.caller.user_id)
                .await?;

            let (assets, total_size_bytes) = self
                .resolve_owned_group_assets(&cmd.caller, &dedup_ids)
                .await?;
            let now = self.clock.now();
            let group_id = GroupId::from_uuid(self.ids.new_uuid());

            let group = AssetGroup {
                id: group_id,
                owner_id: cmd.caller.user_id,
                name,
                description,
                asset_ids: dedup_ids,
                total_size_bytes,
                created_at: now,
                updated_at: now,
            };
            self.metadata.put_group(&group).await?;

            for mut asset in assets {
                if let Some(old_gid) = asset.group_id {
                    self.detach_asset_from_old_group(
                        cmd.caller.user_id,
                        asset.id,
                        asset.size_bytes,
                        old_gid,
                        group_id,
                        now,
                    )
                    .await?;
                }
                asset.group_id = Some(group_id);
                self.metadata.put_asset(&asset).await?;
            }

            group
        };

        let mut meta = BTreeMap::new();
        meta.insert("name".into(), group.name.clone());
        meta.insert("asset_count".into(), group.asset_ids.len().to_string());
        meta.insert("total_size_bytes".into(), group.total_size_bytes.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::GroupCreated,
                actor: AuditActor {
                    user_id: Some(cmd.caller.user_id),
                    email: Some(cmd.caller.email),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("group".into()),
                target_id: Some(group.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(group)
    }

    async fn update_group(&self, cmd: UpdateGroupCommand) -> AppResult<AssetGroup> {
        let name = AssetGroup::validate_name(&cmd.name)?;
        let description = AssetGroup::validate_description(cmd.description.as_deref())?;
        let dedup_ids = Self::deduplicate_asset_ids(cmd.asset_ids);

        let updated = {
            let _quota_lock = self
                .metadata
                .acquire_user_quota_lock(cmd.caller.user_id)
                .await?;

            let mut existing = self.load_owned_group(&cmd.caller, cmd.group_id).await?;
            let old_ids: HashSet<AssetId> = existing.asset_ids.iter().copied().collect();
            let new_ids_set: HashSet<AssetId> = dedup_ids.iter().copied().collect();

            let (new_assets, total_size_bytes) = self
                .resolve_owned_group_assets(&cmd.caller, &dedup_ids)
                .await?;

            existing.name = name;
            existing.description = description;
            existing.asset_ids = dedup_ids;
            existing.total_size_bytes = total_size_bytes;
            existing.updated_at = self.clock.now();
            self.metadata.put_group(&existing).await?;

            // Clear group_id on removed assets
            for removed_id in old_ids.difference(&new_ids_set) {
                if let Some(mut asset) = self.metadata.get_asset(*removed_id).await?
                    && asset.group_id == Some(cmd.group_id)
                {
                    asset.group_id = None;
                    self.metadata.put_asset(&asset).await?;
                }
            }
            // Set group_id on current member assets (detaching from any other prior group)
            let updated_now = existing.updated_at;
            for mut asset in new_assets {
                if let Some(old_gid) = asset.group_id {
                    self.detach_asset_from_old_group(
                        cmd.caller.user_id,
                        asset.id,
                        asset.size_bytes,
                        old_gid,
                        cmd.group_id,
                        updated_now,
                    )
                    .await?;
                }
                if asset.group_id != Some(cmd.group_id) {
                    asset.group_id = Some(cmd.group_id);
                    self.metadata.put_asset(&asset).await?;
                }
            }

            existing
        };

        let mut meta = BTreeMap::new();
        meta.insert("name".into(), updated.name.clone());
        meta.insert("asset_count".into(), updated.asset_ids.len().to_string());
        meta.insert(
            "total_size_bytes".into(),
            updated.total_size_bytes.to_string(),
        );
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::GroupUpdated,
                actor: AuditActor {
                    user_id: Some(cmd.caller.user_id),
                    email: Some(cmd.caller.email),
                    ip_hash: cmd.client_ip.as_deref().map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("group".into()),
                target_id: Some(updated.id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(updated)
    }

    async fn list_groups(&self, caller: &AuthenticatedPrincipal) -> AppResult<Vec<AssetGroup>> {
        let mut groups = self.metadata.list_groups_by_owner(caller.user_id).await?;
        groups.sort_by_key(|g| std::cmp::Reverse(g.created_at));
        Ok(groups)
    }

    async fn get_group(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: GroupId,
    ) -> AppResult<GroupWithAssets> {
        let group = self.load_owned_group(caller, group_id).await?;
        let mut assets = Vec::with_capacity(group.asset_ids.len());
        for &aid in &group.asset_ids {
            if let Some(asset) = self.metadata.get_asset(aid).await?
                && !asset.is_deleted()
            {
                assets.push(asset);
            }
        }
        Ok(GroupWithAssets { group, assets })
    }

    async fn delete_group(
        &self,
        caller: &AuthenticatedPrincipal,
        group_id: GroupId,
        delete_assets: bool,
        client_ip: Option<&str>,
    ) -> AppResult<()> {
        let group_name = {
            let _quota_lock = self.metadata.acquire_user_quota_lock(caller.user_id).await?;
            let group = self.load_owned_group(caller, group_id).await?;

            self.revoke_shares_for_target(
                caller.user_id,
                &ShareTarget::asset_group(group_id),
                "Underlying asset group deleted by owner",
            )
            .await?;

            for &aid in &group.asset_ids {
                if let Some(mut asset) = self.metadata.get_asset(aid).await?
                    && asset.owner_id == caller.user_id
                {
                    if delete_assets {
                        self.revoke_shares_for_target(
                            caller.user_id,
                            &ShareTarget::single_asset(aid),
                            "Underlying asset deleted with group",
                        )
                        .await?;
                        self.blobs.delete_blob(&asset.blob_key).await?;
                        self.metadata.delete_asset(aid).await?;
                    } else if asset.group_id == Some(group_id) {
                        asset.group_id = None;
                        self.metadata.put_asset(&asset).await?;
                    }
                }
            }

            self.metadata.delete_group(group_id).await?;
            group.name
        };

        let mut meta = BTreeMap::new();
        meta.insert("name".into(), group_name);
        meta.insert("delete_assets".into(), delete_assets.to_string());
        self.audit
            .append(AuditEntryDraft {
                event_type: AuditEventType::GroupDeleted,
                actor: AuditActor {
                    user_id: Some(caller.user_id),
                    email: Some(caller.email.clone()),
                    ip_hash: client_ip.map(|ip| self.crypto.hash_ip(ip)),
                },
                target_type: Some("group".into()),
                target_id: Some(group_id.to_string()),
                outcome: AuditOutcome::Success,
                metadata: meta,
            })
            .await?;

        Ok(())
    }
}
