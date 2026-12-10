/**
 * Difundi Authenticated Dashboard.
 * 4 focused views (Hick's Law):
 *   1. Assets & Groups
 *   2. Shares
 *   3. Audit Log
 *   4. Quota & Security (including Admin Quota Overrides + Dev Email Outbox Preview)
 */

import * as api from './api.js';
import { createQrSvgElement, generateQrSvgString } from './qr.js';
import {
  el,
  clear,
  icon,
  brandEmblem,
  formatBytes,
  formatDateTime,
  formatDateTimeShort,
  formatCountdown,
  formatDurationSeconds,
  truncateHash,
  toLocalDatetimeInputValue,
  validateEmail,
  validateDomain,
  normalizeLifecycle,
  describeAccessPolicy,
  extractShareTarget,
  getShareUrl,
  formatEventTypeLabel,
  copyToClipboard,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  registerCountdown,
  clearAllCountdowns,
  announce,
} from './utils.js';

const AUDIT_EVENT_TYPES = [
  'user_logged_in',
  'user_logged_out',
  'asset_uploaded',
  'asset_downloaded',
  'asset_deleted',
  'group_created',
  'group_updated',
  'group_deleted',
  'share_created',
  'share_revoked',
  'share_expired',
  'share_accessed',
  'unauthorized_access_attempt',
  'passphrase_failed',
  'quota_override_updated',
  'audit_log_verified',
  'audit_log_exported',
];

const DEFAULT_CONFIG = {
  max_single_asset_bytes: 52_428_800,
  max_group_bytes: 209_715_200,
  default_user_quota_bytes: 1_073_741_824,
  email_capture_enabled: false,
};

export async function renderDashboard(root, { user, publicConfig, health, onSignedOut }) {
  clearAllCountdowns();

  const state = {
    tab: resolveInitialTab(),
    user,
    config: { ...DEFAULT_CONFIG, ...(publicConfig || {}) },
    health: health || {
      status: 'ok',
      version: '0.1.0',
      blob_backend: 'local_fs',
      email_provider: 'noop',
      pq_kem: 'ML-KEM-1024+X25519',
      pq_sig: 'ML-DSA-65',
    },
    quota: null,
    assets: [],
    groups: [],
    shares: [],
    // Filters & view state
    assetSearch: '',
    assetGroupFilter: '',
    uploadGroupId: '',
    uploads: [], // { id, name, size, percent, status, error, abort }
    shareFilter: 'all',
    shareSearch: '',
    // Audit state
    auditEntries: [],
    auditTotal: 0,
    auditSignerKeyId: '',
    auditLimit: 25,
    auditOffset: 0,
    auditEventType: '',
    auditSearch: '',
    auditVerify: null,
    auditVerifying: false,
    auditLoading: false,
    expandedAuditSeq: null,
    // Admin & Dev outbox
    adminOverrides: [],
    adminLoading: false,
    devEmails: [],
    devEmailsLoading: false,
    expandedEmailIdx: null,
    loadingCore: true,
  };

  function resolveInitialTab() {
    const hash = (window.location.hash || '').replace(/^#\/?/, '').toLowerCase();
    if (['assets', 'shares', 'audit', 'security'].includes(hash)) return hash;
    return 'assets';
  }

  function setTab(nextTab) {
    if (state.tab === nextTab) return;
    state.tab = nextTab;
    try {
      window.history.replaceState(null, '', `#${nextTab}`);
    } catch {
      // ignore
    }
    if (nextTab === 'audit') {
      loadAuditData();
    } else if (nextTab === 'security') {
      loadSecurityExtras();
    }
    render();
    announce(`Switched to ${tabTitle(nextTab)} tab`);
  }

  function tabTitle(tab) {
    switch (tab) {
      case 'assets': return 'Assets & Groups';
      case 'shares': return 'Shares';
      case 'audit': return 'Audit Log';
      case 'security': return 'Quota & Security';
      default: return 'Dashboard';
    }
  }

  let auditVerifyInFlight = null;

  function ensureAuditVerified() {
    if (state.auditVerify) return Promise.resolve(state.auditVerify);
    if (!auditVerifyInFlight) {
      auditVerifyInFlight = api.verifyAudit()
        .then((res) => {
          if (res) state.auditVerify = res;
          return res;
        })
        .catch(() => null)
        .finally(() => {
          auditVerifyInFlight = null;
        });
    }
    return auditVerifyInFlight;
  }

  async function refreshCoreData({ silent = false } = {}) {
    if (!silent) {
      state.loadingCore = true;
      render();
    }
    const [quotaRes, assetsRes, groupsRes, sharesRes, verifyRes] = await Promise.allSettled([
      api.getQuota(),
      api.listAssets(),
      api.listGroups(),
      api.listShares(),
      ensureAuditVerified(),
    ]);

    if (quotaRes.status === 'fulfilled' && quotaRes.value) state.quota = quotaRes.value;
    if (assetsRes.status === 'fulfilled' && assetsRes.value) {
      state.assets = Array.isArray(assetsRes.value.assets) ? assetsRes.value.assets : [];
    }
    if (groupsRes.status === 'fulfilled' && groupsRes.value) {
      state.groups = Array.isArray(groupsRes.value.groups) ? groupsRes.value.groups : [];
    }
    if (sharesRes.status === 'fulfilled' && sharesRes.value) {
      state.shares = Array.isArray(sharesRes.value.shares) ? sharesRes.value.shares : [];
    }
    if (verifyRes.status === 'fulfilled' && verifyRes.value) {
      state.auditVerify = verifyRes.value;
    }
    state.loadingCore = false;

    if (state.tab === 'audit') {
      loadAuditData();
    } else if (state.tab === 'security') {
      loadSecurityExtras();
    }

    render();
  }

  async function loadAuditData() {
    state.auditLoading = true;
    render();
    try {
      let listData = await api.listAudit({
        limit: state.auditLimit,
        offset: state.auditOffset,
        event_type: state.auditEventType,
      });
      const latestTotal = Number(listData.total ?? (Array.isArray(listData.entries) ? listData.entries.length : 0));
      const verifiedLast = Number(state.auditVerify?.last_sequence ?? 0);
      if (!state.auditVerify || (state.auditEventType === '' && state.auditOffset === 0 && latestTotal > verifiedLast)) {
        try {
          state.auditVerify = await api.verifyAudit();
          listData = await api.listAudit({
            limit: state.auditLimit,
            offset: state.auditOffset,
            event_type: state.auditEventType,
          });
        } catch {
          // Preserve existing verification state if re-verify fails transiently
        }
      }
      state.auditEntries = Array.isArray(listData.entries) ? listData.entries : [];
      state.auditTotal = Number(listData.total ?? state.auditEntries.length);
      state.auditSignerKeyId = listData.signer_key_id || state.auditSignerKeyId;
    } catch (err) {
      showToast(err?.message || 'Failed to load audit log', 'danger');
    } finally {
      state.auditLoading = false;
      render();
    }
  }

  async function reverifyAuditChain() {
    state.auditVerifying = true;
    render();
    try {
      state.auditVerify = await api.verifyAudit();
      if (state.auditVerify?.valid) {
        showToast(`Audit chain verified (${state.auditVerify.entries_verified} entries · ML-DSA-65)`, 'success');
      } else {
        showToast('Audit chain verification detected an issue!', 'danger');
      }
      // Refresh audit list since AuditVerified event was appended
      const listData = await api.listAudit({
        limit: state.auditLimit,
        offset: state.auditOffset,
        event_type: state.auditEventType,
      });
      state.auditEntries = Array.isArray(listData.entries) ? listData.entries : [];
      state.auditTotal = Number(listData.total ?? state.auditEntries.length);
    } catch (err) {
      showToast(err.message || 'Verification failed', 'danger');
    } finally {
      state.auditVerifying = false;
      render();
    }
  }

  async function loadSecurityExtras() {
    const tasks = [
      api.getQuota().then((q) => { state.quota = q; }).catch(() => {}),
      api.getHealth().then((h) => { state.health = h; }).catch(() => {}),
      ensureAuditVerified(),
    ];
    if (state.user?.is_admin) {
      state.adminLoading = true;
      tasks.push(
        api.listAdminQuotas()
          .then((res) => {
            state.adminOverrides = Array.isArray(res?.overrides) ? res.overrides : [];
          })
          .catch((err) => showToast(err.message || 'Failed to load quota overrides', 'danger'))
          .finally(() => { state.adminLoading = false; }),
      );
    }
    if (state.user?.is_admin && state.config.email_capture_enabled) {
      state.devEmailsLoading = true;
      tasks.push(
        api.listDevEmails()
          .then((res) => {
            state.devEmails = Array.isArray(res?.emails) ? res.emails : [];
          })
          .catch(() => {})
          .finally(() => { state.devEmailsLoading = false; }),
      );
    }
    render();
    await Promise.all(tasks);
    render();
  }

  // =========================================================================
  // Helpers for looking up asset/group names
  // =========================================================================

  function getGroupName(groupId) {
    if (!groupId) return null;
    const g = state.groups.find((item) => item.id === groupId);
    return g ? g.name : null;
  }

  function getAssetById(assetId) {
    return state.assets.find((item) => item.id === assetId) || null;
  }

  function getGroupById(groupId) {
    return state.groups.find((item) => item.id === groupId) || null;
  }

  function effectiveLimits() {
    return {
      maxSingle: state.quota?.max_single_asset_bytes ?? state.config.max_single_asset_bytes,
      maxGroup: state.quota?.max_group_bytes ?? state.config.max_group_bytes,
      userLimit: state.quota?.limit_bytes ?? state.config.default_user_quota_bytes,
      userUsed: state.quota?.used_bytes ?? 0,
      userRemaining:
        state.quota?.remaining_bytes ??
        Math.max(0, (state.config.default_user_quota_bytes || 0) - 0),
    };
  }

  // =========================================================================
  // Upload Flow (Client-Side Pre-flight + Real-Time XHR Progress)
  // =========================================================================

  async function handleFilesSelected(fileList) {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    const limits = effectiveLimits();
    const targetGroupId = state.uploadGroupId || null;
    const targetGroup = targetGroupId ? getGroupById(targetGroupId) : null;
    let runningRemaining = limits.userRemaining;
    let runningGroupSize = targetGroup ? Number(targetGroup.total_size_bytes || 0) : 0;

    for (const file of files) {
      // Pre-flight validation (Nielsen: Error Prevention)
      if (file.size === 0) {
        showToast(`"${file.name}" is empty (0 B) and cannot be uploaded.`, 'warning');
        continue;
      }
      if (file.size > limits.maxSingle) {
        showToast(
          `"${file.name}" (${formatBytes(file.size)}) exceeds the single-asset limit of ${formatBytes(limits.maxSingle)}.`,
          'danger',
        );
        continue;
      }
      if (file.size > runningRemaining) {
        showToast(
          `"${file.name}" (${formatBytes(file.size)}) exceeds your remaining quota (${formatBytes(runningRemaining)}).`,
          'danger',
        );
        continue;
      }
      if (targetGroup && runningGroupSize + file.size > limits.maxGroup) {
        showToast(
          `Adding "${file.name}" would exceed the group limit of ${formatBytes(limits.maxGroup)} for "${targetGroup.name}".`,
          'danger',
        );
        continue;
      }

      const uploadItem = {
        id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
        name: file.name,
        size: file.size,
        percent: 0,
        status: 'uploading',
        error: null,
        abort: null,
      };
      state.uploads.unshift(uploadItem);
      render();

      const { promise, abort } = api.uploadAssetWithProgress(file, {
        groupId: targetGroupId,
        onProgress: ({ percent }) => {
          uploadItem.percent = percent;
          updateUploadBarInPlace(uploadItem);
        },
      });
      uploadItem.abort = abort;

      try {
        await promise;
        uploadItem.percent = 100;
        uploadItem.status = 'done';
        runningRemaining = Math.max(0, runningRemaining - file.size);
        runningGroupSize += file.size;
        showToast(`Encrypted & stored "${file.name}"`, 'success');
      } catch (err) {
        uploadItem.status = err.code === 'ABORTED' ? 'cancelled' : 'error';
        uploadItem.error = err.message || 'Upload failed';
        if (err.code !== 'ABORTED') {
          showToast(uploadItem.error, 'danger');
        }
      }
      render();
    }

    await refreshCoreData({ silent: true });
    // Auto-clear completed items after a short moment
    window.setTimeout(() => {
      state.uploads = state.uploads.filter((u) => u.status === 'uploading' || u.status === 'error');
      render();
    }, 3000);
  }

  function updateUploadBarInPlace(uploadItem) {
    const fill = document.querySelector(`[data-upload-fill="${uploadItem.id}"]`);
    const label = document.querySelector(`[data-upload-pct="${uploadItem.id}"]`);
    if (fill) fill.style.width = `${uploadItem.percent}%`;
    if (label) label.textContent = `${uploadItem.percent}%`;
  }

  // =========================================================================
  // Modals: Group Create/Edit, Share Create, Share Ready / QR Code, Revoke
  // =========================================================================

  function openGroupModal(existingGroup = null) {
    const isEdit = Boolean(existingGroup);
    const limits = effectiveLimits();
    const selectedIds = new Set(existingGroup?.asset_ids || []);
    let nameVal = existingGroup?.name || '';
    let descVal = existingGroup?.description || '';
    let saving = false;

    const errorBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });

    const nameInput = el('input', {
      id: 'group-name-input',
      type: 'text',
      className: 'input',
      placeholder: 'e.g. Q4 Board Pack',
      maxlength: '120',
      required: true,
      value: nameVal,
    });

    const descInput = el('textarea', {
      id: 'group-desc-input',
      className: 'input textarea',
      rows: '2',
      maxlength: '1000',
      placeholder: 'Optional notes about this asset bundle…',
    });
    descInput.value = descVal;

    const meterBarFill = el('div', { className: 'progress-fill' });
    const meterText = el('span', { className: 'mono tabular' });
    const meterStatus = el('span', { className: 'caption-muted' });

    function computeSelectedBytes() {
      let sum = 0;
      for (const a of state.assets) {
        if (selectedIds.has(a.id)) sum += Number(a.size_bytes || 0);
      }
      return sum;
    }

    function updateGroupMeter() {
      const total = computeSelectedBytes();
      const pct = limits.maxGroup > 0 ? Math.min(100, (total / limits.maxGroup) * 100) : 0;
      const over = total > limits.maxGroup;
      meterBarFill.style.width = `${pct}%`;
      meterBarFill.className = `progress-fill ${over ? 'fill-danger' : pct > 80 ? 'fill-warning' : 'fill-primary'}`;
      meterText.textContent = `${formatBytes(total)} / ${formatBytes(limits.maxGroup)}`;
      meterStatus.textContent = over
        ? `Exceeds max group size by ${formatBytes(total - limits.maxGroup)}`
        : `${selectedIds.size} ${selectedIds.size === 1 ? 'asset' : 'assets'} selected`;
      meterStatus.className = over ? 'text-danger caption-strong' : 'caption-muted';
      submitBtn.disabled = saving || over;
    }

    const assetChecklist = el(
      'div',
      { className: 'asset-picker-list', role: 'group', 'aria-label': 'Select assets for group' },
      state.assets.length === 0
        ? el('p', { className: 'caption-muted pad-3' }, 'Upload assets first to bundle them into a group.')
        : state.assets.map((asset) => {
            const cbId = `grp-asset-${asset.id}`;
            const cb = el('input', {
              id: cbId,
              type: 'checkbox',
              checked: selectedIds.has(asset.id),
              onChange: () => {
                if (cb.checked) selectedIds.add(asset.id);
                else selectedIds.delete(asset.id);
                updateGroupMeter();
              },
            });
            return el(
              'label',
              { for: cbId, className: 'asset-picker-row' },
              cb,
              el(
                'span',
                { className: 'asset-picker-name truncate' },
                asset.filename,
              ),
              el('span', { className: 'mono tabular caption-muted' }, formatBytes(asset.size_bytes)),
            );
          }),
    );

    const submitBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      icon('folder', { size: 16 }),
      isEdit ? 'Save Group' : 'Create Group',
    );

    const form = el(
      'form',
      {
        id: 'group-modal-form',
        className: 'stack-4',
        onSubmit: async (e) => {
          e.preventDefault();
          if (saving) return;
          const trimmedName = nameInput.value.trim();
          if (!trimmedName) {
            errorBanner.textContent = 'Group name is required.';
            errorBanner.hidden = false;
            nameInput.focus();
            return;
          }
          if (computeSelectedBytes() > limits.maxGroup) {
            errorBanner.textContent = `Total selected size exceeds ${formatBytes(limits.maxGroup)}.`;
            errorBanner.hidden = false;
            return;
          }

          saving = true;
          submitBtn.disabled = true;
          errorBanner.hidden = true;

          try {
            const payload = {
              name: trimmedName,
              description: descInput.value.trim() || null,
              asset_ids: Array.from(selectedIds),
            };
            if (isEdit) {
              await api.updateGroup(existingGroup.id, payload);
              showToast(`Updated group "${trimmedName}"`, 'success');
            } else {
              await api.createGroup(payload);
              showToast(`Created group "${trimmedName}"`, 'success');
            }
            closeModal();
            await refreshCoreData({ silent: true });
          } catch (err) {
            saving = false;
            updateGroupMeter();
            errorBanner.textContent = err.message || 'Failed to save group.';
            errorBanner.hidden = false;
          }
        },
      },
      errorBanner,
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'group-name-input', className: 'field-label' }, 'Group Name'),
        nameInput,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'group-desc-input', className: 'field-label' }, 'Description (optional)'),
        descInput,
      ),
      el(
        'div',
        { className: 'field' },
        el(
          'div',
          { className: 'field-label-row' },
          el('span', { className: 'field-label' }, 'Group Size Budget'),
          meterText,
        ),
        el('div', { className: 'progress-track' }, meterBarFill),
        meterStatus,
      ),
      el(
        'div',
        { className: 'field' },
        el('span', { className: 'field-label' }, 'Select Assets'),
        assetChecklist,
      ),
    );

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() }, 'Cancel'),
      submitBtn,
    );

    // Wire footer submit button to form
    submitBtn.setAttribute('form', 'group-modal-form');

    updateGroupMeter();

    openModal({
      title: isEdit ? `Edit Group · ${existingGroup.name}` : 'Create Asset Group',
      subtitle: 'Bundle multiple encrypted assets into a single shareable collection with ZIP download support.',
      body: form,
      footer,
      size: 'md',
    });
  }

  function openQrModal(share, { newlyCreated = false } = {}) {
    const shareUrl = getShareUrl(share);
    const policy = describeAccessPolicy(share.access_policy, share.access_policy_type);
    const hasPass = Boolean(share.has_passphrase || share.requires_passphrase || share.passphrase_hash);
    const qrSvg = createQrSvgElement(shareUrl, { pixelSize: 220 });

    const downloadSvg = () => {
      const svgText = generateQrSvgString(shareUrl, { pixelSize: 320 });
      const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `difundi-share-qr-${(share.id || 'link').slice(0, 8)}.svg`;
      document.body.appendChild(a);
      a.click();
      window.setTimeout(() => {
        URL.revokeObjectURL(url);
        a.remove();
      }, 1000);
    };

    const body = el(
      'div',
      { className: 'qr-modal-body' },
      newlyCreated
        ? el(
            'div',
            { className: 'inline-alert inline-alert-success' },
            icon('checkCircle', { size: 18 }),
            el('span', null, 'Share link created and encrypted. Share the URL or QR code below with your recipients.'),
          )
        : null,
      el(
        'div',
        { className: 'qr-frame' },
        qrSvg,
      ),
      el(
        'div',
        { className: 'badge-row center-row' },
        el('span', { className: 'badge badge-neutral' }, icon(policy.icon, { size: 14 }), policy.label),
        hasPass ? el('span', { className: 'badge badge-pq' }, icon('key', { size: 14 }), 'Passphrase Protected') : null,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'qr-share-url', className: 'field-label' }, 'Share Link'),
        el(
          'div',
          { className: 'input-group' },
          el('input', {
            id: 'qr-share-url',
            type: 'text',
            className: 'input mono',
            value: shareUrl,
            readonly: true,
            onClick: (e) => e.target.select(),
          }),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-primary',
              onClick: () => copyToClipboard(shareUrl, 'Share link copied to clipboard'),
            },
            icon('copy', { size: 16 }),
            'Copy',
          ),
        ),
      ),
    );

    const footer = el(
      'div',
      { className: 'modal-actions spread' },
      el(
        'button',
        { type: 'button', className: 'btn btn-secondary', onClick: downloadSvg },
        icon('download', { size: 16 }),
        'Download QR SVG',
      ),
      el(
        'div',
        { className: 'btn-row' },
        el(
          'a',
          {
            href: shareUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'btn btn-secondary',
          },
          icon('external', { size: 16 }),
          'Open Portal',
        ),
        el('button', { type: 'button', className: 'btn btn-primary', onClick: () => closeModal() }, 'Done'),
      ),
    );

    openModal({
      title: newlyCreated ? 'Share Ready' : (share.title || 'Share Link & QR Code'),
      subtitle: 'Offline pure-SVG QR code — zero external services contacted.',
      body,
      footer,
      size: 'sm',
    });
  }

  function openCreateShareModal({ targetKind = 'asset', targetId = '' } = {}) {
    if (state.assets.length === 0 && state.groups.length === 0) {
      showToast('Upload at least one asset before creating a share.', 'warning');
      return;
    }

    let selectedKind = targetKind === 'group' && state.groups.length > 0 ? 'group' : (state.assets.length > 0 ? 'asset' : 'group');
    let selectedTargetId = targetId || (selectedKind === 'asset' ? state.assets[0]?.id : state.groups[0]?.id) || '';
    let policyType = 'public_link';
    let emailChips = [];
    let domainChips = [];
    let usePassphrase = false;
    let showPass = false;
    let expiryPreset = '24h';
    let burnAfterRead = false;
    let submitting = false;

    const errorBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });

    // Target selector controls
    const targetSelect = el('select', { id: 'share-target-select', className: 'input select' });
    const kindAssetBtn = el('button', {
      type: 'button',
      className: `seg-btn ${selectedKind === 'asset' ? 'active' : ''}`,
      disabled: state.assets.length === 0,
      onClick: () => {
        selectedKind = 'asset';
        selectedTargetId = state.assets[0]?.id || '';
        refreshTargetOptions();
      },
    }, icon('file', { size: 15 }), `Single Asset (${state.assets.length})`);

    const kindGroupBtn = el('button', {
      type: 'button',
      className: `seg-btn ${selectedKind === 'group' ? 'active' : ''}`,
      disabled: state.groups.length === 0,
      onClick: () => {
        selectedKind = 'group';
        selectedTargetId = state.groups[0]?.id || '';
        refreshTargetOptions();
      },
    }, icon('folder', { size: 15 }), `Asset Group (${state.groups.length})`);

    function refreshTargetOptions() {
      kindAssetBtn.classList.toggle('active', selectedKind === 'asset');
      kindGroupBtn.classList.toggle('active', selectedKind === 'group');
      clear(targetSelect);
      const list = selectedKind === 'asset' ? state.assets : state.groups;
      for (const item of list) {
        const label = selectedKind === 'asset'
          ? `${item.filename} (${formatBytes(item.size_bytes)})`
          : `${item.name} (${(item.asset_ids || []).length} files · ${formatBytes(item.total_size_bytes)})`;
        const opt = el('option', { value: item.id }, label);
        if (item.id === selectedTargetId) opt.selected = true;
        targetSelect.appendChild(opt);
      }
      if (!targetSelect.value && list[0]) {
        selectedTargetId = list[0].id;
        targetSelect.value = selectedTargetId;
      }
    }
    targetSelect.addEventListener('change', () => {
      selectedTargetId = targetSelect.value;
    });
    refreshTargetOptions();

    const titleInput = el('input', {
      id: 'share-title-input',
      type: 'text',
      className: 'input',
      maxlength: '120',
      placeholder: 'Optional label shown to recipients (e.g. Q4 Security Review)',
    });

    // Access Control (4 cards + interactive chip inputs for emails / domains)
    const policyOptions = [
      { id: 'public_link', title: 'Public Link', desc: 'Anyone with the secret link', icon: 'globe' },
      { id: 'authenticated_any', title: 'Any Signed-In User', desc: 'Requires Google sign-in', icon: 'user' },
      { id: 'specific_emails', title: 'Specific Emails', desc: 'Only listed email addresses', icon: 'mail' },
      { id: 'allowed_domains', title: 'Allowed Domains', desc: 'e.g. acme.com, partner.org', icon: 'users' },
    ];

    const emailPanel = el('div', { className: 'subpanel', hidden: true });
    const emailChipList = el('div', { className: 'chip-list' });
    const emailEntryInput = el('input', {
      id: 'share-email-input',
      type: 'text',
      className: 'input',
      placeholder: 'alice@example.com, bob@example.com (press Enter or comma)',
    });
    const emailValidationMsg = el('p', { className: 'field-error', hidden: true });

    const domainPanel = el('div', { className: 'subpanel', hidden: true });
    const domainChipList = el('div', { className: 'chip-list' });
    const domainEntryInput = el('input', {
      id: 'share-domain-input',
      type: 'text',
      className: 'input',
      placeholder: 'acme.com, partner.io (press Enter or comma)',
    });
    const domainValidationMsg = el('p', { className: 'field-error', hidden: true });

    function renderChips(listNode, items, onRemove, prefix = '') {
      clear(listNode);
      for (const item of items) {
        listNode.appendChild(
          el(
            'span',
            { className: 'chip mono' },
            el('span', null, `${prefix}${item}`),
            el(
              'button',
              {
                type: 'button',
                className: 'chip-remove',
                'aria-label': `Remove ${item}`,
                onClick: () => onRemove(item),
              },
              icon('x', { size: 13 }),
            ),
          ),
        );
      }
    }

    function commitEmailInput() {
      const raw = emailEntryInput.value.trim();
      if (!raw) return true;
      const parts = raw.split(/[\s,;]+/).filter(Boolean);
      const bad = [];
      for (const part of parts) {
        const valid = validateEmail(part);
        if (valid) {
          if (!emailChips.includes(valid)) emailChips.push(valid);
        } else {
          bad.push(part);
        }
      }
      if (bad.length > 0) {
        emailValidationMsg.textContent = `Invalid email address: ${bad.join(', ')}`;
        emailValidationMsg.hidden = false;
        emailEntryInput.value = bad.join(', ');
      } else {
        emailValidationMsg.hidden = true;
        emailEntryInput.value = '';
      }
      syncChips();
      return bad.length === 0;
    }

    function syncChips() {
      renderChips(emailChipList, emailChips, (val) => {
        emailChips = emailChips.filter((x) => x !== val);
        syncChips();
      });
      renderChips(domainChipList, domainChips, (val) => {
        domainChips = domainChips.filter((x) => x !== val);
        syncChips();
      }, '@');
    }

    function commitDomainInput() {
      const raw = domainEntryInput.value.trim();
      if (!raw) return true;
      const parts = raw.split(/[\s,;]+/).filter(Boolean);
      const bad = [];
      for (const part of parts) {
        const valid = validateDomain(part);
        if (valid) {
          if (!domainChips.includes(valid)) domainChips.push(valid);
        } else {
          bad.push(part);
        }
      }
      if (bad.length > 0) {
        domainValidationMsg.textContent = `Invalid domain: ${bad.join(', ')}`;
        domainValidationMsg.hidden = false;
        domainEntryInput.value = bad.join(', ');
      } else {
        domainValidationMsg.hidden = true;
        domainEntryInput.value = '';
      }
      syncChips();
      return bad.length === 0;
    }

    emailEntryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commitEmailInput();
      }
    });
    emailEntryInput.addEventListener('blur', () => commitEmailInput());

    domainEntryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commitDomainInput();
      }
    });
    domainEntryInput.addEventListener('blur', () => commitDomainInput());

    emailPanel.append(
      el('label', { for: 'share-email-input', className: 'field-label' }, 'Authorized Recipient Emails'),
      el(
        'div',
        { className: 'input-group' },
        emailEntryInput,
        el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => commitEmailInput() }, 'Add'),
      ),
      emailValidationMsg,
      emailChipList,
    );

    domainPanel.append(
      el('label', { for: 'share-domain-input', className: 'field-label' }, 'Authorized Email Domains'),
      el(
        'div',
        { className: 'input-group' },
        domainEntryInput,
        el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => commitDomainInput() }, 'Add'),
      ),
      domainValidationMsg,
      domainChipList,
    );

    const inviteCheckbox = el('input', { id: 'share-send-invites', type: 'checkbox', checked: false });
    const inviteRow = el(
      'label',
      { for: 'share-send-invites', className: 'toggle-row' },
      inviteCheckbox,
      el(
        'span',
        { className: 'toggle-copy' },
        el('span', { className: 'toggle-title' }, 'Send invite emails to recipients'),
        el('span', { className: 'toggle-desc' }, 'Dispatches a ShareInvite email to each listed address (passphrase is never emailed).'),
      ),
    );

    const policyCards = policyOptions.map((opt) => {
      const radioId = `policy-${opt.id}`;
      const radio = el('input', {
        id: radioId,
        type: 'radio',
        name: 'access_policy_type',
        value: opt.id,
        checked: policyType === opt.id,
        className: 'sr-only',
        onChange: () => {
          policyType = opt.id;
          updatePolicyUI();
        },
      });
      const card = el(
        'label',
        { for: radioId, className: `policy-card ${policyType === opt.id ? 'selected' : ''}`, dataset: { policy: opt.id } },
        radio,
        el('span', { className: 'policy-card-icon' }, icon(opt.icon, { size: 18 })),
        el(
          'span',
          { className: 'policy-card-text' },
          el('strong', null, opt.title),
          el('span', { className: 'caption-muted' }, opt.desc),
        ),
      );
      return card;
    });

    function updatePolicyUI() {
      for (const card of policyCards) {
        card.classList.toggle('selected', card.dataset.policy === policyType);
      }
      emailPanel.hidden = policyType !== 'specific_emails';
      domainPanel.hidden = policyType !== 'allowed_domains';
      inviteRow.classList.toggle('muted-row', policyType !== 'specific_emails');
      inviteCheckbox.disabled = policyType !== 'specific_emails';
      if (policyType !== 'specific_emails') inviteCheckbox.checked = false;
    }

    // Passphrase progressive disclosure
    const passToggle = el('input', {
      id: 'share-use-passphrase',
      type: 'checkbox',
      onChange: () => {
        usePassphrase = passToggle.checked;
        passPanel.hidden = !usePassphrase;
        if (usePassphrase) passInput.focus();
      },
    });

    const passInput = el('input', {
      id: 'share-passphrase-input',
      type: 'password',
      className: 'input mono',
      placeholder: 'Enter a strong passphrase',
      autocomplete: 'new-password',
    });

    const passEyeBtn = el(
      'button',
      {
        type: 'button',
        className: 'icon-btn input-adornment-btn',
        'aria-label': 'Show passphrase',
        onClick: () => {
          showPass = !showPass;
          passInput.type = showPass ? 'text' : 'password';
          passEyeBtn.setAttribute('aria-label', showPass ? 'Hide passphrase' : 'Show passphrase');
          clear(passEyeBtn);
          passEyeBtn.appendChild(icon(showPass ? 'eyeOff' : 'eye', { size: 18 }));
        },
      },
      icon('eye', { size: 18 }),
    );

    const passPanel = el(
      'div',
      { className: 'subpanel', hidden: true },
      el('label', { for: 'share-passphrase-input', className: 'field-label' }, 'Passphrase'),
      el('div', { className: 'input-group' }, passInput, passEyeBtn),
      el('p', { className: 'field-hint' }, 'Hashed with Argon2id on the server. Share out-of-band; never included in URLs or invite emails.'),
    );

    // Expiration controls + presets (Hick's Law)
    const expiresAtInput = el('input', {
      id: 'share-expires-at',
      type: 'datetime-local',
      className: 'input mono',
    });
    const maxDlInput = el('input', {
      id: 'share-max-dl',
      type: 'number',
      min: '1',
      step: '1',
      className: 'input mono',
      placeholder: 'Unlimited',
    });
    const burnToggle = el('input', {
      id: 'share-burn-toggle',
      type: 'checkbox',
      onChange: () => {
        burnAfterRead = burnToggle.checked;
        if (burnAfterRead) {
          maxDlInput.value = '1';
          maxDlInput.disabled = true;
        } else {
          maxDlInput.disabled = false;
          if (maxDlInput.value === '1') maxDlInput.value = '';
        }
      },
    });

    const perRecipientInput = el('input', {
      id: 'share-max-per-recip',
      type: 'number',
      min: '1',
      step: '1',
      className: 'input mono',
      placeholder: 'Unlimited',
    });
    const inactivityValInput = el('input', {
      id: 'share-inactivity-val',
      type: 'number',
      min: '1',
      step: '1',
      className: 'input mono',
      placeholder: 'None',
    });
    const inactivityUnitSelect = el(
      'select',
      { id: 'share-inactivity-unit', className: 'input select', 'aria-label': 'Inactivity timeout unit' },
      el('option', { value: '60' }, 'Minutes'),
      el('option', { value: '3600', selected: true }, 'Hours'),
      el('option', { value: '86400' }, 'Days'),
    );
    const availableFromInput = el('input', {
      id: 'share-available-from',
      type: 'datetime-local',
      className: 'input mono',
    });

    const presets = [
      { id: 'none', label: 'No expiry' },
      { id: '1h', label: '1 hour' },
      { id: '24h', label: '24 hours' },
      { id: '7d', label: '7 days' },
      { id: 'burn', label: 'Burn After Read' },
      { id: 'custom', label: 'Custom' },
    ];

    const presetButtons = presets.map((p) =>
      el(
        'button',
        {
          type: 'button',
          className: `preset-pill ${expiryPreset === p.id ? 'active' : ''}`,
          dataset: { preset: p.id },
          onClick: () => applyPreset(p.id),
        },
        p.id === 'burn' ? icon('flame', { size: 14 }) : null,
        p.label,
      ),
    );

    function applyPreset(id) {
      expiryPreset = id;
      for (const b of presetButtons) {
        b.classList.toggle('active', b.dataset.preset === id);
      }
      const now = Date.now();
      if (id === 'none') {
        expiresAtInput.value = '';
        burnAfterRead = false;
        burnToggle.checked = false;
        maxDlInput.disabled = false;
        maxDlInput.value = '';
      } else if (id === '1h') {
        expiresAtInput.value = toLocalDatetimeInputValue(new Date(now + 3600 * 1000));
        burnAfterRead = false;
        burnToggle.checked = false;
        maxDlInput.disabled = false;
      } else if (id === '24h') {
        expiresAtInput.value = toLocalDatetimeInputValue(new Date(now + 24 * 3600 * 1000));
        burnAfterRead = false;
        burnToggle.checked = false;
        maxDlInput.disabled = false;
      } else if (id === '7d') {
        expiresAtInput.value = toLocalDatetimeInputValue(new Date(now + 7 * 24 * 3600 * 1000));
        burnAfterRead = false;
        burnToggle.checked = false;
        maxDlInput.disabled = false;
      } else if (id === 'burn') {
        burnAfterRead = true;
        burnToggle.checked = true;
        maxDlInput.value = '1';
        maxDlInput.disabled = true;
        if (!expiresAtInput.value) {
          expiresAtInput.value = toLocalDatetimeInputValue(new Date(now + 24 * 3600 * 1000));
        }
      }
    }
    applyPreset('24h');
    expiresAtInput.addEventListener('input', () => {
      expiryPreset = 'custom';
      for (const b of presetButtons) b.classList.toggle('active', b.dataset.preset === 'custom');
    });

    const notifyOwnerCheckbox = el('input', {
      id: 'share-notify-owner',
      type: 'checkbox',
      checked: true,
    });

    const submitBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary', form: 'create-share-form' },
      icon('share', { size: 16 }),
      'Create Encrypted Share',
    );

    const form = el(
      'form',
      {
        id: 'create-share-form',
        className: 'stack-5',
        onSubmit: async (e) => {
          e.preventDefault();
          if (submitting) return;
          errorBanner.hidden = true;

          if (!selectedTargetId) {
            errorBanner.textContent = 'Please choose an asset or group to share.';
            errorBanner.hidden = false;
            return;
          }

          if (policyType === 'specific_emails') {
            if (!commitEmailInput()) return;
            if (emailChips.length === 0) {
              errorBanner.textContent = 'Add at least one recipient email address for Specific Emails access.';
              errorBanner.hidden = false;
              emailEntryInput.focus();
              return;
            }
          }
          if (policyType === 'allowed_domains') {
            if (!commitDomainInput()) return;
            if (domainChips.length === 0) {
              errorBanner.textContent = 'Add at least one allowed email domain.';
              errorBanner.hidden = false;
              domainEntryInput.focus();
              return;
            }
          }

          let passphraseVal = null;
          if (usePassphrase) {
            passphraseVal = passInput.value;
            if (!passphraseVal || passphraseVal.length < 4) {
              errorBanner.textContent = 'Passphrase must be at least 4 characters.';
              errorBanner.hidden = false;
              passInput.focus();
              return;
            }
          }

          // Parse expiration policy and validate domain invariants
          const availableFromIso = availableFromInput.value ? new Date(availableFromInput.value).toISOString() : null;
          const expiresAtIso = expiresAtInput.value ? new Date(expiresAtInput.value).toISOString() : null;
          const maxDownloads = burnAfterRead
            ? 1
            : (maxDlInput.value ? Number.parseInt(maxDlInput.value, 10) : null);
          const maxPerRecip = perRecipientInput.value ? Number.parseInt(perRecipientInput.value, 10) : null;
          const inactivitySecs = inactivityValInput.value
            ? Number.parseInt(inactivityValInput.value, 10) * Number.parseInt(inactivityUnitSelect.value, 10)
            : null;

          if (availableFromIso && expiresAtIso && new Date(availableFromIso) >= new Date(expiresAtIso)) {
            errorBanner.textContent = 'Scheduled start time ("Available From") must be earlier than expiration time.';
            errorBanner.hidden = false;
            return;
          }
          if (maxDownloads !== null && (!Number.isInteger(maxDownloads) || maxDownloads < 1)) {
            errorBanner.textContent = 'Max downloads must be at least 1.';
            errorBanner.hidden = false;
            return;
          }
          if (maxPerRecip !== null && (!Number.isInteger(maxPerRecip) || maxPerRecip < 1)) {
            errorBanner.textContent = 'Max downloads per recipient must be at least 1.';
            errorBanner.hidden = false;
            return;
          }
          if (maxDownloads !== null && maxPerRecip !== null && maxPerRecip > maxDownloads) {
            errorBanner.textContent = 'Max downloads per recipient cannot exceed max total downloads.';
            errorBanner.hidden = false;
            return;
          }
          if (inactivitySecs !== null && (!Number.isInteger(inactivitySecs) || inactivitySecs < 1)) {
            errorBanner.textContent = 'Inactivity timeout must be at least 1 second.';
            errorBanner.hidden = false;
            return;
          }

          const target = selectedKind === 'asset'
            ? { type: 'single_asset', asset_id: selectedTargetId }
            : { type: 'asset_group', group_id: selectedTargetId };

          let access_policy;
          if (policyType === 'public_link') access_policy = { type: 'public_link' };
          else if (policyType === 'authenticated_any') access_policy = { type: 'authenticated_any' };
          else if (policyType === 'specific_emails') access_policy = { type: 'specific_emails', emails: emailChips };
          else access_policy = { type: 'allowed_domains', domains: domainChips };

          const payload = {
            target,
            title: titleInput.value.trim() || null,
            access_policy,
            passphrase: passphraseVal,
            expiration_policy: {
              available_from: availableFromIso,
              expires_at: expiresAtIso,
              max_downloads: maxDownloads,
              max_downloads_per_recipient: maxPerRecip,
              inactivity_duration_secs: inactivitySecs,
            },
            notify_owner_on_download: notifyOwnerCheckbox.checked,
            send_invite_emails: policyType === 'specific_emails' && inviteCheckbox.checked,
          };

          submitting = true;
          submitBtn.disabled = true;

          try {
            const created = await api.createShare(payload);
            closeModal();
            showToast('Share created successfully', 'success');
            await refreshCoreData({ silent: true });
            openQrModal(created, { newlyCreated: true });
          } catch (err) {
            submitting = false;
            submitBtn.disabled = false;
            errorBanner.textContent = err.message || 'Failed to create share.';
            errorBanner.hidden = false;
          }
        },
      },
      errorBanner,
      // Section 1: Target
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, '1. What are you sharing?'),
        el('div', { className: 'segmented-control' }, kindAssetBtn, kindGroupBtn),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'share-target-select', className: 'field-label' }, 'Select Target'),
          targetSelect,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'share-title-input', className: 'field-label' }, 'Share Title (optional)'),
          titleInput,
        ),
      ),
      // Section 2: Access Control
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, '2. Who can download?'),
        el('div', { className: 'policy-grid' }, policyCards),
        emailPanel,
        domainPanel,
        el(
          'label',
          { for: 'share-use-passphrase', className: 'toggle-row' },
          passToggle,
          el(
            'span',
            { className: 'toggle-copy' },
            el('span', { className: 'toggle-title' }, 'Require Passphrase (Argon2id)'),
            el('span', { className: 'toggle-desc' }, 'Combinable with any access policy above for two-factor share protection.'),
          ),
        ),
        passPanel,
      ),
      // Section 3: Expiration Controls
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, '3. Expiration & Download Limits'),
        el('div', { className: 'preset-row', role: 'group', 'aria-label': 'Expiration presets' }, presetButtons),
        el(
          'div',
          { className: 'grid-2' },
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'share-expires-at', className: 'field-label' }, 'Expires At'),
            expiresAtInput,
          ),
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'share-max-dl', className: 'field-label' }, 'Max Total Downloads'),
            maxDlInput,
          ),
        ),
        el(
          'label',
          { for: 'share-burn-toggle', className: 'toggle-row' },
          burnToggle,
          el(
            'span',
            { className: 'toggle-copy' },
            el('span', { className: 'toggle-title' }, 'Burn After Read (1 download)'),
            el('span', { className: 'toggle-desc' }, 'Atomically exhausts the share immediately after the first completed download.'),
          ),
        ),
        el(
          'details',
          { className: 'disclosure-panel' },
          el(
            'summary',
            { className: 'disclosure-summary' },
            el('span', null, 'Advanced Expiration Controls (Per-Recipient, Inactivity, Scheduled Start)'),
            icon('chevronDown', { size: 16 }),
          ),
          el(
            'div',
            { className: 'disclosure-body stack-4' },
            el(
              'div',
              { className: 'grid-2' },
              el(
                'div',
                { className: 'field' },
                el('label', { for: 'share-max-per-recip', className: 'field-label' }, 'Max Downloads Per Recipient'),
                perRecipientInput,
                el('p', { className: 'field-hint' }, 'Tracked per authenticated email or salted IP hash.'),
              ),
              el(
                'div',
                { className: 'field' },
                el('label', { for: 'share-inactivity-val', className: 'field-label' }, 'Inactivity Timeout'),
                el('div', { className: 'input-group' }, inactivityValInput, inactivityUnitSelect),
                el('p', { className: 'field-hint' }, 'Expires if no download occurs within this duration.'),
              ),
            ),
            el(
              'div',
              { className: 'field' },
              el('label', { for: 'share-available-from', className: 'field-label' }, 'Scheduled Start (Available From)'),
              availableFromInput,
              el('p', { className: 'field-hint' }, 'Recipients see a countdown until this timestamp unlocks.'),
            ),
          ),
        ),
      ),
      // Section 4: Notifications
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, '4. Email Notifications'),
        el(
          'label',
          { for: 'share-notify-owner', className: 'toggle-row' },
          notifyOwnerCheckbox,
          el(
            'span',
            { className: 'toggle-copy' },
            el('span', { className: 'toggle-title' }, 'Notify me on download'),
            el('span', { className: 'toggle-desc' }, 'Sends a download receipt with recipient identity and remaining count.'),
          ),
        ),
        inviteRow,
      ),
    );

    updatePolicyUI();

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() }, 'Cancel'),
      submitBtn,
    );

    openModal({
      title: 'Create Secure Share',
      subtitle: 'Configure recipient access, optional Argon2id passphrase, and multi-mode expiration (logical AND).',
      body: form,
      footer,
      size: 'lg',
    });
  }

  async function handleRevokeShare(share) {
    const reasonInput = el('input', {
      id: 'revoke-reason-input',
      type: 'text',
      className: 'input',
      placeholder: 'Optional reason (recorded in audit log)',
      maxlength: '200',
    });

    const confirmed = await confirmDialog({
      title: 'Revoke Share Permanently?',
      message: `Anyone attempting to open "${share.title || 'this share'}" will immediately receive 410 Gone. This action cannot be undone.`,
      confirmLabel: 'Revoke Share',
      tone: 'danger',
      extraBody: el(
        'div',
        { className: 'field mt-3' },
        el('label', { for: 'revoke-reason-input', className: 'field-label' }, 'Revocation Reason (optional)'),
        reasonInput,
      ),
    });

    if (!confirmed) return;
    try {
      await api.revokeShare(share.id, reasonInput.value.trim() || null);
      showToast('Share revoked permanently', 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || 'Failed to revoke share', 'danger');
    }
  }

  async function handleDeleteAsset(asset) {
    const confirmed = await confirmDialog({
      title: 'Delete Encrypted Asset?',
      message: `Permanently delete "${asset.filename}" (${formatBytes(asset.size_bytes)})? Its encrypted blob will be erased and any single-asset shares pointing to it will be revoked.`,
      confirmLabel: 'Delete Asset',
      tone: 'danger',
    });
    if (!confirmed) return;

    try {
      await api.deleteAsset(asset.id);
      showToast(`Deleted "${asset.filename}"`, 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || 'Failed to delete asset', 'danger');
    }
  }

  async function handleDeleteGroup(group) {
    const delAssetsCb = el('input', { id: 'del-group-assets-cb', type: 'checkbox', checked: false });
    const confirmed = await confirmDialog({
      title: `Delete Group "${group.name}"?`,
      message: 'Remove this asset group container. By default, individual assets remain safely in your vault.',
      confirmLabel: 'Delete Group',
      tone: 'danger',
      extraBody: el(
        'label',
        { for: 'del-group-assets-cb', className: 'toggle-row mt-3' },
        delAssetsCb,
        el(
          'span',
          { className: 'toggle-copy' },
          el('span', { className: 'toggle-title' }, 'Also permanently delete all contained assets'),
          el('span', { className: 'toggle-desc' }, `Deletes ${(group.asset_ids || []).length} asset(s) and frees ${formatBytes(group.total_size_bytes)} of quota.`),
        ),
      ),
    });
    if (!confirmed) return;

    try {
      await api.deleteGroup(group.id, { deleteAssets: delAssetsCb.checked });
      showToast(`Deleted group "${group.name}"`, 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || 'Failed to delete group', 'danger');
    }
  }

  // =========================================================================
  // Top Bar, Navigation, and KPI Summary Strip
  // =========================================================================

  function renderTopBar() {
    const limits = effectiveLimits();
    const quotaPct = limits.userLimit > 0 ? Math.min(100, Math.round((limits.userUsed / limits.userLimit) * 100)) : 0;
    const initials = (state.user.display_name || state.user.email || 'U')
      .split(/[\s@]+/)
      .filter(Boolean)
      .slice(0, 2)
      .map((s) => s[0].toUpperCase())
      .join('');

    const avatarNode = state.user.avatar_url
      ? el('img', {
          src: state.user.avatar_url,
          alt: '',
          className: 'user-avatar',
          referrerpolicy: 'no-referrer',
        })
      : el('span', { className: 'user-avatar user-avatar-fallback', 'aria-hidden': 'true' }, initials);

    return el(
      'header',
      { className: 'topbar' },
      el(
        'div',
        { className: 'topbar-inner' },
        el(
          'div',
          { className: 'topbar-left' },
          el(
            'a',
            {
              href: '#assets',
              className: 'brand-link',
              onClick: (e) => {
                e.preventDefault();
                setTab('assets');
              },
            },
            brandEmblem(30),
            el(
              'span',
              { className: 'brand-text' },
              el('span', { className: 'brand-name' }, 'Difundi'),
              el('span', { className: 'brand-tag' }, 'Post-Quantum Vault'),
            ),
          ),
          el(
            'span',
            { className: 'badge badge-pq topbar-pq-pill', title: 'All blobs & metadata encrypted at rest with ML-KEM-1024 + X25519 + AES-256-GCM' },
            icon('shieldCheck', { size: 14 }),
            el('span', null, 'ML-KEM-1024 + AES-256-GCM'),
          ),
        ),
        el(
          'div',
          { className: 'topbar-actions' },
          el(
            'button',
            {
              type: 'button',
              className: 'quota-pill-btn',
              title: 'View storage quota & security posture',
              onClick: () => setTab('security'),
            },
            icon('gauge', { size: 15 }),
            el('span', { className: 'mono tabular' }, `${formatBytes(limits.userUsed)} / ${formatBytes(limits.userLimit)}`),
            el('span', { className: `quota-pct ${quotaPct >= 90 ? 'text-danger' : ''}` }, `${quotaPct}%`),
          ),
          el(
            'div',
            { className: 'user-chip' },
            avatarNode,
            el(
              'div',
              { className: 'user-meta' },
              el('span', { className: 'user-email truncate', title: state.user.email }, state.user.email),
              state.user.is_admin ? el('span', { className: 'badge badge-pq badge-xs' }, 'Admin') : null,
            ),
          ),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-sm',
              'aria-label': 'Sign Out',
              onClick: async () => {
                try {
                  await api.logout();
                  showToast('Signed out securely', 'info');
                  onSignedOut();
                } catch (err) {
                  showToast(err.message || 'Sign out failed', 'danger');
                }
              },
            },
            icon('logout', { size: 16 }),
            el('span', { className: 'hide-xs' }, 'Sign Out'),
          ),
        ),
      ),
    );
  }

  function renderNavTabs() {
    const activeSharesCount = state.shares.filter((s) => normalizeLifecycle(s.lifecycle_state).key === 'active').length;
    const tabs = [
      { id: 'assets', label: 'Assets & Groups', icon: 'folder', count: state.assets.length },
      { id: 'shares', label: 'Shares', icon: 'share', count: activeSharesCount },
      { id: 'audit', label: 'Audit Log', icon: 'scroll', count: null },
      { id: 'security', label: 'Quota & Security', icon: 'shieldCheck', count: null },
    ];

    return el(
      'nav',
      { className: 'primary-nav', 'aria-label': 'Workspace views' },
      el(
        'div',
        { className: 'primary-nav-inner', role: 'tablist' },
        tabs.map((t) => {
          const isActive = state.tab === t.id;
          return el(
            'button',
            {
              type: 'button',
              role: 'tab',
              id: `tab-${t.id}`,
              'aria-selected': String(isActive),
              className: `nav-tab ${isActive ? 'active' : ''}`,
              onClick: () => setTab(t.id),
            },
            icon(t.icon, { size: 17 }),
            el('span', null, t.label),
            t.count !== null ? el('span', { className: 'nav-count mono tabular' }, String(t.count)) : null,
          );
        }),
      ),
    );
  }

  function renderKpiBar() {
    const limits = effectiveLimits();
    const quotaPct = limits.userLimit > 0 ? Math.min(100, (limits.userUsed / limits.userLimit) * 100) : 0;
    const activeShares = state.shares.filter((s) => normalizeLifecycle(s.lifecycle_state).key === 'active').length;
    const auditOk = state.auditVerify ? state.auditVerify.valid : null;

    return el(
      'section',
      { className: 'kpi-grid', 'aria-label': 'Vault overview' },
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, 'Encrypted Assets'),
        el('div', { className: 'kpi-value mono tabular' }, String(state.assets.length)),
        el('div', { className: 'kpi-sub' }, `${state.groups.length} asset ${state.groups.length === 1 ? 'group' : 'groups'}`),
      ),
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, 'Active Shares'),
        el('div', { className: 'kpi-value mono tabular' }, String(activeShares)),
        el('div', { className: 'kpi-sub' }, `${state.shares.length} total shares created`),
      ),
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, 'Vault Quota Used'),
        el('div', { className: 'kpi-value mono tabular' }, `${formatBytes(limits.userUsed)}`),
        el(
          'div',
          { className: 'kpi-progress-wrap' },
          el(
            'div',
            { className: 'progress-track progress-sm' },
            el('div', {
              className: `progress-fill ${quotaPct >= 90 ? 'fill-danger' : quotaPct >= 75 ? 'fill-warning' : 'fill-primary'}`,
              style: { width: `${quotaPct.toFixed(1)}%` },
            }),
          ),
          el('span', { className: 'kpi-sub mono tabular' }, `${formatBytes(limits.userRemaining)} left of ${formatBytes(limits.userLimit)}`),
        ),
      ),
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, 'Audit Chain Posture'),
        el(
          'div',
          { className: 'kpi-status-line' },
          auditOk === true
            ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), 'Chain Verified')
            : auditOk === false
              ? el('span', { className: 'badge badge-danger' }, icon('shieldAlert', { size: 14 }), 'Tamper Detected')
              : el('span', { className: 'badge badge-pq' }, icon('shield', { size: 14 }), 'ML-DSA-65 Signed'),
        ),
        el(
          'div',
          { className: 'kpi-sub mono tabular' },
          state.auditVerify
            ? `${state.auditVerify.entries_verified ?? 0} signed entries`
            : `${state.health.pq_sig || 'ML-DSA-65'} active`,
        ),
      ),
    );
  }

  // =========================================================================
  // View 1: Assets & Groups
  // =========================================================================

  function renderAssetsView() {
    const limits = effectiveLimits();
    const fileInput = el('input', {
      id: 'asset-file-input',
      type: 'file',
      multiple: true,
      className: 'sr-only',
      onChange: (e) => {
        if (e.target.files?.length) {
          handleFilesSelected(e.target.files);
          e.target.value = '';
        }
      },
    });

    const uploadGroupSelect = el(
      'select',
      {
        id: 'upload-group-select',
        className: 'input select select-sm',
        'aria-label': 'Optional destination group for uploads',
        onChange: (e) => {
          state.uploadGroupId = e.target.value;
        },
      },
      el('option', { value: '' }, 'No group (standalone asset)'),
      state.groups.map((g) => {
        const opt = el('option', { value: g.id }, `${g.name} (${formatBytes(g.total_size_bytes)} / ${formatBytes(limits.maxGroup)})`);
        if (g.id === state.uploadGroupId) opt.selected = true;
        return opt;
      }),
    );

    const dropzone = el(
      'div',
      {
        className: 'dropzone',
        tabindex: '0',
        role: 'region',
        'aria-label': 'Encrypted file upload dropzone',
        onDragOver: (e) => {
          e.preventDefault();
          dropzone.classList.add('dragover');
        },
        onDragLeave: (e) => {
          if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove('dragover');
        },
        onDrop: (e) => {
          e.preventDefault();
          dropzone.classList.remove('dragover');
          if (e.dataTransfer?.files?.length) {
            handleFilesSelected(e.dataTransfer.files);
          }
        },
      },
      fileInput,
      el('div', { className: 'dropzone-icon' }, icon('upload', { size: 24 })),
      el(
        'div',
        { className: 'dropzone-copy' },
        el('h2', { className: 'dropzone-title' }, 'Drop files to encrypt & store'),
        el(
          'p',
          { className: 'dropzone-sub' },
          `Encrypted immediately on ingest with ML-KEM-1024 + AES-256-GCM. Max single asset ${formatBytes(limits.maxSingle)} · ${formatBytes(limits.userRemaining)} quota remaining.`,
        ),
      ),
      el(
        'div',
        { className: 'dropzone-controls' },
        state.groups.length > 0 ? uploadGroupSelect : null,
        el(
          'label',
          { for: 'asset-file-input', className: 'btn btn-primary' },
          icon('upload', { size: 16 }),
          'Select Files',
        ),
      ),
    );

    // Live upload queue
    const uploadQueue = state.uploads.length > 0
      ? el(
          'div',
          { className: 'upload-queue', 'aria-live': 'polite' },
          state.uploads.map((u) =>
            el(
              'div',
              { className: `upload-row upload-${u.status}` },
              el(
                'div',
                { className: 'upload-row-top' },
                el('span', { className: 'upload-filename truncate' }, u.name),
                el(
                  'span',
                  { className: 'upload-meta mono tabular' },
                  `${formatBytes(u.size)} · `,
                  el('span', { dataset: { uploadPct: u.id } }, u.status === 'done' ? 'Encrypted ✓' : u.status === 'error' ? 'Failed' : u.status === 'cancelled' ? 'Cancelled' : `${u.percent}%`),
                ),
                u.status === 'uploading'
                  ? el(
                      'button',
                      {
                        type: 'button',
                        className: 'btn btn-ghost btn-xs',
                        onClick: () => u.abort && u.abort(),
                      },
                      'Cancel',
                    )
                  : null,
              ),
              el(
                'div',
                { className: 'progress-track progress-sm' },
                el('div', {
                  className: `progress-fill ${u.status === 'error' ? 'fill-danger' : u.status === 'done' ? 'fill-success' : 'fill-primary'}`,
                  dataset: { uploadFill: u.id },
                  style: { width: `${u.percent}%` },
                }),
              ),
              u.error ? el('p', { className: 'field-error' }, u.error) : null,
            ),
          ),
        )
      : null;

    // Filter assets
    const searchTerm = state.assetSearch.trim().toLowerCase();
    const filteredAssets = state.assets.filter((a) => {
      if (state.assetGroupFilter && a.group_id !== state.assetGroupFilter) return false;
      if (searchTerm) {
        const hay = `${a.filename || ''} ${a.content_type || ''} ${a.sha256 || ''}`.toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    });

    const assetSearchInput = el('input', {
      type: 'search',
      className: 'input search-input',
      placeholder: 'Search assets by filename, MIME, or SHA-256…',
      'aria-label': 'Search assets',
      value: state.assetSearch,
      onInput: (e) => {
        state.assetSearch = e.target.value;
        renderAssetsTableOnly();
      },
    });

    const groupFilterSelect = el(
      'select',
      {
        className: 'input select select-sm',
        'aria-label': 'Filter assets by group',
        onChange: (e) => {
          state.assetGroupFilter = e.target.value;
          render();
        },
      },
      el('option', { value: '' }, 'All groups'),
      state.groups.map((g) => {
        const opt = el('option', { value: g.id }, g.name);
        if (g.id === state.assetGroupFilter) opt.selected = true;
        return opt;
      }),
    );

    const assetsContainer = el('div', { id: 'assets-table-host' });

    function populateAssetsTable(list) {
      clear(assetsContainer);
      if (state.loadingCore) {
        assetsContainer.appendChild(el('div', { className: 'empty-state' }, el('div', { className: 'spinner' }), el('p', null, 'Loading encrypted assets…')));
        return;
      }
      if (list.length === 0) {
        assetsContainer.appendChild(
          el(
            'div',
            { className: 'empty-state' },
            el('div', { className: 'empty-icon' }, icon('file', { size: 28 })),
            el('h3', null, state.assets.length === 0 ? 'Your vault is empty' : 'No matching assets'),
            el(
              'p',
              { className: 'text-muted' },
              state.assets.length === 0
                ? 'Drop a file above to encrypt it with ML-KEM-1024 + AES-256-GCM and create a controlled share.'
                : 'Try adjusting your search query or group filter.',
            ),
          ),
        );
        return;
      }

      const table = el(
        'div',
        { className: 'table-wrap' },
        el(
          'table',
          { className: 'data-table' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', { scope: 'col' }, 'Asset'),
              el('th', { scope: 'col' }, 'Size'),
              el('th', { scope: 'col' }, 'SHA-256 Digest'),
              el('th', { scope: 'col' }, 'Group'),
              el('th', { scope: 'col' }, 'Uploaded'),
              el('th', { scope: 'col', className: 'col-actions' }, 'Actions'),
            ),
          ),
          el(
            'tbody',
            null,
            list.map((asset) => {
              const grpName = getGroupName(asset.group_id);
              return el(
                'tr',
                null,
                el(
                  'td',
                  { dataset: { label: 'Asset' } },
                  el(
                    'div',
                    { className: 'cell-primary' },
                    el('span', { className: 'row-icon' }, icon('file', { size: 17 })),
                    el(
                      'div',
                      { className: 'cell-stack' },
                      el('span', { className: 'cell-title truncate', title: asset.filename }, asset.filename),
                      el('span', { className: 'mime-tag' }, asset.content_type || 'application/octet-stream'),
                    ),
                  ),
                ),
                el('td', { className: 'mono tabular', dataset: { label: 'Size' } }, formatBytes(asset.size_bytes)),
                el(
                  'td',
                  { dataset: { label: 'SHA-256' } },
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'hash-copy-chip mono',
                      title: `Copy full SHA-256: ${asset.sha256}`,
                      onClick: () => copyToClipboard(asset.sha256, 'SHA-256 checksum copied'),
                    },
                    el('span', null, truncateHash(asset.sha256, 10, 6)),
                    icon('copy', { size: 13 }),
                  ),
                ),
                el(
                  'td',
                  { dataset: { label: 'Group' } },
                  grpName
                    ? el('span', { className: 'badge badge-pq' }, icon('folder', { size: 13 }), grpName)
                    : el('span', { className: 'text-muted' }, '—'),
                ),
                el('td', { className: 'mono tabular text-muted', dataset: { label: 'Uploaded' } }, formatDateTimeShort(asset.created_at)),
                el(
                  'td',
                  { className: 'col-actions', dataset: { label: 'Actions' } },
                  el(
                    'div',
                    { className: 'row-actions' },
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'btn btn-primary btn-sm',
                        onClick: () => openCreateShareModal({ targetKind: 'asset', targetId: asset.id }),
                      },
                      icon('share', { size: 15 }),
                      'Share',
                    ),
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'icon-btn',
                        title: 'Download decrypted asset',
                        'aria-label': `Download ${asset.filename}`,
                        onClick: async () => {
                          try {
                            await api.ownerDownloadAsset(asset.id, asset.filename);
                            showToast(`Downloaded "${asset.filename}"`, 'success');
                          } catch (err) {
                            showToast(err.message || 'Download failed', 'danger');
                          }
                        },
                      },
                      icon('download', { size: 17 }),
                    ),
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'icon-btn icon-btn-danger',
                        title: 'Delete asset',
                        'aria-label': `Delete ${asset.filename}`,
                        onClick: () => handleDeleteAsset(asset),
                      },
                      icon('trash', { size: 17 }),
                    ),
                  ),
                ),
              );
            }),
          ),
        ),
      );
      assetsContainer.appendChild(table);
    }

    function renderAssetsTableOnly() {
      const q = state.assetSearch.trim().toLowerCase();
      const next = state.assets.filter((a) => {
        if (state.assetGroupFilter && a.group_id !== state.assetGroupFilter) return false;
        if (q) {
          const hay = `${a.filename || ''} ${a.content_type || ''} ${a.sha256 || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
      populateAssetsTable(next);
    }

    populateAssetsTable(filteredAssets);

    // Asset Groups Section
    const groupsSection = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'groups-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'groups-heading', className: 'section-title' }, 'Asset Groups & Bundles'),
          el('p', { className: 'section-sub' }, `Group related assets for 1-click ZIP sharing (max ${formatBytes(limits.maxGroup)} per group).`),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary',
            onClick: () => openGroupModal(null),
          },
          icon('plus', { size: 16 }),
          'Create Group',
        ),
      ),
      state.groups.length === 0
        ? el(
            'div',
            { className: 'empty-state compact' },
            el('p', { className: 'text-muted' }, 'No asset groups yet. Create a group to bundle multiple files under one share link with ZIP export.'),
          )
        : el(
            'div',
            { className: 'groups-grid' },
            state.groups.map((grp) => {
              const memberIds = grp.asset_ids || [];
              const members = memberIds.map((id) => getAssetById(id)).filter(Boolean);
              const pct = limits.maxGroup > 0 ? Math.min(100, (Number(grp.total_size_bytes || 0) / limits.maxGroup) * 100) : 0;

              return el(
                'article',
                { className: 'group-card' },
                el(
                  'div',
                  { className: 'group-card-top' },
                  el(
                    'div',
                    { className: 'group-card-title-row' },
                    el('span', { className: 'group-icon' }, icon('folder', { size: 18 })),
                    el(
                      'div',
                      { className: 'cell-stack' },
                      el('h3', { className: 'group-name' }, grp.name),
                      grp.description ? el('p', { className: 'group-desc' }, grp.description) : null,
                    ),
                  ),
                  el('span', { className: 'badge badge-neutral mono tabular' }, `${memberIds.length} ${memberIds.length === 1 ? 'file' : 'files'}`),
                ),
                el(
                  'div',
                  { className: 'group-meter' },
                  el(
                    'div',
                    { className: 'field-label-row' },
                    el('span', { className: 'caption-muted' }, 'Bundle Size'),
                    el('span', { className: 'mono tabular caption-strong' }, `${formatBytes(grp.total_size_bytes)} / ${formatBytes(limits.maxGroup)}`),
                  ),
                  el(
                    'div',
                    { className: 'progress-track progress-sm' },
                    el('div', { className: 'progress-fill fill-primary', style: { width: `${pct.toFixed(1)}%` } }),
                  ),
                ),
                members.length > 0
                  ? el(
                      'ul',
                      { className: 'group-member-list' },
                      members.slice(0, 4).map((m) =>
                        el(
                          'li',
                          { className: 'group-member-item' },
                          el('span', { className: 'truncate' }, m.filename),
                          el('span', { className: 'mono tabular caption-muted' }, formatBytes(m.size_bytes)),
                        ),
                      ),
                      members.length > 4
                        ? el('li', { className: 'caption-muted' }, `+ ${members.length - 4} more assets`)
                        : null,
                    )
                  : el('p', { className: 'caption-muted' }, 'No assets assigned to this group yet.'),
                el(
                  'div',
                  { className: 'group-card-actions' },
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'btn btn-primary btn-sm',
                      disabled: memberIds.length === 0,
                      onClick: () => openCreateShareModal({ targetKind: 'group', targetId: grp.id }),
                    },
                    icon('share', { size: 15 }),
                    'Share Group',
                  ),
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'btn btn-secondary btn-sm',
                      onClick: () => openGroupModal(grp),
                    },
                    icon('edit', { size: 15 }),
                    'Edit',
                  ),
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'icon-btn icon-btn-danger',
                      title: 'Delete group',
                      'aria-label': `Delete group ${grp.name}`,
                      onClick: () => handleDeleteGroup(grp),
                    },
                    icon('trash', { size: 16 }),
                  ),
                ),
              );
            }),
          ),
    );

    return el(
      'div',
      { className: 'stack-6' },
      el('section', { className: 'card upload-card', 'aria-label': 'Upload encrypted assets' }, dropzone, uploadQueue),
      el(
        'section',
        { className: 'card section-card', 'aria-labelledby': 'assets-heading' },
        el(
          'div',
          { className: 'section-header' },
          el(
            'div',
            null,
            el('h2', { id: 'assets-heading', className: 'section-title' }, 'Encrypted Assets'),
            el('p', { className: 'section-sub' }, 'Every file is stored as a standalone PqEnvelopeV1 ciphertext with SHA-256 integrity verification.'),
          ),
          el(
            'div',
            { className: 'toolbar-controls' },
            el('div', { className: 'search-wrap' }, icon('search', { size: 16, className: 'search-icon' }), assetSearchInput),
            state.groups.length > 0 ? groupFilterSelect : null,
          ),
        ),
        assetsContainer,
      ),
      groupsSection,
    );
  }

  // =========================================================================
  // View 2: Shares
  // =========================================================================

  function renderSharesView() {
    const filters = [
      { id: 'all', label: 'All' },
      { id: 'active', label: 'Active' },
      { id: 'scheduled', label: 'Scheduled' },
      { id: 'inactive', label: 'Expired / Exhausted' },
      { id: 'revoked', label: 'Revoked' },
    ];

    const filteredShares = state.shares.filter((share) => {
      const lc = normalizeLifecycle(share.lifecycle_state);
      if (state.shareFilter === 'active' && lc.key !== 'active') return false;
      if (state.shareFilter === 'scheduled' && lc.key !== 'scheduled') return false;
      if (state.shareFilter === 'revoked' && lc.key !== 'revoked') return false;
      if (state.shareFilter === 'inactive' && !['exhausted', 'expired_by_time', 'expired_by_inactivity'].includes(lc.key)) return false;

      const q = state.shareSearch.trim().toLowerCase();
      if (q) {
        const tgt = extractShareTarget(share.target);
        const tgtName = tgt.kind === 'asset' ? getAssetById(tgt.id)?.filename : getGroupById(tgt.id)?.name;
        const hay = `${share.title || ''} ${tgtName || ''} ${share.token || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const filterChips = el(
      'div',
      { className: 'filter-chip-row', role: 'group', 'aria-label': 'Filter shares by status' },
      filters.map((f) =>
        el(
          'button',
          {
            type: 'button',
            className: `filter-chip ${state.shareFilter === f.id ? 'active' : ''}`,
            onClick: () => {
              state.shareFilter = f.id;
              render();
            },
          },
          f.label,
        ),
      ),
    );

    const shareSearchInput = el('input', {
      type: 'search',
      className: 'input search-input',
      placeholder: 'Search shares by title or target…',
      'aria-label': 'Search shares',
      value: state.shareSearch,
      onInput: (e) => {
        state.shareSearch = e.target.value;
        render();
      },
    });

    return el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'shares-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'shares-heading', className: 'section-title' }, 'Managed Shares'),
          el('p', { className: 'section-sub' }, 'Capability-token share links with deterministic expiration, access control, and instant revocation.'),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            onClick: () => openCreateShareModal(),
          },
          icon('plus', { size: 16 }),
          'Create Share',
        ),
      ),
      el(
        'div',
        { className: 'shares-toolbar' },
        filterChips,
        el('div', { className: 'search-wrap' }, icon('search', { size: 16, className: 'search-icon' }), shareSearchInput),
      ),
      filteredShares.length === 0
        ? el(
            'div',
            { className: 'empty-state' },
            el('div', { className: 'empty-icon' }, icon('share', { size: 28 })),
            el('h3', null, state.shares.length === 0 ? 'No shares created yet' : 'No shares match this filter'),
            el(
              'p',
              { className: 'text-muted' },
              state.shares.length === 0
                ? 'Create a share from any uploaded asset or group with time limits, Burn-After-Read, email allowlists, and passphrases.'
                : 'Select another status filter or clear your search.',
            ),
            state.shares.length === 0 && (state.assets.length > 0 || state.groups.length > 0)
              ? el(
                  'button',
                  { type: 'button', className: 'btn btn-primary mt-3', onClick: () => openCreateShareModal() },
                  icon('plus', { size: 16 }),
                  'Create Your First Share',
                )
              : null,
          )
        : el(
            'div',
            { className: 'shares-list' },
            filteredShares.map((share) => renderShareRow(share)),
          ),
    );
  }

  function renderShareRow(share) {
    const lc = normalizeLifecycle(share.lifecycle_state);
    const policy = describeAccessPolicy(share.access_policy, share.access_policy_type);
    const tgt = extractShareTarget(share.target);
    const targetObj = tgt.kind === 'asset' ? getAssetById(tgt.id) : getGroupById(tgt.id);
    const targetDisplay =
      tgt.kind === 'asset'
        ? (targetObj?.filename || 'Single Asset')
        : (targetObj?.name || 'Asset Group');
    const shareUrl = getShareUrl(share);
    const exp = share.expiration_policy || {};
    const hasPass = Boolean(share.has_passphrase || share.requires_passphrase || share.passphrase_hash);
    const totalDl = Number(share.total_downloads ?? 0);
    const maxDl = exp.max_downloads !== null && exp.max_downloads !== undefined ? Number(exp.max_downloads) : null;
    const isRevocable = lc.key === 'active' || lc.key === 'scheduled';

    // Countdown element for expires_at or scheduled available_from
    const countdownNode = el('span', { className: 'mono tabular' });
    if (lc.key === 'scheduled' && exp.available_from) {
      const tick = (nowMs) => {
        const res = formatCountdown(exp.available_from, nowMs);
        countdownNode.textContent = res ? (res.expired ? 'Unlocking…' : `Opens in ${res.text}`) : formatDateTimeShort(exp.available_from);
      };
      tick(Date.now());
      registerCountdown(tick);
    } else if (lc.key === 'active' && exp.expires_at) {
      const tick = (nowMs) => {
        const res = formatCountdown(exp.expires_at, nowMs);
        countdownNode.textContent = res ? (res.expired ? 'Expired' : `Expires in ${res.text}`) : formatDateTimeShort(exp.expires_at);
      };
      tick(Date.now());
      registerCountdown(tick);
    } else if (exp.expires_at) {
      countdownNode.textContent = `Ended ${formatDateTimeShort(exp.expires_at)}`;
    } else if (exp.inactivity_duration_secs) {
      countdownNode.textContent = `Idle timeout: ${formatDurationSeconds(exp.inactivity_duration_secs)}`;
    } else {
      countdownNode.textContent = 'No time expiry';
    }

    return el(
      'article',
      { className: `share-item ${lc.key === 'revoked' ? 'share-item-muted' : ''}` },
      el(
        'div',
        { className: 'share-item-main' },
        el(
          'div',
          { className: 'share-item-header' },
          el('h3', { className: 'share-item-title' }, share.title || targetDisplay),
          el('span', { className: `badge badge-${lc.tone}` }, icon(lc.icon, { size: 13 }), lc.label),
          maxDl === 1 ? el('span', { className: 'badge badge-warning' }, icon('flame', { size: 13 }), 'Burn After Read') : null,
        ),
        el(
          'div',
          { className: 'share-item-meta' },
          el(
            'span',
            { className: 'meta-pill' },
            icon(tgt.kind === 'group' ? 'folder' : 'file', { size: 14 }),
            el('span', null, `${tgt.kind === 'group' ? 'Group' : 'Asset'}: ${targetDisplay}`),
          ),
          el(
            'span',
            { className: 'meta-pill', title: policy.detail || policy.label },
            icon(policy.icon, { size: 14 }),
            el('span', null, policy.label),
          ),
          hasPass
            ? el('span', { className: 'meta-pill meta-pill-pq' }, icon('key', { size: 14 }), 'Passphrase')
            : null,
          el(
            'span',
            { className: 'meta-pill mono tabular' },
            icon('download', { size: 14 }),
            maxDl !== null ? `${totalDl} / ${maxDl} downloads` : `${totalDl} / ∞ downloads`,
          ),
          exp.max_downloads_per_recipient
            ? el('span', { className: 'meta-pill mono tabular' }, `${exp.max_downloads_per_recipient}/recipient`)
            : null,
          el('span', { className: 'meta-pill' }, icon('clock', { size: 14 }), countdownNode),
        ),
      ),
      el(
        'div',
        { className: 'share-item-actions' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            onClick: () => copyToClipboard(shareUrl, 'Share link copied'),
          },
          icon('copy', { size: 15 }),
          'Copy Link',
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            onClick: () => openQrModal(share),
          },
          icon('qr', { size: 15 }),
          'QR Code',
        ),
        el(
          'a',
          {
            href: shareUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'btn btn-ghost btn-sm',
          },
          icon('external', { size: 15 }),
          'Open Portal',
        ),
        isRevocable
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn btn-danger-outline btn-sm',
                onClick: () => handleRevokeShare(share),
              },
              icon('ban', { size: 15 }),
              'Revoke',
            )
          : null,
      ),
    );
  }

  // =========================================================================
  // View 3: Tamper-Evident Audit Log
  // =========================================================================

  function renderAuditView() {
    const verify = state.auditVerify;
    const isValid = verify?.valid === true;
    const keyId = verify?.signer_key_id || state.auditSignerKeyId || '—';

    const verifyBanner = el(
      'section',
      { className: `card verify-banner ${verify ? (isValid ? 'verify-ok' : 'verify-fail') : 'verify-pending'}`, 'aria-labelledby': 'verify-heading' },
      el(
        'div',
        { className: 'verify-banner-left' },
        el(
          'div',
          { className: `verify-icon-wrap ${verify ? (isValid ? 'tone-success' : 'tone-danger') : 'tone-pq'}` },
          icon(verify ? (isValid ? 'shieldCheck' : 'shieldAlert') : 'shield', { size: 24 }),
        ),
        el(
          'div',
          { className: 'verify-copy' },
          el(
            'div',
            { className: 'verify-title-row' },
            el(
              'h2',
              { id: 'verify-heading', className: 'verify-title' },
              state.auditVerifying
                ? 'Verifying hash chain & ML-DSA-65 signatures…'
                : verify
                  ? (isValid ? 'Audit Chain Verified · ML-DSA-65' : 'Audit Chain Integrity Error Detected')
                  : 'Cryptographic Audit Ledger',
            ),
            verify && isValid
              ? el('span', { className: 'badge badge-success' }, icon('check', { size: 13 }), 'Valid')
              : null,
          ),
          el(
            'div',
            { className: 'verify-meta mono tabular' },
            verify
              ? [
                  el('span', null, `${verify.entries_verified ?? 0} entries verified`),
                  verify.first_sequence && verify.last_sequence
                    ? el('span', null, ` · seq #${verify.first_sequence}–#${verify.last_sequence}`)
                    : null,
                  el('span', null, ` · Signer Key ID: ${truncateHash(keyId, 16, 0)}`),
                ]
              : 'Every entry is SHA-256 hash-chained and signed with NIST FIPS 204 ML-DSA-65.',
          ),
          verify && !isValid && Array.isArray(verify.errors) && verify.errors.length > 0
            ? el(
                'ul',
                { className: 'verify-error-list' },
                verify.errors.map((errStr) => el('li', null, errStr)),
              )
            : null,
        ),
      ),
      el(
        'div',
        { className: 'verify-banner-actions' },
        verify?.ml_dsa_65_public_key_b64
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                onClick: () => copyToClipboard(verify.ml_dsa_65_public_key_b64, 'ML-DSA-65 public key copied'),
              },
              icon('copy', { size: 15 }),
              'Copy ML-DSA-65 Key',
            )
          : null,
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary btn-sm',
            disabled: state.auditVerifying,
            onClick: reverifyAuditChain,
          },
          icon('refresh', { size: 15 }),
          state.auditVerifying ? 'Verifying…' : 'Re-Verify Chain',
        ),
      ),
    );

    const eventSelect = el(
      'select',
      {
        className: 'input select select-sm',
        'aria-label': 'Filter audit log by event type',
        onChange: (e) => {
          state.auditEventType = e.target.value;
          state.auditOffset = 0;
          loadAuditData();
        },
      },
      el('option', { value: '' }, 'All event types'),
      AUDIT_EVENT_TYPES.map((ev) => {
        const opt = el('option', { value: ev }, formatEventTypeLabel(ev));
        if (ev === state.auditEventType) opt.selected = true;
        return opt;
      }),
    );

    const auditSearchInput = el('input', {
      type: 'search',
      className: 'input search-input',
      placeholder: 'Search actor, target ID, or hash…',
      'aria-label': 'Search visible audit entries',
      value: state.auditSearch,
      onInput: (e) => {
        state.auditSearch = e.target.value;
        render();
      },
    });

    const q = state.auditSearch.trim().toLowerCase();
    const visibleEntries = state.auditEntries.filter((entry) => {
      if (!q) return true;
      const hay = [
        entry.sequence,
        entry.event_type,
        entry.actor_email,
        entry.target_type,
        entry.target_id,
        entry.entry_hash,
        entry.outcome,
      ].filter(Boolean).join(' ').toLowerCase();
      return hay.includes(q);
    });

    const hasPrev = state.auditOffset > 0;
    const hasNext = state.auditOffset + state.auditLimit < state.auditTotal;

    return el(
      'div',
      { className: 'stack-6' },
      verifyBanner,
      el(
        'section',
        { className: 'card section-card', 'aria-labelledby': 'audit-table-heading' },
        el(
          'div',
          { className: 'section-header' },
          el(
            'div',
            null,
            el('h2', { id: 'audit-table-heading', className: 'section-title' }, 'Tamper-Evident Audit Ledger'),
            el('p', { className: 'section-sub' }, 'Append-only, PQ-encrypted event log. Export signed proof bundles for offline third-party verification.'),
          ),
          el(
            'div',
            { className: 'btn-row' },
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                onClick: async () => {
                  try {
                    await api.exportAudit('json', { event_type: state.auditEventType });
                    showToast('Downloaded signed JSON proof bundle', 'success');
                  } catch (err) {
                    showToast(err.message || 'Export failed', 'danger');
                  }
                },
              },
              icon('download', { size: 15 }),
              'Download Signed Proof (JSON)',
            ),
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                onClick: async () => {
                  try {
                    await api.exportAudit('csv', { event_type: state.auditEventType });
                    showToast('Downloaded CSV audit report', 'success');
                  } catch (err) {
                    showToast(err.message || 'Export failed', 'danger');
                  }
                },
              },
              icon('download', { size: 15 }),
              'Download CSV',
            ),
          ),
        ),
        el(
          'div',
          { className: 'toolbar-controls mb-4' },
          eventSelect,
          el('div', { className: 'search-wrap' }, icon('search', { size: 16, className: 'search-icon' }), auditSearchInput),
        ),
        state.auditLoading
          ? el('div', { className: 'empty-state' }, el('div', { className: 'spinner' }), el('p', null, 'Decrypting audit entries…'))
          : visibleEntries.length === 0
            ? el('div', { className: 'empty-state compact' }, el('p', { className: 'text-muted' }, 'No audit entries match your filters.'))
            : el(
                'div',
                { className: 'table-wrap' },
                el(
                  'table',
                  { className: 'data-table audit-table' },
                  el(
                    'thead',
                    null,
                    el(
                      'tr',
                      null,
                      el('th', { scope: 'col' }, 'Seq #'),
                      el('th', { scope: 'col' }, 'Timestamp'),
                      el('th', { scope: 'col' }, 'Event'),
                      el('th', { scope: 'col' }, 'Actor'),
                      el('th', { scope: 'col' }, 'Outcome'),
                      el('th', { scope: 'col' }, 'Entry Hash (SHA-256)'),
                    ),
                  ),
                  el(
                    'tbody',
                    null,
                    visibleEntries.flatMap((entry) => {
                      const outcomeRaw = String(entry.outcome || 'Success').toLowerCase();
                      const outcomeTone = outcomeRaw === 'success' ? 'success' : outcomeRaw === 'denied' ? 'warning' : 'danger';
                      const outcomeIcon = outcomeRaw === 'success' ? 'checkCircle' : outcomeRaw === 'denied' ? 'ban' : 'alert';
                      const isExpanded = state.expandedAuditSeq === entry.sequence;
                      const metaEntries = entry.metadata ? Object.entries(entry.metadata) : [];

                      const mainRow = el(
                        'tr',
                        {
                          className: `audit-row ${isExpanded ? 'expanded' : ''}`,
                          onClick: () => {
                            state.expandedAuditSeq = isExpanded ? null : entry.sequence;
                            render();
                          },
                        },
                        el('td', { className: 'mono tabular strong', dataset: { label: 'Seq #' } }, `#${entry.sequence}`),
                        el('td', { className: 'mono tabular text-muted', dataset: { label: 'Timestamp' } }, formatDateTime(entry.timestamp)),
                        el(
                          'td',
                          { dataset: { label: 'Event' } },
                          el('span', { className: 'event-pill' }, formatEventTypeLabel(entry.event_type)),
                        ),
                        el(
                          'td',
                          { dataset: { label: 'Actor' } },
                          el('span', { className: 'truncate', title: entry.actor_email || entry.actor_ip_hash || 'System' }, entry.actor_email || (entry.actor_ip_hash ? `anon:${truncateHash(entry.actor_ip_hash, 8, 0)}` : 'System')),
                        ),
                        el(
                          'td',
                          { dataset: { label: 'Outcome' } },
                          el('span', { className: `badge badge-${outcomeTone}` }, icon(outcomeIcon, { size: 13 }), formatEventTypeLabel(entry.outcome || 'Success')),
                        ),
                        el(
                          'td',
                          { dataset: { label: 'Entry Hash' } },
                          el(
                            'div',
                            { className: 'hash-cell' },
                            el(
                              'button',
                              {
                                type: 'button',
                                className: 'hash-copy-chip mono',
                                title: `Copy entry hash: ${entry.entry_hash}`,
                                onClick: (e) => {
                                  e.stopPropagation();
                                  copyToClipboard(entry.entry_hash, 'Entry SHA-256 hash copied');
                                },
                              },
                              el('span', null, truncateHash(entry.entry_hash, 10, 6)),
                              icon('copy', { size: 13 }),
                            ),
                            el('span', { className: 'badge badge-pq badge-xs', title: `Signed with ${entry.signature_alg || 'ML-DSA-65'}` }, entry.signature_alg || 'ML-DSA-65'),
                          ),
                        ),
                      );

                      if (!isExpanded) return [mainRow];

                      const detailRow = el(
                        'tr',
                        { className: 'audit-detail-row' },
                        el(
                          'td',
                          { colspan: '6' },
                          el(
                            'div',
                            { className: 'audit-detail-grid' },
                            el('div', null, el('strong', null, 'Target: '), el('span', { className: 'mono' }, entry.target_type ? `${entry.target_type}:${entry.target_id || '—'}` : '—')),
                            el('div', null, el('strong', null, 'Prev Hash: '), el('span', { className: 'mono' }, truncateHash(entry.prev_hash, 16, 8))),
                            el('div', null, el('strong', null, 'Signer Key ID: '), el('span', { className: 'mono' }, entry.signer_key_id || '—')),
                            metaEntries.length > 0
                              ? el(
                                  'div',
                                  { className: 'audit-meta-kv' },
                                  el('strong', null, 'Metadata: '),
                                  metaEntries.map(([k, v]) => el('span', { className: 'chip mono' }, `${k}=${v}`)),
                                )
                              : null,
                          ),
                        ),
                      );
                      return [mainRow, detailRow];
                    }),
                  ),
                ),
              ),
        state.auditTotal > state.auditLimit
          ? el(
              'div',
              { className: 'pagination-bar' },
              el(
                'span',
                { className: 'caption-muted mono tabular' },
                `Showing ${state.auditOffset + 1}–${Math.min(state.auditOffset + state.auditLimit, state.auditTotal)} of ${state.auditTotal}`,
              ),
              el(
                'div',
                { className: 'btn-row' },
                el(
                  'button',
                  {
                    type: 'button',
                    className: 'btn btn-secondary btn-sm',
                    disabled: !hasPrev,
                    onClick: () => {
                      state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
                      loadAuditData();
                    },
                  },
                  'Previous',
                ),
                el(
                  'button',
                  {
                    type: 'button',
                    className: 'btn btn-secondary btn-sm',
                    disabled: !hasNext,
                    onClick: () => {
                      state.auditOffset += state.auditLimit;
                      loadAuditData();
                    },
                  },
                  'Next',
                ),
              ),
            )
          : null,
      ),
    );
  }

  // =========================================================================
  // View 4: Quota, Cryptographic Posture, Admin Overrides & Email Outbox
  // =========================================================================

  function renderSecurityView() {
    const limits = effectiveLimits();
    const pct = limits.userLimit > 0 ? Math.min(100, (limits.userUsed / limits.userLimit) * 100) : 0;

    const quotaCard = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'quota-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'quota-heading', className: 'section-title' }, 'Storage Quota & Limits'),
          el('p', { className: 'section-sub' }, 'Quota limits are strictly enforced under per-user file locks before ciphertext is persisted.'),
        ),
        state.quota?.is_custom_override
          ? el('span', { className: 'badge badge-pq' }, icon('shieldCheck', { size: 14 }), 'Custom Admin Override Active')
          : el('span', { className: 'badge badge-neutral' }, 'Standard Quota Tier'),
      ),
      el(
        'div',
        { className: 'quota-hero' },
        el(
          'div',
          { className: 'field-label-row' },
          el('span', { className: 'quota-used-big mono tabular' }, `${formatBytes(limits.userUsed)} used`),
          el('span', { className: 'mono tabular caption-strong' }, `${pct.toFixed(1)}% of ${formatBytes(limits.userLimit)}`),
        ),
        el(
          'div',
          { className: 'progress-track progress-lg' },
          el('div', {
            className: `progress-fill ${pct >= 90 ? 'fill-danger' : pct >= 75 ? 'fill-warning' : 'fill-primary'}`,
            style: { width: `${pct.toFixed(1)}%` },
          }),
        ),
        el('p', { className: 'caption-muted mono tabular' }, `${formatBytes(limits.userRemaining)} available for new encrypted uploads`),
      ),
      el(
        'div',
        { className: 'limits-grid' },
        el(
          'div',
          { className: 'limit-tile' },
          el('span', { className: 'limit-tile-label' }, 'Max Single Asset'),
          el('span', { className: 'limit-tile-value mono tabular' }, formatBytes(limits.maxSingle)),
        ),
        el(
          'div',
          { className: 'limit-tile' },
          el('span', { className: 'limit-tile-label' }, 'Max Asset Group'),
          el('span', { className: 'limit-tile-value mono tabular' }, formatBytes(limits.maxGroup)),
        ),
        el(
          'div',
          { className: 'limit-tile' },
          el('span', { className: 'limit-tile-label' }, 'Default User Quota'),
          el('span', { className: 'limit-tile-value mono tabular' }, formatBytes(state.config.default_user_quota_bytes)),
        ),
      ),
    );

    const postureCard = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'posture-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'posture-heading', className: 'section-title' }, 'Cryptographic & Runtime Posture'),
          el('p', { className: 'section-sub' }, 'Live capabilities reported by the Difundi Rust server (/api/health).'),
        ),
        el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 14 }), `Status: ${state.health.status || 'ok'}`),
      ),
      el(
        'dl',
        { className: 'posture-grid' },
        postureItem('Key Encapsulation (At-Rest)', state.health.pq_kem || 'ML-KEM-1024+X25519', 'Hybrid NIST FIPS 203 + X25519 + AES-256-GCM'),
        postureItem('Audit Signatures', state.health.pq_sig || 'ML-DSA-65', 'NIST FIPS 204 hash-chained proofs'),
        postureItem('Blob Storage Backend', state.health.blob_backend || 'local_fs', 'Zero-database plain-file encrypted persistence'),
        postureItem('Email Delivery Adapter', state.health.email_provider || 'noop', 'Invites, receipts, expiry & security alerts'),
        postureItem('Passphrase KDF', 'Argon2id v19', 'Constant-time verification; header-only transport'),
        postureItem('Server Version', `v${state.health.version || '0.1.0'}`, 'Strict CSP · CSRF headers · Sliding-window rate limits'),
      ),
    );

    const sections = [quotaCard, postureCard];

    if (state.user?.is_admin) {
      sections.push(renderAdminQuotasCard());
    }
    if (state.user?.is_admin && state.config.email_capture_enabled) {
      sections.push(renderDevEmailsCard());
    }

    return el('div', { className: 'stack-6' }, sections);
  }

  function postureItem(label, value, sub) {
    return el(
      'div',
      { className: 'posture-tile' },
      el('dt', { className: 'posture-label' }, label),
      el('dd', { className: 'posture-value mono' }, value),
      el('dd', { className: 'posture-sub' }, sub),
    );
  }

  function renderAdminQuotasCard() {
    const emailInput = el('input', {
      id: 'admin-quota-email',
      type: 'email',
      className: 'input',
      placeholder: 'vip@example.com',
      required: true,
    });
    const sizeInput = el('input', {
      id: 'admin-quota-size',
      type: 'number',
      min: '1',
      step: 'any',
      className: 'input mono',
      placeholder: '5',
      required: true,
    });
    const unitSelect = el(
      'select',
      { id: 'admin-quota-unit', className: 'input select', 'aria-label': 'Quota unit' },
      el('option', { value: String(1024 * 1024) }, 'MiB'),
      el('option', { value: String(1024 * 1024 * 1024), selected: true }, 'GiB'),
    );

    const form = el(
      'form',
      {
        className: 'admin-quota-form',
        onSubmit: async (e) => {
          e.preventDefault();
          const email = validateEmail(emailInput.value);
          const num = Number.parseFloat(sizeInput.value);
          const mult = Number.parseInt(unitSelect.value, 10);
          if (!email) {
            showToast('Enter a valid email address.', 'warning');
            emailInput.focus();
            return;
          }
          if (!Number.isFinite(num) || num <= 0) {
            showToast('Enter a positive quota size.', 'warning');
            sizeInput.focus();
            return;
          }
          const bytes = Math.round(num * mult);
          try {
            await api.setAdminQuota(email, bytes);
            showToast(`Updated quota for ${email} to ${formatBytes(bytes)}`, 'success');
            emailInput.value = '';
            sizeInput.value = '';
            await loadSecurityExtras();
          } catch (err) {
            showToast(err.message || 'Failed to set quota override', 'danger');
          }
        },
      },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'admin-quota-email', className: 'field-label' }, 'User Email'),
        emailInput,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'admin-quota-size', className: 'field-label' }, 'New Quota Limit'),
        el('div', { className: 'input-group' }, sizeInput, unitSelect),
      ),
      el(
        'div',
        { className: 'field admin-quota-submit' },
        el('button', { type: 'submit', className: 'btn btn-primary' }, icon('plus', { size: 16 }), 'Set Override'),
      ),
    );

    return el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'admin-quotas-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'admin-quotas-heading', className: 'section-title' }, 'Admin · Per-User Quota Overrides'),
          el('p', { className: 'section-sub' }, 'Override the default storage quota for specific accounts (persisted in encrypted overrides.quotas.enc).'),
        ),
        el('span', { className: 'badge badge-pq' }, icon('shield', { size: 14 }), 'Admin Only'),
      ),
      form,
      state.adminLoading
        ? el('p', { className: 'caption-muted mt-4' }, 'Loading overrides…')
        : state.adminOverrides.length === 0
          ? el('p', { className: 'caption-muted mt-4' }, 'No custom per-user overrides configured.')
          : el(
              'div',
              { className: 'table-wrap mt-4' },
              el(
                'table',
                { className: 'data-table' },
                el(
                  'thead',
                  null,
                  el('tr', null, el('th', null, 'Email'), el('th', null, 'Quota Limit'), el('th', { className: 'col-actions' }, 'Actions')),
                ),
                el(
                  'tbody',
                  null,
                  state.adminOverrides.map((ov) =>
                    el(
                      'tr',
                      null,
                      el('td', { className: 'mono', dataset: { label: 'Email' } }, ov.email),
                      el('td', { className: 'mono tabular', dataset: { label: 'Limit' } }, formatBytes(ov.limit_bytes)),
                      el(
                        'td',
                        { className: 'col-actions', dataset: { label: 'Actions' } },
                        el(
                          'button',
                          {
                            type: 'button',
                            className: 'btn btn-danger-outline btn-sm',
                            onClick: async () => {
                              try {
                                await api.deleteAdminQuota(ov.email);
                                showToast(`Removed quota override for ${ov.email}`, 'success');
                                await loadSecurityExtras();
                              } catch (err) {
                                showToast(err.message || 'Failed to remove override', 'danger');
                              }
                            },
                          },
                          icon('trash', { size: 14 }),
                          'Remove',
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
    );
  }

  function renderDevEmailsCard() {
    return el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'outbox-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'outbox-heading', className: 'section-title' }, 'Email Outbox Preview (File Capture Mode)'),
          el('p', { className: 'section-sub' }, 'Inspect encrypted outgoing invites, download receipts, expiry alerts, and security notifications.'),
        ),
        el(
          'div',
          { className: 'btn-row' },
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-secondary btn-sm',
              onClick: () => loadSecurityExtras(),
            },
            icon('refresh', { size: 15 }),
            'Refresh',
          ),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-danger-outline btn-sm',
              disabled: state.devEmails.length === 0,
              onClick: async () => {
                try {
                  await api.clearDevEmails();
                  state.devEmails = [];
                  showToast('Cleared captured email outbox', 'info');
                  render();
                } catch (err) {
                  showToast(err.message || 'Failed to clear outbox', 'danger');
                }
              },
            },
            icon('trash', { size: 15 }),
            'Clear Outbox',
          ),
        ),
      ),
      state.devEmailsLoading
        ? el('p', { className: 'caption-muted' }, 'Loading captured emails…')
        : state.devEmails.length === 0
          ? el('div', { className: 'empty-state compact' }, el('p', { className: 'text-muted' }, 'No emails captured yet. Trigger a share invite or download receipt to inspect notifications here.'))
          : el(
              'div',
              { className: 'outbox-list' },
              state.devEmails.map((mail, idx) => {
                const toVal = Array.isArray(mail.to) ? mail.to.join(', ') : (mail.to || mail.recipient || '—');
                const ts = mail.captured_at || mail.sent_at || mail.created_at || mail.timestamp || null;
                const textBody = mail.text_body || mail.body_text || mail.text || '';
                const isOpen = state.expandedEmailIdx === idx;
                return el(
                  'article',
                  { className: 'outbox-item' },
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'outbox-header-btn',
                      'aria-expanded': String(isOpen),
                      onClick: () => {
                        state.expandedEmailIdx = isOpen ? null : idx;
                        render();
                      },
                    },
                    el('span', { className: 'outbox-icon' }, icon('mail', { size: 16 })),
                    el(
                      'span',
                      { className: 'outbox-summary' },
                      el('strong', { className: 'truncate' }, mail.subject || '(No subject)'),
                      el('span', { className: 'caption-muted mono truncate' }, `To: ${toVal}`),
                    ),
                    ts ? el('span', { className: 'caption-muted mono tabular' }, formatDateTimeShort(ts)) : null,
                    icon('chevronDown', { size: 16 }),
                  ),
                  isOpen
                    ? el(
                        'div',
                        { className: 'outbox-body' },
                        el('pre', { className: 'outbox-text mono' }, textBody || '(Empty text body)'),
                      )
                    : null,
                );
              }),
            ),
    );
  }

  // =========================================================================
  // Master Render
  // =========================================================================

  function renderPageHeader() {
    const meta = {
      assets: {
        title: 'Assets & Groups',
        sub: 'Encrypt, organize, and bundle files with ML-KEM-1024 + X25519 + AES-256-GCM.',
      },
      shares: {
        title: 'Managed Shares',
        sub: 'Capability-token share links with deterministic expiration, access control, and instant revocation.',
      },
      audit: {
        title: 'Audit Log',
        sub: 'SHA-256 hash-chained, ML-DSA-65 signed ledger with offline cryptographic proof exports.',
      },
      security: {
        title: 'Quota & Security',
        sub: 'Storage quota posture, post-quantum runtime parameters, and administrative controls.',
      },
    }[state.tab] || { title: 'Difundi Vault', sub: '' };

    return el(
      'div',
      { className: 'workspace-page-header' },
      el('h1', { className: 'page-h1' }, meta.title),
      meta.sub ? el('p', { className: 'page-sub' }, meta.sub) : null,
    );
  }

  function render() {
    clearAllCountdowns();
    clear(root);

    let panel;
    if (state.tab === 'assets') panel = renderAssetsView();
    else if (state.tab === 'shares') panel = renderSharesView();
    else if (state.tab === 'audit') panel = renderAuditView();
    else panel = renderSecurityView();

    root.appendChild(renderTopBar());
    root.appendChild(renderNavTabs());
    root.appendChild(
      el(
        'main',
        { id: 'main-content', tabindex: '-1', className: 'workspace-main' },
        renderPageHeader(),
        renderKpiBar(),
        el('div', { role: 'tabpanel', 'aria-labelledby': `tab-${state.tab}`, className: 'tab-panel' }, panel),
      ),
    );
    root.appendChild(
      el(
        'footer',
        { className: 'workspace-footer' },
        el(
          'div',
          { className: 'workspace-footer-inner' },
          el('span', null, `Difundi v${state.health.version || '0.1.0'} · Zero-Database Encrypted Vault`),
          el('span', { className: 'mono' }, `${state.health.pq_kem || 'ML-KEM-1024+X25519'} · ${state.health.pq_sig || 'ML-DSA-65'}`),
        ),
      ),
    );
  }

  await refreshCoreData();
}
