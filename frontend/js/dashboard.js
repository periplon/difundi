/**
 * Distribuk Authenticated Dashboard.
 * 5 focused views:
 *   1. Assets & Groups
 *   2. Shares
 *   3. Audit Log
 *   4. Privacy & Rights (GDPR / CCPA / LGPD / APPI / FADP / PIPEDA Self-Service DSAR)
 *   5. Quota & Security (including Admin Quota Overrides + Dev Email Outbox Preview)
 */

import * as api from './api.js';
import { createQrSvgElement, generateQrSvgString } from './qr.js';
import { t, onLocaleChange, renderLanguageSwitcher } from './i18n/index.js';
import { renderA11yTrigger, wireTablistKeyboard } from './a11y.js';
import {
  onComplianceChange,
  renderComplianceFooter,
  renderPrivacyRightsView,
} from './compliance.js';
import {
  isPreviewSupported,
  iconNameForMime,
  openAssetPreview,
} from './preview.js';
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
  formatNumber,
  truncateHash,
  toLocalDatetimeInputValue,
  validateEmail,
  validateDomain,
  normalizeLifecycle,
  describeAccessPolicy,
  extractShareTarget,
  getShareUrl,
  formatEventTypeLabel,
  formatAuditOutcomeLabel,
  copyToClipboard,
  showToast,
  openModal,
  closeModal,
  confirmDialog,
  registerCountdown,
  clearAllCountdowns,
  announce,
  captureFocusState,
  restoreFocusState,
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
  'otp_requested',
  'otp_verified',
  'otp_failed',
  'quota_override_updated',
  'audit_log_verified',
  'audit_log_exported',
  'consent_recorded',
  'consent_withdrawn',
  'personal_data_exported',
  'personal_data_erased',
  'profile_rectified',
  'terms_accepted',
  'abuse_report_submitted',
];

const PASTE_FORMATS = [
  { key: 'txt', ext: 'txt', mime: 'text/plain', labelKey: 'assets.formatTxt' },
  { key: 'md', ext: 'md', mime: 'text/markdown', labelKey: 'assets.formatMd' },
  { key: 'json', ext: 'json', mime: 'application/json', labelKey: 'assets.formatJson' },
  { key: 'csv', ext: 'csv', mime: 'text/csv', labelKey: 'assets.formatCsv' },
  { key: 'yaml', ext: 'yaml', mime: 'text/yaml', labelKey: 'assets.formatYaml' },
  { key: 'xml', ext: 'xml', mime: 'application/xml', labelKey: 'assets.formatXml' },
];

const MANAGED_PASTE_EXT_RE = /\.(txt|md|json|csv|yaml|yml|xml)$/i;
const DISALLOWED_PASTE_EXTS = new Set([
  'html', 'htm', 'xhtml', 'xht', 'shtml', 'shtm', 'mhtml', 'mht', 'hta',
  'svg', 'svgz', 'js', 'mjs', 'cjs',
]);
const BIDI_AND_CONTROL_RE = /[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const UTF8_ENCODER = new TextEncoder();

function validatePasteFilename(rawName) {
  const trimmed = String(rawName || '').trim();
  if (!trimmed) return null; // Blank filename auto-generates note-YYYYMMDD-HHMMSS.{ext}

  const basename = trimmed.split(/[/\\]/).pop() || '';
  let cleaned = basename.replace(BIDI_AND_CONTROL_RE, '');
  while (cleaned.includes('..')) {
    cleaned = cleaned.replace(/\.\./g, '');
  }
  const normalized = cleaned.replace(/^[\s.]+|[\s.]+$/g, '');
  if (!normalized || normalized.length > 255) {
    return t('assets.pasteInvalidFilename');
  }
  const dotIdx = normalized.lastIndexOf('.');
  if (dotIdx > 0 && dotIdx < normalized.length - 1) {
    const ext = normalized.slice(dotIdx + 1);
    if (ext.length <= 10 && /^[a-z0-9]+$/i.test(ext)) {
      const extLower = ext.toLowerCase();
      if (DISALLOWED_PASTE_EXTS.has(extLower)) {
        return t('assets.pasteDisallowedExt', { ext: extLower });
      }
    }
  }
  return null;
}

function getPasteFormatSpec(formatKey) {
  return PASTE_FORMATS.find((f) => f.key === formatKey) || PASTE_FORMATS[0];
}

function computePasteStats(text) {
  const bytes = UTF8_ENCODER.encode(text).length;
  const chars = text.length;
  const lines = text.length === 0 ? 0 : text.split(/\r\n|\r|\n/).length;
  return { bytes, chars, lines };
}

const DEFAULT_CONFIG = {
  max_single_asset_bytes: 52_428_800,
  max_group_bytes: 209_715_200,
  default_user_quota_bytes: 1_073_741_824,
  email_capture_enabled: false,
  otp_shares_enabled: false,
};

export async function renderDashboard(root, { user, publicConfig, health, onSignedOut }) {
  clearAllCountdowns();

  const unsubscribers = [];
  let unmounted = false;

  function cleanup() {
    unmounted = true;
    closeModal();
    clearShareCountdowns();
    clearLiveAnnounceTimers();
    clearAllCountdowns();
    for (const unsub of unsubscribers) {
      try {
        unsub();
      } catch {
        // ignore
      }
    }
    unsubscribers.length = 0;
  }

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
    uploadMode: 'files', // 'files' | 'paste'
    uploadGroupId: '',
    pasteFilename: '',
    pasteFormat: 'txt',
    pasteContent: '',
    pasteSubmitting: false,
    pasteError: null,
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
    if (['assets', 'shares', 'audit', 'privacy', 'security'].includes(hash)) return hash;
    return 'assets';
  }

  function setTab(nextTab, { focusTab = false } = {}) {
    if (state.tab === nextTab) {
      if (focusTab) {
        const elTab = document.getElementById(`tab-${nextTab}`);
        if (elTab) elTab.focus();
      }
      return;
    }
    state.tab = nextTab;
    try {
      window.history.replaceState(null, '', `#${nextTab}`);
    } catch {
      // ignore
    }
    if (nextTab === 'audit') {
      render();
      if (focusTab) {
        const elTab = document.getElementById(`tab-${nextTab}`);
        if (elTab) elTab.focus();
      }
      announce(t('dash.tabSwitched', { tab: tabTitle(nextTab) }));
      loadAuditData({ announceResult: false });
      return;
    }
    if (nextTab === 'security') {
      render();
      if (focusTab) {
        const elTab = document.getElementById(`tab-${nextTab}`);
        if (elTab) elTab.focus();
      }
      announce(t('dash.tabSwitched', { tab: tabTitle(nextTab) }));
      loadSecurityExtras();
      return;
    }
    render();
    if (focusTab) {
      const elTab = document.getElementById(`tab-${nextTab}`);
      if (elTab) elTab.focus();
    }
    announce(t('dash.tabSwitched', { tab: tabTitle(nextTab) }));
  }

  function tabTitle(tab) {
    switch (tab) {
      case 'assets': return t('dash.tab.assets');
      case 'shares': return t('dash.tab.shares');
      case 'audit': return t('dash.tab.audit');
      case 'privacy': return t('dash.tab.privacy');
      case 'security': return t('dash.tab.security');
      default: return t('common.brandName');
    }
  }

  let auditVerifyInFlight = null;
  let auditLoadSeq = 0;
  let auditVerifySeq = 0;
  let securityLoadSeq = 0;
  let viewHooks = {};
  let shareCountdownUnsubs = [];
  const liveAnnounceTimers = new Map();

  function clearShareCountdowns() {
    for (const unsub of shareCountdownUnsubs) {
      try {
        unsub();
      } catch {
        // ignore
      }
    }
    shareCountdownUnsubs = [];
  }

  function clearLiveAnnounceTimers() {
    for (const timer of liveAnnounceTimers.values()) {
      window.clearTimeout(timer);
    }
    liveAnnounceTimers.clear();
  }

  function cancelLiveStatus(key) {
    const prevTimer = liveAnnounceTimers.get(key);
    if (prevTimer) {
      window.clearTimeout(prevTimer);
      liveAnnounceTimers.delete(key);
    }
  }

  function scheduleLiveStatus(key, statusNode, message, { immediate = false, isComposing = false } = {}) {
    cancelLiveStatus(key);
    if (!statusNode || isComposing) return;
    const apply = () => {
      liveAnnounceTimers.delete(key);
      if (!unmounted && statusNode.isConnected) {
        statusNode.textContent = message;
      }
    };
    if (immediate) {
      apply();
    } else {
      liveAnnounceTimers.set(key, window.setTimeout(apply, 350));
    }
  }

  function createSearchControl({
    id,
    clearId,
    controlsId,
    liveStatusKey = null,
    value,
    placeholder,
    ariaLabel,
    onQueryChange,
  }) {
    let composing = false;
    const clearBtn = el(
      'button',
      {
        id: clearId,
        type: 'button',
        className: 'search-clear-btn',
        'aria-label': t('common.clearSearch'),
        hidden: !value,
        onClick: () => {
          composing = false;
          input.value = '';
          clearBtn.hidden = true;
          onQueryChange('', { immediate: true, isComposing: false });
          input.focus({ preventScroll: true });
        },
      },
      icon('x', { size: 15 }),
    );

    const input = el('input', {
      id,
      type: 'search',
      className: 'input search-input',
      autocomplete: 'off',
      spellcheck: 'false',
      placeholder,
      'aria-label': ariaLabel,
      'aria-controls': controlsId,
      value,
      onCompositionstart: () => {
        composing = true;
        if (liveStatusKey) cancelLiveStatus(liveStatusKey);
      },
      onCompositionend: (e) => {
        composing = false;
        clearBtn.hidden = !e.target.value;
        onQueryChange(e.target.value, { immediate: false, isComposing: false });
      },
      onInput: (e) => {
        const nextVal = e.target.value;
        clearBtn.hidden = !nextVal;
        onQueryChange(nextVal, { immediate: false, isComposing: Boolean(composing) });
      },
      onKeydown: (e) => {
        if (composing || e.isComposing || e.keyCode === 229) return;
        if (e.key === 'Escape' && input.value) {
          e.preventDefault();
          e.stopPropagation();
          input.value = '';
          clearBtn.hidden = true;
          onQueryChange('', { immediate: true, isComposing: false });
        }
      },
    });

    const wrap = el(
      'div',
      { className: 'search-wrap' },
      icon('search', { size: 16, className: 'search-icon' }),
      input,
      clearBtn,
    );
    return { wrap, input, clearBtn };
  }

  function updateKpiAuditCardInPlace() {
    const cardHost = document.getElementById('kpi-audit-card-host');
    if (!cardHost) return;
    const auditOk = state.auditVerify ? state.auditVerify.valid : null;
    clear(cardHost);
    cardHost.appendChild(el('div', { className: 'kpi-label' }, t('kpi.auditChainPosture')));
    cardHost.appendChild(
      el(
        'div',
        { className: 'kpi-status-line' },
        auditOk === true
          ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), t('kpi.chainVerified'))
          : auditOk === false
            ? el('span', { className: 'badge badge-danger' }, icon('shieldAlert', { size: 14 }), t('kpi.tamperDetected'))
            : el('span', { className: 'badge badge-pq' }, icon('shield', { size: 14 }), t('kpi.mldsaSigned')),
      ),
    );
    cardHost.appendChild(
      el(
        'div',
        { className: 'kpi-sub mono tabular' },
        state.auditVerify
          ? t('kpi.signedEntries', { count: formatNumber(state.auditVerify.entries_verified ?? 0) })
          : t('kpi.sigActive', { sig: state.health.pq_sig || 'ML-DSA-65' }),
      ),
    );
  }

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
    if (unmounted) return;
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

    if (unmounted) return;
    if (quotaRes.status === 'fulfilled' && quotaRes.value) state.quota = quotaRes.value;
    if (assetsRes.status === 'fulfilled' && assetsRes.value) {
      state.assets = Array.isArray(assetsRes.value.assets) ? assetsRes.value.assets : [];
    }
    if (groupsRes.status === 'fulfilled' && groupsRes.value) {
      state.groups = Array.isArray(groupsRes.value.groups) ? groupsRes.value.groups : [];
      if (state.uploadGroupId && !state.groups.some((g) => g.id === state.uploadGroupId)) {
        state.uploadGroupId = '';
      }
      if (state.assetGroupFilter && !state.groups.some((g) => g.id === state.assetGroupFilter)) {
        state.assetGroupFilter = '';
      }
    }
    if (sharesRes.status === 'fulfilled' && sharesRes.value) {
      state.shares = Array.isArray(sharesRes.value.shares) ? sharesRes.value.shares : [];
    }
    if (verifyRes.status === 'fulfilled' && verifyRes.value) {
      state.auditVerify = verifyRes.value;
    }
    state.loadingCore = false;

    render();
    if (state.tab === 'audit') {
      loadAuditData({ announceResult: false });
    } else if (state.tab === 'security') {
      loadSecurityExtras();
    }
  }

  async function loadAuditData({ paginationSource = null, announceResult = true } = {}) {
    if (unmounted) return;
    const reqSeq = ++auditLoadSeq;
    state.auditLoading = true;
    if (state.tab === 'audit' && viewHooks.renderAuditTable) {
      viewHooks.renderAuditTable({ immediateAnnounce: false, announceResult: false });
    }
    try {
      let listData = await api.listAudit({
        limit: state.auditLimit,
        offset: state.auditOffset,
        event_type: state.auditEventType,
      });
      if (unmounted || reqSeq !== auditLoadSeq) return;
      const latestTotal = Number(listData.total ?? (Array.isArray(listData.entries) ? listData.entries.length : 0));
      const verifiedLast = Number(state.auditVerify?.last_sequence ?? 0);
      if (!state.auditVerify || (state.auditEventType === '' && state.auditOffset === 0 && latestTotal > verifiedLast)) {
        try {
          const freshVerify = await api.verifyAudit();
          if (unmounted || reqSeq !== auditLoadSeq) return;
          state.auditVerify = freshVerify;
          listData = await api.listAudit({
            limit: state.auditLimit,
            offset: state.auditOffset,
            event_type: state.auditEventType,
          });
          if (unmounted || reqSeq !== auditLoadSeq) return;
        } catch {
          // Preserve existing verification state if re-verify fails transiently
        }
      }
      if (unmounted || reqSeq !== auditLoadSeq) return;
      state.auditEntries = Array.isArray(listData.entries) ? listData.entries : [];
      state.auditTotal = Number(listData.total ?? state.auditEntries.length);
      state.auditSignerKeyId = listData.signer_key_id || state.auditSignerKeyId;
    } catch (err) {
      if (!unmounted && reqSeq === auditLoadSeq) {
        showToast(err?.message || t('audit.loadFailed'), 'danger');
      }
    } finally {
      if (!unmounted && reqSeq === auditLoadSeq) {
        state.auditLoading = false;
        updateKpiAuditCardInPlace();
        if (state.tab === 'audit' && viewHooks.renderAuditTable) {
          viewHooks.renderAuditVerify?.();
          viewHooks.renderAuditTable({ immediateAnnounce: true, announceResult, paginationSource });
        }
      }
    }
  }

  async function reverifyAuditChain() {
    if (unmounted || state.auditVerifying) return;
    const verifySeq = ++auditVerifySeq;
    let listSeq = null;
    const restoreFocusAfterVerify = document.activeElement?.id === 'audit-reverify-btn';
    state.auditVerifying = true;
    if (state.tab === 'audit' && viewHooks.renderAuditVerify) {
      viewHooks.renderAuditVerify();
    }
    try {
      const verifyRes = await api.verifyAudit();
      if (unmounted || verifySeq !== auditVerifySeq) return;
      state.auditVerify = verifyRes;
      if (state.auditVerify?.valid) {
        showToast(t('audit.verifiedToast', { count: formatNumber(state.auditVerify.entries_verified ?? 0) }), 'success');
      } else {
        showToast(t('audit.tamperToast'), 'danger');
      }
      listSeq = ++auditLoadSeq;
      const listData = await api.listAudit({
        limit: state.auditLimit,
        offset: state.auditOffset,
        event_type: state.auditEventType,
      });
      if (unmounted || listSeq !== auditLoadSeq) return;
      state.auditEntries = Array.isArray(listData.entries) ? listData.entries : [];
      state.auditTotal = Number(listData.total ?? state.auditEntries.length);
      state.auditLoading = false;
    } catch (err) {
      if (!unmounted && verifySeq === auditVerifySeq) {
        showToast(err?.message || t('audit.verifyFailed'), 'danger');
      }
    } finally {
      if (!unmounted && listSeq !== null && listSeq === auditLoadSeq) {
        state.auditLoading = false;
      }
      if (!unmounted && verifySeq === auditVerifySeq) {
        state.auditVerifying = false;
        updateKpiAuditCardInPlace();
        if (state.tab === 'audit' && viewHooks.renderAuditVerify) {
          viewHooks.renderAuditVerify({ restoreFocusAfterVerify });
          viewHooks.renderAuditTable?.({ immediateAnnounce: false, announceResult: false });
        }
      }
    }
  }

  async function loadSecurityExtras() {
    if (unmounted) return;
    const reqSeq = ++securityLoadSeq;
    const tasks = [
      api.getQuota().then((q) => { if (!unmounted && reqSeq === securityLoadSeq) state.quota = q; }).catch(() => {}),
      api.getHealth().then((h) => { if (!unmounted && reqSeq === securityLoadSeq) state.health = h; }).catch(() => {}),
      ensureAuditVerified(),
    ];
    if (state.user?.is_admin) {
      state.adminLoading = true;
      tasks.push(
        api.listAdminQuotas()
          .then((res) => {
            if (!unmounted && reqSeq === securityLoadSeq) {
              state.adminOverrides = Array.isArray(res?.overrides) ? res.overrides : [];
            }
          })
          .catch((err) => {
            if (!unmounted && reqSeq === securityLoadSeq) {
              showToast(err?.message || t('security.adminLoadFailed'), 'danger');
            }
          })
          .finally(() => {
            if (reqSeq === securityLoadSeq) state.adminLoading = false;
          }),
      );
    }
    if (state.user?.is_admin && state.config.email_capture_enabled) {
      state.devEmailsLoading = true;
      tasks.push(
        api.listDevEmails()
          .then((res) => {
            if (!unmounted && reqSeq === securityLoadSeq) {
              state.devEmails = Array.isArray(res?.emails) ? res.emails : [];
            }
          })
          .catch(() => {})
          .finally(() => {
            if (reqSeq === securityLoadSeq) state.devEmailsLoading = false;
          }),
      );
    }
    if (state.tab === 'security' && viewHooks.refreshSecurity) {
      viewHooks.refreshSecurity();
    }
    await Promise.all(tasks);
    if (!unmounted && reqSeq === securityLoadSeq) {
      updateKpiAuditCardInPlace();
      if (state.tab === 'security' && viewHooks.refreshSecurity) {
        viewHooks.refreshSecurity();
      }
    }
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
    const targetGroup = state.uploadGroupId ? getGroupById(state.uploadGroupId) : null;
    const targetGroupId = targetGroup ? targetGroup.id : null;
    let runningRemaining = limits.userRemaining;
    let runningGroupSize = targetGroup ? Number(targetGroup.total_size_bytes || 0) : 0;

    for (const file of files) {
      if (file.size === 0) {
        showToast(t('assets.emptyFileWarn', { name: file.name }), 'warning');
        continue;
      }
      if (file.size > limits.maxSingle) {
        showToast(
          t('assets.exceedsSingleLimit', {
            name: file.name,
            size: formatBytes(file.size),
            limit: formatBytes(limits.maxSingle),
          }),
          'danger',
        );
        continue;
      }
      if (file.size > runningRemaining) {
        showToast(
          t('assets.exceedsQuota', {
            name: file.name,
            size: formatBytes(file.size),
            remaining: formatBytes(runningRemaining),
          }),
          'danger',
        );
        continue;
      }
      if (targetGroup && runningGroupSize + file.size > limits.maxGroup) {
        showToast(
          t('assets.exceedsGroupLimit', {
            name: file.name,
            limit: formatBytes(limits.maxGroup),
            group: targetGroup.name,
          }),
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
        showToast(t('assets.storedToast', { name: file.name }), 'success');
      } catch (err) {
        uploadItem.status = err.code === 'ABORTED' ? 'cancelled' : 'error';
        uploadItem.error = err.message || t('assets.uploadFailed');
        if (err.code !== 'ABORTED') {
          showToast(uploadItem.error, 'danger');
        }
      }
      if (!unmounted) render();
    }

    await refreshCoreData({ silent: true });
    scheduleCompletedUploadCleanup();
  }

  function updateUploadBarInPlace(uploadItem) {
    const fill = document.querySelector(`[data-upload-fill="${uploadItem.id}"]`);
    const label = document.querySelector(`[data-upload-pct="${uploadItem.id}"]`);
    if (fill) fill.style.width = `${uploadItem.percent}%`;
    if (label) label.textContent = `${uploadItem.percent}%`;
  }

  function scheduleCompletedUploadCleanup() {
    window.setTimeout(() => {
      if (unmounted) return;
      const beforeCount = state.uploads.length;
      state.uploads = state.uploads.filter((u) => u.status === 'uploading' || u.status === 'error');
      if (state.uploads.length === beforeCount) return;

      // Remove finished upload rows in place so we never rebuild the DOM or steal focus mid-typing.
      const activeIds = new Set(state.uploads.map((u) => u.id));
      const queueEl = document.querySelector('.upload-queue');
      if (queueEl) {
        queueEl.querySelectorAll('[data-upload-row]').forEach((row) => {
          if (!activeIds.has(row.getAttribute('data-upload-row'))) {
            row.remove();
          }
        });
        if (queueEl.children.length === 0) {
          queueEl.remove();
        }
      }
    }, 3000);
  }

  function validatePasteDraft() {
    const limits = effectiveLimits();
    const stats = computePasteStats(state.pasteContent);
    const targetGroup = state.uploadGroupId ? getGroupById(state.uploadGroupId) : null;
    const targetGroupId = targetGroup ? targetGroup.id : null;
    const filenameError = validatePasteFilename(state.pasteFilename);

    let quotaError = null;
    if (stats.bytes > limits.maxSingle) {
      quotaError = t('assets.pasteExceedsSingleLimit', {
        size: formatBytes(stats.bytes),
        limit: formatBytes(limits.maxSingle),
      });
    } else if (stats.bytes > limits.userRemaining) {
      quotaError = t('assets.pasteExceedsQuota', {
        size: formatBytes(stats.bytes),
        remaining: formatBytes(limits.userRemaining),
      });
    } else if (targetGroup && Number(targetGroup.total_size_bytes || 0) + stats.bytes > limits.maxGroup) {
      quotaError = t('assets.pasteExceedsGroupLimit', {
        limit: formatBytes(limits.maxGroup),
        group: targetGroup.name,
      });
    }

    return { stats, quotaError, filenameError, targetGroupId };
  }

  async function handleCreateTextAsset() {
    if (state.pasteSubmitting) return;
    const { stats, quotaError, filenameError, targetGroupId } = validatePasteDraft();
    if (filenameError) {
      state.pasteError = filenameError;
      showToast(filenameError, 'danger');
      if (viewHooks.syncPasteMeta) {
        viewHooks.syncPasteMeta();
        document.getElementById('paste-filename-input')?.focus();
      } else {
        render();
      }
      return;
    }
    if (stats.bytes === 0) {
      state.pasteError = t('assets.pasteEmptyError');
      if (viewHooks.syncPasteMeta) {
        viewHooks.syncPasteMeta();
        document.getElementById('paste-text-input')?.focus();
      } else {
        render();
      }
      return;
    }
    if (quotaError) {
      state.pasteError = quotaError;
      showToast(quotaError, 'danger');
      if (viewHooks.syncPasteMeta) {
        viewHooks.syncPasteMeta();
        document.getElementById('paste-text-input')?.focus();
      } else {
        render();
      }
      return;
    }

    const fmt = getPasteFormatSpec(state.pasteFormat);
    const trimmedName = state.pasteFilename.trim();
    const displayName = trimmedName || `note.${fmt.ext}`;
    const abortCtrl = new AbortController();

    state.pasteSubmitting = true;
    state.pasteError = null;

    const uploadItem = {
      id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
      name: displayName,
      size: stats.bytes,
      percent: 45,
      status: 'uploading',
      error: null,
      abort: () => abortCtrl.abort(),
    };
    state.uploads.unshift(uploadItem);
    render();

    let succeeded = false;
    try {
      const created = await api.createTextAsset({
        filename: trimmedName || null,
        content: state.pasteContent,
        contentType: fmt.mime,
        groupId: targetGroupId,
        signal: abortCtrl.signal,
      });
      uploadItem.name = created.filename || displayName;
      uploadItem.size = created.size_bytes ?? stats.bytes;
      uploadItem.percent = 100;
      uploadItem.status = 'done';
      uploadItem.abort = null;
      succeeded = true;

      state.pasteContent = '';
      state.pasteFilename = '';
      state.pasteError = null;
      showToast(t('assets.storedToast', { name: uploadItem.name }), 'success');
      announce(t('assets.storedToast', { name: uploadItem.name }));
      await refreshCoreData({ silent: true });
    } catch (err) {
      // Remove the transient upload row on error/cancel because #paste-quota-alert + toast already report it.
      state.uploads = state.uploads.filter((u) => u.id !== uploadItem.id);
      if (err && err.code === 'ABORTED') {
        showToast(t('assets.uploadCancelled'), 'info');
      } else {
        state.pasteError = (err && err.message) || t('assets.uploadFailed');
        showToast(state.pasteError, 'danger');
      }
    } finally {
      state.pasteSubmitting = false;
      if (!unmounted) render();
      if (succeeded) {
        scheduleCompletedUploadCleanup();
      }
    }
  }

  // =========================================================================
  // Modals: Group Create/Edit, Share Create, Share Ready / QR Code, Revoke
  // =========================================================================

  function openGroupModal(existingGroup = null) {
    const isEdit = Boolean(existingGroup);
    const limits = effectiveLimits();
    const selectedIds = new Set(existingGroup?.asset_ids || []);
    const nameVal = existingGroup?.name || '';
    const descVal = existingGroup?.description || '';
    let saving = false;

    const errorBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });

    const nameInput = el('input', {
      id: 'group-name-input',
      type: 'text',
      className: 'input',
      placeholder: t('groups.namePlaceholder'),
      maxlength: '120',
      required: true,
      value: nameVal,
    });

    const descInput = el('textarea', {
      id: 'group-desc-input',
      className: 'input textarea',
      rows: '2',
      maxlength: '1000',
      placeholder: t('groups.descPlaceholder'),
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
        ? t('groups.exceedsBudget', { delta: formatBytes(total - limits.maxGroup) })
        : t(selectedIds.size === 1 ? 'groups.selectedOne' : 'groups.selectedMany', { count: formatNumber(selectedIds.size) });
      meterStatus.className = over ? 'text-danger caption-strong' : 'caption-muted';
      submitBtn.disabled = saving || over;
    }

    const assetChecklist = el(
      'div',
      { className: 'asset-picker-list', role: 'group', 'aria-label': t('groups.selectAssetsAria') },
      state.assets.length === 0
        ? el('p', { className: 'caption-muted pad-3' }, t('groups.uploadFirst'))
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
              el('span', { className: 'asset-picker-name truncate bidi-ltr' }, asset.filename),
              el('span', { className: 'mono tabular caption-muted' }, formatBytes(asset.size_bytes)),
            );
          }),
    );

    const submitBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary' },
      icon('folder', { size: 16 }),
      isEdit ? t('groups.saveBtn') : t('groups.createBtn'),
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
            errorBanner.textContent = t('groups.nameRequired');
            errorBanner.hidden = false;
            nameInput.focus();
            return;
          }
          if (computeSelectedBytes() > limits.maxGroup) {
            errorBanner.textContent = t('groups.totalExceedsMax', { max: formatBytes(limits.maxGroup) });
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
              showToast(t('groups.updatedToast', { name: trimmedName }), 'success');
            } else {
              await api.createGroup(payload);
              showToast(t('groups.createdToast', { name: trimmedName }), 'success');
            }
            closeModal();
            await refreshCoreData({ silent: true });
          } catch (err) {
            saving = false;
            updateGroupMeter();
            errorBanner.textContent = err.message || t('groups.saveFailed');
            errorBanner.hidden = false;
          }
        },
      },
      errorBanner,
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'group-name-input', className: 'field-label' }, t('groups.nameLabel')),
        nameInput,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'group-desc-input', className: 'field-label' }, t('groups.descLabel')),
        descInput,
      ),
      el(
        'div',
        { className: 'field' },
        el(
          'div',
          { className: 'field-label-row' },
          el('span', { className: 'field-label' }, t('groups.budgetLabel')),
          meterText,
        ),
        el('div', { className: 'progress-track' }, meterBarFill),
        meterStatus,
      ),
      el(
        'div',
        { className: 'field' },
        el('span', { className: 'field-label' }, t('groups.selectAssetsLabel')),
        assetChecklist,
      ),
    );

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() }, t('common.cancel')),
      submitBtn,
    );

    submitBtn.setAttribute('form', 'group-modal-form');
    updateGroupMeter();

    openModal({
      title: isEdit ? t('groups.modalEditTitle', { name: existingGroup.name }) : t('groups.modalCreateTitle'),
      subtitle: t('groups.modalSubtitle'),
      body: form,
      footer,
      size: 'md',
    });
  }

  function openQrModal(share, { newlyCreated = false } = {}) {
    const shareUrl = getShareUrl(share);
    const policy = describeAccessPolicy(share.access_policy, share.access_policy_type);
    const hasPass = Boolean(share.has_passphrase || share.requires_passphrase || share.passphrase_hash);
    const qrSvg = createQrSvgElement(shareUrl, { pixelSize: 220, label: t('qr.svgAria') });

    const downloadSvg = () => {
      const svgText = generateQrSvgString(shareUrl, { pixelSize: 320 });
      const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `distribuk-share-qr-${(share.id || 'link').slice(0, 8)}.svg`;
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
            el('span', null, t('qr.createdAlert')),
          )
        : null,
      el('div', { className: 'qr-frame' }, qrSvg),
      el(
        'div',
        { className: 'badge-row center-row' },
        el('span', { className: policy.type === 'email_otp' ? 'badge badge-otp' : 'badge badge-neutral' }, icon(policy.icon, { size: 14 }), policy.label),
        hasPass ? el('span', { className: 'badge badge-pq' }, icon('key', { size: 14 }), t('qr.passphraseProtected')) : null,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'qr-share-url', className: 'field-label' }, t('qr.shareLinkLabel')),
        el(
          'div',
          { className: 'input-group' },
          el('input', {
            id: 'qr-share-url',
            type: 'text',
            className: 'input mono bidi-ltr',
            value: shareUrl,
            readonly: true,
            onClick: (e) => e.target.select(),
          }),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-primary',
              onClick: () => copyToClipboard(shareUrl, t('qr.linkCopied')),
            },
            icon('copy', { size: 16 }),
            t('common.copy'),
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
        t('qr.downloadSvg'),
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
          t('common.openPortal'),
        ),
        el('button', { type: 'button', className: 'btn btn-primary', onClick: () => closeModal() }, t('common.done')),
      ),
    );

    openModal({
      title: newlyCreated ? t('qr.readyTitle') : (share.title || t('qr.defaultTitle')),
      subtitle: t('qr.subtitle'),
      body,
      footer,
      size: 'sm',
    });
  }

  function openCreateShareModal({ targetKind = 'asset', targetId = '' } = {}) {
    if (state.assets.length === 0 && state.groups.length === 0) {
      showToast(t('shares.uploadBeforeShare'), 'warning');
      return;
    }

    let selectedKind = targetKind === 'group' && state.groups.length > 0 ? 'group' : (state.assets.length > 0 ? 'asset' : 'group');
    let selectedTargetId = targetId || (selectedKind === 'asset' ? state.assets[0]?.id : state.groups[0]?.id) || '';
    let policyType = 'public_link';
    let emailChips = [];
    let domainChips = [];
    let otpEmailChips = [];
    let otpDomainChips = [];
    let usePassphrase = false;
    let showPass = false;
    let expiryPreset = '24h';
    let burnAfterRead = false;
    let submitting = false;
    const otpEnabled = Boolean(state.config.otp_shares_enabled);

    const errorBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });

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
    }, icon('file', { size: 15 }), t('shareModal.singleAssetCount', { count: formatNumber(state.assets.length) }));

    const kindGroupBtn = el('button', {
      type: 'button',
      className: `seg-btn ${selectedKind === 'group' ? 'active' : ''}`,
      disabled: state.groups.length === 0,
      onClick: () => {
        selectedKind = 'group';
        selectedTargetId = state.groups[0]?.id || '';
        refreshTargetOptions();
      },
    }, icon('folder', { size: 15 }), t('shareModal.assetGroupCount', { count: formatNumber(state.groups.length) }));

    function refreshTargetOptions() {
      kindAssetBtn.classList.toggle('active', selectedKind === 'asset');
      kindGroupBtn.classList.toggle('active', selectedKind === 'group');
      clear(targetSelect);
      const list = selectedKind === 'asset' ? state.assets : state.groups;
      for (const item of list) {
        const label = selectedKind === 'asset'
          ? `${item.filename} (${formatBytes(item.size_bytes)})`
          : t('shareModal.groupOptionLabel', {
              name: item.name,
              count: formatNumber((item.asset_ids || []).length),
              size: formatBytes(item.total_size_bytes),
            });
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
      placeholder: t('shareModal.shareTitlePlaceholder'),
    });

    const policyOptions = [
      { id: 'public_link', title: t('policy.publicLink'), desc: t('policy.publicLinkCardDesc'), icon: 'globe', disabled: false },
      { id: 'authenticated_any', title: t('policy.authenticatedAnyTitle'), desc: t('policy.authenticatedCardDesc'), icon: 'user', disabled: false },
      { id: 'specific_emails', title: t('policy.specificEmails'), desc: t('policy.specificEmailsCardDesc'), icon: 'mail', disabled: false },
      { id: 'allowed_domains', title: t('policy.allowedDomains'), desc: t('policy.allowedDomainsCardDesc'), icon: 'users', disabled: false },
      { id: 'email_otp', title: t('policy.emailOtp'), desc: t('policy.emailOtpCardDesc'), icon: 'mailCheck', disabled: !otpEnabled },
    ];

    const otpDisabledNote = el(
      'div',
      {
        id: 'share-otp-disabled-note',
        className: 'inline-alert inline-alert-info',
        hidden: otpEnabled,
      },
      icon('alert', { size: 16 }),
      el('span', null, t('shareModal.otpDisabledNote')),
    );

    const emailPanel = el('div', { className: 'subpanel', hidden: true });
    const emailChipList = el('div', { className: 'chip-list' });
    const emailEntryInput = el('input', {
      id: 'share-email-input',
      type: 'text',
      className: 'input bidi-ltr',
      placeholder: t('shareModal.emailsPlaceholder'),
    });
    const emailValidationMsg = el('p', { className: 'field-error', hidden: true });

    const domainPanel = el('div', { className: 'subpanel', hidden: true });
    const domainChipList = el('div', { className: 'chip-list' });
    const domainEntryInput = el('input', {
      id: 'share-domain-input',
      type: 'text',
      className: 'input bidi-ltr',
      placeholder: t('shareModal.domainsPlaceholder'),
    });
    const domainValidationMsg = el('p', { className: 'field-error', hidden: true });

    const otpPanel = el('div', { id: 'share-otp-panel', className: 'subpanel otp-restriction-panel', hidden: true });
    const otpEmailChipList = el('div', { id: 'share-otp-email-chips', className: 'chip-list' });
    const otpEmailValidationMsg = el('p', {
      id: 'share-otp-email-error',
      className: 'field-error',
      role: 'alert',
      hidden: true,
    });
    const otpEmailEntryInput = el('input', {
      id: 'share-otp-email-input',
      type: 'text',
      className: 'input mono bidi-ltr',
      dir: 'ltr',
      placeholder: t('shareModal.otpEmailsPlaceholder'),
      'aria-describedby': 'share-otp-email-error',
      onInput: () => {
        if (!otpEmailValidationMsg.hidden) {
          otpEmailValidationMsg.hidden = true;
          otpEmailValidationMsg.textContent = '';
          otpEmailEntryInput.removeAttribute('aria-invalid');
        }
      },
    });

    const otpDomainChipList = el('div', { id: 'share-otp-domain-chips', className: 'chip-list' });
    const otpDomainValidationMsg = el('p', {
      id: 'share-otp-domain-error',
      className: 'field-error',
      role: 'alert',
      hidden: true,
    });
    const otpDomainEntryInput = el('input', {
      id: 'share-otp-domain-input',
      type: 'text',
      className: 'input mono bidi-ltr',
      dir: 'ltr',
      placeholder: t('shareModal.otpDomainsPlaceholder'),
      'aria-describedby': 'share-otp-domain-error',
      onInput: () => {
        if (!otpDomainValidationMsg.hidden) {
          otpDomainValidationMsg.hidden = true;
          otpDomainValidationMsg.textContent = '';
          otpDomainEntryInput.removeAttribute('aria-invalid');
        }
      },
    });

    function renderChips(listNode, items, onRemove, prefix = '', fallbackFocusEl = null) {
      clear(listNode);
      items.forEach((item, idx) => {
        listNode.appendChild(
          el(
            'span',
            { className: 'chip mono bidi-ltr' },
            el('span', null, `${prefix}${item}`),
            el(
              'button',
              {
                type: 'button',
                className: 'chip-remove',
                'aria-label': t('shareModal.removeItemAria', { item }),
                onClick: () => {
                  onRemove(item);
                  const remaining = listNode.querySelectorAll('.chip-remove');
                  if (remaining.length > 0) {
                    const nextBtn = remaining[Math.min(idx, remaining.length - 1)];
                    nextBtn?.focus();
                  } else if (fallbackFocusEl && typeof fallbackFocusEl.focus === 'function') {
                    fallbackFocusEl.focus();
                  }
                },
              },
              icon('x', { size: 13 }),
            ),
          ),
        );
      });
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
        emailValidationMsg.textContent = t('shareModal.invalidEmails', { list: bad.join(', ') });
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
      }, '', emailEntryInput);
      renderChips(domainChipList, domainChips, (val) => {
        domainChips = domainChips.filter((x) => x !== val);
        syncChips();
      }, '@', domainEntryInput);
      renderChips(otpEmailChipList, otpEmailChips, (val) => {
        otpEmailChips = otpEmailChips.filter((x) => x !== val);
        syncChips();
        updateInviteRowState();
      }, '', otpEmailEntryInput);
      renderChips(otpDomainChipList, otpDomainChips, (val) => {
        otpDomainChips = otpDomainChips.filter((x) => x !== val);
        syncChips();
      }, '@', otpDomainEntryInput);
    }

    function commitOtpEmailInput() {
      const raw = otpEmailEntryInput.value.trim();
      if (!raw) return true;
      const parts = raw.split(/[\s,;]+/).filter(Boolean);
      const bad = [];
      for (const part of parts) {
        const valid = validateEmail(part);
        if (valid) {
          if (!otpEmailChips.includes(valid)) otpEmailChips.push(valid);
        } else {
          bad.push(part);
        }
      }
      if (bad.length > 0) {
        otpEmailValidationMsg.textContent = t('shareModal.invalidEmails', { list: bad.join(', ') });
        otpEmailValidationMsg.hidden = false;
        otpEmailEntryInput.setAttribute('aria-invalid', 'true');
        otpEmailEntryInput.value = bad.join(', ');
      } else {
        otpEmailValidationMsg.hidden = true;
        otpEmailValidationMsg.textContent = '';
        otpEmailEntryInput.removeAttribute('aria-invalid');
        otpEmailEntryInput.value = '';
      }
      syncChips();
      updateInviteRowState();
      return bad.length === 0;
    }

    function commitOtpDomainInput() {
      const raw = otpDomainEntryInput.value.trim();
      if (!raw) return true;
      const parts = raw.split(/[\s,;]+/).filter(Boolean);
      const bad = [];
      for (const part of parts) {
        const valid = validateDomain(part);
        if (valid) {
          if (!otpDomainChips.includes(valid)) otpDomainChips.push(valid);
        } else {
          bad.push(part);
        }
      }
      if (bad.length > 0) {
        otpDomainValidationMsg.textContent = t('shareModal.invalidDomains', { list: bad.join(', ') });
        otpDomainValidationMsg.hidden = false;
        otpDomainEntryInput.setAttribute('aria-invalid', 'true');
        otpDomainEntryInput.value = bad.join(', ');
      } else {
        otpDomainValidationMsg.hidden = true;
        otpDomainValidationMsg.textContent = '';
        otpDomainEntryInput.removeAttribute('aria-invalid');
        otpDomainEntryInput.value = '';
      }
      syncChips();
      return bad.length === 0;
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
        domainValidationMsg.textContent = t('shareModal.invalidDomains', { list: bad.join(', ') });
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
      el('label', { for: 'share-email-input', className: 'field-label' }, t('shareModal.emailsLabel')),
      el(
        'div',
        { className: 'input-group' },
        emailEntryInput,
        el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => commitEmailInput() }, t('common.add')),
      ),
      emailValidationMsg,
      emailChipList,
    );

    domainPanel.append(
      el('label', { for: 'share-domain-input', className: 'field-label' }, t('shareModal.domainsLabel')),
      el(
        'div',
        { className: 'input-group' },
        domainEntryInput,
        el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => commitDomainInput() }, t('common.add')),
      ),
      domainValidationMsg,
      domainChipList,
    );

    otpEmailEntryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commitOtpEmailInput();
      }
    });
    otpEmailEntryInput.addEventListener('blur', () => commitOtpEmailInput());

    otpDomainEntryInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ',') {
        e.preventDefault();
        commitOtpDomainInput();
      }
    });
    otpDomainEntryInput.addEventListener('blur', () => commitOtpDomainInput());

    otpPanel.append(
      el('p', { className: 'field-hint otp-panel-hint' }, t('shareModal.otpRestrictionHint')),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'share-otp-email-input', className: 'field-label' }, t('shareModal.otpEmailsLabel')),
        el(
          'div',
          { className: 'input-group' },
          otpEmailEntryInput,
          el(
            'button',
            {
              id: 'share-otp-email-add-btn',
              type: 'button',
              className: 'btn btn-secondary',
              onClick: () => commitOtpEmailInput(),
            },
            t('common.add'),
          ),
        ),
        otpEmailValidationMsg,
        otpEmailChipList,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'share-otp-domain-input', className: 'field-label' }, t('shareModal.otpDomainsLabel')),
        el(
          'div',
          { className: 'input-group' },
          otpDomainEntryInput,
          el(
            'button',
            {
              id: 'share-otp-domain-add-btn',
              type: 'button',
              className: 'btn btn-secondary',
              onClick: () => commitOtpDomainInput(),
            },
            t('common.add'),
          ),
        ),
        otpDomainValidationMsg,
        otpDomainChipList,
      ),
    );

    const inviteCheckbox = el('input', { id: 'share-send-invites', type: 'checkbox', checked: false });
    const inviteDescSpan = el('span', { className: 'toggle-desc' }, t('shareModal.sendInvitesDesc'));
    const inviteRow = el(
      'label',
      { for: 'share-send-invites', className: 'toggle-row' },
      inviteCheckbox,
      el(
        'span',
        { className: 'toggle-copy' },
        el('span', { className: 'toggle-title' }, t('shareModal.sendInvitesTitle')),
        inviteDescSpan,
      ),
    );

    const twoFactorBadge = el(
      'div',
      { id: 'share-2fa-note', className: 'badge badge-pq', hidden: true },
      icon('shieldCheck', { size: 14 }),
      el('span', null, t('shareModal.otpPassphrase2faBadge')),
    );

    function updateInviteRowState() {
      const canInvite =
        policyType === 'specific_emails' ||
        (policyType === 'email_otp' && otpEmailChips.length > 0);
      inviteRow.classList.toggle('muted-row', !canInvite);
      inviteCheckbox.disabled = !canInvite;
      if (!canInvite) inviteCheckbox.checked = false;
      if (policyType === 'email_otp') {
        inviteDescSpan.textContent = otpEmailChips.length > 0
          ? t('shareModal.sendInvitesOtpDesc')
          : t('shareModal.sendInvitesOtpEmptyDesc');
      } else {
        inviteDescSpan.textContent = t('shareModal.sendInvitesDesc');
      }
    }

    function updateTwoFactorBadge() {
      twoFactorBadge.hidden = !(policyType === 'email_otp' && usePassphrase);
    }

    const policyCards = policyOptions.map((opt) => {
      const radioId = `policy-${opt.id}`;
      const radio = el('input', {
        id: radioId,
        type: 'radio',
        name: 'access_policy_type',
        value: opt.id,
        checked: policyType === opt.id,
        disabled: Boolean(opt.disabled),
        'aria-describedby': opt.id === 'email_otp' && opt.disabled ? 'share-otp-disabled-note' : null,
        className: 'sr-only',
        onChange: () => {
          if (opt.disabled) return;
          policyType = opt.id;
          updatePolicyUI();
        },
      });
      return el(
        'label',
        {
          for: radioId,
          className: `policy-card ${policyType === opt.id ? 'selected' : ''} ${opt.disabled ? 'is-disabled' : ''}`,
          dataset: { policy: opt.id },
        },
        radio,
        el('span', { className: 'policy-card-icon' }, icon(opt.icon, { size: 18 })),
        el(
          'span',
          { className: 'policy-card-text' },
          el(
            'span',
            { className: 'policy-card-header' },
            el('strong', null, opt.title),
            opt.disabled
              ? el('span', { className: 'badge badge-neutral badge-xs' }, t('policy.emailOtpUnavailableBadge'))
              : null,
          ),
          el('span', { className: 'caption-muted' }, opt.desc),
        ),
      );
    });

    function updatePolicyUI() {
      for (const card of policyCards) {
        card.classList.toggle('selected', card.dataset.policy === policyType);
      }
      emailPanel.hidden = policyType !== 'specific_emails';
      domainPanel.hidden = policyType !== 'allowed_domains';
      otpPanel.hidden = policyType !== 'email_otp';
      updateInviteRowState();
      updateTwoFactorBadge();
    }

    const passToggle = el('input', {
      id: 'share-use-passphrase',
      type: 'checkbox',
      onChange: () => {
        usePassphrase = passToggle.checked;
        passPanel.hidden = !usePassphrase;
        updateTwoFactorBadge();
        if (usePassphrase) passInput.focus();
      },
    });

    const passInput = el('input', {
      id: 'share-passphrase-input',
      type: 'password',
      className: 'input mono',
      placeholder: t('shareModal.passphrasePlaceholder'),
      autocomplete: 'new-password',
    });

    const passEyeBtn = el(
      'button',
      {
        type: 'button',
        className: 'icon-btn input-adornment-btn',
        'aria-label': t('shareModal.showPassphrase'),
        onClick: () => {
          showPass = !showPass;
          passInput.type = showPass ? 'text' : 'password';
          passEyeBtn.setAttribute('aria-label', showPass ? t('shareModal.hidePassphrase') : t('shareModal.showPassphrase'));
          clear(passEyeBtn);
          passEyeBtn.appendChild(icon(showPass ? 'eyeOff' : 'eye', { size: 18 }));
        },
      },
      icon('eye', { size: 18 }),
    );

    const passPanel = el(
      'div',
      { className: 'subpanel', hidden: true },
      el('label', { for: 'share-passphrase-input', className: 'field-label' }, t('shareModal.passphraseLabel')),
      el('div', { className: 'input-group' }, passInput, passEyeBtn),
      el('p', { className: 'field-hint' }, t('shareModal.passphraseHint')),
    );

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
      placeholder: t('common.unlimited'),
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
      placeholder: t('common.unlimited'),
    });
    const inactivityValInput = el('input', {
      id: 'share-inactivity-val',
      type: 'number',
      min: '1',
      step: '1',
      className: 'input mono',
      placeholder: t('common.none'),
    });
    const inactivityUnitSelect = el(
      'select',
      { id: 'share-inactivity-unit', className: 'input select', 'aria-label': t('shareModal.inactivityUnitAria') },
      el('option', { value: '60' }, t('time.minutes')),
      el('option', { value: '3600', selected: true }, t('time.hours')),
      el('option', { value: '86400' }, t('time.days')),
    );
    const availableFromInput = el('input', {
      id: 'share-available-from',
      type: 'datetime-local',
      className: 'input mono',
    });

    const presets = [
      { id: 'none', label: t('shareModal.presetNone') },
      { id: '1h', label: t('shareModal.preset1h') },
      { id: '24h', label: t('shareModal.preset24h') },
      { id: '7d', label: t('shareModal.preset7d') },
      { id: 'burn', label: t('shareModal.presetBurn') },
      { id: 'custom', label: t('shareModal.presetCustom') },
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
      t('shareModal.submitBtn'),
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
            errorBanner.textContent = t('shareModal.errChooseTarget');
            errorBanner.hidden = false;
            return;
          }

          if (policyType === 'specific_emails') {
            if (!commitEmailInput()) return;
            if (emailChips.length === 0) {
              errorBanner.textContent = t('shareModal.errNeedEmail');
              errorBanner.hidden = false;
              emailEntryInput.focus();
              return;
            }
          }
          if (policyType === 'allowed_domains') {
            if (!commitDomainInput()) return;
            if (domainChips.length === 0) {
              errorBanner.textContent = t('shareModal.errNeedDomain');
              errorBanner.hidden = false;
              domainEntryInput.focus();
              return;
            }
          }
          if (policyType === 'email_otp') {
            if (!commitOtpEmailInput()) {
              otpEmailEntryInput.focus();
              return;
            }
            if (!commitOtpDomainInput()) {
              otpDomainEntryInput.focus();
              return;
            }
          }

          let passphraseVal = null;
          if (usePassphrase) {
            passphraseVal = passInput.value;
            if (!passphraseVal || passphraseVal.length < 4) {
              errorBanner.textContent = t('shareModal.errPassphraseLen');
              errorBanner.hidden = false;
              passInput.focus();
              return;
            }
          }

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
            errorBanner.textContent = t('shareModal.errStartAfterExpiry');
            errorBanner.hidden = false;
            return;
          }
          if (maxDownloads !== null && (!Number.isInteger(maxDownloads) || maxDownloads < 1)) {
            errorBanner.textContent = t('shareModal.errMaxDlMin');
            errorBanner.hidden = false;
            return;
          }
          if (maxPerRecip !== null && (!Number.isInteger(maxPerRecip) || maxPerRecip < 1)) {
            errorBanner.textContent = t('shareModal.errPerRecipMin');
            errorBanner.hidden = false;
            return;
          }
          if (maxDownloads !== null && maxPerRecip !== null && maxPerRecip > maxDownloads) {
            errorBanner.textContent = t('shareModal.errPerRecipExceedsTotal');
            errorBanner.hidden = false;
            return;
          }
          if (inactivitySecs !== null && (!Number.isInteger(inactivitySecs) || inactivitySecs < 1)) {
            errorBanner.textContent = t('shareModal.errInactivityMin');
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
          else if (policyType === 'email_otp') {
            access_policy = {
              type: 'email_otp',
              allowed_emails: otpEmailChips,
              allowed_domains: otpDomainChips,
            };
          } else access_policy = { type: 'allowed_domains', domains: domainChips };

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
            send_invite_emails:
              ((policyType === 'specific_emails' && emailChips.length > 0) ||
                (policyType === 'email_otp' && otpEmailChips.length > 0)) &&
              inviteCheckbox.checked,
          };

          submitting = true;
          submitBtn.disabled = true;

          try {
            const created = await api.createShare(payload);
            closeModal();
            showToast(t('shareModal.createdToast'), 'success');
            await refreshCoreData({ silent: true });
            openQrModal(created, { newlyCreated: true });
          } catch (err) {
            submitting = false;
            submitBtn.disabled = false;
            errorBanner.textContent = err.message || t('shareModal.createFailed');
            errorBanner.hidden = false;
          }
        },
      },
      errorBanner,
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, t('shareModal.step1')),
        el('div', { className: 'segmented-control' }, kindAssetBtn, kindGroupBtn),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'share-target-select', className: 'field-label' }, t('shareModal.selectTarget')),
          targetSelect,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'share-title-input', className: 'field-label' }, t('shareModal.shareTitleLabel')),
          titleInput,
        ),
      ),
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, t('shareModal.step2')),
        el('div', { className: 'policy-grid' }, policyCards),
        otpDisabledNote,
        emailPanel,
        domainPanel,
        otpPanel,
        el(
          'label',
          { for: 'share-use-passphrase', className: 'toggle-row' },
          passToggle,
          el(
            'span',
            { className: 'toggle-copy' },
            el('span', { className: 'toggle-title' }, t('shareModal.requirePassphraseTitle')),
            el('span', { className: 'toggle-desc' }, t('shareModal.requirePassphraseDesc')),
          ),
        ),
        twoFactorBadge,
        passPanel,
      ),
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, t('shareModal.step3')),
        el('div', { className: 'preset-row', role: 'group', 'aria-label': t('shareModal.presetsAria') }, presetButtons),
        el(
          'div',
          { className: 'grid-2' },
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'share-expires-at', className: 'field-label' }, t('shareModal.expiresAtLabel')),
            expiresAtInput,
          ),
          el(
            'div',
            { className: 'field' },
            el('label', { for: 'share-max-dl', className: 'field-label' }, t('shareModal.maxDlLabel')),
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
            el('span', { className: 'toggle-title' }, t('shareModal.burnToggleTitle')),
            el('span', { className: 'toggle-desc' }, t('shareModal.burnToggleDesc')),
          ),
        ),
        el(
          'details',
          { className: 'disclosure-panel' },
          el(
            'summary',
            { className: 'disclosure-summary' },
            el('span', null, t('shareModal.advancedSummary')),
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
                el('label', { for: 'share-max-per-recip', className: 'field-label' }, t('shareModal.maxPerRecipLabel')),
                perRecipientInput,
                el('p', { className: 'field-hint' }, t('shareModal.maxPerRecipHint')),
              ),
              el(
                'div',
                { className: 'field' },
                el('label', { for: 'share-inactivity-val', className: 'field-label' }, t('shareModal.inactivityLabel')),
                el('div', { className: 'input-group' }, inactivityValInput, inactivityUnitSelect),
                el('p', { className: 'field-hint' }, t('shareModal.inactivityHint')),
              ),
            ),
            el(
              'div',
              { className: 'field' },
              el('label', { for: 'share-available-from', className: 'field-label' }, t('shareModal.availableFromLabel')),
              availableFromInput,
              el('p', { className: 'field-hint' }, t('shareModal.availableFromHint')),
            ),
          ),
        ),
      ),
      el(
        'fieldset',
        { className: 'form-section' },
        el('legend', { className: 'form-section-title' }, t('shareModal.step4')),
        el(
          'label',
          { for: 'share-notify-owner', className: 'toggle-row' },
          notifyOwnerCheckbox,
          el(
            'span',
            { className: 'toggle-copy' },
            el('span', { className: 'toggle-title' }, t('shareModal.notifyOwnerTitle')),
            el('span', { className: 'toggle-desc' }, t('shareModal.notifyOwnerDesc')),
          ),
        ),
        inviteRow,
      ),
    );

    updatePolicyUI();

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() }, t('common.cancel')),
      submitBtn,
    );

    openModal({
      title: t('shareModal.title'),
      subtitle: t('shareModal.subtitle'),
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
      placeholder: t('shares.revokeReasonPlaceholder'),
      maxlength: '200',
    });

    const confirmed = await confirmDialog({
      title: t('shares.revokeConfirmTitle'),
      message: t('shares.revokeConfirmMessage', {
        title: share.title || t('shares.revokeConfirmFallbackTitle'),
      }),
      confirmLabel: t('shares.revokeConfirmBtn'),
      tone: 'danger',
      extraBody: el(
        'div',
        { className: 'field mt-3' },
        el('label', { for: 'revoke-reason-input', className: 'field-label' }, t('shares.revokeReasonLabel')),
        reasonInput,
      ),
    });

    if (!confirmed) return;
    try {
      await api.revokeShare(share.id, reasonInput.value.trim() || null);
      showToast(t('shares.revokedToast'), 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || t('shares.revokeFailed'), 'danger');
    }
  }

  async function handleDeleteAsset(asset) {
    const confirmed = await confirmDialog({
      title: t('assets.deleteConfirmTitle'),
      message: t('assets.deleteConfirmMessage', {
        name: asset.filename,
        size: formatBytes(asset.size_bytes),
      }),
      confirmLabel: t('assets.deleteConfirmBtn'),
      tone: 'danger',
    });
    if (!confirmed) return;

    try {
      await api.deleteAsset(asset.id);
      showToast(t('assets.deletedToast', { name: asset.filename }), 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || t('assets.deleteFailed'), 'danger');
    }
  }

  async function handleDeleteGroup(group) {
    const delAssetsCb = el('input', { id: 'del-group-assets-cb', type: 'checkbox', checked: false });
    const confirmed = await confirmDialog({
      title: t('groups.deleteConfirmTitle', { name: group.name }),
      message: t('groups.deleteConfirmMessage'),
      confirmLabel: t('groups.deleteConfirmBtn'),
      tone: 'danger',
      extraBody: el(
        'label',
        { for: 'del-group-assets-cb', className: 'toggle-row mt-3' },
        delAssetsCb,
        el(
          'span',
          { className: 'toggle-copy' },
          el('span', { className: 'toggle-title' }, t('groups.deleteAlsoAssets')),
          el(
            'span',
            { className: 'toggle-desc' },
            t('groups.deleteAlsoAssetsDesc', {
              count: formatNumber((group.asset_ids || []).length),
              size: formatBytes(group.total_size_bytes),
            }),
          ),
        ),
      ),
    });
    if (!confirmed) return;

    try {
      await api.deleteGroup(group.id, { deleteAssets: delAssetsCb.checked });
      showToast(t('groups.deletedToast', { name: group.name }), 'success');
      await refreshCoreData({ silent: true });
    } catch (err) {
      showToast(err.message || t('groups.deleteFailed'), 'danger');
    }
  }

  // =========================================================================
  // Top Bar, Navigation (5 Tabs + Roving Tabindex), and KPI Summary Strip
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
      { className: 'topbar', role: 'banner' },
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
              el('span', { className: 'brand-name' }, t('common.brandName')),
              el('span', { className: 'brand-tag' }, t('dash.brandTag')),
            ),
          ),
          el(
            'span',
            { className: 'badge badge-pq topbar-pq-pill bidi-ltr', title: t('dash.pqPillTitle') },
            icon('shieldCheck', { size: 14 }),
            el('span', null, t('dash.pqPillText')),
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
              title: t('dash.quotaPillTitle'),
              onClick: () => setTab('security'),
            },
            icon('gauge', { size: 15 }),
            el('span', { className: 'quota-pill-text mono tabular bidi-ltr' }, `${formatBytes(limits.userUsed)} / ${formatBytes(limits.userLimit)}`),
            el('span', { className: `quota-pct bidi-ltr ${quotaPct >= 90 ? 'text-danger' : ''}` }, `${quotaPct}%`),
          ),
          renderLanguageSwitcher({ id: 'dashboard-lang-select' }),
          renderA11yTrigger({ id: 'dashboard-a11y-btn', compact: true }),
          el(
            'div',
            { className: 'user-chip' },
            avatarNode,
            el(
              'div',
              { className: 'user-meta' },
              el('span', { className: 'user-email truncate bidi-ltr', title: state.user.email }, state.user.email),
              state.user.is_admin ? el('span', { className: 'badge badge-pq badge-xs' }, t('common.admin')) : null,
            ),
          ),
          el(
            'button',
            {
              type: 'button',
              className: 'btn btn-ghost btn-sm',
              'aria-label': t('common.signOut'),
              onClick: async () => {
                try {
                  await api.logout();
                  showToast(t('common.signedOutToast'), 'info');
                  cleanup();
                  onSignedOut({ erased: false });
                } catch (err) {
                  showToast(err.message || t('common.signOutFailed'), 'danger');
                }
              },
            },
            icon('logout', { size: 16, directional: true }),
            el('span', { className: 'hide-xs' }, t('common.signOut')),
          ),
        ),
      ),
    );
  }

  function renderNavTabs() {
    const activeSharesCount = state.shares.filter((s) => normalizeLifecycle(s.lifecycle_state).key === 'active').length;
    const tabs = [
      { id: 'assets', label: t('dash.tab.assets'), icon: 'folder', count: state.assets.length },
      { id: 'shares', label: t('dash.tab.shares'), icon: 'share', count: activeSharesCount },
      { id: 'audit', label: t('dash.tab.audit'), icon: 'scroll', count: null },
      { id: 'privacy', label: t('dash.tab.privacy'), icon: 'scale', count: null },
      { id: 'security', label: t('dash.tab.security'), icon: 'shieldCheck', count: null },
    ];

    const tablist = el(
      'div',
      { className: 'primary-nav-inner', role: 'tablist', 'aria-label': t('dash.navAria') },
      tabs.map((tabItem) => {
        const isActive = state.tab === tabItem.id;
        return el(
          'button',
          {
            type: 'button',
            role: 'tab',
            id: `tab-${tabItem.id}`,
            'aria-selected': String(isActive),
            'aria-controls': `panel-${tabItem.id}`,
            tabindex: isActive ? '0' : '-1',
            dataset: { tabId: tabItem.id },
            className: `nav-tab ${isActive ? 'active' : ''}`,
            onClick: () => setTab(tabItem.id),
          },
          icon(tabItem.icon, { size: 17 }),
          el('span', null, tabItem.label),
          tabItem.count !== null ? el('span', { className: 'nav-count mono tabular' }, formatNumber(tabItem.count)) : null,
        );
      }),
    );

    wireTablistKeyboard(tablist, {
      onActivate: (tabId, opts) => setTab(tabId, opts),
    });

    return el('nav', { className: 'primary-nav', 'aria-label': t('dash.navAria') }, tablist);
  }

  function renderKpiBar() {
    const limits = effectiveLimits();
    const quotaPct = limits.userLimit > 0 ? Math.min(100, (limits.userUsed / limits.userLimit) * 100) : 0;
    const activeShares = state.shares.filter((s) => normalizeLifecycle(s.lifecycle_state).key === 'active').length;
    const auditOk = state.auditVerify ? state.auditVerify.valid : null;

    return el(
      'section',
      { className: 'kpi-grid', 'aria-label': t('kpi.overviewAria') },
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, t('kpi.encryptedAssets')),
        el('div', { className: 'kpi-value mono tabular' }, formatNumber(state.assets.length)),
        el(
          'div',
          { className: 'kpi-sub' },
          t(state.groups.length === 1 ? 'kpi.assetGroupOne' : 'kpi.assetGroupMany', { count: formatNumber(state.groups.length) }),
        ),
      ),
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, t('kpi.activeShares')),
        el('div', { className: 'kpi-value mono tabular' }, formatNumber(activeShares)),
        el('div', { className: 'kpi-sub' }, t('kpi.totalSharesCreated', { count: formatNumber(state.shares.length) })),
      ),
      el(
        'div',
        { className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, t('kpi.vaultQuotaUsed')),
        el('div', { className: 'kpi-value mono tabular bidi-ltr' }, formatBytes(limits.userUsed)),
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
          el(
            'span',
            { className: 'kpi-sub mono tabular' },
            t('kpi.quotaLeftOf', { remaining: formatBytes(limits.userRemaining), limit: formatBytes(limits.userLimit) }),
          ),
        ),
      ),
      el(
        'div',
        { id: 'kpi-audit-card-host', className: 'kpi-card' },
        el('div', { className: 'kpi-label' }, t('kpi.auditChainPosture')),
        el(
          'div',
          { className: 'kpi-status-line' },
          auditOk === true
            ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), t('kpi.chainVerified'))
            : auditOk === false
              ? el('span', { className: 'badge badge-danger' }, icon('shieldAlert', { size: 14 }), t('kpi.tamperDetected'))
              : el('span', { className: 'badge badge-pq' }, icon('shield', { size: 14 }), t('kpi.mldsaSigned')),
        ),
        el(
          'div',
          { className: 'kpi-sub mono tabular' },
          state.auditVerify
            ? t('kpi.signedEntries', { count: formatNumber(state.auditVerify.entries_verified ?? 0) })
            : t('kpi.sigActive', { sig: state.health.pq_sig || 'ML-DSA-65' }),
        ),
      ),
    );
  }

  // =========================================================================
  // View 1: Assets & Groups
  // =========================================================================

  function renderAssetsView() {
    const limits = effectiveLimits();
    const fmtSpec = getPasteFormatSpec(state.pasteFormat);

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
        'aria-label': t('assets.uploadGroupAria'),
        onChange: (e) => {
          state.uploadGroupId = e.target.value;
          const pasteGrp = document.getElementById('paste-group-select');
          if (pasteGrp) pasteGrp.value = state.uploadGroupId;
        },
      },
      el('option', { value: '' }, t('assets.noGroupStandalone')),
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
        'aria-label': t('assets.dropzoneAria'),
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
        onPaste: (e) => {
          // Only intercept paste when the dropzone container itself has focus (never inputs/buttons).
          if (e.target !== dropzone) return;
          const clipFiles = e.clipboardData?.files;
          if (clipFiles && clipFiles.length > 0) {
            e.preventDefault();
            handleFilesSelected(clipFiles);
            return;
          }
          const pastedText = e.clipboardData?.getData('text/plain');
          if (pastedText) {
            e.preventDefault();
            state.pasteContent = pastedText;
            state.pasteError = null;
            setUploadMode('paste', { focusTextarea: true, silent: true });
            announce(t('assets.pasteImportedFromDropzone'));
          }
        },
      },
      fileInput,
      el('div', { className: 'dropzone-icon', 'aria-hidden': 'true' }, icon('upload', { size: 24 })),
      el(
        'div',
        { className: 'dropzone-copy' },
        el('h2', { className: 'dropzone-title' }, t('assets.dropzoneTitle')),
        el(
          'p',
          { className: 'dropzone-sub' },
          t('assets.dropzoneSub', {
            maxSingle: formatBytes(limits.maxSingle),
            remaining: formatBytes(limits.userRemaining),
          }),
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
          t('assets.selectFiles'),
        ),
      ),
    );

    // --- Paste Text Composer (Tabpanel 2) ---
    function handlePasteShortcutKeyDown(e) {
      if (!e.isComposing && (e.metaKey || e.ctrlKey) && e.key === 'Enter') {
        e.preventDefault();
        if (!pasteSubmitBtn.disabled) {
          pasteForm.requestSubmit();
        }
      }
    }

    const pasteFilenameInput = el('input', {
      id: 'paste-filename-input',
      type: 'text',
      className: 'input mono bidi-ltr',
      placeholder: `secret-note.${fmtSpec.ext}`,
      maxlength: '200',
      autocomplete: 'off',
      disabled: state.pasteSubmitting,
      value: state.pasteFilename,
      'aria-describedby': 'paste-filename-hint paste-quota-alert',
      onInput: (e) => {
        state.pasteFilename = e.target.value;
        state.pasteError = null;
        updatePasteMetaInPlace();
      },
      onKeyDown: handlePasteShortcutKeyDown,
    });

    const pasteFormatSelect = el(
      'select',
      {
        id: 'paste-format-select',
        className: 'input select',
        disabled: state.pasteSubmitting,
        onChange: (e) => {
          state.pasteFormat = e.target.value;
          const nextFmt = getPasteFormatSpec(state.pasteFormat);
          pasteFilenameInput.placeholder = `secret-note.${nextFmt.ext}`;
          if (MANAGED_PASTE_EXT_RE.test(state.pasteFilename.trim())) {
            state.pasteFilename = state.pasteFilename.trim().replace(MANAGED_PASTE_EXT_RE, `.${nextFmt.ext}`);
            pasteFilenameInput.value = state.pasteFilename;
          }
          state.pasteError = null;
          updatePasteMetaInPlace();
        },
      },
      PASTE_FORMATS.map((fmt) => {
        const opt = el('option', { value: fmt.key }, t(fmt.labelKey));
        if (fmt.key === state.pasteFormat) opt.selected = true;
        return opt;
      }),
    );

    const pasteGroupSelect = el(
      'select',
      {
        id: 'paste-group-select',
        className: 'input select',
        disabled: state.pasteSubmitting,
        onChange: (e) => {
          state.uploadGroupId = e.target.value;
          uploadGroupSelect.value = state.uploadGroupId;
          state.pasteError = null;
          updatePasteMetaInPlace();
        },
      },
      el('option', { value: '' }, t('assets.noGroupStandalone')),
      state.groups.map((g) => {
        const opt = el('option', { value: g.id }, `${g.name} (${formatBytes(g.total_size_bytes)} / ${formatBytes(limits.maxGroup)})`);
        if (g.id === state.uploadGroupId) opt.selected = true;
        return opt;
      }),
    );

    const pasteLiveStats = el('div', {
      id: 'paste-text-meta',
      className: 'paste-live-stats mono tabular',
    });

    const pasteQuotaAlert = el('div', {
      id: 'paste-quota-alert',
      className: 'inline-alert inline-alert-danger',
      role: 'alert',
      hidden: true,
    });

    const pasteTextarea = el('textarea', {
      id: 'paste-text-input',
      className: 'input textarea paste-textarea mono',
      rows: '7',
      spellcheck: 'false',
      autocomplete: 'off',
      autocorrect: 'off',
      autocapitalize: 'off',
      dir: 'auto',
      disabled: state.pasteSubmitting,
      placeholder: t('assets.pasteContentPlaceholder'),
      'aria-describedby': 'paste-text-meta paste-quota-alert',
      onInput: (e) => {
        state.pasteContent = e.target.value;
        state.pasteError = null;
        updatePasteMetaInPlace();
      },
      onKeyDown: handlePasteShortcutKeyDown,
    });
    pasteTextarea.value = state.pasteContent;

    const pasteClearBtn = el(
      'button',
      {
        id: 'paste-clear-btn',
        type: 'button',
        className: 'btn btn-secondary',
        onClick: () => {
          state.pasteContent = '';
          state.pasteFilename = '';
          state.pasteError = null;
          pasteTextarea.value = '';
          pasteFilenameInput.value = '';
          updatePasteMetaInPlace();
          pasteTextarea.focus();
        },
      },
      icon('x', { size: 16 }),
      el('span', null, t('assets.pasteClearBtn')),
    );

    const pasteSubmitBtn = el(
      'button',
      {
        id: 'paste-submit-btn',
        type: 'submit',
        className: 'btn btn-primary',
      },
      icon('lock', { size: 16 }),
      el('span', null, state.pasteSubmitting ? t('assets.pasteSubmittingBtn') : t('assets.pasteSubmitBtn')),
    );

    function updatePasteMetaInPlace() {
      const { stats, quotaError, filenameError } = validatePasteDraft();
      pasteLiveStats.textContent = t('assets.pasteStats', {
        size: formatBytes(stats.bytes),
        chars: formatNumber(stats.chars),
        lines: formatNumber(stats.lines),
      });
      pasteLiveStats.classList.toggle('is-over-limit', Boolean(quotaError));

      const activeAlert = filenameError || quotaError || state.pasteError;
      if (activeAlert) {
        pasteQuotaAlert.textContent = activeAlert;
        pasteQuotaAlert.hidden = false;
      } else {
        pasteQuotaAlert.textContent = '';
        pasteQuotaAlert.hidden = true;
      }

      if (filenameError) {
        pasteFilenameInput.setAttribute('aria-invalid', 'true');
      } else {
        pasteFilenameInput.removeAttribute('aria-invalid');
      }

      if (quotaError || (!filenameError && state.pasteError)) {
        pasteTextarea.setAttribute('aria-invalid', 'true');
      } else {
        pasteTextarea.removeAttribute('aria-invalid');
      }

      pasteSubmitBtn.disabled =
        state.pasteSubmitting || stats.bytes === 0 || Boolean(quotaError) || Boolean(filenameError);
      pasteClearBtn.disabled =
        state.pasteSubmitting || (!state.pasteContent && !state.pasteFilename && !state.pasteError);
    }

    updatePasteMetaInPlace();

    const pasteMetaGrid = el(
      'div',
      { className: `paste-meta-grid ${state.groups.length > 0 ? 'has-groups' : ''}` },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'paste-filename-input', className: 'field-label' }, t('assets.pasteFilenameLabel')),
        pasteFilenameInput,
        el('p', { id: 'paste-filename-hint', className: 'field-hint' }, t('assets.pasteFilenameHint')),
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'paste-format-select', className: 'field-label' }, t('assets.pasteFormatLabel')),
        pasteFormatSelect,
      ),
      state.groups.length > 0
        ? el(
            'div',
            { className: 'field' },
            el('label', { for: 'paste-group-select', className: 'field-label' }, t('assets.pasteGroupLabel')),
            pasteGroupSelect,
          )
        : null,
    );

    const pasteForm = el(
      'form',
      {
        id: 'paste-text-form',
        className: 'paste-composer',
        novalidate: true,
        onSubmit: (e) => {
          e.preventDefault();
          handleCreateTextAsset();
        },
      },
      el(
        'div',
        { className: 'paste-composer-header' },
        el('div', { className: 'dropzone-icon', 'aria-hidden': 'true' }, icon('clipboard', { size: 22 })),
        el(
          'div',
          { className: 'dropzone-copy' },
          el('h2', { className: 'dropzone-title' }, t('assets.pasteTitle')),
          el(
            'p',
            { className: 'dropzone-sub' },
            t('assets.pasteSub', {
              maxSingle: formatBytes(limits.maxSingle),
              remaining: formatBytes(limits.userRemaining),
            }),
          ),
        ),
      ),
      pasteMetaGrid,
      el(
        'div',
        { className: 'field' },
        el(
          'div',
          { className: 'field-label-row paste-textarea-label-row' },
          el('label', { for: 'paste-text-input', className: 'field-label' }, t('assets.pasteContentLabel')),
          pasteLiveStats,
        ),
        pasteTextarea,
      ),
      pasteQuotaAlert,
      el(
        'div',
        { className: 'paste-composer-footer' },
        el('span', { className: 'paste-shortcut-hint caption-muted hide-xs' }, t('assets.pasteShortcutHint')),
        el('div', { className: 'paste-composer-actions' }, pasteClearBtn, pasteSubmitBtn),
      ),
    );

    const filesTabBtn = el(
      'button',
      {
        id: 'ingest-tab-files',
        type: 'button',
        role: 'tab',
        className: `seg-btn upload-mode-tab ${state.uploadMode === 'files' ? 'active' : ''}`,
        'aria-selected': String(state.uploadMode === 'files'),
        'aria-controls': 'ingest-panel-files',
        tabindex: state.uploadMode === 'files' ? '0' : '-1',
        dataset: { tabId: 'files' },
        onClick: () => setUploadMode('files'),
      },
      icon('upload', { size: 16 }),
      el('span', null, t('assets.modeUploadFiles')),
    );

    const pasteTabBtn = el(
      'button',
      {
        id: 'ingest-tab-paste',
        type: 'button',
        role: 'tab',
        className: `seg-btn upload-mode-tab ${state.uploadMode === 'paste' ? 'active' : ''}`,
        'aria-selected': String(state.uploadMode === 'paste'),
        'aria-controls': 'ingest-panel-paste',
        tabindex: state.uploadMode === 'paste' ? '0' : '-1',
        dataset: { tabId: 'paste' },
        onClick: () => setUploadMode('paste'),
      },
      icon('clipboard', { size: 16 }),
      el('span', null, t('assets.modePasteText')),
    );

    const modeTablist = el(
      'div',
      {
        id: 'ingest-mode-tablist',
        className: 'segmented-control upload-mode-tabs',
        role: 'tablist',
        'aria-label': t('assets.ingestModeAria'),
      },
      filesTabBtn,
      pasteTabBtn,
    );

    const filesPanel = el(
      'div',
      {
        id: 'ingest-panel-files',
        className: 'ingest-panel',
        role: 'tabpanel',
        'aria-labelledby': 'ingest-tab-files',
        hidden: state.uploadMode !== 'files',
      },
      dropzone,
    );

    const pastePanel = el(
      'div',
      {
        id: 'ingest-panel-paste',
        className: 'ingest-panel',
        role: 'tabpanel',
        'aria-labelledby': 'ingest-tab-paste',
        hidden: state.uploadMode !== 'paste',
      },
      pasteForm,
    );

    function setUploadMode(nextMode, { focusTab = false, focusTextarea = false, silent = false } = {}) {
      if (nextMode !== 'files' && nextMode !== 'paste') return;
      const changed = nextMode !== state.uploadMode;
      state.uploadMode = nextMode;
      const isFiles = nextMode === 'files';

      filesTabBtn.classList.toggle('active', isFiles);
      filesTabBtn.setAttribute('aria-selected', String(isFiles));
      filesTabBtn.setAttribute('tabindex', isFiles ? '0' : '-1');

      pasteTabBtn.classList.toggle('active', !isFiles);
      pasteTabBtn.setAttribute('aria-selected', String(!isFiles));
      pasteTabBtn.setAttribute('tabindex', !isFiles ? '0' : '-1');

      filesPanel.hidden = !isFiles;
      pastePanel.hidden = isFiles;

      if (!isFiles) {
        pasteGroupSelect.value = state.uploadGroupId;
        pasteTextarea.value = state.pasteContent;
        updatePasteMetaInPlace();
      } else {
        uploadGroupSelect.value = state.uploadGroupId;
      }

      if (focusTab) {
        (isFiles ? filesTabBtn : pasteTabBtn).focus();
      } else if (focusTextarea && !isFiles) {
        pasteTextarea.focus();
      }

      if (changed && !silent) {
        announce(
          t('assets.modeSwitched', {
            mode: isFiles ? t('assets.modeUploadFiles') : t('assets.modePasteText'),
          }),
        );
      }
    }

    wireTablistKeyboard(modeTablist, {
      onActivate: (mode, opts) => setUploadMode(mode, opts),
    });

    const uploadCardHeader = el(
      'div',
      { className: 'upload-card-header' },
      modeTablist,
      el(
        'div',
        { className: 'upload-limits-meta mono tabular' },
        t('assets.limitsSummary', {
          maxSingle: formatBytes(limits.maxSingle),
          remaining: formatBytes(limits.userRemaining),
        }),
      ),
    );

    const uploadQueue = state.uploads.length > 0
      ? el(
          'div',
          { className: 'upload-queue', 'aria-live': 'polite' },
          state.uploads.map((u) =>
            el(
              'div',
              { className: `upload-row upload-${u.status}`, dataset: { uploadRow: u.id } },
              el(
                'div',
                { className: 'upload-row-top' },
                el('span', { className: 'upload-filename truncate bidi-ltr' }, u.name),
                el(
                  'span',
                  { className: 'upload-meta mono tabular' },
                  `${formatBytes(u.size)} · `,
                  el(
                    'span',
                    { dataset: { uploadPct: u.id } },
                    u.status === 'done'
                      ? t('assets.uploadEncrypted')
                      : u.status === 'error'
                        ? t('assets.uploadFailed')
                        : u.status === 'cancelled'
                          ? t('assets.uploadCancelled')
                          : `${u.percent}%`,
                  ),
                ),
                u.status === 'uploading' && typeof u.abort === 'function'
                  ? el(
                      'button',
                      {
                        type: 'button',
                        className: 'btn btn-ghost btn-xs',
                        onClick: () => u.abort(),
                      },
                      t('common.cancel'),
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

    const searchTerm = state.assetSearch.trim().toLowerCase();
    const filteredAssets = state.assets.filter((a) => {
      if (state.assetGroupFilter && a.group_id !== state.assetGroupFilter) return false;
      if (searchTerm) {
        const hay = `${a.filename || ''} ${a.content_type || ''} ${a.sha256 || ''}`.toLowerCase();
        if (!hay.includes(searchTerm)) return false;
      }
      return true;
    });

    viewHooks.syncPasteMeta = updatePasteMetaInPlace;

    const assetsStatusNode = el('div', {
      id: 'assets-results-status',
      className: 'sr-only',
      role: 'status',
      'aria-live': 'polite',
      'aria-atomic': 'true',
    });

    const assetSearchControl = createSearchControl({
      id: 'assets-search-input',
      clearId: 'assets-search-clear',
      controlsId: 'assets-table-host',
      liveStatusKey: 'assets',
      value: state.assetSearch,
      placeholder: t('assets.searchPlaceholder'),
      ariaLabel: t('assets.searchAria'),
      onQueryChange: (val, { immediate, isComposing }) => {
        state.assetSearch = val;
        renderAssetsTableOnly({ immediateAnnounce: immediate, isComposing });
      },
    });

    const groupFilterSelect = el(
      'select',
      {
        id: 'assets-group-filter',
        className: 'input select select-sm',
        'aria-label': t('assets.groupFilterAria'),
        'aria-controls': 'assets-table-host',
        onChange: (e) => {
          state.assetGroupFilter = e.target.value;
          renderAssetsTableOnly({ immediateAnnounce: true });
        },
      },
      el('option', { value: '' }, t('assets.allGroups')),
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
        assetsContainer.appendChild(el('div', { className: 'empty-state' }, el('div', { className: 'spinner', 'aria-hidden': 'true' }), el('p', null, t('assets.loading'))));
        return;
      }
      if (list.length === 0) {
        assetsContainer.appendChild(
          el(
            'div',
            { className: 'empty-state' },
            el('div', { className: 'empty-icon' }, icon('file', { size: 28 })),
            el('h3', null, state.assets.length === 0 ? t('assets.emptyTitle') : t('assets.emptyFilteredTitle')),
            el(
              'p',
              { className: 'text-muted' },
              state.assets.length === 0 ? t('assets.emptyBody') : t('assets.emptyFilteredBody'),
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
              el('th', { scope: 'col' }, t('assets.colAsset')),
              el('th', { scope: 'col' }, t('assets.colSize')),
              el('th', { scope: 'col' }, t('assets.colSha256')),
              el('th', { scope: 'col' }, t('assets.colGroup')),
              el('th', { scope: 'col' }, t('assets.colUploaded')),
              el('th', { scope: 'col', className: 'col-actions' }, t('assets.colActions')),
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
                  { dataset: { label: t('assets.colAsset') } },
                  el(
                    'div',
                    { className: 'cell-primary' },
                    el('span', { className: 'row-icon' }, icon(iconNameForMime(asset.content_type, asset.preview?.kind), { size: 17 })),
                    el(
                      'div',
                      { className: 'cell-stack' },
                      el('span', { className: 'cell-title truncate bidi-ltr', title: asset.filename }, asset.filename),
                      el('span', { className: 'mime-tag bidi-ltr' }, asset.content_type || 'application/octet-stream'),
                    ),
                  ),
                ),
                el('td', { className: 'td-size mono tabular bidi-ltr', dataset: { label: t('assets.colSize') } }, formatBytes(asset.size_bytes)),
                el(
                  'td',
                  { dataset: { label: t('assets.colSha256Short') } },
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'hash-copy-chip mono bidi-ltr',
                      title: t('assets.copyShaTitle', { hash: asset.sha256 }),
                      onClick: () => copyToClipboard(asset.sha256, t('assets.shaCopied')),
                    },
                    el('span', null, truncateHash(asset.sha256, 10, 6)),
                    icon('copy', { size: 13 }),
                  ),
                ),
                el(
                  'td',
                  { dataset: { label: t('assets.colGroup') } },
                  grpName
                    ? el('span', { className: 'badge badge-pq' }, icon('folder', { size: 13 }), grpName)
                    : el('span', { className: 'text-muted' }, '—'),
                ),
                el('td', { className: 'mono tabular text-muted', dataset: { label: t('assets.colUploaded') } }, formatDateTimeShort(asset.created_at)),
                el(
                  'td',
                  { className: 'col-actions', dataset: { label: t('assets.colActions') } },
                  el(
                    'div',
                    { className: 'row-actions' },
                    isPreviewSupported(asset)
                      ? el(
                          'button',
                          {
                            id: `dash-preview-btn-${asset.id}`,
                            type: 'button',
                            className: 'icon-btn preview-trigger-btn',
                            title: t('preview.btnTitle'),
                            'aria-label': t('preview.btnAria', { name: asset.filename }),
                            onClick: () =>
                              openAssetPreview({
                                asset,
                                fetchBlob: (signal) =>
                                  api.fetchOwnerAssetPreviewBlob(asset.id, {
                                    signal,
                                    fallbackFilename: asset.filename,
                                  }),
                                returnFocusId: `dash-preview-btn-${asset.id}`,
                              }),
                          },
                          icon('eye', { size: 17 }),
                        )
                      : null,
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'btn btn-primary btn-sm',
                        onClick: () => openCreateShareModal({ targetKind: 'asset', targetId: asset.id }),
                      },
                      icon('share', { size: 15 }),
                      t('assets.shareBtn'),
                    ),
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'icon-btn',
                        title: t('assets.downloadTitle'),
                        'aria-label': t('assets.downloadAria', { name: asset.filename }),
                        onClick: async () => {
                          try {
                            await api.ownerDownloadAsset(asset.id, asset.filename);
                            showToast(t('assets.downloadedToast', { name: asset.filename }), 'success');
                          } catch (err) {
                            showToast(err.message || t('assets.downloadFailed'), 'danger');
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
                        title: t('assets.deleteTitle'),
                        'aria-label': t('assets.deleteAria', { name: asset.filename }),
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

    function renderAssetsTableOnly({ immediateAnnounce = false, isComposing = false } = {}) {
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
      scheduleLiveStatus(
        'assets',
        assetsStatusNode,
        next.length === 1
          ? t('assets.resultsCountOne')
          : t('assets.resultsCount', { count: formatNumber(next.length) }),
        { immediate: immediateAnnounce, isComposing },
      );
    }

    populateAssetsTable(filteredAssets);

    const groupsSection = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'groups-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'groups-heading', className: 'section-title' }, t('groups.sectionTitle')),
          el('p', { className: 'section-sub' }, t('groups.sectionSub', { maxGroup: formatBytes(limits.maxGroup) })),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary',
            onClick: () => openGroupModal(null),
          },
          icon('plus', { size: 16 }),
          t('groups.createBtn'),
        ),
      ),
      state.groups.length === 0
        ? el(
            'div',
            { className: 'empty-state compact' },
            el('p', { className: 'text-muted' }, t('groups.emptyBody')),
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
                  el(
                    'span',
                    { className: 'badge badge-neutral mono tabular' },
                    t(memberIds.length === 1 ? 'groups.fileOne' : 'groups.fileMany', { count: formatNumber(memberIds.length) }),
                  ),
                ),
                el(
                  'div',
                  { className: 'group-meter' },
                  el(
                    'div',
                    { className: 'field-label-row' },
                    el('span', { className: 'caption-muted' }, t('groups.bundleSize')),
                    el('span', { className: 'quota-meter-numbers mono tabular caption-strong bidi-ltr' }, `${formatBytes(grp.total_size_bytes)} / ${formatBytes(limits.maxGroup)}`),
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
                          el('span', { className: 'truncate bidi-ltr' }, m.filename),
                          el('span', { className: 'mono tabular caption-muted bidi-ltr' }, formatBytes(m.size_bytes)),
                        ),
                      ),
                      members.length > 4
                        ? el('li', { className: 'caption-muted' }, t('groups.moreAssets', { count: formatNumber(members.length - 4) }))
                        : null,
                    )
                  : el('p', { className: 'caption-muted' }, t('groups.noAssetsAssigned')),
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
                    t('groups.shareGroup'),
                  ),
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'btn btn-secondary btn-sm',
                      onClick: () => openGroupModal(grp),
                    },
                    icon('edit', { size: 15 }),
                    t('common.edit'),
                  ),
                  el(
                    'button',
                    {
                      type: 'button',
                      className: 'icon-btn icon-btn-danger',
                      title: t('groups.deleteTitle'),
                      'aria-label': t('groups.deleteAria', { name: grp.name }),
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
      el(
        'section',
        { className: 'card upload-card', 'aria-label': t('assets.uploadSectionAria') },
        uploadCardHeader,
        filesPanel,
        pastePanel,
        uploadQueue,
      ),
      el(
        'section',
        { className: 'card section-card', 'aria-labelledby': 'assets-heading' },
        el(
          'div',
          { className: 'section-header' },
          el(
            'div',
            null,
            el('h2', { id: 'assets-heading', className: 'section-title' }, t('assets.sectionTitle')),
            el('p', { className: 'section-sub' }, t('assets.sectionSub')),
          ),
          el(
            'div',
            { className: 'toolbar-controls' },
            assetSearchControl.wrap,
            state.groups.length > 0 ? groupFilterSelect : null,
          ),
        ),
        assetsStatusNode,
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
      { id: 'all', label: t('shares.filterAll') },
      { id: 'active', label: t('shares.filterActive') },
      { id: 'scheduled', label: t('shares.filterScheduled') },
      { id: 'inactive', label: t('shares.filterInactive') },
      { id: 'revoked', label: t('shares.filterRevoked') },
    ];

    const sharesStatusNode = el('div', {
      id: 'shares-results-status',
      className: 'sr-only',
      role: 'status',
      'aria-live': 'polite',
      'aria-atomic': 'true',
    });
    const sharesListHost = el('div', { id: 'shares-list-host' });

    function computeFilteredShares() {
      const q = state.shareSearch.trim().toLowerCase();
      return state.shares.filter((share) => {
        const lc = normalizeLifecycle(share.lifecycle_state);
        if (state.shareFilter === 'active' && lc.key !== 'active') return false;
        if (state.shareFilter === 'scheduled' && lc.key !== 'scheduled') return false;
        if (state.shareFilter === 'revoked' && lc.key !== 'revoked') return false;
        if (state.shareFilter === 'inactive' && !['exhausted', 'expired_by_time', 'expired_by_inactivity'].includes(lc.key)) return false;

        if (q) {
          const tgt = extractShareTarget(share.target);
          const tgtName = tgt.kind === 'asset' ? getAssetById(tgt.id)?.filename : getGroupById(tgt.id)?.name;
          const hay = `${share.title || ''} ${tgtName || ''} ${share.token || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    }

    function renderSharesListOnly({ immediateAnnounce = false, isComposing = false, announceResult = true } = {}) {
      clearShareCountdowns();
      clear(sharesListHost);
      const filteredShares = computeFilteredShares();
      if (filteredShares.length === 0) {
        sharesListHost.appendChild(
          el(
            'div',
            { className: 'empty-state' },
            el('div', { className: 'empty-icon' }, icon('share', { size: 28 })),
            el('h3', null, state.shares.length === 0 ? t('shares.emptyTitle') : t('shares.emptyFilteredTitle')),
            el(
              'p',
              { className: 'text-muted' },
              state.shares.length === 0 ? t('shares.emptyBody') : t('shares.emptyFilteredBody'),
            ),
            state.shares.length === 0 && (state.assets.length > 0 || state.groups.length > 0)
              ? el(
                  'button',
                  { type: 'button', className: 'btn btn-primary mt-3', onClick: () => openCreateShareModal() },
                  icon('plus', { size: 16 }),
                  t('shares.createFirstBtn'),
                )
              : null,
          ),
        );
      } else {
        sharesListHost.appendChild(
          el(
            'div',
            { className: 'shares-list' },
            filteredShares.map((share) => renderShareRow(share, shareCountdownUnsubs)),
          ),
        );
      }
      if (announceResult) {
        scheduleLiveStatus(
          'shares',
          sharesStatusNode,
          filteredShares.length === 1
            ? t('shares.resultsCountOne')
            : t('shares.resultsCount', { count: formatNumber(filteredShares.length) }),
          { immediate: immediateAnnounce, isComposing },
        );
      }
    }

    const chipButtons = new Map();
    const filterChips = el(
      'div',
      { className: 'filter-chip-row', role: 'group', 'aria-label': t('shares.filterAria') },
      filters.map((f) => {
        const isActive = state.shareFilter === f.id;
        const btn = el(
          'button',
          {
            type: 'button',
            className: `filter-chip ${isActive ? 'active' : ''}`,
            dataset: { shareFilter: f.id },
            'aria-pressed': String(isActive),
            'aria-controls': 'shares-list-host',
            onClick: () => {
              if (state.shareFilter === f.id) return;
              state.shareFilter = f.id;
              for (const [chipId, chipBtn] of chipButtons.entries()) {
                const selected = chipId === state.shareFilter;
                chipBtn.classList.toggle('active', selected);
                chipBtn.setAttribute('aria-pressed', String(selected));
              }
              renderSharesListOnly({ immediateAnnounce: true });
            },
          },
          f.label,
        );
        chipButtons.set(f.id, btn);
        return btn;
      }),
    );

    const shareSearchControl = createSearchControl({
      id: 'shares-search-input',
      clearId: 'shares-search-clear',
      controlsId: 'shares-list-host',
      liveStatusKey: 'shares',
      value: state.shareSearch,
      placeholder: t('shares.searchPlaceholder'),
      ariaLabel: t('shares.searchAria'),
      onQueryChange: (val, { immediate, isComposing }) => {
        state.shareSearch = val;
        renderSharesListOnly({ immediateAnnounce: immediate, isComposing });
      },
    });

    renderSharesListOnly({ announceResult: false });

    return el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'shares-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'shares-heading', className: 'section-title' }, t('shares.sectionTitle')),
          el('p', { className: 'section-sub' }, t('shares.sectionSub')),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            onClick: () => openCreateShareModal(),
          },
          icon('plus', { size: 16 }),
          t('shares.createBtn'),
        ),
      ),
      el(
        'div',
        { className: 'shares-toolbar' },
        filterChips,
        shareSearchControl.wrap,
      ),
      sharesStatusNode,
      sharesListHost,
    );
  }

  function renderShareRow(share, unsubBucket = null) {
    const lc = normalizeLifecycle(share.lifecycle_state);
    const policy = describeAccessPolicy(share.access_policy, share.access_policy_type);
    const tgt = extractShareTarget(share.target);
    const targetObj = tgt.kind === 'asset' ? getAssetById(tgt.id) : getGroupById(tgt.id);
    const targetDisplay =
      tgt.kind === 'asset'
        ? (targetObj?.filename || t('shares.singleAssetFallback'))
        : (targetObj?.name || t('shares.assetGroupFallback'));
    const shareUrl = getShareUrl(share);
    const exp = share.expiration_policy || {};
    const hasPass = Boolean(share.has_passphrase || share.requires_passphrase || share.passphrase_hash);
    const totalDl = Number(share.total_downloads ?? 0);
    const maxDl = exp.max_downloads !== null && exp.max_downloads !== undefined ? Number(exp.max_downloads) : null;
    const isRevocable = lc.key === 'active' || lc.key === 'scheduled';

    const countdownNode = el('span', { className: 'mono tabular' });
    if (lc.key === 'scheduled' && exp.available_from) {
      const tick = (nowMs) => {
        const res = formatCountdown(exp.available_from, nowMs);
        countdownNode.textContent = res
          ? (res.expired ? t('shares.unlocking') : t('shares.opensIn', { time: res.text }))
          : formatDateTimeShort(exp.available_from);
      };
      tick(Date.now());
      const unsub = registerCountdown(tick);
      if (unsubBucket) unsubBucket.push(unsub);
    } else if (lc.key === 'active' && exp.expires_at) {
      const tick = (nowMs) => {
        const res = formatCountdown(exp.expires_at, nowMs);
        countdownNode.textContent = res
          ? (res.expired ? t('lifecycle.expired') : t('shares.expiresIn', { time: res.text }))
          : formatDateTimeShort(exp.expires_at);
      };
      tick(Date.now());
      const unsub = registerCountdown(tick);
      if (unsubBucket) unsubBucket.push(unsub);
    } else if (exp.expires_at) {
      countdownNode.textContent = t('shares.endedAt', { time: formatDateTimeShort(exp.expires_at) });
    } else if (exp.inactivity_duration_secs) {
      countdownNode.textContent = t('shares.idleTimeout', { duration: formatDurationSeconds(exp.inactivity_duration_secs) });
    } else {
      countdownNode.textContent = t('shares.noTimeExpiry');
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
          maxDl === 1 ? el('span', { className: 'badge badge-warning' }, icon('flame', { size: 13 }), t('shares.burnAfterRead')) : null,
        ),
        el(
          'div',
          { className: 'share-item-meta' },
          el(
            'span',
            { className: 'meta-pill' },
            icon(tgt.kind === 'group' ? 'folder' : 'file', { size: 14 }),
            el('span', null, tgt.kind === 'group' ? t('shares.targetGroupPrefix', { name: targetDisplay }) : t('shares.targetAssetPrefix', { name: targetDisplay })),
          ),
          el(
            'span',
            {
              className: policy.type === 'email_otp' ? 'meta-pill meta-pill-otp' : 'meta-pill',
              title: policy.detail || policy.label,
            },
            icon(policy.icon, { size: 14 }),
            el('span', null, policy.label),
          ),
          hasPass
            ? el('span', { className: 'meta-pill meta-pill-pq' }, icon('key', { size: 14 }), t('shares.passphraseBadge'))
            : null,
          el(
            'span',
            { className: 'meta-pill mono tabular' },
            icon('download', { size: 14 }),
            maxDl !== null
              ? t('shares.downloadsOfMax', { total: formatNumber(totalDl), max: formatNumber(maxDl) })
              : t('shares.downloadsUnlimited', { total: formatNumber(totalDl) }),
          ),
          exp.max_downloads_per_recipient
            ? el('span', { className: 'meta-pill mono tabular' }, t('shares.perRecipientCap', { max: formatNumber(exp.max_downloads_per_recipient) }))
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
            onClick: () => copyToClipboard(shareUrl, t('shares.linkCopied')),
          },
          icon('copy', { size: 15 }),
          t('shares.copyLink'),
        ),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            onClick: () => openQrModal(share),
          },
          icon('qr', { size: 15 }),
          t('shares.qrCode'),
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
          t('common.openPortal'),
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
              t('shares.revoke'),
            )
          : null,
      ),
    );
  }

  // =========================================================================
  // View 3: Tamper-Evident Audit Log
  // =========================================================================

  function renderAuditView() {
    const verifyHost = el('div', { id: 'audit-verify-host' });
    const tableHost = el('div', { id: 'audit-table-host', tabindex: '-1' });
    const auditStatusNode = el('div', {
      id: 'audit-results-status',
      className: 'sr-only',
      role: 'status',
      'aria-live': 'polite',
      'aria-atomic': 'true',
    });

    function renderAuditVerifyOnly({ restoreFocusAfterVerify = false } = {}) {
      const prevFocusedId =
        document.activeElement && verifyHost.contains(document.activeElement)
          ? document.activeElement.id
          : null;
      clear(verifyHost);
      const verify = state.auditVerify;
      const isValid = verify?.valid === true;
      const keyId = verify?.signer_key_id || state.auditSignerKeyId || '—';

      let seqRangeSpan = null;
      if (verify?.first_sequence && verify?.last_sequence) {
        const rawSeqMeta = t('audit.seqRange', { first: '__FIRST__', last: '__LAST__' });
        const seqMarker = '#__FIRST__–#__LAST__';
        if (rawSeqMeta.includes(seqMarker)) {
          const [seqBefore, seqAfter = ''] = rawSeqMeta.split(seqMarker);
          seqRangeSpan = el(
            'span',
            null,
            seqBefore,
            el('bdi', { dir: 'ltr' }, `#${verify.first_sequence}–#${verify.last_sequence}`),
            seqAfter,
          );
        } else {
          seqRangeSpan = el(
            'span',
            null,
            t('audit.seqRange', { first: verify.first_sequence, last: verify.last_sequence }),
          );
        }
      }

      let signerKeySpan = null;
      if (verify) {
        const rawSignerMeta = t('audit.signerKeyId', { keyId: '__KEY__' });
        const [signerBefore, signerAfter = ''] = rawSignerMeta.split('__KEY__');
        signerKeySpan = el(
          'span',
          null,
          signerBefore,
          el('bdi', { dir: 'ltr' }, truncateHash(keyId, 16, 0)),
          signerAfter,
        );
      }

      verifyHost.appendChild(
        el(
          'section',
          {
            className: `card verify-banner ${verify ? (isValid ? 'verify-ok' : 'verify-fail') : 'verify-pending'}`,
            'aria-labelledby': 'verify-heading',
          },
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
                    ? t('audit.verifyingTitle')
                    : verify
                      ? (isValid ? t('audit.verifiedTitle') : t('audit.errorTitle'))
                      : t('audit.pendingTitle'),
                ),
                verify && isValid
                  ? el('span', { className: 'badge badge-success' }, icon('check', { size: 13 }), t('audit.validBadge'))
                  : null,
              ),
              el(
                'div',
                { className: 'verify-meta mono tabular' },
                verify
                  ? [
                      el('span', null, t('audit.entriesVerified', { count: formatNumber(verify.entries_verified ?? 0) })),
                      seqRangeSpan,
                      signerKeySpan,
                    ]
                  : t('audit.pendingMeta'),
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
                    id: 'audit-copy-key-btn',
                    type: 'button',
                    className: 'btn btn-secondary btn-sm',
                    onClick: () => copyToClipboard(verify.ml_dsa_65_public_key_b64, t('audit.keyCopied')),
                  },
                  icon('copy', { size: 15 }),
                  t('audit.copyKeyBtn'),
                )
              : null,
            el(
              'button',
              {
                id: 'audit-reverify-btn',
                type: 'button',
                className: 'btn btn-primary btn-sm',
                disabled: state.auditVerifying,
                onClick: reverifyAuditChain,
              },
              icon('refresh', { size: 15 }),
              state.auditVerifying ? t('audit.verifyingBtn') : t('audit.reverifyBtn'),
            ),
          ),
        ),
      );

      const targetId =
        prevFocusedId
          || (restoreFocusAfterVerify && (!document.activeElement || document.activeElement === document.body)
            ? 'audit-reverify-btn'
            : null);
      if (targetId) {
        const nextBtnEl = verifyHost.querySelector(`#${CSS.escape(targetId)}`);
        if (nextBtnEl && !nextBtnEl.disabled) {
          nextBtnEl.focus({ preventScroll: true });
        }
      }
    }

    const paginationRange = el('span', { className: 'caption-muted mono tabular' });
    const prevBtn = el(
      'button',
      {
        id: 'audit-prev-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => {
          state.auditOffset = Math.max(0, state.auditOffset - state.auditLimit);
          loadAuditData({ paginationSource: 'prev' });
        },
      },
      t('common.previous'),
    );
    const nextBtn = el(
      'button',
      {
        id: 'audit-next-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => {
          state.auditOffset += state.auditLimit;
          loadAuditData({ paginationSource: 'next' });
        },
      },
      t('common.next'),
    );
    const paginationBar = el(
      'div',
      { id: 'audit-pagination-bar', className: 'pagination-bar', hidden: true },
      paginationRange,
      el('div', { className: 'btn-row' }, prevBtn, nextBtn),
    );

    function buildAuditDetailRow(entry) {
      const metaEntries = entry.metadata ? Object.entries(entry.metadata) : [];
      return el(
        'tr',
        {
          id: `audit-detail-${entry.sequence}`,
          className: 'audit-detail-row',
          dataset: { auditDetailSeq: String(entry.sequence) },
        },
        el(
          'td',
          { colspan: '6' },
          el(
            'div',
            { className: 'audit-detail-grid' },
            el('div', null, el('strong', null, t('audit.detailTarget')), el('span', { className: 'mono bidi-ltr' }, entry.target_type ? `${entry.target_type}:${entry.target_id || '—'}` : '—')),
            el('div', null, el('strong', null, t('audit.detailPrevHash')), el('span', { className: 'mono bidi-ltr' }, truncateHash(entry.prev_hash, 16, 8))),
            el('div', null, el('strong', null, t('audit.detailSignerKey')), el('span', { className: 'mono bidi-ltr' }, entry.signer_key_id || '—')),
            metaEntries.length > 0
              ? el(
                  'div',
                  { className: 'audit-meta-kv' },
                  el('strong', null, t('audit.detailMetadata')),
                  metaEntries.map(([k, v]) => el('span', { className: 'chip mono bidi-ltr' }, `${k}=${v}`)),
                )
              : null,
          ),
        ),
      );
    }

    function renderAuditTableOnly({ immediateAnnounce = false, isComposing = false, announceResult = true, paginationSource = null } = {}) {
      const hasPrev = state.auditOffset > 0;
      const hasNext = state.auditOffset + state.auditLimit < state.auditTotal;
      paginationBar.hidden = !(state.auditTotal > state.auditLimit);
      prevBtn.disabled = paginationBar.hidden || !hasPrev || state.auditLoading;
      nextBtn.disabled = paginationBar.hidden || !hasNext || state.auditLoading;
      if (!paginationBar.hidden) {
        paginationRange.textContent = t('audit.showingRange', {
          from: formatNumber(state.auditOffset + 1),
          to: formatNumber(Math.min(state.auditOffset + state.auditLimit, state.auditTotal)),
          total: formatNumber(state.auditTotal),
        });
      }

      if (state.auditLoading) {
        tableHost.setAttribute('aria-busy', 'true');
        clear(tableHost);
        tableHost.appendChild(
          el('div', { className: 'empty-state' }, el('div', { className: 'spinner', 'aria-hidden': 'true' }), el('p', null, t('audit.loading'))),
        );
        return;
      }

      tableHost.removeAttribute('aria-busy');
      const q = state.auditSearch.trim().toLowerCase();
      const visibleEntries = state.auditEntries.filter((entry) => {
        if (!q) return true;
        const hay = [
          entry.sequence,
          entry.event_type,
          formatEventTypeLabel(entry.event_type),
          entry.actor_email,
          entry.target_type,
          entry.target_id,
          entry.entry_hash,
          entry.outcome,
          formatAuditOutcomeLabel(entry.outcome || 'Success'),
        ].filter(Boolean).join(' ').toLowerCase();
        return hay.includes(q);
      });

      clear(tableHost);
      if (visibleEntries.length === 0) {
        tableHost.appendChild(
          el('div', { className: 'empty-state compact' }, el('p', { className: 'text-muted' }, t('audit.empty'))),
        );
      } else {
        const tbody = el('tbody');
        for (const entry of visibleEntries) {
          const outcomeRaw = String(entry.outcome || 'Success').toLowerCase();
          const outcomeTone = outcomeRaw === 'success' ? 'success' : outcomeRaw === 'denied' ? 'warning' : 'danger';
          const outcomeIcon = outcomeRaw === 'success' ? 'checkCircle' : outcomeRaw === 'denied' ? 'ban' : 'alert';
          const isExpanded = state.expandedAuditSeq === entry.sequence;

          const detailId = `audit-detail-${entry.sequence}`;
          let mainRow = null;
          const expandBtn = el(
            'button',
            {
              type: 'button',
              className: 'audit-expand-btn',
              'aria-expanded': String(isExpanded),
              'aria-controls': isExpanded ? detailId : null,
              'aria-label': t('audit.toggleDetailsAria', { seq: String(entry.sequence) }),
              onClick: (e) => {
                e.stopPropagation();
                toggleRowExpansion();
              },
            },
            el('span', null, `#${entry.sequence}`),
            icon('chevronDown', { size: 14, className: 'audit-expand-chevron' }),
          );

          function toggleRowExpansion() {
            const currentlyOpen = state.expandedAuditSeq === entry.sequence;
            // Close any previously open detail row in place
            for (const openDetail of tbody.querySelectorAll('tr.audit-detail-row')) {
              openDetail.remove();
            }
            for (const openMain of tbody.querySelectorAll('tr.audit-row.expanded')) {
              openMain.classList.remove('expanded');
              const prevBtnEl = openMain.querySelector('.audit-expand-btn');
              prevBtnEl?.setAttribute('aria-expanded', 'false');
              prevBtnEl?.removeAttribute('aria-controls');
            }

            if (currentlyOpen) {
              state.expandedAuditSeq = null;
            } else {
              state.expandedAuditSeq = entry.sequence;
              mainRow.classList.add('expanded');
              expandBtn.setAttribute('aria-expanded', 'true');
              expandBtn.setAttribute('aria-controls', detailId);
              mainRow.after(buildAuditDetailRow(entry));
            }
          }

          mainRow = el(
            'tr',
            {
              className: `audit-row ${isExpanded ? 'expanded' : ''}`,
              onClick: () => toggleRowExpansion(),
            },
            el('td', { className: 'mono tabular strong', dataset: { label: t('audit.colSeq') } }, expandBtn),
            el('td', { className: 'mono tabular text-muted', dataset: { label: t('audit.colTimestamp') } }, formatDateTime(entry.timestamp)),
            el(
              'td',
              { dataset: { label: t('audit.colEvent') } },
              el('span', { className: 'event-pill' }, formatEventTypeLabel(entry.event_type)),
            ),
            el(
              'td',
              { dataset: { label: t('audit.colActor') } },
              el(
                'span',
                { className: 'truncate bidi-ltr', title: entry.actor_email || entry.actor_ip_hash || t('common.system') },
                entry.actor_email || (entry.actor_ip_hash ? `anon:${truncateHash(entry.actor_ip_hash, 8, 0)}` : t('common.system')),
              ),
            ),
            el(
              'td',
              { dataset: { label: t('audit.colOutcome') } },
              el('span', { className: `badge badge-${outcomeTone}` }, icon(outcomeIcon, { size: 13 }), formatAuditOutcomeLabel(entry.outcome || 'Success')),
            ),
            el(
              'td',
              { dataset: { label: t('audit.colEntryHashShort') } },
              el(
                'div',
                { className: 'hash-cell' },
                el(
                  'button',
                  {
                    type: 'button',
                    className: 'hash-copy-chip mono bidi-ltr',
                    title: t('audit.copyHashTitle', { hash: entry.entry_hash }),
                    onClick: (e) => {
                      e.stopPropagation();
                      copyToClipboard(entry.entry_hash, t('audit.hashCopied'));
                    },
                  },
                  el('span', null, truncateHash(entry.entry_hash, 10, 6)),
                  icon('copy', { size: 13 }),
                ),
                el(
                  'span',
                  { className: 'badge badge-pq badge-xs bidi-ltr', title: t('audit.signedWith', { alg: entry.signature_alg || 'ML-DSA-65' }) },
                  entry.signature_alg || 'ML-DSA-65',
                ),
              ),
            ),
          );

          tbody.appendChild(mainRow);
          if (isExpanded) {
            tbody.appendChild(buildAuditDetailRow(entry));
          }
        }

        tableHost.appendChild(
          el(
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
                  el('th', { scope: 'col' }, t('audit.colSeq')),
                  el('th', { scope: 'col' }, t('audit.colTimestamp')),
                  el('th', { scope: 'col' }, t('audit.colEvent')),
                  el('th', { scope: 'col' }, t('audit.colActor')),
                  el('th', { scope: 'col' }, t('audit.colOutcome')),
                  el('th', { scope: 'col' }, t('audit.colEntryHash')),
                ),
              ),
              tbody,
            ),
          ),
        );
      }

      // Preserve/restore pagination focus without stealing focus if user moved elsewhere during load
      if (paginationSource) {
        const active = document.activeElement;
        const canMoveFocus = !active || active === document.body || paginationBar.contains(active);
        if (canMoveFocus) {
          if (paginationBar.hidden) {
            tableHost.focus({ preventScroll: true });
          } else if (paginationSource === 'prev') {
            if (!prevBtn.disabled) prevBtn.focus({ preventScroll: true });
            else if (!nextBtn.disabled) nextBtn.focus({ preventScroll: true });
            else tableHost.focus({ preventScroll: true });
          } else if (paginationSource === 'next') {
            if (!nextBtn.disabled) nextBtn.focus({ preventScroll: true });
            else if (!prevBtn.disabled) prevBtn.focus({ preventScroll: true });
            else tableHost.focus({ preventScroll: true });
          }
        }
      }

      if (announceResult) {
        scheduleLiveStatus(
          'audit',
          auditStatusNode,
          t('audit.resultsCount', {
            visible: formatNumber(visibleEntries.length),
            total: formatNumber(state.auditTotal),
          }),
          { immediate: immediateAnnounce, isComposing },
        );
      }
    }

    viewHooks.renderAuditVerify = renderAuditVerifyOnly;
    viewHooks.renderAuditTable = renderAuditTableOnly;

    const eventSelect = el(
      'select',
      {
        id: 'audit-event-filter',
        className: 'input select select-sm',
        'aria-label': t('audit.filterEventAria'),
        'aria-controls': 'audit-table-host',
        onChange: (e) => {
          state.auditEventType = e.target.value;
          state.auditOffset = 0;
          loadAuditData();
        },
      },
      el('option', { value: '' }, t('audit.allEventTypes')),
      AUDIT_EVENT_TYPES.map((ev) => {
        const opt = el('option', { value: ev }, formatEventTypeLabel(ev));
        if (ev === state.auditEventType) opt.selected = true;
        return opt;
      }),
    );

    const auditSearchControl = createSearchControl({
      id: 'audit-search-input',
      clearId: 'audit-search-clear',
      controlsId: 'audit-table-host',
      liveStatusKey: 'audit',
      value: state.auditSearch,
      placeholder: t('audit.searchPlaceholder'),
      ariaLabel: t('audit.searchAria'),
      onQueryChange: (val, { immediate, isComposing }) => {
        state.auditSearch = val;
        renderAuditTableOnly({ immediateAnnounce: immediate, isComposing });
      },
    });

    renderAuditVerifyOnly();
    renderAuditTableOnly({ announceResult: false });

    return el(
      'div',
      { className: 'stack-6' },
      verifyHost,
      el(
        'section',
        { className: 'card section-card', 'aria-labelledby': 'audit-table-heading' },
        el(
          'div',
          { className: 'section-header' },
          el(
            'div',
            null,
            el('h2', { id: 'audit-table-heading', className: 'section-title' }, t('audit.tableTitle')),
            el('p', { className: 'section-sub' }, t('audit.tableSub')),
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
                    showToast(t('audit.exportJsonToast'), 'success');
                  } catch (err) {
                    showToast(err.message || t('audit.exportFailed'), 'danger');
                  }
                },
              },
              icon('download', { size: 15 }),
              t('audit.exportJsonBtn'),
            ),
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                onClick: async () => {
                  try {
                    await api.exportAudit('csv', { event_type: state.auditEventType });
                    showToast(t('audit.exportCsvToast'), 'success');
                  } catch (err) {
                    showToast(err.message || t('audit.exportFailed'), 'danger');
                  }
                },
              },
              icon('download', { size: 15 }),
              t('audit.exportCsvBtn'),
            ),
          ),
        ),
        el(
          'div',
          { className: 'toolbar-controls mb-4' },
          eventSelect,
          auditSearchControl.wrap,
        ),
        auditStatusNode,
        tableHost,
        paginationBar,
      ),
    );
  }

  // =========================================================================
  // View 4: Privacy & Rights (Self-Service DSAR)
  // =========================================================================

  function renderPrivacyView() {
    return renderPrivacyRightsView({
      user: state.user,
      onUserUpdated: (updatedUser) => {
        state.user = updatedUser;
        if (!unmounted) render();
      },
      onAccountErased: () => {
        cleanup();
        onSignedOut({ erased: true });
      },
    });
  }

  // =========================================================================
  // View 5: Quota, Cryptographic Posture, Admin Overrides & Email Outbox
  // =========================================================================

  function renderSecurityView() {
    const securityQuotaHost = el('div', { id: 'security-quota-host' });

    function populateSecurityQuotaCard() {
      clear(securityQuotaHost);
      const curLimits = effectiveLimits();
      const curPct = curLimits.userLimit > 0 ? Math.min(100, (curLimits.userUsed / curLimits.userLimit) * 100) : 0;
      securityQuotaHost.appendChild(
        el(
          'section',
          { className: 'card section-card', 'aria-labelledby': 'quota-heading' },
          el(
            'div',
            { className: 'section-header' },
            el(
              'div',
              null,
              el('h2', { id: 'quota-heading', className: 'section-title' }, t('security.quotaTitle')),
              el('p', { className: 'section-sub' }, t('security.quotaSub')),
            ),
            state.quota?.is_custom_override
              ? el('span', { className: 'badge badge-pq' }, icon('shieldCheck', { size: 14 }), t('security.customOverrideBadge'))
              : el('span', { className: 'badge badge-neutral' }, t('security.standardTierBadge')),
          ),
          el(
            'div',
            { className: 'quota-hero' },
            el(
              'div',
              { className: 'field-label-row' },
              el('span', { className: 'quota-used-big mono tabular' }, t('security.usedAmount', { used: formatBytes(curLimits.userUsed) })),
              el('span', { className: 'mono tabular caption-strong' }, t('security.pctOfLimit', { pct: curPct.toFixed(1), limit: formatBytes(curLimits.userLimit) })),
            ),
            el(
              'div',
              { className: 'progress-track progress-lg' },
              el('div', {
                className: `progress-fill ${curPct >= 90 ? 'fill-danger' : curPct >= 75 ? 'fill-warning' : 'fill-primary'}`,
                style: { width: `${curPct.toFixed(1)}%` },
              }),
            ),
            el('p', { className: 'caption-muted mono tabular' }, t('security.availableForUploads', { remaining: formatBytes(curLimits.userRemaining) })),
          ),
          el(
            'div',
            { className: 'limits-grid' },
            el(
              'div',
              { className: 'limit-tile' },
              el('span', { className: 'limit-tile-label' }, t('security.maxSingleAsset')),
              el('span', { className: 'limit-tile-value mono tabular bidi-ltr' }, formatBytes(curLimits.maxSingle)),
            ),
            el(
              'div',
              { className: 'limit-tile' },
              el('span', { className: 'limit-tile-label' }, t('security.maxAssetGroup')),
              el('span', { className: 'limit-tile-value mono tabular bidi-ltr' }, formatBytes(curLimits.maxGroup)),
            ),
            el(
              'div',
              { className: 'limit-tile' },
              el('span', { className: 'limit-tile-label' }, t('security.defaultUserQuota')),
              el('span', { className: 'limit-tile-value mono tabular bidi-ltr' }, formatBytes(state.config.default_user_quota_bytes)),
            ),
          ),
        ),
      );
    }

    populateSecurityQuotaCard();

    const postureCard = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'posture-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'posture-heading', className: 'section-title' }, t('security.postureTitle')),
          el('p', { className: 'section-sub' }, t('security.postureSub')),
        ),
        el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 14 }), t('security.statusBadge', { status: state.health.status || 'ok' })),
      ),
      el(
        'dl',
        { className: 'posture-grid' },
        postureItem(t('security.postureKemLabel'), state.health.pq_kem || 'ML-KEM-1024+X25519', t('security.postureKemSub')),
        postureItem(t('security.postureSigLabel'), state.health.pq_sig || 'ML-DSA-65', t('security.postureSigSub')),
        postureItem(t('security.postureBlobLabel'), state.health.blob_backend || 'local_fs', t('security.postureBlobSub')),
        postureItem(t('security.postureEmailLabel'), state.health.email_provider || 'noop', t('security.postureEmailSub')),
        postureItem(t('security.postureKdfLabel'), t('security.postureKdfVal'), t('security.postureKdfSub')),
        postureItem(t('security.postureServerLabel'), `v${state.health.version || '0.1.0'}`, t('security.postureServerSub')),
      ),
    );

    const sections = [securityQuotaHost, postureCard];
    const securityRefreshers = [populateSecurityQuotaCard];

    if (state.user?.is_admin) {
      const adminCard = renderAdminQuotasCard();
      sections.push(adminCard.node);
      securityRefreshers.push(adminCard.refreshList);
    }
    if (state.user?.is_admin && state.config.email_capture_enabled) {
      const emailsCard = renderDevEmailsCard();
      sections.push(emailsCard.node);
      securityRefreshers.push(emailsCard.refreshList);
    }

    viewHooks.refreshSecurity = () => {
      for (const fn of securityRefreshers) fn();
    };

    return el('div', { className: 'stack-6' }, sections);
  }

  function postureItem(label, value, sub) {
    return el(
      'div',
      { className: 'posture-tile' },
      el('dt', { className: 'posture-label' }, label),
      el('dd', { className: 'posture-value mono bidi-ltr' }, value),
      el('dd', { className: 'posture-sub' }, sub),
    );
  }

  function renderAdminQuotasCard() {
    const emailInput = el('input', {
      id: 'admin-quota-email',
      type: 'email',
      className: 'input bidi-ltr',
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
      { id: 'admin-quota-unit', className: 'input select', 'aria-label': t('security.adminUnitAria') },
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
            showToast(t('security.adminEmailInvalid'), 'warning');
            emailInput.focus();
            return;
          }
          if (!Number.isFinite(num) || num <= 0) {
            showToast(t('security.adminSizeInvalid'), 'warning');
            sizeInput.focus();
            return;
          }
          const bytes = Math.round(num * mult);
          try {
            await api.setAdminQuota(email, bytes);
            showToast(t('security.adminUpdatedToast', { email, limit: formatBytes(bytes) }), 'success');
            emailInput.value = '';
            sizeInput.value = '';
            await loadSecurityExtras();
          } catch (err) {
            showToast(err.message || t('security.adminSetFailed'), 'danger');
          }
        },
      },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'admin-quota-email', className: 'field-label' }, t('security.adminEmailLabel')),
        emailInput,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'admin-quota-size', className: 'field-label' }, t('security.adminLimitLabel')),
        el('div', { className: 'input-group' }, sizeInput, unitSelect),
      ),
      el(
        'div',
        { className: 'field admin-quota-submit' },
        el('button', { type: 'submit', className: 'btn btn-primary' }, icon('plus', { size: 16 }), t('security.adminSetBtn')),
      ),
    );

    const overridesHost = el('div', { id: 'admin-quotas-list-host' });

    function refreshList() {
      clear(overridesHost);
      if (state.adminLoading) {
        overridesHost.appendChild(el('p', { className: 'caption-muted mt-4' }, t('security.adminLoading')));
      } else if (state.adminOverrides.length === 0) {
        overridesHost.appendChild(el('p', { className: 'caption-muted mt-4' }, t('security.adminEmpty')));
      } else {
        overridesHost.appendChild(
          el(
            'div',
            { className: 'table-wrap mt-4' },
            el(
              'table',
              { className: 'data-table' },
              el(
                'thead',
                null,
                el('tr', null, el('th', null, t('security.adminColEmail')), el('th', null, t('security.adminColLimit')), el('th', { className: 'col-actions' }, t('assets.colActions'))),
              ),
              el(
                'tbody',
                null,
                state.adminOverrides.map((ov) =>
                  el(
                    'tr',
                    null,
                    el('td', { className: 'mono bidi-ltr', dataset: { label: t('security.adminColEmail') } }, ov.email),
                    el('td', { className: 'td-size mono tabular bidi-ltr', dataset: { label: t('security.adminColLimitShort') } }, formatBytes(ov.limit_bytes)),
                    el(
                      'td',
                      { className: 'col-actions', dataset: { label: t('assets.colActions') } },
                      el(
                        'button',
                        {
                          type: 'button',
                          className: 'btn btn-danger-outline btn-sm',
                          onClick: async () => {
                            try {
                              await api.deleteAdminQuota(ov.email);
                              showToast(t('security.adminRemovedToast', { email: ov.email }), 'success');
                              await loadSecurityExtras();
                            } catch (err) {
                              showToast(err.message || t('security.adminRemoveFailed'), 'danger');
                            }
                          },
                        },
                        icon('trash', { size: 14 }),
                        t('common.remove'),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );
      }
    }

    refreshList();

    const node = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'admin-quotas-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'admin-quotas-heading', className: 'section-title' }, t('security.adminQuotasTitle')),
          el('p', { className: 'section-sub' }, t('security.adminQuotasSub')),
        ),
        el('span', { className: 'badge badge-pq' }, icon('shield', { size: 14 }), t('common.adminOnly')),
      ),
      form,
      overridesHost,
    );
    return { node, refreshList };
  }

  function renderDevEmailsCard() {
    const outboxHost = el('div', { id: 'dev-emails-list-host' });
    const refreshOutboxBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => loadSecurityExtras(),
      },
      icon('refresh', { size: 15 }),
      t('common.refresh'),
    );
    const clearOutboxBtn = el(
      'button',
      {
        type: 'button',
        className: 'btn btn-danger-outline btn-sm',
        disabled: state.devEmails.length === 0,
        onClick: async () => {
          const wasFocused = document.activeElement === clearOutboxBtn;
          try {
            await api.clearDevEmails();
            state.devEmails = [];
            state.expandedEmailIdx = null;
            showToast(t('security.outboxClearedToast'), 'info');
            refreshList();
            if (wasFocused && clearOutboxBtn.disabled && (!document.activeElement || document.activeElement === document.body)) {
              refreshOutboxBtn.focus({ preventScroll: true });
            }
          } catch (err) {
            showToast(err.message || t('security.outboxClearFailed'), 'danger');
          }
        },
      },
      icon('trash', { size: 15 }),
      t('security.outboxClearBtn'),
    );

    function refreshList() {
      clearOutboxBtn.disabled = state.devEmails.length === 0;
      clear(outboxHost);
      if (state.devEmailsLoading) {
        outboxHost.appendChild(el('p', { className: 'caption-muted' }, t('security.outboxLoading')));
        return;
      }
      if (state.devEmails.length === 0) {
        outboxHost.appendChild(
          el('div', { className: 'empty-state compact' }, el('p', { className: 'text-muted' }, t('security.outboxEmpty'))),
        );
        return;
      }

      const listEl = el(
        'div',
        { className: 'outbox-list' },
        state.devEmails.map((mail, idx) => {
          const toVal = Array.isArray(mail.to) ? mail.to.join(', ') : (mail.to || mail.recipient || '—');
          const ts = mail.captured_at || mail.sent_at || mail.created_at || mail.timestamp || null;
          const textBody = mail.text_body || mail.body_text || mail.text || '';
          const isOpen = state.expandedEmailIdx === idx;
          const bodyId = `outbox-body-${idx}`;
          const bodyNode = el(
            'div',
            { id: bodyId, className: 'outbox-body', hidden: !isOpen },
            el('pre', { className: 'outbox-text mono' }, textBody || t('security.outboxEmptyBody')),
          );
          const headerBtn = el(
            'button',
            {
              type: 'button',
              className: 'outbox-header-btn',
              'aria-expanded': String(isOpen),
              'aria-controls': bodyId,
              onClick: () => {
                const nextOpen = state.expandedEmailIdx !== idx;
                state.expandedEmailIdx = nextOpen ? idx : null;
                for (const item of listEl.querySelectorAll('.outbox-item')) {
                  const btn = item.querySelector('.outbox-header-btn');
                  const body = item.querySelector('.outbox-body');
                  const openThis = btn === headerBtn && nextOpen;
                  btn?.setAttribute('aria-expanded', String(openThis));
                  if (body) body.hidden = !openThis;
                }
              },
            },
            el('span', { className: 'outbox-icon' }, icon('mail', { size: 16 })),
            el(
              'span',
              { className: 'outbox-summary' },
              el('strong', { className: 'truncate' }, mail.subject || t('security.outboxNoSubject')),
              el('span', { className: 'caption-muted mono truncate bidi-ltr' }, t('security.outboxToPrefix', { to: toVal })),
            ),
            ts ? el('span', { className: 'caption-muted mono tabular' }, formatDateTimeShort(ts)) : null,
            icon('chevronDown', { size: 16, className: 'outbox-chevron' }),
          );
          return el('article', { className: 'outbox-item' }, headerBtn, bodyNode);
        }),
      );
      outboxHost.appendChild(listEl);
    }

    refreshList();

    const node = el(
      'section',
      { className: 'card section-card', 'aria-labelledby': 'outbox-heading' },
      el(
        'div',
        { className: 'section-header' },
        el(
          'div',
          null,
          el('h2', { id: 'outbox-heading', className: 'section-title' }, t('security.outboxTitle')),
          el('p', { className: 'section-sub' }, t('security.outboxSub')),
        ),
        el(
          'div',
          { className: 'btn-row' },
          refreshOutboxBtn,
          clearOutboxBtn,
        ),
      ),
      outboxHost,
    );
    return { node, refreshList };
  }

  // =========================================================================
  // Master Render
  // =========================================================================

  function renderPageHeader() {
    const meta = {
      assets: { title: t('dash.header.assetsTitle'), sub: t('dash.header.assetsSub') },
      shares: { title: t('dash.header.sharesTitle'), sub: t('dash.header.sharesSub') },
      audit: { title: t('dash.header.auditTitle'), sub: t('dash.header.auditSub') },
      privacy: { title: t('dash.header.privacyTitle'), sub: t('dash.header.privacySub') },
      security: { title: t('dash.header.securityTitle'), sub: t('dash.header.securitySub') },
    }[state.tab] || { title: t('common.brandName'), sub: '' };

    return el(
      'div',
      { className: 'workspace-page-header' },
      el('h1', { className: 'page-h1' }, meta.title),
      meta.sub ? el('p', { className: 'page-sub' }, meta.sub) : null,
    );
  }

  function render() {
    if (unmounted) return;
    const focusSnap = captureFocusState(root);
    clearShareCountdowns();
    clearLiveAnnounceTimers();
    clearAllCountdowns();
    viewHooks = {};
    clear(root);

    let panel;
    if (state.tab === 'assets') panel = renderAssetsView();
    else if (state.tab === 'shares') panel = renderSharesView();
    else if (state.tab === 'audit') panel = renderAuditView();
    else if (state.tab === 'privacy') panel = renderPrivacyView();
    else panel = renderSecurityView();

    root.appendChild(renderTopBar());
    root.appendChild(renderNavTabs());
    root.appendChild(
      el(
        'main',
        { id: 'main-content', tabindex: '-1', className: 'workspace-main' },
        renderPageHeader(),
        renderKpiBar(),
        el(
          'div',
          {
            id: `panel-${state.tab}`,
            role: 'tabpanel',
            'aria-labelledby': `tab-${state.tab}`,
            className: 'tab-panel',
          },
          panel,
        ),
      ),
    );
    const footerHost = el(
      'div',
      { id: 'dashboard-footer-host' },
      renderComplianceFooter({ health: state.health, variant: 'workspace' }),
    );
    root.appendChild(footerHost);
    restoreFocusState(root, focusSnap);
  }

  unsubscribers.push(
    onLocaleChange(() => {
      state.pasteError = null;
      render();
    }),
  );
  unsubscribers.push(
    onComplianceChange(() => {
      if (unmounted) return;
      if (state.tab === 'privacy') {
        render();
        return;
      }
      const footerHost = document.getElementById('dashboard-footer-host');
      if (footerHost) {
        const focusSnap = captureFocusState(footerHost);
        clear(footerHost);
        footerHost.appendChild(renderComplianceFooter({ health: state.health, variant: 'workspace' }));
        restoreFocusState(footerHost, focusSnap);
      } else {
        render();
      }
    }),
  );

  await refreshCoreData();
}
