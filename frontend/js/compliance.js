/**
 * Distribuk Multi-Country Compliance, Zero-Dark-Pattern CMP, GPC Enforcement,
 * Legal Center, EU DSA Abuse Reporting & Self-Service DSAR Privacy Center.
 *
 * Strictly zero innerHTML, zero inline event handlers, strict CSP compliant.
 */

import * as api from './api.js';
import {
  t,
  getLocale,
  setLocale,
  onLocaleChange,
  SUPPORTED_LOCALES,
} from './i18n/index.js';
import { openA11yDrawer, wireTablistKeyboard } from './a11y.js';
import {
  el,
  clear,
  icon,
  formatDateTime,
  formatDurationSeconds,
  formatNumber,
  validateEmail,
  copyToClipboard,
  showToast,
  openModal,
  closeModal,
  announce,
} from './utils.js';

export const JURISDICTIONS = [
  'global_strict',
  'eu_eea',
  'uk',
  'us_ca',
  'br',
  'jp',
  'ch',
  'ca',
];

const LEGAL_DOC_SLUGS = [
  'privacy',
  'terms',
  'cookies',
  'impressum',
  'accessibility',
  'subprocessors',
];

const FALLBACK_COOKIE_CATALOG = [
  { name: 'distribuk_session', category: 'necessary', storage: 'cookie', max_age_secs: 86400, http_only: true, same_site: 'Lax', purpose_key: 'consent.purpose.session' },
  { name: 'distribuk_otp_grant', category: 'necessary', storage: 'cookie', max_age_secs: 1800, http_only: true, same_site: 'Lax', purpose_key: 'consent.purpose.otp_grant' },
  { name: 'distribuk_consent_id', category: 'necessary', storage: 'cookie', max_age_secs: 31536000, http_only: true, same_site: 'Lax', purpose_key: 'consent.purpose.consent_id' },
  { name: 'distribuk_locale', category: 'necessary', storage: 'cookie', max_age_secs: 31536000, http_only: false, same_site: 'Lax', purpose_key: 'consent.purpose.locale' },
  { name: 'distribuk_jurisdiction', category: 'necessary', storage: 'cookie', max_age_secs: 31536000, http_only: false, same_site: 'Lax', purpose_key: 'consent.purpose.jurisdiction' },
  { name: 'distribuk_a11y_prefs', category: 'necessary', storage: 'local_storage', max_age_secs: 31536000, http_only: false, same_site: 'Lax', purpose_key: 'consent.purpose.a11y' },
  { name: 'distribuk_ui_prefs', category: 'preferences', storage: 'local_storage', max_age_secs: null, http_only: false, same_site: 'Lax', purpose_key: 'consent.purpose.ui_prefs' },
  { name: 'distribuk_diag_opt_in', category: 'diagnostics', storage: 'memory', max_age_secs: null, http_only: false, same_site: 'Lax', purpose_key: 'consent.purpose.diagnostics' },
];

const PURPOSE_KEY_MAP = {
  'cookie.purpose.session': 'consent.purpose.session',
  'cookie.purpose.otp_grant': 'consent.purpose.otp_grant',
  'cookie.purpose.consent_id': 'consent.purpose.consent_id',
  'cookie.purpose.locale': 'consent.purpose.locale',
  'cookie.purpose.jurisdiction': 'consent.purpose.jurisdiction',
  'cookie.purpose.a11y': 'consent.purpose.a11y',
  'cookie.purpose.ui_prefs': 'consent.purpose.ui_prefs',
  'cookie.purpose.diagnostics': 'consent.purpose.diagnostics',
  'consent.purpose.session': 'consent.purpose.session',
  'consent.purpose.otp_grant': 'consent.purpose.otp_grant',
  'consent.purpose.consent_id': 'consent.purpose.consent_id',
  'consent.purpose.locale': 'consent.purpose.locale',
  'consent.purpose.jurisdiction': 'consent.purpose.jurisdiction',
  'consent.purpose.a11y': 'consent.purpose.a11y',
  'consent.purpose.ui_prefs': 'consent.purpose.ui_prefs',
  'consent.purpose.diagnostics': 'consent.purpose.diagnostics',
};

const complianceState = {
  loaded: false,
  config: null,
  consent: null,
  jurisdictionOverride: null,
  bannerDismissedInSession: false,
};

const complianceListeners = new Set();
let localeSubWired = false;

export function onComplianceChange(callback) {
  complianceListeners.add(callback);
  return () => complianceListeners.delete(callback);
}

function notifyComplianceListeners() {
  for (const fn of Array.from(complianceListeners)) {
    try {
      fn(getComplianceSnapshot());
    } catch {
      // isolate subscriber errors
    }
  }
}

export function detectBrowserGpc() {
  return typeof navigator !== 'undefined' && navigator.globalPrivacyControl === true;
}

export function isGpcActive() {
  return Boolean(
    detectBrowserGpc() ||
    complianceState.config?.gpc_detected ||
    complianceState.config?.gpc_honored ||
    complianceState.consent?.gpc_detected ||
    complianceState.consent?.gpc_honored,
  );
}

export function getActiveJurisdiction() {
  return (
    complianceState.jurisdictionOverride ||
    complianceState.config?.jurisdiction ||
    complianceState.consent?.jurisdiction ||
    'global_strict'
  );
}

export function getJurisdictionLabel(code) {
  const key = `jurisdiction.${code}`;
  return JURISDICTIONS.includes(code) ? t(key) : t('jurisdiction.global_strict');
}

export function getComplianceSnapshot() {
  return {
    loaded: complianceState.loaded,
    config: complianceState.config,
    consent: complianceState.consent,
    jurisdiction: getActiveJurisdiction(),
    gpcActive: isGpcActive(),
  };
}

function writeJurisdictionCookie(code) {
  if (typeof document === 'undefined') return;
  const secureFlag = window.location?.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `distribuk_jurisdiction=${encodeURIComponent(code)}; Path=/; Max-Age=31536000; SameSite=Lax${secureFlag}`;
}

function enforceNonEssentialCleanup() {
  const prefs = complianceState.consent?.preferences;
  const shouldClear =
    isGpcActive() ||
    complianceState.consent?.withdrawn === true ||
    !prefs ||
    prefs.preferences !== true;
  if (shouldClear) {
    try {
      window.localStorage.removeItem('distribuk_ui_prefs');
    } catch {
      // ignore storage errors
    }
  }
}

/**
 * Initializes compliance config and live consent state from the backend.
 */
export async function initCompliance({ jurisdiction = null } = {}) {
  if (jurisdiction && JURISDICTIONS.includes(jurisdiction)) {
    complianceState.jurisdictionOverride = jurisdiction;
  }

  const [cfgRes, consentRes] = await Promise.allSettled([
    api.getComplianceConfig({
      lang: getLocale(),
      jurisdiction: complianceState.jurisdictionOverride,
    }),
    api.getComplianceConsent(),
  ]);

  if (cfgRes.status === 'fulfilled' && cfgRes.value) {
    complianceState.config = cfgRes.value;
  }
  if (consentRes.status === 'fulfilled' && consentRes.value) {
    complianceState.consent = consentRes.value;
  }
  complianceState.loaded = true;
  enforceNonEssentialCleanup();

  if (!localeSubWired) {
    localeSubWired = true;
    onLocaleChange(() => {
      renderConsentBanner();
    });
  }

  renderConsentBanner();
  notifyComplianceListeners();
  return getComplianceSnapshot();
}

export async function setJurisdictionPreview(nextJurisdiction) {
  if (!JURISDICTIONS.includes(nextJurisdiction)) return;
  complianceState.jurisdictionOverride = nextJurisdiction;
  writeJurisdictionCookie(nextJurisdiction);

  try {
    complianceState.config = await api.getComplianceConfig({
      lang: getLocale(),
      jurisdiction: nextJurisdiction,
    });
  } catch {
    // Keep local override even if offline/unavailable
  }

  renderConsentBanner();
  notifyComplianceListeners();
  announce(`${t('jurisdiction.label')}: ${getJurisdictionLabel(nextJurisdiction)}`);
}

// =========================================================================
// Consent Actions (POST /api/compliance/consent & /withdraw)
// =========================================================================

async function persistConsentChoice({ preferences, diagnostics }) {
  const gpc = isGpcActive();
  const res = await api.recordConsent({
    preferences: gpc ? false : Boolean(preferences),
    diagnostics: gpc ? false : Boolean(diagnostics),
    jurisdiction: getActiveJurisdiction(),
    gpc_signal: detectBrowserGpc(),
  });
  complianceState.consent = {
    ...(complianceState.consent || {}),
    ...res,
    has_record: true,
    requires_consent_prompt: false,
    withdrawn: false,
  };
  complianceState.bannerDismissedInSession = true;
  enforceNonEssentialCleanup();
  renderConsentBanner();
  notifyComplianceListeners();
  return res;
}

async function performWithdrawConsent() {
  const res = await api.withdrawConsent();
  complianceState.consent = {
    ...(complianceState.consent || {}),
    ...res,
    has_record: true,
    withdrawn: true,
    requires_consent_prompt: false,
    preferences: { necessary: true, preferences: false, diagnostics: false },
  };
  complianceState.bannerDismissedInSession = true;
  enforceNonEssentialCleanup();
  renderConsentBanner();
  notifyComplianceListeners();
  showToast(t('consent.withdrawnToast'), 'info');
  announce(t('consent.withdrawnToast'));
  return res;
}

// =========================================================================
// Fixed Non-Blocking Cookie Consent Banner (Zero Dark Patterns)
// =========================================================================

export function renderConsentBanner() {
  const root = document.getElementById('consent-banner-root');
  if (!root) return;

  const gpc = isGpcActive();
  const shouldShow =
    complianceState.loaded &&
    complianceState.consent?.requires_consent_prompt === true &&
    !complianceState.bannerDismissedInSession &&
    !gpc;

  if (!shouldShow) {
    root.hidden = true;
    clear(root);
    document.body.classList.remove('has-consent-banner');
    return;
  }

  const jurisdictionLabel = getJurisdictionLabel(getActiveJurisdiction());

  let busy = false;
  const rejectBtn = el(
    'button',
    {
      id: 'consent-reject-all-btn',
      type: 'button',
      className: 'btn btn-consent-equal',
      onClick: async () => {
        if (busy) return;
        busy = true;
        rejectBtn.disabled = true;
        acceptBtn.disabled = true;
        try {
          await persistConsentChoice({ preferences: false, diagnostics: false });
          showToast(t('consent.rejectedToast'), 'info');
          announce(t('consent.rejectedToast'));
        } catch (err) {
          busy = false;
          rejectBtn.disabled = false;
          acceptBtn.disabled = false;
          showToast(err?.message || t('consent.saveFailed'), 'danger');
        }
      },
    },
    t('consent.rejectAll'),
  );

  const acceptBtn = el(
    'button',
    {
      id: 'consent-accept-all-btn',
      type: 'button',
      className: 'btn btn-consent-equal',
      disabled: gpc,
      onClick: async () => {
        if (busy || gpc) return;
        busy = true;
        rejectBtn.disabled = true;
        acceptBtn.disabled = true;
        try {
          await persistConsentChoice({ preferences: true, diagnostics: true });
          showToast(t('consent.acceptedToast'), 'success');
          announce(t('consent.acceptedToast'));
        } catch (err) {
          busy = false;
          rejectBtn.disabled = false;
          acceptBtn.disabled = false;
          showToast(err?.message || t('consent.saveFailed'), 'danger');
        }
      },
    },
    t('consent.acceptAll'),
  );

  const customizeBtn = el(
    'button',
    {
      id: 'consent-customize-btn',
      type: 'button',
      className: 'btn btn-secondary',
      onClick: () => openCookiePreferencesModal(),
    },
    icon('sliders', { size: 16 }),
    t('consent.customize'),
  );

  const banner = el(
    'section',
    {
      id: 'consent-banner',
      className: 'consent-banner',
      role: 'region',
      'aria-label': t('consent.bannerAria'),
    },
    el(
      'div',
      { className: 'consent-banner-inner' },
      el(
        'div',
        { className: 'consent-banner-copy' },
        el(
          'div',
          { className: 'consent-banner-header' },
          el('strong', { className: 'consent-banner-title' }, t('consent.bannerTitle')),
          el('span', { className: 'badge badge-pq' }, icon('globe', { size: 13 }), jurisdictionLabel),
        ),
        el('p', { className: 'consent-banner-body' }, t('consent.bannerBody')),
      ),
      el(
        'div',
        { className: 'consent-banner-actions' },
        rejectBtn,
        acceptBtn,
        customizeBtn,
      ),
    ),
  );

  clear(root);
  root.appendChild(banner);
  root.hidden = false;
  document.body.classList.add('has-consent-banner');
}

// =========================================================================
// Cookie Preferences Modal (Catalog + Granular Switches + 1-Click Withdraw)
// =========================================================================

function formatCookieStorage(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('local')) return t('consent.storageLocal');
  if (s.includes('mem')) return t('consent.storageMemory');
  return t('consent.storageCookie');
}

function formatCookieTtl(entry) {
  if (entry.max_age_secs && Number(entry.max_age_secs) > 0) {
    return formatDurationSeconds(entry.max_age_secs);
  }
  const s = String(entry.storage || '').toLowerCase();
  if (s.includes('mem')) return t('consent.ttlSession');
  return t('consent.ttlPersistent');
}

function resolveCookiePurpose(entry) {
  const mapped = PURPOSE_KEY_MAP[entry.purpose_key];
  if (mapped) return t(mapped);
  const byName = {
    distribuk_session: 'consent.purpose.session',
    distribuk_otp_grant: 'consent.purpose.otp_grant',
    distribuk_consent_id: 'consent.purpose.consent_id',
    distribuk_locale: 'consent.purpose.locale',
    distribuk_jurisdiction: 'consent.purpose.jurisdiction',
    distribuk_a11y_prefs: 'consent.purpose.a11y',
    distribuk_ui_prefs: 'consent.purpose.ui_prefs',
    distribuk_diag_opt_in: 'consent.purpose.diagnostics',
  }[entry.name];
  if (byName) return t(byName);
  return entry.purpose || entry.purpose_key || '';
}

function renderGpcLiveBanner({ id = 'gpc-live-banner' } = {}) {
  return el(
    'div',
    { id, className: 'gpc-live-banner', role: 'status' },
    el('span', { className: 'gpc-live-dot', 'aria-hidden': 'true' }),
    el(
      'div',
      { className: 'gpc-live-copy' },
      el('strong', { className: 'gpc-live-title' }, t('consent.gpcLiveTitle')),
      el('span', { className: 'gpc-live-desc' }, t('consent.gpcLiveDesc')),
    ),
    el('span', { className: 'badge badge-success mono bidi-ltr' }, 'Sec-GPC: 1'),
  );
}

export function openCookiePreferencesModal() {
  const gpc = isGpcActive();
  const effective = complianceState.consent?.preferences || {
    necessary: true,
    preferences: false,
    diagnostics: false,
  };
  let prefChecked = gpc ? false : Boolean(effective.preferences);
  let diagChecked = gpc ? false : Boolean(effective.diagnostics);
  let busy = false;

  const catalog = Array.isArray(complianceState.config?.cookie_catalog) && complianceState.config.cookie_catalog.length > 0
    ? complianceState.config.cookie_catalog
    : FALLBACK_COOKIE_CATALOG;

  const policyVersion = complianceState.config?.cookie_policy_version ?? 1;

  const prefInput = el('input', {
    id: 'consent-pref-checkbox',
    type: 'checkbox',
    checked: prefChecked,
    disabled: gpc,
    onChange: () => {
      prefChecked = prefInput.checked;
    },
  });

  const diagInput = el('input', {
    id: 'consent-diag-checkbox',
    type: 'checkbox',
    checked: diagChecked,
    disabled: gpc,
    onChange: () => {
      diagChecked = diagInput.checked;
    },
  });

  const body = el(
    'div',
    { className: 'stack-4' },
    el(
      'div',
      { className: 'badge-row' },
      el('span', { className: 'badge badge-pq' }, icon('globe', { size: 14 }), getJurisdictionLabel(getActiveJurisdiction())),
      gpc
        ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), t('consent.gpcHonoredBadge'))
        : null,
    ),
    // Necessary (always ON)
    el(
      'div',
      { className: 'consent-cat-card' },
      el(
        'div',
        { className: 'consent-cat-head' },
        el('strong', null, t('consent.catNecessaryTitle')),
        el('span', { className: 'badge badge-success' }, t('consent.alwaysOn')),
      ),
      el('p', { className: 'caption-muted' }, t('consent.catNecessaryDesc')),
    ),
    // Unmistakable Live GPC Enforcement Banner directly above locked-OFF non-essential switches
    gpc ? renderGpcLiveBanner({ id: 'consent-modal-gpc-live-banner' }) : null,
    // Preferences (default OFF)
    el(
      'label',
      { for: 'consent-pref-checkbox', className: `toggle-row ${gpc ? 'muted-row' : ''}` },
      prefInput,
      el(
        'span',
        { className: 'toggle-copy' },
        el(
          'span',
          { className: 'toggle-title-row' },
          el('span', { className: 'toggle-title' }, t('consent.catPreferencesTitle')),
          gpc ? el('span', { className: 'badge badge-neutral badge-xs' }, t('consent.lockedByGpc')) : null,
        ),
        el('span', { className: 'toggle-desc' }, t('consent.catPreferencesDesc')),
      ),
    ),
    // Diagnostics (default OFF)
    el(
      'label',
      { for: 'consent-diag-checkbox', className: `toggle-row ${gpc ? 'muted-row' : ''}` },
      diagInput,
      el(
        'span',
        { className: 'toggle-copy' },
        el(
          'span',
          { className: 'toggle-title-row' },
          el('span', { className: 'toggle-title' }, t('consent.catDiagnosticsTitle')),
          gpc ? el('span', { className: 'badge badge-neutral badge-xs' }, t('consent.lockedByGpc')) : null,
        ),
        el('span', { className: 'toggle-desc' }, t('consent.catDiagnosticsDesc')),
      ),
    ),
    // Cookie Catalog Table
    el(
      'div',
      { className: 'stack-3' },
      el('h3', { className: 'consent-catalog-heading' }, t('consent.catalogTitle')),
      el(
        'div',
        { className: 'table-wrap' },
        el(
          'table',
          { className: 'data-table cookie-catalog-table' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', { scope: 'col' }, t('consent.colName')),
              el('th', { scope: 'col' }, t('consent.colCategory')),
              el('th', { scope: 'col' }, t('consent.colStorage')),
              el('th', { scope: 'col' }, t('consent.colTtl')),
              el('th', { scope: 'col' }, t('consent.colPurpose')),
            ),
          ),
          el(
            'tbody',
            null,
            catalog.map((entry) =>
              el(
                'tr',
                null,
                el('td', { className: 'mono strong bidi-ltr', dataset: { label: t('consent.colName') } }, entry.name),
                el(
                  'td',
                  { dataset: { label: t('consent.colCategory') } },
                  el(
                    'span',
                    { className: `badge badge-xs ${entry.category === 'necessary' ? 'badge-success' : 'badge-neutral'}` },
                    entry.category,
                  ),
                ),
                el('td', { dataset: { label: t('consent.colStorage') } }, formatCookieStorage(entry.storage)),
                el('td', { className: 'mono tabular', dataset: { label: t('consent.colTtl') } }, formatCookieTtl(entry)),
                el('td', { className: 'caption-muted', dataset: { label: t('consent.colPurpose') } }, resolveCookiePurpose(entry)),
              ),
            ),
          ),
        ),
      ),
    ),
  );

  const withdrawBtn = el(
    'button',
    {
      id: 'consent-withdraw-btn',
      type: 'button',
      className: 'btn btn-danger-outline',
      onClick: async () => {
        if (busy) return;
        busy = true;
        try {
          await performWithdrawConsent();
          closeModal();
        } catch (err) {
          busy = false;
          showToast(err?.message || t('consent.saveFailed'), 'danger');
        }
      },
    },
    t('consent.withdrawAll'),
  );

  const rejectBtn = el(
    'button',
    {
      id: 'consent-modal-reject-btn',
      type: 'button',
      className: 'btn btn-consent-equal',
      onClick: async () => {
        if (busy) return;
        busy = true;
        try {
          await persistConsentChoice({ preferences: false, diagnostics: false });
          showToast(t('consent.rejectedToast'), 'info');
          announce(t('consent.rejectedToast'));
          closeModal();
        } catch (err) {
          busy = false;
          showToast(err?.message || t('consent.saveFailed'), 'danger');
        }
      },
    },
    t('consent.rejectAll'),
  );

  const saveBtn = el(
    'button',
    {
      id: 'consent-modal-save-btn',
      type: 'button',
      className: 'btn btn-consent-equal',
      onClick: async () => {
        if (busy) return;
        busy = true;
        try {
          await persistConsentChoice({ preferences: prefChecked, diagnostics: diagChecked });
          showToast(t('consent.savedToast'), 'success');
          announce(t('consent.savedToast'));
          closeModal();
        } catch (err) {
          busy = false;
          showToast(err?.message || t('consent.saveFailed'), 'danger');
        }
      },
    },
    t('consent.savePreferences'),
  );

  const footer = el(
    'div',
    { className: 'modal-actions spread' },
    withdrawBtn,
    el('div', { className: 'btn-row' }, rejectBtn, saveBtn),
  );

  openModal({
    title: t('consent.modalTitle'),
    subtitle: t('consent.modalSubtitle', { version: policyVersion }),
    body,
    footer,
    size: 'lg',
  });
}

// =========================================================================
// Legal Center Modal (6 Docs + ARIA Tablist + Controller & Runtime Disclosures)
// =========================================================================

export function openLegalModal(initialDoc = 'privacy', { highlightCcpa = false } = {}) {
  let activeDoc = LEGAL_DOC_SLUGS.includes(initialDoc) ? initialDoc : 'privacy';
  const host = el('div', { className: 'stack-4' });
  const tabsHost = el('div', {
    className: 'legal-tablist',
    role: 'tablist',
    'aria-label': t('legal.tabsAria'),
  });

  const tabButtons = new Map();
  for (const slug of LEGAL_DOC_SLUGS) {
    const isSelected = slug === activeDoc;
    const btn = el(
      'button',
      {
        type: 'button',
        role: 'tab',
        id: `legal-tab-${slug}`,
        'aria-selected': String(isSelected),
        'aria-controls': `legal-panel-${slug}`,
        tabindex: isSelected ? '0' : '-1',
        dataset: { tabId: slug },
        className: `legal-tab-btn ${isSelected ? 'active' : ''}`,
        onClick: () => selectDoc(slug),
      },
      t(`legal.tab.${slug}`),
    );
    tabButtons.set(slug, btn);
    tabsHost.appendChild(btn);
  }

  function renderTabs({ focusActive = false } = {}) {
    for (const [slug, btn] of tabButtons.entries()) {
      const isSelected = slug === activeDoc;
      btn.setAttribute('aria-selected', String(isSelected));
      btn.setAttribute('tabindex', isSelected ? '0' : '-1');
      btn.classList.toggle('active', isSelected);
    }
    if (focusActive) {
      const btn = tabButtons.get(activeDoc);
      if (btn) btn.focus();
    }
  }

  wireTablistKeyboard(tabsHost, {
    onActivate: (slug, opts) => selectDoc(slug, opts),
  });

  let docSeq = 0;

  async function selectDoc(slug, { focusTab = false } = {}) {
    const reqSeq = ++docSeq;
    activeDoc = slug;
    renderTabs({ focusActive: focusTab });
    clear(host);
    host.appendChild(
      el(
        'div',
        { className: 'empty-state compact' },
        el('div', { className: 'spinner', 'aria-hidden': 'true' }),
        el('p', { className: 'text-muted' }, t('legal.loading')),
      ),
    );

    try {
      const docData = await api.getLegalDocument(slug, {
        lang: getLocale(),
        jurisdiction: getActiveJurisdiction(),
      });
      if (reqSeq !== docSeq || !host.isConnected) return;
      renderLegalContent(docData);
    } catch (err) {
      if (reqSeq !== docSeq || !host.isConnected) return;
      clear(host);
      host.appendChild(
        el(
          'div',
          { className: 'inline-alert inline-alert-danger', role: 'alert' },
          icon('alert', { size: 18 }),
          el('span', null, err?.message || t('legal.loadFailed')),
        ),
      );
    }
  }

  function renderLegalContent(docData) {
    clear(host);
    const ctrl = docData?.controller || complianceState.config?.controller || {};
    const rt = docData?.runtime_disclosures || null;
    const sections = Array.isArray(docData?.sections) ? docData.sections : [];

    const panel = el(
      'div',
      {
        id: `legal-panel-${activeDoc}`,
        role: 'tabpanel',
        'aria-labelledby': `legal-tab-${activeDoc}`,
        className: 'stack-4 legal-doc-panel',
      },
      highlightCcpa || complianceState.config?.jurisdiction_rules?.ccpa_do_not_sell
        ? el(
            'div',
            { className: 'inline-alert inline-alert-success' },
            icon('shieldCheck', { size: 18 }),
            el('span', null, t('legal.ccpaBanner')),
          )
        : null,
      el(
        'div',
        { className: 'legal-doc-meta-header' },
        el(
          'div',
          { className: 'legal-doc-meta-header-row' },
          el('h3', { className: 'section-title' }, docData?.title || t(`legal.tab.${activeDoc}`)),
          activeDoc === 'privacy' || activeDoc === 'terms'
            ? el(
                'a',
                {
                  href: activeDoc === 'privacy' ? '/privacy' : '/terms',
                  className: 'btn btn-secondary btn-sm',
                },
                icon('external', { size: 14 }),
                t('legalPage.openFullPage'),
              )
            : null,
        ),
        el(
          'p',
          { className: 'caption-muted' },
          t('legal.modalSubtitle', {
            jurisdiction: getJurisdictionLabel(docData?.jurisdiction || getActiveJurisdiction()),
            date: docData?.effective_date || '—',
            version: docData?.version ?? 1,
          }),
        ),
      ),
      // Controller metadata card
      el(
        'section',
        { className: 'legal-meta-card' },
        el('h4', { className: 'legal-meta-heading' }, t('legal.controllerHeading')),
        el(
          'dl',
          { className: 'legal-meta-grid' },
          legalMetaRow(t('legal.controllerName'), ctrl.name || '—'),
          legalMetaRow(t('legal.controllerAddress'), ctrl.address || '—'),
          ctrl.registration_id ? legalMetaRow(t('legal.controllerRegId'), ctrl.registration_id, true) : null,
          legalMetaRow(t('legal.dpoContact'), `${ctrl.dpo_name || 'DPO'} · ${ctrl.dpo_email || '—'}`, false),
          legalMetaRow(t('legal.supervisoryAuthority'), ctrl.supervisory_authority || '—'),
          legalMetaRow(t('legal.dataResidency'), ctrl.data_residency_region || '—', true),
          legalMetaRow(
            t('legal.retentionCeiling'),
            ctrl.retention_max_days && Number(ctrl.retention_max_days) > 0
              ? t('legal.retentionDays', { days: formatNumber(ctrl.retention_max_days) })
              : t('legal.retentionUnlimited'),
          ),
        ),
      ),
      // Runtime disclosures card (when returned by backend)
      rt
        ? el(
            'section',
            { className: 'legal-meta-card' },
            el('h4', { className: 'legal-meta-heading' }, t('legal.runtimeHeading')),
            el(
              'dl',
              { className: 'legal-meta-grid' },
              legalMetaRow(t('legal.runtimeBlob'), rt.blob_storage_backend || '—', true),
              legalMetaRow(t('legal.runtimeEmail'), rt.email_provider || '—', true),
              legalMetaRow(t('legal.runtimeIdp'), rt.identity_provider || '—'),
              legalMetaRow(t('legal.runtimeEncryption'), rt.encryption_at_rest || '—', true),
              legalMetaRow(t('legal.runtimeAudit'), rt.audit_signatures || '—', true),
              legalMetaRow(t('legal.runtimeDb'), rt.database_engine || '—'),
              legalMetaRow(t('legal.runtimeTrackers'), rt.third_party_trackers || '—'),
            ),
          )
        : null,
      // Document Sections
      sections.length > 0
        ? el(
            'div',
            { className: 'legal-sections stack-4' },
            sections.map((sec) =>
              el(
                'article',
                { className: 'legal-section-block' },
                el('h4', { className: 'legal-section-heading' }, sec.heading),
                (sec.paragraphs || []).map((p) => el('p', { className: 'legal-paragraph' }, p)),
              ),
            ),
          )
        : null,
    );

    host.appendChild(panel);
  }

  function legalMetaRow(label, value, isMono = false) {
    return el(
      'div',
      { className: 'legal-meta-item' },
      el('dt', { className: 'legal-meta-label' }, label),
      el('dd', { className: `legal-meta-value ${isMono ? 'mono bidi-ltr' : ''}` }, value),
    );
  }

  const wrapper = el(
    'div',
    { className: 'stack-4' },
    isGpcActive() ? renderGpcLiveBanner({ id: 'legal-modal-gpc-live-banner' }) : null,
    tabsHost,
    host,
  );
  const footer = el(
    'div',
    { className: 'modal-actions spread' },
    el(
      'button',
      {
        type: 'button',
        className: 'btn btn-secondary',
        onClick: () => openCookiePreferencesModal(),
      },
      icon('sliders', { size: 15 }),
      t('footer.cookieSettings'),
    ),
    el('button', { type: 'button', className: 'btn btn-primary', onClick: () => closeModal() }, t('common.close')),
  );

  openModal({
    title: t('legal.modalTitle'),
    subtitle: getJurisdictionLabel(getActiveJurisdiction()),
    body: wrapper,
    footer,
    size: 'lg',
  });

  selectDoc(activeDoc);
}

// =========================================================================
// EU DSA Art. 16 / DMCA Abuse Report Modal
// =========================================================================

export function openAbuseReportModal({ prefillUrl = '' } = {}) {
  let submitting = false;

  const host = el('div', { className: 'stack-4' });
  const errorBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });

  const targetInput = el('input', {
    id: 'abuse-target-input',
    type: 'text',
    className: 'input mono bidi-ltr',
    maxlength: '512',
    required: true,
    placeholder: t('abuse.targetPlaceholder'),
    value: prefillUrl || '',
  });

  const categories = [
    'illegal_content',
    'copyright',
    'privacy_violation',
    'malware',
    'other',
  ];
  const categorySelect = el(
    'select',
    { id: 'abuse-category-select', className: 'input select' },
    categories.map((cat) => el('option', { value: cat }, t(`abuse.cat.${cat}`))),
  );

  const counterNode = el('span', { className: 'field-hint mono tabular' }, t('abuse.descCounter', { count: 0 }));
  const descInput = el('textarea', {
    id: 'abuse-desc-input',
    className: 'input textarea',
    rows: '4',
    maxlength: '4000',
    required: true,
    placeholder: t('abuse.descPlaceholder'),
    onInput: () => {
      counterNode.textContent = t('abuse.descCounter', { count: descInput.value.length });
    },
  });

  const emailInput = el('input', {
    id: 'abuse-email-input',
    type: 'email',
    className: 'input bidi-ltr',
    placeholder: t('abuse.emailPlaceholder'),
  });

  const submitBtn = el(
    'button',
    {
      id: 'abuse-submit-btn',
      type: 'submit',
      form: 'abuse-report-form',
      className: 'btn btn-primary',
    },
    icon('flag', { size: 16 }),
    t('abuse.submitBtn'),
  );

  const cancelBtn = el(
    'button',
    { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() },
    t('common.cancel'),
  );

  const footer = el('div', { className: 'modal-actions' }, cancelBtn, submitBtn);

  const form = el(
    'form',
    {
      id: 'abuse-report-form',
      className: 'stack-4',
      onSubmit: async (e) => {
        e.preventDefault();
        if (submitting) return;
        errorBanner.hidden = true;

        const targetVal = targetInput.value.trim();
        const descVal = descInput.value.trim();
        const rawEmail = emailInput.value.trim();

        if (!targetVal) {
          errorBanner.textContent = t('abuse.errTargetRequired');
          errorBanner.hidden = false;
          targetInput.focus();
          return;
        }
        if (descVal.length < 10) {
          errorBanner.textContent = t('abuse.errDescShort');
          errorBanner.hidden = false;
          descInput.focus();
          return;
        }
        let validatedEmail = null;
        if (rawEmail) {
          validatedEmail = validateEmail(rawEmail);
          if (!validatedEmail) {
            errorBanner.textContent = t('abuse.errEmailInvalid');
            errorBanner.hidden = false;
            emailInput.focus();
            return;
          }
        }

        submitting = true;
        submitBtn.disabled = true;

        try {
          const receipt = await api.submitAbuseReport({
            target_url_or_token: targetVal,
            category: categorySelect.value,
            description: descVal,
            reporter_email: validatedEmail,
          });
          showToast(t('abuse.submittedToast', { id: receipt.report_id }), 'success');
          announce(t('abuse.receiptTitle'));
          renderReceipt(receipt);
        } catch (err) {
          submitting = false;
          submitBtn.disabled = false;
          errorBanner.textContent = err?.message || t('abuse.submitFailed');
          errorBanner.hidden = false;
        }
      },
    },
    errorBanner,
    el(
      'div',
      { className: 'field' },
      el('label', { for: 'abuse-target-input', className: 'field-label' }, t('abuse.targetLabel')),
      targetInput,
    ),
    el(
      'div',
      { className: 'field' },
      el('label', { for: 'abuse-category-select', className: 'field-label' }, t('abuse.categoryLabel')),
      categorySelect,
    ),
    el(
      'div',
      { className: 'field' },
      el(
        'div',
        { className: 'field-label-row' },
        el('label', { for: 'abuse-desc-input', className: 'field-label' }, t('abuse.descLabel')),
        counterNode,
      ),
      descInput,
    ),
    el(
      'div',
      { className: 'field' },
      el('label', { for: 'abuse-email-input', className: 'field-label' }, t('abuse.emailLabel')),
      emailInput,
    ),
  );

  function renderReceipt(receipt) {
    clear(host);
    clear(footer);
    host.appendChild(
      el(
        'div',
        { className: 'stack-4', id: 'abuse-receipt-panel' },
        el(
          'div',
          { className: 'inline-alert inline-alert-success', role: 'status' },
          icon('checkCircle', { size: 18 }),
          el(
            'div',
            null,
            el('strong', null, t('abuse.receiptTitle')),
            el('p', null, t('abuse.receiptBody')),
          ),
        ),
        el(
          'dl',
          { className: 'legal-meta-grid' },
          el(
            'div',
            { className: 'legal-meta-item' },
            el('dt', { className: 'legal-meta-label' }, t('abuse.receiptIdLabel')),
            el(
              'dd',
              { className: 'legal-meta-value' },
              el(
                'button',
                {
                  type: 'button',
                  className: 'hash-copy-chip mono bidi-ltr',
                  onClick: () => copyToClipboard(receipt.report_id, t('abuse.receiptCopied')),
                },
                el('span', null, receipt.report_id),
                icon('copy', { size: 13 }),
              ),
            ),
          ),
          el(
            'div',
            { className: 'legal-meta-item' },
            el('dt', { className: 'legal-meta-label' }, t('abuse.receiptStatusLabel')),
            el('dd', { className: 'legal-meta-value mono' }, receipt.status || 'received'),
          ),
          el(
            'div',
            { className: 'legal-meta-item' },
            el('dt', { className: 'legal-meta-label' }, t('abuse.receiptReceivedAt')),
            el('dd', { className: 'legal-meta-value mono tabular' }, formatDateTime(receipt.received_at)),
          ),
        ),
      ),
    );
    footer.appendChild(
      el('button', { type: 'button', className: 'btn btn-primary', onClick: () => closeModal() }, t('common.done')),
    );
  }

  host.appendChild(form);

  openModal({
    title: t('abuse.modalTitle'),
    subtitle: t('abuse.modalSubtitle'),
    body: host,
    footer,
    size: 'md',
  });
}

// =========================================================================
// Persistent Multi-Country Legal & Accessibility Footer (All Views)
// =========================================================================

export function renderComplianceFooter({ health = null, variant = 'workspace', abusePrefillUrl = '' } = {}) {
  const activeJurisdiction = getActiveJurisdiction();
  const gpc = isGpcActive();
  const version = health?.version || '0.1.0';
  const pqKem = health?.pq_kem || 'ML-KEM-1024+X25519';
  const pqSig = health?.pq_sig || 'ML-DSA-65';

  const jurisdictionSelect = el(
    'select',
    {
      id: 'footer-jurisdiction-select',
      className: 'input select jurisdiction-select',
      'aria-label': t('jurisdiction.selectorAria'),
      onChange: (e) => setJurisdictionPreview(e.target.value),
    },
    JURISDICTIONS.map((code) => {
      const opt = el('option', { value: code }, getJurisdictionLabel(code));
      if (code === activeJurisdiction) opt.selected = true;
      return opt;
    }),
  );

  const linkItems = [
    { id: 'footer-link-privacy', label: t('footer.privacy'), href: '/privacy' },
    { id: 'footer-link-terms', label: t('footer.terms'), href: '/terms' },
    { id: 'footer-link-cookie-settings', label: t('footer.cookieSettings'), onClick: () => openCookiePreferencesModal() },
    { id: 'footer-link-impressum', label: t('footer.impressum'), onClick: () => openLegalModal('impressum') },
    { id: 'footer-link-accessibility', label: t('footer.accessibility'), onClick: () => openLegalModal('accessibility') },
    { id: 'footer-link-subprocessors', label: t('footer.subprocessors'), onClick: () => openLegalModal('subprocessors') },
    { id: 'footer-link-ccpa', label: t('footer.doNotSell'), onClick: () => openLegalModal('privacy', { highlightCcpa: true }) },
    { id: 'footer-link-abuse', label: t('footer.reportAbuse'), onClick: () => openAbuseReportModal({ prefillUrl: abusePrefillUrl }) },
    { id: 'footer-link-a11y-drawer', label: t('footer.a11yOptions'), onClick: (e) => openA11yDrawer(e.currentTarget) },
  ];

  return el(
    'footer',
    {
      id: 'site-footer',
      role: 'contentinfo',
      className: `compliance-footer ${variant === 'portal' ? 'portal-footer' : 'workspace-footer'}`,
      'aria-label': t('footer.aria'),
    },
    el(
      'div',
      { className: 'compliance-footer-inner' },
      el(
        'div',
        { className: 'compliance-footer-top' },
        el(
          'div',
          { className: 'compliance-footer-meta' },
          el('span', { className: 'footer-item' }, icon('lock', { size: 14 }), t('footer.versionInfo', { version })),
          el('span', { className: 'footer-item mono bidi-ltr' }, `${pqKem} · ${pqSig}`),
          gpc
            ? el('span', { id: 'footer-gpc-badge', className: 'badge badge-success' }, icon('shieldCheck', { size: 13 }), t('consent.gpcHonoredBadge'))
            : null,
        ),
        el(
          'div',
          { className: 'compliance-footer-jurisdiction' },
          el('span', { className: 'badge badge-pq' }, icon('globe', { size: 13 }), getJurisdictionLabel(activeJurisdiction)),
          jurisdictionSelect,
        ),
      ),
      el(
        'nav',
        { className: 'compliance-footer-links', 'aria-label': t('footer.aria') },
        linkItems.map((item) =>
          item.href
            ? el(
                'a',
                {
                  id: item.id,
                  href: item.href,
                  className: 'footer-link-btn',
                  'aria-current': window.location?.pathname === item.href ? 'page' : null,
                },
                item.label,
              )
            : el(
                'button',
                {
                  id: item.id,
                  type: 'button',
                  className: 'footer-link-btn',
                  onClick: item.onClick,
                },
                item.label,
              ),
        ),
      ),
    ),
  );
}

// =========================================================================
// Self-Service DSAR Privacy & Rights Tab (Dashboard 5th Tab)
// =========================================================================

export function renderPrivacyRightsView({ user, onUserUpdated, onAccountErased }) {
  const config = complianceState.config || {};
  const consent = complianceState.consent || {};
  const ctrl = config.controller || {};
  const rules = config.jurisdiction_rules || {
    dsar_response_days: 30,
    age_of_digital_consent: 16,
  };
  const gpc = isGpcActive();
  const activeJurisdiction = getActiveJurisdiction();

  // 1. Jurisdiction & Active Rights Summary Card
  const summaryCard = el(
    'section',
    { className: 'card section-card', 'aria-labelledby': 'privacy-summary-heading' },
    el(
      'div',
      { className: 'section-header' },
      el(
        'div',
        null,
        el('h2', { id: 'privacy-summary-heading', className: 'section-title' }, t('privacy.summaryTitle')),
        el('p', { className: 'section-sub' }, t('privacy.summarySub')),
      ),
      el(
        'button',
        {
          type: 'button',
          className: 'btn btn-secondary btn-sm',
          onClick: () => openLegalModal('privacy'),
        },
        icon('scale', { size: 15 }),
        t('privacy.openLegalBtn'),
      ),
    ),
    el(
      'div',
      { className: 'badge-row mb-4' },
      el('span', { className: 'badge badge-pq' }, icon('globe', { size: 14 }), getJurisdictionLabel(activeJurisdiction)),
      gpc
        ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), t('consent.gpcHonoredBadge'))
        : null,
    ),
    el(
      'dl',
      { className: 'posture-grid' },
      privacyTile(t('privacy.dsarDeadline'), t('privacy.dsarDaysVal', { days: formatNumber(rules.dsar_response_days ?? 30) })),
      privacyTile(
        t('legal.retentionCeiling'),
        ctrl.retention_max_days && Number(ctrl.retention_max_days) > 0
          ? t('legal.retentionDays', { days: formatNumber(ctrl.retention_max_days) })
          : t('legal.retentionUnlimited'),
      ),
      privacyTile(t('privacy.gpcStatusLabel'), gpc ? t('privacy.gpcActiveVal') : t('privacy.gpcInactiveVal')),
      privacyTile(t('legal.dpoContact'), ctrl.dpo_email || '—', true),
      privacyTile(t('legal.dataResidency'), ctrl.data_residency_region || 'local', true),
      privacyTile(t('privacy.digitalConsentAge'), t('privacy.yearsOld', { age: formatNumber(rules.age_of_digital_consent ?? 16) })),
    ),
  );

  function privacyTile(label, value, isMono = false) {
    return el(
      'div',
      { className: 'posture-tile' },
      el('dt', { className: 'posture-label' }, label),
      el('dd', { className: `posture-value ${isMono ? 'mono bidi-ltr' : ''}` }, value),
    );
  }

  // 2. Right to Rectification (GDPR Art. 16)
  const nameInput = el('input', {
    id: 'dsar-display-name',
    type: 'text',
    className: 'input',
    maxlength: '120',
    required: true,
    placeholder: t('privacy.displayNamePlaceholder'),
    value: user?.display_name || '',
  });

  const localeSelect = el(
    'select',
    { id: 'dsar-preferred-locale', className: 'input select' },
    SUPPORTED_LOCALES.map((loc) => {
      const opt = el('option', { value: loc.code, lang: loc.code }, loc.nativeName);
      if (loc.code === (user?.preferred_locale || getLocale())) opt.selected = true;
      return opt;
    }),
  );

  let rectifySaving = false;
  const rectifyBtn = el(
    'button',
    { id: 'dsar-rectify-save-btn', type: 'submit', className: 'btn btn-primary' },
    icon('userCheck', { size: 16 }),
    t('privacy.rectifySaveBtn'),
  );

  const rectifyCard = el(
    'section',
    { className: 'card section-card', 'aria-labelledby': 'privacy-rectify-heading' },
    el(
      'div',
      { className: 'section-header' },
      el(
        'div',
        null,
        el('h2', { id: 'privacy-rectify-heading', className: 'section-title' }, t('privacy.rectifyTitle')),
        el('p', { className: 'section-sub' }, t('privacy.rectifySub')),
      ),
    ),
    el(
      'form',
      {
        id: 'dsar-rectify-form',
        className: 'stack-4',
        onSubmit: async (e) => {
          e.preventDefault();
          if (rectifySaving) return;
          const nextName = nameInput.value.trim();
          const nextLocale = localeSelect.value;
          if (!nextName) {
            showToast(t('privacy.rectifyNameRequired'), 'warning');
            nameInput.focus();
            return;
          }
          rectifySaving = true;
          rectifyBtn.disabled = true;
          try {
            const updated = await api.rectifyProfile({
              display_name: nextName,
              preferred_locale: nextLocale,
            });
            if (typeof onUserUpdated === 'function') {
              onUserUpdated({
                ...user,
                ...(updated || {}),
                display_name: updated?.display_name || nextName,
                preferred_locale: updated?.preferred_locale || nextLocale,
              });
            }
            if (nextLocale && nextLocale !== getLocale()) {
              setLocale(nextLocale, { persist: true, announceChange: true });
            }
            showToast(t('privacy.rectifySavedToast'), 'success');
          } catch (err) {
            showToast(err?.message || t('privacy.rectifyFailed'), 'danger');
          } finally {
            rectifySaving = false;
            rectifyBtn.disabled = false;
          }
        },
      },
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'dsar-display-name', className: 'field-label' }, t('privacy.displayNameLabel')),
          nameInput,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'dsar-preferred-locale', className: 'field-label' }, t('privacy.preferredLocaleLabel')),
          localeSelect,
        ),
      ),
      el('div', { className: 'btn-row' }, rectifyBtn),
    ),
  );

  // 3. Right of Access & Data Portability (GDPR Art. 15 & 20)
  let exporting = false;
  const exportBtn = el(
    'button',
    {
      id: 'dsar-export-btn',
      type: 'button',
      className: 'btn btn-primary',
      onClick: async () => {
        if (exporting) return;
        exporting = true;
        exportBtn.disabled = true;
        exportBtn.textContent = t('privacy.exportingBtn');
        try {
          const res = await api.exportPersonalData();
          showToast(t('privacy.exportSuccessToast', { filename: res.filename }), 'success');
        } catch (err) {
          showToast(err?.message || t('privacy.exportFailed'), 'danger');
        } finally {
          exporting = false;
          exportBtn.disabled = false;
          clear(exportBtn);
          exportBtn.append(icon('download', { size: 16 }), t('privacy.exportBtn'));
        }
      },
    },
    icon('download', { size: 16 }),
    t('privacy.exportBtn'),
  );

  const exportCard = el(
    'section',
    { className: 'card section-card', 'aria-labelledby': 'privacy-export-heading' },
    el(
      'div',
      { className: 'section-header' },
      el(
        'div',
        null,
        el('h2', { id: 'privacy-export-heading', className: 'section-title' }, t('privacy.exportTitle')),
        el('p', { className: 'section-sub' }, t('privacy.exportSub')),
      ),
      el('span', { className: 'badge badge-pq' }, icon('shieldCheck', { size: 14 }), 'ML-DSA-65'),
    ),
    el('div', { className: 'btn-row' }, exportBtn),
  );

  // 4. Cookie Consent & Withdrawal (GDPR Art. 7(3))
  const effPrefs = consent.preferences || { necessary: true, preferences: false, diagnostics: false };
  const consentStatusText = consent.withdrawn && consent.withdrawn_at
    ? t('privacy.consentStatusWithdrawn', { date: formatDateTime(consent.withdrawn_at) })
    : consent.has_record && consent.recorded_at
      ? t('privacy.consentStatusRecorded', {
          date: formatDateTime(consent.recorded_at),
          version: consent.policy_version ?? 1,
        })
      : t('privacy.consentStatusNone');

  const consentCard = el(
    'section',
    { className: 'card section-card', 'aria-labelledby': 'privacy-consent-heading' },
    el(
      'div',
      { className: 'section-header' },
      el(
        'div',
        null,
        el('h2', { id: 'privacy-consent-heading', className: 'section-title' }, t('privacy.consentTitle')),
        el('p', { className: 'section-sub' }, t('privacy.consentSub')),
      ),
      gpc ? el('span', { className: 'badge badge-success' }, icon('shieldCheck', { size: 14 }), t('consent.gpcHonoredBadge')) : null,
    ),
    el('p', { className: 'caption-strong mb-3' }, consentStatusText),
    el(
      'div',
      { className: 'badge-row mb-4' },
      el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 13 }), t('privacy.consentNecessaryState')),
      el(
        'span',
        { className: `badge ${effPrefs.preferences && !gpc ? 'badge-pq' : 'badge-neutral'}` },
        effPrefs.preferences && !gpc ? t('privacy.consentPrefsOn') : t('privacy.consentPrefsOff'),
      ),
      el(
        'span',
        { className: `badge ${effPrefs.diagnostics && !gpc ? 'badge-pq' : 'badge-neutral'}` },
        effPrefs.diagnostics && !gpc ? t('privacy.consentDiagOn') : t('privacy.consentDiagOff'),
      ),
    ),
    el(
      'div',
      { className: 'btn-row' },
      el(
        'button',
        {
          id: 'dsar-customize-cookies-btn',
          type: 'button',
          className: 'btn btn-secondary',
          onClick: () => openCookiePreferencesModal(),
        },
        icon('sliders', { size: 16 }),
        t('consent.customize'),
      ),
      el(
        'button',
        {
          id: 'dsar-withdraw-cookies-btn',
          type: 'button',
          className: 'btn btn-danger-outline',
          onClick: async () => {
            try {
              await performWithdrawConsent();
            } catch (err) {
              showToast(err?.message || t('consent.saveFailed'), 'danger');
            }
          },
        },
        icon('ban', { size: 16 }),
        t('consent.withdrawAll'),
      ),
    ),
  );

  // 5. Right to Erasure / "Right to be Forgotten" (GDPR Art. 17)
  function openErasureModal() {
    const userEmail = user?.email || '';
    let erasing = false;

    const errBanner = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: true });
    const confirmInput = el('input', {
      id: 'dsar-erasure-confirm-email',
      type: 'email',
      className: 'input mono bidi-ltr',
      required: true,
      autocomplete: 'off',
      placeholder: t('privacy.erasureEmailPlaceholder', { email: userEmail }),
    });
    const reasonInput = el('textarea', {
      id: 'dsar-erasure-reason',
      className: 'input textarea',
      rows: '2',
      maxlength: '500',
      placeholder: t('privacy.erasureReasonPlaceholder'),
    });

    const confirmBtn = el(
      'button',
      {
        id: 'dsar-erasure-confirm-btn',
        type: 'submit',
        form: 'dsar-erasure-form',
        className: 'btn btn-danger',
      },
      icon('trash', { size: 16 }),
      t('privacy.erasureConfirmBtn'),
    );

    const form = el(
      'form',
      {
        id: 'dsar-erasure-form',
        className: 'stack-4',
        onSubmit: async (e) => {
          e.preventDefault();
          if (erasing) return;
          errBanner.hidden = true;
          const typed = confirmInput.value.trim().toLowerCase();
          if (typed !== userEmail.trim().toLowerCase()) {
            errBanner.textContent = t('privacy.erasureEmailMismatch', { email: userEmail });
            errBanner.hidden = false;
            confirmInput.focus();
            return;
          }

          erasing = true;
          confirmBtn.disabled = true;
          try {
            const receipt = await api.eraseAccount({
              confirm_email: confirmInput.value.trim(),
              reason: reasonInput.value.trim() || null,
            });
            closeModal();
            showToast(
              t('privacy.erasureSuccessToast', {
                assets: formatNumber(receipt?.erased_assets ?? 0),
                shares: formatNumber(receipt?.erased_shares ?? 0),
              }),
              'info',
              5000,
            );
            if (typeof onAccountErased === 'function') {
              onAccountErased(receipt);
            }
          } catch (err) {
            erasing = false;
            confirmBtn.disabled = false;
            errBanner.textContent = err?.message || t('privacy.erasureFailed');
            errBanner.hidden = false;
          }
        },
      },
      errBanner,
      el(
        'div',
        { className: 'inline-alert inline-alert-danger' },
        icon('alertTriangle', { size: 18 }),
        el('span', null, t('privacy.erasureWarning')),
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'dsar-erasure-confirm-email', className: 'field-label' }, t('privacy.erasureEmailLabel', { email: userEmail })),
        confirmInput,
      ),
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'dsar-erasure-reason', className: 'field-label' }, t('privacy.erasureReasonLabel')),
        reasonInput,
      ),
    );

    const footer = el(
      'div',
      { className: 'modal-actions' },
      el('button', { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() }, t('common.cancel')),
      confirmBtn,
    );

    openModal({
      title: t('privacy.erasureModalTitle'),
      subtitle: t('privacy.erasureModalSubtitle'),
      body: form,
      footer,
      size: 'md',
    });
  }

  const erasureCard = el(
    'section',
    { className: 'card section-card danger-zone-card', 'aria-labelledby': 'privacy-erasure-heading' },
    el(
      'div',
      { className: 'section-header' },
      el(
        'div',
        null,
        el('h2', { id: 'privacy-erasure-heading', className: 'section-title text-danger' }, t('privacy.erasureTitle')),
        el('p', { className: 'section-sub' }, t('privacy.erasureSub')),
      ),
    ),
    el(
      'div',
      { className: 'btn-row' },
      el(
        'button',
        {
          id: 'dsar-open-erasure-btn',
          type: 'button',
          className: 'btn btn-danger',
          onClick: () => openErasureModal(),
        },
        icon('trash', { size: 16 }),
        t('privacy.erasureBtn'),
      ),
    ),
  );

  return el('div', { className: 'stack-6' }, summaryCard, rectifyCard, exportCard, consentCard, erasureCard);
}
