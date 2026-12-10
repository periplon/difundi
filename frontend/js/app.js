/**
 * Distribuk SPA Entrypoint & Router.
 * Routes cleanly between:
 *   - /s/{share_token} -> Recipient Share Portal (portal.js)
 *   - Authenticated /  -> Vault Dashboard (dashboard.js)
 *   - Anonymous /      -> Security-First Sign-In Landing View
 *
 * Initializes WCAG 2.2 AA/AAA Accessibility Preferences, 6-Locale i18n Engine,
 * and Zero-Dark-Pattern Multi-Country Cookie Consent / GPC Enforcement.
 */

import * as api from './api.js';
import {
  t,
  initLocale,
  onLocaleChange,
  renderLanguageSwitcher,
} from './i18n/index.js';
import { initA11y, renderA11yTrigger } from './a11y.js';
import {
  initCompliance,
  onComplianceChange,
  renderComplianceFooter,
} from './compliance.js';
import { renderDashboard } from './dashboard.js';
import { renderSharePortal } from './portal.js';
import { createDeployFlyButton } from './deploy.js';
import {
  el,
  clear,
  icon,
  brandEmblem,
  googleMarkIcon,
  formatBytes,
  clearAllCountdowns,
} from './utils.js';

let activeLandingUnsubscribers = [];

function clearLandingSubscriptions() {
  for (const unsub of activeLandingUnsubscribers) {
    try {
      unsub();
    } catch {
      // ignore
    }
  }
  activeLandingUnsubscribers = [];
}

function parseShareTokenFromPath(pathname) {
  const match = /^\/s\/([^/?#]+)\/?$/.exec(pathname || '');
  if (!match || !match[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

const ALLOWED_AUTH_ERROR_KEYS = {
  access_denied: 'auth.error.access_denied',
  state_expired: 'auth.error.state_expired',
  oauth_failed: 'auth.error.oauth_failed',
};

function resolveAuthErrorKey(rawCode) {
  if (!rawCode) return null;
  const code = String(rawCode).trim();
  return Object.prototype.hasOwnProperty.call(ALLOWED_AUTH_ERROR_KEYS, code)
    ? ALLOWED_AUTH_ERROR_KEYS[code]
    : 'auth.error.oauth_failed';
}

function renderLanding(root, { publicConfig, health, authErrorKey = null, erasedNotice = false }) {
  clearLandingSubscriptions();

  const paint = () => {
    clearAllCountdowns();
    clear(root);

    const pqKem = health?.pq_kem || 'ML-KEM-1024+X25519';
    const pqSig = health?.pq_sig || 'ML-DSA-65';
    const blobBackend = health?.blob_backend || 'local_fs';
    const maxSingle = publicConfig?.max_single_asset_bytes ?? 52_428_800;
    const maxGroup = publicConfig?.max_group_bytes ?? 209_715_200;

    const features = [
      { icon: 'shieldCheck', title: t('landing.feat1Title'), body: t('landing.feat1Body') },
      { icon: 'clock', title: t('landing.feat2Title'), body: t('landing.feat2Body') },
      { icon: 'lock', title: t('landing.feat3Title'), body: t('landing.feat3Body') },
      { icon: 'scroll', title: t('landing.feat4Title'), body: t('landing.feat4Body') },
      { icon: 'server', title: t('landing.feat5Title'), body: t('landing.feat5Body') },
      { icon: 'archive', title: t('landing.feat6Title'), body: t('landing.feat6Body', { maxGroup: formatBytes(maxGroup) }) },
    ];

    const header = el(
      'header',
      { className: 'topbar landing-topbar', role: 'banner' },
      el(
        'div',
        { className: 'topbar-inner' },
        el(
          'div',
          { className: 'brand-link' },
          brandEmblem(30),
          el(
            'span',
            { className: 'brand-text' },
            el('span', { className: 'brand-name' }, t('common.brandName')),
            el('span', { className: 'brand-tag' }, t('landing.brandTag')),
          ),
        ),
        el(
          'div',
          { className: 'topbar-actions' },
          el(
            'span',
            { className: 'badge badge-pq topbar-pq-pill bidi-ltr' },
            icon('shieldCheck', { size: 14 }),
            el('span', null, `${pqKem} · ${pqSig}`),
          ),
          renderLanguageSwitcher({ id: 'landing-lang-select' }),
          renderA11yTrigger({ id: 'landing-a11y-btn', compact: true }),
        ),
      ),
    );

    const hero = el(
      'section',
      { className: 'landing-hero', 'aria-labelledby': 'landing-h1' },
      el(
        'div',
        { className: 'landing-hero-copy' },
        erasedNotice
          ? el(
              'div',
              { className: 'inline-alert inline-alert-success mb-4', role: 'status' },
              icon('checkCircle', { size: 18 }),
              el('span', null, t('landing.erasureNotice')),
            )
          : null,
        el(
          'div',
          { className: 'badge badge-pq mb-3' },
          icon('shield', { size: 14 }),
          t('landing.eyebrow'),
        ),
        el('h1', { id: 'landing-h1', className: 'landing-h1' }, t('landing.h1')),
        el('p', { className: 'landing-lead' }, t('landing.lead')),
        el(
          'div',
          { className: 'landing-specs mono' },
          el('span', { className: 'spec-pill bidi-ltr' }, t('landing.specAtRest', { value: pqKem })),
          el('span', { className: 'spec-pill bidi-ltr' }, t('landing.specAuditSig', { value: pqSig })),
          el('span', { className: 'spec-pill' }, t('landing.specMaxAsset', { value: formatBytes(maxSingle) })),
          el('span', { className: 'spec-pill bidi-ltr' }, t('landing.specBackend', { value: blobBackend })),
        ),
      ),
      el(
        'aside',
        { className: 'card sign-in-card', 'aria-labelledby': 'signin-heading' },
        el('div', { className: 'sign-in-emblem' }, brandEmblem(42)),
        el('h2', { id: 'signin-heading', className: 'sign-in-title' }, t('landing.signInTitle')),
        el('p', { className: 'sign-in-sub' }, t('landing.signInSub')),
        authErrorKey
          ? el(
              'div',
              { className: 'inline-alert inline-alert-danger', role: 'alert' },
              icon('alert', { size: 17 }),
              el('span', null, t(authErrorKey)),
            )
          : null,
        el(
          'div',
          { className: 'landing-cta-group' },
          el(
            'a',
            { href: '/auth/google?return_to=/', className: 'btn btn-google btn-lg btn-block' },
            googleMarkIcon(20),
            el('span', null, t('landing.continueGoogle')),
          ),
          createDeployFlyButton({
            id: 'btn-deploy-fly-landing',
            variant: 'secondary',
            size: 'lg',
            fullWidth: true,
          }),
        ),
        el(
          'p',
          { className: 'sign-in-legal-note' },
          t('landing.legalConsentPrefix'),
          el('a', { href: '/terms', className: 'inline-legal-link' }, t('footer.terms')),
          t('landing.legalConsentAnd'),
          el('a', { href: '/privacy', className: 'inline-legal-link' }, t('footer.privacy')),
          t('landing.legalConsentSuffix'),
        ),
        el(
          'ul',
          { className: 'guarantee-list' },
          el('li', null, icon('checkCircle', { size: 15 }), t('landing.guarantee1')),
          el('li', null, icon('checkCircle', { size: 15 }), t('landing.guarantee2')),
          el('li', null, icon('checkCircle', { size: 15 }), t('landing.guarantee3')),
        ),
      ),
    );

    const featureGrid = el(
      'section',
      { className: 'landing-features', 'aria-labelledby': 'arch-heading' },
      el('h2', { id: 'arch-heading', className: 'sr-only' }, t('landing.archHeading')),
      el(
        'div',
        { className: 'feature-grid' },
        features.map((f) =>
          el(
            'article',
            { className: 'card feature-card' },
            el('div', { className: 'feature-icon' }, icon(f.icon, { size: 20 })),
            el('h3', { className: 'feature-title' }, f.title),
            el('p', { className: 'feature-body' }, f.body),
          ),
        ),
      ),
    );

    const footer = renderComplianceFooter({ health, variant: 'workspace' });

    root.appendChild(header);
    root.appendChild(
      el('main', { id: 'main-content', tabindex: '-1', className: 'landing-main' }, hero, featureGrid),
    );
    root.appendChild(footer);
  };

  paint();
  activeLandingUnsubscribers.push(onLocaleChange(paint));
  activeLandingUnsubscribers.push(onComplianceChange(paint));
}

async function bootstrap() {
  initA11y();
  initLocale();

  const root = document.getElementById('app');
  if (!root) return;

  const shareToken = parseShareTokenFromPath(window.location.pathname);
  if (shareToken) {
    const [complianceSnap] = await Promise.all([
      initCompliance().catch(() => null),
    ]);
    if (complianceSnap?.config?.resolved_locale) {
      initLocale({ serverLocale: complianceSnap.config.resolved_locale });
    }
    await renderSharePortal(root, shareToken);
    return;
  }

  const [meRes, cfgRes, healthRes, complianceRes] = await Promise.allSettled([
    api.getMe(),
    api.getPublicConfig(),
    api.getHealth(),
    initCompliance(),
  ]);

  const me = meRes.status === 'fulfilled' && meRes.value ? meRes.value : { authenticated: false, user: null };
  const publicConfig = cfgRes.status === 'fulfilled' ? cfgRes.value : null;
  const health = healthRes.status === 'fulfilled' ? healthRes.value : null;
  const complianceSnap = complianceRes.status === 'fulfilled' ? complianceRes.value : null;

  initLocale({
    serverLocale: complianceSnap?.config?.resolved_locale || null,
    userPreferredLocale: me?.user?.preferred_locale || null,
  });

  const params = new URLSearchParams(window.location.search);
  const rawAuthError = params.get('auth_error') || params.get('error') || null;
  const authErrorKey = resolveAuthErrorKey(rawAuthError);
  if (rawAuthError && window.history?.replaceState) {
    params.delete('auth_error');
    params.delete('error');
    const qs = params.toString();
    const cleanUrl = `${window.location.pathname}${qs ? `?${qs}` : ''}${window.location.hash || ''}`;
    window.history.replaceState(null, '', cleanUrl);
  }

  if (me.authenticated && me.user) {
    await renderDashboard(root, {
      user: me.user,
      publicConfig,
      health,
      onSignedOut: ({ erased = false } = {}) => {
        renderLanding(root, { publicConfig, health, erasedNotice: erased });
      },
    });
  } else {
    renderLanding(root, { publicConfig, health, authErrorKey });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  bootstrap();
});
