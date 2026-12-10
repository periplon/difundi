/**
 * Difundi SPA Entrypoint & Router.
 * Routes cleanly between:
 *   - /s/{share_token} -> Recipient Share Portal (portal.js)
 *   - Authenticated /  -> Vault Dashboard (dashboard.js)
 *   - Anonymous /      -> Security-First Sign-In Landing View
 */

import * as api from './api.js';
import { renderDashboard } from './dashboard.js';
import { renderSharePortal } from './portal.js';
import {
  el,
  clear,
  icon,
  brandEmblem,
  googleMarkIcon,
  formatBytes,
  clearAllCountdowns,
} from './utils.js';

function parseShareTokenFromPath(pathname) {
  const match = /^\/s\/([^/?#]+)\/?$/.exec(pathname || '');
  if (!match || !match[1]) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

function renderLanding(root, { publicConfig, health, authError = null }) {
  clearAllCountdowns();
  clear(root);

  const pqKem = health?.pq_kem || 'ML-KEM-1024+X25519';
  const pqSig = health?.pq_sig || 'ML-DSA-65';
  const blobBackend = health?.blob_backend || 'local_fs';
  const maxSingle = publicConfig?.max_single_asset_bytes ?? 52_428_800;
  const maxGroup = publicConfig?.max_group_bytes ?? 209_715_200;

  const features = [
    {
      icon: 'shieldCheck',
      title: 'Hybrid Post-Quantum Encryption',
      body: 'Every uploaded asset and metadata record is sealed with ML-KEM-1024 (FIPS 203) + X25519 + AES-256-GCM and entity-bound AAD.',
    },
    {
      icon: 'clock',
      title: 'Deterministic Multi-Mode Expiration',
      body: 'Combine absolute expiry times, Burn-After-Read limits, per-recipient caps, inactivity timeouts, and scheduled start windows.',
    },
    {
      icon: 'lock',
      title: 'Recipient Access Control & Argon2id',
      body: 'Restrict shares to public capability links, any Google user, specific emails, or approved domains — stackable with passphrases.',
    },
    {
      icon: 'scroll',
      title: 'ML-DSA-65 Tamper-Evident Audit Log',
      body: 'Every upload, access check, download, and revocation is SHA-256 hash-chained, signed with FIPS 204 ML-DSA-65, and exportable as verifiable proofs.',
    },
    {
      icon: 'server',
      title: 'Zero-Database Plain-File Persistence',
      body: 'Zero SQL or embedded DB dependencies. Atomic fsync-renamed encrypted files with POSIX locks and optional S3-compatible blob storage.',
    },
    {
      icon: 'archive',
      title: 'Asset Bundles & Verified Downloads',
      body: 'Package related files into groups up to ' + formatBytes(maxGroup) + ' with on-the-fly ZIP export and SHA-256 integrity checks.',
    },
  ];

  const header = el(
    'header',
    { className: 'topbar landing-topbar' },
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
          el('span', { className: 'brand-name' }, 'Difundi'),
          el('span', { className: 'brand-tag' }, 'Post-Quantum Asset Vault'),
        ),
      ),
      el(
        'div',
        { className: 'topbar-actions' },
        el(
          'span',
          { className: 'badge badge-pq' },
          icon('shieldCheck', { size: 14 }),
          el('span', null, `${pqKem} · ${pqSig}`),
        ),
      ),
    ),
  );

  const hero = el(
    'section',
    { className: 'landing-hero', 'aria-labelledby': 'landing-h1' },
    el(
      'div',
      { className: 'landing-hero-copy' },
      el(
        'div',
        { className: 'badge badge-pq mb-3' },
        icon('shield', { size: 14 }),
        'NIST FIPS 203 & FIPS 204 · Zero-Database Architecture',
      ),
      el(
        'h1',
        { id: 'landing-h1', className: 'landing-h1' },
        'Share sensitive assets with vault-grade control and post-quantum assurance.',
      ),
      el(
        'p',
        { className: 'landing-lead' },
        'Difundi encrypts every file and metadata record at rest with hybrid post-quantum cryptography, enforces strict recipient and expiration policies atomically, and signs every audit event with ML-DSA-65.',
      ),
      el(
        'div',
        { className: 'landing-specs mono' },
        el('span', { className: 'spec-pill' }, `At-Rest: ${pqKem}`),
        el('span', { className: 'spec-pill' }, `Audit Sig: ${pqSig}`),
        el('span', { className: 'spec-pill' }, `Max Asset: ${formatBytes(maxSingle)}`),
        el('span', { className: 'spec-pill' }, `Backend: ${blobBackend}`),
      ),
    ),
    el(
      'aside',
      { className: 'card sign-in-card', 'aria-labelledby': 'signin-heading' },
      el('div', { className: 'sign-in-emblem' }, brandEmblem(42)),
      el('h2', { id: 'signin-heading', className: 'sign-in-title' }, 'Sign in to Difundi'),
      el(
        'p',
        { className: 'sign-in-sub' },
        'Authenticate with your Google account using OAuth2 + PKCE (S256) to manage encrypted assets, shares, and audit proofs.',
      ),
      authError
        ? el(
            'div',
            { className: 'inline-alert inline-alert-danger', role: 'alert' },
            icon('alert', { size: 17 }),
            el('span', null, authError),
          )
        : null,
      el(
        'a',
        { href: '/auth/google?return_to=/', className: 'btn btn-google btn-lg btn-block' },
        googleMarkIcon(20),
        el('span', null, 'Continue with Google'),
      ),
      el(
        'ul',
        { className: 'guarantee-list' },
        el('li', null, icon('checkCircle', { size: 15 }), 'HttpOnly, SameSite=Lax encrypted session cookies'),
        el('li', null, icon('checkCircle', { size: 15 }), 'Zero plaintext files on local disk or S3 buckets'),
        el('li', null, icon('checkCircle', { size: 15 }), 'Instant revocation & real-time download receipts'),
      ),
    ),
  );

  const featureGrid = el(
    'section',
    { className: 'landing-features', 'aria-labelledby': 'arch-heading' },
    el('h2', { id: 'arch-heading', className: 'sr-only' }, 'Security Architecture Highlights'),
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

  const footer = el(
    'footer',
    { className: 'workspace-footer' },
    el(
      'div',
      { className: 'workspace-footer-inner' },
      el('span', null, `Difundi v${health?.version || '0.1.0'} · Security-First Hexagonal Rust Application`),
      el('span', { className: 'mono' }, 'Strict CSP · Zero External CDNs · Offline QR'),
    ),
  );

  root.appendChild(header);
  root.appendChild(
    el('main', { id: 'main-content', tabindex: '-1', className: 'landing-main' }, hero, featureGrid),
  );
  root.appendChild(footer);
}

async function bootstrap() {
  const root = document.getElementById('app');
  if (!root) return;

  const shareToken = parseShareTokenFromPath(window.location.pathname);
  if (shareToken) {
    await renderSharePortal(root, shareToken);
    return;
  }

  const [meRes, cfgRes, healthRes] = await Promise.allSettled([
    api.getMe(),
    api.getPublicConfig(),
    api.getHealth(),
  ]);

  const me = meRes.status === 'fulfilled' && meRes.value ? meRes.value : { authenticated: false, user: null };
  const publicConfig = cfgRes.status === 'fulfilled' ? cfgRes.value : null;
  const health = healthRes.status === 'fulfilled' ? healthRes.value : null;

  const params = new URLSearchParams(window.location.search);
  const authError = params.get('error') || params.get('auth_error') || null;

  if (me.authenticated && me.user) {
    await renderDashboard(root, {
      user: me.user,
      publicConfig,
      health,
      onSignedOut: () => {
        renderLanding(root, { publicConfig, health });
      },
    });
  } else {
    renderLanding(root, { publicConfig, health, authError });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  bootstrap();
});
