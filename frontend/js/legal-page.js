/**
 * Distribuk Public Legal Page Progressive Enhancement (/privacy & /terms).
 *
 * Static English HTML in privacy.html & terms.html is 100% readable without JS
 * (required for Google OAuth2 verification crawlers). When JS executes, this
 * module hydrates live deployment metadata from /api/compliance/config &
 * /api/health, wires the 6-locale switcher (with full RTL & BiDi isolation),
 * WCAG 2.2 AAA accessibility drawer, scroll-spy TOC, Print/PDF button, and
 * interactive Compliance Footer.
 *
 * Strictly zero innerHTML, zero inline handlers, strict CSP compliant.
 */

import * as api from './api.js';
import {
  t,
  getLocale,
  initLocale,
  onLocaleChange,
  renderLanguageSwitcher,
} from './i18n/index.js';
import { initA11y, renderA11yTrigger } from './a11y.js';
import {
  initCompliance,
  onComplianceChange,
  getComplianceSnapshot,
  getJurisdictionLabel,
  getActiveJurisdiction,
  isGpcActive,
  renderComplianceFooter,
} from './compliance.js';
import { el, clear, icon, formatNumber, validateEmail } from './utils.js';

const FALLBACK_CONTACT_EMAIL = 'info@distribuk.com';

let activeObserver = null;
let cachedHealth = null;
let cachedEnglishTocItems = [];
let refreshSeq = 0;

function getDocKind() {
  const kind = document.documentElement.dataset.legalDoc;
  return kind === 'terms' ? 'terms' : 'privacy';
}

function resolveContactEmail(ctrl) {
  const raw = String(ctrl?.dpo_email || '').trim();
  if (
    !raw ||
    raw.endsWith('.local') ||
    /[?&#%,\s]/.test(raw) ||
    !validateEmail(raw)
  ) {
    return FALLBACK_CONTACT_EMAIL;
  }
  return raw;
}

function formatRetentionCeiling(ctrl) {
  const days = Number(ctrl?.retention_max_days || 0);
  if (days > 0) {
    return t('legal.retentionDays', { days: formatNumber(days) });
  }
  return t('legal.retentionUnlimited');
}

function applyStaticChromeTranslations() {
  document.querySelectorAll('[data-legal-i18n]').forEach((node) => {
    const key = node.getAttribute('data-legal-i18n');
    if (key) node.textContent = t(key);
  });
  document.querySelectorAll('[data-legal-aria]').forEach((node) => {
    const key = node.getAttribute('data-legal-aria');
    if (key) node.setAttribute('aria-label', t(key));
  });
}

/**
 * Safely splits localized prose into DOM nodes with strict LTR BiDi isolation
 * for URLs, emails, HTTP endpoints, and technical tokens (zero innerHTML).
 */
function buildBidiSafeParagraphNodes(text) {
  const tokenRe =
    /(https:\/\/[^\s),،。）」]+|(?:GET|POST|PATCH|PUT|DELETE)\s+\/api\/[a-zA-Z0-9/_-]+|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:Sec-GPC:\s*1|PqEnvelopeV1|ML-KEM-1024|ML-DSA-65|AES-256-GCM|X25519|SHA-256|FIPS\s+20[34]|PKCE\s*\(S256\)|\/v1\/userinfo|access_token|email_verified|global_strict|eu_eea|us_ca|GDPR|UK GDPR|CCPA\/CPRA|LGPD|APPI|FADP|PIPEDA|EU DSA Art\. 16|DMCA))/g;

  const nodes = [];
  let lastIndex = 0;
  let match;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const rawTok = match[0];
    if (rawTok.startsWith('https://')) {
      const cleanUrl = rawTok.replace(/[.,;:]+$/, '');
      const trailing = rawTok.slice(cleanUrl.length);
      nodes.push(
        el(
          'a',
          {
            href: cleanUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'inline-legal-link bidi-ltr',
          },
          cleanUrl,
        ),
      );
      if (trailing) nodes.push(trailing);
    } else if (/^(?:GET|POST|PATCH|PUT|DELETE)\s+\/api\//.test(rawTok) || rawTok === '/v1/userinfo' || rawTok === 'access_token' || rawTok === 'email_verified' || rawTok === 'Sec-GPC: 1') {
      nodes.push(el('code', { className: 'bidi-ltr' }, rawTok));
    } else if (rawTok.includes('@') && validateEmail(rawTok) && !/[?&#%,\s]/.test(rawTok)) {
      nodes.push(
        el(
          'a',
          {
            href: `mailto:${rawTok}`,
            className: 'inline-legal-link bidi-ltr',
          },
          rawTok,
        ),
      );
    } else {
      nodes.push(el('bdi', { dir: 'ltr', className: 'bidi-ltr' }, rawTok));
    }
    lastIndex = match.index + rawTok.length;
  }
  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

function hydrateLiveMetadata(docData) {
  const complianceSnap = getComplianceSnapshot();
  const ctrl = docData?.controller || complianceSnap?.config?.controller || {};
  const rt = docData?.runtime_disclosures || {};
  const contactEmail = resolveContactEmail(ctrl);
  const jurisdictionCode = docData?.jurisdiction || getActiveJurisdiction();
  const jurisdictionLabel = getJurisdictionLabel(jurisdictionCode);
  const retentionText = formatRetentionCeiling(ctrl);

  const setText = (field, value) => {
    if (!value) return;
    document.querySelectorAll(`[data-legal-field="${field}"]`).forEach((node) => {
      node.textContent = value;
      if (node.tagName === 'A' && field.includes('email')) {
        node.setAttribute('href', `mailto:${value}`);
      }
    });
  };

  if (docData?.effective_date) setText('effective_date', docData.effective_date);
  if (docData?.version) setText('version', `v${docData.version}`);
  setText('jurisdiction', jurisdictionLabel);
  setText('contact_email', contactEmail);
  setText('dpo_email', contactEmail);
  setText('dpo_email_erasure', contactEmail);

  const ctrlName = String(ctrl.name || '').trim();
  if (ctrlName && ctrlName !== 'Distribuk Self-Hosted Operator') {
    setText('controller_name', ctrlName);
  }
  const ctrlAddr = String(ctrl.address || '').trim();
  if (ctrlAddr && ctrlAddr !== 'Configure in distribuk.toml') {
    setText('controller_address', ctrlAddr);
  }
  const authName = String(ctrl.supervisory_authority || '').trim();
  if (authName && authName !== 'Local Data Protection Authority') {
    setText('supervisory_authority', authName);
  }
  const residency = String(ctrl.data_residency_region || '').trim();
  if (residency && residency !== 'local') {
    setText('data_residency', residency);
  }
  setText('retention_ceiling', retentionText);
  setText('retention_ceiling_inline', retentionText);

  const blobBackend = rt.blob_storage_backend || rt.blob_backend || cachedHealth?.blob_backend;
  if (blobBackend) setText('blob_backend', blobBackend);
  const emailProvider = rt.email_provider || cachedHealth?.email_provider;
  if (emailProvider) setText('email_provider', emailProvider);

  const gpcSlot = document.getElementById('legal-gpc-slot');
  if (gpcSlot) {
    clear(gpcSlot);
    if (isGpcActive()) {
      gpcSlot.appendChild(
        el(
          'div',
          { id: 'legal-page-gpc-banner', className: 'gpc-live-banner', role: 'status' },
          el('span', { className: 'gpc-live-dot', 'aria-hidden': 'true' }),
          el(
            'div',
            { className: 'gpc-live-copy' },
            el('strong', { className: 'gpc-live-title' }, t('consent.gpcLiveTitle')),
            el('span', { className: 'gpc-live-desc' }, t('consent.gpcLiveDesc')),
          ),
          el('span', { className: 'badge badge-success mono bidi-ltr' }, 'Sec-GPC: 1'),
        ),
      );
      gpcSlot.hidden = false;
    } else {
      gpcSlot.hidden = true;
    }
  }
}

function markActiveTocLink(targetId) {
  document.querySelectorAll('#legal-toc-list .legal-toc-link').forEach((link) => {
    const match = link.getAttribute('href') === `#${targetId}`;
    link.classList.toggle('is-active', match);
    if (match) {
      link.setAttribute('aria-current', 'location');
    } else {
      link.removeAttribute('aria-current');
    }
  });
}

function buildTocList(items) {
  const tocList = document.getElementById('legal-toc-list');
  if (!tocList) return;
  clear(tocList);
  const disclosure = document.querySelector('.legal-toc-disclosure');

  items.forEach((item, idx) => {
    const link = el(
      'a',
      {
        href: `#${item.id}`,
        className: `legal-toc-link${idx === 0 ? ' is-active' : ''}`,
        'aria-current': idx === 0 ? 'location' : null,
        onClick: () => {
          markActiveTocLink(item.id);
          if (disclosure && window.matchMedia('(max-width: 960px)').matches) {
            disclosure.open = false;
          }
        },
      },
      el('bdi', null, item.label),
    );
    tocList.appendChild(el('li', null, link));
  });

  wireScrollSpy();
}

function wireScrollSpy() {
  if (activeObserver) {
    activeObserver.disconnect();
    activeObserver = null;
  }

  const tocLinks = Array.from(document.querySelectorAll('#legal-toc-list .legal-toc-link'));
  if (!tocLinks.length || typeof IntersectionObserver === 'undefined') return;

  const sectionOrder = [];
  for (const link of tocLinks) {
    const href = link.getAttribute('href') || '';
    if (href.startsWith('#')) {
      const sec = document.getElementById(href.slice(1));
      if (sec) sectionOrder.push(sec);
    }
  }
  if (!sectionOrder.length) return;

  const visibleIds = new Set();

  activeObserver = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (!entry.target?.id) continue;
        if (entry.isIntersecting) {
          visibleIds.add(entry.target.id);
        } else {
          visibleIds.delete(entry.target.id);
        }
      }
      if (visibleIds.size > 0) {
        const topmost = sectionOrder.find((sec) => visibleIds.has(sec.id));
        if (topmost) markActiveTocLink(topmost.id);
      }
    },
    { rootMargin: '-96px 0px -60% 0px', threshold: 0 },
  );

  for (const sec of sectionOrder) {
    activeObserver.observe(sec);
  }
}

function restoreEnglishEditorialBody(docKind, staticBody, localizedHost, h1) {
  localizedHost.hidden = true;
  clear(localizedHost);
  staticBody.hidden = false;
  if (h1) h1.textContent = docKind === 'terms' ? 'Terms of Service' : 'Privacy Policy';
  if (cachedEnglishTocItems.length > 0) {
    buildTocList(cachedEnglishTocItems);
  }
}

function renderLocalizedDocumentBody(docKind, docData) {
  const staticBody = document.getElementById('legal-editorial-body');
  const localizedHost = document.getElementById('legal-localized-body');
  const h1 = document.getElementById('legal-h1');
  if (!staticBody || !localizedHost) return;

  const locale = getLocale();
  const sections = Array.isArray(docData?.sections) ? docData.sections : [];
  if (locale === 'en' || !sections.length) {
    restoreEnglishEditorialBody(docKind, staticBody, localizedHost, h1);
    return;
  }

  staticBody.hidden = true;
  clear(localizedHost);

  if (h1 && docData?.title) {
    h1.textContent = docData.title;
  }

  if (docKind === 'privacy') {
    localizedHost.appendChild(
      el(
        'div',
        { className: 'legal-callout legal-callout-primary mb-6' },
        el('p', { className: 'legal-callout-badge' }, t('legalPage.googleLimitedUseBadge')),
        el('h2', { className: 'legal-callout-title' }, t('legalPage.googleLimitedUseTitle')),
        el('p', null, t('legalPage.googleLimitedUseBody')),
        el(
          'div',
          { className: 'legal-callout-links' },
          el(
            'a',
            {
              href: 'https://developers.google.com/terms/api-services-user-data-policy',
              target: '_blank',
              rel: 'noopener noreferrer',
              className: 'inline-legal-link',
            },
            t('legalPage.googlePolicyLink'),
          ),
          el(
            'a',
            {
              href: 'https://myaccount.google.com/permissions',
              target: '_blank',
              rel: 'noopener noreferrer',
              className: 'inline-legal-link',
            },
            t('legalPage.revokeAccessLink'),
          ),
        ),
      ),
    );
  }

  const tocItems = [];
  sections.forEach((sec, idx) => {
    const safeSlug = String(sec.id || idx).replace(/[^a-zA-Z0-9_-]/g, '') || String(idx);
    const secId = `loc-${safeSlug}`;
    tocItems.push({ id: secId, label: sec.heading });
    const paras = Array.isArray(sec.paragraphs) ? sec.paragraphs : [];
    localizedHost.appendChild(
      el(
        'section',
        { id: secId, className: 'legal-section' },
        el('h2', null, el('bdi', null, sec.heading)),
        paras.map((p) => el('p', null, ...buildBidiSafeParagraphNodes(String(p)))),
      ),
    );
  });

  localizedHost.hidden = false;
  buildTocList(tocItems);
}

function mountFooter() {
  const host = document.getElementById('legal-footer-host');
  if (!host) return;
  clear(host);
  host.appendChild(renderComplianceFooter({ health: cachedHealth, variant: 'workspace' }));
}

function mountTopbarControls() {
  const langSlot = document.getElementById('legal-lang-slot');
  if (langSlot) {
    const existingSelect = langSlot.querySelector('#legal-lang-select');
    if (existingSelect) {
      existingSelect.setAttribute('aria-label', t('common.language'));
      existingSelect.value = getLocale();
    } else {
      clear(langSlot);
      langSlot.appendChild(renderLanguageSwitcher({ id: 'legal-lang-select' }));
    }
  }

  const a11ySlot = document.getElementById('legal-a11y-slot');
  if (a11ySlot) {
    clear(a11ySlot);
    a11ySlot.appendChild(renderA11yTrigger({ id: 'legal-a11y-btn', compact: true }));
  }

  const printBtn = document.getElementById('legal-print-btn');
  if (printBtn) {
    clear(printBtn);
    printBtn.appendChild(icon('printer', { size: 15 }));
    printBtn.appendChild(el('span', { 'data-legal-i18n': 'legalPage.printBtn' }, t('legalPage.printBtn')));
    printBtn.hidden = false;
    if (!printBtn.dataset.wired) {
      printBtn.dataset.wired = '1';
      printBtn.addEventListener('click', () => window.print());
    }
  }
}

function collapseMobileTocByDefault() {
  const disclosure = document.querySelector('.legal-toc-disclosure');
  if (disclosure && window.matchMedia('(max-width: 960px)').matches) {
    disclosure.open = false;
  }
}

async function refreshLegalPage(docKind) {
  const seq = ++refreshSeq;
  const focusedId = document.activeElement?.id || '';

  applyStaticChromeTranslations();
  mountTopbarControls();

  const lang = getLocale();
  const jurisdiction = getActiveJurisdiction();
  let docData = null;
  try {
    docData = await api.getLegalDocument(docKind, { lang, jurisdiction });
  } catch {
    docData = null;
  }

  // Discard stale responses if another locale/jurisdiction switch started
  if (seq !== refreshSeq) return;

  hydrateLiveMetadata(docData);
  renderLocalizedDocumentBody(docKind, docData);
  mountFooter();

  if (focusedId && (!document.activeElement || document.activeElement === document.body)) {
    const restored = document.getElementById(focusedId);
    if (restored && typeof restored.focus === 'function' && document.activeElement !== restored) {
      restored.focus({ preventScroll: true });
    }
  }
}

async function bootstrap() {
  initA11y();
  initLocale();

  const docKind = getDocKind();

  cachedEnglishTocItems = Array.from(document.querySelectorAll('#legal-toc-list .legal-toc-link')).map(
    (a) => ({
      id: (a.getAttribute('href') || '').replace(/^#/, ''),
      label: a.textContent || '',
    }),
  );

  collapseMobileTocByDefault();
  wireScrollSpy();

  const [complianceRes, healthRes] = await Promise.allSettled([
    initCompliance(),
    api.getHealth(),
  ]);

  const complianceSnap = complianceRes.status === 'fulfilled' ? complianceRes.value : null;
  cachedHealth = healthRes.status === 'fulfilled' ? healthRes.value : null;

  if (complianceSnap?.config?.resolved_locale) {
    initLocale({ serverLocale: complianceSnap.config.resolved_locale });
  }

  await refreshLegalPage(docKind);

  onLocaleChange(() => {
    refreshLegalPage(docKind);
  });
  onComplianceChange(() => {
    refreshLegalPage(docKind);
  });
}

document.addEventListener('DOMContentLoaded', () => {
  bootstrap();
});
