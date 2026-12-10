/**
 * Distribuk Multi-Locale i18n Engine (EN, ES, FR, DE, JA, AR RTL).
 * - Zero external dependencies, zero innerHTML, strict CSP compliant.
 * - Tracks missing keys in window.__distribukMissingI18nKeys (asserted empty in E2E).
 * - Updates <html lang dir>, localStorage ('distribuk_locale'), cookie ('distribuk_locale'),
 *   document.title, skip links, and announces changes via #sr-announcer.
 */

import { en } from './en.js';
import { es } from './es.js';
import { fr } from './fr.js';
import { de } from './de.js';
import { ja } from './ja.js';
import { ar } from './ar.js';

export const SUPPORTED_LOCALES = [
  { code: 'en', bcp47: 'en-US', nativeName: 'English', dir: 'ltr' },
  { code: 'es', bcp47: 'es-ES', nativeName: 'Español', dir: 'ltr' },
  { code: 'fr', bcp47: 'fr-FR', nativeName: 'Français', dir: 'ltr' },
  { code: 'de', bcp47: 'de-DE', nativeName: 'Deutsch', dir: 'ltr' },
  { code: 'ja', bcp47: 'ja-JP', nativeName: '日本語', dir: 'ltr' },
  { code: 'ar', bcp47: 'ar', nativeName: 'العربية', dir: 'rtl' },
];

const CATALOGS = { en, es, fr, de, ja, ar };
const LOCALE_MAP = new Map(SUPPORTED_LOCALES.map((loc) => [loc.code, loc]));
const STORAGE_KEY = 'distribuk_locale';

let currentLocale = 'en';
const listeners = new Set();

if (typeof window !== 'undefined' && !Array.isArray(window.__distribukMissingI18nKeys)) {
  window.__distribukMissingI18nKeys = [];
}

/**
 * Parses a raw BCP-47 / locale string ("fr-CA", "ar_SA", "DE") into a supported code, or null.
 */
export function parseLocale(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const primary = raw.trim().toLowerCase().split(/[-_]/)[0];
  return LOCALE_MAP.has(primary) ? primary : null;
}

function readCookie(name) {
  if (typeof document === 'undefined' || !document.cookie) return null;
  const target = `${name}=`;
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(target)) {
      try {
        return decodeURIComponent(trimmed.slice(target.length));
      } catch {
        return trimmed.slice(target.length);
      }
    }
  }
  return null;
}

function writeLocaleCookie(code) {
  if (typeof document === 'undefined') return;
  const secureFlag = typeof window !== 'undefined' && window.location?.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${STORAGE_KEY}=${encodeURIComponent(code)}; Path=/; Max-Age=31536000; SameSite=Lax${secureFlag}`;
}

function readLocalStorageLocale() {
  try {
    return parseLocale(window.localStorage.getItem(STORAGE_KEY));
  } catch {
    return null;
  }
}

function writeLocalStorageLocale(code) {
  try {
    window.localStorage.setItem(STORAGE_KEY, code);
  } catch {
    // Ignore storage quota / privacy mode errors
  }
}

export function getLocale() {
  return currentLocale;
}

export function getLocaleMeta(code = currentLocale) {
  return LOCALE_MAP.get(code) || LOCALE_MAP.get('en');
}

export function getBcp47(code = currentLocale) {
  return getLocaleMeta(code).bcp47;
}

export function getDir(code = currentLocale) {
  return getLocaleMeta(code).dir;
}

export function isRtl(code = currentLocale) {
  return getDir(code) === 'rtl';
}

/**
 * Translates a key with optional {placeholder} variable interpolation.
 */
export function t(key, vars = null) {
  const catalog = CATALOGS[currentLocale] || en;
  let template = Object.prototype.hasOwnProperty.call(catalog, key) ? catalog[key] : undefined;

  if (template === undefined) {
    if (typeof window !== 'undefined' && Array.isArray(window.__distribukMissingI18nKeys)) {
      const tag = `${currentLocale}:${key}`;
      if (!window.__distribukMissingI18nKeys.includes(tag)) {
        window.__distribukMissingI18nKeys.push(tag);
      }
    }
    if (typeof console !== 'undefined' && typeof console.warn === 'function') {
      console.warn(`[distribuk:i18n] Missing translation key "${key}" for locale "${currentLocale}"`);
    }
    template = Object.prototype.hasOwnProperty.call(en, key) ? en[key] : key;
  }

  if (!vars || typeof vars !== 'object') return template;

  return String(template).replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    if (Object.prototype.hasOwnProperty.call(vars, name) && vars[name] !== undefined && vars[name] !== null) {
      return String(vars[name]);
    }
    return match;
  });
}

function announceSr(text) {
  if (typeof document === 'undefined') return;
  const node = document.getElementById('sr-announcer');
  if (!node) return;
  node.textContent = '';
  window.requestAnimationFrame(() => {
    node.textContent = text;
  });
}

/**
 * Applies the active locale to <html lang dir>, document.title, and static skip links.
 */
export function applyDocumentLocale(code = currentLocale) {
  if (typeof document === 'undefined') return;
  const meta = getLocaleMeta(code);
  document.documentElement.lang = meta.code;
  document.documentElement.dir = meta.dir;
  const titleKey = document.documentElement.dataset.pageTitleKey || 'meta.title';
  document.title = t(titleKey);

  const skipMain = document.querySelector('[data-i18n-skip="main"]');
  if (skipMain) skipMain.textContent = t('skip.main');
  const skipFooter = document.querySelector('[data-i18n-skip="footer"]');
  if (skipFooter) skipFooter.textContent = t('skip.footer');
  const bootLabel = document.querySelector('.boot-label');
  if (bootLabel) bootLabel.textContent = t('boot.loading');
}

/**
 * Initializes locale before initial paint (query ?lang= > localStorage > cookie > server > default).
 */
export function initLocale({ serverLocale = null, userPreferredLocale = null } = {}) {
  let queryLang = null;
  if (typeof window !== 'undefined' && window.location?.search) {
    const params = new URLSearchParams(window.location.search);
    queryLang = parseLocale(params.get('lang'));
  }

  const stored = readLocalStorageLocale();
  const cookie = parseLocale(readCookie(STORAGE_KEY));
  const userPref = parseLocale(userPreferredLocale);
  const srv = parseLocale(serverLocale);

  // Follow deterministic priority: ?lang= > user preferred > explicit local/cookie > server > en
  const resolved = queryLang || userPref || stored || cookie || srv || 'en';
  currentLocale = resolved;
  applyDocumentLocale(resolved);
  if (queryLang || userPref) {
    writeLocalStorageLocale(resolved);
    writeLocaleCookie(resolved);
  }
  return resolved;
}

/**
 * Switches locale, persists to localStorage + distribuk_locale cookie, updates <html lang dir>,
 * announces via aria-live="polite", and notifies all subscribed views to re-render.
 */
export function setLocale(code, { persist = true, announceChange = true } = {}) {
  const parsed = parseLocale(code);
  if (!parsed) return currentLocale;

  const changed = parsed !== currentLocale;
  currentLocale = parsed;
  applyDocumentLocale(parsed);

  if (persist) {
    writeLocalStorageLocale(parsed);
    writeLocaleCookie(parsed);
  }

  if (changed) {
    for (const listener of Array.from(listeners)) {
      try {
        listener(parsed, getLocaleMeta(parsed));
      } catch {
        // Isolate subscriber render errors
      }
    }
  }

  if (announceChange) {
    const meta = getLocaleMeta(parsed);
    announceSr(t('common.languageChanged', { language: meta.nativeName }));
  }

  return parsed;
}

/**
 * Subscribes a callback invoked whenever the active locale changes.
 * Returns an unsubscribe function.
 */
export function onLocaleChange(callback) {
  listeners.add(callback);
  return () => listeners.delete(callback);
}

/**
 * Builds an accessible Language Switcher (<select aria-label="Language">) with native locale names.
 */
export function renderLanguageSwitcher({ id = 'lang-switcher', className = '' } = {}) {
  const wrap = document.createElement('div');
  wrap.className = `lang-switcher-wrap${className ? ` ${className}` : ''}`;

  const select = document.createElement('select');
  select.id = id;
  select.className = 'input select lang-select';
  select.setAttribute('aria-label', t('common.language'));

  for (const loc of SUPPORTED_LOCALES) {
    const opt = document.createElement('option');
    opt.value = loc.code;
    opt.textContent = loc.nativeName;
    opt.lang = loc.code;
    if (loc.code === currentLocale) opt.selected = true;
    select.appendChild(opt);
  }

  select.addEventListener('change', () => {
    setLocale(select.value, { persist: true, announceChange: true });
  });

  wrap.appendChild(select);
  return wrap;
}
