/**
 * Distribuk WCAG 2.2 AA/AAA Accessibility Preferences Drawer & ARIA Keyboard Navigation.
 * - Persists strictly necessary preferences in localStorage ('distribuk_a11y_prefs').
 * - Applies HTML dataset attributes on <html>:
 *     data-contrast="default" | "high"
 *     data-font-scale="100" | "112" | "125" | "150"
 *     data-dyslexia="false" | "true"
 *     data-motion="system" | "reduced"
 *     data-focus-ring="default" | "enhanced"
 * - Global keyboard shortcut: Alt+A toggles the Accessibility Drawer.
 * - Provides roving-tabindex ARIA tablist keyboard controller with automatic RTL inversion.
 */

import { t, onLocaleChange } from './i18n/index.js';
import {
  el,
  clear,
  icon,
  announce,
  getFocusableElements,
  setBackgroundInert,
} from './utils.js';

const STORAGE_KEY = 'distribuk_a11y_prefs';
const VALID_SCALES = ['100', '112', '125', '150'];

const DEFAULT_PREFS = Object.freeze({
  contrast: 'default',
  fontScale: '100',
  dyslexia: false,
  motion: 'system',
  focusRing: 'default',
});

let currentPrefs = { ...DEFAULT_PREFS };
let drawerState = null; // { dialog, triggerEl }
let initialized = false;

function osPrefersReducedMotion() {
  return typeof window !== 'undefined' &&
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function loadPrefs() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_PREFS };
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return { ...DEFAULT_PREFS };
    return {
      contrast: parsed.contrast === 'high' ? 'high' : 'default',
      fontScale: VALID_SCALES.includes(String(parsed.fontScale)) ? String(parsed.fontScale) : '100',
      dyslexia: Boolean(parsed.dyslexia),
      motion: parsed.motion === 'reduced' || parsed.motion === 'reduce' ? 'reduced' : 'system',
      focusRing: parsed.focusRing === 'enhanced' ? 'enhanced' : 'default',
    };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}

function savePrefs(prefs) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage errors
  }
}

export function getA11yPrefs() {
  return { ...currentPrefs };
}

export function applyA11yPrefs(prefs = currentPrefs) {
  if (typeof document === 'undefined') return;
  const html = document.documentElement;
  html.dataset.contrast = prefs.contrast === 'high' ? 'high' : 'default';
  html.dataset.fontScale = VALID_SCALES.includes(String(prefs.fontScale)) ? String(prefs.fontScale) : '100';
  html.dataset.dyslexia = prefs.dyslexia ? 'true' : 'false';
  html.dataset.motion = prefs.motion === 'reduced' ? 'reduced' : 'system';
  html.dataset.focusRing = prefs.focusRing === 'enhanced' ? 'enhanced' : 'default';
}

export function updateA11yPrefs(patch) {
  currentPrefs = {
    ...currentPrefs,
    ...patch,
  };
  applyA11yPrefs(currentPrefs);
  savePrefs(currentPrefs);
  if (drawerState) {
    renderDrawerContents();
  }
}

export function resetA11yPrefs() {
  currentPrefs = { ...DEFAULT_PREFS };
  applyA11yPrefs(currentPrefs);
  savePrefs(currentPrefs);
  if (drawerState) {
    renderDrawerContents();
  }
  announce(t('a11y.resetDone'));
}

// =========================================================================
// Accessibility Drawer Dialog (Focus Trap + Inert + Escape + Restore Focus)
// =========================================================================

function handleDrawerKeydown(e) {
  if (!drawerState) return;
  if (e.key === 'Escape') {
    e.preventDefault();
    closeA11yDrawer();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = getFocusableElements(drawerState.dialog);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

function buildSwitchControl({ id, title, desc, checked, onToggle, extraHint = null }) {
  const btn = el(
    'button',
    {
      id,
      type: 'button',
      role: 'switch',
      'aria-checked': String(Boolean(checked)),
      className: `a11y-switch ${checked ? 'is-on' : ''}`,
      onClick: () => onToggle(!checked),
    },
    el('span', { className: 'a11y-switch-track', 'aria-hidden': 'true' }, el('span', { className: 'a11y-switch-thumb' })),
    el('span', { className: 'a11y-switch-label' }, checked ? t('a11y.enabled') : t('a11y.disabled')),
  );

  return el(
    'div',
    { className: 'a11y-control-card' },
    el(
      'div',
      { className: 'a11y-control-row' },
      el(
        'div',
        { className: 'a11y-control-copy' },
        el('label', { for: id, className: 'a11y-control-title' }, title),
        el('p', { className: 'a11y-control-desc' }, desc),
        extraHint ? el('p', { className: 'a11y-control-hint' }, extraHint) : null,
      ),
      btn,
    ),
  );
}

function renderDrawerContents() {
  if (!drawerState) return;
  const dialog = drawerState.dialog;
  const activeId = document.activeElement?.id || null;
  clear(dialog);

  const closeBtn = el(
    'button',
    {
      id: 'a11y-drawer-close',
      type: 'button',
      className: 'icon-btn modal-close-btn',
      'aria-label': t('common.closeDialog'),
      onClick: () => closeA11yDrawer(),
    },
    icon('x', { size: 20 }),
  );

  const header = el(
    'div',
    { className: 'drawer-header' },
    el(
      'div',
      { className: 'drawer-header-copy' },
      el(
        'div',
        { className: 'drawer-title-row' },
        icon('accessibility', { size: 20 }),
        el('h2', { id: 'a11y-drawer-title', className: 'modal-title' }, t('a11y.drawerTitle')),
      ),
      el('p', { className: 'modal-subtitle' }, t('a11y.drawerSubtitle')),
    ),
    closeBtn,
  );

  // Contrast segmented control
  const contrastCard = el(
    'div',
    { className: 'a11y-control-card' },
    el('div', { className: 'a11y-control-title' }, t('a11y.contrastTitle')),
    el('p', { className: 'a11y-control-desc' }, t('a11y.contrastDesc')),
    el(
      'div',
      { className: 'segmented-control mt-3', role: 'group', 'aria-label': t('a11y.contrastTitle') },
      el(
        'button',
        {
          id: 'a11y-contrast-default',
          type: 'button',
          className: `seg-btn ${currentPrefs.contrast === 'default' ? 'active' : ''}`,
          'aria-pressed': String(currentPrefs.contrast === 'default'),
          onClick: () => updateA11yPrefs({ contrast: 'default' }),
        },
        t('a11y.contrastDefault'),
      ),
      el(
        'button',
        {
          id: 'a11y-contrast-high',
          type: 'button',
          className: `seg-btn ${currentPrefs.contrast === 'high' ? 'active' : ''}`,
          'aria-pressed': String(currentPrefs.contrast === 'high'),
          onClick: () => updateA11yPrefs({ contrast: 'high' }),
        },
        t('a11y.contrastHigh'),
      ),
    ),
  );

  // Font scale 100 | 112 | 125 | 150
  const scaleCard = el(
    'div',
    { className: 'a11y-control-card' },
    el('div', { className: 'a11y-control-title' }, t('a11y.fontScaleTitle')),
    el('p', { className: 'a11y-control-desc' }, t('a11y.fontScaleDesc')),
    el(
      'div',
      { className: 'a11y-scale-grid mt-3', role: 'group', 'aria-label': t('a11y.fontScaleTitle') },
      VALID_SCALES.map((scale) => {
        const active = currentPrefs.fontScale === scale;
        return el(
          'button',
          {
            id: `a11y-scale-${scale}`,
            type: 'button',
            className: `seg-btn mono tabular ${active ? 'active' : ''}`,
            'aria-pressed': String(active),
            onClick: () => updateA11yPrefs({ fontScale: scale }),
          },
          `${scale}%`,
        );
      }),
    ),
  );

  const dyslexiaCard = buildSwitchControl({
    id: 'a11y-dyslexia-toggle',
    title: t('a11y.dyslexiaTitle'),
    desc: t('a11y.dyslexiaDesc'),
    checked: currentPrefs.dyslexia,
    onToggle: (next) => updateA11yPrefs({ dyslexia: next }),
  });

  const motionCard = buildSwitchControl({
    id: 'a11y-motion-toggle',
    title: t('a11y.motionTitle'),
    desc: t('a11y.motionDesc'),
    checked: currentPrefs.motion === 'reduced',
    extraHint: osPrefersReducedMotion() ? t('a11y.motionOsHint') : null,
    onToggle: (next) => updateA11yPrefs({ motion: next ? 'reduced' : 'system' }),
  });

  const focusCard = buildSwitchControl({
    id: 'a11y-focus-toggle',
    title: t('a11y.focusTitle'),
    desc: t('a11y.focusDesc'),
    checked: currentPrefs.focusRing === 'enhanced',
    onToggle: (next) => updateA11yPrefs({ focusRing: next ? 'enhanced' : 'default' }),
  });

  const body = el(
    'div',
    { className: 'drawer-body stack-4' },
    contrastCard,
    scaleCard,
    dyslexiaCard,
    motionCard,
    focusCard,
    el('p', { className: 'caption-muted' }, t('a11y.shortcutHint')),
  );

  const footer = el(
    'div',
    { className: 'drawer-footer modal-actions spread' },
    el(
      'button',
      {
        id: 'a11y-reset-btn',
        type: 'button',
        className: 'btn btn-secondary',
        onClick: () => resetA11yPrefs(),
      },
      icon('refresh', { size: 15 }),
      t('a11y.resetBtn'),
    ),
    el(
      'button',
      {
        id: 'a11y-done-btn',
        type: 'button',
        className: 'btn btn-primary',
        onClick: () => closeA11yDrawer(),
      },
      t('common.done'),
    ),
  );

  dialog.append(header, body, footer);

  if (activeId) {
    const restoreNode = document.getElementById(activeId);
    if (restoreNode && dialog.contains(restoreNode)) {
      restoreNode.focus();
    }
  }
}

export function openA11yDrawer(explicitTrigger = null) {
  const root = document.getElementById('a11y-drawer-root');
  if (!root) return;

  if (drawerState) {
    closeA11yDrawer();
    return;
  }

  const triggerEl =
    explicitTrigger instanceof HTMLElement
      ? explicitTrigger
      : (document.activeElement instanceof HTMLElement ? document.activeElement : null);

  const dialog = el('div', {
    id: 'a11y-drawer',
    className: 'a11y-drawer-panel',
    role: 'dialog',
    'aria-modal': 'true',
    'aria-labelledby': 'a11y-drawer-title',
    tabindex: '-1',
  });

  const backdrop = el(
    'div',
    {
      className: 'drawer-backdrop',
      onClick: (e) => {
        if (e.target === backdrop) closeA11yDrawer();
      },
    },
    dialog,
  );

  drawerState = { dialog, triggerEl };
  renderDrawerContents();

  clear(root);
  root.appendChild(backdrop);
  root.hidden = false;
  document.body.classList.add('modal-open');
  setBackgroundInert(true);

  document.addEventListener('keydown', handleDrawerKeydown);

  window.requestAnimationFrame(() => {
    const focusables = getFocusableElements(dialog);
    if (focusables.length > 0) focusables[0].focus();
    else dialog.focus();
  });
}

export function closeA11yDrawer() {
  const root = document.getElementById('a11y-drawer-root');
  if (!root || !drawerState) return;

  const { triggerEl } = drawerState;
  drawerState = null;

  document.removeEventListener('keydown', handleDrawerKeydown);
  document.body.classList.remove('modal-open');
  root.hidden = true;
  clear(root);

  const modalRoot = document.getElementById('modal-root');
  if (!modalRoot || modalRoot.hidden) {
    setBackgroundInert(false);
  }

  if (triggerEl && triggerEl.isConnected) {
    triggerEl.focus();
  }
}

/**
 * Renders the topbar Accessibility ("A11y") trigger button (>= 44px tap target).
 */
export function renderA11yTrigger({ id = 'topbar-a11y-btn', compact = false } = {}) {
  const btn = el(
    'button',
    {
      id,
      type: 'button',
      className: 'btn btn-ghost btn-sm a11y-trigger-btn',
      'aria-haspopup': 'dialog',
      'aria-controls': 'a11y-drawer',
      'aria-label': t('common.accessibility'),
      title: t('common.a11yTitle'),
      onClick: (e) => openA11yDrawer(e.currentTarget),
    },
    icon('accessibility', { size: 18 }),
    el('span', { className: compact ? 'hide-xs' : '' }, compact ? t('common.a11yShort') : t('common.accessibility')),
  );
  return btn;
}

/**
 * Attaches full WAI-ARIA Tabs Pattern keyboard handling (roving tabindex + Arrow/Home/End/Enter/Space)
 * with automatic RTL inversion when document.documentElement.dir === 'rtl'.
 */
export function wireTablistKeyboard(tablistEl, { onActivate }) {
  if (!tablistEl) return;
  tablistEl.addEventListener('keydown', (e) => {
    const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]:not([disabled])'));
    if (tabs.length === 0) return;

    const currentIdx = tabs.indexOf(document.activeElement);
    if (currentIdx === -1) return;

    const rtl = document.documentElement.dir === 'rtl';
    let nextIdx = null;

    if (e.key === 'ArrowRight') {
      nextIdx = rtl
        ? (currentIdx - 1 + tabs.length) % tabs.length
        : (currentIdx + 1) % tabs.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx = rtl
        ? (currentIdx + 1) % tabs.length
        : (currentIdx - 1 + tabs.length) % tabs.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = tabs.length - 1;
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      const targetTab = tabs[currentIdx];
      const tabId = targetTab?.dataset?.tabId;
      if (tabId && typeof onActivate === 'function') {
        onActivate(tabId, { focusTab: true });
      }
      return;
    } else {
      return;
    }

    e.preventDefault();
    const nextTab = tabs[nextIdx];
    if (!nextTab) return;

    for (const tb of tabs) {
      tb.setAttribute('tabindex', tb === nextTab ? '0' : '-1');
    }
    nextTab.focus();

    const tabId = nextTab.dataset?.tabId;
    if (tabId && typeof onActivate === 'function') {
      onActivate(tabId, { focusTab: true });
    }
  });
}

/**
 * Bootstraps accessibility preferences, Alt+A shortcut, and locale reactivity.
 */
export function initA11y() {
  currentPrefs = loadPrefs();
  applyA11yPrefs(currentPrefs);

  if (initialized) return;
  initialized = true;

  document.addEventListener('keydown', (e) => {
    if (e.altKey && !e.ctrlKey && !e.metaKey && (e.key === 'a' || e.key === 'A' || e.code === 'KeyA')) {
      e.preventDefault();
      if (drawerState) closeA11yDrawer();
      else openA11yDrawer();
    }
  });

  onLocaleChange(() => {
    if (drawerState) {
      renderDrawerContents();
    }
  });
}
