import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  PROOFS_DIR,
  PROOFS_SCREENSHOTS_DIR,
  TMP_RUNS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  signInWithGoogle,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

const FIXTURES = [
  {
    filename: 'alpha-board-briefing.txt',
    content: 'Alpha Board Briefing — Post-Quantum Executive Summary\n',
  },
  {
    filename: 'beta-release-notes.md',
    content: '# Beta Release Notes\n- Zero-detach filter focus preservation\n',
  },
  {
    filename: 'gamma-audit-checklist.json',
    content: JSON.stringify({ audit: 'ML-DSA-65', verified: true }, null, 2) + '\n',
  },
];

async function waitForNextFrames(page) {
  await page.evaluate(
    () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
  );
}

async function dismissAllToasts(page) {
  const closeBtns = page.locator('#toast-region .toast-close');
  while ((await closeBtns.count()) > 0) {
    try {
      await closeBtns.first().click({ timeout: 1000 });
    } catch {
      break;
    }
    await waitForNextFrames(page);
  }
  await expect(page.locator('#toast-region .toast')).toHaveCount(0);
}

async function attachNodeIdentityProbe(page, selector) {
  const ok = await page.evaluate((sel) => {
    if (window.__focusProbeCleanup) {
      try {
        window.__focusProbeCleanup();
      } catch {
        // ignore
      }
    }
    const el = document.querySelector(sel);
    if (!el) return false;
    window.__origInput = el;
    window.__origInputDetachedCount = 0;
    window.__origInputBlurCount = 0;
    window.__inputTelemetry = [];
    window.__imeEvents = [];

    const onBlur = () => {
      window.__origInputBlurCount += 1;
    };
    const onInput = (e) => {
      window.__inputTelemetry.push({
        value: el.value,
        sameNode: document.activeElement === window.__origInput,
        isConnected: window.__origInput.isConnected,
        selectionStart: el.selectionStart,
        selectionEnd: el.selectionEnd,
        isComposing: Boolean(e.isComposing),
      });
    };
    const onCompStart = (e) => window.__imeEvents.push({ type: 'compositionstart', data: e.data || '' });
    const onCompUpdate = (e) => window.__imeEvents.push({ type: 'compositionupdate', data: e.data || '' });
    const onCompEnd = (e) => window.__imeEvents.push({ type: 'compositionend', data: e.data || '' });

    el.addEventListener('blur', onBlur);
    el.addEventListener('input', onInput);
    el.addEventListener('compositionstart', onCompStart);
    el.addEventListener('compositionupdate', onCompUpdate);
    el.addEventListener('compositionend', onCompEnd);

    const observer = new MutationObserver((records) => {
      let removed = !window.__origInput.isConnected;
      if (!removed) {
        for (const rec of records) {
          for (const node of rec.removedNodes) {
            if (node === window.__origInput || (node.nodeType === 1 && node.contains(window.__origInput))) {
              removed = true;
              break;
            }
          }
          if (removed) break;
        }
      }
      if (removed) {
        window.__origInputDetachedCount += 1;
      }
    });
    const appRoot = document.getElementById('app') || document.body;
    observer.observe(appRoot, { childList: true, subtree: true });

    window.__focusProbeCleanup = () => {
      observer.disconnect();
      el.removeEventListener('blur', onBlur);
      el.removeEventListener('input', onInput);
      el.removeEventListener('compositionstart', onCompStart);
      el.removeEventListener('compositionupdate', onCompUpdate);
      el.removeEventListener('compositionend', onCompEnd);
    };
    return true;
  }, selector);
  expect(ok, `Expected input matching ${selector}`).toBe(true);
}

async function readNodeIdentityProbe(page) {
  return page.evaluate(() => ({
    sameNode: document.activeElement === window.__origInput,
    isConnected: Boolean(window.__origInput && window.__origInput.isConnected),
    value: window.__origInput ? window.__origInput.value : null,
    selectionStart: window.__origInput ? window.__origInput.selectionStart : null,
    selectionEnd: window.__origInput ? window.__origInput.selectionEnd : null,
    detachedCount: window.__origInputDetachedCount ?? -1,
    blurCount: window.__origInputBlurCount ?? -1,
    telemetry: Array.isArray(window.__inputTelemetry) ? [...window.__inputTelemetry] : [],
    imeEvents: Array.isArray(window.__imeEvents) ? [...window.__imeEvents] : [],
  }));
}

async function resetProbeCounters(page) {
  await page.evaluate(() => {
    window.__origInputDetachedCount = 0;
    window.__origInputBlurCount = 0;
    window.__inputTelemetry = [];
    window.__imeEvents = [];
  });
}

async function measureFilterUxConformance(page) {
  return page.evaluate(() => {
    const docEl = document.documentElement;
    const overflow = {
      scrollWidth: docEl.scrollWidth,
      clientWidth: docEl.clientWidth,
      hasHorizontalOverflow: docEl.scrollWidth > docEl.clientWidth,
    };

    const bodyPx = parseFloat(getComputedStyle(document.body).fontSize);
    const visibleSizes = (selector) =>
      Array.from(document.querySelectorAll(selector))
        .filter((el) => {
          const st = getComputedStyle(el);
          const rect = el.getBoundingClientRect();
          return (
            st.display !== 'none' &&
            st.visibility !== 'hidden' &&
            !el.closest('[hidden]') &&
            !el.classList.contains('sr-only') &&
            rect.width > 0 &&
            rect.height > 0
          );
        })
        .map((el) => parseFloat(getComputedStyle(el).fontSize));

    const h1s = visibleSizes('h1');
    const h2s = visibleSizes('h2');
    const maxH1Px = h1s.length ? Math.max(...h1s) : null;
    const maxH2Px = h2s.length ? Math.max(...h2s) : null;

    const typography = {
      bodyPx,
      h1Count: h1s.length,
      maxH1Px,
      maxH2Px,
      bodyAtLeast14: bodyPx >= 14,
      hierarchyValid:
        h1s.length === 1 &&
        (maxH2Px === null || maxH1Px > maxH2Px) &&
        (maxH2Px === null || maxH2Px > bodyPx) &&
        maxH1Px > bodyPx,
    };

    const interactiveSelector = [
      'button',
      'a.btn',
      '.nav-tab',
      '[role="tab"]',
      'input:not([type="checkbox"]):not([type="radio"]):not([type="file"])',
      'select',
      'textarea',
      'label.btn',
    ].join(', ');

    const smallTargets = [];
    let checkedTargets = 0;

    for (const el of document.querySelectorAll(interactiveSelector)) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || el.closest('[hidden]')) continue;
      if (el.classList.contains('sr-only')) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;

      checkedTargets += 1;
      const w = Math.round(rect.width * 10) / 10;
      const h = Math.round(rect.height * 10) / 10;
      if (h < 44 || w < 44) {
        smallTargets.push({
          tag: el.tagName.toLowerCase(),
          id: el.id || '',
          label: (el.getAttribute('aria-label') || el.textContent || el.id || '').trim().slice(0, 48),
          width: w,
          height: h,
        });
      }
    }

    const topbarCollisions = [];
    const topbarInner = document.querySelector('.topbar-inner');
    if (topbarInner) {
      const topbarItems = Array.from(
        topbarInner.querySelectorAll(
          '.brand-lockup, .topbar-pq-pill, .quota-pill-btn, .lang-select, .a11y-trigger-btn, .user-chip, .topbar-signout-btn'
        )
      )
        .filter((el) => {
          const st = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          return (
            st.display !== 'none' &&
            st.visibility !== 'hidden' &&
            !el.closest('[hidden]') &&
            r.width > 0 &&
            r.height > 0
          );
        })
        .map((el) => ({
          label: el.className.split(' ')[0] || el.tagName.toLowerCase(),
          rect: el.getBoundingClientRect(),
        }));
      for (let i = 0; i < topbarItems.length; i++) {
        for (let j = i + 1; j < topbarItems.length; j++) {
          const a = topbarItems[i];
          const b = topbarItems[j];
          const overlapX = Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left);
          const overlapY = Math.min(a.rect.bottom, b.rect.bottom) - Math.max(a.rect.top, b.rect.top);
          if (overlapX > 1 && overlapY > 1) {
            topbarCollisions.push({
              a: a.label,
              b: b.label,
              overlapX: Math.round(overlapX),
              overlapY: Math.round(overlapY),
            });
          }
        }
      }
    }

    const tableWrapOverflows = [];
    for (const wrap of document.querySelectorAll('.table-wrap')) {
      const st = getComputedStyle(wrap);
      const wrapRect = wrap.getBoundingClientRect();
      if (st.display === 'none' || st.visibility === 'hidden' || wrap.closest('[hidden]') || wrapRect.width === 0) {
        continue;
      }
      if (wrap.scrollWidth > wrap.clientWidth + 1) {
        tableWrapOverflows.push({
          type: 'scroll-overflow',
          scrollWidth: wrap.scrollWidth,
          clientWidth: wrap.clientWidth,
        });
      }
      for (const btn of wrap.querySelectorAll('button, a.btn')) {
        const bst = getComputedStyle(btn);
        const br = btn.getBoundingClientRect();
        if (bst.display === 'none' || bst.visibility === 'hidden' || br.width === 0) continue;
        if (br.left < wrapRect.left - 1 || br.right > wrapRect.right + 1) {
          tableWrapOverflows.push({
            type: 'clipped-control',
            label: (btn.getAttribute('aria-label') || btn.textContent || '').trim().slice(0, 40),
            btnLeft: Math.round(br.left),
            btnRight: Math.round(br.right),
            wrapLeft: Math.round(wrapRect.left),
            wrapRight: Math.round(wrapRect.right),
          });
        }
      }
    }

    return {
      overflow,
      typography,
      checkedTargets,
      smallTargets,
      topbarCollisions,
      tableWrapOverflows,
      missingI18nKeys: Array.isArray(window.__distribukMissingI18nKeys)
        ? [...window.__distribukMissingI18nKeys]
        : [],
    };
  });
}

test.describe.serial('10 · Filter & Search Focus Preservation, DOM Identity, IME & Visual Proofs', () => {
  let oauth;
  let instance;
  let fixturesDir;
  const focusSummary = {
    inputsVerified: [],
    totalKeystrokesVerified: 0,
    midStringCaretTestsPassed: 0,
    asyncAuditLoadFocusPreserved: false,
    imeCompositionLifecycleVerified: false,
    totalDetachedNodeEvents: 0,
    totalUnexpectedBlurEvents: 0,
  };

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'filter-focus',
      oauth,
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `focus-fixtures-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    for (const f of FIXTURES) {
      fs.writeFileSync(path.join(fixturesDir, f.filename), f.content, 'utf8');
    }
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) {
      fs.rmSync(fixturesDir, { recursive: true, force: true });
    }
  });

  test('proves strict DOM node identity, per-keystroke focus & mid-query caret preservation, async load stability, and Japanese IME composition across Audit Log, Shares & Assets', async ({
    browser,
  }) => {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const monitors = attachErrorMonitors(page);

    try {
      // 1. Sign in as alice@acme.test and seed realistic Assets, Groups, Shares & Audit Entries
      await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(page);
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 80 });
      await expect(page.locator('.user-email')).toHaveText('alice@acme.test');

      // Upload 3 distinct assets
      for (const f of FIXTURES) {
        const upPromise = page.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets')
        );
        await page.setInputFiles('#asset-file-input', path.join(fixturesDir, f.filename));
        const resp = await upPromise;
        expect(resp.status()).toBe(201);
        await expect(page.locator('#assets-table-host tbody tr', { hasText: f.filename })).toBeVisible();
      }

      // Create 2 Asset Groups so #assets-group-filter dropdown is rendered
      for (const grp of [
        { name: 'Finance Pack', file: 'alpha-board-briefing.txt' },
        { name: 'Engineering Pack', file: 'beta-release-notes.md' },
      ]) {
        await page.getByRole('button', { name: 'Create Group' }).click();
        await page.locator('#group-name-input').fill(grp.name);
        await page
          .locator('.asset-picker-row', { hasText: grp.file })
          .locator('input[type="checkbox"]')
          .check();
        await page.locator('button[form="group-modal-form"]').click();
        await expect(page.locator('.group-card', { hasText: grp.name })).toBeVisible();
      }

      // Create 3 distinct shares (2 Active + 1 Revoked)
      const createShare = async (fileName, title) => {
        const row = page.locator('#assets-table-host tbody tr', { hasText: fileName });
        await row.getByRole('button', { name: 'Share' }).click();
        await page.locator('#share-title-input').fill(title);
        await page.locator('button[form="create-share-form"]').click();
        await expect(page.locator('#qr-share-url')).toBeVisible();
        await page.getByRole('button', { name: 'Done' }).click();
      };
      await createShare('alpha-board-briefing.txt', 'Quantum Board Briefing');
      await createShare('beta-release-notes.md', 'Engineering Release Bundle');
      await createShare('gamma-audit-checklist.json', 'Legacy Revoked Memo');

      // Revoke the 3rd share so Shares has both Active & Revoked items and Audit has ShareRevoked
      await page.locator('#tab-shares').click();
      const revokeCard = page.locator('.share-item', { hasText: 'Legacy Revoked Memo' });
      await expect(revokeCard).toBeVisible();
      await revokeCard.getByRole('button', { name: 'Revoke' }).click();
      await page.locator('.modal-footer button.btn-danger').click();
      await expect(revokeCard).toContainText('Revoked');

      await dismissAllToasts(page);

      // Shared invariant runner across Audit Log, Shares, and Assets
      const exerciseSearchInvariants = async ({
        name,
        tabSelector,
        inputSelector,
        clearSelector,
        rowSelector,
        emptySelector,
        initialMinRows,
        query,
        expectedText,
        expectedCount,
        midBase,
        leftSteps,
        midInsert,
        midExpectedValue,
        midExpectedCaret,
      }) => {
        await page.locator(tabSelector).click();
        await expect(page.locator(inputSelector)).toBeVisible();
        await expect(async () => {
          expect(await page.locator(rowSelector).count()).toBeGreaterThanOrEqual(initialMinRows);
        }).toPass({ timeout: 8000 });

        const inputLoc = page.locator(inputSelector);
        await inputLoc.click();
        await attachNodeIdentityProbe(page, inputSelector);

        // Phase 1: Character-by-character sequential typing
        await inputLoc.pressSequentially(query, { delay: 18 });
        let snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode, `[${name}] activeElement must stay exact same DOM node`).toBe(true);
        expect(snap.isConnected, `[${name}] original input must remain connected`).toBe(true);
        expect(snap.detachedCount, `[${name}] zero DOM detachments allowed`).toBe(0);
        expect(snap.blurCount, `[${name}] zero unexpected blur events allowed`).toBe(0);
        expect(snap.value).toBe(query);
        expect(snap.selectionStart).toBe(query.length);
        expect(snap.selectionEnd).toBe(query.length);
        expect(snap.telemetry.length).toBeGreaterThanOrEqual(query.length);
        for (let i = 0; i < query.length; i++) {
          const ev = snap.telemetry[i];
          expect(ev.sameNode, `[${name}] keystroke #${i + 1} lost DOM node identity`).toBe(true);
          expect(ev.isConnected, `[${name}] keystroke #${i + 1} detached input`).toBe(true);
          expect(ev.selectionStart, `[${name}] keystroke #${i + 1} caret mismatch`).toBe(i + 1);
          expect(ev.selectionEnd, `[${name}] keystroke #${i + 1} selection mismatch`).toBe(i + 1);
        }
        focusSummary.totalKeystrokesVerified += query.length;
        focusSummary.totalDetachedNodeEvents += snap.detachedCount;
        focusSummary.totalUnexpectedBlurEvents += snap.blurCount;

        await expect(page.locator(rowSelector)).toHaveCount(expectedCount);
        await expect(page.locator(rowSelector).first()).toContainText(expectedText);

        // Clear button should now be visible, >= 44x44px, and clicking it restores focus to the exact same input!
        const clearBtn = page.locator(clearSelector);
        await expect(clearBtn).toBeVisible();
        await clearBtn.click();
        await expect(clearBtn).toBeHidden();
        snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode, `[${name}] clear button must return focus to exact same input`).toBe(true);
        expect(snap.isConnected).toBe(true);
        expect(snap.detachedCount).toBe(0);
        expect(snap.value).toBe('');
        expect(await page.locator(rowSelector).count()).toBeGreaterThanOrEqual(initialMinRows);

        // Phase 2: Mid-string caret insertion (proves caret NEVER jumps to end!)
        await resetProbeCounters(page);
        await inputLoc.pressSequentially(midBase, { delay: 15 });
        for (let s = 0; s < leftSteps; s++) {
          await page.keyboard.press('ArrowLeft');
        }
        const beforeInsertPos = midBase.length - leftSteps;
        snap = await readNodeIdentityProbe(page);
        expect(snap.selectionStart).toBe(beforeInsertPos);
        expect(snap.selectionEnd).toBe(beforeInsertPos);

        await inputLoc.pressSequentially(midInsert, { delay: 18 });
        snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode, `[${name}] mid-string insertion lost DOM node identity`).toBe(true);
        expect(snap.isConnected).toBe(true);
        expect(snap.detachedCount).toBe(0);
        expect(snap.blurCount).toBe(0);
        expect(snap.value).toBe(midExpectedValue);
        expect(snap.selectionStart, `[${name}] caret jumped after mid-string insert!`).toBe(midExpectedCaret);
        expect(snap.selectionEnd).toBe(midExpectedCaret);
        await expect(page.locator(rowSelector)).toHaveCount(expectedCount);
        focusSummary.midStringCaretTestsPassed += 1;
        focusSummary.totalKeystrokesVerified += midBase.length + midInsert.length;

        // Phase 3: Mid-string Backspace + Non-matching empty state + Escape clear
        await page.keyboard.press('Backspace');
        snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode).toBe(true);
        expect(snap.selectionStart).toBe(midExpectedCaret - 1);
        expect(snap.detachedCount).toBe(0);
        expect(snap.blurCount).toBe(0);

        await page.keyboard.press('ControlOrMeta+a');
        await inputLoc.pressSequentially('zzz-no-match-999', { delay: 10 });
        await expect(page.locator(emptySelector)).toBeVisible();
        snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode, `[${name}] empty state detached focused input`).toBe(true);
        expect(snap.detachedCount).toBe(0);
        expect(snap.blurCount).toBe(0);

        // Pressing Escape clears non-empty search while keeping exact focus
        await page.keyboard.press('Escape');
        snap = await readNodeIdentityProbe(page);
        expect(snap.sameNode, `[${name}] Escape clear must preserve exact input node focus`).toBe(true);
        expect(snap.value).toBe('');
        expect(snap.detachedCount).toBe(0);
        expect(snap.blurCount).toBe(0);
        expect(await page.locator(rowSelector).count()).toBeGreaterThanOrEqual(initialMinRows);

        focusSummary.inputsVerified.push(name);
      };

      // Exercise ALL 3 search/filter views!
      await exerciseSearchInvariants({
        name: 'audit-search',
        tabSelector: '#tab-audit',
        inputSelector: '#audit-search-input',
        clearSelector: '#audit-search-clear',
        rowSelector: '#audit-table-host tbody tr.audit-row',
        emptySelector: '#audit-table-host .empty-state',
        initialMinRows: 5,
        query: 'revoked',
        expectedText: 'Share Revoked',
        expectedCount: 1,
        midBase: 'revoed',
        leftSteps: 2,
        midInsert: 'k',
        midExpectedValue: 'revoked',
        midExpectedCaret: 5,
      });

      await exerciseSearchInvariants({
        name: 'shares-search',
        tabSelector: '#tab-shares',
        inputSelector: '#shares-search-input',
        clearSelector: '#shares-search-clear',
        rowSelector: '#shares-list-host .share-item',
        emptySelector: '#shares-list-host .empty-state',
        initialMinRows: 3,
        query: 'Quantum',
        expectedText: 'Quantum Board Briefing',
        expectedCount: 1,
        midBase: 'Qutum',
        leftSteps: 3,
        midInsert: 'an',
        midExpectedValue: 'Quantum',
        midExpectedCaret: 4,
      });

      await exerciseSearchInvariants({
        name: 'assets-search',
        tabSelector: '#tab-assets',
        inputSelector: '#assets-search-input',
        clearSelector: '#assets-search-clear',
        rowSelector: '#assets-table-host tbody tr',
        emptySelector: '#assets-table-host .empty-state',
        initialMinRows: 3,
        query: 'briefing',
        expectedText: 'alpha-board-briefing.txt',
        expectedCount: 1,
        midBase: 'brfing',
        leftSteps: 4,
        midInsert: 'ie',
        midExpectedValue: 'briefing',
        midExpectedCaret: 4,
      });

      // Phase 4A: Audit Log async load race — typing in #audit-search-input WHILE /api/audit is in flight!
      await page.locator('#tab-audit').click();
      await expect(page.locator('#audit-search-input')).toBeVisible();
      await expect(async () => {
        expect(await page.locator('#audit-table-host tbody tr.audit-row').count()).toBeGreaterThanOrEqual(5);
      }).toPass({ timeout: 8000 });

      await attachNodeIdentityProbe(page, '#audit-search-input');
      let intercepted = false;
      const delayRoute = async (route) => {
        if (!intercepted && route.request().url().includes('event_type=asset_uploaded')) {
          intercepted = true;
          await new Promise((r) => setTimeout(r, 250));
        }
        await route.continue();
      };
      await page.route('**/api/audit?*', delayRoute);

      const asyncRespPromise = page.waitForResponse(
        (r) => r.url().includes('/api/audit') && r.url().includes('event_type=asset_uploaded')
      );
      await page.locator('#audit-event-filter').selectOption('asset_uploaded');

      // Immediately focus search input and type WHILE the delayed async /api/audit fetch resolves!
      await page.locator('#audit-search-input').click();
      await resetProbeCounters(page);
      await page.locator('#audit-search-input').pressSequentially('alice', { delay: 55 });
      await asyncRespPromise;
      await waitForNextFrames(page);
      await page.unroute('**/api/audit?*', delayRoute);
      expect(intercepted, 'Expected 250ms delayed /api/audit route to intercept').toBe(true);

      let auditAsyncSnap = await readNodeIdentityProbe(page);
      expect(auditAsyncSnap.sameNode, 'Async loadAuditData() must NEVER steal/drop search focus').toBe(true);
      expect(auditAsyncSnap.isConnected).toBe(true);
      expect(auditAsyncSnap.detachedCount).toBe(0);
      expect(auditAsyncSnap.blurCount).toBe(0);
      expect(auditAsyncSnap.value).toBe('alice');
      expect(auditAsyncSnap.selectionStart).toBe(5);
      expect(await page.locator('#audit-table-host tbody tr.audit-row').count()).toBe(3);
      focusSummary.asyncAuditLoadFocusPreserved = true;

      // Expand an audit row via native keyboard-accessible button without detaching toolbar!
      const expandBtn = page.locator('#audit-table-host .audit-expand-btn').first();
      await expect(expandBtn).toHaveAttribute('aria-expanded', 'false');
      await expandBtn.click();
      await expect(expandBtn).toHaveAttribute('aria-expanded', 'true');
      await expect(page.locator('#audit-table-host tr.audit-detail-row')).toHaveCount(1);
      auditAsyncSnap = await readNodeIdentityProbe(page);
      expect(auditAsyncSnap.isConnected, 'Row expansion must not detach #audit-search-input').toBe(true);
      expect(auditAsyncSnap.detachedCount).toBe(0);

      // Reset event filter back to All
      const resetAllPromise = page.waitForResponse((r) => r.url().includes('/api/audit'));
      await page.locator('#audit-event-filter').selectOption('');
      await resetAllPromise;
      await page.locator('#audit-search-clear').click();

      // Phase 4B: Shares status filter chips (`aria-pressed` + zero detachment of #shares-search-input)
      await page.locator('#tab-shares').click();
      await attachNodeIdentityProbe(page, '#shares-search-input');
      const revokedChip = page.locator('#panel-shares .filter-chip[data-share-filter="revoked"]');
      await revokedChip.click();
      await expect(revokedChip).toHaveAttribute('aria-pressed', 'true');
      await expect(page.locator('#shares-list-host .share-item')).toHaveCount(1);
      await expect(page.locator('#shares-list-host .share-item')).toContainText('Legacy Revoked Memo');
      let sharesChipSnap = await readNodeIdentityProbe(page);
      expect(sharesChipSnap.isConnected).toBe(true);
      expect(sharesChipSnap.detachedCount).toBe(0);

      const allChip = page.locator('#panel-shares .filter-chip[data-share-filter="all"]');
      await allChip.click();
      await expect(allChip).toHaveAttribute('aria-pressed', 'true');
      await expect(revokedChip).toHaveAttribute('aria-pressed', 'false');
      await expect(page.locator('#shares-list-host .share-item')).toHaveCount(3);

      // Phase 4C: Assets group filter <select> (zero detachment of #assets-search-input)
      await page.locator('#tab-assets').click();
      await attachNodeIdentityProbe(page, '#assets-search-input');
      const financeOptVal = await page
        .locator('#assets-group-filter option', { hasText: 'Finance Pack' })
        .getAttribute('value');
      expect(financeOptVal).toBeTruthy();
      await page.locator('#assets-group-filter').selectOption(financeOptVal);
      await expect(page.locator('#assets-table-host tbody tr')).toHaveCount(1);
      await expect(page.locator('#assets-table-host tbody tr')).toContainText('alpha-board-briefing.txt');
      const assetsGrpSnap = await readNodeIdentityProbe(page);
      expect(assetsGrpSnap.isConnected).toBe(true);
      expect(assetsGrpSnap.detachedCount).toBe(0);
      await page.locator('#assets-group-filter').selectOption('');

      // Phase 5: Real Chromium CDP Japanese IME Composition on #audit-search-input
      await page.locator('#tab-audit').click();
      await expect(page.locator('#audit-search-input')).toBeVisible();
      await page.locator('#audit-search-input').click();
      await attachNodeIdentityProbe(page, '#audit-search-input');

      const cdp = await ctx.newCDPSession(page);
      try {
        await cdp.send('Input.imeSetComposition', { text: 'a', selectionStart: 1, selectionEnd: 1 });
        await cdp.send('Input.imeSetComposition', { text: 'あ', selectionStart: 1, selectionEnd: 1 });
        await cdp.send('Input.imeSetComposition', { text: 'あり', selectionStart: 2, selectionEnd: 2 });

        const midIme = await readNodeIdentityProbe(page);
        expect(midIme.sameNode, 'Mid-IME composition must preserve exact input DOM node').toBe(true);
        expect(midIme.isConnected).toBe(true);
        expect(midIme.detachedCount).toBe(0);
        expect(midIme.blurCount).toBe(0);
        expect(midIme.imeEvents.some((e) => e.type === 'compositionstart')).toBe(true);
        expect(midIme.imeEvents.some((e) => e.type === 'compositionupdate')).toBe(true);
        expect(midIme.imeEvents.some((e) => e.type === 'compositionend')).toBe(false);

        await cdp.send('Input.insertText', { text: 'alice' });
        await waitForNextFrames(page);
        const postIme = await readNodeIdentityProbe(page);
        expect(postIme.sameNode).toBe(true);
        expect(postIme.isConnected).toBe(true);
        expect(postIme.detachedCount).toBe(0);
        expect(postIme.blurCount).toBe(0);
        expect(postIme.value).toBe('alice');
        expect(postIme.selectionStart).toBe(5);
        expect(postIme.imeEvents.some((e) => e.type === 'compositionend')).toBe(true);
        expect(await page.locator('#audit-table-host tbody tr.audit-row').count()).toBeGreaterThanOrEqual(5);
        focusSummary.imeCompositionLifecycleVerified = true;
      } finally {
        await cdp.detach();
      }

      expect(monitors.pageErrors).toEqual([]);
      expect(monitors.serverErrors).toEqual([]);
      expect(monitors.consoleErrors).toEqual([]);
    } finally {
      await ctx.close();
    }
  });

  test('proves UI conformance, WCAG 2.1/2.2 AA/AAA, 6-locale parity, RTL + Enhanced Focus Ring & captures screenshots 37-42', async ({
    browser,
  }) => {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const monitors = attachErrorMonitors(page);
    const audits = [];
    const localeMissing = { en: [], es: [], fr: [], de: [], ja: [], ar: [] };

    const captureAuditedFocusView = async ({
      label,
      viewport,
      screenshotName,
      inputSelector,
      rowSelector,
      expectedRowCount = null,
    }) => {
      if (viewport) {
        await page.setViewportSize(viewport);
        await waitForNextFrames(page);
      }
      await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
      // Wait past 150ms CSS transitions (e.g. .filter-chip.active & focus rings) so axe & screenshots capture settled colors.
      await page.waitForTimeout(200);
      await waitForNextFrames(page);

      const focusProof = await page.evaluate(
        ({ sel, rSel }) => {
          const el = document.querySelector(sel);
          const st = el ? getComputedStyle(el) : null;
          return {
            activeIsOrigInput: document.activeElement === window.__origInput && document.activeElement === el,
            isConnected: Boolean(window.__origInput && window.__origInput.isConnected),
            value: el ? el.value : null,
            selectionStart: el ? el.selectionStart : null,
            selectionEnd: el ? el.selectionEnd : null,
            filteredRowCount: document.querySelectorAll(rSel).length,
            borderColor: st ? st.borderColor : null,
            outline: st ? st.outline : null,
            boxShadow: st ? st.boxShadow : null,
          };
        },
        { sel: inputSelector, rSel: rowSelector }
      );
      expect(focusProof.activeIsOrigInput, `[${label}] input must remain actively focused`).toBe(true);
      expect(focusProof.isConnected, `[${label}] input must remain connected`).toBe(true);
      if (expectedRowCount !== null) {
        expect(focusProof.filteredRowCount, `[${label}] filtered row count mismatch`).toBe(expectedRowCount);
      }

      const axe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
        .analyze();
      const ux = await measureFilterUxConformance(page);
      audits.push({
        label,
        viewport: page.viewportSize(),
        focusProof,
        axeViolations: axe.violations.map((v) => ({
          id: v.id,
          impact: v.impact,
          nodes: v.nodes.length,
        })),
        overflow: ux.overflow,
        typography: ux.typography,
        checkedTargets: ux.checkedTargets,
        smallTargets: ux.smallTargets,
        topbarCollisions: ux.topbarCollisions,
        tableWrapOverflows: ux.tableWrapOverflows,
        missingI18nKeys: ux.missingI18nKeys,
        screenshot: screenshotName,
      });

      await page.screenshot({
        path: path.join(PROOFS_SCREENSHOTS_DIR, screenshotName),
        fullPage: true,
      });
    };

    try {
      await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(page);
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 80 });
      await dismissAllToasts(page);

      // View 37: Audit Log focused search (1440x900 EN LTR)
      await page.locator('#tab-audit').click();
      await expect(page.locator('#audit-search-input')).toBeVisible();
      await expect(async () => {
        expect(await page.locator('#audit-table-host tbody tr.audit-row').count()).toBeGreaterThanOrEqual(5);
      }).toPass({ timeout: 8000 });
      const uploadFilterResp = page.waitForResponse(
        (r) => r.url().includes('/api/audit') && r.url().includes('event_type=asset_uploaded')
      );
      await page.locator('#audit-event-filter').selectOption('asset_uploaded');
      await uploadFilterResp;
      await waitForNextFrames(page);
      await dismissAllToasts(page);
      await page.locator('#audit-search-input').click();
      await attachNodeIdentityProbe(page, '#audit-search-input');
      await page.locator('#audit-search-input').pressSequentially('alice', { delay: 15 });
      await captureAuditedFocusView({
        label: 'audit-search-focused-1440',
        viewport: { width: 1440, height: 900 },
        screenshotName: '37-audit-search-focused-1440.png',
        inputSelector: '#audit-search-input',
        rowSelector: '#audit-table-host tbody tr.audit-row',
        expectedRowCount: 3,
      });

      // View 40: Audit Log focused search on Mobile 390x844 (keep exact same focused input!)
      await captureAuditedFocusView({
        label: 'audit-search-mobile-390',
        viewport: { width: 390, height: 844 },
        screenshotName: '40-audit-search-mobile-390.png',
        inputSelector: '#audit-search-input',
        rowSelector: '#audit-table-host tbody tr.audit-row',
        expectedRowCount: 3,
      });

      // View 38: Shares focused search (1440x900 EN LTR)
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.locator('#tab-shares').click();
      await expect(page.locator('#shares-search-input')).toBeVisible();
      await dismissAllToasts(page);
      await page.locator('#shares-search-input').click();
      await attachNodeIdentityProbe(page, '#shares-search-input');
      await page.locator('#shares-search-input').pressSequentially('Quantum', { delay: 15 });
      await captureAuditedFocusView({
        label: 'shares-search-focused-1440',
        viewport: { width: 1440, height: 900 },
        screenshotName: '38-shares-search-focused-1440.png',
        inputSelector: '#shares-search-input',
        rowSelector: '#shares-list-host .share-item',
        expectedRowCount: 1,
      });

      // View 42: Shares on Tablet 768x1024 + Active filter chip + Enhanced Focus Ring
      await page.keyboard.press('Alt+a');
      await expect(page.locator('#a11y-drawer')).toBeVisible();
      await page.locator('#a11y-focus-toggle').click();
      await page.locator('#a11y-done-btn').click();
      await expect(page.locator('#a11y-drawer')).toBeHidden();
      await expect(page.locator('html')).toHaveAttribute('data-focus-ring', 'enhanced');
      await page.locator('#panel-shares .filter-chip[data-share-filter="active"]').click();
      await dismissAllToasts(page);
      await page.locator('#shares-search-input').focus();
      await attachNodeIdentityProbe(page, '#shares-search-input');
      await captureAuditedFocusView({
        label: 'shares-search-enhanced-focus-tablet-768',
        viewport: { width: 768, height: 1024 },
        screenshotName: '42-shares-search-enhanced-focus-tablet-768.png',
        inputSelector: '#shares-search-input',
        rowSelector: '#shares-list-host .share-item',
        expectedRowCount: 1,
      });

      // Reset a11y for View 39 (Assets standard 1440x900)
      await page.keyboard.press('Alt+a');
      await expect(page.locator('#a11y-drawer')).toBeVisible();
      await page.locator('#a11y-reset-btn').click();
      await page.locator('#a11y-done-btn').click();
      await expect(page.locator('#a11y-drawer')).toBeHidden();

      // View 39: Assets focused search (1440x900 EN LTR)
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.locator('#tab-assets').click();
      await expect(page.locator('#assets-search-input')).toBeVisible();
      await dismissAllToasts(page);
      await page.locator('#assets-search-input').click();
      await attachNodeIdentityProbe(page, '#assets-search-input');
      await page.locator('#assets-search-input').pressSequentially('briefing', { delay: 15 });
      await captureAuditedFocusView({
        label: 'assets-search-focused-1440',
        viewport: { width: 1440, height: 900 },
        screenshotName: '39-assets-search-focused-1440.png',
        inputSelector: '#assets-search-input',
        rowSelector: '#assets-table-host tbody tr',
        expectedRowCount: 1,
      });

      // Sweep ALL 6 locales across Assets, Shares & Audit tabs verifying 0 missing i18n keys
      for (const tabSel of ['#tab-assets', '#tab-shares', '#tab-audit']) {
        await page.locator(tabSel).click();
        await waitForNextFrames(page);
        for (const code of ['en', 'es', 'fr', 'de', 'ja', 'ar']) {
          await page.locator('select.lang-select').first().selectOption(code);
          await expect(page.locator('html')).toHaveAttribute('lang', code);
          await waitForNextFrames(page);
          const missing = await page.evaluate(() =>
            Array.isArray(window.__distribukMissingI18nKeys)
              ? [...window.__distribukMissingI18nKeys]
              : []
          );
          localeMissing[code].push(...missing);
        }
      }

      // View 41: Audit Log in Arabic RTL + High-Contrast AAA + Enhanced Focus Ring + 125% Text Scale
      // (We are already on #tab-audit in Arabic `ar`!)
      await expect(page.locator('html')).toHaveAttribute('lang', 'ar');
      await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
      await page.keyboard.press('Alt+a');
      await expect(page.locator('#a11y-drawer')).toBeVisible();
      await page.locator('#a11y-contrast-high').click();
      await page.locator('#a11y-scale-125').click();
      await page.locator('#a11y-focus-toggle').click();
      await page.locator('#a11y-done-btn').click();
      await expect(page.locator('#a11y-drawer')).toBeHidden();
      await expect(page.locator('html')).toHaveAttribute('data-contrast', 'high');
      await expect(page.locator('html')).toHaveAttribute('data-font-scale', '125');
      await expect(page.locator('html')).toHaveAttribute('data-focus-ring', 'enhanced');
      await dismissAllToasts(page);
      await page.locator('#audit-search-input').focus();
      await attachNodeIdentityProbe(page, '#audit-search-input');
      await captureAuditedFocusView({
        label: 'audit-search-arabic-rtl-aaa-focus-1440',
        viewport: { width: 1440, height: 900 },
        screenshotName: '41-audit-search-arabic-rtl-aaa-focus-1440.png',
        inputSelector: '#audit-search-input',
        rowSelector: '#audit-table-host tbody tr.audit-row',
        expectedRowCount: 3,
      });

      audits.sort((a, b) => a.screenshot.localeCompare(b.screenshot));
      const uniqueMissingByLocale = Object.fromEntries(
        Object.entries(localeMissing).map(([k, v]) => [k, [...new Set(v)]])
      );

      const summary = {
        generatedAt: new Date().toISOString(),
        localesChecked: Object.keys(uniqueMissingByLocale),
        totalMissingI18nKeys: Object.values(uniqueMissingByLocale).flat().length,
        viewsAudited: audits.length,
        totalAxeViolations: audits.reduce((s, a) => s + a.axeViolations.length, 0),
        overflowViews: audits.filter((a) => a.overflow.hasHorizontalOverflow).map((a) => a.label),
        topbarCollisions: audits
          .filter((a) => (a.topbarCollisions || []).length > 0)
          .map((a) => ({ label: a.label, collisions: a.topbarCollisions })),
        tableWrapOverflows: audits
          .filter((a) => (a.tableWrapOverflows || []).length > 0)
          .map((a) => ({ label: a.label, issues: a.tableWrapOverflows })),
        typographyFailures: audits
          .filter((a) => !a.typography.bodyAtLeast14 || !a.typography.hierarchyValid)
          .map((a) => a.label),
        totalSmallTapTargets: audits.reduce((s, a) => s + a.smallTargets.length, 0),
        consoleErrors: monitors.consoleErrors,
        pageErrors: monitors.pageErrors,
        serverErrors: monitors.serverErrors,
        focusPreservation: focusSummary,
        audits,
      };
      fs.writeFileSync(
        path.join(PROOFS_DIR, 'filter-focus-metrics.json'),
        JSON.stringify(summary, null, 2)
      );

      expect(audits).toHaveLength(6);
      expect(summary.totalMissingI18nKeys).toBe(0);
      expect(summary.totalAxeViolations, JSON.stringify(audits, null, 2)).toBe(0);
      expect(summary.overflowViews).toEqual([]);
      expect(summary.topbarCollisions, JSON.stringify(summary.topbarCollisions)).toEqual([]);
      expect(summary.tableWrapOverflows, JSON.stringify(summary.tableWrapOverflows)).toEqual([]);
      expect(summary.typographyFailures).toEqual([]);
      expect(summary.totalSmallTapTargets, JSON.stringify(audits, null, 2)).toBe(0);
      expect(summary.consoleErrors).toEqual([]);
      expect(summary.pageErrors).toEqual([]);
      expect(summary.serverErrors).toEqual([]);
    } finally {
      await ctx.close();
    }
  });
});
