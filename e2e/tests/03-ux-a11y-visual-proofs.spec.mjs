import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  PROOFS_DIR,
  PROOFS_SCREENSHOTS_DIR,
  PROOFS_VIDEOS_DIR,
  TMP_RUNS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  signInWithGoogle,
  pace,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

async function dismissAllToasts(page) {
  const closeBtns = page.locator('#toast-region .toast-close');
  let count = await closeBtns.count();
  while (count > 0) {
    try {
      await closeBtns.first().click({ timeout: 1000 });
    } catch {
      break;
    }
    await page.waitForTimeout(80);
    count = await closeBtns.count();
  }
  await page.waitForTimeout(220);
}

async function smoothScrollShowcase(page, { stepPx = 320, pauseMs = 380, maxSteps = 5 } = {}) {
  const scrollHeight = await page.evaluate(() => document.documentElement.scrollHeight);
  const viewHeight = await page.evaluate(() => window.innerHeight);
  const maxScroll = Math.max(0, scrollHeight - viewHeight);
  if (maxScroll <= 40) {
    await pace(page, pauseMs);
    return;
  }
  const steps = Math.min(maxSteps, Math.max(1, Math.ceil(maxScroll / stepPx)));
  for (let i = 1; i <= steps; i++) {
    const targetY = Math.round((maxScroll * i) / steps);
    await page.evaluate((y) => window.scrollTo({ top: y, behavior: 'smooth' }), targetY);
    await pace(page, pauseMs);
  }
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
}

async function measureUxPrinciples(page, viewName) {
  return page.evaluate((name) => {
    const docEl = document.documentElement;
    const overflow = {
      scrollWidth: docEl.scrollWidth,
      clientWidth: docEl.clientWidth,
      hasHorizontalOverflow: docEl.scrollWidth > docEl.clientWidth,
    };

    const bodyStyle = getComputedStyle(document.body);
    const bodyPx = parseFloat(bodyStyle.fontSize);

    const visibleSizes = (selector) =>
      Array.from(document.querySelectorAll(selector))
        .filter((el) => {
          const st = getComputedStyle(el);
          const rect = el.getBoundingClientRect();
          return st.display !== 'none' && st.visibility !== 'hidden' && !el.classList.contains('sr-only') && rect.width > 0 && rect.height > 0;
        })
        .map((el) => ({
          text: (el.textContent || '').trim().slice(0, 60),
          fontSizePx: parseFloat(getComputedStyle(el).fontSize),
        }));

    const h1s = visibleSizes('h1');
    const h2s = visibleSizes('h2');
    const h3s = visibleSizes('h3');
    const maxH1 = h1s.length ? Math.max(...h1s.map((x) => x.fontSizePx)) : null;
    const maxH2 = h2s.length ? Math.max(...h2s.map((x) => x.fontSizePx)) : null;

    const typography = {
      bodyPx,
      h1Count: h1s.length,
      maxH1Px: maxH1,
      h2Count: h2s.length,
      maxH2Px: maxH2,
      h3Count: h3s.length,
      bodyAtLeast14: bodyPx >= 14,
      hierarchyValid:
        (maxH1 === null || maxH2 === null || maxH1 > maxH2) &&
        (maxH2 === null || maxH2 > bodyPx) &&
        (maxH1 === null || maxH1 > bodyPx),
    };

    const interactiveSelector = [
      'button',
      'a.btn',
      '.nav-tab',
      'input:not([type="checkbox"]):not([type="radio"]):not([type="file"])',
      'select',
      'label.btn',
    ].join(', ');

    const smallTargets = [];
    let totalCheckedTargets = 0;

    for (const el of document.querySelectorAll(interactiveSelector)) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden' || el.closest('[hidden]')) continue;
      if (el.classList.contains('sr-only')) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;

      totalCheckedTargets += 1;
      const w = Math.round(rect.width * 10) / 10;
      const h = Math.round(rect.height * 10) / 10;
      if (h < 44 || w < 44) {
        smallTargets.push({
          tag: el.tagName.toLowerCase(),
          className: typeof el.className === 'string' ? el.className : '',
          label: (el.getAttribute('aria-label') || el.textContent || el.id || '').trim().slice(0, 50),
          width: w,
          height: h,
        });
      }
    }

    function parseRgb(str) {
      const m = /rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/.exec(str || '');
      if (!m) return null;
      return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] !== undefined ? Number(m[4]) : 1 };
    }
    function relLuminance({ r, g, b }) {
      const srgb = [r, g, b].map((v) => {
        const c = v / 255;
        return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * srgb[0] + 0.7152 * srgb[1] + 0.0722 * srgb[2];
    }
    function contrastRatio(fg, bg) {
      const l1 = relLuminance(fg);
      const l2 = relLuminance(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }
    function effectiveBg(el) {
      let cur = el;
      while (cur && cur !== document.documentElement) {
        const parsed = parseRgb(getComputedStyle(cur).backgroundColor);
        if (parsed && parsed.a > 0.1) return parsed;
        cur = cur.parentElement;
      }
      return parseRgb(getComputedStyle(document.body).backgroundColor) || { r: 255, g: 255, b: 255, a: 1 };
    }

    const contrastSamples = [];
    for (const sel of ['h1', 'h2', '.btn-primary', '.btn-secondary', '.nav-tab.active', '.badge-pq', '.badge-success', '.badge-danger']) {
      const el = document.querySelector(sel);
      if (!el) continue;
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const fg = parseRgb(st.color);
      const bg = effectiveBg(el);
      if (fg && bg) {
        contrastSamples.push({
          selector: sel,
          ratio: Math.round(contrastRatio(fg, bg) * 100) / 100,
          fg: st.color,
          bg: `rgb(${bg.r}, ${bg.g}, ${bg.b})`,
        });
      }
    }

    return {
      view: name,
      viewport: { width: window.innerWidth, height: window.innerHeight },
      overflow,
      typography,
      tapTargets: {
        totalChecked: totalCheckedTargets,
        below44Count: smallTargets.length,
        below44: smallTargets,
      },
      contrastSamples,
    };
  }, viewName);
}

async function runAxeAudit(page, viewName) {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
    .analyze();

  return {
    view: viewName,
    passes: results.passes.length,
    violationCount: results.violations.length,
    violations: results.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      description: v.description,
      help: v.help,
      nodes: v.nodes.slice(0, 5).map((n) => ({
        target: n.target,
        failureSummary: n.failureSummary,
      })),
    })),
  };
}

async function checkKeyboardFocusIndicator(page) {
  const focusedSamples = [];
  for (let i = 0; i < 6; i++) {
    await page.keyboard.press('Tab');
    const info = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body) return null;
      const st = getComputedStyle(el);
      const hasOutline = st.outlineStyle !== 'none' && parseFloat(st.outlineWidth) > 0;
      const hasBoxShadow = st.boxShadow && st.boxShadow !== 'none';
      return {
        tag: el.tagName.toLowerCase(),
        id: el.id || null,
        className: typeof el.className === 'string' ? el.className : '',
        outlineStyle: st.outlineStyle,
        outlineWidth: st.outlineWidth,
        boxShadow: st.boxShadow,
        visibleIndicator: hasOutline || hasBoxShadow,
      };
    });
    if (info) focusedSamples.push(info);
  }
  return focusedSamples;
}

test.describe('03 · UX, Accessibility (WCAG 2.1 AA), Responsive & Visual Proofs', () => {
  let oauth;
  let instance;
  let fixturesDir;
  let videoTempDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'ux-a11y',
      oauth,
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `ux-fixtures-${Date.now()}`);
    videoTempDir = path.join(TMP_RUNS_DIR, `ux-videos-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.mkdirSync(videoTempDir, { recursive: true });

    fs.writeFileSync(
      path.join(fixturesDir, 'security-briefing.txt'),
      'Distribuk Post-Quantum Vault Briefing\nAll records encrypted with ML-KEM-1024 + X25519 + AES-256-GCM.\n',
      'utf8'
    );
    fs.writeFileSync(
      path.join(fixturesDir, 'compliance-matrix.svg'),
      '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="80"><rect width="200" height="80" fill="#1E293B"/><text x="16" y="45" fill="#fff">NIST FIPS 203/204</text></svg>',
      'utf8'
    );
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) fs.rmSync(fixturesDir, { recursive: true, force: true });
    if (videoTempDir && fs.existsSync(videoTempDir)) fs.rmSync(videoTempDir, { recursive: true, force: true });
  });

  test('audits WCAG 2.1 AA, Fitts Law, typography, contrast, keyboard nav & captures proofs at 1440px, 768px, 390px', async ({ browser }) => {
    const report = {
      generatedAt: new Date().toISOString(),
      views: [],
      keyboard: {},
      errors: {
        consoleErrors: [],
        pageErrors: [],
        serverErrors: [],
      },
      summary: {},
    };

    const recordView = async (
      page,
      viewName,
      screenshotFilename,
      { fullPage = true, resetModalScroll = false } = {}
    ) => {
      // Measure UX + axe BEFORE dismissing toasts so even toast controls are audited for a11y & Fitts's Law
      const [ux, axe] = await Promise.all([
        measureUxPrinciples(page, viewName),
        runAxeAudit(page, viewName),
      ]);
      if (screenshotFilename) {
        // Clear transient toasts so zero toasts obscure the underlying UI in static proof screenshots
        await dismissAllToasts(page);
        if (resetModalScroll) {
          await page.evaluate(() => {
            document.querySelectorAll('.modal-body, .modal-backdrop').forEach((el) => {
              el.scrollTop = 0;
            });
          });
          await page.waitForTimeout(100);
        }
        if (fullPage) {
          await page.evaluate(() => window.scrollTo(0, 0));
          await page.waitForTimeout(100);
        }
        await page.screenshot({
          path: path.join(PROOFS_SCREENSHOTS_DIR, screenshotFilename),
          fullPage,
        });
      }
      report.views.push({ view: viewName, ux, axe, screenshot: screenshotFilename || null });
    };

    // -----------------------------------------------------------------------
    // A. Desktop 1440x900 Full Audit & Pristine Toast-Free Screenshot Proofs
    // -----------------------------------------------------------------------
    const desktopCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
    });
    const page = await desktopCtx.newPage();
    const desktopMon = attachErrorMonitors(page);

    // 1. Landing View
    await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('#landing-h1')).toBeVisible();
    report.keyboard.landingFocus = await checkKeyboardFocusIndicator(page);
    await recordView(page, 'landing-1440', '01-landing.png');

    // Sign in as Alice
    await signInWithGoogle(page, 'alice@acme.test', { paceMs: 150 });
    await expect(page.locator('.user-email')).toHaveText('alice@acme.test');

    // Seed rich realistic data
    await page.setInputFiles('#asset-file-input', [
      path.join(fixturesDir, 'security-briefing.txt'),
      path.join(fixturesDir, 'compliance-matrix.svg'),
    ]);
    await expect(page.locator('#assets-table-host')).toContainText('security-briefing.txt');
    await expect(page.locator('#assets-table-host')).toContainText('compliance-matrix.svg');

    // Create Asset Group
    await page.getByRole('button', { name: 'Create Group' }).click();
    await page.fill('#group-name-input', 'Executive Security Pack');
    await page.fill('#group-desc-input', 'Board briefing and NIST FIPS 203/204 compliance diagram');
    const cbs = page.locator('.asset-picker-list input[type="checkbox"]');
    for (let i = 0; i < (await cbs.count()); i++) await cbs.nth(i).check();
    await page.locator('button[form="group-modal-form"]').click();
    await expect(page.locator('.group-card')).toContainText('Executive Security Pack');

    // Wait briefly for upload progress rows to settle cleanly
    await page.waitForTimeout(3200);

    // 2. Dashboard Assets & Groups View
    await recordView(page, 'dashboard-assets-1440', '02-dashboard-assets.png');

    // 3. Create Share Modal (scrolled cleanly to TOP so title, target selector & policy cards are framed cleanly!)
    await page.locator('.group-card').getByRole('button', { name: 'Share Group' }).click();
    await expect(page.locator('#create-share-form')).toBeVisible();
    await page.fill('#share-title-input', 'Board Security Pack');
    await page.locator('label[data-policy="specific_emails"]').click();
    await page.fill('#share-email-input', 'bob@acme.test');
    await page.locator('#share-email-input').press('Enter');
    await page.locator('label[for="share-use-passphrase"]').click();
    await page.fill('#share-passphrase-input', 'VaultDemo2026!');
    await page.fill('#share-max-dl', '5');
    await page.locator('label[for="share-send-invites"]').click();

    await recordView(page, 'create-share-modal-1440', '03-create-share-modal.png', {
      fullPage: false,
      resetModalScroll: true,
    });

    // Test Escape closes modal cleanly
    await page.keyboard.press('Escape');
    report.keyboard.escapeClosesModal = await page.locator('#modal-root').isHidden();

    // Create Public Link share + Specific Emails invite share
    await page.locator('.group-card').getByRole('button', { name: 'Share Group' }).click();
    await page.fill('#share-title-input', 'Executive Security Pack (Public Portal Demo)');
    await page.fill('#share-max-dl', '5');
    await page.locator('button[form="create-share-form"]').click();
    await expect(page.locator('#qr-share-url')).toBeVisible();
    const publicShareUrl = await page.locator('#qr-share-url').inputValue();
    await page.getByRole('button', { name: 'Done' }).click();

    await page.locator('#tab-shares').click();
    await page.getByRole('button', { name: 'Create Share' }).click();
    await page.fill('#share-title-input', 'Bob Confidential Invite');
    await page.locator('label[data-policy="specific_emails"]').click();
    await page.fill('#share-email-input', 'bob@acme.test');
    await page.locator('#share-email-input').press('Enter');
    await page.locator('label[for="share-send-invites"]').click();
    await page.locator('button[form="create-share-form"]').click();
    await expect(page.locator('#qr-share-url')).toBeVisible();

    // 4. Shares + QR Modal View (toast-free!)
    await recordView(page, 'shares-and-qr-1440', '04-shares-and-qr.png', { fullPage: false });
    await page.getByRole('button', { name: 'Done' }).click();

    // Audit Shares tab without modal
    await recordView(page, 'shares-list-1440', null);

    // 5. Audit Log View
    await page.locator('#tab-audit').click();
    await expect(page.locator('.verify-banner')).toContainText('Audit Chain Verified');
    await recordView(page, 'audit-log-1440', '06-audit-log-verified.png');

    // 6. Quota & Security + Emails View
    await page.locator('#tab-security').click();
    await expect(page.locator('#admin-quotas-heading')).toBeVisible();
    await expect(page.locator('#outbox-heading')).toBeVisible();
    await page.locator('.outbox-header-btn').first().click();
    await recordView(page, 'quota-security-1440', '07-quota-security-emails.png');

    // 7. Recipient Share Portal View (1440x900)
    const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const portalPage = await portalCtx.newPage();
    const portalMon = attachErrorMonitors(portalPage);
    await portalPage.goto(publicShareUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(portalPage);
    await expect(portalPage.locator('.portal-file-list')).toContainText('security-briefing.txt');
    await recordView(portalPage, 'recipient-portal-1440', '05-recipient-portal.png');
    report.errors.consoleErrors.push(...portalMon.consoleErrors);
    report.errors.pageErrors.push(...portalMon.pageErrors);
    report.errors.serverErrors.push(...portalMon.serverErrors);
    await portalCtx.close();

    // -----------------------------------------------------------------------
    // B. Tablet 768x1024 Responsive Audit & Pristine Screenshot
    // -----------------------------------------------------------------------
    await page.setViewportSize({ width: 768, height: 1024 });
    await page.locator('#tab-assets').click();
    await pace(page, 250);
    await recordView(page, 'dashboard-assets-768', '08-tablet-768.png');

    report.errors.consoleErrors.push(...desktopMon.consoleErrors);
    report.errors.pageErrors.push(...desktopMon.pageErrors);
    report.errors.serverErrors.push(...desktopMon.serverErrors);
    await desktopCtx.close();

    // -----------------------------------------------------------------------
    // C. Mobile 390x844 Smooth-Scrolled Responsive Walkthrough Video + Audit
    // -----------------------------------------------------------------------
    const mobileCtx = await browser.newContext({
      viewport: { width: 390, height: 844 },
      recordVideo: { dir: videoTempDir, size: { width: 390, height: 844 } },
    });
    const mobilePage = await mobileCtx.newPage();
    const mobileMon = attachErrorMonitors(mobilePage);

    // Landing on mobile
    await mobilePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(mobilePage);
    await pace(mobilePage, 450);
    await recordView(mobilePage, 'landing-390', null);

    // Sign in as Alice on mobile
    await signInWithGoogle(mobilePage, 'alice@acme.test', { paceMs: 350 });
    await expect(mobilePage.locator('#assets-table-host')).toContainText('security-briefing.txt');
    await pace(mobilePage, 500);
    await recordView(mobilePage, 'dashboard-assets-390', '09-mobile-390.png');

    // Showcase 2x2 mobile nav + compact 2x2 KPI grid + scroll down through assets & groups
    await smoothScrollShowcase(mobilePage, { stepPx: 340, pauseMs: 420, maxSteps: 5 });

    // Shares tab on mobile + scroll down
    await mobilePage.locator('#tab-shares').click();
    await pace(mobilePage, 450);
    await recordView(mobilePage, 'shares-390', null);
    await smoothScrollShowcase(mobilePage, { stepPx: 340, pauseMs: 400, maxSteps: 3 });

    // Audit Log tab on mobile + scroll down
    await mobilePage.locator('#tab-audit').click();
    await expect(mobilePage.locator('.verify-banner')).toContainText('Audit Chain Verified');
    await pace(mobilePage, 450);
    await smoothScrollShowcase(mobilePage, { stepPx: 360, pauseMs: 400, maxSteps: 4 });

    // Quota & Security tab on mobile + scroll down
    await mobilePage.locator('#tab-security').click();
    await expect(mobilePage.locator('#outbox-heading')).toBeVisible();
    await pace(mobilePage, 450);
    await smoothScrollShowcase(mobilePage, { stepPx: 380, pauseMs: 400, maxSteps: 4 });

    // Recipient Portal on mobile + scroll down showing ZIP CTA & SHA-256 chips
    await mobilePage.goto(publicShareUrl, { waitUntil: 'networkidle' });
    await expect(mobilePage.locator('.portal-file-list')).toContainText('security-briefing.txt');
    await pace(mobilePage, 550);
    await recordView(mobilePage, 'recipient-portal-390', null);
    await smoothScrollShowcase(mobilePage, { stepPx: 320, pauseMs: 450, maxSteps: 3 });

    report.errors.consoleErrors.push(...mobileMon.consoleErrors);
    report.errors.pageErrors.push(...mobileMon.pageErrors);
    report.errors.serverErrors.push(...mobileMon.serverErrors);

    const mobileVideoPath = await mobilePage.video().path();
    await mobileCtx.close();
    fs.copyFileSync(mobileVideoPath, path.join(PROOFS_VIDEOS_DIR, 'mobile-responsive-walkthrough.webm'));

    // -----------------------------------------------------------------------
    // D. Summarize & Persist UX/A11y Metrics JSON BEFORE Strict Assertions
    // -----------------------------------------------------------------------
    const totalAxeViolations = report.views.reduce((sum, v) => sum + v.axe.violationCount, 0);
    const overflowViews = report.views.filter((v) => v.ux.overflow.hasHorizontalOverflow).map((v) => v.view);
    const typographyFailures = report.views
      .filter((v) => !v.ux.typography.bodyAtLeast14 || !v.ux.typography.hierarchyValid || v.ux.typography.h1Count !== 1)
      .map((v) => ({ view: v.view, typography: v.ux.typography }));
    const totalSmallTapTargets = report.views.reduce((sum, v) => sum + v.ux.tapTargets.below44Count, 0);

    report.summary = {
      viewsAudited: report.views.length,
      totalAxeViolations,
      overflowViews,
      typographyFailures,
      totalSmallTapTargets,
      escapeClosesModal: report.keyboard.escapeClosesModal,
      consoleErrorCount: report.errors.consoleErrors.length,
      pageErrorCount: report.errors.pageErrors.length,
      serverErrorCount: report.errors.serverErrors.length,
    };

    const metricsPath = path.join(PROOFS_DIR, 'ux-a11y-metrics.json');
    fs.writeFileSync(metricsPath, JSON.stringify(report, null, 2), 'utf8');
    console.log('UX_A11Y_SUMMARY:', JSON.stringify(report.summary, null, 2));

    expect(report.errors.consoleErrors, 'Console errors').toEqual([]);
    expect(report.errors.pageErrors, 'Uncaught page errors').toEqual([]);
    expect(report.errors.serverErrors, '5xx server errors').toEqual([]);
    expect(report.keyboard.escapeClosesModal, 'Escape must close open modals').toBe(true);
    expect(overflowViews, 'Horizontal overflow detected').toEqual([]);
    expect(typographyFailures, 'Typography hierarchy violations').toEqual([]);

    const axeSummary = report.views
      .filter((v) => v.axe.violationCount > 0)
      .map((v) => `${v.view}: ${v.axe.violations.map((x) => `${x.id}(${x.impact})`).join(', ')}`);
    expect(totalAxeViolations, `WCAG axe-core violations:\n${axeSummary.join('\n')}`).toBe(0);

    const smallTargetSummary = report.views
      .filter((v) => v.ux.tapTargets.below44Count > 0)
      .map(
        (v) =>
          `${v.view}: ${v.ux.tapTargets.below44Count} controls < 44px (${v.ux.tapTargets.below44
            .slice(0, 5)
            .map((t) => `${t.tag}.${t.className} "${t.label}" ${t.width}x${t.height}`)
            .join('; ')})`
      );
    expect(totalSmallTapTargets, `Fitts Law tap targets < 44px:\n${smallTargetSummary.join('\n')}`).toBe(0);
  });
});
