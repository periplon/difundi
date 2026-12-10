import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  PROOFS_DIR,
  PROOFS_SCREENSHOTS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

async function auditView(page, label) {
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
    .analyze();

  const metrics = await page.evaluate(() => {
    const docEl = document.documentElement;
    const overflowPx = Math.max(0, Math.round(docEl.scrollWidth - docEl.clientWidth));
    const bodyPx = parseFloat(getComputedStyle(document.body).fontSize) || 0;

    const visibleEls = (sel) =>
      Array.from(document.querySelectorAll(sel)).filter((el) => {
        const style = getComputedStyle(el);
        const rect = el.getBoundingClientRect();
        return (
          style.display !== 'none' &&
          style.visibility !== 'hidden' &&
          rect.width > 0 &&
          rect.height > 0
        );
      });

    const h1s = visibleEls('h1');
    const h2s = visibleEls('h2');
    const maxH1Px = h1s.reduce((m, el) => Math.max(m, parseFloat(getComputedStyle(el).fontSize) || 0), 0);
    const maxH2Px = h2s.reduce((m, el) => Math.max(m, parseFloat(getComputedStyle(el).fontSize) || 0), 0);

    const interactive = visibleEls(
      'button, a.btn, a.footer-link-btn, a.legal-doc-pill, a.legal-toc-link, select, summary.legal-toc-summary'
    );
    const smallTargets = interactive
      .map((el) => {
        const r = el.getBoundingClientRect();
        return {
          tag: el.tagName.toLowerCase(),
          id: el.id || '',
          text: (el.textContent || '').trim().slice(0, 40),
          width: Math.round(r.width),
          height: Math.round(r.height),
        };
      })
      .filter((t) => t.width < 44 || t.height < 44);

    const missingI18n = Array.isArray(window.__distribukMissingI18nKeys)
      ? window.__distribukMissingI18nKeys
      : [];

    return {
      overflowPx,
      bodyPx,
      h1Count: h1s.length,
      maxH1Px,
      maxH2Px,
      smallTargets,
      missingI18n,
      lang: docEl.lang,
      dir: docEl.dir,
      contrast: docEl.dataset.contrast || 'default',
      fontScale: docEl.dataset.fontScale || '100',
    };
  });

  const summary = {
    label,
    viewport: page.viewportSize(),
    axeViolations: axe.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      nodes: v.nodes.length,
    })),
    ...metrics,
  };

  expect(summary.axeViolations, `${label} axe violations`).toEqual([]);
  expect(summary.overflowPx, `${label} horizontal overflow`).toBe(0);
  expect(summary.h1Count, `${label} h1Count`).toBe(1);
  expect(summary.bodyPx, `${label} bodyPx >= 14`).toBeGreaterThanOrEqual(14);
  expect(summary.maxH1Px, `${label} H1 > H2`).toBeGreaterThan(summary.maxH2Px);
  expect(summary.maxH2Px, `${label} H2 > Body`).toBeGreaterThan(summary.bodyPx);
  expect(summary.smallTargets, `${label} Fitts's Law <44px targets`).toEqual([]);
  expect(summary.missingI18n, `${label} missing i18n keys`).toEqual([]);

  return summary;
}

test.describe('Google OAuth2 Production Readiness — Logo, Public Legal Pages & Visual Proof', () => {
  let oauthServer;
  let instance;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauthServer = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'oauth-production',
      oauth: oauthServer,
    });
  });

  test.afterAll(async () => {
    if (instance) await instance.stop();
    if (oauthServer) await oauthServer.close();
  });

  test('verifies 120x120 logo, no-JS crawler HTML, OAuth cancel UX, full a11y/RTL audits & captures visual proof', async ({
    browser,
  }) => {
    const auditedViews = [];

    // -------------------------------------------------------------------------
    // 1. Zero-JS Crawler Verification (Google OAuth Brand Verification Bot)
    // -------------------------------------------------------------------------
    const noJsContext = await browser.newContext({
      javaScriptEnabled: false,
      viewport: { width: 1280, height: 800 },
    });
    const noJsPage = await noJsContext.newPage();

    const homeRes = await noJsPage.goto(`${instance.baseUrl}/`, { waitUntil: 'domcontentloaded' });
    expect(homeRes.status()).toBe(200);
    await expect(noJsPage.locator('h1')).toContainText('Share sensitive assets');
    await expect(noJsPage.locator('a[href="/privacy"]').first()).toBeVisible();
    await expect(noJsPage.locator('a[href="/terms"]').first()).toBeVisible();

    const privRes = await noJsPage.goto(`${instance.baseUrl}/privacy`, { waitUntil: 'domcontentloaded' });
    expect(privRes.status()).toBe(200);
    await expect(noJsPage.locator('h1')).toHaveText('Privacy Policy');
    await expect(noJsPage.locator('body')).toContainText('Google API Services User Data Policy');
    await expect(noJsPage.locator('body')).toContainText('Limited Use');
    await expect(noJsPage.locator('a[href="https://myaccount.google.com/permissions"]')).toBeVisible();

    const termsRes = await noJsPage.goto(`${instance.baseUrl}/terms`, { waitUntil: 'domcontentloaded' });
    expect(termsRes.status()).toBe(200);
    await expect(noJsPage.locator('h1')).toHaveText('Terms of Service');
    await expect(noJsPage.locator('body')).toContainText('Acceptable Use Policy');

    // Alias redirects
    const privAlias = await noJsPage.request.get(`${instance.baseUrl}/privacy-policy`, { maxRedirects: 0 });
    expect(privAlias.status()).toBe(308);
    expect(privAlias.headers().location).toBe('/privacy');

    const termsAlias = await noJsPage.request.get(`${instance.baseUrl}/terms-of-service`, { maxRedirects: 0 });
    expect(termsAlias.status()).toBe(308);
    expect(termsAlias.headers().location).toBe('/terms');

    // Google OAuth 120x120 PNG asset check
    const logoRes = await noJsPage.request.get(`${instance.baseUrl}/assets/google-oauth-logo-120x120.png`);
    expect(logoRes.status()).toBe(200);
    const logoBuf = await logoRes.body();
    expect(logoBuf.length).toBeLessThanOrEqual(1_000_000);
    expect(logoBuf.readUInt32BE(16)).toBe(120);
    expect(logoBuf.readUInt32BE(20)).toBe(120);

    await noJsContext.close();

    // -------------------------------------------------------------------------
    // 2. Visual Proof Contact Sheet for 120x120 Google OAuth Logo (Light/Dark/Masks)
    // -------------------------------------------------------------------------
    const brandCtx = await browser.newContext({ viewport: { width: 1280, height: 820 } });
    const brandPage = await brandCtx.newPage();
    const logo120B64 = logoBuf.toString('base64');
    const logo512B64 = fs
      .readFileSync(path.join(PROOFS_DIR, '..', 'frontend', 'assets', 'logo-512.png'))
      .toString('base64');
    const fav32B64 = fs
      .readFileSync(path.join(PROOFS_DIR, '..', 'frontend', 'assets', 'favicon-32x32.png'))
      .toString('base64');

    await brandPage.setContent(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: #F8FAFC;
    color: #0F172A;
    padding: 36px 44px;
  }
  .header { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 24px; border-bottom: 1px solid #E2E8F0; padding-bottom: 16px; }
  h1 { font-size: 22px; font-weight: 800; letter-spacing: -0.02em; }
  .meta { font-family: ui-monospace, Menlo, monospace; font-size: 13px; color: #4338CA; background: #EEF2FF; border: 1px solid #C7D2FE; padding: 6px 14px; border-radius: 999px; font-weight: 600; white-space: nowrap; flex-shrink: 0; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-bottom: 24px; }
  .panel { border-radius: 16px; padding: 24px; border: 1px solid #E2E8F0; }
  .panel-light { background: #FFFFFF; box-shadow: 0 4px 16px rgba(15,23,42,0.06); }
  .panel-dark { background: #18181B; color: #F8FAFC; border-color: #27272A; }
  .panel-title { font-size: 13px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 18px; color: #475569; }
  .panel-dark .panel-title { color: #94A3B8; }
  .masks { display: flex; align-items: center; gap: 28px; margin-bottom: 20px; }
  .mask-item { display: flex; flex-direction: column; align-items: center; gap: 8px; font-size: 12px; color: #64748B; }
  .panel-dark .mask-item { color: #94A3B8; }
  .mask-square { width: 120px; height: 120px; border: 1px solid rgba(148,163,184,0.35); }
  .mask-rounded { width: 120px; height: 120px; border-radius: 26px; border: 1px solid rgba(148,163,184,0.35); }
  .mask-circle { width: 120px; height: 120px; border-radius: 50%; border: 1px solid rgba(148,163,184,0.35); }
  .consent-mock { border: 1px solid #DADCE0; border-radius: 12px; padding: 18px 20px; display: flex; align-items: center; gap: 16px; background: #FFFFFF; color: #202124; }
  .panel-dark .consent-mock { background: #202124; border-color: #3C4043; color: #E8EAED; }
  .consent-mock img { width: 48px; height: 48px; border-radius: 50%; }
  .consent-mock h2 { font-size: 16px; font-weight: 600; margin-bottom: 4px; }
  .consent-mock p { font-size: 13px; color: #5F6368; }
  .panel-dark .consent-mock p { color: #9AA0A6; }
  .scale-strip { background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 16px; padding: 20px 24px; display: flex; align-items: flex-end; justify-content: space-between; gap: 20px; }
  .scale-item { display: flex; flex-direction: column; align-items: center; gap: 8px; font-family: ui-monospace, Menlo, monospace; font-size: 12px; color: #475569; }
</style>
</head>
<body>
  <div class="header">
    <h1>Distribuk — Google OAuth2 App Logo Visual Proof ("Quantum Vault Seal")</h1>
    <span class="meta">google-oauth-logo-120x120.png · 120×120 px · ${(logoBuf.length / 1024).toFixed(1)} KB (limit 1024 KB)</span>
  </div>
  <div class="grid">
    <div class="panel panel-light">
      <div class="panel-title">Light Surface — Google OAuth Consent Masks (120×120)</div>
      <div class="masks">
        <div class="mask-item"><img class="mask-square" src="data:image/png;base64,${logo120B64}" alt=""><span>Raw 120×120</span></div>
        <div class="mask-item"><img class="mask-rounded" src="data:image/png;base64,${logo120B64}" alt=""><span>Rounded Card</span></div>
        <div class="mask-item"><img class="mask-circle" src="data:image/png;base64,${logo120B64}" alt=""><span>Circular Crop</span></div>
      </div>
      <div class="consent-mock">
        <img src="data:image/png;base64,${logo120B64}" alt="">
        <div>
          <h2>Sign in to Distribuk</h2>
          <p>Google will share your name, email address, and profile picture with Distribuk. Review Privacy Policy &amp; Terms of Service.</p>
        </div>
      </div>
    </div>
    <div class="panel panel-dark">
      <div class="panel-title">Dark Surface — Google Account &amp; Dark Theme Masks (120×120)</div>
      <div class="masks">
        <div class="mask-item"><img class="mask-square" src="data:image/png;base64,${logo120B64}" alt=""><span>Raw 120×120</span></div>
        <div class="mask-item"><img class="mask-rounded" src="data:image/png;base64,${logo120B64}" alt=""><span>Rounded Card</span></div>
        <div class="mask-item"><img class="mask-circle" src="data:image/png;base64,${logo120B64}" alt=""><span>Circular Crop</span></div>
      </div>
      <div class="consent-mock">
        <img src="data:image/png;base64,${logo120B64}" alt="">
        <div>
          <h2>Distribuk</h2>
          <p>Has access to basic account info (openid, email, profile). Revoke anytime at myaccount.google.com/permissions.</p>
        </div>
      </div>
    </div>
  </div>
  <div class="scale-strip">
    <div class="scale-item"><img src="data:image/png;base64,${logo512B64}" width="120" height="120" alt=""><span>Web Master 120px</span></div>
    <div class="scale-item"><img src="data:image/png;base64,${logo512B64}" width="64" height="64" alt=""><span>64px</span></div>
    <div class="scale-item"><img src="data:image/png;base64,${logo512B64}" width="42" height="42" alt=""><span>Sign-In 42px</span></div>
    <div class="scale-item"><img src="data:image/png;base64,${fav32B64}" width="32" height="32" alt=""><span>Navbar / Favicon 32px</span></div>
    <div class="scale-item"><img src="data:image/png;base64,${fav32B64}" width="16" height="16" alt=""><span>Tab 16px</span></div>
  </div>
</body>
</html>`);

    await brandPage.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '19-google-oauth-logo-brand-sheet.png'),
      fullPage: true,
    });
    await brandCtx.close();

    // -------------------------------------------------------------------------
    // 3. Interactive Desktop Audits & Screenshots (1440x900)
    // -------------------------------------------------------------------------
    const desktopCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await desktopCtx.newPage();
    const errors = attachErrorMonitors(page);

    // 3a. Upgraded Homepage (with Sign-In legal links + Footer <a href> links)
    await page.goto(`${instance.baseUrl}/`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('#landing-h1')).toBeVisible();
    await expect(page.locator('.sign-in-legal-note a[href="/privacy"]')).toBeVisible();
    await expect(page.locator('.sign-in-legal-note a[href="/terms"]')).toBeVisible();
    await expect(page.locator('#footer-link-privacy')).toHaveAttribute('href', '/privacy');
    await expect(page.locator('#footer-link-terms')).toHaveAttribute('href', '/terms');
    auditedViews.push(await auditView(page, 'homepage-oauth-desktop-1440'));
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '20-homepage-oauth-ready.png'),
      fullPage: true,
    });

    // 3b. OAuth cancellation (?error=access_denied) redirects cleanly and cleans URL;
    // spoofed arbitrary ?auth_error text is never reflected verbatim.
    await page.goto(`${instance.baseUrl}/auth/callback?error=access_denied`, {
      waitUntil: 'networkidle',
    });
    await expect(page.locator('.sign-in-card .inline-alert-danger')).toContainText('cancelled');

    await page.goto(`${instance.baseUrl}/?auth_error=SPOOFED_PHISHING_BANNER`, {
      waitUntil: 'networkidle',
    });
    await expect(page.locator('.sign-in-card .inline-alert-danger')).not.toContainText('SPOOFED_PHISHING_BANNER');
    await expect(page.locator('.sign-in-card .inline-alert-danger')).toContainText('could not be completed');

    // 3c. Public Privacy Policy (/privacy) at Desktop 1440x900
    await page.goto(`${instance.baseUrl}/privacy`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('#legal-h1')).toHaveText('Privacy Policy');
    await expect(page.locator('[data-legal-field="contact_email"]')).toHaveText('info@distribuk.com');
    await expect(page.locator('#legal-print-btn')).toBeVisible();
    await expect(page.locator('body')).not.toContainText('.local');
    await expect(page.locator('body')).not.toContainText('Configure in distribuk.toml');
    auditedViews.push(await auditView(page, 'privacy-desktop-1440'));
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '21-privacy-policy-desktop.png'),
      fullPage: true,
    });

    // 3d. Interactive language switching (en -> ar -> en) preserves focus & updates TOC/RTL
    await page.locator('#legal-lang-select').focus();
    await page.locator('#legal-lang-select').selectOption('ar');
    await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
    await expect(page.locator('#legal-localized-body')).toBeVisible();
    await expect(page.locator('body')).not.toContainText('.local');
    await expect(page.locator('body')).not.toContainText('Configure in distribuk.toml');
    expect(await page.evaluate(() => document.activeElement?.id)).toBe('legal-lang-select');
    auditedViews.push(await auditView(page, 'privacy-arabic-rtl-1440'));
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '24-privacy-policy-arabic-rtl.png'),
      fullPage: true,
    });

    await page.locator('#legal-lang-select').selectOption('en');
    await expect(page.locator('html')).toHaveAttribute('dir', 'ltr');
    await expect(page.locator('#legal-editorial-body')).toBeVisible();
    await expect(page.locator('#legal-h1')).toHaveText('Privacy Policy');

    // 3e. Public Terms of Service (/terms) at Desktop 1440x900
    await page.goto(`${instance.baseUrl}/terms`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('#legal-h1')).toHaveText('Terms of Service');
    await expect(page.locator('body')).not.toContainText('.local');
    auditedViews.push(await auditView(page, 'terms-desktop-1440'));
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '22-terms-of-service-desktop.png'),
      fullPage: true,
    });

    // 3f. High-Contrast AAA + 125% Text Scale on /privacy
    await page.goto(`${instance.baseUrl}/privacy?lang=en`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await page.locator('#legal-a11y-btn').click();
    await page.locator('#a11y-contrast-high').click();
    await page.locator('#a11y-scale-125').click();
    await page.keyboard.press('Escape');
    await expect(page.locator('html')).toHaveAttribute('data-contrast', 'high');
    await expect(page.locator('html')).toHaveAttribute('data-font-scale', '125');
    auditedViews.push(await auditView(page, 'privacy-high-contrast-125-1440'));

    expect(errors.consoleErrors, 'desktop consoleErrors').toEqual([]);
    expect(errors.pageErrors, 'desktop pageErrors').toEqual([]);
    expect(errors.serverErrors, 'desktop serverErrors').toEqual([]);
    await desktopCtx.close();

    // -------------------------------------------------------------------------
    // 4. Tablet (768x1024) & Mobile (390x844) Audits & Mobile Screenshot
    // -------------------------------------------------------------------------
    const tabletCtx = await browser.newContext({ viewport: { width: 768, height: 1024 } });
    const tabletPage = await tabletCtx.newPage();
    const tabletErrors = attachErrorMonitors(tabletPage);
    await tabletPage.goto(`${instance.baseUrl}/privacy`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(tabletPage);
    auditedViews.push(await auditView(tabletPage, 'privacy-tablet-768'));
    expect(tabletErrors.consoleErrors).toEqual([]);
    expect(tabletErrors.pageErrors).toEqual([]);
    await tabletCtx.close();

    const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mobilePage = await mobileCtx.newPage();
    const mobileErrors = attachErrorMonitors(mobilePage);
    await mobilePage.goto(`${instance.baseUrl}/privacy`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(mobilePage);
    auditedViews.push(await auditView(mobilePage, 'privacy-mobile-390'));
    await mobilePage.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '23-privacy-policy-mobile-390.png'),
      fullPage: true,
    });
    await mobilePage.goto(`${instance.baseUrl}/terms`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(mobilePage);
    auditedViews.push(await auditView(mobilePage, 'terms-mobile-390'));
    expect(mobileErrors.consoleErrors).toEqual([]);
    expect(mobileErrors.pageErrors).toEqual([]);
    await mobileCtx.close();

    // Persist metrics report
    const metricsPath = path.join(PROOFS_DIR, 'oauth-production-metrics.json');
    fs.writeFileSync(
      metricsPath,
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          logo: {
            path: 'frontend/assets/google-oauth-logo-120x120.png',
            width: 120,
            height: 120,
            bytes: logoBuf.length,
            within1MbLimit: logoBuf.length <= 1_000_000,
          },
          noJsCrawlerVerified: true,
          auditedViews,
        },
        null,
        2
      )
    );
  });
});
