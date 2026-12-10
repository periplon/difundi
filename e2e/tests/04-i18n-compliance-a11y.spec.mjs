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
  inspectDiskEncryption,
} from '../helpers/harness.mjs';

const ALICE_DOC_NAME = 'compliance-audit-brief.txt';
const ALICE_DOC_CONTENT = 'Distribuk Multi-Country Compliance & PQ Security Brief\nGDPR · UK GDPR · CCPA/CPRA · LGPD · APPI · FADP · PIPEDA · EU DSA.\n';

const BOB_ERASURE_DOC_NAME = 'bob-erasure-secret.txt';
const BOB_ERASURE_SECRET_MARKER = 'BOB_SECRET_ERASURE_PAYLOAD_5555599999';
const BOB_ERASURE_CONTENT = `Bob Personal Vault File\nSecret Marker: ${BOB_ERASURE_SECRET_MARKER}\n`;

const ABUSE_DESC_MARKER = 'DSA_COPYRIGHT_INFRINGEMENT_NOTICE_E2E_77777';
const ABUSE_DESCRIPTION = `Copyright infringement notice (${ABUSE_DESC_MARKER}): unauthorized public distribution of proprietary design documentation.`;
const ABUSE_REPORTER_EMAIL = 'rights-holder@studio.test';

async function dismissAllToasts(page) {
  const closeBtns = page.locator('#toast-region .toast-close');
  let count = await closeBtns.count();
  while (count > 0) {
    try {
      await closeBtns.first().click({ timeout: 1000 });
    } catch {
      break;
    }
    await page.waitForTimeout(70);
    count = await closeBtns.count();
  }
  await page.waitForTimeout(200);
}

async function runAxe(page, label) {
  const res = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
    .analyze();
  return {
    view: label,
    passes: res.passes.length,
    violationCount: res.violations.length,
    violations: res.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      nodes: v.nodes.slice(0, 5).map((n) => ({
        target: n.target,
        failureSummary: n.failureSummary,
      })),
    })),
  };
}

function measureOverflow(page) {
  return page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
    hasHorizontalOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
  }));
}

function listFilesInSubdir(baseDir, subdir) {
  const dir = path.join(baseDir, subdir);
  if (!fs.existsSync(dir)) return [];
  const out = [];
  const walk = (d) => {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) out.push(path.relative(baseDir, full));
    }
  };
  walk(dir);
  return out;
}

test.describe('04 · 6-Locale i18n (RTL), Multi-Country Compliance, GPC, DSAR & WCAG 2.2 AA/AAA', () => {
  let oauth;
  let instance;
  let fixturesDir;
  let videoTempDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'compliance-i18n-a11y',
      oauth,
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `compliance-fixtures-${Date.now()}`);
    videoTempDir = path.join(TMP_RUNS_DIR, `compliance-videos-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.mkdirSync(videoTempDir, { recursive: true });

    fs.writeFileSync(path.join(fixturesDir, ALICE_DOC_NAME), ALICE_DOC_CONTENT, 'utf8');
    fs.writeFileSync(path.join(fixturesDir, BOB_ERASURE_DOC_NAME), BOB_ERASURE_CONTENT, 'utf8');
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) fs.rmSync(fixturesDir, { recursive: true, force: true });
    if (videoTempDir && fs.existsSync(videoTempDir)) fs.rmSync(videoTempDir, { recursive: true, force: true });
  });

  test('proves CMP equal prominence, 6-locale i18n + Arabic RTL, German Impressum, WCAG 2.2 AAA drawer, DSA abuse, DSAR export/erasure, GPC & encrypted compliance files', async ({ browser }) => {
    const metrics = {
      generatedAt: new Date().toISOString(),
      cmpEqualProminence: null,
      localesVisited: [],
      missingI18nKeys: [],
      arabicRtl: null,
      a11yHighContrast: null,
      textScale125Overflow: null,
      keyboardNav: {},
      gpc: null,
      dsaAbuseReport: null,
      dsar: {
        rectificationVerified: false,
        exportVerified: false,
        consentWithdrawnVerified: false,
        erasureVerified: false,
      },
      axeAudits: [],
      diskAudit: null,
      errors: {
        consoleErrors: [],
        pageErrors: [],
        serverErrors: [],
      },
    };

    // =========================================================================
    // PHASE 1: Smooth Zero-Freeze Compliance, i18n & A11y Walkthrough Video
    // =========================================================================
    const mainCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: true,
      recordVideo: { dir: videoTempDir, size: { width: 1280, height: 800 } },
    });
    const page = await mainCtx.newPage();
    const mainMon = attachErrorMonitors(page);

    // -------------------------------------------------------------------------
    // 1. Zero-Dark-Pattern Cookie Consent Banner
    // -------------------------------------------------------------------------
    await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    const banner = page.locator('#consent-banner');
    await expect(banner).toBeVisible();

    const rejectBtn = page.locator('#consent-reject-all-btn');
    const acceptBtn = page.locator('#consent-accept-all-btn');
    await expect(rejectBtn).toBeVisible();
    await expect(acceptBtn).toBeVisible();

    const rejectBox = await rejectBtn.boundingBox();
    const acceptBox = await acceptBtn.boundingBox();
    expect(rejectBox).toBeTruthy();
    expect(acceptBox).toBeTruthy();
    const heightDiff = Math.abs(rejectBox.height - acceptBox.height);
    metrics.cmpEqualProminence = {
      rejectHeight: Math.round(rejectBox.height * 10) / 10,
      acceptHeight: Math.round(acceptBox.height * 10) / 10,
      heightDiffPx: Math.round(heightDiff * 10) / 10,
      bothAtLeast44px: rejectBox.height >= 44 && acceptBox.height >= 44,
    };
    expect(heightDiff).toBeLessThanOrEqual(2);
    expect(rejectBox.height).toBeGreaterThanOrEqual(44);
    expect(acceptBox.height).toBeGreaterThanOrEqual(44);

    // Run axe on landing with consent banner open
    metrics.axeAudits.push(await runAxe(page, 'landing-with-consent-banner'));

    await pace(page, 700);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '10-cookie-consent-banner.png'),
      fullPage: false,
    });

    // Open Customize Preferences modal -> verify switches default OFF & Cookie Catalog renders
    await page.locator('#consent-customize-btn').click();
    await expect(page.locator('#consent-pref-checkbox')).toBeVisible();
    await expect(page.locator('#consent-pref-checkbox')).not.toBeChecked();
    await expect(page.locator('#consent-diag-checkbox')).not.toBeChecked();
    const catalogRows = await page.locator('.cookie-catalog-table tbody tr').count();
    expect(catalogRows).toBeGreaterThanOrEqual(4);
    await expect(page.locator('.cookie-catalog-table')).toContainText('distribuk_session');
    await pace(page, 650);

    // Reject all optional cookies from Preferences modal
    await page.locator('#consent-modal-reject-btn').click();
    await expect(banner).toBeHidden();
    await pace(page, 400);

    // Reload page -> verify banner stays dismissed & consent persisted
    await page.reload({ waitUntil: 'networkidle' });
    await pace(page, 350);
    await expect(banner).toBeHidden();
    const consentAfterReload = await page.evaluate(async () => {
      const r = await fetch('/api/compliance/consent', { credentials: 'same-origin' });
      return r.json();
    });
    expect(consentAfterReload.has_record).toBe(true);
    expect(consentAfterReload.requires_consent_prompt).toBe(false);
    expect(consentAfterReload.preferences.preferences).toBe(false);
    expect(consentAfterReload.preferences.diagnostics).toBe(false);

    // -------------------------------------------------------------------------
    // 2. 6-Language Live i18n + German Impressum + Arabic RTL
    // -------------------------------------------------------------------------
    const collectMissingKeys = async () => {
      const missing = await page.evaluate(() => window.__distribukMissingI18nKeys || []);
      for (const k of missing) {
        if (!metrics.missingI18nKeys.includes(k)) metrics.missingI18nKeys.push(k);
      }
    };

    metrics.localesVisited.push('en');
    await collectMissingKeys();

    // Switch to Spanish (es)
    await page.locator('select.lang-select').first().selectOption('es');
    await expect(page.locator('html')).toHaveAttribute('lang', 'es');
    await expect(page.locator('html')).toHaveAttribute('dir', 'ltr');
    metrics.localesVisited.push('es');
    await collectMissingKeys();
    await pace(page, 500);

    // Switch to German (de) & open Legal Center -> German Impressum (DDG §5)
    await page.locator('select.lang-select').first().selectOption('de');
    await expect(page.locator('html')).toHaveAttribute('lang', 'de');
    metrics.localesVisited.push('de');
    await collectMissingKeys();
    await pace(page, 450);

    await page.locator('#footer-link-impressum').click();
    await expect(page.locator('#legal-tab-impressum')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#legal-panel-impressum')).toBeVisible();
    await expect(page.locator('#legal-panel-impressum')).toContainText(/Impressum|DDG/i);
    await collectMissingKeys();

    await dismissAllToasts(page);
    await page.evaluate(() => {
      document.querySelectorAll('.modal-body').forEach((el) => { el.scrollTop = 440; });
    });
    await pace(page, 900);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '13-i18n-german-impressum.png'),
      fullPage: false,
    });

    // Verify Modal Focus Trap (Tab stays strictly inside #modal-root) & Escape closes + restores focus
    let stayedInsideModal = true;
    for (let i = 0; i < 15; i++) {
      await page.keyboard.press('Tab');
      const inside = await page.evaluate(() => {
        const modalRoot = document.getElementById('modal-root');
        return Boolean(modalRoot && modalRoot.contains(document.activeElement));
      });
      if (!inside) {
        stayedInsideModal = false;
        break;
      }
    }
    await page.keyboard.press('Escape');
    const modalClosedAfterEsc = await page.locator('#modal-root').isHidden();
    const restoredFocusId = await page.evaluate(() => document.activeElement?.id || null);
    metrics.keyboardNav.modalFocusTrap = {
      stayedInsideModal,
      closedOnEscape: modalClosedAfterEsc,
      restoredFocusId,
    };
    expect(stayedInsideModal).toBe(true);
    expect(modalClosedAfterEsc).toBe(true);

    // Switch to French (fr)
    await page.locator('select.lang-select').first().selectOption('fr');
    await expect(page.locator('html')).toHaveAttribute('lang', 'fr');
    metrics.localesVisited.push('fr');
    await collectMissingKeys();
    await pace(page, 450);

    // Switch to Japanese (ja)
    await page.locator('select.lang-select').first().selectOption('ja');
    await expect(page.locator('html')).toHaveAttribute('lang', 'ja');
    metrics.localesVisited.push('ja');
    await collectMissingKeys();
    await pace(page, 450);

    // Switch to Arabic (ar) -> RTL!
    await page.locator('select.lang-select').first().selectOption('ar');
    await expect(page.locator('html')).toHaveAttribute('lang', 'ar');
    await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
    metrics.localesVisited.push('ar');
    await collectMissingKeys();
    await pace(page, 500);

    // Sign in as Alice while in Arabic RTL so the FULL authenticated dashboard renders in Arabic RTL!
    await signInWithGoogle(page, 'alice@acme.test', { paceMs: 400 });
    await expect(page.locator('.user-email')).toHaveText('alice@acme.test');

    // Check if locale persisted across OAuth2 login (detecting UserDto preferred_locale unwrap_or_default bug!)
    const langAfterLogin = await page.locator('html').getAttribute('lang');
    const dirAfterLogin = await page.locator('html').getAttribute('dir');
    metrics.localePersistedAcrossOAuthLogin = langAfterLogin === 'ar' && dirAfterLogin === 'rtl';
    if (!metrics.localePersistedAcrossOAuthLogin) {
      metrics.findings = metrics.findings || [];
      metrics.findings.push(
        `BUG FOUND: Selecting locale "ar" on landing page was reset to lang="${langAfterLogin}" dir="${dirAfterLogin}" after OAuth2 sign-in! Root cause: UserDto in crates/distribuk-web/src/dto.rs:41 coerces preferred_locale: None -> Locale::En ("en"), and frontend/js/i18n/index.js:178 prioritizes userPref over explicit localStorage/cookie.`
      );
      // Switch to Arabic inside authenticated dashboard so we can still audit & capture Arabic RTL dashboard
      await page.locator('select.lang-select').first().selectOption('ar');
    }
    await expect(page.locator('html')).toHaveAttribute('lang', 'ar');
    await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');

    // Upload a real asset so Arabic RTL dashboard shows live table + quota + SHA-256
    await page.setInputFiles('#asset-file-input', path.join(fixturesDir, ALICE_DOC_NAME));
    await expect(page.locator('#assets-table-host')).toContainText(ALICE_DOC_NAME);
    await page.waitForTimeout(3200); // let upload queue row auto-clear for clean screenshot

    const rtlOverflow = await measureOverflow(page);
    const rtlAxe = await runAxe(page, 'dashboard-arabic-rtl');
    metrics.axeAudits.push(rtlAxe);
    metrics.arabicRtl = {
      lang: await page.locator('html').getAttribute('lang'),
      dir: await page.locator('html').getAttribute('dir'),
      overflow: rtlOverflow,
      axeViolations: rtlAxe.violationCount,
    };
    await collectMissingKeys();

    await dismissAllToasts(page);
    await page.evaluate(() => window.scrollTo(0, 0));
    await pace(page, 850);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '12-i18n-arabic-rtl.png'),
      fullPage: true,
    });

    // Switch cleanly back to English (en)
    await page.locator('select.lang-select').first().selectOption('en');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await expect(page.locator('html')).toHaveAttribute('dir', 'ltr');
    await collectMissingKeys();
    await pace(page, 400);

    // -------------------------------------------------------------------------
    // 3. ARIA Tablist Arrow-Key Keyboard Navigation + WCAG 2.2 AA/AAA Drawer
    // -------------------------------------------------------------------------
    await page.locator('#tab-assets').focus();
    await page.keyboard.press('ArrowRight');
    const afterArrowRight = await page.evaluate(() => ({
      activeId: document.activeElement?.id || null,
      ariaSelected: document.activeElement?.getAttribute('aria-selected') || null,
    }));
    await page.keyboard.press('ArrowLeft');
    const afterArrowLeft = await page.evaluate(() => ({
      activeId: document.activeElement?.id || null,
      ariaSelected: document.activeElement?.getAttribute('aria-selected') || null,
    }));
    metrics.keyboardNav.tablistArrows = { afterArrowRight, afterArrowLeft };
    expect(afterArrowRight.activeId).toBe('tab-shares');
    expect(afterArrowRight.ariaSelected).toBe('true');
    expect(afterArrowLeft.activeId).toBe('tab-assets');

    // Open Accessibility Preferences Drawer via Alt+A shortcut
    await page.keyboard.press('Alt+a');
    await expect(page.locator('#a11y-drawer')).toBeVisible();
    await pace(page, 450);

    // Enable High-Contrast AAA Mode
    await page.locator('#a11y-contrast-high').click();
    await expect(page.locator('html')).toHaveAttribute('data-contrast', 'high');
    await pace(page, 350);

    // Enable Text Scale 125% & verify 0px horizontal overflow
    await page.locator('#a11y-scale-125').click();
    await expect(page.locator('html')).toHaveAttribute('data-font-scale', '125');
    await pace(page, 350);
    metrics.textScale125Overflow = await measureOverflow(page);

    // Toggle Dyslexia-Friendly Reading Mode, Reduced Motion & Enhanced Focus Rings
    await page.locator('#a11y-dyslexia-toggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-dyslexia', 'true');
    await page.locator('#a11y-motion-toggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-motion', 'reduced');
    await page.locator('#a11y-focus-toggle').click();
    await expect(page.locator('html')).toHaveAttribute('data-focus-ring', 'enhanced');
    await pace(page, 450);

    // Run axe-core on High-Contrast AAA + open Accessibility Drawer
    const hcAxe = await runAxe(page, 'dashboard-high-contrast-a11y-drawer');
    metrics.axeAudits.push(hcAxe);
    metrics.a11yHighContrast = {
      contrast: await page.locator('html').getAttribute('data-contrast'),
      fontScale: await page.locator('html').getAttribute('data-font-scale'),
      dyslexia: await page.locator('html').getAttribute('data-dyslexia'),
      motion: await page.locator('html').getAttribute('data-motion'),
      focusRing: await page.locator('html').getAttribute('data-focus-ring'),
      axeViolations: hcAxe.violationCount,
    };

    await dismissAllToasts(page);
    await page.evaluate(() => {
      document.querySelectorAll('.drawer-body').forEach((el) => { el.scrollTop = 0; });
    });
    await pace(page, 850);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '15-accessibility-high-contrast.png'),
      fullPage: false,
    });

    // Reset Accessibility Preferences to defaults and close drawer
    await page.locator('#a11y-reset-btn').click();
    await expect(page.locator('html')).toHaveAttribute('data-contrast', 'default');
    await expect(page.locator('html')).toHaveAttribute('data-font-scale', '100');
    await expect(page.locator('html')).toHaveAttribute('data-dyslexia', 'false');
    await pace(page, 350);
    await page.locator('#a11y-done-btn').click();
    await expect(page.locator('#a11y-drawer')).toBeHidden();

    // -------------------------------------------------------------------------
    // 4. EU DSA Art. 16 / DMCA Abuse Reporting & Legal Footer
    // -------------------------------------------------------------------------
    await page.locator('#footer-link-abuse').scrollIntoViewIfNeeded();
    await pace(page, 350);
    await page.locator('#footer-link-abuse').click();

    let abuseModalOpened = false;
    try {
      await page.locator('#abuse-report-form').waitFor({ state: 'visible', timeout: 3000 });
      abuseModalOpened = true;
    } catch {
      metrics.findings = metrics.findings || [];
      metrics.findings.push(
        'BUG FOUND: Clicking #footer-link-abuse ("Report Abuse") threw ReferenceError: prefillUrl is not defined and failed to open Abuse Report modal! Root cause: frontend/js/compliance.js:1112 destructures parameter `abusePrefillUrl` but line 1142 passes `{ prefillUrl }`.'
      );
    }

    if (abuseModalOpened) {
      await pace(page, 350);
      await page.fill('#abuse-target-input', `${instance.baseUrl}/s/suspected-share-token-001`);
      await page.selectOption('#abuse-category-select', 'copyright');
      await page.fill('#abuse-desc-input', ABUSE_DESCRIPTION);
      await page.fill('#abuse-email-input', ABUSE_REPORTER_EMAIL);
      await pace(page, 450);
      await page.locator('#abuse-submit-btn').click();

      await expect(page.locator('#abuse-receipt-panel')).toBeVisible();
      const receiptId = (await page.locator('#abuse-receipt-panel .hash-copy-chip span').first().innerText()).trim();
      expect(receiptId.length).toBeGreaterThan(8);

      await dismissAllToasts(page);
      await pace(page, 900);
      await page.screenshot({
        path: path.join(PROOFS_SCREENSHOTS_DIR, '16-dsa-abuse-report.png'),
        fullPage: false,
      });
      await page.getByRole('button', { name: 'Done' }).click();

      const emailsAfterAbuse = await (await mainCtx.request.get(`${instance.baseUrl}/api/dev/emails`)).json();
      const abuseReceiptEmail = emailsAfterAbuse.emails.find(
        (e) => e.category === 'abuse_report_receipt' && e.to === ABUSE_REPORTER_EMAIL
      );
      expect(abuseReceiptEmail).toBeTruthy();
      expect(abuseReceiptEmail.text_body).toContain(receiptId);
      metrics.dsaAbuseReport = {
        receiptId,
        emailCaptured: Boolean(abuseReceiptEmail),
        openedFromFooter: true,
      };
    } else {
      // Still verify backend POST /api/compliance/abuse-reports so we test server-side encryption & email receipt
      const meData = await page.evaluate(async () => (await fetch('/api/me', { credentials: 'same-origin' })).json());
      const abuseApiRes = await mainCtx.request.post(`${instance.baseUrl}/api/compliance/abuse-reports`, {
        headers: { 'X-Distribuk-CSRF': '1', 'X-CSRF-Token': meData.csrf_token },
        data: {
          target_url_or_token: `${instance.baseUrl}/s/suspected-share-token-001`,
          category: 'copyright',
          description: ABUSE_DESCRIPTION,
          reporter_email: ABUSE_REPORTER_EMAIL,
        },
      });
      expect(abuseApiRes.status()).toBe(201);
      const abuseReceipt = await abuseApiRes.json();
      const emailsAfterAbuse = await (await mainCtx.request.get(`${instance.baseUrl}/api/dev/emails`)).json();
      const abuseReceiptEmail = emailsAfterAbuse.emails.find(
        (e) => e.category === 'abuse_report_receipt' && e.to === ABUSE_REPORTER_EMAIL
      );
      expect(abuseReceiptEmail).toBeTruthy();
      metrics.dsaAbuseReport = {
        receiptId: abuseReceipt.report_id,
        emailCaptured: Boolean(abuseReceiptEmail),
        openedFromFooter: false,
      };
    }

    // -------------------------------------------------------------------------
    // 5. DSAR Self-Service Privacy & Rights Center (#tab-privacy)
    // -------------------------------------------------------------------------
    await page.locator('#tab-privacy').click();
    await expect(page.locator('#privacy-summary-heading')).toBeVisible();
    await expect(page.locator('#privacy-rectify-heading')).toBeVisible();
    await expect(page.locator('#privacy-export-heading')).toBeVisible();
    await expect(page.locator('#privacy-consent-heading')).toBeVisible();
    await expect(page.locator('#privacy-erasure-heading')).toBeVisible();

    const privacyAxe = await runAxe(page, 'dashboard-privacy-dsar');
    metrics.axeAudits.push(privacyAxe);

    await dismissAllToasts(page);
    await page.evaluate(() => window.scrollTo(0, 0));
    await pace(page, 700);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '14-privacy-dsar-center.png'),
      fullPage: true,
    });

    // 5a. Right to Rectification (GDPR Art. 16)
    await page.fill('#dsar-display-name', 'Alice Vance (DPO)');
    await page.selectOption('#dsar-preferred-locale', 'en');
    await pace(page, 350);
    await page.locator('#dsar-rectify-save-btn').click();
    await expect(page.locator('#toast-region')).toContainText(/saved|updated/i);
    await pace(page, 400);

    const rectifyAuditRes = await mainCtx.request.get(`${instance.baseUrl}/api/audit?event_type=profile_rectified`);
    expect(rectifyAuditRes.ok()).toBe(true);
    const rectifyAudit = await rectifyAuditRes.json();
    expect(rectifyAudit.entries.length).toBeGreaterThanOrEqual(1);
    metrics.dsar.rectificationVerified = true;

    // 5b. Right of Access & Data Portability (GDPR Art. 15 & 20 — Signed JSON Export)
    const [exportDl] = await Promise.all([
      page.waitForEvent('download'),
      page.locator('#dsar-export-btn').click(),
    ]);
    expect(exportDl.suggestedFilename()).toBe('distribuk-personal-data-export.json');
    const exportPath = await exportDl.path();
    const exportJson = JSON.parse(fs.readFileSync(exportPath, 'utf8'));
    expect(exportJson.profile?.email).toBe('alice@acme.test');
    expect(exportJson.profile?.display_name).toBe('Alice Vance (DPO)');
    expect(Array.isArray(exportJson.assets)).toBe(true);
    expect(exportJson.assets.length).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(exportJson.shares)).toBe(true);
    expect(Array.isArray(exportJson.consents)).toBe(true);
    expect(Array.isArray(exportJson.audit_entries)).toBe(true);
    expect(typeof exportJson.ml_dsa_65_public_key_b64).toBe('string');
    expect(exportJson.ml_dsa_65_public_key_b64.length).toBeGreaterThan(100);
    expect(typeof exportJson.export_signature_b64).toBe('string');
    expect(exportJson.export_signature_b64.length).toBeGreaterThan(100);
    expect(typeof exportJson.payload_sha256).toBe('string');
    metrics.dsar.exportVerified = true;
    await pace(page, 450);

    // 5c. Consent Withdrawal (GDPR Art. 7(3))
    await page.locator('#dsar-withdraw-cookies-btn').scrollIntoViewIfNeeded();
    await page.locator('#dsar-withdraw-cookies-btn').click();
    await expect(page.locator('#toast-region')).toContainText(/withdrawn/i);
    await pace(page, 450);

    const withdrawAuditRes = await mainCtx.request.get(`${instance.baseUrl}/api/audit?event_type=consent_withdrawn`);
    expect(withdrawAuditRes.ok()).toBe(true);
    const withdrawAudit = await withdrawAuditRes.json();
    expect(withdrawAudit.entries.length).toBeGreaterThanOrEqual(1);
    metrics.dsar.consentWithdrawnVerified = true;

    await collectMissingKeys();

    // Close Alice's video context NOW so compliance-i18n-a11y-walkthrough.webm has ZERO idle freezes!
    metrics.errors.consoleErrors.push(...mainMon.consoleErrors);
    metrics.errors.pageErrors.push(...mainMon.pageErrors);
    metrics.errors.serverErrors.push(...mainMon.serverErrors);

    const complianceVideoPath = await page.video().path();
    const aliceStorageState = await mainCtx.storageState();
    await mainCtx.close();
    fs.copyFileSync(complianceVideoPath, path.join(PROOFS_VIDEOS_DIR, 'compliance-i18n-a11y-walkthrough.webm'));

    // =========================================================================
    // PHASE 2: Global Privacy Control (Sec-GPC: 1) & CCPA Do Not Sell Proof
    // =========================================================================
    const gpcCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      extraHTTPHeaders: { 'Sec-GPC': '1' },
    });
    const gpcPage = await gpcCtx.newPage();
    const gpcMon = attachErrorMonitors(gpcPage);

    await gpcPage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await pace(gpcPage, 300);

    const gpcCfg = await gpcPage.evaluate(async () => {
      const r = await fetch('/api/compliance/config', { credentials: 'same-origin' });
      return r.json();
    });
    expect(gpcCfg.gpc_detected).toBe(true);
    expect(gpcCfg.gpc_honored).toBe(true);

    // Banner suppressed automatically when GPC is active & footer badge shown
    await expect(gpcPage.locator('#consent-banner')).toBeHidden();
    await expect(gpcPage.locator('#footer-gpc-badge')).toBeVisible();
    await expect(gpcPage.locator('#footer-gpc-badge')).toContainText(/Global Privacy Control/i);

    // Verify non-essential consent switches cannot be enabled in Cookie Settings & live GPC banner renders
    await gpcPage.locator('#footer-link-cookie-settings').click();
    await expect(gpcPage.locator('#consent-modal-gpc-live-banner')).toBeVisible();
    await expect(gpcPage.locator('#consent-pref-checkbox')).toBeDisabled();
    await expect(gpcPage.locator('#consent-pref-checkbox')).not.toBeChecked();
    await expect(gpcPage.locator('#consent-diag-checkbox')).toBeDisabled();
    await expect(gpcPage.locator('#consent-diag-checkbox')).not.toBeChecked();
    await gpcPage.evaluate(() => {
      document.querySelectorAll('.modal-body, .modal-backdrop').forEach((el) => { el.scrollTop = 0; });
    });
    await pace(gpcPage, 250);
    await gpcPage.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '11-gpc-honored-ccpa.png'),
      fullPage: false,
    });
    const gpcModalAxe = await runAxe(gpcPage, 'gpc-cookie-preferences-modal');
    metrics.axeAudits.push(gpcModalAxe);
    await gpcPage.keyboard.press('Escape');

    // Open CCPA "Do Not Sell or Share" legal disclosure & verify live GPC banner + CCPA notice
    await gpcPage.locator('#footer-link-ccpa').click();
    await expect(gpcPage.locator('#legal-panel-privacy')).toBeVisible();
    await expect(gpcPage.locator('#legal-modal-gpc-live-banner')).toBeVisible();
    await expect(gpcPage.locator('#legal-panel-privacy')).toContainText(/Do Not Sell|CCPA|CPRA|never sells/i);

    const gpcAxe = await runAxe(gpcPage, 'gpc-ccpa-disclosure');
    metrics.axeAudits.push(gpcAxe);
    metrics.gpc = {
      gpcDetected: gpcCfg.gpc_detected,
      gpcHonored: gpcCfg.gpc_honored,
      bannerSuppressed: true,
      switchesLocked: true,
      consentModalLiveBannerVisible: true,
      legalModalLiveBannerVisible: true,
      axeViolations: gpcModalAxe.violationCount + gpcAxe.violationCount,
    };

    metrics.errors.consoleErrors.push(...gpcMon.consoleErrors);
    metrics.errors.pageErrors.push(...gpcMon.pageErrors);
    metrics.errors.serverErrors.push(...gpcMon.serverErrors);
    await gpcCtx.close();

    // =========================================================================
    // PHASE 3: Right to Erasure (GDPR Art. 17) on Dedicated Account bob@acme.test
    // =========================================================================
    const bobCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const bobPage = await bobCtx.newPage();
    const bobMon = attachErrorMonitors(bobPage);

    await bobPage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(bobPage);
    await signInWithGoogle(bobPage, 'bob@acme.test', { paceMs: 150 });
    await expect(bobPage.locator('.user-email')).toHaveText('bob@acme.test');

    const blobsBeforeBob = new Set(listFilesInSubdir(instance.dataDir, 'blobs'));
    await bobPage.setInputFiles('#asset-file-input', path.join(fixturesDir, BOB_ERASURE_DOC_NAME));
    await expect(bobPage.locator('#assets-table-host')).toContainText(BOB_ERASURE_DOC_NAME);

    const blobsAfterBob = listFilesInSubdir(instance.dataDir, 'blobs');
    const bobNewBlobs = blobsAfterBob.filter((f) => !blobsBeforeBob.has(f));
    expect(bobNewBlobs.length).toBe(1);
    const bobBlobAbsPath = path.join(instance.dataDir, bobNewBlobs[0]);
    expect(fs.existsSync(bobBlobAbsPath)).toBe(true);

    // Bob creates a share for his file
    const bobRow = bobPage.locator('#assets-table-host tbody tr', { hasText: BOB_ERASURE_DOC_NAME });
    await bobRow.getByRole('button', { name: 'Share' }).click();
    await bobPage.locator('button[form="create-share-form"]').click();
    await expect(bobPage.locator('#qr-share-url')).toBeVisible();
    await bobPage.getByRole('button', { name: 'Done' }).click();

    // Bob opens Privacy & Rights tab -> Delete My Account & All Assets
    await bobPage.locator('#tab-privacy').click();
    await bobPage.locator('#dsar-open-erasure-btn').click();
    await expect(bobPage.locator('#dsar-erasure-confirm-email')).toBeVisible();
    await bobPage.fill('#dsar-erasure-confirm-email', 'bob@acme.test');
    await bobPage.fill('#dsar-erasure-reason', 'Exercising GDPR Art. 17 right to erasure');
    await bobPage.locator('#dsar-erasure-confirm-btn').click();

    // Bob is signed out cleanly with erasure confirmation banner on Landing page!
    await expect(bobPage.locator('#landing-h1')).toBeVisible();
    await expect(bobPage.locator('.landing-hero-copy .inline-alert-success[role="status"]')).toBeVisible();

    // Verify Bob's encrypted blob file on disk was physically DELETED!
    expect(fs.existsSync(bobBlobAbsPath)).toBe(false);

    metrics.errors.consoleErrors.push(...bobMon.consoleErrors);
    metrics.errors.pageErrors.push(...bobMon.pageErrors);
    metrics.errors.serverErrors.push(...bobMon.serverErrors);
    await bobCtx.close();

    // Alice (Admin) opens Audit Log -> clicks Re-Verify Chain -> verifies ML-DSA-65 chain STILL VALID with Personal Data Erased!
    const aliceAuditCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      storageState: aliceStorageState,
    });
    const aliceAuditPage = await aliceAuditCtx.newPage();
    const aliceAuditMon = attachErrorMonitors(aliceAuditPage);

    await aliceAuditPage.goto(`${instance.baseUrl}/#audit`, { waitUntil: 'networkidle' });
    await aliceAuditPage.locator('#tab-audit').click();
    await aliceAuditPage.getByRole('button', { name: 'Re-Verify Chain' }).click();
    await expect(aliceAuditPage.locator('.verify-banner')).toContainText('Audit Chain Verified');
    await expect(aliceAuditPage.locator('.verify-banner')).toContainText('ML-DSA-65');
    await expect(aliceAuditPage.locator('.audit-table')).toContainText('Personal Data Erased');

    const postErasureVerify = await (await aliceAuditCtx.request.get(`${instance.baseUrl}/api/audit/verify`)).json();
    expect(postErasureVerify.valid).toBe(true);
    metrics.dsar.erasureVerified = true;
    metrics.dsar.postErasureAuditValid = postErasureVerify.valid;
    metrics.dsar.postErasureEntriesVerified = postErasureVerify.entries_verified;

    metrics.errors.consoleErrors.push(...aliceAuditMon.consoleErrors);
    metrics.errors.pageErrors.push(...aliceAuditMon.pageErrors);
    metrics.errors.serverErrors.push(...aliceAuditMon.serverErrors);
    await aliceAuditCtx.close();

    // =========================================================================
    // PHASE 4: Disk Encryption-at-Rest Audit on New Compliance Files
    // =========================================================================
    const consentFiles = listFilesInSubdir(instance.dataDir, 'consents').filter((f) => f.endsWith('.consent.enc'));
    const abuseFiles = listFilesInSubdir(instance.dataDir, 'abuse_reports').filter((f) => f.endsWith('.report.enc'));
    const diskAudit = inspectDiskEncryption(instance.dataDir, [
      'alice@acme.test',
      'bob@acme.test',
      ABUSE_REPORTER_EMAIL,
      ABUSE_DESC_MARKER,
      BOB_ERASURE_SECRET_MARKER,
      BOB_ERASURE_DOC_NAME,
    ]);
    metrics.diskAudit = {
      ...diskAudit,
      consentEncFiles: consentFiles.length,
      abuseReportEncFiles: abuseFiles.length,
    };

    const totalAxeViolations = metrics.axeAudits.reduce((sum, a) => sum + a.violationCount, 0);
    metrics.summary = {
      totalAxeViolations,
      missingI18nKeyCount: metrics.missingI18nKeys.length,
      localesVerified: metrics.localesVisited.length,
      rtlOverflow: metrics.arabicRtl?.overflow?.hasHorizontalOverflow ?? true,
      textScale125Overflow: metrics.textScale125Overflow?.hasHorizontalOverflow ?? true,
      cmpEqualProminencePassed:
        metrics.cmpEqualProminence.heightDiffPx <= 2 && metrics.cmpEqualProminence.bothAtLeast44px,
      gpcHonored: Boolean(metrics.gpc?.gpcDetected && metrics.gpc?.gpcHonored),
      dsarAllPassed: Boolean(
        metrics.dsar.rectificationVerified &&
        metrics.dsar.exportVerified &&
        metrics.dsar.consentWithdrawnVerified &&
        metrics.dsar.erasureVerified &&
        metrics.dsar.postErasureAuditValid
      ),
      consentEncFiles: consentFiles.length,
      abuseReportEncFiles: abuseFiles.length,
      plaintextLeaks: diskAudit.plaintextLeaks.length,
      dbFiles: diskAudit.dbFiles.length,
      consoleErrorCount: metrics.errors.consoleErrors.length,
      pageErrorCount: metrics.errors.pageErrors.length,
      serverErrorCount: metrics.errors.serverErrors.length,
    };

    fs.writeFileSync(
      path.join(PROOFS_DIR, 'compliance-a11y-metrics.json'),
      JSON.stringify(metrics, null, 2),
      'utf8'
    );
    console.log('COMPLIANCE_A11Y_SUMMARY:', JSON.stringify(metrics.summary, null, 2));

    // Strict assertions
    expect(metrics.errors.consoleErrors, 'Console errors').toEqual([]);
    expect(metrics.errors.pageErrors, 'Uncaught page errors').toEqual([]);
    expect(metrics.errors.serverErrors, '5xx server errors').toEqual([]);
    expect(metrics.missingI18nKeys, 'Missing i18n keys across all 6 locales').toEqual([]);
    expect(metrics.arabicRtl.overflow.hasHorizontalOverflow, 'Arabic RTL horizontal overflow').toBe(false);
    expect(metrics.textScale125Overflow.hasHorizontalOverflow, '125% text scale horizontal overflow').toBe(false);
    expect(totalAxeViolations, `WCAG axe-core violations: ${JSON.stringify(metrics.axeAudits.filter((a) => a.violationCount > 0))}`).toBe(0);
    expect(consentFiles.length, 'Encrypted consent files on disk').toBeGreaterThanOrEqual(1);
    expect(abuseFiles.length, 'Encrypted abuse report files on disk').toBeGreaterThanOrEqual(1);
    expect(diskAudit.dbFiles, 'Zero DB files').toEqual([]);
    expect(diskAudit.badMagic, 'All .enc files must start with DSTB').toEqual([]);
    expect(diskAudit.plaintextLeaks, 'Zero plaintext leaks on disk').toEqual([]);
    if (metrics.findings && metrics.findings.length > 0) {
      console.log('COMPLIANCE_QA_FINDINGS:\n' + metrics.findings.map((f, i) => `  ${i + 1}. ${f}`).join('\n'));
    }
    expect(metrics.findings || [], (metrics.findings || []).join('\n')).toEqual([]);
  });
});
