import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import AdmZip from 'adm-zip';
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
  inspectDiskEncryption,
} from '../helpers/harness.mjs';

const FILE_FILENAME = 'release-checklist.txt';
const FILE_SECRET = 'FILE_UPLOAD_TOP_SECRET_MARKER_741852963';
const FILE_CONTENT = `Distribuk File Asset Verification\nSecret: ${FILE_SECRET}\nLine 3: café · 日本語 · 🔐\n`;
const FILE_BUF = Buffer.from(FILE_CONTENT, 'utf8');
const FILE_SHA256 = crypto.createHash('sha256').update(FILE_BUF).digest('hex');

const PASTE_SECRET = 'PASTE_TEXT_PQ_VAULT_SECRET_963852741';
const PASTE_MD_CONTENT = [
  '# Incident Runbook — PQ Vault',
  '',
  `- Secret token: ${PASTE_SECRET}`,
  '- Multilingual UTF-8: café, über, señor, 日本語, مرحبا 🔐🚀',
  '- XSS escape probe: <script>window.__xssTriggered=true</script>',
  '',
  '```yaml',
  'encryption: ML-KEM-1024+X25519+AES-256-GCM',
  '```',
  '',
].join('\n');
const PASTE_MD_BUF = Buffer.from(PASTE_MD_CONTENT, 'utf8');
const PASTE_MD_SHA256 = crypto.createHash('sha256').update(PASTE_MD_BUF).digest('hex');

const PASTE_JSON_SECRET = 'PASTE_JSON_FALLBACK_MARKER_314159';
const PASTE_JSON_CONTENT = JSON.stringify(
  {
    service: 'distribuk',
    marker: PASTE_JSON_SECRET,
    formula: 'λ→∞',
  },
  null,
  2
);
const PASTE_JSON_BUF = Buffer.from(PASTE_JSON_CONTENT, 'utf8');
const PASTE_JSON_SHA256 = crypto.createHash('sha256').update(PASTE_JSON_BUF).digest('hex');

const SHARE_PASSPHRASE = 'HybridVault2026!';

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

async function measurePasteUxConformance(page) {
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

    // Bounding-box collision check across visible topbar elements
    const topbarCollisions = [];
    const topbarInner = document.querySelector('.topbar-inner');
    if (topbarInner) {
      const topbarItems = Array.from(
        topbarInner.querySelectorAll('.brand-lockup, .topbar-pq-pill, .quota-pill-btn, .lang-select, .a11y-trigger-btn, .user-chip, .topbar-signout-btn')
      )
        .filter((el) => {
          const st = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          return st.display !== 'none' && st.visibility !== 'hidden' && !el.closest('[hidden]') && r.width > 0 && r.height > 0;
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
            topbarCollisions.push({ a: a.label, b: b.label, overlapX: Math.round(overlapX), overlapY: Math.round(overlapY) });
          }
        }
      }
    }

    // Internal .table-wrap horizontal clipping check (especially at 125%/150% scale)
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

function scanEncFilesForUtf8Needles(dataDir, needles) {
  const leaks = [];
  const walk = (dir) => {
    if (!fs.existsSync(dir)) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && entry.name.endsWith('.enc')) {
        const buf = fs.readFileSync(full);
        for (const needle of needles) {
          if (buf.includes(Buffer.from(needle, 'utf8'))) {
            leaks.push({ file: path.relative(dataDir, full), needle });
          }
        }
      }
    }
  };
  walk(dataDir);
  return leaks;
}

test.describe.serial('08 · Dual File + Paste-Text Asset Journeys & UI Design Conformance', () => {
  let oauth;
  let instance;
  let fixturesDir;
  const portalAudits = [];

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'paste-text-and-file',
      oauth,
      quotas: {
        maxSingleAssetBytes: 65536, // 64 KiB
        maxGroupBytes: 131072, // 128 KiB
        defaultUserQuotaBytes: 196608, // 192 KiB
      },
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `paste-fixtures-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.writeFileSync(path.join(fixturesDir, FILE_FILENAME), FILE_BUF);
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) {
      fs.rmSync(fixturesDir, { recursive: true, force: true });
    }
  });

  test('proves complete File + Paste-Text journeys, combined Group ZIP share, validation/quota guards, audit chain & PQ disk encryption', async ({
    browser,
  }) => {
    const aliceCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: true,
    });
    const alicePage = await aliceCtx.newPage();
    const monitors = attachErrorMonitors(alicePage);

    try {
      // 1. OAuth2 sign-in
      await alicePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(alicePage);
      await signInWithGoogle(alicePage, 'alice@acme.test', { paceMs: 120 });
      await expect(alicePage.locator('.user-email')).toHaveText('alice@acme.test');

      const meRes = await alicePage.request.get(`${instance.baseUrl}/api/me`);
      expect(meRes.status()).toBe(200);
      const csrfToken = (await meRes.json()).csrf_token;
      expect(csrfToken.length).toBeGreaterThan(10);

      // 2. Journey A — File Asset Upload, Owner Download & Single-File Share
      await expect(alicePage.locator('#ingest-tab-files')).toHaveAttribute('aria-selected', 'true');
      const fileUploadRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets')
      );
      await alicePage.setInputFiles('#asset-file-input', path.join(fixturesDir, FILE_FILENAME));
      const fileUploadResp = await fileUploadRespPromise;
      expect(fileUploadResp.status()).toBe(201);
      const fileAsset = await fileUploadResp.json();
      expect(fileAsset.filename).toBe(FILE_FILENAME);
      expect(fileAsset.size_bytes).toBe(FILE_BUF.length);
      expect(fileAsset.sha256).toBe(FILE_SHA256);

      const fileRow = alicePage.locator('#assets-table-host tbody tr', { hasText: FILE_FILENAME });
      await expect(fileRow).toBeVisible();

      // Owner download of File Asset
      const [fileDl, fileDlResp] = await Promise.all([
        alicePage.waitForEvent('download'),
        alicePage.waitForResponse((r) => r.url().endsWith(`/api/assets/${fileAsset.id}/download`)),
        fileRow.locator(`button[aria-label="Download ${FILE_FILENAME}"]`).click(),
      ]);
      expect(fileDlResp.status()).toBe(200);
      expect(fileDlResp.headers()['x-content-sha256']).toBe(FILE_SHA256);
      expect(fileDlResp.headers()['x-content-type-options']).toBe('nosniff');
      expect(fileDlResp.headers()['cache-control']).toBe('no-store');
      expect(fileDlResp.headers()['content-disposition']).toContain('attachment;');
      const downloadedFileBuf = fs.readFileSync(await fileDl.path());
      expect(downloadedFileBuf.equals(FILE_BUF)).toBe(true);

      // Share single file asset & verify recipient download
      await fileRow.getByRole('button', { name: 'Share' }).click();
      await alicePage.locator('button[form="create-share-form"]').click();
      const singleFileShareUrl = await alicePage.locator('#qr-share-url').inputValue();
      await alicePage.getByRole('button', { name: 'Done' }).click();

      const recipSingleCtx = await browser.newContext({ acceptDownloads: true });
      const recipSinglePage = await recipSingleCtx.newPage();
      try {
        await recipSinglePage.goto(singleFileShareUrl, { waitUntil: 'networkidle' });
        await dismissConsentBannerIfVisible(recipSinglePage);
        const [recipFileDl] = await Promise.all([
          recipSinglePage.waitForEvent('download'),
          recipSinglePage.getByRole('button', { name: /^Download/ }).first().click(),
        ]);
        expect(fs.readFileSync(await recipFileDl.path()).equals(FILE_BUF)).toBe(true);
      } finally {
        await recipSingleCtx.close();
      }

      // 3. Journey B — Paste Text Asset (Mode Switch, UTF-8 Markdown + Unicode + XSS Probe)
      await alicePage.locator('#ingest-tab-paste').click();
      await expect(alicePage.locator('#ingest-tab-paste')).toHaveAttribute('aria-selected', 'true');
      await expect(alicePage.locator('#ingest-panel-paste')).toBeVisible();

      // Empty text guard: Submit button starts disabled
      await expect(alicePage.locator('#paste-submit-btn')).toBeDisabled();

      // Fill multi-byte UTF-8 Markdown content and verify live UTF-8 byte counter > char length
      expect(PASTE_MD_BUF.length).toBeGreaterThan(PASTE_MD_CONTENT.length);
      await alicePage.locator('#paste-text-input').fill(PASTE_MD_CONTENT);
      await expect(alicePage.locator('#paste-text-meta')).toContainText(`${PASTE_MD_BUF.length} B`);
      await expect(alicePage.locator('#paste-submit-btn')).toBeEnabled();

      // Select Markdown format and enter bare filename (auto-appends .md on backend)
      await alicePage.locator('#paste-format-select').selectOption('md');
      await alicePage.locator('#paste-filename-input').fill('incident-runbook');

      const pasteMdRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets/text')
      );
      await alicePage.locator('#paste-submit-btn').click();
      const pasteMdResp = await pasteMdRespPromise;
      expect(pasteMdResp.status()).toBe(201);
      const pasteMdAsset = await pasteMdResp.json();
      expect(pasteMdAsset.filename).toBe('incident-runbook.md');
      expect(pasteMdAsset.content_type).toBe('text/markdown');
      expect(pasteMdAsset.size_bytes).toBe(PASTE_MD_BUF.length);
      expect(pasteMdAsset.sha256).toBe(PASTE_MD_SHA256);

      // Verify table row, MIME badge, and zero XSS execution
      const pasteMdRow = alicePage.locator('#assets-table-host tbody tr', {
        hasText: 'incident-runbook.md',
      });
      await expect(pasteMdRow).toBeVisible();
      await expect(pasteMdRow).toContainText('text/markdown');
      expect(await alicePage.evaluate(() => window.__xssTriggered)).toBeUndefined();

      // Owner download of Pasted Markdown Asset + strict security headers
      const [pasteMdDl, pasteMdDlResp] = await Promise.all([
        alicePage.waitForEvent('download'),
        alicePage.waitForResponse((r) => r.url().endsWith(`/api/assets/${pasteMdAsset.id}/download`)),
        pasteMdRow.locator('button[aria-label="Download incident-runbook.md"]').click(),
      ]);
      expect(pasteMdDlResp.status()).toBe(200);
      expect(pasteMdDlResp.headers()['x-content-sha256']).toBe(PASTE_MD_SHA256);
      expect(pasteMdDlResp.headers()['content-type']).toMatch(/^text\/markdown/i);
      expect(pasteMdDlResp.headers()['content-disposition']).toContain('attachment;');
      expect(pasteMdDlResp.headers()['content-disposition']).toContain('incident-runbook.md');
      expect(pasteMdDlResp.headers()['x-content-type-options']).toBe('nosniff');
      expect(pasteMdDlResp.headers()['cache-control']).toBe('no-store');
      expect(fs.readFileSync(await pasteMdDl.path()).equals(PASTE_MD_BUF)).toBe(true);

      // 4. Default Filename Fallback + JSON Format
      await alicePage.locator('#paste-format-select').selectOption('json');
      await alicePage.locator('#paste-filename-input').fill('');
      await alicePage.locator('#paste-text-input').fill(PASTE_JSON_CONTENT);
      const pasteJsonRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets/text')
      );
      await alicePage.locator('#paste-submit-btn').click();
      const pasteJsonResp = await pasteJsonRespPromise;
      expect(pasteJsonResp.status()).toBe(201);
      const pasteJsonAsset = await pasteJsonResp.json();
      expect(pasteJsonAsset.filename).toMatch(/^note-\d{8}-\d{6}\.json$/);
      expect(pasteJsonAsset.content_type).toBe('application/json');
      expect(pasteJsonAsset.size_bytes).toBe(PASTE_JSON_BUF.length);
      expect(pasteJsonAsset.sha256).toBe(PASTE_JSON_SHA256);

      const pasteJsonRow = alicePage.locator('#assets-table-host tbody tr', {
        hasText: pasteJsonAsset.filename,
      });
      await expect(pasteJsonRow).toBeVisible();
      const [pasteJsonDl, pasteJsonDlResp] = await Promise.all([
        alicePage.waitForEvent('download'),
        alicePage.waitForResponse((r) =>
          r.url().endsWith(`/api/assets/${pasteJsonAsset.id}/download`)
        ),
        pasteJsonRow
          .locator(`button[aria-label="Download ${pasteJsonAsset.filename}"]`)
          .click(),
      ]);
      expect(pasteJsonDlResp.headers()['content-type']).toMatch(/^application\/json/i);
      expect(fs.readFileSync(await pasteJsonDl.path()).equals(PASTE_JSON_BUF)).toBe(true);

      // 5. Journey C — Combined Group (File + Pasted Text) + Passphrase Share + ZIP Verification
      await alicePage.getByRole('button', { name: 'Create Group' }).click();
      await alicePage.locator('#group-name-input').fill('Hybrid File + Paste Pack');
      await alicePage
        .locator('.asset-picker-row', { hasText: FILE_FILENAME })
        .locator('input[type="checkbox"]')
        .check();
      await alicePage
        .locator('.asset-picker-row', { hasText: 'incident-runbook.md' })
        .locator('input[type="checkbox"]')
        .check();
      await alicePage.locator('button[form="group-modal-form"]').click();

      const groupCard = alicePage.locator('.group-card', { hasText: 'Hybrid File + Paste Pack' });
      await expect(groupCard).toBeVisible();
      await expect(groupCard).toContainText('2 files');

      await groupCard.getByRole('button', { name: 'Share Group' }).click();
      await alicePage.locator('#share-title-input').fill('Hybrid File + Paste Bundle');
      await alicePage.locator('label[for="share-use-passphrase"]').click();
      await alicePage.locator('#share-passphrase-input').fill(SHARE_PASSPHRASE);
      await alicePage.locator('#share-max-dl').fill('2');
      await alicePage.locator('button[form="create-share-form"]').click();
      const groupShareUrl = await alicePage.locator('#qr-share-url').inputValue();
      await alicePage.getByRole('button', { name: 'Done' }).click();

      const recipGroupCtx = await browser.newContext({
        viewport: { width: 1280, height: 860 },
        acceptDownloads: true,
      });
      const recipGroupPage = await recipGroupCtx.newPage();
      try {
        await recipGroupPage.goto(groupShareUrl, { waitUntil: 'networkidle' });
        await dismissConsentBannerIfVisible(recipGroupPage);
        await recipGroupPage.locator('#portal-passphrase-input').fill(SHARE_PASSPHRASE);
        await recipGroupPage.getByRole('button', { name: 'Unlock Share' }).click();

        await expect(recipGroupPage.locator('.portal-file-list')).toContainText(FILE_FILENAME);
        await expect(recipGroupPage.locator('.portal-file-list')).toContainText(
          'incident-runbook.md'
        );
        await dismissAllToasts(recipGroupPage);
        const portalAxe = await new AxeBuilder({ page: recipGroupPage })
          .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
          .analyze();
        const portalUx = await measurePasteUxConformance(recipGroupPage);
        portalAudits.push({
          label: 'hybrid-group-recipient-portal-1280',
          viewport: recipGroupPage.viewportSize(),
          axeViolations: portalAxe.violations.map((v) => ({
            id: v.id,
            impact: v.impact,
            nodes: v.nodes.length,
          })),
          overflow: portalUx.overflow,
          typography: portalUx.typography,
          checkedTargets: portalUx.checkedTargets,
          smallTargets: portalUx.smallTargets,
          topbarCollisions: portalUx.topbarCollisions,
          tableWrapOverflows: portalUx.tableWrapOverflows,
          missingI18nKeys: portalUx.missingI18nKeys,
          screenshot: '30-hybrid-group-recipient-portal.png',
        });
        await recipGroupPage.screenshot({
          path: path.join(PROOFS_SCREENSHOTS_DIR, '30-hybrid-group-recipient-portal.png'),
          fullPage: true,
        });

        // Verify per-file recipient download of the pasted Markdown asset directly from the portal
        const pastedPortalRow = recipGroupPage.locator('.portal-file-row', {
          hasText: 'incident-runbook.md',
        });
        const [pastedRecipDl] = await Promise.all([
          recipGroupPage.waitForEvent('download'),
          pastedPortalRow.getByRole('button', { name: /Download/i }).click(),
        ]);
        expect(fs.readFileSync(await pastedRecipDl.path()).equals(PASTE_MD_BUF)).toBe(true);

        // Verify combined ZIP bundle download containing BOTH the uploaded file and pasted Markdown asset
        const [zipDl] = await Promise.all([
          recipGroupPage.waitForEvent('download'),
          recipGroupPage.getByRole('button', { name: /Download All/i }).click(),
        ]);
        const zip = new AdmZip(await zipDl.path());
        const names = zip
          .getEntries()
          .map((e) => e.entryName)
          .sort();
        expect(names).toEqual(['incident-runbook.md', FILE_FILENAME]);
        expect(zip.readFile(FILE_FILENAME).equals(FILE_BUF)).toBe(true);
        expect(zip.readFile('incident-runbook.md').equals(PASTE_MD_BUF)).toBe(true);
      } finally {
        await recipGroupCtx.close();
      }

      // 5b. Interactive Paste-Text UI Flows: Clear button, Live Quota Alert, Disallowed Filename Guard,
      //     Direct Destination Group Assignment via Ctrl/Cmd+Enter, and Switching Back to Upload Files
      await alicePage.locator('#ingest-tab-paste').click();

      // Client-side disallowed active-web filename guard (evil.html -> aria-invalid on filename input)
      await alicePage.locator('#paste-filename-input').fill('evil.html');
      await alicePage.locator('#paste-text-input').fill('safe content');
      await expect(alicePage.locator('#paste-quota-alert')).toBeVisible();
      await expect(alicePage.locator('#paste-filename-input')).toHaveAttribute('aria-invalid', 'true');
      await expect(alicePage.locator('#paste-submit-btn')).toBeDisabled();

      // Clear button resets inputs, live stats, alerts, disables submit & clear, and focuses textarea
      await alicePage.locator('#paste-clear-btn').click();
      await expect(alicePage.locator('#paste-filename-input')).toHaveValue('');
      await expect(alicePage.locator('#paste-text-input')).toHaveValue('');
      await expect(alicePage.locator('#paste-text-meta')).toContainText('0 B');
      await expect(alicePage.locator('#paste-quota-alert')).toBeHidden();
      await expect(alicePage.locator('#paste-submit-btn')).toBeDisabled();
      await expect(alicePage.locator('#paste-clear-btn')).toBeDisabled();
      await expect(alicePage.locator('#paste-text-input')).toBeFocused();

      // Client-side live multi-byte UTF-8 quota alert (20,000 emojis = 80,000 B > 64 KiB single limit)
      await alicePage.locator('#paste-text-input').fill('🔐'.repeat(20_000));
      await expect(alicePage.locator('#paste-quota-alert')).toBeVisible();
      await expect(alicePage.locator('#paste-text-meta')).toHaveClass(/is-over-limit/);
      await expect(alicePage.locator('#paste-text-input')).toHaveAttribute('aria-invalid', 'true');
      await expect(alicePage.locator('#paste-submit-btn')).toBeDisabled();
      await alicePage.locator('#paste-clear-btn').click();

      // Paste text directly into Destination Group (#paste-group-select) using Ctrl/Cmd+Enter shortcut
      const targetGroupValue = await alicePage
        .locator('#paste-group-select option', { hasText: 'Hybrid File + Paste Pack' })
        .getAttribute('value');
      expect(targetGroupValue).toBeTruthy();
      await alicePage.locator('#paste-group-select').selectOption(targetGroupValue);
      await alicePage.locator('#paste-format-select').selectOption('yaml');
      await alicePage.locator('#paste-filename-input').fill('deploy-env');
      const yamlContent = 'service: distribuk\npq_kem: ML-KEM-1024\n';
      await alicePage.locator('#paste-text-input').fill(yamlContent);

      const directGroupPasteRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets/text')
      );
      await alicePage.locator('#paste-text-input').press('ControlOrMeta+Enter');
      const directGroupPasteResp = await directGroupPasteRespPromise;
      expect(directGroupPasteResp.status()).toBe(201);
      const directGroupAsset = await directGroupPasteResp.json();
      expect(directGroupAsset.filename).toBe('deploy-env.yaml');
      expect(directGroupAsset.content_type).toBe('text/yaml');
      expect(directGroupAsset.group_id).toBe(targetGroupValue);
      await expect(
        alicePage.locator('#assets-table-host tbody tr', { hasText: 'deploy-env.yaml' })
      ).toContainText('Hybrid File + Paste Pack');
      await expect(groupCard).toContainText('3 files');

      // Reset destination group back to standalone, switch back to Upload Files, and upload a second file
      await alicePage.locator('#paste-group-select').selectOption('');
      await alicePage.locator('#ingest-tab-files').click();
      await expect(alicePage.locator('#ingest-panel-files')).toBeVisible();
      const secondFileName = 'post-paste-file.txt';
      const secondFilePath = path.join(fixturesDir, secondFileName);
      fs.writeFileSync(secondFilePath, 'Uploaded cleanly after switching back from Paste Text.\n');
      const secondFileRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets')
      );
      await alicePage.setInputFiles('#asset-file-input', secondFilePath);
      const secondFileResp = await secondFileRespPromise;
      expect(secondFileResp.status()).toBe(201);
      await expect(
        alicePage.locator('#assets-table-host tbody tr', { hasText: secondFileName })
      ).toBeVisible();

      // 6. API Security, Validation & UTF-8 Quota Edge Cases
      const apiHeaders = {
        'X-Distribuk-CSRF': '1',
        'X-CSRF-Token': csrfToken,
        Origin: instance.baseUrl,
        'Content-Type': 'application/json',
      };

      // Missing CSRF token -> 403
      const noCsrfRes = await alicePage.request.post(`${instance.baseUrl}/api/assets/text`, {
        headers: { 'X-Distribuk-CSRF': '1', 'Content-Type': 'application/json' },
        data: { content: 'blocked' },
      });
      expect(noCsrfRes.status()).toBe(403);

      // Empty text -> 400 VALIDATION_ERROR
      const emptyRes = await alicePage.request.post(`${instance.baseUrl}/api/assets/text`, {
        headers: apiHeaders,
        data: { content: '' },
      });
      expect(emptyRes.status()).toBe(400);
      expect((await emptyRes.json()).error.code).toBe('VALIDATION_ERROR');

      // Multi-byte UTF-8 quota trap: 20,000 emoji chars = 80,000 UTF-8 bytes > 64 KiB single limit -> 413
      const oversizedEmojiRes = await alicePage.request.post(`${instance.baseUrl}/api/assets/text`, {
        headers: apiHeaders,
        data: { filename: 'too-big.txt', content: '🔐'.repeat(20_000) },
      });
      expect(oversizedEmojiRes.status()).toBe(413);
      expect((await oversizedEmojiRes.json()).error.code).toBe('SINGLE_ASSET_TOO_LARGE');

      // Disallowed MIME types & active-web extensions -> 400 VALIDATION_ERROR
      for (const badReq of [
        { content: '<script>alert(1)</script>', content_type: 'text/html' },
        { content: '<svg/>', content_type: 'image/svg+xml' },
        { content: 'alert(1)', content_type: 'application/javascript' },
        { content: 'hi', filename: 'evil.html', content_type: 'text/plain' },
        { content: 'hi', filename: '../../..', content_type: 'text/plain' },
      ]) {
        const res = await alicePage.request.post(`${instance.baseUrl}/api/assets/text`, {
          headers: apiHeaders,
          data: badReq,
        });
        expect(res.status()).toBe(400);
        expect((await res.json()).error.code).toBe('VALIDATION_ERROR');
      }

      // Path traversal filename with safe basename is sanitized cleanly (zero / or ..), then removed
      // so the attack-probe artifact does not clutter visual proof screenshots.
      const travRes = await alicePage.request.post(`${instance.baseUrl}/api/assets/text`, {
        headers: apiHeaders,
        data: { filename: '../../../etc/passwd.txt', content: 'sanitized content' },
      });
      expect(travRes.status()).toBe(201);
      const travAsset = await travRes.json();
      expect(travAsset.filename).toBe('passwd.txt');
      const delTravRes = await alicePage.request.delete(
        `${instance.baseUrl}/api/assets/${travAsset.id}`,
        { headers: apiHeaders }
      );
      expect(delTravRes.status()).toBe(204);

      // 7. Tamper-Evident Audit Chain Proof
      const verifyRes = await alicePage.request.get(`${instance.baseUrl}/api/audit/verify`);
      expect(verifyRes.status()).toBe(200);
      const verifyJson = await verifyRes.json();
      expect(verifyJson.valid).toBe(true);

      const auditListRes = await alicePage.request.get(
        `${instance.baseUrl}/api/audit?event_type=asset_uploaded&limit=50`
      );
      expect(auditListRes.status()).toBe(200);
      const uploadedTargets = (await auditListRes.json()).entries.map((e) => e.target_id);
      expect(uploadedTargets).toContain(fileAsset.id);
      expect(uploadedTargets).toContain(pasteMdAsset.id);
      expect(uploadedTargets).toContain(pasteJsonAsset.id);

      // 8. PQ Disk Encryption-at-Rest Proof (zero DB files, 100% DSTB magic, zero plaintext leaks)
      const diskAudit = inspectDiskEncryption(instance.dataDir, [
        FILE_SECRET,
        PASTE_SECRET,
        PASTE_JSON_SECRET,
        FILE_FILENAME,
        'incident-runbook.md',
        'alice@acme.test',
        SHARE_PASSPHRASE,
      ]);
      expect(diskAudit.dbFiles).toEqual([]);
      expect(diskAudit.encFileCount).toBeGreaterThan(0);
      expect(diskAudit.badMagic).toEqual([]);
      expect(diskAudit.plaintextLeaks).toEqual([]);

      const utf8Leaks = scanEncFilesForUtf8Needles(instance.dataDir, ['日本語', 'مرحبا', 'λ→∞']);
      expect(utf8Leaks).toEqual([]);

      expect(monitors.pageErrors).toEqual([]);
      expect(monitors.serverErrors).toEqual([]);
      expect(monitors.consoleErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
    }
  });

  test('proves UI design conformance, WCAG 2.1/2.2 AA/AAA, 6-locale i18n, RTL mirroring & visual proofs', async ({
    browser,
  }) => {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const monitors = attachErrorMonitors(page);
    const audits = [];

    try {
      await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(page);
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 120 });

      // Verify WAI-ARIA keyboard navigation on scoped #ingest-mode-tablist (does not affect #tab-assets)
      await page.locator('#ingest-tab-files').focus();
      await page.keyboard.press('ArrowRight');
      await expect(page.locator('#ingest-tab-paste')).toBeFocused();
      await expect(page.locator('#ingest-tab-paste')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#ingest-panel-paste')).toBeVisible();
      await expect(page.locator('#tab-assets')).toHaveAttribute('aria-selected', 'true');

      await page.keyboard.press('ArrowLeft');
      await expect(page.locator('#ingest-tab-files')).toBeFocused();
      await expect(page.locator('#ingest-tab-files')).toHaveAttribute('aria-selected', 'true');

      // Switch to Paste Text mode and populate realistic UTF-8 sample text for visual proofs
      await page.locator('#ingest-tab-paste').click();
      await page.locator('#paste-format-select').selectOption('md');
      await page.locator('#paste-filename-input').fill('pq-key-rotation-notes.md');
      await page.locator('#paste-text-input').fill(PASTE_MD_CONTENT);
      await expect(page.locator('#paste-text-meta')).toContainText(`${PASTE_MD_BUF.length} B`);

      // Verify all 6 locales have ZERO missing i18n keys while Paste Text composer is open
      const localeMissing = {};
      for (const code of ['en', 'es', 'fr', 'de', 'ja', 'ar']) {
        await page.locator('select.lang-select').first().selectOption(code);
        await expect(page.locator('html')).toHaveAttribute('lang', code);
        await waitForNextFrames(page);
        const missing = await page.evaluate(() =>
          Array.isArray(window.__distribukMissingI18nKeys)
            ? [...window.__distribukMissingI18nKeys]
            : []
        );
        localeMissing[code] = missing;
        expect(missing, `Missing i18n keys in locale ${code}`).toEqual([]);
      }
      // Switch back to English for LTR viewport proofs
      await page.locator('select.lang-select').first().selectOption('en');
      await expect(page.locator('html')).toHaveAttribute('lang', 'en');
      await waitForNextFrames(page);

      // Re-select Paste Text mode (locale switch preserves state.uploadMode === 'paste')
      await expect(page.locator('#ingest-panel-paste')).toBeVisible();
      await dismissAllToasts(page);

      const runViewportAudit = async (label, viewport, screenshotName) => {
        if (viewport) {
          await page.setViewportSize(viewport);
          await waitForNextFrames(page);
        }
        await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
        await waitForNextFrames(page);
        const axe = await new AxeBuilder({ page })
          .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
          .analyze();
        const ux = await measurePasteUxConformance(page);
        audits.push({
          label,
          viewport: page.viewportSize(),
          axeViolations: axe.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })),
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

      // 1. Desktop 1440x900 (EN LTR)
      await runViewportAudit(
        'paste-desktop-1440-en',
        { width: 1440, height: 900 },
        '25-paste-text-desktop-1440.png'
      );

      // 2. Tablet 768x1024 (EN LTR)
      await runViewportAudit(
        'paste-tablet-768-en',
        { width: 768, height: 1024 },
        '26-paste-text-tablet-768.png'
      );

      // 3. Mobile 390x844 (EN LTR)
      await runViewportAudit(
        'paste-mobile-390-en',
        { width: 390, height: 844 },
        '27-paste-text-mobile-390.png'
      );

      // 4. Arabic RTL 1440x900
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.locator('select.lang-select').first().selectOption('ar');
      await expect(page.locator('html')).toHaveAttribute('lang', 'ar');
      await expect(page.locator('html')).toHaveAttribute('dir', 'rtl');
      await waitForNextFrames(page);
      await dismissAllToasts(page);
      await runViewportAudit(
        'paste-desktop-1440-ar-rtl',
        null,
        '28-paste-text-arabic-rtl-1440.png'
      );

      // 5. Arabic RTL + High Contrast AAA + 125% Text Scale
      await page.keyboard.press('Alt+a');
      await expect(page.locator('#a11y-drawer')).toBeVisible();
      await page.locator('#a11y-contrast-high').click();
      await page.locator('#a11y-scale-125').click();
      await page.locator('#a11y-done-btn').click();
      await expect(page.locator('#a11y-drawer')).toBeHidden();
      await expect(page.locator('html')).toHaveAttribute('data-contrast', 'high');
      await expect(page.locator('html')).toHaveAttribute('data-font-scale', '125');
      await waitForNextFrames(page);
      await dismissAllToasts(page);
      await runViewportAudit(
        'paste-desktop-1440-ar-rtl-aaa-125',
        null,
        '29-paste-text-rtl-high-contrast-125.png'
      );

      // Persist structured proof metrics BEFORE assertions for full diagnosability
      const allAudits = [...audits, ...portalAudits];
      const summary = {
        generatedAt: new Date().toISOString(),
        localesChecked: Object.keys(localeMissing),
        totalMissingI18nKeys: Object.values(localeMissing).flat().length,
        viewsAudited: allAudits.length,
        totalAxeViolations: allAudits.reduce((s, a) => s + a.axeViolations.length, 0),
        overflowViews: allAudits.filter((a) => a.overflow.hasHorizontalOverflow).map((a) => a.label),
        topbarCollisions: allAudits
          .filter((a) => (a.topbarCollisions || []).length > 0)
          .map((a) => ({ label: a.label, collisions: a.topbarCollisions })),
        tableWrapOverflows: allAudits
          .filter((a) => (a.tableWrapOverflows || []).length > 0)
          .map((a) => ({ label: a.label, issues: a.tableWrapOverflows })),
        typographyFailures: allAudits
          .filter((a) => !a.typography.bodyAtLeast14 || !a.typography.hierarchyValid)
          .map((a) => a.label),
        totalSmallTapTargets: allAudits.reduce((s, a) => s + a.smallTargets.length, 0),
        consoleErrors: monitors.consoleErrors,
        pageErrors: monitors.pageErrors,
        serverErrors: monitors.serverErrors,
        audits: allAudits,
      };
      fs.writeFileSync(
        path.join(PROOFS_DIR, 'paste-text-assets-metrics.json'),
        JSON.stringify(summary, null, 2)
      );

      expect(allAudits).toHaveLength(6);
      expect(summary.totalMissingI18nKeys).toBe(0);
      expect(summary.totalAxeViolations, JSON.stringify(allAudits, null, 2)).toBe(0);
      expect(summary.overflowViews).toEqual([]);
      expect(summary.topbarCollisions, JSON.stringify(summary.topbarCollisions)).toEqual([]);
      expect(summary.tableWrapOverflows, JSON.stringify(summary.tableWrapOverflows)).toEqual([]);
      expect(summary.typographyFailures).toEqual([]);
      expect(summary.totalSmallTapTargets, JSON.stringify(allAudits, null, 2)).toBe(0);
      expect(summary.consoleErrors).toEqual([]);
      expect(summary.pageErrors).toEqual([]);
      expect(summary.serverErrors).toEqual([]);
    } finally {
      await ctx.close();
    }
  });
});
