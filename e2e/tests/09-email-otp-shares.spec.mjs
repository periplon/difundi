import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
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

const ASSET_FILENAME = 'q4-board-briefing.txt';
const ASSET_SECRET = 'EMAIL_OTP_PQ_VAULT_SECRET_849201736';
const ASSET_CONTENT = [
  'Distribuk Email OTP Share Proof Asset',
  `Secret Marker: ${ASSET_SECRET}`,
  'Cryptographic Envelope: ML-KEM-1024 + X25519 + AES-256-GCM',
  'Multilingual Check: café · 日本語 · مرحبا 🔐',
  '',
].join('\n');
const ASSET_BUF = Buffer.from(ASSET_CONTENT, 'utf8');
const ASSET_SHA256 = crypto.createHash('sha256').update(ASSET_BUF).digest('hex');
const TWO_FA_PASSPHRASE = 'TwoFactorVault2026!';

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

function extractShareToken(shareUrl) {
  const u = new URL(shareUrl);
  const parts = u.pathname.split('/').filter(Boolean);
  return parts[parts.length - 1];
}

async function fetchCapturedEmails(adminPage, baseUrl) {
  const res = await adminPage.request.get(`${baseUrl}/api/dev/emails`);
  expect(res.status()).toBe(200);
  const body = await res.json();
  return body.emails || [];
}

async function waitForLatestOtpCode(adminPage, baseUrl, recipientEmail, previousCount = 0) {
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    const emails = await fetchCapturedEmails(adminPage, baseUrl);
    const matching = emails.filter(
      (e) =>
        e.category === 'share_otp_code' &&
        String(e.to || '').toLowerCase() === recipientEmail.toLowerCase()
    );
    if (matching.length > previousCount) {
      const latest = matching[matching.length - 1];
      const textMatch = String(latest.text_body || '').match(/\b(\d{6})\b/);
      expect(textMatch, `Expected 6-digit OTP in email body: ${latest.text_body}`).toBeTruthy();
      return {
        code: textMatch[1],
        email: latest,
        totalForRecipient: matching.length,
      };
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error(`Timed out waiting for share_otp_code email to ${recipientEmail}`);
}

async function measureOtpUxConformance(page) {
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
          '.brand-lockup, .topbar-pq-pill, .quota-pill-btn, .lang-select, .a11y-trigger-btn, .user-chip, .topbar-signout-btn, .portal-user-pill'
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

test.describe.serial('09 · Email OTP Shares (Optional Allowlists, 2FA, Guardrails & Visual Proofs)', () => {
  let oauth;
  let instance;
  let fixturesDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'email-otp-shares',
      oauth,
      adminEmails: ['alice@acme.test'],
      extraEnv: {
        // Allow multi-journey localhost tests without hitting the per-IP ceiling prematurely,
        // while keeping per-challenge lockout (5 attempts), 60s per-(share,email) cooldown,
        // and anti-enumeration strictly enforced.
        DISTRIBUK_RATE_LIMIT_OTP_REQ_IP_10M: '200',
        DISTRIBUK_RATE_LIMIT_OTP_VERIFY_IP_10M: '200',
        DISTRIBUK_RATE_LIMIT_OTP_SHARE_HOUR: '50',
      },
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `otp-fixtures-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.writeFileSync(path.join(fixturesDir, ASSET_FILENAME), ASSET_BUF);
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) {
      fs.rmSync(fixturesDir, { recursive: true, force: true });
    }
  });

  test('proves restricted OTP, anti-enumeration, cooldown, replay defense, open OTP+Passphrase 2FA+BAR, 5-attempt lockout, cross-share cookie isolation & PQ disk encryption', async ({
    browser,
  }) => {
    const issuedOtpCodes = [];
    const aliceCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      acceptDownloads: true,
    });
    const alicePage = await aliceCtx.newPage();
    const aliceMonitors = attachErrorMonitors(alicePage);

    try {
      // 1. Alice signs in and uploads an encrypted asset
      await alicePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(alicePage);
      await signInWithGoogle(alicePage, 'alice@acme.test', { paceMs: 100 });
      await expect(alicePage.locator('.user-email')).toHaveText('alice@acme.test');

      // Confirm /api/config/public advertises otp_shares_enabled = true
      const cfgRes = await alicePage.request.get(`${instance.baseUrl}/api/config/public`);
      expect(cfgRes.status()).toBe(200);
      const cfg = await cfgRes.json();
      expect(cfg.otp_shares_enabled).toBe(true);

      const uploadRespPromise = alicePage.waitForResponse(
        (r) => r.request().method() === 'POST' && r.url().endsWith('/api/assets')
      );
      await alicePage.setInputFiles('#asset-file-input', path.join(fixturesDir, ASSET_FILENAME));
      const uploadResp = await uploadRespPromise;
      expect(uploadResp.status()).toBe(201);
      const asset = await uploadResp.json();
      expect(asset.sha256).toBe(ASSET_SHA256);

      const assetRow = alicePage.locator('#assets-table-host tbody tr', { hasText: ASSET_FILENAME });
      await expect(assetRow).toBeVisible();

      // =========================================================================
      // JOURNEY A: Restricted Email OTP (allowed_emails + allowed_domains)
      // =========================================================================
      await assetRow.getByRole('button', { name: 'Share' }).click();
      await expect(alicePage.locator('#create-share-form')).toBeVisible();
      await alicePage.locator('#share-title-input').fill('Board Briefing — Restricted OTP');
      await alicePage.locator('label[data-policy="email_otp"]').click();
      await expect(alicePage.locator('#share-otp-panel')).toBeVisible();

      // Add allowed email + allowed domain
      await alicePage.locator('#share-otp-email-input').fill('bob@partner.test');
      await alicePage.locator('#share-otp-email-add-btn').click();
      await expect(alicePage.locator('#share-otp-email-chips')).toContainText('bob@partner.test');

      await alicePage.locator('#share-otp-domain-input').fill('trusted.org');
      await alicePage.locator('#share-otp-domain-add-btn').click();
      await expect(alicePage.locator('#share-otp-domain-chips')).toContainText('@trusted.org');

      // Enable owner download notification
      const notifyCheckbox = alicePage.locator('#share-notify-owner');
      if (!(await notifyCheckbox.isChecked())) {
        await notifyCheckbox.check();
      }

      await alicePage.locator('button[form="create-share-form"]').click();
      const shareAUrl = await alicePage.locator('#qr-share-url').inputValue();
      const shareAToken = extractShareToken(shareAUrl);
      await alicePage.getByRole('button', { name: 'Done' }).click();

      // Verify Share A displays semantic Email OTP (Restricted) badge in Shares tab
      await alicePage.locator('#tab-shares').click();
      const shareACard = alicePage.locator('.share-item', { hasText: 'Board Briefing — Restricted OTP' });
      await expect(shareACard).toBeVisible();
      await expect(shareACard.locator('.meta-pill-otp')).toContainText('Email OTP (Restricted)');

      // A1. Unauthenticated recipient context — zero OAuth hits allowed!
      const bobCtx = await browser.newContext({
        viewport: { width: 1280, height: 860 },
        acceptDownloads: true,
      });
      const bobPage = await bobCtx.newPage();
      const bobMonitors = attachErrorMonitors(bobPage);
      const bobOauthHits = [];
      bobPage.on('request', (req) => {
        if (req.url().includes('/auth/google') || req.url().includes(oauth.authUrl)) {
          bobOauthHits.push(req.url());
        }
      });

      try {
        await bobPage.goto(shareAUrl, { waitUntil: 'networkidle' });
        await dismissConsentBannerIfVisible(bobPage);

        // Must show OTP Step 1 card, NOT Google OAuth login
        await expect(bobPage.locator('#portal-otp-email-card')).toBeVisible();
        await expect(bobPage.locator('a[href^="/auth/google"]')).toHaveCount(0);

        // Anti-enumeration: unpermitted email gets identical HTTP 200 & identical Step 2 UI
        const evilReqPromise = bobPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith(`/api/shares/${shareAToken}/otp/request`)
        );
        await bobPage.locator('#portal-otp-email-input').fill('mallory@evil.test');
        await bobPage.locator('#portal-otp-send-btn').click();
        const evilReqResp = await evilReqPromise;
        expect(evilReqResp.status()).toBe(200);
        const evilReqBody = await evilReqResp.json();
        expect(evilReqBody.sent).toBe(true);
        expect(evilReqBody.cooldown_secs).toBe(60);

        await expect(bobPage.locator('#portal-otp-code-card')).toBeVisible();
        await expect(bobPage.locator('#portal-otp-sent-notice')).toContainText('mallory@evil.test');

        // Confirm ZERO OTP emails were sent to mallory@evil.test
        const emailsAfterEvil = await fetchCapturedEmails(alicePage, instance.baseUrl);
        const evilEmails = emailsAfterEvil.filter(
          (e) =>
            e.category === 'share_otp_code' &&
            String(e.to || '').toLowerCase() === 'mallory@evil.test'
        );
        expect(evilEmails).toEqual([]);

        // Submitting a code for mallory@evil.test fails with 403 INVALID_OTP
        const evilVerifyPromise = bobPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith(`/api/shares/${shareAToken}/otp/verify`)
        );
        await bobPage.locator('#portal-otp-code-input').fill('123456');
        await bobPage.locator('#portal-otp-verify-btn').click();
        const evilVerifyResp = await evilVerifyPromise;
        expect(evilVerifyResp.status()).toBe(403);
        expect((await evilVerifyResp.json()).error.code).toBe('INVALID_OTP');
        await expect(bobPage.locator('#portal-otp-verify-error')).toBeVisible();

        // Click "Use a different email" -> returns to Step 1
        await bobPage.locator('#portal-otp-change-email-btn').click();
        await expect(bobPage.locator('#portal-otp-email-card')).toBeVisible();

        // A2. Permitted email bob@partner.test requests OTP
        const bobReqPromise = bobPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith(`/api/shares/${shareAToken}/otp/request`)
        );
        await bobPage.locator('#portal-otp-email-input').fill('bob@partner.test');
        await bobPage.locator('#portal-otp-send-btn').click();
        const bobReqResp = await bobReqPromise;
        expect(bobReqResp.status()).toBe(200);
        await expect(bobPage.locator('#portal-otp-code-card')).toBeVisible();

        // Resend button must be disabled during 60s cooldown
        await expect(bobPage.locator('#portal-otp-resend-btn')).toBeDisabled();

        // Direct API resend inside cooldown must return 429 OTP_COOLDOWN_ACTIVE + Retry-After
        const cooldownRes = await bobPage.request.post(
          `${instance.baseUrl}/api/shares/${shareAToken}/otp/request`,
          {
            headers: {
              'X-Distribuk-CSRF': '1',
              Origin: instance.baseUrl,
              'Content-Type': 'application/json',
            },
            data: { email: 'bob@partner.test' },
          }
        );
        expect(cooldownRes.status()).toBe(429);
        expect((await cooldownRes.json()).error.code).toBe('OTP_COOLDOWN_ACTIVE');
        expect(Number(cooldownRes.headers()['retry-after'])).toBeGreaterThan(0);

        // Fetch Bob's 6-digit OTP code from admin file_capture outbox
        const bobOtp = await waitForLatestOtpCode(alicePage, instance.baseUrl, 'bob@partner.test', 0);
        issuedOtpCodes.push(bobOtp.code);

        // Wrong code first -> 403 INVALID_OTP
        const wrongCode = bobOtp.code === '000000' ? '999999' : '000000';
        const wrongVerifyPromise = bobPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith(`/api/shares/${shareAToken}/otp/verify`)
        );
        await bobPage.locator('#portal-otp-code-input').fill(wrongCode);
        await bobPage.locator('#portal-otp-verify-btn').click();
        const wrongVerifyResp = await wrongVerifyPromise;
        expect(wrongVerifyResp.status()).toBe(403);
        expect((await wrongVerifyResp.json()).error.code).toBe('INVALID_OTP');
        await expect(bobPage.locator('#portal-otp-verify-error')).toBeVisible();

        // Valid code via formatted paste (" 123-456\n" -> must normalize to exact 6 digits without losing 6th digit!)
        const formattedCode = ` ${bobOtp.code.slice(0, 3)}-${bobOtp.code.slice(3)}\n`;
        await bobPage.locator('#portal-otp-code-input').evaluate((el, text) => {
          const dt = new DataTransfer();
          dt.setData('text/plain', text);
          el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }));
        }, formattedCode);
        await expect(bobPage.locator('#portal-otp-code-input')).toHaveValue(bobOtp.code);

        // Valid code -> 200 OK + scoped HttpOnly distribuk_otp_grant cookie + unlocked portal
        const goodVerifyPromise = bobPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().endsWith(`/api/shares/${shareAToken}/otp/verify`)
        );
        await bobPage.locator('#portal-otp-verify-btn').click();
        const goodVerifyResp = await goodVerifyPromise;
        expect(goodVerifyResp.status()).toBe(200);

        const setCookie = (await goodVerifyResp.headerValue('set-cookie')) || '';
        expect(setCookie).toContain('distribuk_otp_grant=');
        expect(setCookie).toContain('HttpOnly');
        expect(setCookie).toContain('SameSite=Lax');
        expect(setCookie).toContain(`Path=/api/shares/${shareAToken}`);

        const storedCookies = await bobCtx.cookies();
        const grantCookie = storedCookies.find((c) => c.name === 'distribuk_otp_grant');
        expect(grantCookie).toBeTruthy();
        expect(grantCookie.httpOnly).toBe(true);
        expect(grantCookie.sameSite).toBe('Lax');
        expect(grantCookie.path).toBe(`/api/shares/${shareAToken}`);

        await expect(bobPage.locator('#portal-otp-verified-badge')).toBeVisible();
        await expect(bobPage.locator('#portal-otp-verified-badge')).toContainText('bob@partner.test');
        await expect(bobPage.locator('.portal-file-list')).toContainText(ASSET_FILENAME);

        // Single-use replay defense: replaying the exact same 6-digit code MUST fail
        const replayRes = await bobPage.request.post(
          `${instance.baseUrl}/api/shares/${shareAToken}/otp/verify`,
          {
            headers: {
              'X-Distribuk-CSRF': '1',
              Origin: instance.baseUrl,
              'Content-Type': 'application/json',
            },
            data: { email: 'bob@partner.test', code: bobOtp.code },
          }
        );
        expect([401, 403]).toContain(replayRes.status());

        // Download file and verify SHA-256 + byte equality
        const [bobDl, bobDlResp] = await Promise.all([
          bobPage.waitForEvent('download'),
          bobPage.waitForResponse((r) =>
            r.url().includes(`/api/shares/${shareAToken}/download/${asset.id}`)
          ),
          bobPage.getByRole('button', { name: /^Download/ }).first().click(),
        ]);
        expect(bobDlResp.status()).toBe(200);
        expect(bobDlResp.headers()['x-content-sha256']).toBe(ASSET_SHA256);
        expect(fs.readFileSync(await bobDl.path()).equals(ASSET_BUF)).toBe(true);

        // Zero OAuth requests on recipient context
        expect(bobOauthHits).toEqual([]);
        expect(bobMonitors.pageErrors).toEqual([]);
        expect(bobMonitors.serverErrors).toEqual([]);

        // Verify owner download receipt attributes bob@partner.test
        const emailsAfterBobDl = await fetchCapturedEmails(alicePage, instance.baseUrl);
        const receipt = emailsAfterBobDl.find(
          (e) =>
            e.category === 'download_receipt' &&
            String(e.text_body || '').includes('bob@partner.test')
        );
        expect(receipt, 'Expected download_receipt attributing bob@partner.test').toBeTruthy();

        // =========================================================================
        // JOURNEY A3: Allowed Domain match (carol@trusted.org)
        // =========================================================================
        const carolCtx = await browser.newContext({ acceptDownloads: true });
        const carolPage = await carolCtx.newPage();
        try {
          await carolPage.goto(shareAUrl, { waitUntil: 'networkidle' });
          await dismissConsentBannerIfVisible(carolPage);
          await carolPage.locator('#portal-otp-email-input').fill('carol@trusted.org');
          await carolPage.locator('#portal-otp-send-btn').click();
          await expect(carolPage.locator('#portal-otp-code-card')).toBeVisible();

          const carolOtp = await waitForLatestOtpCode(alicePage, instance.baseUrl, 'carol@trusted.org', 0);
          issuedOtpCodes.push(carolOtp.code);
          await carolPage.locator('#portal-otp-code-input').fill(carolOtp.code);
          await carolPage.locator('#portal-otp-verify-btn').click();

          await expect(carolPage.locator('#portal-otp-verified-badge')).toContainText('carol@trusted.org');
          const [carolDl] = await Promise.all([
            carolPage.waitForEvent('download'),
            carolPage.getByRole('button', { name: /^Download/ }).first().click(),
          ]);
          expect(fs.readFileSync(await carolDl.path()).equals(ASSET_BUF)).toBe(true);
        } finally {
          await carolCtx.close();
        }

        // =========================================================================
        // JOURNEY B: Open Email OTP (empty allowlists) + Passphrase 2FA + Burn-After-Read
        // =========================================================================
        await alicePage.locator('#tab-assets').click();
        await assetRow.getByRole('button', { name: 'Share' }).click();
        await alicePage.locator('#share-title-input').fill('Two-Factor Burn-After-Read Share');
        await alicePage.locator('label[data-policy="email_otp"]').click();
        // Leave both allowed emails & allowed domains EMPTY -> Open Email OTP
        await alicePage.locator('label[for="share-use-passphrase"]').click();
        await expect(alicePage.locator('#share-2fa-note')).toBeVisible();
        await alicePage.locator('#share-passphrase-input').fill(TWO_FA_PASSPHRASE);
        await alicePage.locator('label[for="share-burn-toggle"]').click();
        await alicePage.locator('button[form="create-share-form"]').click();
        const shareBUrl = await alicePage.locator('#qr-share-url').inputValue();
        await alicePage.getByRole('button', { name: 'Done' }).click();

        const extCtx = await browser.newContext({ acceptDownloads: true });
        const extPage = await extCtx.newPage();
        try {
          await extPage.goto(shareBUrl, { waitUntil: 'networkidle' });
          await dismissConsentBannerIfVisible(extPage);

          // Step 1 of 2: Email OTP (2FA stepper visible!)
          await expect(extPage.locator('.portal-2fa-steps')).toBeVisible();
          await expect(extPage.locator('#portal-otp-email-card')).toBeVisible();
          await extPage.locator('#portal-otp-email-input').fill('external@anywhere.test');
          await extPage.locator('#portal-otp-send-btn').click();
          await expect(extPage.locator('#portal-otp-code-card')).toBeVisible();

          const extOtp = await waitForLatestOtpCode(
            alicePage,
            instance.baseUrl,
            'external@anywhere.test',
            0
          );
          issuedOtpCodes.push(extOtp.code);
          await extPage.locator('#portal-otp-code-input').fill(extOtp.code);
          await extPage.locator('#portal-otp-verify-btn').click();

          // Step 2 of 2: Passphrase card (with OTP Verified badge + 2FA stepper Step 1 done!)
          await expect(extPage.locator('#portal-passphrase-input')).toBeVisible();
          await expect(extPage.locator('#portal-otp-verified-badge')).toContainText('external@anywhere.test');
          await expect(extPage.locator('.portal-2fa-step.is-done')).toBeVisible();

          await extPage.locator('#portal-passphrase-input').fill(TWO_FA_PASSPHRASE);
          await extPage.getByRole('button', { name: 'Unlock Share' }).click();

          // Unlocked with BOTH badges
          await expect(extPage.locator('#portal-otp-verified-badge')).toContainText('external@anywhere.test');
          await expect(extPage.locator('#portal-passphrase-verified-badge')).toBeVisible();

          const [extDl] = await Promise.all([
            extPage.waitForEvent('download'),
            extPage.getByRole('button', { name: /^Download/ }).first().click(),
          ]);
          expect(fs.readFileSync(await extDl.path()).equals(ASSET_BUF)).toBe(true);

          // Reloading portal after Burn-After-Read shows Exhausted state!
          await extPage.reload({ waitUntil: 'networkidle' });
          await expect(extPage.locator('.portal-status-card')).toContainText(/Download Limit Reached/i);
          await expect(extPage.locator('.portal-description')).toContainText(/maximum number of downloads/i);
        } finally {
          await extCtx.close();
        }

        // =========================================================================
        // JOURNEY C: Cross-Share Cookie Isolation + 5-Attempt Lockout
        // =========================================================================
        await alicePage.locator('#tab-assets').click();
        await assetRow.getByRole('button', { name: 'Share' }).click();
        await alicePage.locator('#share-title-input').fill('Lockout & Isolation Share');
        await alicePage.locator('label[data-policy="email_otp"]').click();
        await alicePage.locator('button[form="create-share-form"]').click();
        const shareCUrl = await alicePage.locator('#qr-share-url').inputValue();
        const shareCToken = extractShareToken(shareCUrl);
        await alicePage.getByRole('button', { name: 'Done' }).click();

        // Bob (who STILL holds a valid distribuk_otp_grant cookie for Share A) opens Share C:
        // Cookie is path-scoped to /api/shares/{tokenA} AND server verifies grant.share_id == share.id.
        await bobPage.goto(shareCUrl, { waitUntil: 'networkidle' });
        await expect(bobPage.locator('#portal-otp-email-card')).toBeVisible();
        await expect(bobPage.locator('.portal-file-list')).toHaveCount(0);

        // Request OTP for lockout test on Share C
        await bobPage.locator('#portal-otp-email-input').fill('lockout@example.test');
        await bobPage.locator('#portal-otp-send-btn').click();
        await expect(bobPage.locator('#portal-otp-code-card')).toBeVisible();

        const lockoutOtp = await waitForLatestOtpCode(
          alicePage,
          instance.baseUrl,
          'lockout@example.test',
          0
        );
        issuedOtpCodes.push(lockoutOtp.code);
        const badCode = lockoutOtp.code === '111111' ? '222222' : '111111';

        for (let attempt = 1; attempt <= 5; attempt++) {
          const res = await bobPage.request.post(
            `${instance.baseUrl}/api/shares/${shareCToken}/otp/verify`,
            {
              headers: {
                'X-Distribuk-CSRF': '1',
                Origin: instance.baseUrl,
                'Content-Type': 'application/json',
              },
              data: { email: 'lockout@example.test', code: badCode },
            }
          );
          if (attempt < 5) {
            expect(res.status()).toBe(403);
            expect((await res.json()).error.code).toBe('INVALID_OTP');
          } else {
            expect(res.status()).toBe(429);
            expect((await res.json()).error.code).toBe('OTP_LOCKED_OUT');
          }
        }

        // Even submitting the REAL 6-digit code after lockout MUST fail with 429 OTP_LOCKED_OUT
        const afterLockoutRes = await bobPage.request.post(
          `${instance.baseUrl}/api/shares/${shareCToken}/otp/verify`,
          {
            headers: {
              'X-Distribuk-CSRF': '1',
              Origin: instance.baseUrl,
              'Content-Type': 'application/json',
            },
            data: { email: 'lockout@example.test', code: lockoutOtp.code },
          }
        );
        expect(afterLockoutRes.status()).toBe(429);
        expect((await afterLockoutRes.json()).error.code).toBe('OTP_LOCKED_OUT');
      } finally {
        await bobCtx.close();
      }

      // =========================================================================
      // AUDIT CHAIN INTEGRITY + OTP EVENT RECORDING
      // =========================================================================
      const verifyRes = await alicePage.request.get(`${instance.baseUrl}/api/audit/verify`);
      expect(verifyRes.status()).toBe(200);
      expect((await verifyRes.json()).valid).toBe(true);

      const auditAllRes = await alicePage.request.get(`${instance.baseUrl}/api/audit?limit=100`);
      expect(auditAllRes.status()).toBe(200);
      const eventTypes = new Set((await auditAllRes.json()).entries.map((e) => e.event_type));
      expect(eventTypes.has('otp_requested')).toBe(true);
      expect(eventTypes.has('otp_verified')).toBe(true);
      expect(eventTypes.has('otp_failed')).toBe(true);
      expect(eventTypes.has('unauthorized_access_attempt')).toBe(true);

      // =========================================================================
      // PQ DISK ENCRYPTION SCAN (ZERO PLAINTEXT OTP CODES OR SECRETS ON DISK)
      // =========================================================================
      const otpChallengesDir = path.join(instance.dataDir, 'otp_challenges');
      const otpGrantsDir = path.join(instance.dataDir, 'otp_grants');
      expect(fs.existsSync(otpChallengesDir)).toBe(true);
      expect(fs.existsSync(otpGrantsDir)).toBe(true);
      expect(fs.readdirSync(otpChallengesDir).some((f) => f.endsWith('.otp.enc'))).toBe(true);
      expect(fs.readdirSync(otpGrantsDir).some((f) => f.endsWith('.grant.enc'))).toBe(true);

      const diskAudit = inspectDiskEncryption(instance.dataDir, [
        ASSET_SECRET,
        TWO_FA_PASSPHRASE,
        'bob@partner.test',
        'carol@trusted.org',
        'external@anywhere.test',
        'lockout@example.test',
        ...issuedOtpCodes,
      ]);
      expect(diskAudit.dbFiles).toEqual([]);
      expect(diskAudit.encFileCount).toBeGreaterThan(0);
      expect(diskAudit.badMagic).toEqual([]);
      expect(diskAudit.plaintextLeaks).toEqual([]);

      expect(aliceMonitors.pageErrors).toEqual([]);
      expect(aliceMonitors.serverErrors).toEqual([]);
      expect(aliceMonitors.consoleErrors).toEqual([]);
    } finally {
      await aliceCtx.close();
    }
  });

  test('proves UI design conformance, WCAG 2.1/2.2 AA/AAA, 6-locale parity, RTL mirroring & captures screenshots 31-36', async ({
    browser,
  }) => {
    const audits = [];
    const localeMissing = { en: [], es: [], fr: [], de: [], ja: [], ar: [] };

    const adminCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const adminPage = await adminCtx.newPage();
    const adminMonitors = attachErrorMonitors(adminPage);

    const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const portalPage = await portalCtx.newPage();
    const portalMonitors = attachErrorMonitors(portalPage);

    const auditView = async (page, label, viewport, screenshotName, { fullPage = true } = {}) => {
      if (viewport) {
        await page.setViewportSize(viewport);
        await waitForNextFrames(page);
      }
      await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }));
      await waitForNextFrames(page);
      const axe = await new AxeBuilder({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
        .analyze();
      const ux = await measureOtpUxConformance(page);
      audits.push({
        label,
        viewport: page.viewportSize(),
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
        fullPage,
      });
    };

    try {
      // Sign in as Alice
      await adminPage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(adminPage);
      await signInWithGoogle(adminPage, 'alice@acme.test', { paceMs: 100 });

      const assetRow = adminPage.locator('#assets-table-host tbody tr', { hasText: ASSET_FILENAME });
      await expect(assetRow).toBeVisible();

      // Open Create Share modal, configure Restricted Email OTP + Passphrase 2FA
      await assetRow.getByRole('button', { name: 'Share' }).click();
      await adminPage.locator('#share-title-input').fill('Q4 Board Briefing — Two-Factor OTP');
      await adminPage.locator('label[data-policy="email_otp"]').click();
      await expect(adminPage.locator('#share-otp-panel')).toBeVisible();

      await adminPage.locator('#share-otp-email-input').fill('board-member@partner.test');
      await adminPage.locator('#share-otp-email-add-btn').click();
      await adminPage.locator('#share-otp-domain-input').fill('acme-board.org');
      await adminPage.locator('#share-otp-domain-add-btn').click();

      await adminPage.locator('label[for="share-use-passphrase"]').click();
      await expect(adminPage.locator('#share-2fa-note')).toBeVisible();
      await adminPage.locator('#share-passphrase-input').fill(TWO_FA_PASSPHRASE);
      // Frame the Email OTP card, both allowlist chips, Require Passphrase toggle & 2FA badge
      // cleanly inside the modal viewport with zero mid-control clipping.
      await adminPage.evaluate(() => {
        const body = document.querySelector('.modal-body');
        const otpCard = document.querySelector('label[data-policy="email_otp"]');
        if (body && otpCard) {
          const bodyRect = body.getBoundingClientRect();
          const cardRect = otpCard.getBoundingClientRect();
          body.scrollTop += cardRect.top - bodyRect.top - 16;
        }
      });
      await waitForNextFrames(adminPage);
      await dismissAllToasts(adminPage);

      // View 31: Create Share Modal with Email OTP + Chips + 2FA Badge (1440x900, viewport scrim)
      await auditView(
        adminPage,
        'otp-create-share-modal-1440',
        { width: 1440, height: 900 },
        '31-otp-create-share-modal-1440.png',
        { fullPage: false }
      );

      // Create the 2FA share for portal visual proofs
      await adminPage.locator('button[form="create-share-form"]').click();
      const visualShareUrl = await adminPage.locator('#qr-share-url').inputValue();
      await adminPage.getByRole('button', { name: 'Done' }).click();

      // Sweep all 6 locales on Dashboard Shares + Audit tabs (checking OTP labels & audit filter)
      for (const tabSelector of ['#tab-shares', '#tab-audit']) {
        await adminPage.locator(tabSelector).click();
        for (const code of ['en', 'es', 'fr', 'de', 'ja', 'ar']) {
          await adminPage.locator('select.lang-select').first().selectOption(code);
          await expect(adminPage.locator('html')).toHaveAttribute('lang', code);
          await waitForNextFrames(adminPage);
          const missing = await adminPage.evaluate(() =>
            Array.isArray(window.__distribukMissingI18nKeys)
              ? [...window.__distribukMissingI18nKeys]
              : []
          );
          localeMissing[code].push(...missing);
        }
      }
      await adminPage.locator('select.lang-select').first().selectOption('en');

      // Navigate unauthenticated portal context to the 2FA Email OTP share
      await portalPage.goto(visualShareUrl, { waitUntil: 'networkidle' });
      await dismissConsentBannerIfVisible(portalPage);
      await expect(portalPage.locator('#portal-otp-email-card')).toBeVisible();
      await portalPage.locator('#portal-otp-email-input').fill('board-member@partner.test');
      await dismissAllToasts(portalPage);

      // View 32: Recipient Portal Step 1 — Email Entry + 2FA Stepper (1440x900)
      await auditView(
        portalPage,
        'otp-portal-step1-email-1440',
        { width: 1440, height: 900 },
        '32-otp-portal-step1-email-1440.png'
      );

      // Submit email -> Step 2 (Verification Code + anti-enumeration notice + resend countdown)
      await portalPage.locator('#portal-otp-send-btn').click();
      await expect(portalPage.locator('#portal-otp-code-card')).toBeVisible();
      await expect(portalPage.locator('#portal-otp-sent-notice')).toBeVisible();
      const visualOtp = await waitForLatestOtpCode(
        adminPage,
        instance.baseUrl,
        'board-member@partner.test',
        0
      );
      await portalPage.locator('#portal-otp-code-input').fill(visualOtp.code);
      await dismissAllToasts(portalPage);

      // Sweep all 6 locales on Portal Step 2 (confirming 0 missing i18n keys)
      for (const code of ['en', 'es', 'fr', 'de', 'ja', 'ar']) {
        await portalPage.locator('select.lang-select').first().selectOption(code);
        await expect(portalPage.locator('html')).toHaveAttribute('lang', code);
        await waitForNextFrames(portalPage);
        const missing = await portalPage.evaluate(() =>
          Array.isArray(window.__distribukMissingI18nKeys)
            ? [...window.__distribukMissingI18nKeys]
            : []
        );
        localeMissing[code].push(...missing);
      }
      await portalPage.locator('select.lang-select').first().selectOption('en');
      await expect(portalPage.locator('html')).toHaveAttribute('lang', 'en');
      await waitForNextFrames(portalPage);
      await portalPage.locator('#portal-otp-code-input').fill(visualOtp.code);
      await dismissAllToasts(portalPage);

      // View 33: Recipient Portal Step 2 — 6-Digit Code Input + Anti-Enumeration Banner (1440x900)
      await auditView(
        portalPage,
        'otp-portal-step2-code-1440',
        { width: 1440, height: 900 },
        '33-otp-portal-step2-code-1440.png'
      );

      // View 35: Recipient Portal Step 2 — Mobile 390x844 (EN LTR)
      await auditView(
        portalPage,
        'otp-portal-mobile-390',
        { width: 390, height: 844 },
        '35-otp-portal-mobile-390.png'
      );

      // View 36: Recipient Portal Step 2 — Arabic RTL + High Contrast AAA + 125% Text Scale
      await portalPage.setViewportSize({ width: 1440, height: 900 });
      await portalPage.locator('select.lang-select').first().selectOption('ar');
      await expect(portalPage.locator('html')).toHaveAttribute('lang', 'ar');
      await expect(portalPage.locator('html')).toHaveAttribute('dir', 'rtl');
      await portalPage.keyboard.press('Alt+a');
      await expect(portalPage.locator('#a11y-drawer')).toBeVisible();
      await portalPage.locator('#a11y-contrast-high').click();
      await portalPage.locator('#a11y-scale-125').click();
      await portalPage.locator('#a11y-done-btn').click();
      await expect(portalPage.locator('#a11y-drawer')).toBeHidden();
      await expect(portalPage.locator('html')).toHaveAttribute('data-contrast', 'high');
      await expect(portalPage.locator('html')).toHaveAttribute('data-font-scale', '125');
      await portalPage.locator('#portal-otp-code-input').fill(visualOtp.code);
      await waitForNextFrames(portalPage);
      await dismissAllToasts(portalPage);

      await auditView(
        portalPage,
        'otp-portal-arabic-rtl-aaa-125',
        null,
        '36-otp-portal-arabic-rtl-aaa-125.png'
      );

      // Reset to Standard EN LTR, verify OTP + Passphrase -> capture View 34 (Unlocked 2FA)
      await portalPage.keyboard.press('Alt+a');
      await expect(portalPage.locator('#a11y-drawer')).toBeVisible();
      await portalPage.locator('#a11y-reset-btn').click();
      await portalPage.locator('#a11y-done-btn').click();
      await expect(portalPage.locator('#a11y-drawer')).toBeHidden();
      await portalPage.locator('select.lang-select').first().selectOption('en');
      await expect(portalPage.locator('html')).toHaveAttribute('lang', 'en');
      await waitForNextFrames(portalPage);

      await portalPage.locator('#portal-otp-code-input').fill(visualOtp.code);
      await portalPage.locator('#portal-otp-verify-btn').click();
      await expect(portalPage.locator('#portal-passphrase-input')).toBeVisible();
      await portalPage.locator('#portal-passphrase-input').fill(TWO_FA_PASSPHRASE);
      await portalPage.getByRole('button', { name: 'Unlock Share' }).click();

      await expect(portalPage.locator('#portal-otp-verified-badge')).toBeVisible();
      await expect(portalPage.locator('#portal-passphrase-verified-badge')).toBeVisible();
      await dismissAllToasts(portalPage);

      // View 34: Recipient Portal Unlocked 2FA State (1440x900)
      await auditView(
        portalPage,
        'otp-portal-unlocked-2fa-1440',
        { width: 1440, height: 900 },
        '34-otp-portal-unlocked-2fa-1440.png'
      );

      // Sort audits cleanly by screenshot filename for readable metrics report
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
        consoleErrors: [...adminMonitors.consoleErrors, ...portalMonitors.consoleErrors],
        pageErrors: [...adminMonitors.pageErrors, ...portalMonitors.pageErrors],
        serverErrors: [...adminMonitors.serverErrors, ...portalMonitors.serverErrors],
        audits,
      };
      fs.writeFileSync(
        path.join(PROOFS_DIR, 'email-otp-metrics.json'),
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
      await portalCtx.close();
      await adminCtx.close();
    }
  });
});
