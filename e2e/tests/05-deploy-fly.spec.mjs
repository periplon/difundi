import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  REPO_ROOT,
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

const FLY_BIN = fs.existsSync('/opt/homebrew/bin/fly') ? '/opt/homebrew/bin/fly' : 'fly';

function filterExpectedValidationConsoleErrors(errors) {
  return errors.filter(
    (msg) => !/Failed to load resource: the server responded with a status of 400/.test(msg)
  );
}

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
  await page.waitForTimeout(180);
}

function validateFlyTomlWithCli(tomlContent, tmpDir, label) {
  const cfgPath = path.join(tmpDir, `${label}.fly.toml`);
  fs.writeFileSync(cfgPath, tomlContent, 'utf8');
  return validateExistingFlyToml(cfgPath, label);
}

function validateExistingFlyToml(cfgPath, label) {
  const relCfg = path.relative(REPO_ROOT, cfgPath) || cfgPath;
  try {
    const stdout = execFileSync(FLY_BIN, ['config', 'validate', '--config', relCfg], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 20_000,
    });
    return {
      label,
      valid: true,
      exitCode: 0,
      output: stdout.trim(),
    };
  } catch (err) {
    return {
      label,
      valid: false,
      exitCode: err.status ?? 1,
      output: `${err.stdout || ''}\n${err.stderr || ''}`.trim(),
    };
  }
}

function runGeneratedDeployScriptDryRun(renderedCmd, label, extraEnv = {}) {
  const fullCmd = `${renderedCmd.trim()} --dry-run`;
  try {
    const stdout = execFileSync('bash', ['-c', fullCmd], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 25_000,
      env: {
        ...process.env,
        PATH: `/opt/homebrew/bin:${process.env.PATH || ''}`,
        DISTRIBUK_GOOGLE_CLIENT_ID: 'e2e-dryrun-google-client-id',
        DISTRIBUK_GOOGLE_CLIENT_SECRET: 'e2e-dryrun-google-client-secret',
        DISTRIBUK_EMAIL_FROM: 'Distribuk <noreply@distribuk.test>',
        DISTRIBUK_RESEND_API_KEY: 're_e2e_dryrun_key',
        DISTRIBUK_S3_ACCESS_KEY_ID: 'AKIAE2EDRYRUNKEY',
        DISTRIBUK_S3_SECRET_ACCESS_KEY: 'e2e-dryrun-s3-secret',
        ...extraEnv,
      },
    });
    return {
      label,
      command: fullCmd,
      ok: true,
      exitCode: 0,
      outputSnippet: stdout.trim().slice(0, 400),
    };
  } catch (err) {
    return {
      label,
      command: fullCmd,
      ok: false,
      exitCode: err.status ?? 1,
      outputSnippet: `${err.stdout || ''}\n${err.stderr || ''}`.trim().slice(0, 400),
    };
  }
}

async function scrollModalTo(page, selector, { offsetPx = 16, smooth = true } = {}) {
  await page.evaluate(
    ({ sel, offset, useSmooth }) => {
      const body = document.querySelector('#modal-root .modal-body');
      const target = document.querySelector(sel);
      if (!body || !target) return;
      const bodyRect = body.getBoundingClientRect();
      const targetRect = target.getBoundingClientRect();
      const nextTop = Math.max(0, body.scrollTop + (targetRect.top - bodyRect.top) - offset);
      body.scrollTo({ top: nextTop, behavior: useSmooth ? 'smooth' : 'instant' });
    },
    { sel: selector, offset: offsetPx, useSmooth: smooth }
  );
}

async function walkthroughGeneratedPlanSections(page) {
  await scrollModalTo(page, '#fly-plan-output', { offsetPx: 14, smooth: true });
  await pace(page, 1200);
  await scrollModalTo(page, '.deploy-secrets-table', { offsetPx: 48, smooth: true });
  await pace(page, 1200);
  await scrollModalTo(page, '#fly-toml-preview', { offsetPx: 54, smooth: true });
  await pace(page, 1200);
  await scrollModalTo(page, '#cli-script', { offsetPx: 64, smooth: true });
  await pace(page, 1200);
}

async function auditDeployModal(page, viewName) {
  const [axeRes, uxRes] = await Promise.all([
    new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
      .analyze(),
    page.evaluate(() => {
      const docEl = document.documentElement;
      const overflow = {
        scrollWidth: docEl.scrollWidth,
        clientWidth: docEl.clientWidth,
        hasHorizontalOverflow: docEl.scrollWidth > docEl.clientWidth,
      };

      const modal = document.querySelector('#modal-root .modal-dialog') || document.body;
      const selector = [
        'button',
        'a.btn',
        'input:not([type="checkbox"]):not([type="radio"]):not([type="file"])',
        'select',
      ].join(', ');

      const below44 = [];
      let totalChecked = 0;
      for (const el of modal.querySelectorAll(selector)) {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || el.closest('[hidden]')) continue;
        if (el.classList.contains('sr-only')) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0) continue;
        totalChecked += 1;
        const w = Math.round(rect.width * 10) / 10;
        const h = Math.round(rect.height * 10) / 10;
        if (h < 44 || w < 44) {
          below44.push({
            tag: el.tagName.toLowerCase(),
            id: el.id || null,
            className: typeof el.className === 'string' ? el.className : '',
            label: (el.getAttribute('aria-label') || el.textContent || el.id || '').trim().slice(0, 50),
            width: w,
            height: h,
          });
        }
      }

      return {
        viewport: { width: window.innerWidth, height: window.innerHeight },
        lang: docEl.lang,
        dir: docEl.dir,
        overflow,
        tapTargets: {
          totalChecked,
          below44Count: below44.length,
          below44,
        },
        missingI18nKeys: Array.isArray(window.__distribukMissingI18nKeys)
          ? [...window.__distribukMissingI18nKeys]
          : [],
      };
    }),
  ]);

  return {
    view: viewName,
    axe: {
      passes: axeRes.passes.length,
      violationCount: axeRes.violations.length,
      violations: axeRes.violations.map((v) => ({
        id: v.id,
        impact: v.impact,
        help: v.help,
        nodes: v.nodes.slice(0, 5).map((n) => ({
          target: n.target,
          failureSummary: n.failureSummary,
        })),
      })),
    },
    ux: uxRes,
  };
}

test.describe('05 · Deploy to Fly.io Wizard + S3 (Local, Tigris, AWS S3) & fly config validate', () => {
  let oauth;
  let instance;
  let tmpTomlDir;
  let videoTempDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'deploy-fly',
      oauth,
      adminEmails: ['alice@acme.test'],
    });

    tmpTomlDir = path.join(TMP_RUNS_DIR, `fly-tomls-${Date.now()}`);
    videoTempDir = path.join(TMP_RUNS_DIR, `fly-videos-${Date.now()}`);
    fs.mkdirSync(tmpTomlDir, { recursive: true });
    fs.mkdirSync(videoTempDir, { recursive: true });
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (tmpTomlDir && fs.existsSync(tmpTomlDir)) fs.rmSync(tmpTomlDir, { recursive: true, force: true });
    if (videoTempDir && fs.existsSync(videoTempDir)) fs.rmSync(videoTempDir, { recursive: true, force: true });
  });

  test('proves Deploy to Fly.io wizard, validation rejection, Local/Tigris/AWS S3 plans, real fly config validate, dashboard trigger & WCAG/RTL/mobile checks', async ({ browser }) => {
    const metrics = {
      generatedAt: new Date().toISOString(),
      flyCliBinary: FLY_BIN,
      flyConfigValidations: [],
      deployScriptDryRuns: [],
      injectionRejectionVerified: false,
      dashboardSecurityTriggerVerified: false,
      audits: [],
      missingI18nKeys: [],
      errors: {
        consoleErrors: [],
        pageErrors: [],
        serverErrors: [],
      },
      summary: {},
    };

    // Validate repository root fly.toml with real fly CLI
    const rootValidation = validateExistingFlyToml(path.join(REPO_ROOT, 'fly.toml'), 'repo-root-fly-toml');
    metrics.flyConfigValidations.push(rootValidation);

    // =========================================================================
    // PHASE 1: Smooth Zero-Freeze Desktop Walkthrough Video (1280x800)
    // =========================================================================
    const mainCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      recordVideo: { dir: videoTempDir, size: { width: 1280, height: 800 } },
    });
    const page = await mainCtx.newPage();
    const mainMon = attachErrorMonitors(page);

    // 1. Landing page -> verify #btn-deploy-fly-landing visible beside Continue with Google -> click
    await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('a[href^="/auth/google"]')).toBeVisible();
    await expect(page.locator('#btn-deploy-fly-landing')).toBeVisible();
    await pace(page, 500);
    await page.locator('#btn-deploy-fly-landing').click();

    // 2. Verify initial plan auto-generates cleanly
    await expect(page.locator('#fly-toml-preview')).toBeVisible();
    await expect(page.locator('#fly-toml-preview')).toContainText('app = "distribuk-vault"');
    await expect(page.locator('#fly-oauth-redirect-uri')).toHaveValue('https://distribuk-vault.fly.dev/auth/callback');
    await expect(page.locator('.deploy-secrets-table')).toContainText('DISTRIBUK_GOOGLE_CLIENT_ID');
    await expect(page.locator('.deploy-secrets-table')).toContainText('DISTRIBUK_GOOGLE_CLIENT_SECRET');
    await pace(page, 600);

    // 3. Validation & Shell Injection Rejection
    await page.fill('#fly-app-name', 'BAD_APP; rm -rf /');
    const badRespPromise = page.waitForResponse((r) =>
      r.url().includes('/api/deploy/fly/plan') && r.request().method() === 'POST'
    );
    await page.locator('#btn-generate-fly-plan').click();
    const badResp = await badRespPromise;
    expect(badResp.status()).toBe(400);
    const badBody = await badResp.json();
    expect(badBody.error.code).toBe('VALIDATION_ERROR');
    await expect(page.locator('#fly-plan-error')).toBeVisible();
    metrics.injectionRejectionVerified = true;
    await pace(page, 650);

    // 4. Local Volume Plan (distribuk-vault, ams, 10 GB, 512 MB, local_fs, resend) + fly config validate
    await page.fill('#fly-app-name', 'distribuk-vault');
    await page.selectOption('#fly-region', 'ams');
    await page.fill('#fly-volume-gb', '10');
    await page.selectOption('#fly-memory-mb', '512');
    await page.selectOption('#fly-blob-backend', 'local_fs');
    await page.selectOption('#fly-email-provider', 'resend');
    await pace(page, 350);

    const localRespPromise = page.waitForResponse((r) =>
      r.url().includes('/api/deploy/fly/plan') && r.request().method() === 'POST'
    );
    await page.locator('#btn-generate-fly-plan').click();
    expect((await localRespPromise).status()).toBe(200);
    await expect(page.locator('#fly-plan-error')).toBeHidden();
    await expect(page.locator('#fly-toml-preview')).toContainText('primary_region = "ams"');
    await expect(page.locator('#fly-toml-preview')).toContainText('DISTRIBUK_EMAIL_PROVIDER = "resend"');
    await expect(page.locator('#fly-toml-preview')).toContainText('DISTRIBUK_BLOB_BACKEND = "local_fs"');

    const localToml = await page.locator('#fly-toml-preview').innerText();
    metrics.flyConfigValidations.push(validateFlyTomlWithCli(localToml, tmpTomlDir, 'local-fs'));
    await pace(page, 500);

    // 5. Fly.io Tigris S3 Mode + fly config validate + Screenshot 18
    await page.selectOption('#fly-blob-backend', 's3');
    await page.selectOption('#fly-s3-provider', 'tigris');
    await expect(page.locator('#fly-s3-tigris-notice')).toBeVisible();
    await pace(page, 400);

    const tigrisRespPromise = page.waitForResponse((r) =>
      r.url().includes('/api/deploy/fly/plan') && r.request().method() === 'POST'
    );
    await page.locator('#btn-generate-fly-plan').click();
    expect((await tigrisRespPromise).status()).toBe(200);
    await expect(page.locator('#fly-toml-preview')).toContainText('DISTRIBUK_BLOB_BACKEND = "s3"');
    await expect(page.locator('#cli-tigris')).toContainText('fly storage create --app distribuk-vault');
    await expect(page.locator('.deploy-secrets-table')).toContainText('BUCKET_NAME');
    await expect(page.locator('.deploy-secrets-table')).toContainText('AWS_ENDPOINT_URL_S3');
    await expect(page.locator('.deploy-secrets-table')).toContainText('AWS_ACCESS_KEY_ID');
    await expect(page.locator('.deploy-secrets-table')).toContainText('AWS_SECRET_ACCESS_KEY');

    const tigrisToml = await page.locator('#fly-toml-preview').innerText();
    metrics.flyConfigValidations.push(validateFlyTomlWithCli(tigrisToml, tmpTomlDir, 'tigris-s3'));

    // Execute the actual UI-rendered ./scripts/fly-deploy.sh command with --dry-run!
    const tigrisCliScript = await page.locator('#cli-script').innerText();
    metrics.deployScriptDryRuns.push(runGeneratedDeployScriptDryRun(tigrisCliScript, 'tigris-s3-dry-run'));

    // Frame Tigris S3 panel + green Auto-Provision notice cleanly (no awkward clipped borders)
    await dismissAllToasts(page);
    await scrollModalTo(page, '#fly-s3-panel', { offsetPx: 14, smooth: false });
    await pace(page, 900);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '18-deploy-to-fly-tigris-s3.png'),
      fullPage: false,
    });

    // Smoothly scroll through all generated Tigris plan sections in the walkthrough video
    await walkthroughGeneratedPlanSections(page);

    // 6. External AWS S3 Mode + fly config validate + Screenshot 17
    await scrollModalTo(page, '#fly-s3-panel', { offsetPx: 14, smooth: true });
    await pace(page, 350);
    await page.selectOption('#fly-s3-provider', 'aws_s3');
    await page.fill('#fly-s3-bucket', 'distribuk-prod-blobs');
    await page.fill('#fly-s3-region', 'eu-central-1');
    await page.fill('#fly-s3-prefix', 'vault/');
    await pace(page, 350);

    const awsRespPromise = page.waitForResponse((r) =>
      r.url().includes('/api/deploy/fly/plan') && r.request().method() === 'POST'
    );
    await page.locator('#btn-generate-fly-plan').click();
    expect((await awsRespPromise).status()).toBe(200);
    await expect(page.locator('#fly-toml-preview')).toContainText('DISTRIBUK_S3_REGION = "eu-central-1"');
    await expect(page.locator('#fly-toml-preview')).toContainText('DISTRIBUK_S3_PREFIX = "vault/"');
    await expect(page.locator('.deploy-secrets-table')).toContainText('DISTRIBUK_S3_BUCKET');
    await expect(page.locator('.deploy-secrets-table')).toContainText('DISTRIBUK_S3_ACCESS_KEY_ID');
    await expect(page.locator('.deploy-secrets-table')).toContainText('DISTRIBUK_S3_SECRET_ACCESS_KEY');

    const awsToml = await page.locator('#fly-toml-preview').innerText();
    metrics.flyConfigValidations.push(validateFlyTomlWithCli(awsToml, tmpTomlDir, 'aws-s3'));

    // Execute the actual UI-rendered AWS S3 ./scripts/fly-deploy.sh command with --dry-run!
    const awsCliScript = await page.locator('#cli-script').innerText();
    metrics.deployScriptDryRuns.push(runGeneratedDeployScriptDryRun(awsCliScript, 'aws-s3-dry-run'));

    // Frame #fly-plan-output cleanly for 17-deploy-to-fly-modal.png (OAuth URI + Required S3 Secrets + fly.toml)
    await dismissAllToasts(page);
    await scrollModalTo(page, '#fly-plan-output', { offsetPx: 12, smooth: false });
    await pace(page, 850);
    await page.screenshot({
      path: path.join(PROOFS_SCREENSHOTS_DIR, '17-deploy-to-fly-modal.png'),
      fullPage: false,
    });

    // Smoothly scroll through remaining AWS S3 plan sections (Secrets -> fly.toml -> CLI) in video!
    await scrollModalTo(page, '#fly-toml-preview', { offsetPx: 54, smooth: true });
    await pace(page, 1200);
    await scrollModalTo(page, '#cli-script', { offsetPx: 64, smooth: true });
    await pace(page, 1200);

    // Audit open Deploy modal in English Desktop (1280x800)
    const enDesktopAudit = await auditDeployModal(page, 'deploy-modal-en-1280');
    metrics.audits.push(enDesktopAudit);

    // Close modal cleanly via Escape
    await page.keyboard.press('Escape');
    await expect(page.locator('#modal-root')).toBeHidden();
    await pace(page, 350);

    // 7. Authenticated Dashboard -> Quota & Security Tab -> #btn-deploy-fly-security
    await signInWithGoogle(page, 'alice@acme.test', { paceMs: 350 });
    await expect(page.locator('.user-email')).toHaveText('alice@acme.test');
    await page.locator('#tab-security').click();
    await expect(page.locator('#btn-deploy-fly-security')).toBeVisible();
    await page.locator('#btn-deploy-fly-security').scrollIntoViewIfNeeded();
    await pace(page, 500);
    await page.locator('#btn-deploy-fly-security').click();
    await expect(page.locator('#fly-toml-preview')).toBeVisible();
    metrics.dashboardSecurityTriggerVerified = true;
    await pace(page, 700);
    await page.keyboard.press('Escape');
    await expect(page.locator('#modal-root')).toBeHidden();

    metrics.errors.consoleErrors.push(...filterExpectedValidationConsoleErrors(mainMon.consoleErrors));
    metrics.errors.pageErrors.push(...mainMon.pageErrors);
    metrics.errors.serverErrors.push(...mainMon.serverErrors);

    const videoPath = await page.video().path();
    await mainCtx.close();
    fs.copyFileSync(videoPath, path.join(PROOFS_VIDEOS_DIR, 'deploy-fly-walkthrough.webm'));

    // =========================================================================
    // PHASE 2: Arabic RTL (1280x800) Accessibility, i18n & Overflow Audit
    // =========================================================================
    const rtlCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const rtlPage = await rtlCtx.newPage();
    const rtlMon = attachErrorMonitors(rtlPage);

    await rtlPage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(rtlPage);
    await rtlPage.locator('select.lang-select').first().selectOption('ar');
    await expect(rtlPage.locator('html')).toHaveAttribute('lang', 'ar');
    await expect(rtlPage.locator('html')).toHaveAttribute('dir', 'rtl');

    await rtlPage.locator('#btn-deploy-fly-landing').click();
    await expect(rtlPage.locator('#fly-toml-preview')).toBeVisible();
    await rtlPage.selectOption('#fly-blob-backend', 's3');
    await rtlPage.selectOption('#fly-s3-provider', 'tigris');
    await expect(rtlPage.locator('#fly-s3-tigris-notice')).toBeVisible();
    await dismissAllToasts(rtlPage);

    const rtlAudit = await auditDeployModal(rtlPage, 'deploy-modal-ar-rtl-1280');
    metrics.audits.push(rtlAudit);

    metrics.errors.consoleErrors.push(...rtlMon.consoleErrors);
    metrics.errors.pageErrors.push(...rtlMon.pageErrors);
    metrics.errors.serverErrors.push(...rtlMon.serverErrors);
    await rtlCtx.close();

    // =========================================================================
    // PHASE 3: Mobile (390x844) Accessibility, Overflow & Tap-Target Audit
    // =========================================================================
    const mobileCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mobilePage = await mobileCtx.newPage();
    const mobileMon = attachErrorMonitors(mobilePage);

    await mobilePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(mobilePage);
    await mobilePage.locator('#btn-deploy-fly-landing').click();
    await expect(mobilePage.locator('#fly-toml-preview')).toBeVisible();
    await mobilePage.selectOption('#fly-blob-backend', 's3');
    await mobilePage.selectOption('#fly-s3-provider', 'aws_s3');
    await dismissAllToasts(mobilePage);

    const mobileAudit = await auditDeployModal(mobilePage, 'deploy-modal-en-390');
    metrics.audits.push(mobileAudit);

    metrics.errors.consoleErrors.push(...mobileMon.consoleErrors);
    metrics.errors.pageErrors.push(...mobileMon.pageErrors);
    metrics.errors.serverErrors.push(...mobileMon.serverErrors);
    await mobileCtx.close();

    // =========================================================================
    // PHASE 4: Aggregate Metrics & Persist proofs/deploy-fly-metrics.json
    // =========================================================================
    for (const a of metrics.audits) {
      for (const k of a.ux.missingI18nKeys) {
        if (!metrics.missingI18nKeys.includes(k)) metrics.missingI18nKeys.push(k);
      }
    }

    const totalAxeViolations = metrics.audits.reduce((sum, a) => sum + a.axe.violationCount, 0);
    const overflowViews = metrics.audits.filter((a) => a.ux.overflow.hasHorizontalOverflow).map((a) => a.view);
    const totalSmallTapTargets = metrics.audits.reduce((sum, a) => sum + a.ux.tapTargets.below44Count, 0);
    const failedFlyValidations = metrics.flyConfigValidations.filter((v) => !v.valid);
    const failedDryRuns = metrics.deployScriptDryRuns.filter((d) => !d.ok);

    metrics.summary = {
      flyConfigsValidated: metrics.flyConfigValidations.length,
      allFlyConfigsValid: failedFlyValidations.length === 0,
      deployScriptDryRunsPassed: metrics.deployScriptDryRuns.filter((d) => d.ok).length,
      allDeployScriptDryRunsOk: failedDryRuns.length === 0,
      injectionRejectionVerified: metrics.injectionRejectionVerified,
      dashboardSecurityTriggerVerified: metrics.dashboardSecurityTriggerVerified,
      viewsAudited: metrics.audits.length,
      totalAxeViolations,
      missingI18nKeyCount: metrics.missingI18nKeys.length,
      overflowViews,
      totalSmallTapTargets,
      consoleErrorCount: metrics.errors.consoleErrors.length,
      pageErrorCount: metrics.errors.pageErrors.length,
      serverErrorCount: metrics.errors.serverErrors.length,
    };

    fs.writeFileSync(
      path.join(PROOFS_DIR, 'deploy-fly-metrics.json'),
      JSON.stringify(metrics, null, 2),
      'utf8'
    );
    console.log('DEPLOY_FLY_SUMMARY:', JSON.stringify(metrics.summary, null, 2));

    // Strict assertions
    expect(metrics.errors.consoleErrors, 'Console errors').toEqual([]);
    expect(metrics.errors.pageErrors, 'Uncaught page errors').toEqual([]);
    expect(metrics.errors.serverErrors, '5xx server errors').toEqual([]);
    expect(failedFlyValidations, `fly config validate failed: ${JSON.stringify(failedFlyValidations)}`).toEqual([]);
    expect(failedDryRuns, `fly-deploy.sh --dry-run failed: ${JSON.stringify(failedDryRuns)}`).toEqual([]);
    expect(metrics.missingI18nKeys, 'Missing i18n keys').toEqual([]);
    expect(overflowViews, 'Horizontal overflow views').toEqual([]);
    expect(
      totalAxeViolations,
      `WCAG axe-core violations: ${JSON.stringify(metrics.audits.filter((a) => a.axe.violationCount > 0))}`
    ).toBe(0);
    expect(
      totalSmallTapTargets,
      `Small tap targets (<44px): ${JSON.stringify(metrics.audits.filter((a) => a.ux.tapTargets.below44Count > 0).map((a) => ({ view: a.view, below44: a.ux.tapTargets.below44 })))}`
    ).toBe(0);
  });
});
