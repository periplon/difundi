import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { test, expect } from '@playwright/test';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  REPO_ROOT,
  startDistribukInstance,
  signInWithGoogle,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

function resolveFlyBin() {
  const candidates = [
    '/opt/homebrew/bin/fly',
    '/opt/homebrew/bin/flyctl',
    '/usr/local/bin/fly',
    '/usr/local/bin/flyctl',
    path.join(os.homedir(), '.fly', 'bin', 'fly'),
    path.join(os.homedir(), '.fly', 'bin', 'flyctl'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  for (const name of ['fly', 'flyctl']) {
    try {
      const found = execFileSync('which', [name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
      if (found && fs.existsSync(found)) return found;
    } catch {
      // continue
    }
  }
  return null;
}

test.describe('In-App Deploy to Fly.io Removal & CLI/Fly.io Hosting Preservation', () => {
  let oauthServer;
  let instance;

  test.beforeAll(async () => {
    oauthServer = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'remove-in-app-deploy',
      oauth: oauthServer,
    });
  });

  test.afterAll(async () => {
    if (instance) await instance.stop();
    if (oauthServer) await oauthServer.close();
  });

  test('in-app deploy UI, JS module & API routes are completely removed with zero console/404 errors', async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    const errors = attachErrorMonitors(page);
    const failedAssetUrls = [];
    page.on('response', (res) => {
      if (res.status() === 404 && !res.url().includes('/api/deploy/') && !res.url().endsWith('/js/deploy.js')) {
        failedAssetUrls.push(`${res.status()} ${res.url()}`);
      }
    });

    // 1. Removed backend API endpoints and deleted /js/deploy.js module return 404
    const defaultsRes = await page.request.get(`${instance.baseUrl}/api/deploy/fly/defaults`);
    expect(defaultsRes.status()).toBe(404);
    const defaultsJson = await defaultsRes.json();
    expect(defaultsJson?.error?.code).toBe('NOT_FOUND');

    const planRes = await page.request.post(`${instance.baseUrl}/api/deploy/fly/plan`, {
      headers: { 'X-Distribuk-CSRF': '1', 'Content-Type': 'application/json' },
      data: { app_name: 'distribuk' },
    });
    expect(planRes.status()).toBe(404);
    const planJson = await planRes.json();
    expect(planJson?.error?.code).toBe('NOT_FOUND');

    const deployJsRes = await page.request.get(`${instance.baseUrl}/js/deploy.js`);
    expect(deployJsRes.status()).toBe(404);

    // 2. Landing page (Desktop 1440px) has zero Deploy-to-Fly controls
    await page.goto(`${instance.baseUrl}/`, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(page);
    await expect(page.locator('#landing-h1')).toBeVisible();
    await expect(page.locator('[id*="deploy-fly"], .btn-fly, .deploy-security-card')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText('Deploy to Fly.io');

    // 3. Landing page (Mobile 390px) has zero Deploy-to-Fly controls & 0px overflow
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(page.locator('[id*="deploy-fly"], .btn-fly, .deploy-security-card')).toHaveCount(0);
    const mobileOverflow = await page.evaluate(
      () => Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth)
    );
    expect(mobileOverflow).toBe(0);

    // 4. Authenticated Dashboard -> Quota & Security tab has zero Deploy-to-Fly card/button
    await page.setViewportSize({ width: 1440, height: 900 });
    await signInWithGoogle(page, 'alice@acme.test');
    await dismissConsentBannerIfVisible(page);
    await page.locator('#tab-security').click();
    await expect(page.locator('#quota-heading')).toBeVisible();
    await expect(page.locator('#posture-heading')).toBeVisible();
    await expect(page.locator('[id*="deploy-fly"], .btn-fly, .deploy-security-card')).toHaveCount(0);
    await expect(page.locator('body')).not.toContainText('Deploy to Fly.io');

    expect(failedAssetUrls, 'unexpected 404 static/module loads').toEqual([]);
    expect(errors.consoleErrors, 'consoleErrors').toEqual([]);
    expect(errors.pageErrors, 'pageErrors').toEqual([]);
    expect(errors.serverErrors, 'serverErrors').toEqual([]);
    await context.close();
  });

  test('CLI & GitHub Actions Fly.io deployment tooling remains intact and valid', () => {
    // 1. Core deployment files & GitHub Actions workflow remain intact
    for (const relPath of [
      'fly.toml',
      'Dockerfile',
      'scripts/fly-deploy.sh',
      'scripts/test-fly-deploy.sh',
      'scripts/docker-entrypoint.sh',
      '.github/workflows/fly-deploy.yml',
      '.github/workflows/fly-deploy-tests.yml',
      'docs/assets/deploy-to-fly.svg',
    ]) {
      expect(fs.existsSync(path.join(REPO_ROOT, relPath)), `expected ${relPath} to exist`).toBe(true);
    }

    const workflowYaml = fs.readFileSync(
      path.join(REPO_ROOT, '.github/workflows/fly-deploy.yml'),
      'utf8'
    );
    expect(workflowYaml).toContain('./scripts/fly-deploy.sh');
    expect(workflowYaml).toContain('fly.toml');

    // 2. Shell syntax checks on scripts/fly-deploy.sh, scripts/test-fly-deploy.sh & scripts/docker-entrypoint.sh
    execFileSync('bash', ['-n', 'scripts/fly-deploy.sh'], { cwd: REPO_ROOT, stdio: 'pipe' });
    execFileSync('bash', ['-n', 'scripts/test-fly-deploy.sh'], { cwd: REPO_ROOT, stdio: 'pipe' });
    execFileSync('sh', ['-n', 'scripts/docker-entrypoint.sh'], { cwd: REPO_ROOT, stdio: 'pipe' });

    // 2b. Fast mock-CLI unit/integration suite for volume create/extend/shrink-guard/fail-fast logic
    const unitOut = execFileSync('bash', ['scripts/test-fly-deploy.sh'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 30_000,
    });
    expect(unitOut).toMatch(/fly-deploy\.sh tests:\s+[1-9]\d* passed, 0 failed/);

    // 2c. Workflow & documentation cover zero-data-loss volume resize semantics
    expect(workflowYaml).toContain('grows in-place');
    expect(workflowYaml).toContain('--volume-gb "$INPUT_VOLUME_GB"');
    const deployDoc = fs.readFileSync(path.join(REPO_ROOT, 'docs/DEPLOY_FLY.md'), 'utf8');
    expect(deployDoc).toContain('initial_size');
    expect(deployDoc).toContain('fly volumes extend');
    expect(deployDoc).toContain('df -h /data');
    expect(deployDoc).toContain('auto_extend_size_threshold');
    expect(deployDoc).toContain('master.key.json');

    // 3. Dry-run checks for Local FS, Tigris S3, External AWS S3, and R2 Custom S3
    const dryRunEnv = {
      ...process.env,
      PATH: `/opt/homebrew/bin:/usr/local/bin:${path.join(os.homedir(), '.fly', 'bin')}:${process.env.PATH || ''}`,
      DISTRIBUK_GOOGLE_CLIENT_ID: 'e2e-dryrun-google-client-id',
      DISTRIBUK_GOOGLE_CLIENT_SECRET: 'e2e-dryrun-google-client-secret',
      DISTRIBUK_S3_ACCESS_KEY_ID: 'AKIAE2EDRYRUNKEY',
      DISTRIBUK_S3_SECRET_ACCESS_KEY: 'e2e-dryrun-s3-secret',
    };

    for (const args of [
      ['scripts/fly-deploy.sh', '--dry-run', '--app', 'distribuk-test', '--region', 'ams'],
      ['scripts/fly-deploy.sh', '--dry-run', '--app', 'distribuk-test', '--region', 'fra', '--blob-backend', 's3', '--s3-provider', 'tigris'],
      ['scripts/fly-deploy.sh', '--dry-run', '--app', 'distribuk-test', '--region', 'iad', '--blob-backend', 's3', '--s3-provider', 'aws_s3', '--s3-bucket', 'my-bucket', '--s3-region', 'us-east-1'],
      ['scripts/fly-deploy.sh', '--dry-run', '--app', 'distribuk-test', '--region', 'ams', '--blob-backend', 's3', '--s3-provider', 'r2_custom', '--s3-bucket', 'my-r2-bucket', '--s3-region', 'auto', '--s3-endpoint-url', 'https://12345.r2.cloudflarestorage.com'],
    ]) {
      const out = execFileSync('bash', args, {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: dryRunEnv,
        timeout: 25_000,
      });
      expect(out).toContain('Volume Resize Policy:');
      expect(out).toContain('Dry run complete. No changes were made to Fly.io.');
    }

    // 4. Validate root fly.toml (and uncommented auto_extend_size_* example) with flyctl if available
    const flyBin = resolveFlyBin();
    if (flyBin) {
      const validateEnv = {
        ...process.env,
        FLY_API_TOKEN: process.env.FLY_API_TOKEN || 'dummy-local-validation',
        CI: 'true',
      };
      const out = execFileSync(flyBin, ['config', 'validate', '--strict', '--config', 'fly.toml'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: validateEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 20_000,
      });
      expect(out).toContain('Configuration is valid');

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'distribuk-fly-auto-extend-'));
      try {
        const tmpAutoExtendToml = path.join(tmpDir, 'fly.toml');
        const rawToml = fs.readFileSync(path.join(REPO_ROOT, 'fly.toml'), 'utf8');
        const uncommented = rawToml.replace(
          /^([ \t]*)#[ \t]*(auto_extend_size_(?:threshold|increment|limit)[ \t]*=)/gm,
          '$1$2'
        );
        expect(uncommented).toContain('\n  auto_extend_size_threshold =');
        expect(uncommented).toContain('\n  auto_extend_size_increment =');
        expect(uncommented).toContain('\n  auto_extend_size_limit =');
        fs.writeFileSync(tmpAutoExtendToml, uncommented, 'utf8');
        const autoOut = execFileSync(flyBin, ['config', 'validate', '--strict', '--config', tmpAutoExtendToml], {
          cwd: REPO_ROOT,
          encoding: 'utf8',
          env: validateEnv,
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 20_000,
        });
        expect(autoOut).toContain('Configuration is valid');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });
});
