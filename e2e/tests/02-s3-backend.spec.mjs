import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import { startMockS3Server } from '../mock-s3-server.mjs';
import {
  TMP_RUNS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  signInWithGoogle,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

const S3_FILENAME = 's3-vault-doc.txt';
const S3_SECRET_MARKER = 'S3_BACKEND_CONFIDENTIAL_PAYLOAD_78901234';
const S3_CONTENT = `Distribuk S3-Compatible Post-Quantum Blob Verification\nSecret: ${S3_SECRET_MARKER}\n`;

test.describe('02 · S3-Compatible Blob Storage Backend (AWS SigV4 E2E)', () => {
  let oauth;
  let s3;
  let instance;
  let fixturesDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    s3 = await startMockS3Server();
    instance = await startDistribukInstance({
      name: 's3-backend',
      oauth,
      s3,
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `s3-fixtures-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.writeFileSync(path.join(fixturesDir, S3_FILENAME), S3_CONTENT, 'utf8');
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (s3) await s3.close();
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) fs.rmSync(fixturesDir, { recursive: true, force: true });
  });

  test('stores PQ-encrypted DSTB blobs in S3 via AWS SigV4, decrypts via portal, and deletes cleanly', async ({ browser }) => {
    // 1. Verify /api/health reports s3 backend
    expect(instance.health.blob_backend).toBe('s3');

    // 2. OAuth2 login as Alice
    const aliceCtx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const alicePage = await aliceCtx.newPage();
    const aliceMonitors = attachErrorMonitors(alicePage);

    await alicePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(alicePage);
    await expect(alicePage.locator('body')).toContainText('Backend: s3');
    await signInWithGoogle(alicePage, 'alice@acme.test', { paceMs: 150 });

    // 3. Upload asset
    await alicePage.setInputFiles('#asset-file-input', path.join(fixturesDir, S3_FILENAME));
    await expect(alicePage.locator('#assets-table-host')).toContainText(S3_FILENAME);

    // 4. Verify encrypted blob landed in Mock S3 with valid SigV4 and DSTB envelope magic
    const s3Objects = s3.getObjects();
    const s3StatsAfterPut = s3.getStats();
    expect(s3Objects.size).toBe(1);
    expect(s3StatsAfterPut.puts).toBe(1);
    expect(s3StatsAfterPut.sigV4Verified).toBeGreaterThanOrEqual(1);
    expect(s3StatsAfterPut.sigV4Failed).toBe(0);

    for (const [objPath, buf] of s3Objects.entries()) {
      expect(objPath).toMatch(/^\/distribuk-e2e-bucket\/distribuk\//);
      expect(buf.subarray(0, 4).toString('ascii')).toBe('DSTB');
      const rawLatin1 = buf.toString('latin1');
      expect(rawLatin1).not.toContain(S3_SECRET_MARKER);
      expect(rawLatin1).not.toContain(S3_FILENAME);
    }

    // Confirm local_fs blobs dir was NOT used
    const localBlobsDir = path.join(instance.dataDir, 'blobs');
    if (fs.existsSync(localBlobsDir)) {
      expect(fs.readdirSync(localBlobsDir)).toEqual([]);
    }

    // 5. Create PublicLink share and download via Recipient Portal
    const row = alicePage.locator('#assets-table-host tbody tr', { hasText: S3_FILENAME });
    await row.getByRole('button', { name: 'Share' }).click();
    await alicePage.locator('button[form="create-share-form"]').click();
    await expect(alicePage.locator('#qr-share-url')).toBeVisible();
    const shareUrl = await alicePage.locator('#qr-share-url').inputValue();
    await alicePage.getByRole('button', { name: 'Done' }).click();

    const recipCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: true,
    });
    const recipPage = await recipCtx.newPage();
    const recipMonitors = attachErrorMonitors(recipPage);

    await recipPage.goto(shareUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(recipPage);
    await expect(recipPage.locator('.portal-file-list')).toContainText(S3_FILENAME);

    const [dl] = await Promise.all([
      recipPage.waitForEvent('download'),
      recipPage.locator('.portal-file-row').getByRole('button', { name: 'Download' }).click(),
    ]);
    const dlPath = await dl.path();
    expect(fs.readFileSync(dlPath, 'utf8')).toBe(S3_CONTENT);
    expect(s3.getStats().gets).toBeGreaterThanOrEqual(1);
    expect(s3.getStats().sigV4Failed).toBe(0);

    expect(recipMonitors.consoleErrors).toEqual([]);
    expect(recipMonitors.pageErrors).toEqual([]);
    expect(recipMonitors.serverErrors).toEqual([]);
    await recipCtx.close();

    // 6. Delete asset and verify S3 DELETE executed cleanly
    await alicePage.locator(`button[aria-label="Delete ${S3_FILENAME}"]`).click();
    await alicePage.getByRole('button', { name: 'Delete Asset' }).click();
    await expect(alicePage.locator('#assets-table-host')).toContainText('Your vault is empty');
    expect(s3.getStats().deletes).toBeGreaterThanOrEqual(1);
    expect(s3.getObjects().size).toBe(0);
    expect(s3.getStats().sigV4Failed).toBe(0);

    expect(aliceMonitors.consoleErrors).toEqual([]);
    expect(aliceMonitors.pageErrors).toEqual([]);
    expect(aliceMonitors.serverErrors).toEqual([]);
    await aliceCtx.close();
  });
});
