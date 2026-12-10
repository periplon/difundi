import fs from 'node:fs';
import path from 'node:path';
import { test, expect } from '@playwright/test';
import AdmZip from 'adm-zip';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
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

const REPORT_FILENAME = 'quarterly-report.txt';
const REPORT_SECRET_MARKER = 'CONFIDENTIAL_Q4_REVENUE_MARKER_987654321';
const REPORT_CONTENT = [
  'DISTRIBUK Q4 EXECUTIVE SECURITY & REVENUE REPORT',
  '==============================================',
  `Marker: ${REPORT_SECRET_MARKER}`,
  'Post-Quantum Encryption: ML-KEM-1024 + X25519 + AES-256-GCM',
  'Status: Approved for authorized recipients only.',
  '',
].join('\n');

const SVG_FILENAME = 'architecture-diagram.svg';
const SVG_SECRET_MARKER = 'TOP_SECRET_ARCH_DIAGRAM_MARKER_123456';
const SVG_CONTENT = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 120" width="320" height="120">
  <rect width="320" height="120" rx="12" fill="#0F172A"/>
  <text x="20" y="52" fill="#60A5FA" font-family="sans-serif" font-size="16" font-weight="bold">Distribuk Hexagonal Architecture</text>
  <text x="20" y="84" fill="#E2E8F0" font-family="monospace" font-size="11">${SVG_SECRET_MARKER}</text>
</svg>
`;

const SHARE_PASSPHRASE = 'QuantumVault2026!';

function filterUnexpectedConsoleErrors(errors, allowedStatusCodes = []) {
  return errors.filter((msg) => {
    const match = /Failed to load resource: the server responded with a status of (\d{3})/.exec(msg);
    if (match && allowedStatusCodes.includes(Number(match[1]))) {
      return false;
    }
    return true;
  });
}

test.describe('01 · Distribuk Full End-to-End Walkthrough & Video Proof', () => {
  let oauth;
  let instance;
  let fixturesDir;
  let videoTempDir;

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'full-walkthrough',
      oauth,
      quotas: {
        maxSingleAssetBytes: 262144, // 256 KiB
        maxGroupBytes: 393216,       // 384 KiB
        defaultUserQuotaBytes: 524288, // 512 KiB
      },
      adminEmails: ['alice@acme.test'],
    });

    fixturesDir = path.join(TMP_RUNS_DIR, `fixtures-${Date.now()}`);
    videoTempDir = path.join(TMP_RUNS_DIR, `videos-${Date.now()}`);
    fs.mkdirSync(fixturesDir, { recursive: true });
    fs.mkdirSync(videoTempDir, { recursive: true });

    fs.writeFileSync(path.join(fixturesDir, REPORT_FILENAME), REPORT_CONTENT, 'utf8');
    fs.writeFileSync(path.join(fixturesDir, SVG_FILENAME), SVG_CONTENT, 'utf8');
    // 300 KiB file exceeding 256 KiB single-asset limit
    fs.writeFileSync(path.join(fixturesDir, 'oversized-archive.bin'), Buffer.alloc(300 * 1024, 0x41));
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
    if (fixturesDir && fs.existsSync(fixturesDir)) fs.rmSync(fixturesDir, { recursive: true, force: true });
    if (videoTempDir && fs.existsSync(videoTempDir)) fs.rmSync(videoTempDir, { recursive: true, force: true });
  });

  test('executes complete user journeys with real OAuth2 PKCE, quotas, shares, emails, audit proofs & disk encryption checks', async ({ browser }) => {
    // =========================================================================
    // PHASE 1: Alice Continuous Owner Walkthrough Video (1280x800, ZERO freeze!)
    // Covers: Landing -> Google OAuth2 PKCE -> Quota Rejection -> Uploads ->
    // Group Creation -> Share #1 (+ 1.5s QR modal) -> Share #2 Burn-After-Read ->
    // Share #3 Revoke Confirmation Modal -> Audit Log ML-DSA-65 Verify/Export/Filter ->
    // Quota & Security Admin Override + Email Outbox Preview!
    // =========================================================================
    const aliceContext = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: true,
      recordVideo: { dir: videoTempDir, size: { width: 1280, height: 800 } },
    });
    const alicePage = await aliceContext.newPage();
    const aliceMonitors = attachErrorMonitors(alicePage);

    // 1. Landing page & OAuth2 PKCE Sign-In
    await alicePage.goto(instance.baseUrl, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(alicePage);
    await expect(alicePage.locator('#landing-h1')).toContainText('Share sensitive assets');
    await expect(alicePage.locator('body')).toContainText('ML-KEM-1024');
    await expect(alicePage.locator('a[href^="/auth/google"]')).toContainText('Continue with Google');
    await pace(alicePage, 650);

    await signInWithGoogle(alicePage, 'alice@acme.test', { paceMs: 450 });

    // Verify authenticated Dashboard posture
    await expect(alicePage.locator('.user-email')).toHaveText('alice@acme.test');
    await expect(alicePage.locator('.topbar-pq-pill')).toContainText('ML-KEM-1024 + AES-256-GCM');
    await expect(alicePage.locator('.quota-pill-btn')).toContainText(/512(\.0)?[\s\u00A0]KiB/);
    await expect(alicePage.locator('.user-meta')).toContainText('Admin');

    // Verify OAuth2 PKCE S256 server stats
    const oauthStatsAfterAlice = oauth.getStats();
    expect(oauthStatsAfterAlice.authRequests).toBeGreaterThanOrEqual(1);
    expect(oauthStatsAfterAlice.pkceValidations).toBeGreaterThanOrEqual(1);
    expect(oauthStatsAfterAlice.tokenExchanges).toBeGreaterThanOrEqual(1);
    expect(oauthStatsAfterAlice.userinfoRequests).toBeGreaterThanOrEqual(1);

    // 2. Quota Enforcement Test (Client-side + Server-side 413)
    await alicePage.setInputFiles('#asset-file-input', path.join(fixturesDir, 'oversized-archive.bin'));
    await expect(alicePage.locator('#toast-region')).toContainText('exceeds the single-asset limit');
    await expect(alicePage.locator('#assets-table-host')).toContainText('Your vault is empty');
    await pace(alicePage, 600);

    const meJson = await alicePage.evaluate(async () => {
      const res = await fetch('/api/me', { credentials: 'same-origin' });
      return res.json();
    });
    const serverQuotaRes = await aliceContext.request.post(`${instance.baseUrl}/api/assets`, {
      headers: {
        'X-Distribuk-CSRF': '1',
        'X-CSRF-Token': meJson.csrf_token,
      },
      multipart: {
        file: {
          name: 'oversized-direct.bin',
          mimeType: 'application/octet-stream',
          buffer: Buffer.alloc(300 * 1024, 0x42),
        },
      },
    });
    expect(serverQuotaRes.status()).toBe(413);
    const serverQuotaBody = await serverQuotaRes.json();
    expect(serverQuotaBody.error.code).toBe('SINGLE_ASSET_TOO_LARGE');

    // 3. Upload 2 Real Assets & Create Asset Group
    await alicePage.setInputFiles('#asset-file-input', [
      path.join(fixturesDir, REPORT_FILENAME),
      path.join(fixturesDir, SVG_FILENAME),
    ]);
    await expect(alicePage.locator('#assets-table-host')).toContainText(REPORT_FILENAME);
    await expect(alicePage.locator('#assets-table-host')).toContainText(SVG_FILENAME);
    await expect(alicePage.locator('#assets-table-host .hash-copy-chip')).toHaveCount(2);
    await expect(alicePage.locator('.quota-pill-btn')).not.toContainText(/0[\s\u00A0]B \//);
    await pace(alicePage, 500);

    // Create Asset Group "Q4 Launch Pack"
    await alicePage.getByRole('button', { name: 'Create Group' }).click();
    await expect(alicePage.locator('#group-name-input')).toBeVisible();
    await pace(alicePage, 350);
    await alicePage.fill('#group-name-input', 'Q4 Launch Pack');
    await alicePage.fill('#group-desc-input', 'Confidential Q4 launch artifacts for executive review');
    const checkboxes = alicePage.locator('.asset-picker-list input[type="checkbox"]');
    const cbCount = await checkboxes.count();
    expect(cbCount).toBe(2);
    for (let i = 0; i < cbCount; i++) {
      await checkboxes.nth(i).check();
    }
    await expect(alicePage.locator('#group-modal-form')).toContainText('2 assets selected');
    await pace(alicePage, 400);
    await alicePage.locator('button[form="group-modal-form"]').click();
    await expect(alicePage.locator('.group-card')).toContainText('Q4 Launch Pack');
    await expect(alicePage.locator('.group-card')).toContainText('2 files');
    await pace(alicePage, 500);

    // 4. Create Share #1 (Q4 Launch Pack, SpecificEmails=bob@acme.test, Passphrase, MaxDownloads=2, 24h, Notify + Invite)
    await alicePage.locator('.group-card').getByRole('button', { name: 'Share Group' }).click();
    await expect(alicePage.locator('#create-share-form')).toBeVisible();
    await pace(alicePage, 350);

    await alicePage.fill('#share-title-input', 'Q4 Launch Pack — Bob Review');
    await alicePage.locator('label[data-policy="specific_emails"]').click();
    await alicePage.fill('#share-email-input', 'bob@acme.test');
    await alicePage.locator('#share-email-input').press('Enter');
    await expect(alicePage.locator('.chip-list').first()).toContainText('bob@acme.test');

    // Enable passphrase
    await alicePage.locator('label[for="share-use-passphrase"]').click();
    await alicePage.fill('#share-passphrase-input', SHARE_PASSPHRASE);

    // Max downloads = 2, 24h preset active
    await alicePage.fill('#share-max-dl', '2');

    // Notifications: Notify owner checked + send invites checked
    await expect(alicePage.locator('#share-notify-owner')).toBeChecked();
    await alicePage.locator('label[for="share-send-invites"]').click();
    await expect(alicePage.locator('#share-send-invites')).toBeChecked();
    await pace(alicePage, 450);

    await alicePage.locator('button[form="create-share-form"]').click();

    // Share Ready QR Modal opens — visibly pause 1.5s so human reviewers clearly see the QR code!
    await expect(alicePage.locator('#qr-share-url')).toBeVisible();
    const share1Url = await alicePage.locator('#qr-share-url').inputValue();
    expect(share1Url).toMatch(/\/s\/[A-Za-z0-9_-]+$/);
    const share1Token = share1Url.split('/s/')[1];

    const qrSvg = alicePage.locator('.qr-frame svg');
    await expect(qrSvg).toBeVisible();
    const qrPathD = await qrSvg.locator('path').first().getAttribute('d').catch(() => null);
    const qrRectCount = await qrSvg.locator('rect').count();
    expect((qrPathD && qrPathD.length > 100) || qrRectCount > 20).toBe(true);
    await pace(alicePage, 1500);
    await alicePage.getByRole('button', { name: 'Done' }).click();

    // Verify /api/dev/emails requires admin authentication (unauthenticated -> 401)
    const unauthEmailsRes = await fetch(`${instance.baseUrl}/api/dev/emails`);
    expect(unauthEmailsRes.status).toBe(401);

    // Verify ShareInvite email delivered to bob@acme.test via Admin-authenticated /api/dev/emails (NEVER contains passphrase!)
    const devEmails1Res = await aliceContext.request.get(`${instance.baseUrl}/api/dev/emails`);
    expect(devEmails1Res.ok()).toBe(true);
    const devEmails1 = await devEmails1Res.json();
    const inviteEmail = devEmails1.emails.find(
      (e) => e.category === 'share_invite' && e.to === 'bob@acme.test'
    );
    expect(inviteEmail).toBeTruthy();
    expect(inviteEmail.text_body).toContain(share1Url);
    expect(inviteEmail.text_body).not.toContain(SHARE_PASSPHRASE);
    expect(inviteEmail.html_body).not.toContain(SHARE_PASSPHRASE);

    // 5. Create Share #2 (Burn-After-Read Public Link for quarterly-report.txt)
    const reportRow = alicePage.locator('#assets-table-host tbody tr', { hasText: REPORT_FILENAME });
    await reportRow.getByRole('button', { name: 'Share' }).click();
    await expect(alicePage.locator('#create-share-form')).toBeVisible();
    await alicePage.fill('#share-title-input', 'One-Time Q4 Report');
    await alicePage.locator('button[data-preset="burn"]').click();
    await expect(alicePage.locator('#share-burn-toggle')).toBeChecked();
    await pace(alicePage, 400);
    await alicePage.locator('button[form="create-share-form"]').click();

    await expect(alicePage.locator('#qr-share-url')).toBeVisible();
    const share2Url = await alicePage.locator('#qr-share-url').inputValue();
    expect(share2Url).toMatch(/\/s\/[A-Za-z0-9_-]+$/);
    const share2Token = share2Url.split('/s/')[1];
    await pace(alicePage, 500);
    await alicePage.getByRole('button', { name: 'Done' }).click();

    // 6. Create Share #3 (Temporary Share to demonstrate interactive Revocation Modal in Alice's video)
    const svgRow = alicePage.locator('#assets-table-host tbody tr', { hasText: SVG_FILENAME });
    await svgRow.getByRole('button', { name: 'Share' }).click();
    await expect(alicePage.locator('#create-share-form')).toBeVisible();
    await alicePage.fill('#share-title-input', 'Draft Architecture Preview');
    await pace(alicePage, 300);
    await alicePage.locator('button[form="create-share-form"]').click();
    await expect(alicePage.locator('#qr-share-url')).toBeVisible();
    const share3Url = await alicePage.locator('#qr-share-url').inputValue();
    await alicePage.getByRole('button', { name: 'Done' }).click();

    // 7. Shares Tab -> Verify active shares & Revoke Share #3 with confirmation modal
    await alicePage.locator('#tab-shares').click();
    const share1Card = alicePage.locator('.share-item', { hasText: 'Q4 Launch Pack — Bob Review' });
    await expect(share1Card).toContainText('Active');
    await expect(share1Card).toContainText('0 / 2 downloads');
    await expect(share1Card).toContainText('Expires in');
    await pace(alicePage, 500);

    const share3Card = alicePage.locator('.share-item', { hasText: 'Draft Architecture Preview' });
    await share3Card.getByRole('button', { name: 'Revoke' }).click();
    await expect(alicePage.locator('#revoke-reason-input')).toBeVisible();
    await alicePage.fill('#revoke-reason-input', 'Superseded by final Q4 Launch Pack');
    await pace(alicePage, 600);
    await alicePage.getByRole('button', { name: 'Revoke Share' }).click();
    await expect(share3Card).toContainText('Revoked');
    await pace(alicePage, 600);

    // 8. Tamper-Proof Audit Log Verification, Proof Downloads & Event Type Filtering
    await alicePage.locator('#tab-audit').click();
    await expect(alicePage.locator('.verify-banner')).toContainText('Audit Chain Verified');
    await expect(alicePage.locator('.verify-banner')).toContainText('ML-DSA-65');
    await expect(alicePage.locator('.verify-banner')).toContainText('Signer Key ID:');
    await pace(alicePage, 600);

    // Re-Verify Chain
    await alicePage.getByRole('button', { name: 'Re-Verify Chain' }).click();
    await expect(alicePage.locator('#toast-region')).toContainText('Audit chain verified');
    await pace(alicePage, 500);

    // Download Signed Proof (JSON)
    const [jsonProofDl] = await Promise.all([
      alicePage.waitForEvent('download'),
      alicePage.getByRole('button', { name: 'Download Signed Proof (JSON)' }).click(),
    ]);
    const jsonProofPath = await jsonProofDl.path();
    const proofBundle = JSON.parse(fs.readFileSync(jsonProofPath, 'utf8'));
    expect(proofBundle.chain_verified).toBe(true);
    expect(Array.isArray(proofBundle.entries)).toBe(true);
    expect(proofBundle.entries.length).toBeGreaterThanOrEqual(6);
    expect(typeof proofBundle.ml_dsa_65_public_key_b64).toBe('string');
    expect(proofBundle.ml_dsa_65_public_key_b64.length).toBeGreaterThan(100);
    expect(typeof proofBundle.bundle_signature_b64).toBe('string');
    expect(proofBundle.bundle_signature_b64.length).toBeGreaterThan(100);
    expect(typeof proofBundle.entries[0].entry_hash).toBe('string');
    expect(typeof proofBundle.entries[0].signature_b64).toBe('string');
    await pace(alicePage, 350);

    // Download CSV
    const [csvDl] = await Promise.all([
      alicePage.waitForEvent('download'),
      alicePage.getByRole('button', { name: 'Download CSV' }).click(),
    ]);
    const csvPath = await csvDl.path();
    const csvContent = fs.readFileSync(csvPath, 'utf8');
    const csvLines = csvContent.trim().split('\n');
    expect(csvLines.length).toBeGreaterThanOrEqual(7);
    expect(csvLines[0]).toContain('sequence');
    await pace(alicePage, 350);

    // Verify Audit Event Type filter dropdown works with snake_case enum ('share_created')
    const auditEventFilterRespPromise = alicePage.waitForResponse((r) =>
      r.url().includes('/api/audit?') && r.url().includes('event_type=share_created')
    );
    await alicePage.locator('select[aria-label="Filter audit log by event type"]').selectOption('share_created');
    const auditFilterResp = await auditEventFilterRespPromise;
    expect(auditFilterResp.status()).toBe(200);
    await expect(alicePage.locator('.audit-table')).toContainText('Share Created');
    await pace(alicePage, 500);
    await alicePage.locator('select[aria-label="Filter audit log by event type"]').selectOption('');
    await pace(alicePage, 350);

    // 9. Quota & Security Tab -> Admin Per-User Quota Override & Email Outbox Preview
    await alicePage.locator('#tab-security').click();
    await expect(alicePage.locator('#admin-quotas-heading')).toBeVisible();
    await expect(alicePage.locator('#outbox-heading')).toBeVisible();
    await expect(alicePage.locator('.outbox-item').first()).toBeVisible();
    await pace(alicePage, 400);

    // Set custom quota override for bob@acme.test -> 250 MiB
    await alicePage.fill('#admin-quota-email', 'bob@acme.test');
    await alicePage.fill('#admin-quota-size', '250');
    await alicePage.selectOption('#admin-quota-unit', String(1024 * 1024));
    await pace(alicePage, 350);
    await alicePage.getByRole('button', { name: 'Set Override' }).click();
    await expect(alicePage.locator('.data-table')).toContainText('bob@acme.test');
    await expect(alicePage.locator('.data-table')).toContainText(/250(\.0)?[\s\u00A0]MiB/);
    await pace(alicePage, 450);

    // Expand captured invite email in Email Outbox Preview
    await alicePage.locator('.outbox-header-btn').first().scrollIntoViewIfNeeded();
    await alicePage.locator('.outbox-header-btn').first().click();
    await expect(alicePage.locator('.outbox-body')).toBeVisible();
    await pace(alicePage, 700);

    // Reload and verify quota override persists
    await alicePage.reload({ waitUntil: 'networkidle' });
    await alicePage.locator('#tab-security').click();
    await expect(alicePage.locator('.data-table')).toContainText('bob@acme.test');
    await expect(alicePage.locator('.data-table')).toContainText(/250(\.0)?[\s\u00A0]MiB/);
    await pace(alicePage, 450);

    // Close Alice's video context NOW so desktop-e2e-walkthrough.webm has ZERO idle freezes!
    expect(aliceMonitors.consoleErrors).toEqual([]);
    expect(aliceMonitors.pageErrors).toEqual([]);
    expect(aliceMonitors.serverErrors).toEqual([]);
    const aliceVideoPath = await alicePage.video().path();
    const aliceStorageState = await aliceContext.storageState();
    await aliceContext.close();
    fs.copyFileSync(aliceVideoPath, path.join(PROOFS_VIDEOS_DIR, 'desktop-e2e-walkthrough.webm'));

    // =========================================================================
    // PHASE 2: Cohesive Recipient Portal Security Walkthrough Video (1280x800)
    // Single smooth continuous recording proving ALL THREE security stories:
    //   A. Eve (unauthorized) -> Google OAuth2 -> 403 Access Restricted (1.5s pause)
    //   B. Switch Google Account -> Bob (authorized) -> Wrong passphrase (1.2s pause)
    //      -> Correct passphrase -> Unlock & Download All as ZIP
    //   C. Share #2 Burn-After-Read -> Download -> Reload -> 410 Exhausted (1.5s pause)
    // =========================================================================
    const recipientCtx = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: true,
      recordVideo: { dir: videoTempDir, size: { width: 1280, height: 800 } },
    });
    const recipientPage = await recipientCtx.newPage();
    const recipientMonitors = attachErrorMonitors(recipientPage);

    // A. Unauthorized User Blocked (eve@outsider.test)
    await recipientPage.goto(share1Url, { waitUntil: 'networkidle' });
    await dismissConsentBannerIfVisible(recipientPage);
    await expect(recipientPage.locator('#portal-state-title')).toContainText('Q4 Launch Pack — Bob Review');
    await expect(recipientPage.locator('a[href^="/auth/google"]')).toContainText('Sign in with Google to verify access');
    await pace(recipientPage, 500);

    await signInWithGoogle(recipientPage, 'eve@outsider.test', {
      paceMs: 450,
      expectedUrlPattern: new RegExp(`/s/${share1Token}`),
    });

    await expect(recipientPage.locator('.badge-danger')).toContainText('Access Restricted');
    await expect(recipientPage.locator('#portal-state-title')).toContainText('Your account is not authorized');
    const eveBodyText = await recipientPage.locator('body').innerText();
    expect(eveBodyText).not.toContain(REPORT_FILENAME);
    expect(eveBodyText).not.toContain(SVG_FILENAME);

    // Verify direct API download as Eve is rejected with 403 ACCESS_DENIED
    const eveDownloadResp = await recipientCtx.request.get(
      `${instance.baseUrl}/api/shares/${share1Token}/download-zip`
    );
    expect(eveDownloadResp.status()).toBe(403);
    const eveErrJson = await eveDownloadResp.json();
    expect(eveErrJson.error.code).toBe('ACCESS_DENIED');

    // Visibly pause 1.5s on the Access Restricted screen for clear video proof!
    await pace(recipientPage, 1500);

    // B. Switch Google Account -> Bob (authorized) + Passphrase + ZIP Download
    await recipientPage.getByRole('button', { name: 'Switch Google Account' }).click();
    const bobAccountBtn = recipientPage.locator('[data-testid="oauth-account-bob@acme.test"]');
    await bobAccountBtn.waitFor({ state: 'visible', timeout: 10000 });
    await pace(recipientPage, 450);
    await bobAccountBtn.click();
    await recipientPage.waitForURL(new RegExp(`/s/${share1Token}`), { timeout: 10000 });
    await recipientPage.waitForLoadState('networkidle');

    // Passphrase prompt
    await expect(recipientPage.locator('#portal-passphrase-input')).toBeVisible();
    await pace(recipientPage, 450);

    // Wrong passphrase first — pause 1.2s on inline error
    await recipientPage.fill('#portal-passphrase-input', 'WrongPassphrase999');
    await recipientPage.getByRole('button', { name: 'Unlock Share' }).click();
    const passAlert = recipientPage.locator('.portal-passphrase-form [role="alert"]');
    await expect(passAlert).toBeVisible();
    await expect(passAlert).toContainText(/invalid|incorrect/i);
    await pace(recipientPage, 1200);

    // Correct passphrase
    await recipientPage.fill('#portal-passphrase-input', SHARE_PASSPHRASE);
    await recipientPage.getByRole('button', { name: 'Unlock Share' }).click();

    await expect(recipientPage.locator('.portal-file-list')).toContainText(REPORT_FILENAME);
    await expect(recipientPage.locator('.portal-file-list')).toContainText(SVG_FILENAME);
    await expect(recipientPage.locator('.portal-file-list .hash-copy-chip')).toHaveCount(2);
    await expect(recipientPage.locator('.portal-unlocked-card')).toContainText('2 downloads remaining');
    await pace(recipientPage, 650);

    // Click Download All as ZIP and verify byte-for-byte contents
    const [zipDownload] = await Promise.all([
      recipientPage.waitForEvent('download'),
      recipientPage.getByRole('button', { name: /Download All as ZIP/i }).click(),
    ]);
    const zipPath = await zipDownload.path();
    expect(zipPath).toBeTruthy();
    const zipBuf = fs.readFileSync(zipPath);
    expect(zipBuf.length).toBeGreaterThan(100);

    const zip = new AdmZip(zipBuf);
    const zipEntryNames = zip.getEntries().map((e) => e.entryName).sort();
    expect(zipEntryNames).toEqual([SVG_FILENAME, REPORT_FILENAME].sort());
    expect(zip.readAsText(REPORT_FILENAME)).toBe(REPORT_CONTENT);
    expect(zip.readAsText(SVG_FILENAME)).toBe(SVG_CONTENT);

    // Remaining downloads should now be 1
    await expect(recipientPage.locator('.portal-unlocked-card')).toContainText('Final download (Burn After Read)');
    await pace(recipientPage, 800);

    // C. Share #2 Burn-After-Read Expiration Verification
    await recipientPage.goto(share2Url, { waitUntil: 'networkidle' });
    await expect(recipientPage.locator('.portal-unlocked-card')).toContainText('Final download (Burn After Read)');
    await expect(recipientPage.locator('.portal-file-list')).toContainText(REPORT_FILENAME);
    await pace(recipientPage, 600);

    const [singleDl] = await Promise.all([
      recipientPage.waitForEvent('download'),
      recipientPage.locator('.portal-file-row').getByRole('button', { name: 'Download' }).click(),
    ]);
    const singleDlPath = await singleDl.path();
    expect(fs.readFileSync(singleDlPath, 'utf8')).toBe(REPORT_CONTENT);

    // Reload Share #2 and pause 1.5s on the Exhausted / 410 Gone screen
    await recipientPage.reload({ waitUntil: 'networkidle' });
    await expect(recipientPage.locator('.portal-status-card')).toContainText(/Download Limit Reached|exhausted/i);
    await pace(recipientPage, 1500);

    // Verify direct API download returns 410 SHARE_EXHAUSTED
    const exhaustedZipResp = await recipientCtx.request.get(
      `${instance.baseUrl}/api/shares/${share2Token}/download-zip`
    );
    expect(exhaustedZipResp.status()).toBe(410);
    const exhaustedJson = await exhaustedZipResp.json();
    expect(exhaustedJson.error.code).toBe('SHARE_EXHAUSTED');

    // Also verify revoked Share #3 displays Revoked in portal
    await recipientPage.goto(share3Url, { waitUntil: 'networkidle' });
    await expect(recipientPage.locator('.portal-status-card')).toContainText('Revoked');
    await pace(recipientPage, 800);

    expect(filterUnexpectedConsoleErrors(recipientMonitors.consoleErrors, [401, 403, 410])).toEqual([]);
    expect(recipientMonitors.pageErrors).toEqual([]);
    expect(recipientMonitors.serverErrors).toEqual([]);

    const recipientVideoPath = await recipientPage.video().path();
    await recipientCtx.close();
    fs.copyFileSync(recipientVideoPath, path.join(PROOFS_VIDEOS_DIR, 'recipient-portal-walkthrough.webm'));

    // =========================================================================
    // PHASE 3: Post-Recipient Verification (Emails, Audit Integrity & Disk)
    // =========================================================================
    const aliceVerifyCtx = await browser.newContext({ storageState: aliceStorageState });
    const allEmailsRes = await aliceVerifyCtx.request.get(`${instance.baseUrl}/api/dev/emails`);
    expect(allEmailsRes.ok()).toBe(true);
    const allEmails = (await allEmailsRes.json()).emails;

    const unauthAlertEmail = allEmails.find(
      (e) => e.category === 'unauthorized_access_alert' && e.to === 'alice@acme.test'
    );
    expect(unauthAlertEmail).toBeTruthy();
    expect(unauthAlertEmail.text_body).toContain('eve@outsider.test');

    const receiptEmail = allEmails.find(
      (e) => e.category === 'download_receipt' && e.to === 'alice@acme.test'
    );
    expect(receiptEmail).toBeTruthy();
    expect(receiptEmail.text_body).toContain('bob@acme.test');

    const expiredEmail = allEmails.find(
      (e) => e.category === 'share_expired_alert' && e.to === 'alice@acme.test'
    );
    expect(expiredEmail).toBeTruthy();

    // Verify full audit chain integrity across ALL owner + recipient events
    const auditVerifyRes = await aliceVerifyCtx.request.get(`${instance.baseUrl}/api/audit/verify`);
    expect(auditVerifyRes.ok()).toBe(true);
    const auditVerifyJson = await auditVerifyRes.json();
    expect(auditVerifyJson.valid).toBe(true);
    expect(auditVerifyJson.entries_verified).toBeGreaterThanOrEqual(12);
    await aliceVerifyCtx.close();

    // Disk Encryption-at-Rest Verification (Zero Plaintext, Zero DB)
    const diskAudit = inspectDiskEncryption(instance.dataDir, [
      REPORT_FILENAME,
      SVG_FILENAME,
      REPORT_SECRET_MARKER,
      SVG_SECRET_MARKER,
      'alice@acme.test',
      'bob@acme.test',
      'eve@outsider.test',
      SHARE_PASSPHRASE,
    ]);
    console.log('DISK_ENCRYPTION_AUDIT:', JSON.stringify(diskAudit));
    expect(diskAudit.dbFiles).toEqual([]);
    expect(diskAudit.encFileCount).toBeGreaterThan(0);
    expect(diskAudit.badMagic).toEqual([]);
    expect(diskAudit.plaintextLeaks).toEqual([]);
  });
});
