import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { test, expect } from '@playwright/test';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import { startMockS3Server } from '../mock-s3-server.mjs';
import {
  SERVER_BIN,
  REPO_ROOT,
  FRONTEND_DIR,
  TMP_RUNS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  signInWithGoogle,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
} from '../helpers/harness.mjs';

test.describe('Segmented Hot/Cold S3/Tigris Audit Log Archival (E2E)', () => {
  test('fails fast on startup when DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS > 0 without S3 config', async () => {
    ensureProofDirs();
    const failDataDir = path.join(TMP_RUNS_DIR, `fail-fast-audit-${Date.now()}`);
    fs.mkdirSync(failDataDir, { recursive: true });
    try {
      const result = spawnSync(SERVER_BIN, [], {
        cwd: REPO_ROOT,
        timeout: 10000,
        encoding: 'utf8',
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          RUST_LOG: 'info',
          DISTRIBUK_BIND_ADDR: '127.0.0.1:0',
          DISTRIBUK_FRONTEND_DIR: FRONTEND_DIR,
          DISTRIBUK_DATA_DIR: failDataDir,
          DISTRIBUK_BLOB_BACKEND: 'local_fs',
          DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS: '7',
          DISTRIBUK_GOOGLE_CLIENT_ID: 'dummy-client',
          DISTRIBUK_GOOGLE_CLIENT_SECRET: 'dummy-secret',
        },
      });
      expect(result.status).not.toBe(0);
      const combined = `${result.stdout || ''}\n${result.stderr || ''}`;
      expect(combined).toContain('DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS');
    } finally {
      fs.rmSync(failDataDir, { recursive: true, force: true });
    }
  });

  test('reaper seals PQ-encrypted segments to S3/Tigris with Object Lock, prunes local disk, enforces admin-only deep verify, supports queries/exports, and detects S3 tampering', async ({
    browser,
    page,
  }) => {
    const oauth = await startMockOAuthServer();
    const s3 = await startMockS3Server();
    const app = await startDistribukInstance({
      name: 's3-audit-archival',
      oauth,
      s3,
      reaperIntervalSecs: 1,
      extraEnv: {
        DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS: '4',
        DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES: '1',
        DISTRIBUK_AUDIT_S3_CONSISTENT: 'true',
        DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE: 'GOVERNANCE',
        DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS: '30',
      },
    });
    const monitors = attachErrorMonitors(page);

    try {
      // 1. Sign in as admin Alice and generate real signed audit entries (login + upload + share)
      await page.goto(app.baseUrl);
      await dismissConsentBannerIfVisible(page);
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 100 });

      const meRes = await page.request.get(`${app.baseUrl}/api/me`);
      expect(meRes.status()).toBe(200);
      const me = await meRes.json();
      const csrfToken = me.csrf_token || '';
      expect(csrfToken.length).toBeGreaterThan(10);

      // Upload a file via real API to generate AssetUploaded audit entry
      const uploadRes = await page.request.post(`${app.baseUrl}/api/assets`, {
        headers: {
          'X-Distribuk-CSRF': '1',
          'X-CSRF-Token': csrfToken,
          Origin: app.baseUrl,
        },
        multipart: {
          file: {
            name: 'audit-secret-doc.txt',
            mimeType: 'text/plain',
            buffer: Buffer.from('TOP-SECRET-AUDIT-PAYLOAD-NEVER-PLAINTEXT-IN-S3'),
          },
        },
      });
      expect(uploadRes.status()).toBe(201);
      const uploadedAsset = await uploadRes.json();

      // Create a share to generate ShareCreated audit entry
      const shareRes = await page.request.post(`${app.baseUrl}/api/shares`, {
        headers: {
          'X-Distribuk-CSRF': '1',
          'X-CSRF-Token': csrfToken,
          Origin: app.baseUrl,
          'Content-Type': 'application/json',
        },
        data: {
          target: { type: 'single_asset', asset_id: uploadedAsset.id },
          title: 'Archived Audit Proof Share',
          access_policy: { type: 'public_link' },
          expiration_policy: {},
          notify_owner_on_download: false,
          send_invite_emails: false,
        },
      });
      expect(shareRes.status()).toBe(201);

      // 2. Wait for reaper to finish ALL phases: S3 PUT -> HEAD -> checkpoints.audit.enc -> local prune
      const cpPath = path.join(app.dataDir, 'audit', 'checkpoints.audit.enc');
      const prunedEntry1 = path.join(app.dataDir, 'audit', 'entries', '000000000001.audit.enc');
      let archivedKeys = [];
      const deadline = Date.now() + 15000;
      while (Date.now() < deadline) {
        const objs = s3.getObjects();
        archivedKeys = [...objs.keys()]
          .filter(
            (k) =>
              k.startsWith('/distribuk-e2e-bucket/distribuk/audit/segments/') &&
              k.endsWith('.segment.enc')
          )
          .sort();
        if (archivedKeys.length > 0 && fs.existsSync(cpPath) && !fs.existsSync(prunedEntry1)) {
          break;
        }
        await page.waitForTimeout(250);
      }
      expect(archivedKeys.length).toBeGreaterThanOrEqual(1);
      expect(fs.existsSync(cpPath)).toBe(true);
      expect(fs.existsSync(prunedEntry1)).toBe(false);

      // Verify SigV4 passed on every S3 request, PQ-envelope magic ("DSTB"), zero plaintext,
      // and Tigris / Conditional-PUT / Object-Lock / Content-MD5 headers were recorded!
      const statsAfterArchive = s3.getStats();
      expect(statsAfterArchive.sigV4Failed).toBe(0);
      expect(statsAfterArchive.sigV4Verified).toBeGreaterThanOrEqual(2);

      const segKey = archivedKeys[0];
      const segBuf = s3.getObjects().get(segKey);
      expect(segBuf.subarray(0, 4).toString('ascii')).toBe('DSTB');
      expect(segBuf.toString('latin1')).not.toContain('alice@acme.test');
      expect(segBuf.toString('latin1')).not.toContain('Archived Audit Proof Share');

      const segMeta = s3.getObjectMeta(segKey);
      expect(segMeta).not.toBeNull();
      expect(segMeta.tigrisConsistent).toBe(true);
      expect(segMeta.ifNoneMatch).toBe('*');
      expect(segMeta.objectLockMode).toBe('GOVERNANCE');
      expect(segMeta.objectLockRetainUntilDate).toBeTruthy();
      expect(segMeta.contentMd5).toBeTruthy();

      expect(fs.readFileSync(cpPath).subarray(0, 4).toString('ascii')).toBe('DSTB');

      // 3. Fast verification (default) must perform ZERO S3 GETs and succeed
      const getsBeforeFast = s3.getStats().gets;
      const fastRes = await page.request.get(`${app.baseUrl}/api/audit/verify`);
      expect(fastRes.status()).toBe(200);
      const fastReport = await fastRes.json();
      expect(fastReport.valid).toBe(true);
      expect(fastReport.deep_verified).toBe(false);
      expect(fastReport.archived_segments_count).toBeGreaterThanOrEqual(1);
      expect(fastReport.archived_segments_verified).toBe(0);
      expect(fastReport.archived_entries_covered).toBeGreaterThanOrEqual(1);
      expect(fastReport.checkpoints_verified).toBe(fastReport.archived_segments_count);
      expect(s3.getStats().gets).toBe(getsBeforeFast);

      // 4. Deep verification (`GET /api/audit/verify?deep=true`) right after fast verify
      //    downloads each archived segment ONCE (not 2x!) and cross-checks S3 via ListObjectsV2.
      const statsBeforeDeep = s3.getStats();
      const deepRes = await page.request.get(`${app.baseUrl}/api/audit/verify?deep=true`);
      expect(deepRes.status()).toBe(200);
      const deepReport = await deepRes.json();
      const statsAfterDeep = s3.getStats();
      expect(deepReport.valid).toBe(true);
      expect(deepReport.deep_verified).toBe(true);
      expect(deepReport.archived_segments_verified).toBe(deepReport.archived_segments_count);
      expect(deepReport.entries_verified).toBe(deepReport.last_sequence);
      expect(statsAfterDeep.lists).toBeGreaterThanOrEqual(statsBeforeDeep.lists + 1);
      expect(statsAfterDeep.sigV4Failed).toBe(0);
      // With 4s retention, no concurrent rotation occurred during deep verify -> strictly 1x S3 GETs
      if (statsAfterDeep.puts === statsBeforeDeep.puts) {
        expect(statsAfterDeep.gets - statsBeforeDeep.gets).toBe(deepReport.archived_segments_count);
      }

      // 5. Non-admin user must be denied `deep=true` (403 FORBIDDEN) while fast verify works
      const bobCtx = await browser.newContext();
      const bobPage = await bobCtx.newPage();
      try {
        await bobPage.goto(app.baseUrl);
        await dismissConsentBannerIfVisible(bobPage);
        await signInWithGoogle(bobPage, 'bob@acme.test', { paceMs: 100 });
        const bobDeepRes = await bobPage.request.get(`${app.baseUrl}/api/audit/verify?deep=true`);
        expect(bobDeepRes.status()).toBe(403);
        const bobFastRes = await bobPage.request.get(`${app.baseUrl}/api/audit/verify`);
        expect(bobFastRes.status()).toBe(200);
        // Non-admin listing must NOT leak global archived_total
        const bobListRes = await bobPage.request.get(`${app.baseUrl}/api/audit`);
        expect(bobListRes.status()).toBe(200);
        const bobPageJson = await bobListRes.json();
        expect(bobPageJson.archived_total).toBe(0);
      } finally {
        await bobCtx.close();
      }

      // 6. Hot-only listing (`GET /api/audit`, default include_archived=false) incurs ZERO S3 GETs
      const getsBeforeHotList = s3.getStats().gets;
      const hotListRes = await page.request.get(`${app.baseUrl}/api/audit`);
      expect(hotListRes.status()).toBe(200);
      const hotPage = await hotListRes.json();
      expect(hotPage.includes_archived).toBe(false);
      expect(hotPage.archived_total).toBeGreaterThanOrEqual(1);
      expect(s3.getStats().gets).toBe(getsBeforeHotList);

      // 7. Archived-inclusive listing (`GET /api/audit?include_archived=true`) returns complete history from seq 1
      const fullListRes = await page.request.get(`${app.baseUrl}/api/audit?include_archived=true`);
      expect(fullListRes.status()).toBe(200);
      const fullPage = await fullListRes.json();
      expect(fullPage.includes_archived).toBe(true);
      expect(fullPage.entries.some((e) => e.sequence === 1)).toBe(true);
      expect(fullPage.total).toBeGreaterThanOrEqual(fullPage.archived_total);

      // 8. Export JSON & CSV include archived entries by default
      const exportJsonRes = await page.request.get(`${app.baseUrl}/api/audit/export?format=json`);
      expect(exportJsonRes.status()).toBe(200);
      const proofBundle = await exportJsonRes.json();
      expect(proofBundle.chain_verified).toBe(true);
      expect(proofBundle.entries.some((e) => e.sequence === 1)).toBe(true);

      const exportCsvRes = await page.request.get(`${app.baseUrl}/api/audit/export?format=csv`);
      expect(exportCsvRes.status()).toBe(200);
      const csvText = await exportCsvRes.text();
      expect(csvText).toContain('sequence,id,timestamp');
      expect(csvText).toContain('\r\n1,');

      // 9. Tampering with an archived S3 segment MUST be detected by `?deep=true`
      //    AND fail closed on `GET /api/audit/export?format=json` (never silently drop entries!)
      s3.tamperObject(segKey, (buf) => {
        buf[buf.length - 1] ^= 0xff;
        return buf;
      });
      const tamperedRes = await page.request.get(`${app.baseUrl}/api/audit/verify?deep=true`);
      expect(tamperedRes.status()).toBe(200);
      const tamperedReport = await tamperedRes.json();
      expect(tamperedReport.valid).toBe(false);
      expect(tamperedReport.errors.length).toBeGreaterThanOrEqual(1);
      expect(
        tamperedReport.errors.some(
          (e) => e.reason.includes('tamper') || e.reason.includes('digest')
        )
      ).toBe(true);

      const tamperedExportRes = await page.request.get(
        `${app.baseUrl}/api/audit/export?format=json`
      );
      expect(tamperedExportRes.status()).not.toBe(200);

      expect(monitors.consoleErrors).toEqual([]);
      expect(monitors.pageErrors).toEqual([]);
      expect(monitors.serverErrors).toEqual([]);
    } finally {
      await app.stop();
      await s3.close();
      await oauth.close();
    }
  });
});
