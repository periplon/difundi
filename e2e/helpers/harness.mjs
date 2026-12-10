import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const E2E_DIR = path.resolve(__dirname, '..');
export const REPO_ROOT = path.resolve(E2E_DIR, '..');
export const SERVER_BIN = path.join(REPO_ROOT, 'target', 'debug', 'difundi-server');
export const FRONTEND_DIR = path.join(REPO_ROOT, 'frontend');
export const PROOFS_DIR = path.join(REPO_ROOT, 'proofs');
export const PROOFS_VIDEOS_DIR = path.join(PROOFS_DIR, 'videos');
export const PROOFS_SCREENSHOTS_DIR = path.join(PROOFS_DIR, 'screenshots');
export const TMP_RUNS_DIR = path.join(E2E_DIR, '.tmp-runs');

export function ensureProofDirs() {
  fs.mkdirSync(PROOFS_VIDEOS_DIR, { recursive: true });
  fs.mkdirSync(PROOFS_SCREENSHOTS_DIR, { recursive: true });
  fs.mkdirSync(TMP_RUNS_DIR, { recursive: true });
}

export function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 15000, getLogs = () => '') {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${baseUrl}/api/health`);
      if (res.ok) {
        return await res.json();
      }
    } catch {
      // server still starting
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`difundi-server did not become healthy at ${baseUrl} within ${timeoutMs}ms.\nLogs:\n${getLogs()}`);
}

export async function startDifundiInstance({
  name = 'run',
  oauth,
  s3 = null,
  quotas = {},
  adminEmails = ['alice@acme.test'],
  rateLimits = {},
} = {}) {
  if (!fs.existsSync(SERVER_BIN)) {
    throw new Error(`Compiled binary not found at ${SERVER_BIN}`);
  }
  ensureProofDirs();

  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const runId = `${name}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const dataDir = path.join(TMP_RUNS_DIR, runId);
  fs.mkdirSync(dataDir, { recursive: true });

  const env = {
    ...process.env,
    RUST_LOG: 'info',
    DIFUNDI_BIND_ADDR: `127.0.0.1:${port}`,
    DIFUNDI_PUBLIC_BASE_URL: baseUrl,
    DIFUNDI_FRONTEND_DIR: FRONTEND_DIR,
    DIFUNDI_SECURE_COOKIES: 'false',
    DIFUNDI_DATA_DIR: dataDir,
    DIFUNDI_BLOB_BACKEND: s3 ? 's3' : 'local_fs',
    DIFUNDI_EMAIL_PROVIDER: 'file_capture',
    DIFUNDI_ENABLE_DEV_EMAIL_API: 'true',
    DIFUNDI_EMAIL_FROM: 'Difundi Security <noreply@difundi.test>',
    DIFUNDI_ADMIN_EMAILS: adminEmails.join(','),
    DIFUNDI_GOOGLE_CLIENT_ID: oauth.clientId,
    DIFUNDI_GOOGLE_CLIENT_SECRET: oauth.clientSecret,
    DIFUNDI_OAUTH_AUTH_URL: oauth.authUrl,
    DIFUNDI_OAUTH_TOKEN_URL: oauth.tokenUrl,
    DIFUNDI_OAUTH_USERINFO_URL: oauth.userinfoUrl,
    DIFUNDI_MAX_SINGLE_ASSET_BYTES: String(quotas.maxSingleAssetBytes ?? 262144),
    DIFUNDI_MAX_GROUP_BYTES: String(quotas.maxGroupBytes ?? 393216),
    DIFUNDI_DEFAULT_USER_QUOTA_BYTES: String(quotas.defaultUserQuotaBytes ?? 524288),
    DIFUNDI_RATE_LIMIT_API_PER_MIN: String(rateLimits.apiPerMin ?? 600),
    DIFUNDI_RATE_LIMIT_AUTH_PER_MIN: String(rateLimits.authPerMin ?? 120),
    DIFUNDI_RATE_LIMIT_DOWNLOAD_PER_MIN: String(rateLimits.downloadPerMin ?? 120),
    DIFUNDI_RATE_LIMIT_PASSPHRASE_FAIL_15M: String(rateLimits.passphraseFail15m ?? 20),
  };

  if (s3) {
    env.DIFUNDI_S3_BUCKET = 'difundi-e2e-bucket';
    env.DIFUNDI_S3_REGION = s3.region;
    env.DIFUNDI_S3_ENDPOINT_URL = s3.endpointUrl;
    env.DIFUNDI_S3_PREFIX = 'difundi/';
    env.DIFUNDI_S3_FORCE_PATH_STYLE = 'true';
    env.DIFUNDI_S3_ACCESS_KEY_ID = s3.accessKeyId;
    env.DIFUNDI_S3_SECRET_ACCESS_KEY = s3.secretAccessKey;
  }

  const logLines = [];
  const child = spawn(SERVER_BIN, [], {
    cwd: REPO_ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  child.stdout.on('data', (chunk) => {
    logLines.push(chunk.toString('utf8'));
  });
  child.stderr.on('data', (chunk) => {
    logLines.push(chunk.toString('utf8'));
  });

  const getLogs = () => logLines.join('');

  let exitedEarly = null;
  child.once('exit', (code, signal) => {
    exitedEarly = { code, signal };
  });

  try {
    const health = await waitForHealth(baseUrl, 15000, getLogs);
    return {
      baseUrl,
      port,
      dataDir,
      health,
      getLogs,
      async stop({ removeDataDir = true } = {}) {
        if (!exitedEarly && !child.killed) {
          child.kill('SIGTERM');
          await new Promise((resolve) => {
            const timer = setTimeout(() => {
              if (!child.killed) child.kill('SIGKILL');
              resolve();
            }, 4000);
            child.once('exit', () => {
              clearTimeout(timer);
              resolve();
            });
          });
        }
        if (removeDataDir && fs.existsSync(dataDir)) {
          fs.rmSync(dataDir, { recursive: true, force: true });
        }
      },
    };
  } catch (err) {
    if (!child.killed) child.kill('SIGKILL');
    throw err;
  }
}

export async function pace(page, ms = 400) {
  if (ms > 0) {
    await page.waitForTimeout(ms);
  }
}

export async function dismissConsentBannerIfVisible(page) {
  const rejectBtn = page.locator('#consent-reject-all-btn');
  try {
    await rejectBtn.waitFor({ state: 'visible', timeout: 2500 });
    await rejectBtn.click();
    await page.locator('#consent-banner').waitFor({ state: 'hidden', timeout: 5000 });
  } catch {
    // Banner not present or already dismissed
  }
  const closeBtns = page.locator('#toast-region .toast-close');
  let count = await closeBtns.count();
  while (count > 0) {
    try {
      await closeBtns.first().click({ timeout: 1000 });
    } catch {
      break;
    }
    await page.waitForTimeout(60);
    count = await closeBtns.count();
  }
}

export async function signInWithGoogle(page, email, { paceMs = 350, expectedUrlPattern = null } = {}) {
  const signInLink = page.locator('a[href^="/auth/google"]').first();
  await signInLink.waitFor({ state: 'visible', timeout: 10000 });
  await pace(page, paceMs);
  await signInLink.click();

  // Wait for the real local OAuth2 Account Picker page
  const accountBtn = page.locator(`[data-testid="oauth-account-${email}"]`);
  await accountBtn.waitFor({ state: 'visible', timeout: 10000 });
  await pace(page, paceMs);
  await accountBtn.click();

  if (expectedUrlPattern) {
    await page.waitForURL(expectedUrlPattern, { timeout: 10000 });
  } else {
    await page.waitForURL(/http:\/\/127\.0\.0\.1:\d+\//, { timeout: 10000 });
  }
  await page.waitForLoadState('networkidle');
  await pace(page, paceMs);
}

export function attachErrorMonitors(page) {
  const consoleErrors = [];
  const pageErrors = [];
  const serverErrors = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
  });
  page.on('response', (res) => {
    if (res.status() >= 500) {
      serverErrors.push(`${res.status()} ${res.request().method()} ${res.url()}`);
    }
  });

  return {
    consoleErrors,
    pageErrors,
    serverErrors,
    reset() {
      consoleErrors.length = 0;
      pageErrors.length = 0;
      serverErrors.length = 0;
    },
  };
}

function walkFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

export function inspectDiskEncryption(dataDir, forbiddenPlaintexts = []) {
  const allFiles = walkFiles(dataDir);
  const dbFiles = allFiles.filter((f) => /\.(db|sqlite|sqlite3|db-wal|db-shm|ldb|sled)$/i.test(f));
  const encFiles = allFiles.filter((f) => f.endsWith('.enc'));
  const badMagic = [];
  const plaintextLeaks = [];

  for (const encPath of encFiles) {
    const buf = fs.readFileSync(encPath);
    const magic = buf.subarray(0, 4).toString('ascii');
    if (magic !== 'DFND') {
      badMagic.push({ file: path.relative(dataDir, encPath), magic });
    }
    const asLatin1 = buf.toString('latin1');
    for (const secret of forbiddenPlaintexts) {
      if (secret && asLatin1.includes(secret)) {
        plaintextLeaks.push({ file: path.relative(dataDir, encPath), secret });
      }
    }
  }

  return {
    totalFiles: allFiles.length,
    dbFiles: dbFiles.map((f) => path.relative(dataDir, f)),
    encFileCount: encFiles.length,
    badMagic,
    plaintextLeaks,
  };
}
