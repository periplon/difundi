import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { startMockOAuthServer } from '../mock-oauth-server.mjs';
import {
  PROOFS_DIR,
  PROOFS_SCREENSHOTS_DIR,
  ensureProofDirs,
  startDistribukInstance,
  signInWithGoogle,
  dismissConsentBannerIfVisible,
  attachErrorMonitors,
  inspectDiskEncryption,
} from '../helpers/harness.mjs';

// ---------------------------------------------------------------------------
// Deterministic Pure-Node Binary Fixtures (zero external assets, < 16 KiB)
// ---------------------------------------------------------------------------

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

/**
 * Generates a real 240x160 RGBA PNG showing a crisp high-contrast geometric
 * post-quantum vault diagram with transparent outer corners to showcase the
 * checkerboard transparency backdrop.
 */
function buildQuantumSealPng(width = 240, height = 160) {
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (width * 4 + 1);
    raw[rowStart] = 0; // filter: None
    for (let x = 0; x < width; x += 1) {
      const idx = rowStart + 1 + x * 4;
      const inOuter = x >= 12 && x < width - 12 && y >= 12 && y < height - 12;
      const onBorder =
        inOuter && (x < 16 || x >= width - 16 || y < 16 || y >= height - 16);
      const cx = width / 2;
      const cy = height / 2;
      const dx = x - cx;
      const dy = y - cy;
      const dist = Math.hypot(dx, dy);

      if (!inOuter) {
        // Transparent margin so checkerboard backdrop is clearly visible
        raw[idx] = 0;
        raw[idx + 1] = 0;
        raw[idx + 2] = 0;
        raw[idx + 3] = 0;
      } else if (onBorder) {
        // Royal blue frame (#1D4ED8)
        raw[idx] = 29;
        raw[idx + 1] = 78;
        raw[idx + 2] = 216;
        raw[idx + 3] = 255;
      } else if (dist >= 34 && dist <= 46) {
        // Quantum seal ring (#60A5FA)
        raw[idx] = 96;
        raw[idx + 1] = 165;
        raw[idx + 2] = 250;
        raw[idx + 3] = 255;
      } else if (dist < 22) {
        // Gold core (#F59E0B)
        raw[idx] = 245;
        raw[idx + 1] = 158;
        raw[idx + 2] = 11;
        raw[idx + 3] = 255;
      } else if (Math.abs(dx) < 3 || Math.abs(dy) < 3) {
        // Subtle axis crosshairs (#334155)
        raw[idx] = 51;
        raw[idx + 1] = 65;
        raw[idx + 2] = 85;
        raw[idx + 3] = 255;
      } else {
        // Deep slate vault canvas (#0F172A)
        raw[idx] = 15;
        raw[idx + 1] = 23;
        raw[idx + 2] = 42;
        raw[idx + 3] = 255;
      }
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw)),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

/**
 * Generates a real valid RIFF/WAVE 16-bit PCM mono 8 kHz 2.0s sine chime (32,044 bytes).
 */
function buildTestWav() {
  const sampleRate = 8000;
  const numSamples = 16000;
  const dataSize = numSamples * 2;
  const buf = Buffer.alloc(44 + dataSize);
  buf.write('RIFF', 0, 'ascii');
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write('WAVE', 8, 'ascii');
  buf.write('fmt ', 12, 'ascii');
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write('data', 36, 'ascii');
  buf.writeUInt32LE(dataSize, 40);
  for (let i = 0; i < numSamples; i += 1) {
    const sample = Math.round(Math.sin((2 * Math.PI * 440 * i) / sampleRate) * 12000);
    buf.writeInt16LE(sample, 44 + i * 2);
  }
  return buf;
}

/**
 * Generates a real valid single-page PDF 1.4 with accurate byte xref offsets.
 */
function buildMinimalPdf() {
  const stream = 'BT /F1 18 Tf 54 720 Td (Distribuk Post-Quantum Vault - Verified PDF Proof) Tj ET\n';
  const objects = [
    '1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n',
    '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
    '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n',
    '4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n',
    `5 0 obj\n<< /Length ${Buffer.byteLength(stream, 'ascii')} >>\nstream\n${stream}endstream\nendobj\n`,
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objects) {
    offsets.push(Buffer.byteLength(pdf, 'ascii'));
    pdf += obj;
  }
  const xrefPos = Buffer.byteLength(pdf, 'ascii');
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.from(pdf, 'ascii');
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const PNG_BUF = buildQuantumSealPng(240, 160);
const PNG_SHA = sha256Hex(PNG_BUF);

const JSON_MINIFIED = JSON.stringify({
  vault: 'Distribuk',
  kem: 'ML-KEM-1024',
  signature: 'ML-DSA-65',
  multilingual: 'café · 日本語 · مرحبا',
  xssProbeLiteral: "<script>window.__xss=1</script><img src=x onerror='window.__xss=1'>",
  verified: true,
});
const JSON_SHA = sha256Hex(Buffer.from(JSON_MINIFIED, 'utf8'));

const MD_CONTENT =
  '# Security Briefing — Post-Quantum Asset Preview\n\n'
  + 'This deliberately long line verifies that the Wrap Lines toggle switches white-space cleanly between pre-wrap and pre across desktop, tablet, and mobile viewports without introducing horizontal overflow.\n\n'
  + '- ML-KEM-1024 + X25519 + AES-256-GCM\n- Dual magic-byte verification\n';
const MD_BUF = Buffer.from(MD_CONTENT, 'utf8');

const WAV_BUF = buildTestWav();
const PDF_BUF = buildMinimalPdf();
const SPOOFED_PDF_BUF = Buffer.from('<html><script>window.__xss=1</script>%PDF-1.4\n', 'utf8');
const HTML_XSS_BUF = Buffer.from(
  '<!doctype html><html><body><script>window.__xss=1</script><img src=x onerror="window.__xss=1"></body></html>',
  'utf8',
);
const XHTML_XSS_BUF = Buffer.from(
  '<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><body><script>window.__xss=1</script></body></html>',
  'utf8',
);
const SVG_XSS_BUF = Buffer.from(
  '<svg xmlns="http://www.w3.org/2000/svg" onload="window.__xss=1"><script>window.__xss=1</script><rect width="64" height="64"/></svg>',
  'utf8',
);
const JS_XSS_BUF = Buffer.from('window.__xss = 1;\n', 'utf8');
const BIN_BUF = Buffer.from(Array.from({ length: 256 }, (_, i) => (0xde + i) & 0xff));
const BIN_SHA = sha256Hex(BIN_BUF);

// ---------------------------------------------------------------------------
// Helpers & Probes
// ---------------------------------------------------------------------------

async function waitForNextFrames(page) {
  await page.evaluate(
    () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))),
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

async function installBlobAndXssProbes(context) {
  await context.addInitScript(() => {
    const created = [];
    const revoked = [];
    const active = new Set();
    const origCreate = URL.createObjectURL.bind(URL);
    const origRevoke = URL.revokeObjectURL.bind(URL);

    URL.createObjectURL = function patchedCreateObjectURL(obj) {
      const url = origCreate(obj);
      created.push(url);
      active.add(url);
      return url;
    };
    URL.revokeObjectURL = function patchedRevokeObjectURL(url) {
      revoked.push(url);
      active.delete(url);
      return origRevoke(url);
    };

    window.__blobUrlTracker = {
      snapshot: () => ({
        createdCount: created.length,
        revokedCount: revoked.length,
        activeCount: active.size,
        active: Array.from(active),
      }),
    };
  });
}

async function measurePreviewUxConformance(page, label, { checkTableWrap = false } = {}) {
  await page.waitForTimeout(220);
  await waitForNextFrames(page);

  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'])
    .analyze();

  const metrics = await page.evaluate((shouldCheckTable) => {
    const docEl = document.documentElement;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const overflow = {
      scrollWidth: docEl.scrollWidth,
      clientWidth: docEl.clientWidth,
      hasHorizontalOverflow: docEl.scrollWidth > docEl.clientWidth + 1,
    };

    const bodyStyle = getComputedStyle(document.body);
    const bodyPx = parseFloat(bodyStyle.fontSize) || 0;
    const h1s = Array.from(document.querySelectorAll('h1')).filter((n) => n.offsetParent !== null);
    const h2s = Array.from(document.querySelectorAll('h2')).filter((n) => n.offsetParent !== null);
    const maxH1Px = h1s.reduce((m, n) => Math.max(m, parseFloat(getComputedStyle(n).fontSize) || 0), 0);
    const maxH2Px = h2s.reduce((m, n) => Math.max(m, parseFloat(getComputedStyle(n).fontSize) || 0), 0);
    const typography = {
      bodyPx,
      h1Count: h1s.length,
      maxH1Px,
      maxH2Px,
      bodyAtLeast14: bodyPx >= 14,
      hierarchyValid: h1s.length === 1 && bodyPx >= 14 && maxH1Px > maxH2Px && maxH2Px > bodyPx,
    };

    const modal = document.querySelector('#modal-root .modal-dialog');
    const modalIssues = [];
    if (modal && modal.offsetParent !== null) {
      const mRect = modal.getBoundingClientRect();
      if (mRect.top < -1 || mRect.left < -1 || mRect.right > vw + 1 || mRect.bottom > vh + 2) {
        modalIssues.push({
          issue: 'modal_exceeds_viewport',
          rect: { left: Math.round(mRect.left), right: Math.round(mRect.right), bottom: Math.round(mRect.bottom) },
          viewport: { vw, vh },
        });
      }
      const btns = Array.from(modal.querySelectorAll('button, a[href], select, input'));
      for (const b of btns) {
        if (b.offsetParent === null) continue;
        const r = b.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.right > mRect.right + 2 || r.left < mRect.left - 2) {
          modalIssues.push({
            issue: 'control_clipped_in_modal',
            text: (b.innerText || b.getAttribute('aria-label') || b.id || b.tagName).trim().slice(0, 40),
          });
        }
      }
    }

    // Check visible interactive tap targets (in modal when open, else whole doc)
    const scopeRoot = modal && modal.offsetParent !== null ? modal : document;
    const interactive = Array.from(
      scopeRoot.querySelectorAll('button, a[href], input:not([type="hidden"]), select, textarea'),
    ).filter((el) => {
      if (el.offsetParent === null) return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    const smallTargets = [];
    for (const el of interactive) {
      const r = el.getBoundingClientRect();
      if (r.width < 43.5 || r.height < 43.5) {
        smallTargets.push({
          tag: el.tagName.toLowerCase(),
          id: el.id || null,
          text: (el.innerText || el.getAttribute('aria-label') || '').trim().slice(0, 40),
          width: Math.round(r.width * 10) / 10,
          height: Math.round(r.height * 10) / 10,
        });
      }
    }

    const topbarCollisions = [];
    const topbar = document.querySelector('.topbar-inner');
    if (topbar) {
      const kids = Array.from(topbar.children).filter((n) => n.offsetParent !== null);
      for (let i = 0; i < kids.length; i += 1) {
        for (let j = i + 1; j < kids.length; j += 1) {
          const a = kids[i].getBoundingClientRect();
          const b = kids[j].getBoundingClientRect();
          const overlapX = Math.min(a.right, b.right) - Math.max(a.left, b.left);
          const overlapY = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
          if (overlapX > 2 && overlapY > 2) {
            topbarCollisions.push({ i, j, overlapX: Math.round(overlapX), overlapY: Math.round(overlapY) });
          }
        }
      }
    }

    const tableWrapOverflows = [];
    if (shouldCheckTable) {
      for (const tw of document.querySelectorAll('.table-wrap')) {
        if (tw.offsetParent === null) continue;
        if (tw.scrollWidth > tw.clientWidth + 2) {
          tableWrapOverflows.push({ scrollWidth: tw.scrollWidth, clientWidth: tw.clientWidth });
        }
      }
    }

    const missingI18nKeys = Array.from(window.__distribukMissingI18nKeys || []);
    return {
      overflow,
      typography,
      modalIssues,
      checkedTargets: interactive.length,
      smallTargets,
      topbarCollisions,
      tableWrapOverflows,
      missingI18nKeys,
    };
  }, checkTableWrap);

  return {
    label,
    viewport: page.viewportSize(),
    axeViolations: axe.violations.map((v) => ({
      id: v.id,
      impact: v.impact,
      nodes: v.nodes.length,
      targets: v.nodes.slice(0, 3).map((n) => n.target),
    })),
    ...metrics,
  };
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------

test.describe.serial('In-Browser Asset Preview (Security, CSP, Blob Lifecycle, Burn-After-Read & Visual Proofs)', () => {
  let oauth = null;
  let instance = null;
  const previewSecurity = {
    mimeCategoriesVerified: [],
    activeContentBlocked: [],
    spoofedPdfPolyglotBlocked: false,
    unsupportedBinarySafe: [],
    xssCanaryUntouched: false,
    zeroExtraNetworkDownloadVerified: false,
    blobUrlsCreated: 0,
    blobUrlsRevoked: 0,
    danglingBlobUrls: -1,
    abortControllerCleanCloseVerified: false,
    burnAfterReadGuardrailVerified: false,
    cspAndSecurityHeadersVerified: false,
    focusRestorationVerified: false,
  };

  test.beforeAll(async () => {
    ensureProofDirs();
    oauth = await startMockOAuthServer();
    instance = await startDistribukInstance({
      name: 'asset-preview',
      oauth,
      adminEmails: ['alice@acme.test'],
    });
  });

  test.afterAll(async () => {
    if (instance) await instance.stop({ removeDataDir: true });
    if (oauth) await oauth.close();
  });

  test('1. Proves per-MIME preview, active-content & polyglot blocking, CSP, zero-leak Blob cleanup, AbortController & Burn-After-Read non-bypass', async ({
    browser,
  }) => {
    const ownerCtx = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      permissions: ['clipboard-read', 'clipboard-write'],
      acceptDownloads: true,
    });
    await installBlobAndXssProbes(ownerCtx);
    const page = await ownerCtx.newPage();
    const errors = attachErrorMonitors(page);

    const downloadReqCounts = new Map();
    page.on('request', (req) => {
      const url = req.url();
      const m = url.match(/\/api\/assets\/([^/]+)\/download/);
      if (m) {
        downloadReqCounts.set(m[1], (downloadReqCounts.get(m[1]) || 0) + 1);
      }
    });

    try {
      await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 120 });
      await dismissConsentBannerIfVisible(page);

      // 1. Verify hardened CSP on GET /
      const rootResp = await page.request.get(`${instance.baseUrl}/`);
      const csp = rootResp.headers()['content-security-policy'] || '';
      expect(csp).toContain("script-src 'self'");
      expect(csp).not.toContain("script-src 'self' blob:");
      expect(csp).toContain("img-src 'self' https: data: blob:");
      expect(csp).toContain("media-src 'self' blob:");
      expect(csp).toContain('frame-src blob:');
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(rootResp.headers()['x-content-type-options']).toBe('nosniff');
      expect(rootResp.headers()['x-frame-options']).toBe('DENY');
      previewSecurity.cspAndSecurityHeadersVerified = true;

      // 2. Upload all binary/text/active-XSS/spoofed fixtures via file input
      const fileInput = page.locator('input[type="file"]');
      await fileInput.setInputFiles([
        { name: 'quantum-seal-diagram.png', mimeType: 'image/png', buffer: PNG_BUF },
        { name: 'security-briefing.md', mimeType: 'text/markdown', buffer: MD_BUF },
        { name: 'vault-chime-test.wav', mimeType: 'audio/wav', buffer: WAV_BUF },
        { name: 'compliance-certificate.pdf', mimeType: 'application/pdf', buffer: PDF_BUF },
        { name: 'spoofed-polyglot.pdf', mimeType: 'application/pdf', buffer: SPOOFED_PDF_BUF },
        { name: 'xss-probe.html', mimeType: 'text/html', buffer: HTML_XSS_BUF },
        { name: 'xss-vector.xhtml', mimeType: 'application/xhtml+xml', buffer: XHTML_XSS_BUF },
        { name: 'xss-vector.svg', mimeType: 'image/svg+xml', buffer: SVG_XSS_BUF },
        { name: 'malicious.js', mimeType: 'text/javascript', buffer: JS_XSS_BUF },
        { name: 'firmware-blob.bin', mimeType: 'application/octet-stream', buffer: BIN_BUF },
      ]);
      await expect(page.locator('#assets-table-host tbody tr')).toHaveCount(10, { timeout: 30000 });

      // Also create a minified JSON asset via Paste Text composer (parity proof)
      await page.locator('#ingest-tab-paste').click();
      await page.locator('#paste-filename-input').fill('pq-release-manifest.json');
      await page.locator('#paste-format-select').selectOption('json');
      await page.locator('#paste-text-input').fill(JSON_MINIFIED);
      await page.locator('#paste-submit-btn').click();
      await expect(page.locator('#assets-table-host tbody tr')).toHaveCount(11);
      await dismissAllToasts(page);

      // Lookup uploaded asset IDs via API
      const assetsRes = await page.request.get(`${instance.baseUrl}/api/assets`);
      const { assets } = await assetsRes.json();
      const byName = new Map(assets.map((a) => [a.filename, a]));

      // 3. Assert Preview button presence/absence strictly matches domain security policy
      // (text/html is now SandboxedHtml — full live-spy sandbox verification is in spec 12)
      for (const previewableName of [
        'quantum-seal-diagram.png',
        'pq-release-manifest.json',
        'security-briefing.md',
        'vault-chime-test.wav',
        'compliance-certificate.pdf',
        'xss-probe.html',
      ]) {
        const row = page.locator('#assets-table-host tbody tr', { hasText: previewableName });
        await expect(row.locator('.preview-trigger-btn')).toHaveCount(1);
      }
      expect(byName.get('xss-probe.html')?.preview?.kind).toBe('sandboxed_html');
      for (const blockedName of ['xss-vector.xhtml', 'xss-vector.svg', 'malicious.js', 'firmware-blob.bin']) {
        const row = page.locator('#assets-table-host tbody tr', { hasText: blockedName });
        await expect(row.locator('.preview-trigger-btn')).toHaveCount(0);
      }
      previewSecurity.activeContentBlocked.push('application/xhtml+xml', 'image/svg+xml', 'text/javascript');
      previewSecurity.unsupportedBinarySafe.push('application/octet-stream');
      expect(await page.evaluate(() => window.__xss)).toBeUndefined();

      // Verify download still works for unsupported binary + check response headers
      const binAsset = byName.get('firmware-blob.bin');
      const binDlResp = await page.request.get(`${instance.baseUrl}/api/assets/${binAsset.id}/download`);
      expect(binDlResp.status()).toBe(200);
      expect(binDlResp.headers()['content-disposition']).toMatch(/^attachment;/);
      expect(binDlResp.headers()['x-content-type-options']).toBe('nosniff');
      expect(binDlResp.headers()['x-distribuk-preview-verified']).toBe('0');
      expect(binDlResp.headers()['x-content-sha256']).toBe(BIN_SHA);

      // 4. Owner PNG Image Preview -> decode, dimensions, zoom, zero-extra-network download, Escape focus return & Blob revoke
      const pngAsset = byName.get('quantum-seal-diagram.png');
      const pngTrigger = page.locator(`#dash-preview-btn-${pngAsset.id}`);
      await page.evaluate((id) => {
        window.__previewTrigger = document.getElementById(id);
      }, `dash-preview-btn-${pngAsset.id}`);
      await pngTrigger.click();

      const dialog = page.locator('#modal-root [role="dialog"][aria-modal="true"]');
      await expect(dialog).toBeVisible();
      const img = dialog.locator('img.preview-image');
      await expect(img).toBeVisible();
      await expect
        .poll(() =>
          img.evaluate((el) => ({
            complete: el.complete,
            w: el.naturalWidth,
            h: el.naturalHeight,
            isBlob: el.src.startsWith('blob:'),
          })),
        )
        .toEqual({ complete: true, w: 240, h: 160, isBlob: true });
      await expect(dialog.locator('.preview-meta-readout')).toContainText('240 × 160');

      // Toggle Zoom Fit <-> Actual Size (100%)
      await dialog.locator('#preview-zoom-btn').click();
      await expect(dialog.locator('#preview-zoom-btn')).toHaveAttribute('aria-pressed', 'true');
      await expect(dialog.locator('.preview-image-stage')).toHaveClass(/is-actual-size/);
      await dialog.locator('#preview-zoom-btn').click();
      await expect(dialog.locator('#preview-zoom-btn')).toHaveAttribute('aria-pressed', 'false');

      // In-modal Download MUST save exact SHA-256 bytes with ZERO extra network request!
      expect(downloadReqCounts.get(pngAsset.id)).toBe(1);
      const [pngDlEvent] = await Promise.all([
        page.waitForEvent('download'),
        dialog.locator('#preview-download-btn').click(),
      ]);
      const pngDlPath = await pngDlEvent.path();
      expect(sha256Hex(fs.readFileSync(pngDlPath))).toBe(PNG_SHA);
      expect(downloadReqCounts.get(pngAsset.id)).toBe(1);
      previewSecurity.zeroExtraNetworkDownloadVerified = true;

      // Press Escape -> modal closes, focus returns to exact trigger, blob URL revoked
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      expect(await page.evaluate(() => document.activeElement === window.__previewTrigger)).toBe(true);
      previewSecurity.focusRestorationVerified = true;
      const afterPngBlobs = await page.evaluate(() => window.__blobUrlTracker.snapshot());
      // Download anchor revokes after 1500ms; wait briefly so activeCount hits 0
      await expect
        .poll(() => page.evaluate(() => window.__blobUrlTracker.snapshot().activeCount))
        .toBe(0);
      expect(afterPngBlobs.createdCount).toBeGreaterThanOrEqual(1);
      previewSecurity.mimeCategoriesVerified.push('image/png');

      // 5. Owner JSON (Pretty-Print + XSS textContent safety + Copy) & Markdown (Wrap Lines)
      const jsonAsset = byName.get('pq-release-manifest.json');
      await page.locator(`#dash-preview-btn-${jsonAsset.id}`).click();
      await expect(dialog).toBeVisible();
      const pre = dialog.locator('pre.preview-code-pre');
      await expect(pre).toContainText('<script>window.__xss=1</script>');
      expect(await dialog.locator('script').count()).toBe(0);
      expect(await page.evaluate(() => window.__xss)).toBeUndefined();
      // Pretty JSON defaults to ON (multi-line), toggle OFF -> single line, toggle ON -> multi-line
      await expect(dialog.locator('#preview-pretty-btn')).toHaveAttribute('aria-pressed', 'true');
      const prettyLines = (await pre.textContent()).split('\n').length;
      expect(prettyLines).toBeGreaterThan(4);
      await dialog.locator('#preview-pretty-btn').click();
      await expect(dialog.locator('#preview-pretty-btn')).toHaveAttribute('aria-pressed', 'false');
      expect((await pre.textContent()).split('\n').length).toBe(1);
      await dialog.locator('#preview-copy-text-btn').click();
      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(JSON_MINIFIED);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      previewSecurity.mimeCategoriesVerified.push('application/json');

      const mdAsset = byName.get('security-briefing.md');
      await page.locator(`#dash-preview-btn-${mdAsset.id}`).click();
      await expect(dialog).toBeVisible();
      await expect(dialog.locator('#preview-wrap-btn')).toHaveAttribute('aria-pressed', 'true');
      expect(await dialog.locator('pre.preview-code-pre').evaluate((n) => getComputedStyle(n).whiteSpace)).toBe('pre-wrap');
      await dialog.locator('#preview-wrap-btn').click();
      await expect(dialog.locator('#preview-wrap-btn')).toHaveAttribute('aria-pressed', 'false');
      expect(await dialog.locator('pre.preview-code-pre').evaluate((n) => getComputedStyle(n).whiteSpace)).toBe('pre');
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      previewSecurity.mimeCategoriesVerified.push('text/markdown');

      // 6. Owner Audio (WAV) Preview -> metadata decodes cleanly, blob revoked on close
      const wavAsset = byName.get('vault-chime-test.wav');
      await page.locator(`#dash-preview-btn-${wavAsset.id}`).click();
      await expect(dialog).toBeVisible();
      const audio = dialog.locator('audio.preview-audio-player');
      await expect(audio).toBeVisible();
      await expect
        .poll(() =>
          audio.evaluate((el) => ({
            readyOk: el.readyState >= 1,
            durationOk: Number.isFinite(el.duration) && el.duration > 0.3,
            hasError: Boolean(el.error),
            isBlob: el.src.startsWith('blob:'),
          })),
        )
        .toEqual({ readyOk: true, durationOk: true, hasError: false, isBlob: true });
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect
        .poll(() => page.evaluate(() => window.__blobUrlTracker.snapshot().activeCount))
        .toBe(0);
      previewSecurity.mimeCategoriesVerified.push('audio/wav');

      // 7. Owner PDF Preview (verified isolated iframe) + Spoofed HTML-as-PDF Polyglot Blocking
      const pdfAsset = byName.get('compliance-certificate.pdf');
      await page.locator(`#dash-preview-btn-${pdfAsset.id}`).click();
      await expect(dialog).toBeVisible();
      const pdfFrame = dialog.locator('iframe.preview-pdf-frame');
      await expect(pdfFrame).toBeVisible();
      expect(await pdfFrame.getAttribute('src')).toMatch(/^blob:/);
      expect(await pdfFrame.getAttribute('referrerpolicy')).toBe('no-referrer');
      expect(await pdfFrame.getAttribute('allow')).toBe(
        "camera 'none'; microphone 'none'; geolocation 'none'; payment 'none'",
      );
      await expect(dialog.locator('#preview-pdf-fallback-hint')).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect
        .poll(() => page.evaluate(() => window.__blobUrlTracker.snapshot().activeCount))
        .toBe(0);
      previewSecurity.mimeCategoriesVerified.push('application/pdf');

      // Spoofed HTML-as-PDF polyglot MUST fail backend magic-byte header AND NOT mount an <iframe>
      const spoofedAsset = byName.get('spoofed-polyglot.pdf');
      const spoofedHeaderResp = await page.request.get(`${instance.baseUrl}/api/assets/${spoofedAsset.id}/download`);
      expect(spoofedHeaderResp.status()).toBe(200);
      expect(spoofedHeaderResp.headers()['x-distribuk-preview-verified']).toBe('0');
      await page.locator(`#dash-preview-btn-${spoofedAsset.id}`).click();
      await expect(dialog).toBeVisible();
      await expect(dialog.locator('.preview-error-stage')).toBeVisible();
      await expect(dialog.locator('iframe')).toHaveCount(0);
      expect(await page.evaluate(() => window.__xss)).toBeUndefined();
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      previewSecurity.spoofedPdfPolyglotBlocked = true;

      // 8. AbortController race: close modal mid-fetch -> zero dangling blob URLs, zero errors
      const delayRoute = async (route) => {
        await new Promise((r) => setTimeout(r, 600));
        await route.continue();
      };
      await page.route(`**/api/assets/${pngAsset.id}/download`, delayRoute);
      await page.locator(`#dash-preview-btn-${pngAsset.id}`).click();
      await expect(dialog.locator('.preview-loading-state')).toBeVisible();
      await page.waitForTimeout(80);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await page.waitForTimeout(700);
      await page.unroute(`**/api/assets/${pngAsset.id}/download`, delayRoute);
      await expect(dialog).toHaveCount(0);
      const blobSnap = await page.evaluate(() => window.__blobUrlTracker.snapshot());
      expect(blobSnap.activeCount).toBe(0);
      previewSecurity.blobUrlsCreated = blobSnap.createdCount;
      previewSecurity.blobUrlsRevoked = blobSnap.revokedCount;
      previewSecurity.danglingBlobUrls = blobSnap.activeCount;
      previewSecurity.abortControllerCleanCloseVerified = true;

      // 9. Create Hybrid Group Share (max_downloads: 5) + Burn-After-Read Share (max_downloads: 1)
      const meRes = await page.request.get(`${instance.baseUrl}/api/me`);
      const { csrf_token: csrf } = await meRes.json();
      const grpRes = await page.request.post(`${instance.baseUrl}/api/groups`, {
        headers: { 'x-distribuk-csrf': '1', 'x-csrf-token': csrf },
        data: {
          name: 'Preview Hybrid Bundle',
          asset_ids: [pngAsset.id, jsonAsset.id, binAsset.id],
        },
      });
      expect(grpRes.status()).toBe(201);
      const grp = await grpRes.json();

      const hybridShareRes = await page.request.post(`${instance.baseUrl}/api/shares`, {
        headers: { 'x-distribuk-csrf': '1', 'x-csrf-token': csrf },
        data: {
          target: { type: 'asset_group', group_id: grp.id },
          title: 'Hybrid Preview Pack',
          access_policy: { type: 'public_link' },
          expiration_policy: { max_downloads: 5 },
        },
      });
      expect(hybridShareRes.status()).toBe(201);
      const hybridShare = await hybridShareRes.json();

      const burnShareRes = await page.request.post(`${instance.baseUrl}/api/shares`, {
        headers: { 'x-distribuk-csrf': '1', 'x-csrf-token': csrf },
        data: {
          target: { type: 'single_asset', asset_id: pngAsset.id },
          title: 'Burn-After-Read Seal',
          access_policy: { type: 'public_link' },
          expiration_policy: { max_downloads: 1 },
        },
      });
      expect(burnShareRes.status()).toBe(201);
      const burnShare = await burnShareRes.json();

      // 10. Recipient Portal: Hybrid Group Share single-charge preview + local download
      const recCtx = await browser.newContext({
        viewport: { width: 1440, height: 900 },
        acceptDownloads: true,
      });
      await installBlobAndXssProbes(recCtx);
      const recPage = await recCtx.newPage();
      const recErrors = attachErrorMonitors(recPage);
      const portalDlCounts = new Map();
      recPage.on('request', (req) => {
        const m = req.url().match(/\/api\/shares\/[^/]+\/download\/([^/?]+)/);
        if (m) portalDlCounts.set(m[1], (portalDlCounts.get(m[1]) || 0) + 1);
      });

      try {
        await recPage.goto(`${instance.baseUrl}/s/${hybridShare.token}`, { waitUntil: 'networkidle' });
        await dismissConsentBannerIfVisible(recPage);
        await expect(recPage.locator('#portal-preview-quota-note')).toContainText('5 downloads remaining');
        await expect(recPage.locator(`#portal-preview-btn-${pngAsset.id}`)).toBeVisible();
        await expect(recPage.locator(`#portal-preview-btn-${jsonAsset.id}`)).toBeVisible();
        await expect(recPage.locator(`#portal-preview-btn-${binAsset.id}`)).toHaveCount(0);

        // Preview PNG -> consumes 1 download -> in-modal save consumes 0 extra downloads!
        await recPage.locator(`#portal-preview-btn-${pngAsset.id}`).click();
        const recDialog = recPage.locator('#modal-root [role="dialog"][aria-modal="true"]');
        await expect(recDialog.locator('img.preview-image')).toBeVisible();
        await expect(recDialog.locator('.preview-footer-hint')).toBeVisible();
        const [portalPngDl] = await Promise.all([
          recPage.waitForEvent('download'),
          recDialog.locator('#preview-download-btn').click(),
        ]);
        expect(sha256Hex(fs.readFileSync(await portalPngDl.path()))).toBe(PNG_SHA);
        expect(portalDlCounts.get(pngAsset.id)).toBe(1);
        await recPage.keyboard.press('Escape');
        await expect(recDialog).toHaveCount(0);
        // Verify recipient portal Blob URLs are revoked cleanly
        await expect
          .poll(() => recPage.evaluate(() => window.__blobUrlTracker.snapshot().activeCount))
          .toBe(0);
        expect((await recPage.evaluate(() => window.__blobUrlTracker.snapshot())).createdCount).toBeGreaterThanOrEqual(1);
        // Background refresh decremented remaining downloads specifically from 5 -> 4
        await expect(recPage.locator('#portal-preview-quota-note')).toContainText('4 downloads remaining');

        // 11. Recipient Portal: Burn-After-Read (max_downloads: 1) confirmation & 410 non-bypass
        let burnFetchCount = 0;
        recPage.on('request', (req) => {
          if (req.url().includes(`/api/shares/${burnShare.token}/download/`)) {
            burnFetchCount += 1;
          }
        });

        await recPage.goto(`${instance.baseUrl}/s/${burnShare.token}`, { waitUntil: 'networkidle' });
        await expect(recPage.locator('#portal-preview-quota-note')).toBeVisible();
        await recPage.locator(`#portal-preview-btn-${pngAsset.id}`).click();

        // Confirmation dialog MUST appear BEFORE any fetch!
        const confirmDlg = recPage.locator('#modal-root [role="dialog"][aria-modal="true"]');
        await expect(confirmDlg).toContainText('Use Final Download to Preview?');
        expect(burnFetchCount).toBe(0);

        // Cancel -> still 0 fetches!
        await confirmDlg.getByRole('button', { name: 'Cancel' }).click();
        await expect(confirmDlg).toHaveCount(0);
        expect(burnFetchCount).toBe(0);

        // Confirm -> consumes sole download, renders PNG, allows local save with 0 extra fetches!
        await recPage.locator(`#portal-preview-btn-${pngAsset.id}`).click();
        await confirmDlg.getByRole('button', { name: 'Preview & Use Final Download' }).click();
        await expect(recDialog.locator('img.preview-image')).toBeVisible();
        expect(burnFetchCount).toBe(1);

        const [burnSaveDl] = await Promise.all([
          recPage.waitForEvent('download'),
          recDialog.locator('#preview-download-btn').click(),
        ]);
        expect(sha256Hex(fs.readFileSync(await burnSaveDl.path()))).toBe(PNG_SHA);
        expect(burnFetchCount).toBe(1);

        await recPage.keyboard.press('Escape');
        await expect(recDialog).toHaveCount(0);
        // Verify Burn-After-Read preview Blob URL revoked before reload
        await expect
          .poll(() => recPage.evaluate(() => window.__blobUrlTracker.snapshot().activeCount))
          .toBe(0);
        // Share is now Exhausted (410) — cannot be bypassed via reload or direct API!
        await recPage.reload({ waitUntil: 'networkidle' });
        await expect(recPage.locator('.portal-status-card')).toContainText(/Download Limit Reached|Exhausted/i);
        const retryApi = await recPage.request.get(
          `${instance.baseUrl}/api/shares/${burnShare.token}/download/${pngAsset.id}`,
        );
        expect(retryApi.status()).toBe(410);
        previewSecurity.burnAfterReadGuardrailVerified = true;

        expect(await recPage.evaluate(() => window.__xss)).toBeUndefined();
        expect(recErrors.consoleErrors).toEqual([]);
        expect(recErrors.pageErrors).toEqual([]);
        expect(recErrors.serverErrors).toEqual([]);
      } finally {
        await recCtx.close();
      }

      // 12. Audit chain valid & PQ disk encryption zero plaintext leaks
      const verifyRes = await page.request.get(`${instance.baseUrl}/api/audit/verify`);
      expect((await verifyRes.json()).valid).toBe(true);
      const diskAudit = inspectDiskEncryption(instance.dataDir, [
        'ML-KEM-1024',
        'window.__xss=1',
        'Distribuk Post-Quantum Vault',
      ]);
      expect(diskAudit.dbFiles).toEqual([]);
      expect(diskAudit.badMagic).toEqual([]);
      expect(diskAudit.plaintextLeaks).toEqual([]);

      previewSecurity.xssCanaryUntouched = (await page.evaluate(() => window.__xss)) === undefined;
      expect(previewSecurity.xssCanaryUntouched).toBe(true);
      expect(errors.consoleErrors).toEqual([]);
      expect(errors.pageErrors).toEqual([]);
      expect(errors.serverErrors).toEqual([]);
    } finally {
      await ownerCtx.close();
    }
  });

  test('2. Audits WCAG 2.1/2.2 AA/AAA, 6-locale parity, Mobile 390px, Arabic RTL + AAA 125% & captures screenshots 43-48', async ({
    browser,
  }) => {
    const audits = [];
    const locales = ['en', 'es', 'fr', 'de', 'ja', 'ar'];
    const allConsoleErrors = [];
    const allPageErrors = [];
    const allServerErrors = [];

    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    const errors = attachErrorMonitors(page);

    try {
      await page.goto(instance.baseUrl, { waitUntil: 'networkidle' });
      await signInWithGoogle(page, 'alice@acme.test', { paceMs: 120 });
      await dismissConsentBannerIfVisible(page);
      await dismissAllToasts(page);

      const assetsRes = await page.request.get(`${instance.baseUrl}/api/assets`);
      const { assets } = await assetsRes.json();
      const byName = new Map(assets.map((a) => [a.filename, a]));
      const pngAsset = byName.get('quantum-seal-diagram.png');
      const jsonAsset = byName.get('pq-release-manifest.json');
      const wavAsset = byName.get('vault-chime-test.wav');

      const sharesRes = await page.request.get(`${instance.baseUrl}/api/shares`);
      const { shares } = await sharesRes.json();
      const hybridShare = shares.find((s) => s.title === 'Hybrid Preview Pack');

      // Audit Assets table wrap overflow first (with 4-button action column)
      const tableCheck = await measurePreviewUxConformance(page, 'assets-table-check', { checkTableWrap: true });
      expect(tableCheck.tableWrapOverflows).toEqual([]);

      const dialog = page.locator('#modal-root [role="dialog"][aria-modal="true"]');

      // Screenshot 43: Desktop 1440px Owner Image Preview Modal
      await page.locator(`#dash-preview-btn-${pngAsset.id}`).click();
      await expect(dialog.locator('img.preview-image')).toBeVisible();
      await expect(dialog.locator('.preview-meta-readout')).toContainText('240 × 160');
      const a43 = await measurePreviewUxConformance(page, 'preview-owner-image-modal-1440');
      a43.screenshot = '43-preview-owner-image-modal-1440.png';
      await page.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a43.screenshot), fullPage: false });
      audits.push(a43);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);

      // Screenshot 44: Desktop 1440px Owner Structured JSON Text Preview Modal
      await page.locator(`#dash-preview-btn-${jsonAsset.id}`).click();
      await expect(dialog.locator('pre.preview-code-pre')).toBeVisible();
      const a44 = await measurePreviewUxConformance(page, 'preview-owner-json-text-1440');
      a44.screenshot = '44-preview-owner-json-text-1440.png';
      await page.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a44.screenshot), fullPage: false });
      audits.push(a44);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);

      // Screenshot 45: Desktop 1440px Owner Audio Preview Modal
      await page.locator(`#dash-preview-btn-${wavAsset.id}`).click();
      const wavAudio = dialog.locator('audio.preview-audio-player');
      await expect(wavAudio).toBeVisible();
      await expect
        .poll(() => wavAudio.evaluate((el) => el.readyState >= 1 && el.duration >= 1.5))
        .toBe(true);
      const a45 = await measurePreviewUxConformance(page, 'preview-owner-audio-modal-1440');
      a45.screenshot = '45-preview-owner-audio-modal-1440.png';
      await page.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a45.screenshot), fullPage: false });
      audits.push(a45);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);

      // 6-locale sweep on Owner Assets + Image Preview Modal (zero missing keys!)
      let totalMissingI18nKeys = 0;
      for (const loc of locales) {
        await page.locator('.lang-select').first().selectOption(loc);
        await waitForNextFrames(page);
        await page.locator(`#dash-preview-btn-${pngAsset.id}`).click();
        await expect(dialog.locator('img.preview-image')).toBeVisible();
        const missing = await page.evaluate(() => Array.from(window.__distribukMissingI18nKeys || []));
        totalMissingI18nKeys += missing.length;
        expect(missing, `Missing i18n keys in locale ${loc}`).toEqual([]);
        await page.keyboard.press('Escape');
        await expect(dialog).toHaveCount(0);
      }

      // Screenshot 48: Desktop 1440px Arabic RTL + High-Contrast AAA + 125% Scale Preview Modal
      // (already in Arabic 'ar' from loop above!)
      await page.evaluate(() => {
        document.documentElement.setAttribute('data-contrast', 'high');
        document.documentElement.setAttribute('data-font-scale', '125');
      });
      await waitForNextFrames(page);
      await page.locator(`#dash-preview-btn-${jsonAsset.id}`).click();
      await expect(dialog.locator('pre.preview-code-pre')).toBeVisible();
      const a48 = await measurePreviewUxConformance(page, 'preview-modal-arabic-rtl-aaa-125');
      a48.screenshot = '48-preview-modal-arabic-rtl-aaa-125.png';
      await page.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a48.screenshot), fullPage: false });
      audits.push(a48);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);

      // Reset to English Standard for Mobile 390px
      await page.evaluate(() => {
        document.documentElement.removeAttribute('data-contrast');
        document.documentElement.removeAttribute('data-font-scale');
      });
      await page.locator('.lang-select').first().selectOption('en');
      await page.setViewportSize({ width: 390, height: 844 });
      await waitForNextFrames(page);

      // Screenshot 47: Mobile 390px Preview Modal Ergonomics
      await page.locator(`#dash-preview-btn-${pngAsset.id}`).click();
      await expect(dialog.locator('img.preview-image')).toBeVisible();
      const a47 = await measurePreviewUxConformance(page, 'preview-modal-mobile-390');
      a47.screenshot = '47-preview-modal-mobile-390.png';
      await page.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a47.screenshot), fullPage: false });
      audits.push(a47);
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);

      allConsoleErrors.push(...errors.consoleErrors);
      allPageErrors.push(...errors.pageErrors);
      allServerErrors.push(...errors.serverErrors);

      // Screenshot 46: Desktop 1440px Recipient Share Portal Hybrid Preview Modal
      const portalCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      const portalPage = await portalCtx.newPage();
      const portalErrors = attachErrorMonitors(portalPage);
      try {
        await portalPage.goto(`${instance.baseUrl}/s/${hybridShare.token}`, { waitUntil: 'networkidle' });
        await dismissConsentBannerIfVisible(portalPage);
        await dismissAllToasts(portalPage);
        await portalPage.locator(`#portal-preview-btn-${pngAsset.id}`).click();
        const pDialog = portalPage.locator('#modal-root [role="dialog"][aria-modal="true"]');
        await expect(pDialog.locator('img.preview-image')).toBeVisible();
        await expect(pDialog.locator('.preview-meta-readout')).toContainText('240 × 160');
        const a46 = await measurePreviewUxConformance(portalPage, 'preview-portal-hybrid-modal-1440');
        a46.screenshot = '46-preview-portal-hybrid-modal-1440.png';
        await portalPage.screenshot({ path: path.join(PROOFS_SCREENSHOTS_DIR, a46.screenshot), fullPage: false });
        audits.push(a46);
        await portalPage.keyboard.press('Escape');
        await expect(pDialog).toHaveCount(0);

        allConsoleErrors.push(...portalErrors.consoleErrors);
        allPageErrors.push(...portalErrors.pageErrors);
        allServerErrors.push(...portalErrors.serverErrors);
      } finally {
        await portalCtx.close();
      }

      // Sort audits by screenshot number 43..48
      audits.sort((a, b) => a.screenshot.localeCompare(b.screenshot));

      const summary = {
        generatedAt: new Date().toISOString(),
        localesChecked: locales,
        totalMissingI18nKeys,
        viewsAudited: audits.length,
        totalAxeViolations: audits.reduce((s, a) => s + a.axeViolations.length, 0),
        overflowViews: audits.filter((a) => a.overflow.hasHorizontalOverflow).map((a) => a.label),
        topbarCollisions: audits.filter((a) => a.topbarCollisions.length > 0).map((a) => a.label),
        tableWrapOverflows: tableCheck.tableWrapOverflows,
        modalOverflowIssues: audits.filter((a) => a.modalIssues.length > 0).map((a) => ({ label: a.label, issues: a.modalIssues })),
        typographyFailures: audits.filter((a) => !a.typography.hierarchyValid).map((a) => a.label),
        totalSmallTapTargets: audits.reduce((s, a) => s + a.smallTargets.length, 0),
        consoleErrors: allConsoleErrors,
        pageErrors: allPageErrors,
        serverErrors: allServerErrors,
        previewSecurity,
        audits,
      };

      fs.writeFileSync(
        path.join(PROOFS_DIR, 'asset-preview-metrics.json'),
        JSON.stringify(summary, null, 2),
      );

      expect(summary.totalAxeViolations, JSON.stringify(audits.map((a) => ({ l: a.label, v: a.axeViolations })))).toBe(0);
      expect(summary.overflowViews).toEqual([]);
      expect(summary.topbarCollisions).toEqual([]);
      expect(summary.tableWrapOverflows).toEqual([]);
      expect(summary.modalOverflowIssues).toEqual([]);
      expect(summary.typographyFailures).toEqual([]);
      expect(summary.totalSmallTapTargets, JSON.stringify(audits.map((a) => ({ l: a.label, s: a.smallTargets })))).toBe(0);
      expect(summary.totalMissingI18nKeys).toBe(0);
      expect(summary.consoleErrors).toEqual([]);
      expect(summary.pageErrors).toEqual([]);
      expect(summary.serverErrors).toEqual([]);
    } finally {
      await ctx.close();
    }
  });
});
