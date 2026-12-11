/**
 * Safe In-Browser Asset Preview Modal for Distribuk.
 *
 * Security invariants (mirroring `crates/distribuk-domain/src/preview.rs` and `formal/asset_preview.rs`):
 * - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` — 100% DOM APIs (`el`, `textContent`).
 * - Active web content (`application/xhtml+xml`, `image/svg+xml`, MHTML, JavaScript, CSS/XSLT)
 *   is unconditionally rejected.
 * - HTML (`text/html`, `text/htm`, `application/html`) is rendered ONLY inside an opaque-origin
 *   `<iframe sandbox="" srcdoc="...">` wrapped with a zero-network `<meta http-equiv="Content-Security-Policy">`
 *   preamble (zero `text/html` Blob URLs ever minted on Distribuk's origin), paired with a
 *   100% `textContent`-based View Source toggle.
 * - Dual magic-byte verification: requires BOTH server `X-Distribuk-Preview-Verified: 1` AND an
 *   independent client-side `Uint8Array` signature check BEFORE constructing any typed `Blob` or
 *   mounting `<img>`, `<audio>`, `<video>`, or `<iframe src="blob:...">`.
 * - Typed `Blob`s are constructed ONLY with hardcoded allowlisted MIME types from `SAFE_BLOB_MIMES`,
 *   never raw `asset.content_type` or server `Content-Type` headers.
 * - PDF previews mount inside an isolated `<iframe src="blob:..." referrerpolicy="no-referrer">`
 *   under CSP `frame-src blob:; object-src 'none'; script-src 'self'`, gated on strict offset-0
 *   `%PDF-1.` / `%PDF-2.` magic-byte verification.
 * - Airtight idempotent cleanup aborts in-flight fetches, detaches media/iframe references, and
 *   invokes `URL.revokeObjectURL` on every exit path (Close, Escape, backdrop, error, unmount, pagehide).
 */

import * as api from './api.js';
import { t } from './i18n/index.js';
import {
  el,
  clear,
  icon,
  formatBytes,
  formatNumber,
  truncateHash,
  copyToClipboard,
  showToast,
  openModal,
  closeModal,
  announce,
} from './utils.js';

const MAX_RENDERED_TEXT_CHARS = 500_000;

const SANDBOXED_HTML_CSP =
  "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; " +
  "img-src data:; font-src data:; media-src data:; connect-src 'none'; " +
  "object-src 'none'; frame-src 'none'; child-src 'none'; worker-src 'none'; " +
  "base-uri 'none'; form-action 'none';";

// Leaves <head> intentionally open per WHATWG HTML tree-construction rules so the
// <meta http-equiv="Content-Security-Policy"> directive is committed before byte 0 of
// untrusted HTML while preserving full documents' <head>/<style>/<body> attributes.
const SANDBOXED_HTML_PREAMBLE =
  '<!DOCTYPE html><html><head>' +
  '<meta charset="utf-8">' +
  '<meta http-equiv="x-dns-prefetch-control" content="off">' +
  '<meta name="referrer" content="no-referrer">' +
  `<meta http-equiv="Content-Security-Policy" content="${SANDBOXED_HTML_CSP}">`;

/**
 * Strips all HTML `<link ...>` tags (handling single/double-quoted attributes and
 * `<link/...>` slash delimiters) and replaces each span with a space so adjacent tokens
 * can never fuse into a new `<link` tag. Closes Chromium's `<link rel="preconnect">`
 * speculative-connection side-channel that bypasses `<meta>` CSP `default-src 'none'`.
 */
function stripHtmlLinkTags(html) {
  let out = '';
  let i = 0;
  const len = html.length;
  while (i < len) {
    if (
      html.charCodeAt(i) === 0x3c /* '<' */
      && i + 5 <= len
      && html.slice(i + 1, i + 5).toLowerCase() === 'link'
      && (i + 5 === len || /[\s/><]/.test(html[i + 5]))
    ) {
      let j = i + 5;
      let quote = 0;
      while (j < len) {
        const ch = html.charCodeAt(j);
        if (quote !== 0) {
          if (ch === quote) quote = 0;
        } else if (ch === 0x22 /* '"' */ || ch === 0x27 /* "'" */) {
          quote = ch;
        } else if (ch === 0x3e /* '>' */) {
          j += 1;
          break;
        }
        j += 1;
      }
      out += ' ';
      i = j;
    } else {
      out += html[i];
      i += 1;
    }
  }
  return out;
}

/**
 * Wraps untrusted UTF-8 HTML bytes in an inner zero-network CSP preamble for
 * `<iframe sandbox="" srcdoc="...">`. Strips leading UTF-8 BOMs and neutralizes
 * `<link>` resource hints (`preconnect`, `dns-prefetch`, `preload`, external stylesheets).
 */
export function wrapSandboxedHtml(bytes) {
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  const withoutBom = decoded.replace(/^\uFEFF+/, '');
  return SANDBOXED_HTML_PREAMBLE + stripHtmlLinkTags(withoutBom);
}

const SAFE_BLOB_MIMES = new Map([
  // Raster images (SVG strictly excluded)
  ['image/png', { kind: 'image', mime: 'image/png', maxBytes: 20 * 1024 * 1024 }],
  ['image/jpeg', { kind: 'image', mime: 'image/jpeg', maxBytes: 20 * 1024 * 1024 }],
  ['image/jpg', { kind: 'image', mime: 'image/jpeg', maxBytes: 20 * 1024 * 1024 }],
  ['image/gif', { kind: 'image', mime: 'image/gif', maxBytes: 20 * 1024 * 1024 }],
  ['image/webp', { kind: 'image', mime: 'image/webp', maxBytes: 20 * 1024 * 1024 }],
  ['image/avif', { kind: 'image', mime: 'image/avif', maxBytes: 20 * 1024 * 1024 }],
  ['image/bmp', { kind: 'image', mime: 'image/bmp', maxBytes: 20 * 1024 * 1024 }],
  ['image/x-icon', { kind: 'image', mime: 'image/x-icon', maxBytes: 20 * 1024 * 1024 }],
  ['image/vnd.microsoft.icon', { kind: 'image', mime: 'image/x-icon', maxBytes: 20 * 1024 * 1024 }],
  // Text & structured text (rendered strictly via textContent, never parsed as HTML/XML)
  ['text/plain', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/markdown', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/x-markdown', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/csv', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/tab-separated-values', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['application/json', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/json', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['application/xml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/xml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/yaml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['application/yaml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['application/x-yaml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/x-yaml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['application/toml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  ['text/toml', { kind: 'text', mime: 'text/plain; charset=utf-8', maxBytes: 2 * 1024 * 1024 }],
  // Audio
  ['audio/mpeg', { kind: 'audio', mime: 'audio/mpeg', maxBytes: 25 * 1024 * 1024 }],
  ['audio/mp4', { kind: 'audio', mime: 'audio/mp4', maxBytes: 25 * 1024 * 1024 }],
  ['audio/ogg', { kind: 'audio', mime: 'audio/ogg', maxBytes: 25 * 1024 * 1024 }],
  ['audio/wav', { kind: 'audio', mime: 'audio/wav', maxBytes: 25 * 1024 * 1024 }],
  ['audio/x-wav', { kind: 'audio', mime: 'audio/wav', maxBytes: 25 * 1024 * 1024 }],
  ['audio/webm', { kind: 'audio', mime: 'audio/webm', maxBytes: 25 * 1024 * 1024 }],
  ['audio/flac', { kind: 'audio', mime: 'audio/flac', maxBytes: 25 * 1024 * 1024 }],
  ['audio/aac', { kind: 'audio', mime: 'audio/aac', maxBytes: 25 * 1024 * 1024 }],
  // Video
  ['video/mp4', { kind: 'video', mime: 'video/mp4', maxBytes: 50 * 1024 * 1024 }],
  ['video/webm', { kind: 'video', mime: 'video/webm', maxBytes: 50 * 1024 * 1024 }],
  ['video/ogg', { kind: 'video', mime: 'video/ogg', maxBytes: 50 * 1024 * 1024 }],
  // PDF (strictly offset-0 %PDF- magic-byte verified)
  ['application/pdf', { kind: 'pdf', mime: 'application/pdf', maxBytes: 25 * 1024 * 1024 }],
  // Sandboxed HTML (strictly isolated via opaque <iframe sandbox="" srcdoc="..."> + View Source;
  // mime stays application/octet-stream so no caller can ever mint a text/html Blob URL)
  ['text/html', { kind: 'sandboxed_html', mime: 'application/octet-stream', maxBytes: 2 * 1024 * 1024 }],
  ['text/htm', { kind: 'sandboxed_html', mime: 'application/octet-stream', maxBytes: 2 * 1024 * 1024 }],
  ['application/html', { kind: 'sandboxed_html', mime: 'application/octet-stream', maxBytes: 2 * 1024 * 1024 }],
]);

export function canonicalizeMime(raw) {
  if (!raw || typeof raw !== 'string') return 'application/octet-stream';
  if (/[\x00-\x1F\x7F-\x9F]/.test(raw)) return 'application/octet-stream';
  const essence = raw.split(';')[0].trim().toLowerCase();
  if (!essence || essence.length > 127) return 'application/octet-stream';
  const parts = essence.split('/');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return 'application/octet-stream';
  if (!/^[a-z0-9.+_-]+$/.test(parts[0]) || !/^[a-z0-9.+_-]+$/.test(parts[1])) {
    return 'application/octet-stream';
  }
  return essence;
}

export function getPreviewInfo(asset) {
  const canonical = canonicalizeMime(asset?.content_type);
  const spec = SAFE_BLOB_MIMES.get(canonical) || null;
  if (asset && asset.preview && typeof asset.preview.supported === 'boolean') {
    const serverKind = asset.preview.kind || 'none';
    // Defense-in-depth: client also requires MIME to be in closed SAFE_BLOB_MIMES allowlist
    const supported = Boolean(asset.preview.supported && spec && spec.kind === serverKind);
    return {
      supported,
      kind: supported ? serverKind : 'none',
      maxBytes: Number(asset.preview.max_bytes || spec?.maxBytes || 0),
      canonicalMime: canonical,
      safeBlobMime: supported && spec ? spec.mime : 'application/octet-stream',
      reason: asset.preview.reason || null,
    };
  }
  const size = Number(asset?.size_bytes || 0);
  if (!spec || size <= 0 || size > spec.maxBytes) {
    return {
      supported: false,
      kind: 'none',
      maxBytes: spec ? spec.maxBytes : 0,
      canonicalMime: canonical,
      safeBlobMime: 'application/octet-stream',
      reason: !spec ? 'unsupported_mime_type' : size <= 0 ? 'empty_asset' : 'too_large',
    };
  }
  return {
    supported: true,
    kind: spec.kind,
    maxBytes: spec.maxBytes,
    canonicalMime: canonical,
    safeBlobMime: spec.mime,
    reason: null,
  };
}

export function isPreviewSupported(asset) {
  return getPreviewInfo(asset).supported;
}

export function iconNameForMime(contentType, previewKind = null) {
  const kind = previewKind && previewKind !== 'none'
    ? previewKind
    : (SAFE_BLOB_MIMES.get(canonicalizeMime(contentType))?.kind || 'none');
  if (kind === 'image') return 'image';
  if (kind === 'audio') return 'music';
  if (kind === 'video') return 'film';
  if (kind === 'pdf') return 'scroll';
  if (kind === 'sandboxed_html') return 'globe';
  if (kind === 'text') return 'code';
  return 'file';
}

function startsWithBytes(bytes, sig) {
  if (!bytes || bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i += 1) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

function matchesAsciiAt(bytes, offset, text) {
  if (!bytes || bytes.length < offset + text.length) return false;
  for (let i = 0; i < text.length; i += 1) {
    if (bytes[offset + i] !== text.charCodeAt(i)) return false;
  }
  return true;
}

const AVIF_BRANDS = new Set(['avif', 'avis', 'mif1']);
const IMAGE_ONLY_MAJOR_BRANDS = new Set(['avif', 'avis', 'heic', 'heix', 'hevc', 'hevx', 'mif1', 'msf1']);
const MP4_MEDIA_BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'mp41', 'mp42',
  'M4A ', 'M4V ', 'M4B ', 'M4P ', 'qt  ', 'avc1', 'dash', 'msdh',
  'msix', '3gp4', '3gp5', '3gp6', '3g2a',
]);

function readFourCc(bytes, offset) {
  return String.fromCharCode(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
}

function parseIsoBmffFtyp(bytes) {
  if (bytes.length < 16 || !matchesAsciiAt(bytes, 4, 'ftyp')) return null;
  const boxSize =
    ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  if (boxSize < 16 || boxSize % 4 !== 0 || boxSize > bytes.length) return null;
  const majorBrand = readFourCc(bytes, 8);
  const compatBrands = [];
  const compatEnd = Math.min(boxSize, 128);
  for (let i = 16; i + 4 <= compatEnd; i += 4) {
    compatBrands.push(readFourCc(bytes, i));
  }
  return { majorBrand, compatBrands };
}

/**
 * Independent client-side magic-byte verification mirroring `PreviewPolicy::verify_magic_bytes`.
 */
export function verifyClientMagicBytes(kind, canonicalMime, bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) return false;
  const spec = SAFE_BLOB_MIMES.get(canonicalMime);
  if (!spec || spec.kind !== kind || bytes.length > spec.maxBytes) return false;

  switch (canonicalMime) {
    case 'application/pdf':
      return (
        bytes.length >= 8
        && matchesAsciiAt(bytes, 0, '%PDF-')
        && (bytes[5] === 0x31 || bytes[5] === 0x32) // '1' or '2'
        && bytes[6] === 0x2e // '.'
        && bytes[7] >= 0x30
        && bytes[7] <= 0x39
      );
    case 'image/png':
      return startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    case 'image/jpeg':
    case 'image/jpg':
      return startsWithBytes(bytes, [0xff, 0xd8, 0xff]);
    case 'image/gif':
      return matchesAsciiAt(bytes, 0, 'GIF87a') || matchesAsciiAt(bytes, 0, 'GIF89a');
    case 'image/webp':
      return matchesAsciiAt(bytes, 0, 'RIFF') && matchesAsciiAt(bytes, 8, 'WEBP');
    case 'image/avif': {
      const ftyp = parseIsoBmffFtyp(bytes);
      if (!ftyp) return false;
      return AVIF_BRANDS.has(ftyp.majorBrand) || ftyp.compatBrands.some((b) => AVIF_BRANDS.has(b));
    }
    case 'image/bmp': {
      if (bytes.length < 14 || !matchesAsciiAt(bytes, 0, 'BM')) return false;
      const pixelOffset =
        (bytes[10] | (bytes[11] << 8) | (bytes[12] << 16) | (bytes[13] << 24)) >>> 0;
      return pixelOffset >= 14 && pixelOffset < bytes.length;
    }
    case 'image/x-icon':
    case 'image/vnd.microsoft.icon':
      return (
        startsWithBytes(bytes, [0x00, 0x00, 0x01, 0x00])
        || startsWithBytes(bytes, [0x00, 0x00, 0x02, 0x00])
      );
    case 'audio/mpeg':
      return (
        (bytes.length >= 10 && matchesAsciiAt(bytes, 0, 'ID3'))
        || (bytes.length >= 4
          && bytes[0] === 0xff
          && (bytes[1] & 0xe0) === 0xe0
          && (bytes[1] & 0x18) !== 0x08
          && ((bytes[1] & 0x06) === 0x02 || (bytes[1] & 0x06) === 0x04)
          && (bytes[2] & 0xf0) !== 0x00
          && (bytes[2] & 0xf0) !== 0xf0
          && (bytes[2] & 0x0c) !== 0x0c)
      );
    case 'audio/wav':
    case 'audio/x-wav':
      return matchesAsciiAt(bytes, 0, 'RIFF') && matchesAsciiAt(bytes, 8, 'WAVE');
    case 'audio/ogg':
    case 'video/ogg':
      return matchesAsciiAt(bytes, 0, 'OggS');
    case 'audio/flac':
      return matchesAsciiAt(bytes, 0, 'fLaC');
    case 'audio/mp4':
    case 'video/mp4': {
      const ftyp = parseIsoBmffFtyp(bytes);
      if (!ftyp || IMAGE_ONLY_MAJOR_BRANDS.has(ftyp.majorBrand)) return false;
      return MP4_MEDIA_BRANDS.has(ftyp.majorBrand) || ftyp.compatBrands.some((b) => MP4_MEDIA_BRANDS.has(b));
    }
    case 'audio/webm':
    case 'video/webm':
      return startsWithBytes(bytes, [0x1a, 0x45, 0xdf, 0xa3]);
    case 'audio/aac':
      return (
        (bytes.length >= 10 && matchesAsciiAt(bytes, 0, 'ID3'))
        || (bytes.length >= 2 && bytes[0] === 0xff && (bytes[1] & 0xf6) === 0xf0)
      );
    default: {
      if (kind !== 'text' && kind !== 'sandboxed_html') return false;
      for (let i = 0; i < bytes.length; i += 1) {
        if (bytes[i] === 0x00) return false;
      }
      try {
        new TextDecoder('utf-8', { fatal: true }).decode(bytes);
        return true;
      } catch {
        return false;
      }
    }
  }
}

export function openAssetPreview({
  asset,
  fetchBlob,
  returnFocusId = null,
  returnFocusFallbackId = 'main-content',
  isLimitedShare = false,
  onFetched = null,
}) {
  const info = getPreviewInfo(asset);
  if (!info.supported) {
    showToast(t('error.PREVIEW_UNSUPPORTED'), 'warning');
    return;
  }

  let closed = false;
  let loadSeq = 0;
  let objectUrl = null;
  let loadedBlob = null;
  let activeMediaEl = null;
  let activeFrameEl = null;
  let resolvedFilename = asset.filename || t('portal.unnamedAsset');
  let activeAbort = null;
  const titleBdi = el('bdi', { dir: 'ltr', className: 'preview-filename', title: resolvedFilename }, resolvedFilename);

  function revokeActiveObjectUrl() {
    if (activeMediaEl) {
      try {
        activeMediaEl.pause();
        activeMediaEl.removeAttribute('src');
        activeMediaEl.load();
      } catch {
        // ignore media teardown quirks
      }
      activeMediaEl = null;
    }
    if (activeFrameEl) {
      try {
        // Remove srcdoc BEFORE navigating to about:blank (HTML spec prioritizes srcdoc over src)
        activeFrameEl.removeAttribute('srcdoc');
        activeFrameEl.src = 'about:blank';
      } catch {
        // ignore frame teardown quirks
      }
      activeFrameEl = null;
    }
    if (objectUrl) {
      URL.revokeObjectURL(objectUrl);
      objectUrl = null;
    }
  }

  function cleanup() {
    if (closed) return;
    closed = true;
    window.removeEventListener('pagehide', cleanup);
    if (activeAbort) {
      try {
        activeAbort.abort();
      } catch {
        // ignore
      }
      activeAbort = null;
    }
    revokeActiveObjectUrl();
    loadedBlob = null;
  }

  window.addEventListener('pagehide', cleanup, { once: true });

  const mimeBadge = el('span', { className: 'badge badge-neutral mono bidi-ltr' }, info.canonicalMime);
  const sizeBadge = el('span', { className: 'preview-meta-size mono tabular bidi-ltr' }, formatBytes(asset.size_bytes));
  const shaHost = el('span', { className: 'preview-sha-host' });

  function renderShaChip(sha) {
    clear(shaHost);
    if (!sha) return;
    shaHost.appendChild(
      el(
        'button',
        {
          type: 'button',
          className: 'hash-copy-chip mono bidi-ltr',
          title: t('portal.shaChipTitle', { hash: sha }),
          onClick: () => copyToClipboard(sha, t('assets.shaCopied')),
        },
        el('span', null, `SHA-256 ${truncateHash(sha, 10, 6)}`),
        icon('copy', { size: 13 }),
      ),
    );
  }
  renderShaChip(asset.sha256);

  const headerMeta = el('div', { className: 'preview-header-meta' }, mimeBadge, sizeBadge, shaHost);
  const stageHost = el('div', { className: 'preview-stage-host' });

  const downloadBtn = el(
    'button',
    {
      id: 'preview-download-btn',
      type: 'button',
      className: 'btn btn-primary',
      disabled: true,
      onClick: () => {
        if (!loadedBlob) return;
        api.triggerBlobDownload(loadedBlob, resolvedFilename);
        showToast(t('preview.savedLocalToast', { name: resolvedFilename }), 'success');
      },
    },
    icon('download', { size: 16 }),
    el('span', null, t('preview.downloadBtn')),
  );

  const footer = el(
    'div',
    { className: 'modal-actions spread preview-footer-actions' },
    isLimitedShare
      ? el(
          'span',
          { className: 'preview-footer-hint' },
          icon('shieldCheck', { size: 15 }),
          el('span', null, t('preview.footerLocalSaveHint')),
        )
      : el('span', { className: 'preview-footer-spacer', 'aria-hidden': 'true' }),
    el(
      'div',
      { className: 'btn-row' },
      el(
        'button',
        { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() },
        t('common.close'),
      ),
      downloadBtn,
    ),
  );

  function renderLoading() {
    clear(stageHost);
    stageHost.appendChild(
      el(
        'div',
        { className: 'preview-loading-state' },
        el('div', { className: 'spinner', 'aria-hidden': 'true' }),
        el('p', { className: 'preview-status-text', role: 'status', 'aria-live': 'polite' }, t('preview.loading')),
        el('p', { className: 'caption-muted' }, t('preview.loadingSub')),
      ),
    );
  }

  function renderErrorState(titleText, descText, { allowRetry = false } = {}) {
    revokeActiveObjectUrl();
    clear(stageHost);
    stageHost.appendChild(
      el(
        'div',
        { className: 'preview-error-stage', role: 'alert' },
        el('div', { className: 'status-hero-icon tone-warning' }, icon('alertTriangle', { size: 26 })),
        el('h3', { className: 'preview-error-title' }, titleText),
        el('p', { className: 'text-muted preview-error-desc' }, descText),
        allowRetry
          ? el(
              'button',
              {
                type: 'button',
                className: 'btn btn-secondary mt-3',
                onClick: () => loadPreviewContent(),
              },
              icon('refresh', { size: 16 }),
              t('common.tryAgain'),
            )
          : null,
      ),
    );
  }

  function renderTextPreview(bytes, canonicalMime) {
    const rawDecoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes).replace(/\r\n/g, '\n');
    const isJson = canonicalMime === 'application/json' || canonicalMime === 'text/json';
    let prettyText = null;
    if (isJson) {
      try {
        prettyText = JSON.stringify(JSON.parse(rawDecoded), null, 2);
      } catch {
        prettyText = null;
      }
    }

    let isWrapped = true;
    let isPretty = Boolean(prettyText);

    const statsSpan = el('span', { className: 'preview-meta-readout mono tabular' });
    const truncBanner = el('div', { className: 'inline-alert inline-alert-info preview-trunc-banner', hidden: true });
    const preEl = el('pre', {
      className: 'preview-code-pre mono bidi-ltr is-wrapped',
      dir: 'ltr',
      tabindex: '0',
      role: 'region',
      'aria-label': t('preview.textContentAria'),
    });

    const wrapBtn = el(
      'button',
      {
        id: 'preview-wrap-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        'aria-pressed': 'true',
        onClick: () => {
          isWrapped = !isWrapped;
          wrapBtn.setAttribute('aria-pressed', String(isWrapped));
          preEl.classList.toggle('is-wrapped', isWrapped);
        },
      },
      icon('wrapText', { size: 15 }),
      el('span', null, t('preview.wrapLines')),
    );

    const prettyBtn = prettyText !== null
      ? el(
          'button',
          {
            id: 'preview-pretty-btn',
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            'aria-pressed': String(isPretty),
            onClick: () => {
              isPretty = !isPretty;
              prettyBtn.setAttribute('aria-pressed', String(isPretty));
              syncTextDisplay();
            },
          },
          icon('code', { size: 15 }),
          el('span', null, t('preview.prettyJson')),
        )
      : null;

    const copyBtn = el(
      'button',
      {
        id: 'preview-copy-text-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => {
          const fullText = isPretty && prettyText !== null ? prettyText : rawDecoded;
          copyToClipboard(fullText, t('preview.textCopied'));
        },
      },
      icon('copy', { size: 15 }),
      el('span', null, t('preview.copyText')),
    );

    function syncTextDisplay() {
      const fullText = isPretty && prettyText !== null ? prettyText : rawDecoded;
      const lines = fullText.length === 0 ? 0 : fullText.split('\n').length;
      statsSpan.textContent = t('preview.textStats', {
        lines: formatNumber(lines),
        chars: formatNumber(fullText.length),
      });
      if (fullText.length > MAX_RENDERED_TEXT_CHARS) {
        truncBanner.hidden = false;
        truncBanner.textContent = t('preview.textTruncatedNote', {
          shown: formatNumber(MAX_RENDERED_TEXT_CHARS),
          total: formatNumber(fullText.length),
        });
        preEl.textContent = fullText.slice(0, MAX_RENDERED_TEXT_CHARS);
      } else {
        truncBanner.hidden = true;
        truncBanner.textContent = '';
        preEl.textContent = fullText;
      }
    }

    syncTextDisplay();

    const toolbar = el(
      'div',
      {
        className: 'preview-stage-toolbar',
        role: 'toolbar',
        'aria-label': t('preview.textToolbarAria'),
      },
      statsSpan,
      el('div', { className: 'preview-toolbar-actions' }, prettyBtn, wrapBtn, copyBtn),
    );

    clear(stageHost);
    stageHost.appendChild(toolbar);
    stageHost.appendChild(truncBanner);
    stageHost.appendChild(preEl);
  }

  function renderImagePreview(bytes, safeBlobMime) {
    revokeActiveObjectUrl();
    const typedBlob = new Blob([bytes], { type: safeBlobMime });
    objectUrl = URL.createObjectURL(typedBlob);

    let actualSize = false;
    const dimReadout = el('span', { className: 'preview-meta-readout mono tabular bidi-ltr', role: 'status' }, '');
    const zoomIconHost = el('span', { className: 'preview-zoom-icon' }, icon('maximize', { size: 15 }));
    const zoomLabel = el('span', null, t('preview.zoomActual'));

    const stage = el('div', { className: 'preview-image-stage' });
    const imgEl = el('img', {
      className: 'preview-image',
      src: objectUrl,
      alt: resolvedFilename,
      decoding: 'async',
      referrerpolicy: 'no-referrer',
    });

    const zoomBtn = el(
      'button',
      {
        id: 'preview-zoom-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        'aria-pressed': 'false',
        onClick: () => {
          actualSize = !actualSize;
          zoomBtn.setAttribute('aria-pressed', String(actualSize));
          stage.classList.toggle('is-actual-size', actualSize);
          if (actualSize) {
            stage.setAttribute('tabindex', '0');
          } else {
            stage.removeAttribute('tabindex');
          }
          clear(zoomIconHost);
          zoomIconHost.appendChild(icon(actualSize ? 'minimize' : 'maximize', { size: 15 }));
          zoomLabel.textContent = actualSize ? t('preview.zoomFit') : t('preview.zoomActual');
        },
      },
      zoomIconHost,
      zoomLabel,
    );

    imgEl.addEventListener('load', () => {
      if (closed) return;
      if (imgEl.naturalWidth > 0 && imgEl.naturalHeight > 0) {
        dimReadout.textContent = t('preview.imageDimensions', {
          width: formatNumber(imgEl.naturalWidth),
          height: formatNumber(imgEl.naturalHeight),
        });
      }
    });

    imgEl.addEventListener('error', () => {
      if (closed) return;
      renderErrorState(t('preview.decodeErrorTitle'), t('preview.decodeErrorImage'));
    });

    stage.appendChild(imgEl);

    const toolbar = el(
      'div',
      {
        className: 'preview-stage-toolbar',
        role: 'toolbar',
        'aria-label': t('preview.imageToolbarAria'),
      },
      dimReadout,
      el('div', { className: 'preview-toolbar-actions' }, zoomBtn),
    );

    clear(stageHost);
    stageHost.appendChild(toolbar);
    stageHost.appendChild(stage);
  }

  function renderAudioPreview(bytes, safeBlobMime) {
    revokeActiveObjectUrl();
    const typedBlob = new Blob([bytes], { type: safeBlobMime });
    objectUrl = URL.createObjectURL(typedBlob);

    const audioEl = el('audio', {
      className: 'preview-audio-player',
      src: objectUrl,
      controls: true,
      preload: 'metadata',
      'aria-label': t('preview.audioAria', { name: resolvedFilename }),
    });
    activeMediaEl = audioEl;

    audioEl.addEventListener('error', () => {
      if (closed) return;
      renderErrorState(t('preview.decodeErrorTitle'), t('preview.decodeErrorMedia'));
    });

    clear(stageHost);
    stageHost.appendChild(
      el(
        'div',
        { className: 'preview-audio-stage' },
        el('div', { className: 'preview-media-emblem' }, icon('music', { size: 32 })),
        el('p', { className: 'preview-media-title bidi-ltr' }, resolvedFilename),
        el('p', { className: 'caption-muted mono tabular bidi-ltr' }, `${info.canonicalMime} · ${formatBytes(bytes.byteLength)}`),
        audioEl,
      ),
    );
  }

  function renderVideoPreview(bytes, safeBlobMime) {
    revokeActiveObjectUrl();
    const typedBlob = new Blob([bytes], { type: safeBlobMime });
    objectUrl = URL.createObjectURL(typedBlob);

    const videoEl = el('video', {
      className: 'preview-video-player',
      src: objectUrl,
      controls: true,
      playsinline: true,
      preload: 'metadata',
      'aria-label': t('preview.videoAria', { name: resolvedFilename }),
    });
    activeMediaEl = videoEl;

    videoEl.addEventListener('error', () => {
      if (closed) return;
      renderErrorState(t('preview.decodeErrorTitle'), t('preview.decodeErrorMedia'));
    });

    clear(stageHost);
    stageHost.appendChild(el('div', { className: 'preview-video-stage' }, videoEl));
  }

  function renderPdfPreview(bytes) {
    revokeActiveObjectUrl();
    // 5-layer defense: domain allowlist + backend X-Distribuk-Preview-Verified: 1 +
    // independent client offset-0 %PDF- check + hardcoded application/pdf Blob +
    // CSP frame-src blob:; object-src 'none'; script-src 'self'.
    const typedBlob = new Blob([bytes], { type: 'application/pdf' });
    objectUrl = URL.createObjectURL(typedBlob);

    const hintId = 'preview-pdf-fallback-hint';
    const iframeEl = el('iframe', {
      className: 'preview-pdf-frame',
      src: objectUrl,
      title: t('preview.pdfTitle', { name: resolvedFilename }),
      referrerpolicy: 'no-referrer',
      allow: "camera 'none'; microphone 'none'; geolocation 'none'; payment 'none'",
      'aria-describedby': hintId,
    });
    activeFrameEl = iframeEl;

    clear(stageHost);
    stageHost.appendChild(
      el(
        'div',
        { className: 'preview-stage-toolbar' },
        el(
          'span',
          { className: 'badge badge-pq' },
          icon('shieldCheck', { size: 14 }),
          el('span', null, t('preview.pdfIsolatedBadge')),
        ),
      ),
    );
    stageHost.appendChild(el('div', { className: 'preview-frame-shell' }, iframeEl));
    stageHost.appendChild(
      el(
        'p',
        { id: hintId, className: 'preview-pdf-hint caption-muted' },
        t('preview.pdfFallbackHint'),
      ),
    );
  }

  function renderSandboxedHtmlPreview(bytes) {
    revokeActiveObjectUrl();

    // Never mint a text/html Blob URL on Distribuk's origin: render exclusively via
    // opaque-origin <iframe sandbox="" srcdoc="..."> wrapped with zero-network inner CSP.
    const wrappedSrcdoc = wrapSandboxedHtml(bytes);
    const noticeId = 'preview-html-sandbox-notice';
    let currentMode = 'rendered';
    let sourcePopulated = false;
    let rawDecoded = null;
    let isWrapped = true;

    const sandboxBadge = el(
      'span',
      { className: 'badge badge-pq preview-sandbox-badge' },
      icon('shieldCheck', { size: 14 }),
      el('span', null, t('preview.sandboxBadge')),
    );
    const statsSpan = el('span', {
      className: 'preview-meta-readout mono tabular',
      hidden: true,
    });
    const metaCluster = el('div', { className: 'preview-toolbar-meta' }, sandboxBadge, statsSpan);

    const frameShell = el('div', { className: 'preview-frame-shell preview-html-frame-shell' });
    const noticeStrip = el(
      'p',
      { id: noticeId, className: 'preview-sandbox-notice' },
      icon('shield', { size: 14 }),
      el('span', null, t('preview.sandboxNotice')),
    );
    const renderedPanel = el(
      'div',
      { className: 'preview-html-rendered-panel' },
      frameShell,
      noticeStrip,
    );

    const truncBanner = el('div', {
      className: 'inline-alert inline-alert-info preview-trunc-banner',
      hidden: true,
    });
    const preEl = el('pre', {
      className: 'preview-code-pre mono bidi-ltr is-wrapped',
      dir: 'ltr',
      tabindex: '0',
      role: 'region',
      'aria-label': t('preview.htmlSourceAria'),
    });
    const sourcePanel = el(
      'div',
      { className: 'preview-html-source-panel', hidden: true },
      truncBanner,
      preEl,
    );

    function mountSandboxedFrame() {
      unmountSandboxedFrame();
      const iframeEl = el('iframe', {
        className: 'preview-html-frame',
        sandbox: '',
        title: t('preview.sandboxedDocTitle', { name: resolvedFilename }),
        referrerpolicy: 'no-referrer',
        allow:
          "camera 'none'; microphone 'none'; geolocation 'none'; payment 'none'; autoplay 'none'; fullscreen 'none'",
        'aria-describedby': noticeId,
      });
      // Belt-and-suspenders invariant: refuse to assign srcdoc unless sandbox="" is present & empty
      iframeEl.setAttribute('sandbox', '');
      if (iframeEl.getAttribute('sandbox') !== '') {
        renderErrorState(t('preview.decodeErrorTitle'), t('error.PREVIEW_UNSUPPORTED'));
        return;
      }
      iframeEl.setAttribute('srcdoc', wrappedSrcdoc);
      activeFrameEl = iframeEl;
      frameShell.appendChild(iframeEl);
    }

    function unmountSandboxedFrame() {
      if (activeFrameEl) {
        try {
          activeFrameEl.removeAttribute('srcdoc');
          activeFrameEl.src = 'about:blank';
        } catch {
          // ignore frame teardown quirks
        }
        activeFrameEl = null;
      }
      clear(frameShell);
    }

    function ensureSourcePopulated() {
      if (sourcePopulated) return;
      sourcePopulated = true;
      rawDecoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes).replace(/\r\n/g, '\n');
      const lines = rawDecoded.length === 0 ? 0 : rawDecoded.split('\n').length;
      statsSpan.textContent = t('preview.textStats', {
        lines: formatNumber(lines),
        chars: formatNumber(rawDecoded.length),
      });
      if (rawDecoded.length > MAX_RENDERED_TEXT_CHARS) {
        truncBanner.hidden = false;
        truncBanner.textContent = t('preview.textTruncatedNote', {
          shown: formatNumber(MAX_RENDERED_TEXT_CHARS),
          total: formatNumber(rawDecoded.length),
        });
        preEl.textContent = rawDecoded.slice(0, MAX_RENDERED_TEXT_CHARS);
      } else {
        truncBanner.hidden = true;
        truncBanner.textContent = '';
        preEl.textContent = rawDecoded;
      }
    }

    const wrapBtn = el(
      'button',
      {
        id: 'preview-wrap-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        'aria-pressed': 'true',
        onClick: () => {
          isWrapped = !isWrapped;
          wrapBtn.setAttribute('aria-pressed', String(isWrapped));
          preEl.classList.toggle('is-wrapped', isWrapped);
        },
      },
      icon('wrapText', { size: 15 }),
      el('span', null, t('preview.wrapLines')),
    );

    const copyBtn = el(
      'button',
      {
        id: 'preview-copy-text-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm',
        onClick: () => {
          ensureSourcePopulated();
          copyToClipboard(rawDecoded || '', t('preview.textCopied'));
        },
      },
      icon('copy', { size: 15 }),
      el('span', null, t('preview.copyText')),
    );

    const sourceActions = el(
      'div',
      { className: 'preview-source-actions', hidden: true },
      wrapBtn,
      copyBtn,
    );

    const renderedBtn = el(
      'button',
      {
        id: 'preview-html-rendered-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm preview-mode-btn',
        'aria-pressed': 'true',
        onClick: () => setMode('rendered', true),
      },
      icon('eye', { size: 15 }),
      el('span', null, t('preview.htmlModeRendered')),
    );

    const sourceBtn = el(
      'button',
      {
        id: 'preview-html-source-btn',
        type: 'button',
        className: 'btn btn-secondary btn-sm preview-mode-btn',
        'aria-pressed': 'false',
        onClick: () => setMode('source', true),
      },
      icon('code', { size: 15 }),
      el('span', null, t('preview.htmlModeSource')),
    );

    const modeGroup = el(
      'div',
      {
        className: 'preview-mode-group',
        role: 'group',
        'aria-label': t('preview.htmlModeGroupAria'),
      },
      renderedBtn,
      sourceBtn,
    );

    function setMode(nextMode, announceSwitch) {
      if (nextMode === currentMode) return;
      currentMode = nextMode;
      const isSource = nextMode === 'source';
      renderedBtn.setAttribute('aria-pressed', String(!isSource));
      sourceBtn.setAttribute('aria-pressed', String(isSource));
      renderedPanel.hidden = isSource;
      sourcePanel.hidden = !isSource;
      sourceActions.hidden = !isSource;
      statsSpan.hidden = !isSource;

      if (isSource) {
        unmountSandboxedFrame();
        ensureSourcePopulated();
      } else {
        mountSandboxedFrame();
      }

      if (announceSwitch) {
        announce(
          t('preview.htmlModeSwitched', {
            mode: isSource ? t('preview.htmlModeSource') : t('preview.htmlModeRendered'),
          }),
        );
      }
    }

    const toolbar = el(
      'div',
      {
        className: 'preview-stage-toolbar',
        role: 'toolbar',
        'aria-label': t('preview.htmlToolbarAria'),
      },
      metaCluster,
      el('div', { className: 'preview-toolbar-actions' }, modeGroup, sourceActions),
    );

    clear(stageHost);
    stageHost.appendChild(toolbar);
    stageHost.appendChild(renderedPanel);
    stageHost.appendChild(sourcePanel);

    mountSandboxedFrame();
  }

  async function loadPreviewContent() {
    if (closed) return;
    const seq = ++loadSeq;
    if (activeAbort) {
      try {
        activeAbort.abort();
      } catch {
        // ignore
      }
    }
    revokeActiveObjectUrl();
    loadedBlob = null;
    downloadBtn.disabled = true;
    renderLoading();

    const controller = new AbortController();
    activeAbort = controller;
    const { signal } = controller;

    try {
      const result = await fetchBlob(signal);
      if (closed || seq !== loadSeq) return;

      loadedBlob = result.blob;
      if (result.filename) {
        resolvedFilename = result.filename;
        titleBdi.textContent = resolvedFilename;
        titleBdi.title = resolvedFilename;
      }
      if (result.sha256) renderShaChip(result.sha256);
      sizeBadge.textContent = formatBytes(result.size);
      downloadBtn.disabled = false;

      if (typeof onFetched === 'function') {
        try {
          onFetched(result);
        } catch {
          // ignore background refresh error
        }
      }

      // Fail closed if response explicitly declared an unallowlisted / active Content-Type
      const canonicalRespMime = result.contentType ? canonicalizeMime(result.contentType) : info.canonicalMime;
      if (result.contentType && !SAFE_BLOB_MIMES.has(canonicalRespMime)) {
        renderErrorState(t('preview.decodeErrorTitle'), t('preview.magicMismatchDesc'));
        return;
      }
      const effectiveMime = canonicalRespMime;
      mimeBadge.textContent = effectiveMime;

      const withinServerLimit = !(info.maxBytes > 0 && result.bytes.length > info.maxBytes);
      const magicOk =
        result.previewVerified === true
        && withinServerLimit
        && verifyClientMagicBytes(info.kind, effectiveMime, result.bytes);
      if (!magicOk) {
        renderErrorState(t('preview.decodeErrorTitle'), t('preview.magicMismatchDesc'));
        return;
      }

      const safeSpec = SAFE_BLOB_MIMES.get(effectiveMime);
      if (!safeSpec || safeSpec.kind !== info.kind) {
        renderErrorState(t('preview.decodeErrorTitle'), t('preview.magicMismatchDesc'));
        return;
      }

      if (info.kind === 'text') {
        renderTextPreview(result.bytes, effectiveMime);
      } else if (info.kind === 'image') {
        renderImagePreview(result.bytes, safeSpec.mime);
      } else if (info.kind === 'audio') {
        renderAudioPreview(result.bytes, safeSpec.mime);
      } else if (info.kind === 'video') {
        renderVideoPreview(result.bytes, safeSpec.mime);
      } else if (info.kind === 'pdf') {
        renderPdfPreview(result.bytes);
      } else if (info.kind === 'sandboxed_html') {
        renderSandboxedHtmlPreview(result.bytes);
      } else {
        renderErrorState(t('preview.decodeErrorTitle'), t('error.PREVIEW_UNSUPPORTED'));
        return;
      }

      announce(t('preview.loadedAnnounce', { name: resolvedFilename }));
    } catch (err) {
      if (closed || seq !== loadSeq || err?.code === 'ABORTED' || err?.name === 'AbortError') return;
      renderErrorState(
        t('preview.loadFailedTitle'),
        err?.message || t('preview.loadFailedDesc'),
        { allowRetry: !isLimitedShare },
      );
    } finally {
      if (activeAbort === controller) {
        activeAbort = null;
      }
    }
  }

  openModal({
    title: titleBdi,
    headerMeta,
    body: stageHost,
    footer,
    size: 'xl',
    dialogClass: 'preview-modal-dialog',
    backdropClass: 'modal-backdrop-preview',
    bodyClass: 'preview-modal-body',
    footerClass: 'preview-modal-footer',
    initialFocus: 'close',
    returnFocusId,
    returnFocusFallbackId,
    onClose: cleanup,
  });

  loadPreviewContent();
}
