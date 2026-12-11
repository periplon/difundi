/**
 * Distribuk REST API Client.
 * Wired strictly to the endpoints defined in docs/ARCHITECTURE.md §9.3
 * and docs/COMPLIANCE_AND_I18N.md §5.
 *
 * Security invariants:
 * - Every mutating request (POST, PUT, PATCH, DELETE) includes X-Distribuk-CSRF: 1
 *   and X-CSRF-Token (when authenticated).
 * - Share passphrases are sent exclusively via X-Share-Passphrase header or JSON body
 *   on /verify-passphrase — NEVER in URL query parameters.
 */

import { t } from './i18n/index.js';

let csrfToken = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function getCsrfToken() {
  return csrfToken;
}

export class ApiError extends Error {
  constructor(status, code, message, details = null, retryAfter = null) {
    super(message || t('error.GENERIC', { status: status || 0 }));
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'UNKNOWN_ERROR';
    this.details = details;
    this.retryAfter = retryAfter;
  }
}

const KNOWN_ERROR_CODES = new Set([
  'VALIDATION_ERROR',
  'AUTHENTICATION_REQUIRED',
  'PASSPHRASE_REQUIRED',
  'ACCESS_DENIED',
  'INVALID_PASSPHRASE',
  'OTP_REQUIRED',
  'INVALID_OTP',
  'OTP_EXPIRED',
  'OTP_LOCKED_OUT',
  'OTP_COOLDOWN_ACTIVE',
  'EMAIL_PROVIDER_REQUIRED_FOR_OTP',
  'CSRF_REQUIRED',
  'NOT_FOUND',
  'SHARE_REVOKED',
  'SHARE_EXPIRED',
  'SHARE_EXHAUSTED',
  'SINGLE_ASSET_TOO_LARGE',
  'GROUP_QUOTA_EXCEEDED',
  'USER_QUOTA_EXCEEDED',
  'SHARE_NOT_YET_AVAILABLE',
  'RATE_LIMITED',
  'RECIPIENT_DOWNLOAD_LIMIT_REACHED',
  'PREVIEW_UNSUPPORTED',
  'PREVIEW_TOO_LARGE',
  'INTERNAL_ERROR',
]);

export function isKnownErrorCode(code) {
  return Boolean(code && KNOWN_ERROR_CODES.has(code));
}

function friendlyErrorMessage(code, status, fallbackKey = 'error.GENERIC') {
  if (code && KNOWN_ERROR_CODES.has(code)) {
    return t(`error.${code}`);
  }
  return t(fallbackKey, { status: status || 0 });
}

async function parseErrorResponse(res) {
  let retryAfter = res.headers.get('Retry-After');
  let code = `HTTP_${res.status}`;
  let message = '';
  let details = null;

  try {
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const body = await res.json();
      if (body && body.error) {
        code = body.error.code || code;
        message = body.error.message || '';
        details = body.error.details || null;
        if (!retryAfter && details && details.retry_after_secs != null) {
          retryAfter = String(details.retry_after_secs);
        }
      } else if (body && typeof body.message === 'string') {
        message = body.message;
      }
    } else {
      const text = await res.text();
      if (text && text.length < 300) message = text.trim();
    }
  } catch {
    // Ignore parse error, fall back to status mapping
  }

  // Prefer localized dictionary copy for deterministic domain error codes (except VALIDATION_ERROR,
  // whose server message carries field-specific context).
  if (code && KNOWN_ERROR_CODES.has(code) && code !== 'VALIDATION_ERROR') {
    message = t(`error.${code}`);
  } else if (!message) {
    message = friendlyErrorMessage(code, res.status);
  }
  return new ApiError(res.status, code, message, details, retryAfter);
}

function buildMutatingHeaders(extra = {}) {
  const headers = {
    'X-Distribuk-CSRF': '1',
    ...extra,
  };
  if (csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  return headers;
}

async function request(method, path, { json = undefined, headers = {}, signal = undefined } = {}) {
  const upper = method.toUpperCase();
  const isMutating = upper === 'POST' || upper === 'PUT' || upper === 'PATCH' || upper === 'DELETE';

  const reqHeaders = isMutating ? buildMutatingHeaders(headers) : { ...headers };
  let body = undefined;
  if (json !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    body = JSON.stringify(json);
  }

  let res;
  try {
    res = await fetch(path, {
      method: upper,
      credentials: 'same-origin',
      headers: reqHeaders,
      body,
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new ApiError(0, 'ABORTED', t('error.ABORTED'));
    }
    throw err;
  }

  if (!res.ok) {
    throw await parseErrorResponse(res);
  }

  if (res.status === 204) return null;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return res.json();
  }
  return res.text();
}

function parseFilenameFromContentDisposition(headerValue, fallback) {
  if (!headerValue) return fallback;
  // RFC 5987 filename*=UTF-8''...
  const starMatch = /filename\*\s*=\s*UTF-8''([^;\r\n]+)/i.exec(headerValue);
  if (starMatch && starMatch[1]) {
    try {
      return decodeURIComponent(starMatch[1].trim());
    } catch {
      // fall through
    }
  }
  const quotedMatch = /filename\s*=\s*"([^"]+)"/i.exec(headerValue);
  if (quotedMatch && quotedMatch[1]) return quotedMatch[1];
  const bareMatch = /filename\s*=\s*([^;\r\n]+)/i.exec(headerValue);
  if (bareMatch && bareMatch[1]) return bareMatch[1].trim();
  return fallback;
}

export function triggerBlobDownload(blob, filename) {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename || 'download';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  window.setTimeout(() => {
    URL.revokeObjectURL(objectUrl);
    if (anchor.parentNode) anchor.parentNode.removeChild(anchor);
  }, 1500);
}

async function fetchAssetBytes(path, { headers = {}, signal = undefined, fallbackFilename = 'download' } = {}) {
  let res;
  try {
    res = await fetch(path, {
      method: 'GET',
      credentials: 'same-origin',
      headers,
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new ApiError(0, 'ABORTED', t('error.ABORTED'));
    }
    throw err;
  }
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  let buffer;
  try {
    buffer = await res.arrayBuffer();
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new ApiError(0, 'ABORTED', t('error.ABORTED'));
    }
    throw err;
  }
  const bytes = new Uint8Array(buffer);
  const cd = res.headers.get('content-disposition');
  const filename = parseFilenameFromContentDisposition(cd, fallbackFilename);
  const contentType = res.headers.get('content-type') || 'application/octet-stream';
  const sha256 = res.headers.get('x-content-sha256') || null;
  const previewVerified = res.headers.get('x-distribuk-preview-verified') === '1';
  const blob = new Blob([bytes], { type: 'application/octet-stream' });
  return { blob, bytes, filename, contentType, sha256, previewVerified, size: bytes.byteLength };
}

async function fetchAndDownload(path, { headers = {}, fallbackFilename = 'download' } = {}) {
  const res = await fetch(path, {
    method: 'GET',
    credentials: 'same-origin',
    headers,
  });
  if (!res.ok) {
    throw await parseErrorResponse(res);
  }
  const blob = await res.blob();
  const cd = res.headers.get('content-disposition');
  const filename = parseFilenameFromContentDisposition(cd, fallbackFilename);
  const sha256 = res.headers.get('x-content-sha256') || null;
  triggerBlobDownload(blob, filename);
  return { filename, sha256, size: blob.size };
}

// =========================================================================
// Health, Config, Auth
// =========================================================================

export function getHealth() {
  return request('GET', '/api/health');
}

export function getPublicConfig() {
  return request('GET', '/api/config/public');
}

export async function getMe() {
  const data = await request('GET', '/api/me');
  if (data && data.authenticated && data.csrf_token) {
    setCsrfToken(data.csrf_token);
  } else {
    setCsrfToken(null);
  }
  return data;
}

export async function logout() {
  await request('POST', '/auth/logout');
  setCsrfToken(null);
}

// =========================================================================
// Assets & Groups
// =========================================================================

export function listAssets(groupId = null) {
  const qs = groupId ? `?group_id=${encodeURIComponent(groupId)}` : '';
  return request('GET', `/api/assets${qs}`);
}

export function getAsset(assetId) {
  return request('GET', `/api/assets/${encodeURIComponent(assetId)}`);
}

export function deleteAsset(assetId) {
  return request('DELETE', `/api/assets/${encodeURIComponent(assetId)}`);
}

export function ownerDownloadAsset(assetId, filename) {
  return fetchAndDownload(`/api/assets/${encodeURIComponent(assetId)}/download`, {
    fallbackFilename: filename || 'asset.bin',
  });
}

export function fetchOwnerAssetPreviewBlob(assetId, { signal = undefined, fallbackFilename = 'asset.bin' } = {}) {
  return fetchAssetBytes(`/api/assets/${encodeURIComponent(assetId)}/download`, {
    signal,
    fallbackFilename,
  });
}

/**
 * Uploads a single file via multipart/form-data using XMLHttpRequest so we get
 * real-time upload progress events and cancellation support.
 * Returns { promise, abort }.
 */
export function uploadAssetWithProgress(file, { groupId = null, onProgress = null } = {}) {
  const xhr = new XMLHttpRequest();
  const promise = new Promise((resolve, reject) => {
    xhr.open('POST', '/api/assets', true);
    xhr.withCredentials = true;
    xhr.setRequestHeader('X-Distribuk-CSRF', '1');
    if (csrfToken) {
      xhr.setRequestHeader('X-CSRF-Token', csrfToken);
    }

    xhr.upload.addEventListener('progress', (evt) => {
      if (typeof onProgress === 'function' && evt.lengthComputable) {
        onProgress({
          loaded: evt.loaded,
          total: evt.total,
          percent: Math.min(100, Math.round((evt.loaded / evt.total) * 100)),
        });
      }
    });

    xhr.addEventListener('load', () => {
      let body = null;
      try {
        body = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        body = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body);
      } else {
        const code = body?.error?.code || `HTTP_${xhr.status}`;
        const msg = body?.error?.message || friendlyErrorMessage(code, xhr.status, 'error.UPLOAD_FAILED');
        reject(new ApiError(xhr.status, code, msg, body?.error?.details || null));
      }
    });

    xhr.addEventListener('error', () => {
      reject(new ApiError(0, 'NETWORK_ERROR', t('error.NETWORK_ERROR')));
    });

    xhr.addEventListener('abort', () => {
      reject(new ApiError(0, 'ABORTED', t('error.ABORTED')));
    });

    const formData = new FormData();
    formData.append('file', file, file.name);
    if (groupId) {
      formData.append('group_id', groupId);
    }
    xhr.send(formData);
  });

  return {
    promise,
    abort: () => xhr.abort(),
  };
}

/**
 * Creates a post-quantum encrypted asset directly from pasted UTF-8 text via `POST /api/assets/text`.
 */
export async function createTextAsset({
  filename = null,
  content,
  contentType = 'text/plain',
  groupId = null,
  signal = undefined,
}) {
  const payload = {
    content,
    content_type: contentType,
  };
  if (filename && filename.trim()) {
    payload.filename = filename.trim();
  }
  if (groupId) {
    payload.group_id = groupId;
  }
  return request('POST', '/api/assets/text', { json: payload, signal });
}

export function listGroups() {
  return request('GET', '/api/groups');
}

export function getGroup(groupId) {
  return request('GET', `/api/groups/${encodeURIComponent(groupId)}`);
}

export function createGroup({ name, description = null, asset_ids = [] }) {
  return request('POST', '/api/groups', {
    json: { name, description: description || null, asset_ids },
  });
}

export function updateGroup(groupId, { name, description = null, asset_ids = [] }) {
  return request('PUT', `/api/groups/${encodeURIComponent(groupId)}`, {
    json: { name, description: description || null, asset_ids },
  });
}

export function deleteGroup(groupId, { deleteAssets = false } = {}) {
  const qs = deleteAssets ? '?delete_assets=true' : '';
  return request('DELETE', `/api/groups/${encodeURIComponent(groupId)}${qs}`);
}

// =========================================================================
// Shares (Owner Management)
// =========================================================================

export function listShares() {
  return request('GET', '/api/shares');
}

export function getShare(shareId) {
  return request('GET', `/api/shares/${encodeURIComponent(shareId)}`);
}

export function createShare(payload) {
  return request('POST', '/api/shares', { json: payload });
}

export function revokeShare(shareId, reason = null) {
  const json = reason ? { reason } : {};
  return request('POST', `/api/shares/${encodeURIComponent(shareId)}/revoke`, { json });
}

// =========================================================================
// Recipient Share Portal (/s/{token})
// =========================================================================

export function inspectShare(token, passphrase = null) {
  const headers = {};
  if (passphrase) {
    headers['X-Share-Passphrase'] = passphrase;
  }
  return request('GET', `/api/shares/${encodeURIComponent(token)}/info`, { headers });
}

export function verifySharePassphrase(token, passphrase) {
  return request('POST', `/api/shares/${encodeURIComponent(token)}/verify-passphrase`, {
    json: { passphrase },
  });
}

export function requestShareOtp(token, email) {
  return request('POST', `/api/shares/${encodeURIComponent(token)}/otp/request`, {
    json: { email },
  });
}

export function verifyShareOtp(token, email, code) {
  return request('POST', `/api/shares/${encodeURIComponent(token)}/otp/verify`, {
    json: { email, code },
  });
}

export function downloadSharedAsset(token, assetId, { passphrase = null, filename = 'download' } = {}) {
  const headers = {};
  if (passphrase) {
    headers['X-Share-Passphrase'] = passphrase;
  }
  return fetchAndDownload(
    `/api/shares/${encodeURIComponent(token)}/download/${encodeURIComponent(assetId)}`,
    { headers, fallbackFilename: filename },
  );
}

export function fetchSharedAssetPreviewBlob(
  token,
  assetId,
  { passphrase = null, signal = undefined, fallbackFilename = 'download' } = {},
) {
  const headers = {};
  if (passphrase) {
    headers['X-Share-Passphrase'] = passphrase;
  }
  return fetchAssetBytes(
    `/api/shares/${encodeURIComponent(token)}/download/${encodeURIComponent(assetId)}`,
    { headers, signal, fallbackFilename },
  );
}

export function downloadSharedZip(token, { passphrase = null, filename = 'distribuk-bundle.zip' } = {}) {
  const headers = {};
  if (passphrase) {
    headers['X-Share-Passphrase'] = passphrase;
  }
  return fetchAndDownload(
    `/api/shares/${encodeURIComponent(token)}/download-zip`,
    { headers, fallbackFilename: filename },
  );
}

// =========================================================================
// Audit Trail
// =========================================================================

export function listAudit({ limit = 50, offset = 0, event_type = '', target_id = '' } = {}) {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  params.set('offset', String(offset));
  if (event_type) params.set('event_type', event_type);
  if (target_id) params.set('target_id', target_id);
  return request('GET', `/api/audit?${params.toString()}`);
}

export function verifyAudit() {
  return request('GET', '/api/audit/verify');
}

export function exportAudit(format = 'json', { event_type = '', target_id = '' } = {}) {
  const params = new URLSearchParams();
  params.set('format', format);
  if (event_type) params.set('event_type', event_type);
  if (target_id) params.set('target_id', target_id);
  const fallback = format === 'csv' ? 'distribuk-audit.csv' : 'distribuk-audit-proof.json';
  return fetchAndDownload(`/api/audit/export?${params.toString()}`, {
    fallbackFilename: fallback,
  });
}

// =========================================================================
// Quotas, Admin Overrides, Dev Email Capture
// =========================================================================

export function getQuota() {
  return request('GET', '/api/quota');
}

export function listAdminQuotas() {
  return request('GET', '/api/admin/quotas');
}

export function setAdminQuota(email, limitBytes) {
  return request('PUT', `/api/admin/quotas/${encodeURIComponent(email)}`, {
    json: { limit_bytes: Number(limitBytes) },
  });
}

export function deleteAdminQuota(email) {
  return request('DELETE', `/api/admin/quotas/${encodeURIComponent(email)}`);
}

export function listDevEmails() {
  return request('GET', '/api/dev/emails');
}

export function clearDevEmails() {
  return request('DELETE', '/api/dev/emails');
}

// =========================================================================
// Multi-Country Compliance, CMP, Legal Center, Abuse & DSAR Privacy APIs
// =========================================================================

export function getComplianceConfig({ lang = null, jurisdiction = null } = {}) {
  const params = new URLSearchParams();
  if (lang) params.set('lang', lang);
  if (jurisdiction) params.set('jurisdiction', jurisdiction);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return request('GET', `/api/compliance/config${qs}`);
}

export function getComplianceConsent() {
  return request('GET', '/api/compliance/consent');
}

export function recordConsent({ preferences = false, diagnostics = false, jurisdiction = null, gpc_signal = false } = {}) {
  const payload = {
    preferences: Boolean(preferences),
    diagnostics: Boolean(diagnostics),
    gpc_signal: Boolean(gpc_signal),
  };
  if (jurisdiction) payload.jurisdiction = jurisdiction;
  return request('POST', '/api/compliance/consent', { json: payload });
}

export function withdrawConsent() {
  return request('POST', '/api/compliance/consent/withdraw', { json: {} });
}

export function getLegalDocument(doc, { lang = null, jurisdiction = null } = {}) {
  const params = new URLSearchParams();
  if (lang) params.set('lang', lang);
  if (jurisdiction) params.set('jurisdiction', jurisdiction);
  const qs = params.toString() ? `?${params.toString()}` : '';
  return request('GET', `/api/compliance/legal/${encodeURIComponent(doc)}${qs}`);
}

export function submitAbuseReport({ target_url_or_token, category, description, reporter_email = null }) {
  const payload = {
    target_url_or_token,
    category,
    description,
  };
  if (reporter_email) payload.reporter_email = reporter_email;
  return request('POST', '/api/compliance/abuse-reports', { json: payload });
}

export function exportPersonalData() {
  return fetchAndDownload('/api/privacy/export', {
    fallbackFilename: 'distribuk-personal-data-export.json',
  });
}

export function rectifyProfile(payload) {
  return request('PATCH', '/api/privacy/profile', { json: payload });
}

export async function eraseAccount({ confirm_email, reason = null }) {
  const payload = { confirm_email };
  if (reason) payload.reason = reason;
  const res = await request('POST', '/api/privacy/erasure', { json: payload });
  setCsrfToken(null);
  return res;
}
