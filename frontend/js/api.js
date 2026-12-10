/**
 * Difundi REST API Client.
 * Wired strictly to the endpoints defined in docs/ARCHITECTURE.md §9.3.
 *
 * Security invariants:
 * - Every mutating request (POST, PUT, PATCH, DELETE) includes X-Difundi-CSRF: 1
 *   and X-CSRF-Token (when authenticated).
 * - Share passphrases are sent exclusively via X-Share-Passphrase header or JSON body
 *   on /verify-passphrase — NEVER in URL query parameters.
 */

let csrfToken = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function getCsrfToken() {
  return csrfToken;
}

export class ApiError extends Error {
  constructor(status, code, message, details = null, retryAfter = null) {
    super(message || 'Request failed');
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'UNKNOWN_ERROR';
    this.details = details;
    this.retryAfter = retryAfter;
  }
}

const FRIENDLY_ERROR_MESSAGES = {
  VALIDATION_ERROR: 'Please check your input fields and try again.',
  AUTHENTICATION_REQUIRED: 'Sign in with Google to access this resource.',
  PASSPHRASE_REQUIRED: 'A passphrase is required to unlock this share.',
  ACCESS_DENIED: 'Your account is not authorized to access this share.',
  INVALID_PASSPHRASE: 'Incorrect passphrase. Please try again.',
  CSRF_REQUIRED: 'Security verification failed. Please refresh the page and retry.',
  NOT_FOUND: 'The requested item could not be found.',
  SHARE_REVOKED: 'This share was revoked by its owner and is no longer available.',
  SHARE_EXPIRED: 'This share has expired and is no longer available.',
  SHARE_EXHAUSTED: 'This share has reached its maximum download limit.',
  SINGLE_ASSET_TOO_LARGE: 'This file exceeds the maximum allowed single-asset size.',
  GROUP_QUOTA_EXCEEDED: 'Adding this file would exceed the maximum asset group size.',
  USER_QUOTA_EXCEEDED: 'Upload exceeds your remaining storage quota.',
  SHARE_NOT_YET_AVAILABLE: 'This share is scheduled for a future time and is not yet available.',
  RATE_LIMITED: 'Too many requests. Please wait a moment before trying again.',
  RECIPIENT_DOWNLOAD_LIMIT_REACHED: 'You have reached the per-recipient download limit for this share.',
  INTERNAL_ERROR: 'An unexpected server error occurred. Please try again.',
};

async function parseErrorResponse(res) {
  const retryAfter = res.headers.get('Retry-After');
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

  if (!message) {
    message = FRIENDLY_ERROR_MESSAGES[code] || `Request failed (${res.status}).`;
  }
  return new ApiError(res.status, code, message, details, retryAfter);
}

function buildMutatingHeaders(extra = {}) {
  const headers = {
    'X-Difundi-CSRF': '1',
    ...extra,
  };
  if (csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }
  return headers;
}

async function request(method, path, { json = undefined, headers = {} } = {}) {
  const upper = method.toUpperCase();
  const isMutating = upper === 'POST' || upper === 'PUT' || upper === 'PATCH' || upper === 'DELETE';

  const reqHeaders = isMutating ? buildMutatingHeaders(headers) : { ...headers };
  let body = undefined;
  if (json !== undefined) {
    reqHeaders['Content-Type'] = 'application/json';
    body = JSON.stringify(json);
  }

  const res = await fetch(path, {
    method: upper,
    credentials: 'same-origin',
    headers: reqHeaders,
    body,
  });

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

function triggerBlobDownload(blob, filename) {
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
    xhr.setRequestHeader('X-Difundi-CSRF', '1');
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
        const msg = body?.error?.message || FRIENDLY_ERROR_MESSAGES[code] || `Upload failed (${xhr.status}).`;
        reject(new ApiError(xhr.status, code, msg, body?.error?.details || null));
      }
    });

    xhr.addEventListener('error', () => {
      reject(new ApiError(0, 'NETWORK_ERROR', 'Network error while uploading file.'));
    });

    xhr.addEventListener('abort', () => {
      reject(new ApiError(0, 'ABORTED', 'Upload cancelled.'));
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

export function downloadSharedZip(token, { passphrase = null, filename = 'difundi-bundle.zip' } = {}) {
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
  const fallback = format === 'csv' ? 'difundi-audit.csv' : 'difundi-audit-proof.json';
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
