import http from 'node:http';
import crypto from 'node:crypto';
import { URL } from 'node:url';

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function deriveSigningKey(secretKey, dateStamp, region, service) {
  const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  return hmacSha256(kService, 'aws4_request');
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function buildCanonicalQueryString(searchParams) {
  const pairs = [];
  for (const [k, v] of searchParams.entries()) {
    pairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  pairs.sort((a, b) => {
    if (a[0] < b[0]) return -1;
    if (a[0] > b[0]) return 1;
    if (a[1] < b[1]) return -1;
    if (a[1] > b[1]) return 1;
    return 0;
  });
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

function escapeXml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function verifyAwsSigV4(req, parsedUrl, bodyBuf, { accessKeyId, secretAccessKey, region }) {
  const auth = req.headers.authorization || '';
  const match =
    /^AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})$/.exec(
      auth
    );
  if (!match) {
    return { ok: false, reason: `Malformed Authorization header: ${auth}` };
  }

  const [, credKey, dateStamp, credRegion, signedHeadersStr, providedSig] = match;
  if (credKey !== accessKeyId) {
    return { ok: false, reason: `Invalid access key id: ${credKey}` };
  }
  if (credRegion !== region) {
    return { ok: false, reason: `Invalid region: ${credRegion}` };
  }

  const amzDate = req.headers['x-amz-date'];
  const contentSha256 = req.headers['x-amz-content-sha256'];
  if (!amzDate || !contentSha256) {
    return { ok: false, reason: 'Missing x-amz-date or x-amz-content-sha256 header' };
  }

  const actualPayloadHash = sha256Hex(bodyBuf);
  if (contentSha256 !== actualPayloadHash) {
    return {
      ok: false,
      reason: `Payload SHA-256 mismatch: header=${contentSha256} actual=${actualPayloadHash}`,
    };
  }

  const signedHeaders = signedHeadersStr.split(';');
  let canonicalHeaders = '';
  for (const h of signedHeaders) {
    const val = req.headers[h.toLowerCase()];
    if (val === undefined) {
      return { ok: false, reason: `Signed header missing: ${h}` };
    }
    const normalized = String(val).trim().replace(/[ \t]+/g, ' ');
    canonicalHeaders += `${h.toLowerCase()}:${normalized}\n`;
  }

  const canonicalQuery = buildCanonicalQueryString(parsedUrl.searchParams);
  const canonicalRequest = [
    req.method.toUpperCase(),
    parsedUrl.pathname,
    canonicalQuery,
    canonicalHeaders.slice(0, -1) + '\n',
    signedHeadersStr,
    contentSha256,
  ].join('\n');

  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(Buffer.from(canonicalRequest, 'utf8')),
  ].join('\n');

  const signingKey = deriveSigningKey(secretAccessKey, dateStamp, region, 's3');
  const expectedSig = hmacSha256(signingKey, stringToSign).toString('hex');

  if (expectedSig !== providedSig) {
    return {
      ok: false,
      reason: `SigV4 signature mismatch (expected ${expectedSig}, got ${providedSig})`,
    };
  }
  return { ok: true };
}

export async function startMockS3Server({
  port = 0,
  accessKeyId = 'AKIA_DISTRIBUK_E2E',
  secretAccessKey = 'distribuk-e2e-s3-secret-key',
  region = 'us-east-1',
} = {}) {
  const objects = new Map(); // path -> Buffer
  const objectMeta = new Map(); // path -> metadata object
  const requestLog = [];
  const stats = {
    puts: 0,
    gets: 0,
    heads: 0,
    deletes: 0,
    lists: 0,
    preconditionFailed: 0,
    sigV4Verified: 0,
    sigV4Failed: 0,
  };

  const isLocked = (rawPath, req) => {
    const meta = objectMeta.get(rawPath);
    if (!meta || !meta.objectLockMode || !meta.objectLockRetainUntilDate) {
      return false;
    }
    const retainUntilMs = Date.parse(meta.objectLockRetainUntilDate);
    if (Number.isNaN(retainUntilMs) || retainUntilMs <= Date.now()) {
      return false;
    }
    if (
      meta.objectLockMode === 'GOVERNANCE' &&
      String(req.headers['x-amz-bypass-governance-retention'] || '').toLowerCase() === 'true'
    ) {
      return false;
    }
    return true;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const parsed = new URL(req.url || '/', 'http://127.0.0.1');
      const rawPath = parsed.pathname;
      const bodyBuf =
        req.method === 'PUT' || req.method === 'POST' ? await readRawBody(req) : Buffer.alloc(0);

      const logEntry = {
        method: req.method.toUpperCase(),
        path: rawPath,
        query: parsed.search,
        status: 0,
        headers: { ...req.headers },
      };

      const finish = (status, headers = {}, body = undefined) => {
        logEntry.status = status;
        requestLog.push(logEntry);
        res.writeHead(status, headers);
        res.end(body);
      };

      const sigCheck = verifyAwsSigV4(req, parsed, bodyBuf, {
        accessKeyId,
        secretAccessKey,
        region,
      });
      if (!sigCheck.ok) {
        stats.sigV4Failed += 1;
        finish(
          403,
          { 'Content-Type': 'application/xml' },
          `<Error><Code>SignatureDoesNotMatch</Code><Message>${escapeXml(sigCheck.reason)}</Message></Error>`
        );
        return;
      }
      stats.sigV4Verified += 1;

      if (req.method === 'PUT') {
        if (req.headers['if-none-match'] === '*' && objects.has(rawPath)) {
          stats.preconditionFailed += 1;
          finish(
            412,
            { 'Content-Type': 'application/xml' },
            '<Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>'
          );
          return;
        }
        if (objects.has(rawPath) && isLocked(rawPath, req)) {
          finish(
            403,
            { 'Content-Type': 'application/xml' },
            '<Error><Code>AccessDenied</Code><Message>Object is locked by S3 Object Lock retention</Message></Error>'
          );
          return;
        }

        const lockMode = req.headers['x-amz-object-lock-mode']
          ? String(req.headers['x-amz-object-lock-mode']).toUpperCase()
          : null;
        const retainUntil = req.headers['x-amz-object-lock-retain-until-date']
          ? String(req.headers['x-amz-object-lock-retain-until-date'])
          : null;
        const contentMd5 = req.headers['content-md5'] ? String(req.headers['content-md5']) : null;

        if (contentMd5) {
          const actualMd5B64 = crypto.createHash('md5').update(bodyBuf).digest('base64');
          if (contentMd5 !== actualMd5B64) {
            finish(
              400,
              { 'Content-Type': 'application/xml' },
              `<Error><Code>BadDigest</Code><Message>Content-MD5 mismatch: got ${escapeXml(contentMd5)} expected ${escapeXml(actualMd5B64)}</Message></Error>`
            );
            return;
          }
        }

        if (retainUntil && !lockMode) {
          finish(
            400,
            { 'Content-Type': 'application/xml' },
            '<Error><Code>InvalidArgument</Code><Message>x-amz-object-lock-retain-until-date requires x-amz-object-lock-mode</Message></Error>'
          );
          return;
        }

        if (lockMode) {
          if (lockMode !== 'GOVERNANCE' && lockMode !== 'COMPLIANCE') {
            finish(
              400,
              { 'Content-Type': 'application/xml' },
              '<Error><Code>InvalidArgument</Code><Message>Invalid x-amz-object-lock-mode</Message></Error>'
            );
            return;
          }
          const retainMs = retainUntil ? Date.parse(retainUntil) : Number.NaN;
          if (!retainUntil || Number.isNaN(retainMs) || retainMs <= Date.now()) {
            finish(
              400,
              { 'Content-Type': 'application/xml' },
              '<Error><Code>InvalidArgument</Code><Message>x-amz-object-lock-retain-until-date must be a valid future ISO-8601 timestamp</Message></Error>'
            );
            return;
          }
          if (!contentMd5) {
            finish(
              400,
              { 'Content-Type': 'application/xml' },
              '<Error><Code>InvalidRequest</Code><Message>Content-MD5 is required for Object Lock PUT</Message></Error>'
            );
            return;
          }
        }

        objects.set(rawPath, bodyBuf);
        stats.puts += 1;
        const nowDate = new Date();
        const etag = `"${crypto.createHash('md5').update(bodyBuf).digest('hex')}"`;
        objectMeta.set(rawPath, {
          etag,
          lastModified: nowDate.toUTCString(),
          lastModifiedIso: nowDate.toISOString(),
          contentType: String(req.headers['content-type'] || 'application/octet-stream'),
          objectLockMode: lockMode,
          objectLockRetainUntilDate: retainUntil,
          contentMd5,
          tigrisConsistent: req.headers['x-tigris-consistent'] === 'true',
          ifNoneMatch: req.headers['if-none-match'] || null,
        });
        finish(200, { ETag: etag });
        return;
      }

      if (req.method === 'GET' && parsed.searchParams.get('list-type') === '2') {
        stats.lists += 1;
        const bucket = rawPath.replace(/^\/+|\/+$/g, '');
        const bucketPrefix = `/${bucket}/`;
        const prefix = parsed.searchParams.get('prefix') || '';
        const maxKeys = Math.max(
          1,
          Math.min(1000, Number.parseInt(parsed.searchParams.get('max-keys') || '1000', 10) || 1000)
        );
        const startIndex = Number.parseInt(
          parsed.searchParams.get('continuation-token') || '0',
          10
        ) || 0;

        const matching = [];
        for (const [objPath, buf] of objects.entries()) {
          if (!objPath.startsWith(bucketPrefix)) continue;
          const relKey = objPath.slice(bucketPrefix.length);
          if (relKey.startsWith(prefix)) {
            matching.push({ key: relKey, size: buf.length, meta: objectMeta.get(objPath) });
          }
        }
        matching.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));

        const page = matching.slice(startIndex, startIndex + maxKeys);
        const isTruncated = startIndex + page.length < matching.length;
        const nextToken = isTruncated ? String(startIndex + page.length) : null;

        let xml =
          '<?xml version="1.0" encoding="UTF-8"?>' +
          '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' +
          `<Name>${escapeXml(bucket)}</Name>` +
          `<Prefix>${escapeXml(prefix)}</Prefix>` +
          `<KeyCount>${page.length}</KeyCount>` +
          `<MaxKeys>${maxKeys}</MaxKeys>` +
          `<IsTruncated>${isTruncated ? 'true' : 'false'}</IsTruncated>`;
        for (const item of page) {
          xml +=
            '<Contents>' +
            `<Key>${escapeXml(item.key)}</Key>` +
            `<LastModified>${escapeXml(item.meta?.lastModifiedIso || new Date().toISOString())}</LastModified>` +
            `<ETag>${escapeXml(item.meta?.etag || '""')}</ETag>` +
            `<Size>${item.size}</Size>` +
            '</Contents>';
        }
        if (nextToken) {
          xml += `<NextContinuationToken>${escapeXml(nextToken)}</NextContinuationToken>`;
        }
        xml += '</ListBucketResult>';
        finish(200, { 'Content-Type': 'application/xml' }, xml);
        return;
      }

      if (req.method === 'GET') {
        stats.gets += 1;
        const data = objects.get(rawPath);
        if (!data) {
          finish(404, { 'Content-Type': 'application/xml' }, '<Error><Code>NoSuchKey</Code></Error>');
          return;
        }
        const meta = objectMeta.get(rawPath);
        const respHeaders = {
          'Content-Type': meta?.contentType || 'application/octet-stream',
          'Content-Length': String(data.length),
        };
        if (meta?.etag) respHeaders.ETag = meta.etag;
        finish(200, respHeaders, data);
        return;
      }

      if (req.method === 'HEAD') {
        stats.heads += 1;
        const data = objects.get(rawPath);
        if (!data) {
          finish(404);
          return;
        }
        const meta = objectMeta.get(rawPath);
        const respHeaders = {
          'Content-Type': meta?.contentType || 'application/octet-stream',
          'Content-Length': String(data.length),
        };
        if (meta?.etag) respHeaders.ETag = meta.etag;
        if (meta?.lastModified) respHeaders['Last-Modified'] = meta.lastModified;
        if (meta?.objectLockMode) respHeaders['x-amz-object-lock-mode'] = meta.objectLockMode;
        if (meta?.objectLockRetainUntilDate) {
          respHeaders['x-amz-object-lock-retain-until-date'] = meta.objectLockRetainUntilDate;
        }
        finish(200, respHeaders);
        return;
      }

      if (req.method === 'DELETE') {
        if (objects.has(rawPath) && isLocked(rawPath, req)) {
          finish(
            403,
            { 'Content-Type': 'application/xml' },
            '<Error><Code>AccessDenied</Code><Message>Object is locked by S3 Object Lock retention</Message></Error>'
          );
          return;
        }
        stats.deletes += 1;
        objects.delete(rawPath);
        objectMeta.delete(rawPath);
        finish(204);
        return;
      }

      finish(405);
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end(String(err));
    }
  });

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const address = server.address();
  const endpointUrl = `http://127.0.0.1:${address.port}`;

  return {
    endpointUrl,
    port: address.port,
    accessKeyId,
    secretAccessKey,
    region,
    getObjects: () => new Map(objects),
    getObjectMeta: (objPath) => objectMeta.get(objPath) || null,
    getRequestLog: () => [...requestLog],
    tamperObject: (objPath, mutateFn) => {
      const existing = objects.get(objPath);
      if (!existing) {
        throw new Error(`tamperObject: object not found at ${objPath}`);
      }
      const copy = Buffer.from(existing);
      const mutated = mutateFn(copy) || copy;
      objects.set(objPath, mutated);
    },
    deleteObjectDirect: (objPath) => {
      objects.delete(objPath);
      objectMeta.delete(objPath);
    },
    getStats: () => ({ ...stats }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
