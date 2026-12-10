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

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function verifyAwsSigV4(req, rawUrlPath, bodyBuf, { accessKeyId, secretAccessKey, region }) {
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
    canonicalHeaders += `${h.toLowerCase()}:${String(val).trim()}\n`;
  }

  const canonicalRequest = [
    req.method.toUpperCase(),
    rawUrlPath,
    '',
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
  const stats = {
    puts: 0,
    gets: 0,
    heads: 0,
    deletes: 0,
    sigV4Verified: 0,
    sigV4Failed: 0,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const parsed = new URL(req.url || '/', 'http://127.0.0.1');
      const rawPath = parsed.pathname;
      const bodyBuf = req.method === 'PUT' || req.method === 'POST' ? await readRawBody(req) : Buffer.alloc(0);

      const sigCheck = verifyAwsSigV4(req, rawPath, bodyBuf, {
        accessKeyId,
        secretAccessKey,
        region,
      });
      if (!sigCheck.ok) {
        stats.sigV4Failed += 1;
        res.writeHead(403, { 'Content-Type': 'application/xml' });
        res.end(`<Error><Code>SignatureDoesNotMatch</Code><Message>${sigCheck.reason}</Message></Error>`);
        return;
      }
      stats.sigV4Verified += 1;

      if (req.method === 'PUT') {
        objects.set(rawPath, bodyBuf);
        stats.puts += 1;
        const etag = `"${crypto.createHash('md5').update(bodyBuf).digest('hex')}"`;
        res.writeHead(200, { ETag: etag });
        res.end();
        return;
      }

      if (req.method === 'GET') {
        stats.gets += 1;
        const data = objects.get(rawPath);
        if (!data) {
          res.writeHead(404, { 'Content-Type': 'application/xml' });
          res.end('<Error><Code>NoSuchKey</Code></Error>');
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(data.length),
        });
        res.end(data);
        return;
      }

      if (req.method === 'HEAD') {
        stats.heads += 1;
        const data = objects.get(rawPath);
        if (!data) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(data.length),
        });
        res.end();
        return;
      }

      if (req.method === 'DELETE') {
        stats.deletes += 1;
        objects.delete(rawPath);
        res.writeHead(204);
        res.end();
        return;
      }

      res.writeHead(405);
      res.end();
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
    getStats: () => ({ ...stats }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
