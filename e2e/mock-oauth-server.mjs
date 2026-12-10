import http from 'node:http';
import crypto from 'node:crypto';
import { URL, URLSearchParams } from 'node:url';

export const TEST_ACCOUNTS = [
  {
    sub: 'google-sub-alice-001',
    email: 'alice@acme.test',
    email_verified: true,
    name: 'Alice Vance',
    roleLabel: 'Owner & Admin',
    avatarColor: '#2563EB',
    initials: 'AV',
  },
  {
    sub: 'google-sub-bob-002',
    email: 'bob@acme.test',
    email_verified: true,
    name: 'Bob Rivera',
    roleLabel: 'Allowed Recipient',
    avatarColor: '#059669',
    initials: 'BR',
  },
  {
    sub: 'google-sub-eve-003',
    email: 'eve@outsider.test',
    email_verified: true,
    name: 'Eve Mallory',
    roleLabel: 'Unauthorized Outsider',
    avatarColor: '#DC2626',
    initials: 'EM',
  },
];

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function base64UrlSha256(input) {
  return crypto
    .createHash('sha256')
    .update(input, 'utf8')
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function renderAccountPickerHtml(reqId, clientId, accounts) {
  const accountButtons = accounts
    .map(
      (acc) => `
      <a
        class="account-row"
        href="/o/oauth2/v2/approve?req_id=${encodeURIComponent(reqId)}&email=${encodeURIComponent(acc.email)}"
        data-testid="oauth-account-${escapeHtml(acc.email)}"
      >
        <span class="avatar" style="background:${escapeHtml(acc.avatarColor)}" aria-hidden="true">${escapeHtml(acc.initials)}</span>
        <span class="account-meta">
          <span class="account-name">${escapeHtml(acc.name)}</span>
          <span class="account-email">${escapeHtml(acc.email)}</span>
        </span>
        <span class="role-pill">${escapeHtml(acc.roleLabel)}</span>
      </a>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sign in — Google Accounts (Local OAuth2 E2E)</title>
  <style>
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #F0F4F9;
      color: #1F1F1F;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 460px;
      background: #FFFFFF;
      border-radius: 20px;
      border: 1px solid #E2E8F0;
      box-shadow: 0 12px 32px rgba(15, 23, 42, 0.08);
      padding: 36px 32px 28px;
    }
    .g-header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 18px;
    }
    .g-badge {
      font-size: 12px;
      font-weight: 600;
      color: #1D4ED8;
      background: #EFF6FF;
      border: 1px solid #BFDBFE;
      padding: 4px 10px;
      border-radius: 999px;
    }
    h1 {
      margin: 0 0 6px;
      font-size: 24px;
      font-weight: 600;
      color: #0F172A;
    }
    .subtitle {
      margin: 0 0 24px;
      font-size: 15px;
      color: #475569;
    }
    .subtitle strong { color: #0F172A; }
    .account-list {
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .account-row {
      display: flex;
      align-items: center;
      gap: 14px;
      padding: 12px 14px;
      border: 1px solid #E2E8F0;
      border-radius: 12px;
      text-decoration: none;
      color: inherit;
      background: #FFFFFF;
      transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
    }
    .account-row:hover, .account-row:focus-visible {
      border-color: #2563EB;
      background: #F8FAFC;
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14);
      outline: none;
    }
    .avatar {
      width: 40px;
      height: 40px;
      border-radius: 999px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      color: #FFFFFF;
      font-weight: 700;
      font-size: 14px;
      flex-shrink: 0;
    }
    .account-meta {
      display: flex;
      flex-direction: column;
      min-width: 0;
      flex: 1;
    }
    .account-name {
      font-size: 15px;
      font-weight: 600;
      color: #0F172A;
    }
    .account-email {
      font-size: 13px;
      color: #475569;
    }
    .role-pill {
      font-size: 11px;
      font-weight: 600;
      color: #334155;
      background: #F1F5F9;
      border: 1px solid #CBD5E1;
      border-radius: 999px;
      padding: 3px 9px;
      white-space: nowrap;
    }
    .footer-note {
      margin-top: 22px;
      padding-top: 14px;
      border-top: 1px solid #F1F5F9;
      font-size: 12px;
      color: #64748B;
      display: flex;
      justify-content: space-between;
      gap: 8px;
    }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  </style>
</head>
<body>
  <main class="card">
    <div class="g-header">
      <svg width="28" height="28" viewBox="0 0 24 24" aria-hidden="true">
        <path fill="#4285F4" d="M23.5 12.27c0-.85-.08-1.67-.22-2.45H12v4.64h6.46c-.28 1.5-1.12 2.77-2.39 3.62v3.01h3.87c2.26-2.08 3.56-5.15 3.56-8.82z"/>
        <path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.87-3.01c-1.07.72-2.45 1.15-4.07 1.15-3.13 0-5.78-2.11-6.73-4.96H1.28v3.11C3.26 21.31 7.31 24 12 24z"/>
        <path fill="#FBBC05" d="M5.27 14.27A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.56.37-2.27V6.62H1.28A11.98 11.98 0 0 0 0 12c0 1.94.46 3.77 1.28 5.38l3.99-3.11z"/>
        <path fill="#EA4335" d="M12 4.77c1.76 0 3.34.61 4.58 1.79l3.44-3.44C17.95 1.19 15.24 0 12 0 7.31 0 3.26 2.69 1.28 6.62l3.99 3.11C6.22 6.88 8.87 4.77 12 4.77z"/>
      </svg>
      <span class="g-badge">OAuth2 + PKCE S256</span>
    </div>
    <h1>Choose an account</h1>
    <p class="subtitle">to continue to <strong>Distribuk</strong></p>
    <div class="account-list">
      ${accountButtons}
    </div>
    <div class="footer-note">
      <span>Client: <code>${escapeHtml(clientId)}</code></span>
      <span>Scope: <code>openid email profile</code></span>
    </div>
  </main>
</body>
</html>`;
}

export async function startMockOAuthServer({
  port = 0,
  clientId = 'distribuk-e2e-client',
  clientSecret = 'distribuk-e2e-secret',
  accounts = TEST_ACCOUNTS,
} = {}) {
  const pendingAuthRequests = new Map();
  const issuedCodes = new Map();
  const accessTokens = new Map();
  const stats = {
    authRequests: 0,
    approvals: 0,
    tokenExchanges: 0,
    pkceValidations: 0,
    userinfoRequests: 0,
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://127.0.0.1');

      if (req.method === 'GET' && url.pathname === '/o/oauth2/v2/auth') {
        const reqClientId = url.searchParams.get('client_id') || '';
        const redirectUri = url.searchParams.get('redirect_uri') || '';
        const responseType = url.searchParams.get('response_type') || '';
        const state = url.searchParams.get('state') || '';
        const codeChallenge = url.searchParams.get('code_challenge') || '';
        const codeChallengeMethod = url.searchParams.get('code_challenge_method') || '';
        const nonce = url.searchParams.get('nonce') || '';

        if (reqClientId !== clientId) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end(`invalid client_id: ${reqClientId}`);
          return;
        }
        if (responseType !== 'code' || !redirectUri || !state || !codeChallenge || codeChallengeMethod !== 'S256') {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end('missing or invalid OAuth2 PKCE S256 parameters');
          return;
        }

        const reqId = crypto.randomBytes(16).toString('hex');
        pendingAuthRequests.set(reqId, {
          clientId: reqClientId,
          redirectUri,
          state,
          nonce,
          codeChallenge,
          codeChallengeMethod,
          createdAt: Date.now(),
        });
        stats.authRequests += 1;

        const html = renderAccountPickerHtml(reqId, reqClientId, accounts);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/o/oauth2/v2/approve') {
        const reqId = url.searchParams.get('req_id') || '';
        const email = url.searchParams.get('email') || '';
        const pending = pendingAuthRequests.get(reqId);
        if (!pending) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end('unknown or expired OAuth2 authorization request');
          return;
        }
        const account = accounts.find((a) => a.email === email);
        if (!account) {
          res.writeHead(400, { 'Content-Type': 'text/plain' });
          res.end(`unknown test account: ${email}`);
          return;
        }
        pendingAuthRequests.delete(reqId);

        const code = 'e2e_code_' + crypto.randomBytes(20).toString('hex');
        issuedCodes.set(code, {
          account,
          clientId: pending.clientId,
          redirectUri: pending.redirectUri,
          codeChallenge: pending.codeChallenge,
          used: false,
        });
        stats.approvals += 1;

        const cbUrl = new URL(pending.redirectUri);
        cbUrl.searchParams.set('code', code);
        cbUrl.searchParams.set('state', pending.state);
        res.writeHead(302, { Location: cbUrl.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      if (req.method === 'POST' && url.pathname === '/token') {
        const rawBody = await readBody(req);
        const form = new URLSearchParams(rawBody);
        const grantType = form.get('grant_type');
        const code = form.get('code') || '';
        const redirectUri = form.get('redirect_uri') || '';
        const reqClientId = form.get('client_id') || '';
        const reqClientSecret = form.get('client_secret') || '';
        const codeVerifier = form.get('code_verifier') || '';

        if (grantType !== 'authorization_code') {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'unsupported_grant_type' }));
          return;
        }
        if (reqClientId !== clientId || reqClientSecret !== clientSecret) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_client' }));
          return;
        }
        const record = issuedCodes.get(code);
        if (!record || record.used) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'code invalid or already used' }));
          return;
        }
        if (record.redirectUri !== redirectUri) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'redirect_uri mismatch' }));
          return;
        }
        // Strict PKCE S256 validation
        const computedChallenge = base64UrlSha256(codeVerifier);
        if (!codeVerifier || computedChallenge !== record.codeChallenge) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch' }));
          return;
        }

        record.used = true;
        stats.pkceValidations += 1;
        stats.tokenExchanges += 1;

        const accessToken = 'e2e_tok_' + crypto.randomBytes(24).toString('hex');
        accessTokens.set(accessToken, record.account);

        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(
          JSON.stringify({
            access_token: accessToken,
            token_type: 'Bearer',
            expires_in: 3600,
            scope: 'openid email profile',
          })
        );
        return;
      }

      if (req.method === 'GET' && url.pathname === '/userinfo') {
        const authz = req.headers.authorization || '';
        const match = /^Bearer\s+(.+)$/i.exec(authz);
        if (!match) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_token' }));
          return;
        }
        const account = accessTokens.get(match[1]);
        if (!account) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_token' }));
          return;
        }
        stats.userinfoRequests += 1;

        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(
          JSON.stringify({
            sub: account.sub,
            email: account.email,
            email_verified: account.email_verified,
            name: account.name,
            picture: null,
          })
        );
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
    } catch (err) {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end(String(err));
    }
  });

  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    port: address.port,
    clientId,
    clientSecret,
    authUrl: `${baseUrl}/o/oauth2/v2/auth`,
    tokenUrl: `${baseUrl}/token`,
    userinfoUrl: `${baseUrl}/userinfo`,
    getStats: () => ({ ...stats }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
