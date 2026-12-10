/**
 * Recipient Share Portal (/s/{share_token}).
 * Handles every lifecycle, authentication, access-policy, passphrase,
 * and download state cleanly with zero inline scripts and strict CSP compliance.
 */

import * as api from './api.js';
import {
  el,
  clear,
  icon,
  brandEmblem,
  googleMarkIcon,
  formatBytes,
  formatDateTime,
  formatCountdown,
  truncateHash,
  normalizeLifecycle,
  describeAccessPolicy,
  copyToClipboard,
  showToast,
  registerCountdown,
  clearAllCountdowns,
} from './utils.js';

export async function renderSharePortal(root, token) {
  clearAllCountdowns();

  // Passphrase lives strictly in memory for the current page session — never in URL or storage.
  let inMemoryPassphrase = null;
  let meData = { authenticated: false, user: null };
  let healthData = null;
  let shareInfo = null;
  let loadError = null;
  let inlineError = null;
  let downloadingId = null; // asset_id or '__zip__'

  const returnToPath = window.location.pathname;
  const googleSignInHref = `/auth/google?return_to=${encodeURIComponent(returnToPath)}`;

  async function loadAll() {
    loadError = null;
    inlineError = null;
    renderLoading();

    const [meRes, healthRes] = await Promise.allSettled([
      api.getMe(),
      api.getHealth(),
    ]);
    if (meRes.status === 'fulfilled' && meRes.value) {
      meData = meRes.value;
    }
    if (healthRes.status === 'fulfilled' && healthRes.value) {
      healthData = healthRes.value;
    }

    await refreshShareInfo();
  }

  async function refreshShareInfo() {
    try {
      shareInfo = await api.inspectShare(token, inMemoryPassphrase);
      loadError = null;
    } catch (err) {
      shareInfo = null;
      loadError = err;
    }
    render();
  }

  function renderHeader() {
    const pqLabel = healthData?.pq_kem ? `${healthData.pq_kem} Encrypted` : 'ML-KEM-1024 + AES-256-GCM';

    const rightItems = [
      el(
        'span',
        { className: 'badge badge-pq', title: 'End-to-end post-quantum encrypted at rest' },
        icon('shieldCheck', { size: 14 }),
        el('span', null, pqLabel),
      ),
    ];

    if (meData.authenticated && meData.user) {
      rightItems.push(
        el(
          'a',
          { href: '/', className: 'btn btn-ghost btn-sm' },
          icon('folder', { size: 16 }),
          el('span', null, 'My Vault'),
        ),
      );
      rightItems.push(
        el(
          'span',
          { className: 'portal-user-pill', title: meData.user.email },
          icon('user', { size: 15 }),
          el('span', { className: 'truncate' }, meData.user.email),
        ),
      );
    }

    return el(
      'header',
      { className: 'topbar portal-topbar' },
      el(
        'div',
        { className: 'topbar-inner portal-topbar-inner' },
        el(
          'a',
          { href: '/', className: 'brand-link', 'aria-label': 'Difundi Home' },
          brandEmblem(28),
          el(
            'span',
            { className: 'brand-text' },
            el('span', { className: 'brand-name' }, 'Difundi'),
            el('span', { className: 'brand-tag' }, 'Secure Share Portal'),
          ),
        ),
        el('div', { className: 'topbar-actions' }, rightItems),
      ),
    );
  }

  function renderFooter() {
    return el(
      'footer',
      { className: 'portal-footer' },
      el(
        'div',
        { className: 'portal-footer-inner' },
        el(
          'span',
          { className: 'footer-item' },
          icon('lock', { size: 14 }),
          'Hybrid PQ Envelope: ML-KEM-1024 + X25519 + AES-256-GCM',
        ),
        el(
          'span',
          { className: 'footer-item' },
          icon('shieldCheck', { size: 14 }),
          'SHA-256 Verified · ML-DSA-65 Tamper-Evident Audit',
        ),
      ),
    );
  }

  function renderLoading() {
    clear(root);
    root.appendChild(renderHeader());
    root.appendChild(
      el(
        'main',
        { id: 'main-content', tabindex: '-1', className: 'portal-main', 'aria-busy': 'true' },
        el(
          'section',
          { className: 'card portal-card portal-status-card' },
          el('div', { className: 'spinner', 'aria-hidden': 'true' }),
          el('h1', { className: 'portal-heading' }, 'Verifying share link…'),
          el('p', { className: 'text-muted' }, 'Checking access policy, expiration rules, and cryptographic integrity.'),
        ),
      ),
    );
    root.appendChild(renderFooter());
  }

  function renderTerminalCard({ iconName, tone, badgeText, heading, description, detailLines = [], actions = [] }) {
    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: `status-hero-icon tone-${tone}` }, icon(iconName, { size: 28 })),
      badgeText ? el('span', { className: `badge badge-${tone}` }, badgeText) : null,
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, heading),
      el('p', { className: 'portal-description' }, description),
      detailLines.length > 0
        ? el(
            'div',
            { className: 'portal-detail-box' },
            detailLines.map((line) => el('div', { className: 'portal-detail-line' }, line)),
          )
        : null,
      actions.length > 0 ? el('div', { className: 'portal-status-actions' }, actions) : null,
    );
  }

  function renderErrorState(err) {
    const code = err?.code || '';
    const status = err?.status || 0;

    if (status === 404 || code === 'NOT_FOUND') {
      return renderTerminalCard({
        iconName: 'alert',
        tone: 'neutral',
        badgeText: '404 · Not Found',
        heading: 'Share link not found',
        description: 'This link is invalid or the shared asset was permanently removed. Double-check the URL with the sender.',
        actions: [
          el('a', { href: '/', className: 'btn btn-secondary' }, 'Go to Difundi Home'),
        ],
      });
    }

    if (code === 'SHARE_REVOKED') {
      return renderTerminalCard({
        iconName: 'ban',
        tone: 'danger',
        badgeText: 'Revoked',
        heading: 'This share has been revoked',
        description: err.message || 'The owner revoked access to this link. Downloads are permanently disabled.',
      });
    }

    if (code === 'SHARE_EXHAUSTED') {
      return renderTerminalCard({
        iconName: 'flame',
        tone: 'neutral',
        badgeText: 'Download Limit Reached',
        heading: 'This share has been exhausted',
        description: err.message || 'The maximum number of downloads allowed for this share has been reached.',
      });
    }

    if (status === 410 || code === 'SHARE_EXPIRED') {
      return renderTerminalCard({
        iconName: 'clock',
        tone: 'danger',
        badgeText: 'Expired',
        heading: 'This share has expired',
        description: err.message || 'The time or inactivity window for this share has elapsed.',
      });
    }

    if (status === 425 || code === 'SHARE_NOT_YET_AVAILABLE') {
      const avail = err?.details?.available_from || null;
      return renderScheduledCard({ title: null, available_from: avail });
    }

    if (status === 401 || code === 'AUTHENTICATION_REQUIRED') {
      return renderAuthRequiredCard({ title: null, access_policy_type: 'authenticated_any' });
    }

    if (status === 403 || code === 'ACCESS_DENIED') {
      return renderAccessDeniedCard({ title: null });
    }

    return renderTerminalCard({
      iconName: 'alertTriangle',
      tone: 'danger',
      badgeText: code || 'Unavailable',
      heading: 'Unable to load share',
      description: err?.message || 'An unexpected error occurred while inspecting this share.',
      actions: [
        el(
          'button',
          { type: 'button', className: 'btn btn-primary', onClick: () => refreshShareInfo() },
          icon('refresh', { size: 16 }),
          'Try Again',
        ),
      ],
    });
  }

  function renderScheduledCard(info) {
    const availIso = info.available_from || info.lifecycle_state?.scheduled?.available_from || null;
    const countdownValue = el('span', { className: 'mono tabular countdown-big' }, 'Calculating…');

    if (availIso) {
      const updateTick = (nowMs) => {
        const res = formatCountdown(availIso, nowMs);
        if (!res) return;
        if (res.expired) {
          countdownValue.textContent = 'Available now — unlocking…';
          refreshShareInfo();
        } else {
          countdownValue.textContent = res.text;
        }
      };
      updateTick(Date.now());
      registerCountdown(updateTick);
    } else {
      countdownValue.textContent = 'Pending scheduled start';
    }

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-warning' }, icon('clock', { size: 28 })),
      el('span', { className: 'badge badge-warning' }, icon('clock', { size: 14 }), 'Scheduled Share'),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || 'This share is not yet available'),
      el('p', { className: 'portal-description' }, 'The sender scheduled this share to unlock at a specific time. This page will unlock automatically once the window opens.'),
      el(
        'div',
        { className: 'portal-countdown-panel' },
        el('div', { className: 'portal-countdown-label' }, 'Opens in'),
        countdownValue,
        availIso ? el('div', { className: 'portal-countdown-sub mono' }, `Available from ${formatDateTime(availIso)}`) : null,
      ),
      el(
        'div',
        { className: 'portal-status-actions' },
        el(
          'button',
          { type: 'button', className: 'btn btn-secondary', onClick: () => refreshShareInfo() },
          icon('refresh', { size: 16 }),
          'Check Now',
        ),
      ),
    );
  }

  function renderAuthRequiredCard(info) {
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);
    const reasonText =
      policy.type === 'specific_emails'
        ? 'The sender restricted this share to specific authorized email addresses. Sign in with Google so Difundi can verify your identity.'
        : policy.type === 'allowed_domains'
          ? 'The sender restricted this share to approved organization email domains. Sign in with Google to verify your domain.'
          : 'The sender requires recipients to sign in with Google before viewing or downloading this share.';

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-primary' }, icon('lock', { size: 28 })),
      el('span', { className: 'badge badge-pq' }, icon(policy.icon, { size: 14 }), policy.label),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || 'Sign in to access this share'),
      el('p', { className: 'portal-description' }, reasonText),
      el(
        'div',
        { className: 'portal-status-actions' },
        el(
          'a',
          { href: googleSignInHref, className: 'btn btn-google btn-lg' },
          googleMarkIcon(20),
          el('span', null, 'Sign in with Google to verify access'),
        ),
      ),
      el(
        'p',
        { className: 'caption-note' },
        'You will be returned directly to this share link after Google verifies your email.',
      ),
    );
  }

  function renderAccessDeniedCard(info) {
    const signedInEmail = meData?.user?.email || 'your current account';
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-danger' }, icon('shieldAlert', { size: 28 })),
      el('span', { className: 'badge badge-danger' }, icon('ban', { size: 14 }), 'Access Restricted'),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, 'Your account is not authorized'),
      el(
        'p',
        { className: 'portal-description' },
        `Signed in as ${signedInEmail}. This share's access policy (${policy.label}) does not grant access to this email address.`,
      ),
      el(
        'div',
        { className: 'portal-status-actions' },
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary',
            onClick: async () => {
              try {
                await api.logout();
              } catch {
                // proceed to re-auth regardless
              }
              window.location.href = googleSignInHref;
            },
          },
          icon('logout', { size: 16 }),
          'Switch Google Account',
        ),
        el('a', { href: '/', className: 'btn btn-secondary' }, 'Go to My Vault'),
      ),
    );
  }

  function renderPassphraseCard(info) {
    let showPass = false;
    let submitting = false;

    const errorEl = el('div', { className: 'inline-alert inline-alert-danger', role: 'alert', hidden: !inlineError }, inlineError || '');
    const passInput = el('input', {
      id: 'portal-passphrase-input',
      type: 'password',
      className: 'input mono',
      placeholder: 'Enter share passphrase',
      autocomplete: 'off',
      required: true,
    });

    const toggleBtn = el(
      'button',
      {
        type: 'button',
        className: 'icon-btn input-adornment-btn',
        'aria-label': 'Show passphrase',
        onClick: () => {
          showPass = !showPass;
          passInput.type = showPass ? 'text' : 'password';
          toggleBtn.setAttribute('aria-label', showPass ? 'Hide passphrase' : 'Show passphrase');
          clear(toggleBtn);
          toggleBtn.appendChild(icon(showPass ? 'eyeOff' : 'eye', { size: 18 }));
        },
      },
      icon('eye', { size: 18 }),
    );

    const submitBtn = el(
      'button',
      { type: 'submit', className: 'btn btn-primary btn-lg btn-block' },
      icon('unlock', { size: 18 }),
      el('span', null, 'Unlock Share'),
    );

    const form = el(
      'form',
      {
        className: 'portal-passphrase-form',
        onSubmit: async (e) => {
          e.preventDefault();
          if (submitting) return;
          const candidate = passInput.value;
          if (!candidate) {
            errorEl.textContent = 'Please enter the share passphrase.';
            errorEl.hidden = false;
            passInput.focus();
            return;
          }

          submitting = true;
          submitBtn.disabled = true;
          errorEl.hidden = true;

          try {
            const unlocked = await api.verifySharePassphrase(token, candidate);
            inMemoryPassphrase = candidate;
            inlineError = null;
            shareInfo = unlocked;
            showToast('Share unlocked', 'success');
            render();
          } catch (err) {
            submitting = false;
            submitBtn.disabled = false;
            let msg = err.message || 'Incorrect passphrase.';
            if (err.code === 'RATE_LIMITED' && err.retryAfter) {
              msg = `Too many failed passphrase attempts. Please wait ${err.retryAfter}s before trying again.`;
            }
            errorEl.textContent = msg;
            errorEl.hidden = false;
            passInput.focus();
            passInput.select();
          }
        },
      },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'portal-passphrase-input', className: 'field-label' }, 'Share Passphrase'),
        el('div', { className: 'input-group' }, passInput, toggleBtn),
        el('p', { className: 'field-hint' }, 'Verified in constant time against Argon2id hash. Never transmitted in URLs.'),
      ),
      errorEl,
      submitBtn,
    );

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-pq' }, icon('key', { size: 28 })),
      el('span', { className: 'badge badge-pq' }, icon('lock', { size: 14 }), 'Passphrase Protected'),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || 'Passphrase required'),
      el('p', { className: 'portal-description' }, 'Enter the passphrase provided by the sender to view file details and download.'),
      form,
    );
  }

  function renderUnlockedPortal(info) {
    const assets = Array.isArray(info.assets) ? info.assets : [];
    const totalSize = assets.reduce((acc, a) => acc + Number(a.size_bytes || 0), 0);
    const isGroup = assets.length > 1 || info.target_type === 'asset_group' || info.is_group === true;
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);

    const metaPills = [
      el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 14 }), 'Active'),
      el('span', { className: 'badge badge-neutral' }, icon(policy.icon, { size: 14 }), policy.label),
    ];

    if (info.requires_passphrase) {
      metaPills.push(el('span', { className: 'badge badge-pq' }, icon('unlock', { size: 14 }), 'Passphrase Verified'));
    }

    if (info.remaining_downloads !== null && info.remaining_downloads !== undefined) {
      const rem = Number(info.remaining_downloads);
      const isBurn = rem === 1;
      metaPills.push(
        el(
          'span',
          { className: `badge ${isBurn ? 'badge-warning' : 'badge-neutral'} mono tabular` },
          icon(isBurn ? 'flame' : 'download', { size: 14 }),
          isBurn ? 'Final download (Burn After Read)' : `${rem} downloads remaining`,
        ),
      );
    }

    let expiryCountdownNode = null;
    if (info.expires_at) {
      const cdSpan = el('span', { className: 'mono tabular' }, '…');
      const updateTick = (nowMs) => {
        const res = formatCountdown(info.expires_at, nowMs);
        if (!res) return;
        if (res.expired) {
          cdSpan.textContent = 'Expired';
          refreshShareInfo();
        } else {
          cdSpan.textContent = `Expires in ${res.text}`;
        }
      };
      updateTick(Date.now());
      registerCountdown(updateTick);
      expiryCountdownNode = el(
        'span',
        { className: 'badge badge-warning', title: `Expires at ${formatDateTime(info.expires_at)}` },
        icon('clock', { size: 14 }),
        cdSpan,
      );
      metaPills.push(expiryCountdownNode);
    }

    const alertBanner = inlineError
      ? el(
          'div',
          { className: 'inline-alert inline-alert-danger', role: 'alert' },
          icon('alert', { size: 18 }),
          el('span', null, inlineError),
        )
      : null;

    async function handleAssetDownload(asset) {
      if (downloadingId) return;
      downloadingId = asset.id;
      inlineError = null;
      render();
      try {
        const res = await api.downloadSharedAsset(token, asset.id, {
          passphrase: inMemoryPassphrase,
          filename: asset.filename,
        });
        showToast(`Downloaded ${res.filename} (SHA-256 verified)`, 'success');
      } catch (err) {
        inlineError = err.message || 'Download failed.';
        showToast(inlineError, 'danger');
      } finally {
        downloadingId = null;
        await refreshShareInfo();
      }
    }

    async function handleZipDownload() {
      if (downloadingId) return;
      downloadingId = '__zip__';
      inlineError = null;
      render();
      try {
        const safeName = (info.title || 'difundi-bundle').replace(/[^a-zA-Z0-9._-]+/g, '_') + '.zip';
        const res = await api.downloadSharedZip(token, {
          passphrase: inMemoryPassphrase,
          filename: safeName,
        });
        showToast(`Downloaded ${res.filename}`, 'success');
      } catch (err) {
        inlineError = err.message || 'ZIP download failed.';
        showToast(inlineError, 'danger');
      } finally {
        downloadingId = null;
        await refreshShareInfo();
      }
    }

    const zipButton = isGroup && assets.length > 0
      ? el(
          'button',
          {
            type: 'button',
            className: 'btn btn-primary btn-lg',
            disabled: Boolean(downloadingId),
            onClick: handleZipDownload,
          },
          icon('archive', { size: 18 }),
          el('span', null, downloadingId === '__zip__' ? 'Decrypting & Packaging ZIP…' : `Download All as ZIP (${assets.length} files · ${formatBytes(totalSize)})`),
        )
      : null;

    const fileRows = assets.map((asset) => {
      const isBusy = downloadingId === asset.id;
      const hashPrefix = truncateHash(asset.sha256, 12, 8);

      return el(
        'li',
        { className: 'portal-file-row' },
        el(
          'div',
          { className: 'portal-file-main' },
          el('div', { className: 'portal-file-icon' }, icon('file', { size: 20 })),
          el(
            'div',
            { className: 'portal-file-info' },
            el('div', { className: 'portal-file-name' }, asset.filename || 'Unnamed asset'),
            el(
              'div',
              { className: 'portal-file-meta' },
              el('span', { className: 'mono tabular' }, formatBytes(asset.size_bytes)),
              el('span', { className: 'meta-sep', 'aria-hidden': 'true' }, '·'),
              el('span', { className: 'mime-tag' }, asset.content_type || 'application/octet-stream'),
              asset.sha256
                ? [
                    el('span', { className: 'meta-sep', 'aria-hidden': 'true' }, '·'),
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'hash-copy-chip mono',
                        title: `SHA-256: ${asset.sha256} (click to copy)`,
                        onClick: () => copyToClipboard(asset.sha256, 'SHA-256 checksum copied'),
                      },
                      el('span', null, `SHA-256 ${hashPrefix}`),
                      icon('copy', { size: 13 }),
                    ),
                  ]
                : null,
            ),
          ),
        ),
        el(
          'div',
          { className: 'portal-file-actions' },
          el(
            'button',
            {
              type: 'button',
              className: isGroup ? 'btn btn-secondary' : 'btn btn-primary',
              disabled: Boolean(downloadingId),
              onClick: () => handleAssetDownload(asset),
            },
            icon('download', { size: 16 }),
            el('span', null, isBusy ? 'Decrypting…' : 'Download'),
          ),
        ),
      );
    });

    return el(
      'section',
      { className: 'card portal-card portal-unlocked-card', 'aria-labelledby': 'portal-share-title' },
      el(
        'div',
        { className: 'portal-unlocked-header' },
        el(
          'div',
          { className: 'portal-title-block' },
          el('div', { className: 'portal-eyebrow' }, isGroup ? 'Encrypted Asset Bundle' : 'Encrypted Asset Share'),
          el(
            'h1',
            { id: 'portal-share-title', className: 'portal-heading' },
            info.title || (assets[0]?.filename) || 'Shared Files',
          ),
          el('div', { className: 'badge-row' }, metaPills),
        ),
        zipButton ? el('div', { className: 'portal-primary-cta' }, zipButton) : null,
      ),
      alertBanner,
      el(
        'div',
        { className: 'portal-security-strip' },
        icon('shieldCheck', { size: 16 }),
        el(
          'span',
          null,
          'Files are decrypted on-demand from ML-KEM-1024 + AES-256-GCM envelopes and verified against their SHA-256 digest before streaming.',
        ),
      ),
      assets.length > 0
        ? el('ul', { className: 'portal-file-list', 'aria-label': 'Shared files' }, fileRows)
        : el(
            'div',
            { className: 'empty-state compact' },
            el('p', null, 'No files are currently attached to this share.'),
          ),
    );
  }

  function render() {
    clearAllCountdowns();
    clear(root);

    root.appendChild(renderHeader());

    let contentNode;
    if (loadError) {
      contentNode = renderErrorState(loadError);
    } else if (!shareInfo) {
      contentNode = renderTerminalCard({
        iconName: 'alert',
        tone: 'neutral',
        heading: 'Share unavailable',
        description: 'Could not retrieve share details.',
      });
    } else {
      const lc = normalizeLifecycle(shareInfo.lifecycle_state);

      if (lc.key === 'revoked') {
        contentNode = renderTerminalCard({
          iconName: 'ban',
          tone: 'danger',
          badgeText: 'Revoked',
          heading: shareInfo.title || 'This share has been revoked',
          description: 'The owner revoked this share link. Access has been permanently disabled.',
        });
      } else if (lc.key === 'exhausted') {
        contentNode = renderTerminalCard({
          iconName: 'flame',
          tone: 'neutral',
          badgeText: 'Download Limit Reached',
          heading: shareInfo.title || 'Download limit reached',
          description: 'This share has reached its maximum number of permitted downloads and is no longer available.',
        });
      } else if (lc.key === 'expired_by_time' || lc.key === 'expired_by_inactivity') {
        contentNode = renderTerminalCard({
          iconName: 'clock',
          tone: 'danger',
          badgeText: lc.label,
          heading: shareInfo.title || 'This share has expired',
          description:
            lc.key === 'expired_by_inactivity'
              ? 'This share expired due to inactivity and is no longer available.'
              : 'The expiration time for this share has passed and it is no longer available.',
          detailLines: shareInfo.expires_at ? [`Expired at ${formatDateTime(shareInfo.expires_at)}`] : [],
        });
      } else if (lc.key === 'scheduled') {
        contentNode = renderScheduledCard(shareInfo);
      } else if (shareInfo.requires_authentication && !meData.authenticated) {
        contentNode = renderAuthRequiredCard(shareInfo);
      } else if (meData.authenticated && shareInfo.access_granted === false) {
        contentNode = renderAccessDeniedCard(shareInfo);
      } else if (shareInfo.requires_passphrase && !shareInfo.passphrase_verified) {
        contentNode = renderPassphraseCard(shareInfo);
      } else if (shareInfo.access_granted === false) {
        contentNode = renderAuthRequiredCard(shareInfo);
      } else {
        contentNode = renderUnlockedPortal(shareInfo);
      }
    }

    root.appendChild(
      el('main', { id: 'main-content', tabindex: '-1', className: 'portal-main' }, contentNode),
    );
    root.appendChild(renderFooter());
  }

  await loadAll();
}
