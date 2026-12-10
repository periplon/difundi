/**
 * Recipient Share Portal (/s/{share_token}).
 * Handles every lifecycle, authentication, access-policy, passphrase,
 * and download state cleanly with zero inline scripts, strict CSP compliance,
 * full 6-locale i18n (including Arabic RTL), WCAG 2.2 AA/AAA controls,
 * and persistent Multi-Country Legal & DSA Abuse Reporting footer.
 */

import * as api from './api.js';
import { t, onLocaleChange, renderLanguageSwitcher } from './i18n/index.js';
import { renderA11yTrigger } from './a11y.js';
import { onComplianceChange, renderComplianceFooter } from './compliance.js';
import {
  el,
  clear,
  icon,
  brandEmblem,
  googleMarkIcon,
  formatBytes,
  formatDateTime,
  formatCountdown,
  formatNumber,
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
  let loadingInitial = true;

  const returnToPath = window.location.pathname;
  const googleSignInHref = `/auth/google?return_to=${encodeURIComponent(returnToPath)}`;

  async function loadAll() {
    loadError = null;
    inlineError = null;
    loadingInitial = true;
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

    loadingInitial = false;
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
    const pqLabel = healthData?.pq_kem
      ? t('portal.pqBadge', { kem: healthData.pq_kem })
      : t('portal.pqBadgeFallback');

    const rightItems = [
      el(
        'span',
        { className: 'badge badge-pq topbar-pq-pill bidi-ltr', title: t('portal.pqBadgeTitle') },
        icon('shieldCheck', { size: 14 }),
        el('span', null, pqLabel),
      ),
      renderLanguageSwitcher({ id: 'portal-lang-select' }),
      renderA11yTrigger({ id: 'portal-a11y-btn', compact: true }),
    ];

    if (meData.authenticated && meData.user) {
      rightItems.push(
        el(
          'a',
          { href: '/', className: 'btn btn-ghost btn-sm' },
          icon('folder', { size: 16 }),
          el('span', null, t('common.myVault')),
        ),
      );
      rightItems.push(
        el(
          'span',
          { className: 'portal-user-pill', title: meData.user.email },
          icon('user', { size: 15 }),
          el('span', { className: 'truncate bidi-ltr' }, meData.user.email),
        ),
      );
    }

    return el(
      'header',
      { className: 'topbar portal-topbar', role: 'banner' },
      el(
        'div',
        { className: 'topbar-inner portal-topbar-inner' },
        el(
          'a',
          { href: '/', className: 'brand-link', 'aria-label': t('common.homeAria') },
          brandEmblem(28),
          el(
            'span',
            { className: 'brand-text' },
            el('span', { className: 'brand-name' }, t('common.brandName')),
            el('span', { className: 'brand-tag' }, t('portal.brandTag')),
          ),
        ),
        el('div', { className: 'topbar-actions' }, rightItems),
      ),
    );
  }

  function renderFooter() {
    return renderComplianceFooter({
      health: healthData,
      variant: 'portal',
      abusePrefillUrl: window.location.href,
    });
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
          el('h1', { className: 'portal-heading' }, t('portal.verifyingTitle')),
          el('p', { className: 'text-muted' }, t('portal.verifyingSub')),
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
        badgeText: t('portal.notFoundBadge'),
        heading: t('portal.notFoundTitle'),
        description: t('portal.notFoundDesc'),
        actions: [
          el('a', { href: '/', className: 'btn btn-secondary' }, t('common.goHome')),
        ],
      });
    }

    if (code === 'SHARE_REVOKED') {
      return renderTerminalCard({
        iconName: 'ban',
        tone: 'danger',
        badgeText: t('lifecycle.revoked'),
        heading: t('portal.revokedTitle'),
        description: err.message || t('portal.revokedDesc'),
      });
    }

    if (code === 'SHARE_EXHAUSTED') {
      return renderTerminalCard({
        iconName: 'flame',
        tone: 'neutral',
        badgeText: t('portal.exhaustedBadge'),
        heading: t('portal.exhaustedTitle'),
        description: err.message || t('portal.exhaustedDesc'),
      });
    }

    if (status === 410 || code === 'SHARE_EXPIRED') {
      return renderTerminalCard({
        iconName: 'clock',
        tone: 'danger',
        badgeText: t('lifecycle.expired'),
        heading: t('portal.expiredTitle'),
        description: err.message || t('portal.expiredDesc'),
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
      badgeText: code || t('portal.unavailableBadge'),
      heading: t('portal.unavailableTitle'),
      description: err?.message || t('portal.unavailableDesc'),
      actions: [
        el(
          'button',
          { type: 'button', className: 'btn btn-primary', onClick: () => refreshShareInfo() },
          icon('refresh', { size: 16 }),
          t('common.tryAgain'),
        ),
      ],
    });
  }

  function renderScheduledCard(info) {
    const availIso = info.available_from || info.lifecycle_state?.scheduled?.available_from || null;
    const countdownValue = el('span', { className: 'mono tabular countdown-big bidi-ltr' }, t('portal.scheduledCalculating'));

    if (availIso) {
      const updateTick = (nowMs) => {
        const res = formatCountdown(availIso, nowMs);
        if (!res) return;
        if (res.expired) {
          countdownValue.textContent = t('portal.scheduledAvailableNow');
          refreshShareInfo();
        } else {
          countdownValue.textContent = res.text;
        }
      };
      updateTick(Date.now());
      registerCountdown(updateTick);
    } else {
      countdownValue.textContent = t('portal.scheduledPending');
    }

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-warning' }, icon('clock', { size: 28 })),
      el('span', { className: 'badge badge-warning' }, icon('clock', { size: 14 }), t('portal.scheduledBadge')),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || t('portal.scheduledTitle')),
      el('p', { className: 'portal-description' }, t('portal.scheduledDesc')),
      el(
        'div',
        { className: 'portal-countdown-panel' },
        el('div', { className: 'portal-countdown-label' }, t('portal.scheduledOpensIn')),
        countdownValue,
        availIso ? el('div', { className: 'portal-countdown-sub mono' }, t('portal.scheduledAvailableFrom', { time: formatDateTime(availIso) })) : null,
      ),
      el(
        'div',
        { className: 'portal-status-actions' },
        el(
          'button',
          { type: 'button', className: 'btn btn-secondary', onClick: () => refreshShareInfo() },
          icon('refresh', { size: 16 }),
          t('common.checkNow'),
        ),
      ),
    );
  }

  function renderAuthRequiredCard(info) {
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);
    const reasonText =
      policy.type === 'specific_emails'
        ? t('portal.authReasonEmails')
        : policy.type === 'allowed_domains'
          ? t('portal.authReasonDomains')
          : t('portal.authReasonAny');

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-primary' }, icon('lock', { size: 28 })),
      el('span', { className: 'badge badge-pq' }, icon(policy.icon, { size: 14 }), policy.label),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || t('portal.authTitle')),
      el('p', { className: 'portal-description' }, reasonText),
      el(
        'div',
        { className: 'portal-status-actions' },
        el(
          'a',
          { href: googleSignInHref, className: 'btn btn-google btn-lg' },
          googleMarkIcon(20),
          el('span', null, t('portal.authGoogleBtn')),
        ),
      ),
      el('p', { className: 'caption-note' }, t('portal.authReturnNote')),
    );
  }

  function renderAccessDeniedCard(info) {
    const signedInEmail = meData?.user?.email || t('portal.deniedCurrentAccount');
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-danger' }, icon('shieldAlert', { size: 28 })),
      el('span', { className: 'badge badge-danger' }, icon('ban', { size: 14 }), t('portal.deniedBadge')),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, t('portal.deniedTitle')),
      el(
        'p',
        { className: 'portal-description' },
        t('portal.deniedDesc', { email: signedInEmail, policy: policy.label }),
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
          t('portal.switchGoogleAccount'),
        ),
        el('a', { href: '/', className: 'btn btn-secondary' }, t('common.goToMyVault')),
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
      placeholder: t('portal.passphrasePlaceholder'),
      autocomplete: 'off',
      required: true,
    });

    const toggleBtn = el(
      'button',
      {
        type: 'button',
        className: 'icon-btn input-adornment-btn',
        'aria-label': t('shareModal.showPassphrase'),
        onClick: () => {
          showPass = !showPass;
          passInput.type = showPass ? 'text' : 'password';
          toggleBtn.setAttribute('aria-label', showPass ? t('shareModal.hidePassphrase') : t('shareModal.showPassphrase'));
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
      el('span', null, t('portal.passphraseUnlockBtn')),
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
            errorEl.textContent = t('portal.passphraseEnterPrompt');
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
            showToast(t('portal.passphraseUnlockedToast'), 'success');
            render();
          } catch (err) {
            submitting = false;
            submitBtn.disabled = false;
            let msg = err.message || t('portal.passphraseIncorrect');
            if (err.code === 'RATE_LIMITED' && err.retryAfter) {
              msg = t('portal.passphraseRateLimited', { seconds: err.retryAfter });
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
        el('label', { for: 'portal-passphrase-input', className: 'field-label' }, t('portal.passphraseLabel')),
        el('div', { className: 'input-group' }, passInput, toggleBtn),
        el('p', { className: 'field-hint' }, t('portal.passphraseHint')),
      ),
      errorEl,
      submitBtn,
    );

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      el('div', { className: 'status-hero-icon tone-pq' }, icon('key', { size: 28 })),
      el('span', { className: 'badge badge-pq' }, icon('lock', { size: 14 }), t('qr.passphraseProtected')),
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || t('portal.passphraseTitle')),
      el('p', { className: 'portal-description' }, t('portal.passphraseDesc')),
      form,
    );
  }

  function renderUnlockedPortal(info) {
    const assets = Array.isArray(info.assets) ? info.assets : [];
    const totalSize = assets.reduce((acc, a) => acc + Number(a.size_bytes || 0), 0);
    const isGroup = assets.length > 1 || info.target_type === 'asset_group' || info.is_group === true;
    const policy = describeAccessPolicy(info.access_policy || info.access_policy_type, info.access_policy_type);

    const metaPills = [
      el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 14 }), t('lifecycle.active')),
      el('span', { className: 'badge badge-neutral' }, icon(policy.icon, { size: 14 }), policy.label),
    ];

    if (info.requires_passphrase) {
      metaPills.push(el('span', { className: 'badge badge-pq' }, icon('unlock', { size: 14 }), t('portal.passphraseVerified')));
    }

    if (info.remaining_downloads !== null && info.remaining_downloads !== undefined) {
      const rem = Number(info.remaining_downloads);
      const isBurn = rem === 1;
      metaPills.push(
        el(
          'span',
          { className: `badge ${isBurn ? 'badge-warning' : 'badge-neutral'} mono tabular` },
          icon(isBurn ? 'flame' : 'download', { size: 14 }),
          isBurn ? t('portal.finalDownload') : t('portal.downloadsRemaining', { count: formatNumber(rem) }),
        ),
      );
    }

    if (info.expires_at) {
      const cdSpan = el('span', { className: 'mono tabular' }, '…');
      const updateTick = (nowMs) => {
        const res = formatCountdown(info.expires_at, nowMs);
        if (!res) return;
        if (res.expired) {
          cdSpan.textContent = t('lifecycle.expired');
          refreshShareInfo();
        } else {
          cdSpan.textContent = t('shares.expiresIn', { time: res.text });
        }
      };
      updateTick(Date.now());
      registerCountdown(updateTick);
      metaPills.push(
        el(
          'span',
          { className: 'badge badge-warning', title: t('portal.expiresAtTitle', { time: formatDateTime(info.expires_at) }) },
          icon('clock', { size: 14 }),
          cdSpan,
        ),
      );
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
        showToast(t('portal.downloadedVerifiedToast', { filename: res.filename }), 'success');
      } catch (err) {
        inlineError = err.message || t('assets.downloadFailed');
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
        const safeName = (info.title || 'distribuk-bundle').replace(/[^a-zA-Z0-9._-]+/g, '_') + '.zip';
        const res = await api.downloadSharedZip(token, {
          passphrase: inMemoryPassphrase,
          filename: safeName,
        });
        showToast(t('portal.downloadedZipToast', { filename: res.filename }), 'success');
      } catch (err) {
        inlineError = err.message || t('portal.zipDownloadFailed');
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
          el(
            'span',
            null,
            downloadingId === '__zip__'
              ? t('portal.packagingZip')
              : t('portal.downloadAllZip', { count: formatNumber(assets.length), size: formatBytes(totalSize) }),
          ),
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
            el('div', { className: 'portal-file-name bidi-ltr' }, asset.filename || t('portal.unnamedAsset')),
            el(
              'div',
              { className: 'portal-file-meta' },
              el('span', { className: 'mono tabular bidi-ltr' }, formatBytes(asset.size_bytes)),
              el('span', { className: 'meta-sep', 'aria-hidden': 'true' }, '·'),
              el('span', { className: 'mime-tag bidi-ltr' }, asset.content_type || 'application/octet-stream'),
              asset.sha256
                ? [
                    el('span', { className: 'meta-sep', 'aria-hidden': 'true' }, '·'),
                    el(
                      'button',
                      {
                        type: 'button',
                        className: 'hash-copy-chip mono bidi-ltr',
                        title: t('portal.shaChipTitle', { hash: asset.sha256 }),
                        onClick: () => copyToClipboard(asset.sha256, t('assets.shaCopied')),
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
            el('span', null, isBusy ? t('portal.decryptingBtn') : t('portal.downloadBtn')),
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
          el('div', { className: 'portal-eyebrow' }, isGroup ? t('portal.eyebrowBundle') : t('portal.eyebrowAsset')),
          el(
            'h1',
            { id: 'portal-share-title', className: 'portal-heading' },
            info.title || (assets[0]?.filename) || t('portal.sharedFilesFallback'),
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
        el('span', null, t('portal.securityStrip')),
      ),
      assets.length > 0
        ? el('ul', { className: 'portal-file-list', 'aria-label': t('portal.sharedFilesAria') }, fileRows)
        : el(
            'div',
            { className: 'empty-state compact' },
            el('p', null, t('portal.noFilesAttached')),
          ),
    );
  }

  function render() {
    if (loadingInitial) {
      renderLoading();
      return;
    }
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
        heading: t('portal.unavailableFallbackTitle'),
        description: t('portal.unavailableFallbackDesc'),
      });
    } else {
      const lc = normalizeLifecycle(shareInfo.lifecycle_state);

      if (lc.key === 'revoked') {
        contentNode = renderTerminalCard({
          iconName: 'ban',
          tone: 'danger',
          badgeText: t('lifecycle.revoked'),
          heading: shareInfo.title || t('portal.revokedTitle'),
          description: t('portal.revokedDesc'),
        });
      } else if (lc.key === 'exhausted') {
        contentNode = renderTerminalCard({
          iconName: 'flame',
          tone: 'neutral',
          badgeText: t('portal.exhaustedBadge'),
          heading: shareInfo.title || t('portal.exhaustedTitle'),
          description: t('portal.exhaustedDesc'),
        });
      } else if (lc.key === 'expired_by_time' || lc.key === 'expired_by_inactivity') {
        contentNode = renderTerminalCard({
          iconName: 'clock',
          tone: 'danger',
          badgeText: lc.label,
          heading: shareInfo.title || t('portal.expiredTitle'),
          description:
            lc.key === 'expired_by_inactivity'
              ? t('portal.expiredInactivityDesc')
              : t('portal.expiredTimeDesc'),
          detailLines: shareInfo.expires_at ? [t('portal.expiredAt', { time: formatDateTime(shareInfo.expires_at) })] : [],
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

  onLocaleChange(() => render());
  onComplianceChange(() => render());

  await loadAll();
}
