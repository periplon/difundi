/**
 * Recipient Share Portal (/s/{share_token}).
 * Handles every lifecycle, authentication, access-policy, passphrase,
 * and download state cleanly with zero inline scripts, strict CSP compliance,
 * full 6-locale i18n (including Arabic RTL), WCAG 2.2 AA/AAA controls,
 * and persistent Multi-Country Legal & DSA Abuse Reporting footer.
 */

import * as api from './api.js';
import { t, isRtl, onLocaleChange, renderLanguageSwitcher } from './i18n/index.js';
import { renderA11yTrigger } from './a11y.js';
import { onComplianceChange, renderComplianceFooter } from './compliance.js';
import { isPreviewSupported, iconNameForMime, openAssetPreview } from './preview.js';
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
  validateEmail,
  normalizeLifecycle,
  describeAccessPolicy,
  copyToClipboard,
  showToast,
  confirmDialog,
  registerCountdown,
  clearAllCountdowns,
  announce,
  captureFocusState,
  restoreFocusState,
} from './utils.js';

export async function renderSharePortal(root, token) {
  clearAllCountdowns();

  // Passphrase lives strictly in memory for the current page session — never in URL or storage.
  let inMemoryPassphrase = null;
  let passphraseDraft = '';
  let meData = { authenticated: false, user: null };
  let healthData = null;
  let shareInfo = null;
  let loadError = null;
  let inlineError = null;
  let downloadingId = null; // asset_id or '__zip__'
  let loadingInitial = true;
  // Email OTP state (persists across locale & accessibility re-renders).
  let otpStep = 'email'; // 'email' | 'code'
  let otpEmail = '';
  let otpCode = '';
  let otpCooldownUntilMs = 0;
  let otpTtlMinutes = 10;
  let otpError = null; // { key: string, params?: object, raw?: string } | null
  let otpSubmitting = false;
  let lastAutoRefreshAt = 0;

  function triggerThrottledAutoRefresh() {
    const now = Date.now();
    if (now - lastAutoRefreshAt < 5000) return;
    lastAutoRefreshAt = now;
    refreshShareInfo();
  }

  /**
   * Normalizes ASCII, Eastern Arabic-Indic (٠-٩), and Extended Arabic-Indic/Persian (۰-۹)
   * numerals to ASCII 0-9, strips all non-digits, and limits to 6 characters.
   */
  function normalizeOtpDigits(raw) {
    return String(raw || '')
      .replace(/[\u0660-\u0669]/g, (ch) => String(ch.charCodeAt(0) - 0x0660))
      .replace(/[\u06F0-\u06F9]/g, (ch) => String(ch.charCodeAt(0) - 0x06f0))
      .replace(/\D/g, '')
      .slice(0, 6);
  }

  /**
   * Wraps LTR tokens (such as email addresses) in Unicode LRI/PDI isolates inside RTL prose
   * so addresses starting with digits or punctuation never reorder next to Arabic text.
   */
  function bidiIsolateLtr(value) {
    const str = String(value || '');
    return isRtl() ? `\u2066${str}\u2069` : str;
  }

  function resolveOtpErrorText(errDesc) {
    if (!errDesc) return '';
    if (typeof errDesc === 'string') return errDesc;
    if (errDesc.key) {
      const params = errDesc.params ? { ...errDesc.params } : null;
      if (params && typeof params.seconds === 'number') {
        params.seconds = formatNumber(params.seconds);
      }
      return t(errDesc.key, params);
    }
    return errDesc.raw || '';
  }

  function descriptorFromOtpError(err, fallbackKey) {
    const retrySecs = Number(err?.retryAfter || err?.details?.retry_after_secs || 0);
    if ((err?.code === 'RATE_LIMITED' || err?.code === 'OTP_COOLDOWN_ACTIVE') && retrySecs > 0) {
      return { key: 'portal.otpRateLimited', params: { seconds: retrySecs } };
    }
    if (api.isKnownErrorCode(err?.code) && err.code !== 'VALIDATION_ERROR') {
      return { key: `error.${err.code}` };
    }
    if (err?.message) {
      return { raw: err.message };
    }
    return { key: fallbackKey, params: { status: err?.status || 0 } };
  }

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
    const focusSnap = captureFocusState(root);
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
    restoreFocusState(root, focusSnap);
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

    if (code === 'OTP_REQUIRED') {
      return renderOtpVerificationCard({
        title: null,
        access_policy_type: 'email_otp',
        requires_email_otp: true,
        otp_verified: false,
        access_granted: false,
      });
    }

    if (code === 'EMAIL_PROVIDER_REQUIRED_FOR_OTP') {
      return renderTerminalCard({
        iconName: 'mail',
        tone: 'warning',
        badgeText: t('policy.emailOtpUnavailableBadge'),
        heading: t('portal.otpUnavailableTitle'),
        description: t('portal.otpUnavailableDesc'),
      });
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
      let triggered = false;
      const updateTick = (nowMs) => {
        const res = formatCountdown(availIso, nowMs);
        if (!res) return;
        if (res.expired) {
          countdownValue.textContent = t('portal.scheduledAvailableNow');
          if (!triggered) {
            triggered = true;
            triggerThrottledAutoRefresh();
          }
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

  function renderTwoFactorStepper(activeStep) {
    return el(
      'ol',
      { className: 'portal-2fa-steps', 'aria-label': t('portal.twoFactorStepsAria') },
      el(
        'li',
        {
          className: `portal-2fa-step ${activeStep === 1 ? 'is-current' : 'is-done'}`,
          'aria-current': activeStep === 1 ? 'step' : null,
        },
        activeStep > 1 ? icon('checkCircle', { size: 14 }) : icon('mailCheck', { size: 14 }),
        el('span', null, activeStep > 1 ? t('portal.twoFactorStep1Done') : t('portal.twoFactorStep1')),
      ),
      el(
        'li',
        {
          className: `portal-2fa-step ${activeStep === 2 ? 'is-current' : ''}`,
          'aria-current': activeStep === 2 ? 'step' : null,
        },
        icon('key', { size: 14 }),
        el('span', null, t('portal.twoFactorStep2')),
      ),
    );
  }

  function renderOtpVerificationCard(info) {
    const isCodeStep = otpStep === 'code';
    const currentErrorText = resolveOtpErrorText(otpError);
    const badgeRow = el(
      'div',
      { className: 'badge-row center-row' },
      el('span', { className: 'badge badge-otp' }, icon('mailCheck', { size: 14 }), t('policy.emailOtp')),
      info.requires_passphrase
        ? el('span', { className: 'badge badge-pq' }, icon('lock', { size: 14 }), t('qr.passphraseProtected'))
        : null,
    );

    if (!isCodeStep) {
      const errorEl = el(
        'div',
        {
          id: 'portal-otp-request-error',
          className: 'inline-alert inline-alert-danger',
          role: 'alert',
          hidden: !currentErrorText,
        },
        currentErrorText,
      );
      const emailInput = el('input', {
        id: 'portal-otp-email-input',
        type: 'email',
        className: 'input bidi-ltr',
        dir: 'ltr',
        autocomplete: 'email',
        inputmode: 'email',
        autocapitalize: 'none',
        spellcheck: 'false',
        required: true,
        disabled: otpSubmitting,
        value: otpEmail,
        placeholder: t('portal.otpEmailPlaceholder'),
        'aria-invalid': currentErrorText ? 'true' : null,
        'aria-describedby': 'portal-otp-email-hint portal-otp-request-error',
        onInput: (e) => {
          otpEmail = e.target.value;
          if (otpError) {
            otpError = null;
            errorEl.textContent = '';
            errorEl.hidden = true;
            emailInput.removeAttribute('aria-invalid');
          }
        },
      });
      const sendBtnLabel = el('span', null, otpSubmitting ? t('portal.otpSendingBtn') : t('portal.otpSendBtn'));
      const sendBtn = el(
        'button',
        {
          id: 'portal-otp-send-btn',
          type: 'submit',
          className: 'btn btn-primary btn-lg btn-block',
          disabled: otpSubmitting,
        },
        icon('mail', { size: 18 }),
        sendBtnLabel,
      );

      const form = el(
        'form',
        {
          id: 'portal-otp-request-form',
          className: 'portal-otp-form',
          novalidate: true,
          onSubmit: async (e) => {
            e.preventDefault();
            if (otpSubmitting) return;
            const normalized = validateEmail(emailInput.value);
            if (!normalized) {
              otpError = { key: 'portal.otpInvalidEmail' };
              errorEl.textContent = resolveOtpErrorText(otpError);
              errorEl.hidden = false;
              emailInput.setAttribute('aria-invalid', 'true');
              emailInput.focus();
              return;
            }
            otpEmail = normalized;
            otpSubmitting = true;
            otpError = null;
            sendBtn.disabled = true;
            sendBtnLabel.textContent = t('portal.otpSendingBtn');
            emailInput.disabled = true;
            emailInput.removeAttribute('aria-invalid');
            errorEl.hidden = true;

            try {
              const res = await api.requestShareOtp(token, normalized);
              otpSubmitting = false;
              otpStep = 'code';
              otpCode = '';
              const cdSecs = Number(res?.cooldown_secs) || 60;
              const expSecs = Number(res?.expires_in_secs) || 600;
              otpCooldownUntilMs = Date.now() + cdSecs * 1000;
              otpTtlMinutes = Math.max(1, Math.round(expSecs / 60));
              otpError = null;
              render();
              announce(t('portal.otpSentAnnounce'));
              requestAnimationFrame(() => {
                document.getElementById('portal-otp-code-input')?.focus();
              });
            } catch (err) {
              otpSubmitting = false;
              sendBtn.disabled = false;
              sendBtnLabel.textContent = t('portal.otpSendBtn');
              emailInput.disabled = false;
              otpError = descriptorFromOtpError(err, 'error.GENERIC');
              errorEl.textContent = resolveOtpErrorText(otpError);
              errorEl.hidden = false;
              emailInput.setAttribute('aria-invalid', 'true');
              emailInput.focus();
            }
          },
        },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'portal-otp-email-input', className: 'field-label' }, t('portal.otpEmailLabel')),
          emailInput,
          el('p', { id: 'portal-otp-email-hint', className: 'field-hint' }, t('portal.otpEmailHint')),
        ),
        errorEl,
        sendBtn,
      );

      return el(
        'section',
        {
          id: 'portal-otp-email-card',
          className: 'card portal-card portal-status-card',
          'aria-labelledby': 'portal-state-title',
        },
        info.requires_passphrase ? renderTwoFactorStepper(1) : null,
        el('div', { className: 'status-hero-icon tone-otp' }, icon('mailCheck', { size: 28 })),
        badgeRow,
        el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || t('portal.otpTitle')),
        el('p', { className: 'portal-description' }, t('portal.otpStep1Desc')),
        form,
      );
    }

    // Step 2: 6-Digit Verification Code Entry
    const sentNotice = el(
      'div',
      { id: 'portal-otp-sent-notice', className: 'inline-alert inline-alert-info', role: 'status' },
      icon('mailCheck', { size: 18 }),
      el(
        'span',
        null,
        t('portal.otpSentBanner', {
          email: bidiIsolateLtr(otpEmail),
          minutes: formatNumber(otpTtlMinutes),
        }),
      ),
    );
    const errorEl = el(
      'div',
      {
        id: 'portal-otp-verify-error',
        className: 'inline-alert inline-alert-danger',
        role: 'alert',
        hidden: !currentErrorText,
      },
      currentErrorText,
    );
    const codeInput = el('input', {
      id: 'portal-otp-code-input',
      type: 'text',
      className: 'input mono tabular otp-code-input bidi-ltr',
      dir: 'ltr',
      inputmode: 'numeric',
      autocomplete: 'one-time-code',
      maxlength: '6',
      pattern: '[0-9]{6}',
      placeholder: '000000',
      required: true,
      disabled: otpSubmitting,
      value: otpCode,
      'aria-invalid': currentErrorText ? 'true' : null,
      'aria-describedby': 'portal-otp-code-hint portal-otp-verify-error',
      onInput: (e) => {
        const cleaned = normalizeOtpDigits(e.target.value);
        otpCode = cleaned;
        if (e.target.value !== cleaned) e.target.value = cleaned;
        if (otpError) {
          otpError = null;
          errorEl.textContent = '';
          errorEl.hidden = true;
          codeInput.removeAttribute('aria-invalid');
        }
      },
      onPaste: (e) => {
        e.preventDefault();
        const pasted = e.clipboardData?.getData('text') || '';
        const cleaned = normalizeOtpDigits(pasted);
        otpCode = cleaned;
        codeInput.value = cleaned;
        if (otpError) {
          otpError = null;
          errorEl.textContent = '';
          errorEl.hidden = true;
          codeInput.removeAttribute('aria-invalid');
        }
      },
    });
    const verifyBtnLabel = el('span', null, otpSubmitting ? t('portal.otpVerifyingBtn') : t('portal.otpVerifyBtn'));
    const verifyBtn = el(
      'button',
      {
        id: 'portal-otp-verify-btn',
        type: 'submit',
        className: 'btn btn-primary btn-lg btn-block',
        disabled: otpSubmitting,
      },
      icon('shieldCheck', { size: 18 }),
      verifyBtnLabel,
    );

    const resendLabel = el('span', null, t('portal.otpResendBtn'));
    let changeEmailBtn = null;

    function setStep2Busy(busy) {
      otpSubmitting = busy;
      codeInput.disabled = busy;
      verifyBtn.disabled = busy;
      if (changeEmailBtn) changeEmailBtn.disabled = busy;
      updateCooldownTick(Date.now());
    }

    const resendBtn = el(
      'button',
      {
        id: 'portal-otp-resend-btn',
        type: 'button',
        className: 'btn btn-secondary',
        onClick: async () => {
          if (otpSubmitting || Date.now() < otpCooldownUntilMs) return;
          setStep2Busy(true);
          otpError = null;
          errorEl.textContent = '';
          errorEl.hidden = true;
          codeInput.removeAttribute('aria-invalid');
          try {
            const res = await api.requestShareOtp(token, otpEmail);
            const cdSecs = Number(res?.cooldown_secs) || 60;
            otpCooldownUntilMs = Date.now() + cdSecs * 1000;
            otpCode = '';
            codeInput.value = '';
            codeInput.removeAttribute('aria-invalid');
            setStep2Busy(false);
            showToast(t('portal.otpResentToast'), 'success');
            codeInput.focus();
          } catch (err) {
            const retrySecs = Number(err?.retryAfter || err?.details?.retry_after_secs || 0);
            if ((err.code === 'OTP_COOLDOWN_ACTIVE' || err.code === 'RATE_LIMITED') && retrySecs > 0) {
              otpCooldownUntilMs = Date.now() + retrySecs * 1000;
            }
            otpError = descriptorFromOtpError(err, 'error.GENERIC');
            setStep2Busy(false);
            errorEl.textContent = resolveOtpErrorText(otpError);
            errorEl.hidden = false;
          }
        },
      },
      icon('refresh', { size: 16 }),
      resendLabel,
    );

    function updateCooldownTick(nowMs) {
      const rem = Math.ceil((otpCooldownUntilMs - nowMs) / 1000);
      if (rem > 0) {
        resendBtn.disabled = true;
        const nextText = t('portal.otpResendCountdown', { seconds: formatNumber(rem) });
        if (resendLabel.textContent !== nextText) {
          resendLabel.textContent = nextText;
        }
      } else {
        resendBtn.disabled = otpSubmitting;
        const nextText = t('portal.otpResendBtn');
        if (resendLabel.textContent !== nextText) {
          resendLabel.textContent = nextText;
        }
      }
    }
    updateCooldownTick(Date.now());
    registerCountdown(updateCooldownTick);

    changeEmailBtn = el(
      'button',
      {
        id: 'portal-otp-change-email-btn',
        type: 'button',
        className: 'btn btn-ghost',
        disabled: otpSubmitting,
        onClick: () => {
          if (otpSubmitting) return;
          otpStep = 'email';
          otpCode = '';
          otpError = null;
          render();
          requestAnimationFrame(() => {
            document.getElementById('portal-otp-email-input')?.focus();
          });
        },
      },
      icon('arrowLeft', { size: 16, directional: true }),
      el('span', null, t('portal.otpChangeEmailBtn')),
    );

    const verifyForm = el(
      'form',
      {
        id: 'portal-otp-verify-form',
        className: 'portal-otp-form',
        novalidate: true,
        onSubmit: async (e) => {
          e.preventDefault();
          if (otpSubmitting) return;
          const digits = normalizeOtpDigits(codeInput.value);
          otpCode = digits;
          if (codeInput.value !== digits) codeInput.value = digits;
          if (digits.length !== 6) {
            otpError = { key: 'portal.otpCodeIncomplete' };
            errorEl.textContent = resolveOtpErrorText(otpError);
            errorEl.hidden = false;
            codeInput.setAttribute('aria-invalid', 'true');
            codeInput.focus();
            return;
          }
          verifyBtnLabel.textContent = t('portal.otpVerifyingBtn');
          setStep2Busy(true);
          errorEl.hidden = true;

          try {
            const unlocked = await api.verifyShareOtp(token, otpEmail, digits);
            otpSubmitting = false;
            otpStep = 'email';
            otpCode = '';
            otpCooldownUntilMs = 0;
            otpError = null;
            if (unlocked && unlocked.lifecycle_state) {
              shareInfo = unlocked;
            } else {
              await refreshShareInfo();
            }
            showToast(t('portal.otpVerifiedToast'), 'success');
            announce(t('portal.otpVerifiedToast'));
            render();
            if (shareInfo?.requires_passphrase && !shareInfo?.passphrase_verified) {
              requestAnimationFrame(() => {
                document.getElementById('portal-passphrase-input')?.focus();
              });
            } else {
              requestAnimationFrame(() => {
                document.getElementById('main-content')?.focus();
              });
            }
          } catch (err) {
            verifyBtnLabel.textContent = t('portal.otpVerifyBtn');
            otpError = descriptorFromOtpError(err, 'error.INVALID_OTP');
            setStep2Busy(false);
            errorEl.textContent = resolveOtpErrorText(otpError);
            errorEl.hidden = false;
            codeInput.setAttribute('aria-invalid', 'true');
            codeInput.focus();
            codeInput.select();
          }
        },
      },
      sentNotice,
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'portal-otp-code-input', className: 'field-label' }, t('portal.otpCodeLabel')),
        codeInput,
        el('p', { id: 'portal-otp-code-hint', className: 'field-hint' }, t('portal.otpCodeHint')),
      ),
      errorEl,
      verifyBtn,
      el('div', { className: 'portal-otp-secondary-actions' }, resendBtn, changeEmailBtn),
    );

    return el(
      'section',
      {
        id: 'portal-otp-code-card',
        className: 'card portal-card portal-status-card',
        'aria-labelledby': 'portal-state-title',
      },
      info.requires_passphrase ? renderTwoFactorStepper(1) : null,
      el('div', { className: 'status-hero-icon tone-otp' }, icon('mailCheck', { size: 28 })),
      badgeRow,
      el('h1', { id: 'portal-state-title', className: 'portal-heading' }, info.title || t('portal.otpTitle')),
      verifyForm,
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
      value: passphraseDraft,
      onInput: (e) => {
        passphraseDraft = e.target.value;
      },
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
            passphraseDraft = '';
            inlineError = null;
            shareInfo = unlocked;
            showToast(t('portal.passphraseUnlockedToast'), 'success');
            render();
          } catch (err) {
            submitting = false;
            submitBtn.disabled = false;
            if (err.code === 'OTP_REQUIRED') {
              otpStep = 'email';
              otpCode = '';
              otpError = { key: 'error.OTP_REQUIRED' };
              await refreshShareInfo();
              return;
            }
            let msg = err.message || t('portal.passphraseIncorrect');
            if (err.code === 'RATE_LIMITED' && err.retryAfter) {
              msg = t('portal.passphraseRateLimited', { seconds: formatNumber(Number(err.retryAfter) || 60) });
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

    const verifiedEmail = info.otp_verified_email || otpEmail;
    const isOtp2fa = Boolean(info.requires_email_otp && info.otp_verified);

    return el(
      'section',
      { className: 'card portal-card portal-status-card', 'aria-labelledby': 'portal-state-title' },
      isOtp2fa ? renderTwoFactorStepper(2) : null,
      el('div', { className: 'status-hero-icon tone-pq' }, icon('key', { size: 28 })),
      el(
        'div',
        { className: 'badge-row center-row' },
        isOtp2fa
          ? el(
              'span',
              { id: 'portal-otp-verified-badge', className: 'badge badge-success' },
              icon('mailCheck', { size: 14 }),
              verifiedEmail ? t('portal.otpVerifiedBadge', { email: bidiIsolateLtr(verifiedEmail) }) : t('portal.twoFactorStep1Done'),
            )
          : null,
        el('span', { className: 'badge badge-pq' }, icon('lock', { size: 14 }), t('qr.passphraseProtected')),
      ),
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
      el(
        'span',
        { className: policy.type === 'email_otp' ? 'badge badge-otp' : 'badge badge-neutral' },
        icon(policy.icon, { size: 14 }),
        policy.label,
      ),
    ];

    const verifiedEmail = info.otp_verified_email || otpEmail;
    if (info.otp_verified && verifiedEmail) {
      metaPills.push(
        el(
          'span',
          { id: 'portal-otp-verified-badge', className: 'badge badge-success' },
          icon('mailCheck', { size: 14 }),
          t('portal.otpVerifiedBadge', { email: bidiIsolateLtr(verifiedEmail) }),
        ),
      );
    }

    if (info.requires_passphrase) {
      metaPills.push(
        el(
          'span',
          { id: 'portal-passphrase-verified-badge', className: 'badge badge-pq' },
          icon('unlock', { size: 14 }),
          t('portal.passphraseVerified'),
        ),
      );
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
      let expiredTriggered = false;
      const updateTick = (nowMs) => {
        const res = formatCountdown(info.expires_at, nowMs);
        if (!res) return;
        if (res.expired) {
          cdSpan.textContent = t('lifecycle.expired');
          if (!expiredTriggered) {
            expiredTriggered = true;
            triggerThrottledAutoRefresh();
          }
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

    const hasDownloadLimit = info.remaining_downloads !== null && info.remaining_downloads !== undefined;
    const remainingCount = hasDownloadLimit ? Number(info.remaining_downloads) : null;
    const hasAnyPreviewable = assets.some((a) => isPreviewSupported(a));

    async function handleAssetPreview(asset) {
      if (downloadingId) return;
      if (remainingCount === 1) {
        const confirmed = await confirmDialog({
          title: t('preview.burnConfirmTitle'),
          message: t('preview.burnConfirmMessage', { name: asset.filename || t('portal.unnamedAsset') }),
          confirmLabel: t('preview.burnConfirmBtn'),
          cancelLabel: t('common.cancel'),
          tone: 'primary',
        });
        if (!confirmed) return;
      }
      openAssetPreview({
        asset,
        fetchBlob: (signal) =>
          api.fetchSharedAssetPreviewBlob(token, asset.id, {
            passphrase: inMemoryPassphrase,
            signal,
            fallbackFilename: asset.filename || t('portal.unnamedAsset'),
          }),
        returnFocusId: `portal-preview-btn-${asset.id}`,
        returnFocusFallbackId: 'main-content',
        isLimitedShare: hasDownloadLimit,
        onFetched: () => {
          refreshShareInfo();
        },
      });
    }

    const previewQuotaNotice = hasDownloadLimit && hasAnyPreviewable
      ? el(
          'div',
          {
            id: 'portal-preview-quota-note',
            className: `inline-alert ${remainingCount === 1 ? 'inline-alert-warning' : 'inline-alert-info'} portal-preview-quota-note`,
            role: 'note',
          },
          icon(remainingCount === 1 ? 'flame' : 'alert', { size: 18 }),
          el(
            'span',
            null,
            remainingCount === 1
              ? t('preview.portalBurnNotice')
              : t('preview.portalLimitedNotice', { count: formatNumber(remainingCount) }),
          ),
        )
      : null;

    const fileRows = assets.map((asset) => {
      const isBusy = downloadingId === asset.id;
      const hashPrefix = truncateHash(asset.sha256, 12, 8);
      const canPreview = isPreviewSupported(asset);

      return el(
        'li',
        { className: 'portal-file-row' },
        el(
          'div',
          { className: 'portal-file-main' },
          el('div', { className: 'portal-file-icon' }, icon(iconNameForMime(asset.content_type, asset.preview?.kind), { size: 20 })),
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
          canPreview
            ? el(
                'button',
                {
                  id: `portal-preview-btn-${asset.id}`,
                  type: 'button',
                  className: 'btn btn-secondary preview-trigger-btn',
                  disabled: Boolean(downloadingId),
                  'aria-label': t('preview.btnAria', { name: asset.filename || t('portal.unnamedAsset') }),
                  'aria-describedby': previewQuotaNotice ? 'portal-preview-quota-note' : null,
                  onClick: () => handleAssetPreview(asset),
                },
                icon('eye', { size: 16 }),
                el('span', null, t('preview.btn')),
              )
            : null,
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
      previewQuotaNotice,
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
    const focusSnap = captureFocusState(root);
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
      } else if (
        (shareInfo.requires_email_otp || shareInfo.access_policy_type === 'email_otp') &&
        !shareInfo.otp_verified &&
        shareInfo.access_granted === false
      ) {
        contentNode = renderOtpVerificationCard(shareInfo);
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
    restoreFocusState(root, focusSnap);
  }

  onLocaleChange(() => render());
  onComplianceChange(() => render());

  await loadAll();
}
