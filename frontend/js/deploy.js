/**
 * Distribuk "Deploy to Fly.io" Button & Interactive Deployment Wizard Modal.
 * - Wired to GET /api/deploy/fly/defaults and POST /api/deploy/fly/plan.
 * - First-class S3 support: Fly.io Tigris, Amazon S3, Cloudflare R2, Custom S3.
 * - Strictly zero innerHTML, zero inline scripts/handlers, 6-locale i18n, RTL-safe.
 */

import * as api from './api.js';
import { t } from './i18n/index.js';
import { JURISDICTIONS, getJurisdictionLabel } from './compliance.js';
import {
  el,
  clear,
  icon,
  copyToClipboard,
  showToast,
  openModal,
  closeModal,
  announce,
} from './utils.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const DEFAULT_GH_WORKFLOW_URL = 'https://github.com/periplon/distribuk/actions/workflows/fly-deploy.yml';

const FALLBACK_REGIONS = [
  { code: 'ams', display_name: 'Amsterdam, Netherlands', suggested_jurisdiction: 'eu_eea' },
  { code: 'iad', display_name: 'Ashburn, Virginia (US)', suggested_jurisdiction: 'global_strict' },
  { code: 'fra', display_name: 'Frankfurt, Germany', suggested_jurisdiction: 'eu_eea' },
  { code: 'lhr', display_name: 'London, United Kingdom', suggested_jurisdiction: 'uk' },
  { code: 'cdg', display_name: 'Paris, France', suggested_jurisdiction: 'eu_eea' },
  { code: 'mad', display_name: 'Madrid, Spain', suggested_jurisdiction: 'eu_eea' },
  { code: 'ewr', display_name: 'Secaucus, New Jersey (US)', suggested_jurisdiction: 'global_strict' },
  { code: 'ord', display_name: 'Chicago, Illinois (US)', suggested_jurisdiction: 'global_strict' },
  { code: 'sjc', display_name: 'San Jose, California (US)', suggested_jurisdiction: 'us_ca' },
  { code: 'lax', display_name: 'Los Angeles, California (US)', suggested_jurisdiction: 'us_ca' },
  { code: 'dfw', display_name: 'Dallas, Texas (US)', suggested_jurisdiction: 'global_strict' },
  { code: 'gru', display_name: 'São Paulo, Brazil', suggested_jurisdiction: 'br' },
  { code: 'nrt', display_name: 'Tokyo, Japan', suggested_jurisdiction: 'jp' },
  { code: 'sin', display_name: 'Singapore', suggested_jurisdiction: 'global_strict' },
  { code: 'syd', display_name: 'Sydney, Australia', suggested_jurisdiction: 'global_strict' },
  { code: 'yyz', display_name: 'Toronto, Canada', suggested_jurisdiction: 'ca' },
  { code: 'bom', display_name: 'Mumbai, India', suggested_jurisdiction: 'global_strict' },
  { code: 'jnb', display_name: 'Johannesburg, South Africa', suggested_jurisdiction: 'global_strict' },
];

const TIGRIS_AUTO_SECRETS = new Set([
  'BUCKET_NAME',
  'AWS_ENDPOINT_URL_S3',
  'AWS_ACCESS_KEY_ID',
  'AWS_SECRET_ACCESS_KEY',
]);

/**
 * Crisp Fly.io hot-air balloon SVG mark created strictly via SVG DOM APIs.
 */
export function flyMarkIcon(size = 18) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');

  const shapes = [
    ['path', { d: 'M12 2.5C7.6 2.5 4.5 5.6 4.5 9.6c0 3.7 2.5 6.4 4.8 8.2h5.4c2.3-1.8 4.8-4.5 4.8-8.2 0-4-3.1-7.1-7.5-7.1z' }],
    ['path', { d: 'M12 2.5c-2.2 2.2-3 5.2-2.2 15.3' }],
    ['path', { d: 'M12 2.5c2.2 2.2 3 5.2 2.2 15.3' }],
    ['line', { x1: '9.5', y1: '20.5', x2: '14.5', y2: '20.5' }],
    ['line', { x1: '10.3', y1: '17.8', x2: '10.3', y2: '20.5' }],
    ['line', { x1: '13.7', y1: '17.8', x2: '13.7', y2: '20.5' }],
  ];
  for (const [tag, attrs] of shapes) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
    svg.appendChild(node);
  }
  return svg;
}

/**
 * Accessible "Deploy to Fly.io" trigger button (>= 44px tap target, WCAG AA/AAA).
 */
export function createDeployFlyButton({ id = 'btn-deploy-fly', variant = 'secondary', size = 'md', fullWidth = false } = {}) {
  const variantClass = variant === 'primary' ? 'btn-fly' : 'btn-fly-secondary';
  const sizeClass = size === 'lg' ? 'btn-lg' : size === 'sm' ? 'btn-sm' : '';
  const blockClass = fullWidth ? 'btn-block' : '';
  const classes = ['btn', variantClass, sizeClass, blockClass].filter(Boolean).join(' ');

  return el(
    'button',
    {
      id,
      type: 'button',
      className: classes,
      'aria-haspopup': 'dialog',
      onClick: () => openDeployFlyModal(),
    },
    flyMarkIcon(size === 'lg' ? 19 : 17),
    el('span', null, t('deploy.buttonLabel')),
  );
}

function downloadTextFile(filename, content) {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
    if (a.parentNode) a.parentNode.removeChild(a);
  }, 1200);
}

/**
 * Opens the interactive Fly.io Deployment Wizard Modal.
 */
export function openDeployFlyModal() {
  const host = el('div', { className: 'stack-5 deploy-modal-host' });
  const footer = el(
    'div',
    { className: 'modal-actions spread' },
    el(
      'a',
      {
        id: 'fly-footer-gh-actions-link',
        href: DEFAULT_GH_WORKFLOW_URL,
        target: '_blank',
        rel: 'noopener noreferrer',
        className: 'btn btn-fly',
      },
      icon('external', { size: 16 }),
      el('span', null, t('deploy.ghActionsBtn')),
    ),
    el(
      'button',
      { type: 'button', className: 'btn btn-secondary', onClick: () => closeModal() },
      t('common.close'),
    ),
  );

  host.appendChild(
    el(
      'div',
      { className: 'empty-state compact' },
      el('div', { className: 'spinner', 'aria-hidden': 'true' }),
      el('p', { className: 'text-muted' }, t('deploy.loadingDefaults')),
    ),
  );

  openModal({
    title: t('deploy.modalTitle'),
    subtitle: t('deploy.modalSubtitle'),
    body: host,
    footer,
    size: 'lg',
  });

  loadAndMountWizard(host, footer);
}

async function loadAndMountWizard(host, footer) {
  let defaults = null;
  try {
    defaults = await api.getFlyDeployDefaults();
  } catch {
    defaults = null;
  }

  const regions = Array.isArray(defaults?.regions) && defaults.regions.length > 0
    ? defaults.regions
    : FALLBACK_REGIONS;
  const regionMap = new Map(regions.map((r) => [r.code, r]));

  const allowedMemory = Array.isArray(defaults?.allowed_vm_memory_mb) && defaults.allowed_vm_memory_mb.length > 0
    ? defaults.allowed_vm_memory_mb
    : [256, 512, 1024, 2048];
  const minVol = defaults?.min_volume_size_gb ?? 1;
  const maxVol = defaults?.max_volume_size_gb ?? 500;
  const workflowUrl = defaults?.github_actions_workflow_url || DEFAULT_GH_WORKFLOW_URL;

  const ghFooterLink = footer.querySelector('#fly-footer-gh-actions-link');
  if (ghFooterLink) ghFooterLink.setAttribute('href', workflowUrl);

  const defaultRegion = defaults?.default_region || 'fra';
  const defaultJurisdiction = regionMap.get(defaultRegion)?.suggested_jurisdiction || 'eu_eea';

  let jurisdictionManuallyEdited = false;
  let submitting = false;

  const errorBanner = el('div', {
    id: 'fly-plan-error',
    className: 'inline-alert inline-alert-danger',
    role: 'alert',
    hidden: true,
  });

  // --- Form Controls ---
  const appNameInput = el('input', {
    id: 'fly-app-name',
    type: 'text',
    className: 'input mono bidi-ltr',
    required: true,
    minlength: '3',
    maxlength: '63',
    placeholder: t('deploy.appNamePlaceholder'),
    value: defaults?.default_app_name || 'distribuk-vault',
  });

  const regionSelect = el(
    'select',
    { id: 'fly-region', className: 'input select' },
    regions.map((r) => {
      const opt = el('option', { value: r.code }, `${r.code.toUpperCase()} — ${r.display_name}`);
      if (r.code === defaultRegion) opt.selected = true;
      return opt;
    }),
  );

  const volumeInput = el('input', {
    id: 'fly-volume-gb',
    type: 'number',
    className: 'input mono tabular',
    min: String(minVol),
    max: String(maxVol),
    step: '1',
    required: true,
    value: String(defaults?.default_volume_size_gb ?? 5),
  });

  const memorySelect = el(
    'select',
    { id: 'fly-memory-mb', className: 'input select mono' },
    allowedMemory.map((mb) => {
      const opt = el('option', { value: String(mb) }, t('deploy.memoryOption', { mb }));
      if (mb === (defaults?.default_vm_memory_mb ?? 512)) opt.selected = true;
      return opt;
    }),
  );

  const autoStopSelect = el(
    'select',
    { id: 'fly-auto-stop', className: 'input select' },
    el('option', { value: 'off', selected: (defaults?.default_auto_stop_machines || 'off') === 'off' }, t('deploy.autoStopOff')),
    el('option', { value: 'stop', selected: defaults?.default_auto_stop_machines === 'stop' }, t('deploy.autoStopStop')),
  );

  const jurisdictionSelect = el(
    'select',
    { id: 'fly-jurisdiction', className: 'input select' },
    JURISDICTIONS.map((code) => {
      const opt = el('option', { value: code }, getJurisdictionLabel(code));
      if (code === defaultJurisdiction) opt.selected = true;
      return opt;
    }),
  );

  jurisdictionSelect.addEventListener('change', () => {
    jurisdictionManuallyEdited = true;
  });

  regionSelect.addEventListener('change', () => {
    if (!jurisdictionManuallyEdited) {
      const suggested = regionMap.get(regionSelect.value)?.suggested_jurisdiction;
      if (suggested && JURISDICTIONS.includes(suggested)) {
        jurisdictionSelect.value = suggested;
      }
    }
  });

  const emailProviders = ['noop', 'smtp', 'resend', 'sendgrid', 'mailgun'];
  const emailSelect = el(
    'select',
    { id: 'fly-email-provider', className: 'input select' },
    emailProviders.map((ep) => {
      const opt = el('option', { value: ep }, t(`deploy.email.${ep}`));
      if (ep === (defaults?.default_email_provider || 'noop')) opt.selected = true;
      return opt;
    }),
  );

  const blobBackendSelect = el(
    'select',
    { id: 'fly-blob-backend', className: 'input select' },
    el('option', { value: 'local_fs', selected: (defaults?.default_blob_backend || 'local_fs') === 'local_fs' }, t('deploy.blob.local_fs')),
    el('option', { value: 's3', selected: defaults?.default_blob_backend === 's3' }, t('deploy.blob.s3')),
  );

  const adminEmailsInput = el('input', {
    id: 'fly-admin-emails',
    type: 'text',
    className: 'input bidi-ltr',
    placeholder: t('deploy.adminEmailsPlaceholder'),
  });

  const customDomainInput = el('input', {
    id: 'fly-custom-domain',
    type: 'text',
    className: 'input mono bidi-ltr',
    placeholder: t('deploy.customDomainPlaceholder'),
  });

  // --- Progressive-Disclosure S3 Panel (#fly-s3-panel) ---
  const s3Providers = ['tigris', 'aws_s3', 'cloudflare_r2', 'custom_s3'];
  const s3ProviderSelect = el(
    'select',
    { id: 'fly-s3-provider', className: 'input select' },
    s3Providers.map((sp) => {
      const opt = el('option', { value: sp }, t(`deploy.s3.${sp}`));
      if (sp === (defaults?.default_s3_provider || 'tigris')) opt.selected = true;
      return opt;
    }),
  );

  const tigrisNoticeText = el('span', null, '');
  const tigrisNotice = el(
    'div',
    { id: 'fly-s3-tigris-notice', className: 'inline-alert inline-alert-success' },
    icon('cloud', { size: 18 }),
    tigrisNoticeText,
  );

  const s3BucketInput = el('input', {
    id: 'fly-s3-bucket',
    type: 'text',
    className: 'input mono bidi-ltr',
    maxlength: '63',
    placeholder: t('deploy.s3BucketPlaceholder'),
  });

  const s3RegionInput = el('input', {
    id: 'fly-s3-region',
    type: 'text',
    className: 'input mono bidi-ltr',
    maxlength: '64',
    placeholder: t('deploy.s3RegionPlaceholder'),
    value: 'us-east-1',
  });

  const s3EndpointInput = el('input', {
    id: 'fly-s3-endpoint-url',
    type: 'url',
    className: 'input mono bidi-ltr',
    maxlength: '256',
    placeholder: t('deploy.s3EndpointPlaceholder'),
  });

  const s3PrefixInput = el('input', {
    id: 'fly-s3-prefix',
    type: 'text',
    className: 'input mono bidi-ltr',
    maxlength: '128',
    placeholder: t('deploy.s3PrefixPlaceholder'),
    value: 'distribuk/',
  });

  const s3PathStyleInput = el('input', {
    id: 'fly-s3-path-style',
    type: 'checkbox',
    checked: false,
  });

  const s3BucketField = el(
    'div',
    { className: 'field' },
    el('label', { for: 'fly-s3-bucket', className: 'field-label' }, t('deploy.s3BucketLabel')),
    s3BucketInput,
  );

  const s3RegionField = el(
    'div',
    { className: 'field' },
    el('label', { for: 'fly-s3-region', className: 'field-label' }, t('deploy.s3RegionLabel')),
    s3RegionInput,
  );

  const s3EndpointField = el(
    'div',
    { className: 'field' },
    el('label', { for: 'fly-s3-endpoint-url', className: 'field-label' }, t('deploy.s3EndpointLabel')),
    s3EndpointInput,
  );

  const s3PrefixField = el(
    'div',
    { className: 'field' },
    el('label', { for: 'fly-s3-prefix', className: 'field-label' }, t('deploy.s3PrefixLabel')),
    s3PrefixInput,
  );

  const s3PathStyleRow = el(
    'label',
    { for: 'fly-s3-path-style', className: 'toggle-row' },
    s3PathStyleInput,
    el(
      'span',
      { className: 'toggle-copy' },
      el('span', { className: 'toggle-title' }, t('deploy.s3PathStyleLabel')),
      el('span', { className: 'toggle-desc' }, t('deploy.s3PathStyleDesc')),
    ),
  );

  const s3ManualGrid = el(
    'div',
    { className: 'stack-4' },
    el('div', { className: 'grid-2' }, s3BucketField, s3RegionField),
    s3EndpointField,
    s3PathStyleRow,
  );

  const s3Panel = el(
    'fieldset',
    { id: 'fly-s3-panel', className: 'form-section deploy-s3-panel', hidden: blobBackendSelect.value !== 's3' },
    el('legend', { className: 'form-section-title' }, t('deploy.s3PanelTitle')),
    el(
      'div',
      { className: 'grid-2' },
      el(
        'div',
        { className: 'field' },
        el('label', { for: 'fly-s3-provider', className: 'field-label' }, t('deploy.s3ProviderLabel')),
        s3ProviderSelect,
      ),
      s3PrefixField,
    ),
    tigrisNotice,
    s3ManualGrid,
  );

  function syncS3Visibility() {
    const isS3 = blobBackendSelect.value === 's3';
    s3Panel.hidden = !isS3;

    const provider = s3ProviderSelect.value;
    const isTigris = provider === 'tigris';
    const requiresEndpoint = provider === 'cloudflare_r2' || provider === 'custom_s3';

    const currentApp = appNameInput.value.trim() || 'distribuk-vault';
    tigrisNoticeText.textContent = t('deploy.s3TigrisNotice', { app: currentApp });
    tigrisNotice.hidden = !isTigris;
    s3ManualGrid.hidden = isTigris;

    // Set HTML required flags accurately only when visible
    s3BucketInput.required = isS3 && !isTigris;
    s3EndpointInput.required = isS3 && requiresEndpoint;

    if (provider === 'cloudflare_r2' && (s3RegionInput.value === '' || s3RegionInput.value === 'us-east-1')) {
      s3RegionInput.value = 'auto';
    } else if ((provider === 'aws_s3' || provider === 'custom_s3') && s3RegionInput.value === 'auto') {
      s3RegionInput.value = 'us-east-1';
    }
  }

  blobBackendSelect.addEventListener('change', syncS3Visibility);
  s3ProviderSelect.addEventListener('change', syncS3Visibility);
  appNameInput.addEventListener('input', () => {
    const currentApp = appNameInput.value.trim() || 'distribuk-vault';
    tigrisNoticeText.textContent = t('deploy.s3TigrisNotice', { app: currentApp });
  });
  syncS3Visibility();

  const submitBtn = el(
    'button',
    { id: 'btn-generate-fly-plan', type: 'submit', className: 'btn btn-fly' },
    flyMarkIcon(17),
    el('span', null, t('deploy.generateBtn')),
  );

  const outputHost = el('div', { id: 'fly-plan-output', className: 'stack-5' });

  function collectPayload() {
    const isS3 = blobBackendSelect.value === 's3';
    const provider = s3ProviderSelect.value;
    const isTigris = provider === 'tigris';

    const rawAdmins = adminEmailsInput.value.trim();
    const adminEmails = rawAdmins
      ? rawAdmins.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
      : [];

    const payload = {
      app_name: appNameInput.value.trim(),
      primary_region: regionSelect.value,
      volume_size_gb: Number.parseInt(volumeInput.value, 10) || 5,
      vm_memory_mb: Number.parseInt(memorySelect.value, 10) || 512,
      auto_stop_machines: autoStopSelect.value,
      blob_backend: blobBackendSelect.value,
      email_provider: emailSelect.value,
      compliance_jurisdiction: jurisdictionSelect.value,
      admin_emails: adminEmails,
      custom_domain: customDomainInput.value.trim() || null,
    };

    if (isS3) {
      payload.s3_provider = provider;
      payload.s3_prefix = s3PrefixInput.value.trim() || 'distribuk/';
      if (!isTigris) {
        payload.s3_bucket = s3BucketInput.value.trim() || null;
        payload.s3_region = s3RegionInput.value.trim() || null;
        payload.s3_endpoint_url = s3EndpointInput.value.trim() || null;
        payload.s3_force_path_style = Boolean(s3PathStyleInput.checked);
      } else {
        payload.s3_bucket = null;
        payload.s3_region = 'auto';
        payload.s3_endpoint_url = null;
        payload.s3_force_path_style = false;
      }
    }

    return payload;
  }

  function renderPlanOutput(result) {
    clear(outputHost);
    const plan = result.plan || {};
    const cli = result.cli_commands || {};
    const secrets = Array.isArray(result.required_secrets) ? result.required_secrets : [];
    const isTigrisAuto = Boolean(plan.s3?.auto_provisioned_by_tigris);
    const ghUrl = result.github_actions_workflow_url || workflowUrl;

    // 1. Safety Invariants Strip
    const invariantsStrip = el(
      'section',
      { className: 'deploy-invariants-strip', 'aria-label': t('deploy.invariantsTitle') },
      el('div', { className: 'deploy-invariants-label' }, icon('shieldCheck', { size: 16 }), el('span', null, t('deploy.invariantsTitle'))),
      el(
        'div',
        { className: 'badge-row' },
        el('span', { className: 'badge badge-success' }, icon('checkCircle', { size: 13 }), t('deploy.invSingleMachine')),
        el('span', { className: 'badge badge-success' }, icon('lock', { size: 13 }), t('deploy.invHttps')),
        el('span', { className: 'badge badge-pq' }, icon('shield', { size: 13 }), t('deploy.invPq')),
        el('span', { className: 'badge badge-neutral' }, icon('ban', { size: 13 }), t('deploy.invNoDevApi')),
      ),
    );

    // 2. Google OAuth2 Redirect URI Card
    const oauthCard = el(
      'section',
      { className: 'deploy-output-card' },
      el('h3', { className: 'deploy-output-heading' }, t('deploy.oauthHeading')),
      el('p', { className: 'caption-muted' }, t('deploy.oauthSub')),
      el(
        'div',
        { className: 'input-group mt-3' },
        el('input', {
          id: 'fly-oauth-redirect-uri',
          type: 'text',
          className: 'input mono bidi-ltr',
          value: result.oauth_redirect_uri || '',
          readonly: true,
          'aria-label': t('deploy.oauthHeading'),
          onClick: (e) => e.target.select(),
        }),
        el(
          'button',
          {
            type: 'button',
            className: 'btn btn-secondary',
            onClick: () => copyToClipboard(result.oauth_redirect_uri || '', t('deploy.oauthCopied')),
          },
          icon('copy', { size: 15 }),
          t('common.copy'),
        ),
      ),
    );

    // 3. Required & Conditional Secrets Checklist
    const secretsCard = el(
      'section',
      { className: 'deploy-output-card' },
      el('h3', { className: 'deploy-output-heading' }, t('deploy.secretsHeading')),
      el(
        'div',
        { className: 'table-wrap mt-3' },
        el(
          'table',
          { className: 'data-table deploy-secrets-table' },
          el(
            'thead',
            null,
            el(
              'tr',
              null,
              el('th', { scope: 'col' }, t('deploy.secretsColName')),
              el('th', { scope: 'col' }, t('deploy.secretsColStatus')),
              el('th', { scope: 'col' }, t('deploy.secretsColDesc')),
            ),
          ),
          el(
            'tbody',
            null,
            secrets.map((sec) => {
              const autoInjected = isTigrisAuto && TIGRIS_AUTO_SECRETS.has(sec.name);
              const badgeTone = autoInjected ? 'badge-pq' : (sec.required ? 'badge-warning' : 'badge-neutral');
              const badgeLabel = autoInjected
                ? t('deploy.secretAutoTigris')
                : (sec.required ? t('deploy.secretRequired') : t('deploy.secretOptional'));

              return el(
                'tr',
                null,
                el('td', { className: 'mono strong bidi-ltr', dataset: { label: t('deploy.secretsColName') } }, sec.name),
                el(
                  'td',
                  { dataset: { label: t('deploy.secretsColStatus') } },
                  el('span', { className: `badge badge-xs ${badgeTone}` }, badgeLabel),
                ),
                el(
                  'td',
                  { dataset: { label: t('deploy.secretsColDesc') } },
                  el(
                    'div',
                    { className: 'deploy-secret-copy' },
                    el('div', { className: 'strong' }, t(sec.description_key)),
                    el('div', { className: 'caption-muted' }, t(sec.how_to_obtain_key)),
                  ),
                ),
              );
            }),
          ),
        ),
      ),
    );

    // 4. Generated fly.toml Preview
    const tomlCard = el(
      'section',
      { className: 'deploy-output-card' },
      el(
        'div',
        { className: 'deploy-output-header' },
        el('h3', { className: 'deploy-output-heading' }, t('deploy.tomlHeading')),
        el(
          'div',
          { className: 'btn-row' },
          el(
            'button',
            {
              id: 'btn-copy-fly-toml',
              type: 'button',
              className: 'btn btn-secondary btn-sm',
              onClick: () => copyToClipboard(result.fly_toml || '', t('deploy.tomlCopied')),
            },
            icon('copy', { size: 15 }),
            t('deploy.copyTomlBtn'),
          ),
          el(
            'button',
            {
              id: 'btn-download-fly-toml',
              type: 'button',
              className: 'btn btn-primary btn-sm',
              onClick: () => {
                downloadTextFile('fly.toml', result.fly_toml || '');
                showToast(t('deploy.tomlDownloaded'), 'success');
              },
            },
            icon('download', { size: 15 }),
            t('deploy.downloadTomlBtn'),
          ),
        ),
      ),
      el('pre', { id: 'fly-toml-preview', className: 'code-preview mono bidi-ltr', tabindex: '0' }, result.fly_toml || ''),
    );

    // 5. CLI Deployment Commands
    const cliBlocks = [];
    if (cli.deploy_script_cmd) {
      cliBlocks.push({ id: 'cli-script', label: t('deploy.cliScriptLabel'), cmd: cli.deploy_script_cmd });
    }
    if (cli.fly_storage_cmd) {
      cliBlocks.push({ id: 'cli-tigris', label: t('deploy.cliTigrisLabel'), cmd: cli.fly_storage_cmd });
    }
    if (cli.fly_secrets_cmd) {
      cliBlocks.push({ id: 'cli-secrets', label: t('deploy.cliSecretsLabel'), cmd: cli.fly_secrets_cmd });
    }
    if (cli.fly_deploy_cmd) {
      cliBlocks.push({ id: 'cli-deploy', label: t('deploy.cliDeployLabel'), cmd: cli.fly_deploy_cmd });
    }

    const cliCard = el(
      'section',
      { className: 'deploy-output-card stack-4' },
      el(
        'div',
        { className: 'deploy-output-header' },
        el('h3', { className: 'deploy-output-heading' }, t('deploy.cliHeading')),
        el(
          'a',
          {
            id: 'fly-plan-gh-actions-link',
            href: ghUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            className: 'btn btn-fly btn-sm',
          },
          icon('external', { size: 15 }),
          el('span', null, t('deploy.ghActionsBtn')),
        ),
      ),
      cliBlocks.map((item) =>
        el(
          'div',
          { className: 'deploy-cli-block' },
          el(
            'div',
            { className: 'deploy-cli-header' },
            el('span', { className: 'field-label' }, icon('terminal', { size: 14 }), ' ', item.label),
            el(
              'button',
              {
                type: 'button',
                className: 'btn btn-ghost btn-sm',
                onClick: () => copyToClipboard(item.cmd, t('deploy.cliCopied')),
              },
              icon('copy', { size: 14 }),
              t('common.copy'),
            ),
          ),
          el('pre', { id: item.id, className: 'code-preview code-preview-compact mono bidi-ltr', tabindex: '0' }, item.cmd),
        ),
      ),
    );

    outputHost.append(invariantsStrip, oauthCard, secretsCard, tomlCard, cliCard);
  }

  async function requestPlan({ silentToast = false } = {}) {
    if (submitting) return;
    submitting = true;
    submitBtn.disabled = true;
    errorBanner.hidden = true;

    try {
      const result = await api.generateFlyDeployPlan(collectPayload());
      renderPlanOutput(result);
      if (!silentToast) {
        showToast(t('deploy.planUpdatedToast'), 'success');
        announce(t('deploy.planUpdatedToast'));
      }
    } catch (err) {
      errorBanner.textContent = err?.message || t('deploy.planFailed');
      errorBanner.hidden = false;
      errorBanner.scrollIntoView({ block: 'nearest' });
    } finally {
      submitting = false;
      submitBtn.disabled = false;
    }
  }

  const form = el(
    'form',
    {
      id: 'fly-deploy-form',
      className: 'stack-4 deploy-modal-form',
      novalidate: true,
      onSubmit: (e) => {
        e.preventDefault();
        requestPlan({ silentToast: false });
      },
    },
    errorBanner,
    el(
      'fieldset',
      { className: 'form-section' },
      el('legend', { className: 'form-section-title' }, t('deploy.sectionApp')),
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-app-name', className: 'field-label' }, t('deploy.appNameLabel')),
          appNameInput,
          el('p', { className: 'field-hint' }, t('deploy.appNameHint')),
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-region', className: 'field-label' }, t('deploy.regionLabel')),
          regionSelect,
        ),
      ),
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-volume-gb', className: 'field-label' }, t('deploy.volumeLabel')),
          volumeInput,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-memory-mb', className: 'field-label' }, t('deploy.memoryLabel')),
          memorySelect,
        ),
      ),
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-auto-stop', className: 'field-label' }, t('deploy.autoStopLabel')),
          autoStopSelect,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-jurisdiction', className: 'field-label' }, t('deploy.jurisdictionLabel')),
          jurisdictionSelect,
        ),
      ),
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-email-provider', className: 'field-label' }, t('deploy.emailProviderLabel')),
          emailSelect,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-blob-backend', className: 'field-label' }, t('deploy.blobBackendLabel')),
          blobBackendSelect,
        ),
      ),
      el(
        'div',
        { className: 'grid-2' },
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-admin-emails', className: 'field-label' }, t('deploy.adminEmailsLabel')),
          adminEmailsInput,
        ),
        el(
          'div',
          { className: 'field' },
          el('label', { for: 'fly-custom-domain', className: 'field-label' }, t('deploy.customDomainLabel')),
          customDomainInput,
        ),
      ),
    ),
    s3Panel,
    el('div', { className: 'btn-row' }, submitBtn),
  );

  clear(host);
  host.append(form, outputHost);

  // Generate an immediate working initial preview plan on open
  await requestPlan({ silentToast: true });
}
