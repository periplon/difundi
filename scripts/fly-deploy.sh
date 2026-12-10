#!/usr/bin/env bash
set -euo pipefail
umask 077

# ==============================================================================
# Distribuk — Production Hardened Fly.io Deployment Script
# ==============================================================================
# Idempotently provisions a single-machine (--ha=false) Fly.io v2 App with:
#   - Encrypted persistent Fly Volume mounted at /data (zero-DB PQ files + fs2)
#   - Optional S3 blob storage: Fly.io Tigris OR external AWS S3 / R2 / MinIO
#   - Staged Fly Secrets imported via stdin (NEVER exposed in CLI args or logs)
#   - Remote BuildKit build + post-deploy /api/health PQ verification
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

APP_NAME="${FLY_APP_NAME:-distribuk}"
VOLUME_NAME="distribuk_data"
REGION="${FLY_REGION:-ams}"
ORG="${FLY_ORG:-personal}"
VOLUME_GB="${FLY_VOLUME_GB:-1}"
BLOB_BACKEND="${DISTRIBUK_BLOB_BACKEND:-local_fs}"
S3_PROVIDER="${DISTRIBUK_S3_PROVIDER:-}"
S3_BUCKET="${DISTRIBUK_S3_BUCKET:-}"
S3_REGION="${DISTRIBUK_S3_REGION:-}"
S3_ENDPOINT_URL="${DISTRIBUK_S3_ENDPOINT_URL:-}"
S3_PREFIX="${DISTRIBUK_S3_PREFIX:-distribuk/}"
S3_FORCE_PATH_STYLE="${DISTRIBUK_S3_FORCE_PATH_STYLE:-false}"
EMAIL_PROVIDER="${DISTRIBUK_EMAIL_PROVIDER:-noop}"
COMPLIANCE_JURISDICTION="${DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION:-global_strict}"
PUBLIC_BASE_URL="${DISTRIBUK_PUBLIC_BASE_URL:-}"
CONFIG_PATH="${REPO_ROOT}/fly.toml"
DRY_RUN="false"

# Valid Fly.io 3-letter region codes (updated for Fly v2 global fleet)
KNOWN_FLY_REGIONS="ams arn atl bog bom bos cdg den dfw ewr eze fra gdl gig gru hkg iad jnb lax lhr mad mia nrt ord otp phx qro scl sea sin sjc syd yul yyz"
VALID_JURISDICTIONS="eu_eea uk us_ca br jp ch ca global_strict"

usage() {
    cat <<'EOF'
Usage: ./scripts/fly-deploy.sh [OPTIONS]

Idempotently deploys Distribuk to Fly.io (single Machine with encrypted /data volume).

Options:
  --app NAME                       Fly.io app name (DNS-safe, default: distribuk)
  --region CODE                    Fly.io 3-letter region (default: ams)
  --org ORG                        Fly.io organization slug (default: personal)
  --volume-gb N                    Encrypted /data volume size in GB, 1..=500 (default: 1)
  --blob-backend local_fs|s3       Blob storage backend (default: local_fs)
  --s3-provider MODE               S3 provider: none|tigris|aws_s3|r2_custom|cloudflare_r2|custom_s3
  --s3-bucket NAME                 External S3 bucket name (or DISTRIBUK_S3_BUCKET)
  --s3-region REGION               External S3 region (default: us-east-1 or auto)
  --s3-endpoint-url URL            Custom HTTPS S3 endpoint URL (R2 / MinIO / compatible)
  --s3-prefix PREFIX               S3 object key prefix (default: distribuk/)
  --s3-force-path-style true|false Use path-style S3 URLs (default: false)
  --email-provider MODE            noop|smtp|resend|sendgrid|mailgun (default: noop)
  --compliance-jurisdiction CODE   eu_eea|uk|us_ca|br|jp|ch|ca|global_strict
  --public-base-url URL            Override public URL (default: https://<app>.fly.dev)
  --config PATH                    Path to fly.toml (default: ./fly.toml)
  --dry-run                        Validate fly.toml, print sanitized plan, exit 0
  -h, --help                       Show this help message

Required Environment Variables (injected as Fly Secrets — NEVER printed):
  DISTRIBUK_GOOGLE_CLIENT_ID         Google OAuth2 client ID
  DISTRIBUK_GOOGLE_CLIENT_SECRET     Google OAuth2 client secret

Conditional Environment Variables:
  S3 (aws_s3 / r2_custom):         DISTRIBUK_S3_BUCKET, DISTRIBUK_S3_ACCESS_KEY_ID,
                                   DISTRIBUK_S3_SECRET_ACCESS_KEY, [DISTRIBUK_S3_SESSION_TOKEN]
  S3 (tigris):                     Auto-provisioned via `fly storage create`!
  Email (smtp):                    DISTRIBUK_EMAIL_FROM, DISTRIBUK_SMTP_HOST,
                                   [DISTRIBUK_SMTP_PORT, DISTRIBUK_SMTP_USERNAME,
                                    DISTRIBUK_SMTP_PASSWORD, DISTRIBUK_SMTP_TLS_MODE]
  Email (resend):                  DISTRIBUK_EMAIL_FROM, DISTRIBUK_RESEND_API_KEY
  Email (sendgrid):                DISTRIBUK_EMAIL_FROM, DISTRIBUK_SENDGRID_API_KEY
  Email (mailgun):                 DISTRIBUK_EMAIL_FROM, DISTRIBUK_MAILGUN_API_KEY,
                                   DISTRIBUK_MAILGUN_DOMAIN

Optional Environment Variables:
  DISTRIBUK_ADMIN_EMAILS             Comma-separated admin email allowlist
  FLY_API_TOKEN                    Fly.io deploy token (for CI / non-interactive use)
EOF
}

log_info() {
    printf '[INFO]  %s\n' "$*"
}

log_warn() {
    printf '[WARN]  %s\n' "$*" >&2
}

log_err() {
    printf '[ERROR] %s\n' "$*" >&2
}

die() {
    log_err "$*"
    exit 1
}

require_arg_value() {
    local flag="$1"
    local remaining="$2"
    if [[ "$remaining" -lt 2 ]]; then
        die "Missing value for option: ${flag}"
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --app)
            require_arg_value "$1" "$#"
            APP_NAME="$2"
            shift 2
            ;;
        --region)
            require_arg_value "$1" "$#"
            REGION="$2"
            shift 2
            ;;
        --org)
            require_arg_value "$1" "$#"
            ORG="$2"
            shift 2
            ;;
        --volume-gb)
            require_arg_value "$1" "$#"
            VOLUME_GB="$2"
            shift 2
            ;;
        --blob-backend)
            require_arg_value "$1" "$#"
            BLOB_BACKEND="$2"
            shift 2
            ;;
        --s3-provider)
            require_arg_value "$1" "$#"
            S3_PROVIDER="$2"
            shift 2
            ;;
        --s3-bucket)
            require_arg_value "$1" "$#"
            S3_BUCKET="$2"
            shift 2
            ;;
        --s3-region)
            require_arg_value "$1" "$#"
            S3_REGION="$2"
            shift 2
            ;;
        --s3-endpoint-url)
            require_arg_value "$1" "$#"
            S3_ENDPOINT_URL="$2"
            shift 2
            ;;
        --s3-prefix)
            require_arg_value "$1" "$#"
            S3_PREFIX="$2"
            shift 2
            ;;
        --s3-force-path-style)
            require_arg_value "$1" "$#"
            S3_FORCE_PATH_STYLE="$2"
            shift 2
            ;;
        --email-provider)
            require_arg_value "$1" "$#"
            EMAIL_PROVIDER="$2"
            shift 2
            ;;
        --compliance-jurisdiction)
            require_arg_value "$1" "$#"
            COMPLIANCE_JURISDICTION="$2"
            shift 2
            ;;
        --public-base-url)
            require_arg_value "$1" "$#"
            PUBLIC_BASE_URL="$2"
            shift 2
            ;;
        --config)
            require_arg_value "$1" "$#"
            CONFIG_PATH="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN="true"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (run with --help for usage)"
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Input Validation
# ------------------------------------------------------------------------------
if [[ ! "$APP_NAME" =~ ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ ]] || [[ "$APP_NAME" == *"--"* ]]; then
    die "Invalid --app name '${APP_NAME}'. Must be 3-63 DNS-safe chars matching ^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$ with no consecutive '--'."
fi

if [[ ! "$REGION" =~ ^[a-z]{3}$ ]]; then
    die "Invalid --region code '${REGION}'. Expected a 3-letter lowercase Fly.io region code (e.g. ams, fra, iad, nrt)."
fi

if [[ " ${KNOWN_FLY_REGIONS} " != *" ${REGION} "* ]]; then
    log_warn "Region '${REGION}' is not in the built-in Fly.io region list; continuing in case Fly added it recently."
fi

if [[ ! "$ORG" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    die "Invalid --org slug '${ORG}'."
fi

if [[ ! "$VOLUME_GB" =~ ^[1-9][0-9]*$ ]] || (( VOLUME_GB < 1 || VOLUME_GB > 500 )); then
    die "Invalid --volume-gb '${VOLUME_GB}'. Expected an integer in 1..=500 (e.g. 1, 5, 10)."
fi

case "$BLOB_BACKEND" in
    local_fs|s3) ;;
    *) die "Invalid --blob-backend '${BLOB_BACKEND}'. Expected: local_fs | s3" ;;
esac

# Accept cloudflare_r2 / custom_s3 aliases alongside r2_custom
case "$S3_PROVIDER" in
    cloudflare_r2|custom_s3)
        S3_PROVIDER="r2_custom"
        ;;
esac

# Normalize S3 provider defaults cleanly
if [[ "$BLOB_BACKEND" == "local_fs" ]]; then
    if [[ -z "$S3_PROVIDER" ]]; then
        S3_PROVIDER="none"
    elif [[ "$S3_PROVIDER" != "none" ]]; then
        die "--s3-provider '${S3_PROVIDER}' requires --blob-backend s3"
    fi
else
    if [[ -z "$S3_PROVIDER" || "$S3_PROVIDER" == "none" ]]; then
        if [[ -n "$S3_BUCKET" ]]; then
            if [[ -n "$S3_ENDPOINT_URL" ]]; then
                S3_PROVIDER="r2_custom"
            else
                S3_PROVIDER="aws_s3"
            fi
        else
            S3_PROVIDER="tigris"
        fi
    fi
fi

case "$S3_PROVIDER" in
    none|tigris|aws_s3|r2_custom) ;;
    *) die "Invalid --s3-provider '${S3_PROVIDER}'. Expected: none | tigris | aws_s3 | r2_custom | cloudflare_r2 | custom_s3" ;;
esac

if [[ -n "$S3_ENDPOINT_URL" && ! "$S3_ENDPOINT_URL" =~ ^https://[^[:space:]]+$ ]]; then
    die "Invalid --s3-endpoint-url '${S3_ENDPOINT_URL}'. Custom S3 endpoint URL must start with https:// and contain no whitespace."
fi

if [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "aws_s3" && -z "$S3_REGION" ]]; then
    S3_REGION="us-east-1"
elif [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "r2_custom" && -z "$S3_REGION" ]]; then
    S3_REGION="auto"
fi

case "$S3_FORCE_PATH_STYLE" in
    true|false) ;;
    *) die "Invalid --s3-force-path-style '${S3_FORCE_PATH_STYLE}'. Expected: true | false" ;;
esac

case "$EMAIL_PROVIDER" in
    noop|smtp|resend|sendgrid|mailgun) ;;
    *) die "Invalid --email-provider '${EMAIL_PROVIDER}'. Expected: noop | smtp | resend | sendgrid | mailgun" ;;
esac

if [[ " ${VALID_JURISDICTIONS} " != *" ${COMPLIANCE_JURISDICTION} "* ]]; then
    die "Invalid --compliance-jurisdiction '${COMPLIANCE_JURISDICTION}'. Expected one of: ${VALID_JURISDICTIONS}"
fi

if [[ -z "$PUBLIC_BASE_URL" ]]; then
    PUBLIC_BASE_URL="https://${APP_NAME}.fly.dev"
fi
PUBLIC_BASE_URL="${PUBLIC_BASE_URL%/}"

if [[ ! "$PUBLIC_BASE_URL" =~ ^https?:// ]]; then
    die "Invalid --public-base-url '${PUBLIC_BASE_URL}'. Must start with https:// or http://."
fi

if [[ ! -f "$CONFIG_PATH" ]]; then
    die "Fly configuration file not found: ${CONFIG_PATH}"
fi

# ------------------------------------------------------------------------------
# Secret Presence & Single-Line Safety Inspection (NEVER prints values!)
# ------------------------------------------------------------------------------
MISSING_REQUIRED=()

validate_secret_no_newlines() {
    local var_name="$1"
    local val="$2"
    if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
        die "Secret '${var_name}' contains an invalid newline (CR/LF) character. Single-line values are required to prevent dotenv injection into 'fly secrets import'."
    fi
}

# Validate any populated secret variables immediately (including in --dry-run)
for _secret_var in \
    DISTRIBUK_GOOGLE_CLIENT_ID \
    DISTRIBUK_GOOGLE_CLIENT_SECRET \
    DISTRIBUK_ADMIN_EMAILS \
    DISTRIBUK_S3_BUCKET \
    DISTRIBUK_S3_ACCESS_KEY_ID \
    DISTRIBUK_S3_SECRET_ACCESS_KEY \
    DISTRIBUK_S3_SESSION_TOKEN \
    DISTRIBUK_SMTP_USERNAME \
    DISTRIBUK_SMTP_PASSWORD \
    DISTRIBUK_RESEND_API_KEY \
    DISTRIBUK_SENDGRID_API_KEY \
    DISTRIBUK_MAILGUN_API_KEY; do
    if [[ -n "${!_secret_var:-}" ]]; then
        validate_secret_no_newlines "$_secret_var" "${!_secret_var}"
    fi
done
if [[ -n "$S3_BUCKET" ]]; then
    validate_secret_no_newlines "S3_BUCKET" "$S3_BUCKET"
fi

secret_status() {
    local var_name="$1"
    local val="${!var_name:-}"
    if [[ -n "$val" ]]; then
        printf '[SET]'
    else
        printf '[MISSING]'
    fi
}

check_required_var() {
    local var_name="$1"
    local val="${!var_name:-}"
    if [[ -z "$val" ]]; then
        MISSING_REQUIRED+=("$var_name")
    fi
}

# Always required for Google OAuth2
check_required_var "DISTRIBUK_GOOGLE_CLIENT_ID"
check_required_var "DISTRIBUK_GOOGLE_CLIENT_SECRET"

# Conditional external S3 secrets
if [[ "$BLOB_BACKEND" == "s3" && ( "$S3_PROVIDER" == "aws_s3" || "$S3_PROVIDER" == "r2_custom" ) ]]; then
    if [[ -z "$S3_BUCKET" ]]; then
        MISSING_REQUIRED+=("DISTRIBUK_S3_BUCKET (or --s3-bucket)")
    fi
    check_required_var "DISTRIBUK_S3_ACCESS_KEY_ID"
    check_required_var "DISTRIBUK_S3_SECRET_ACCESS_KEY"
    if [[ "$S3_PROVIDER" == "r2_custom" && -z "$S3_ENDPOINT_URL" ]]; then
        MISSING_REQUIRED+=("DISTRIBUK_S3_ENDPOINT_URL (or --s3-endpoint-url)")
    fi
fi

# Conditional Email provider secrets
case "$EMAIL_PROVIDER" in
    smtp)
        check_required_var "DISTRIBUK_EMAIL_FROM"
        check_required_var "DISTRIBUK_SMTP_HOST"
        ;;
    resend)
        check_required_var "DISTRIBUK_EMAIL_FROM"
        check_required_var "DISTRIBUK_RESEND_API_KEY"
        ;;
    sendgrid)
        check_required_var "DISTRIBUK_EMAIL_FROM"
        check_required_var "DISTRIBUK_SENDGRID_API_KEY"
        ;;
    mailgun)
        check_required_var "DISTRIBUK_EMAIL_FROM"
        check_required_var "DISTRIBUK_MAILGUN_API_KEY"
        check_required_var "DISTRIBUK_MAILGUN_DOMAIN"
        ;;
    noop) ;;
esac

# ------------------------------------------------------------------------------
# Validate fly.toml via flyctl
# ------------------------------------------------------------------------------
FLY_BIN="$(command -v flyctl || command -v fly || true)"
if [[ -z "$FLY_BIN" ]]; then
    die "Neither 'fly' nor 'flyctl' is installed. Install via: curl -L https://fly.io/install.sh | sh"
fi

log_info "Validating ${CONFIG_PATH} with $(basename "$FLY_BIN")..."
if [[ "$DRY_RUN" == "true" ]]; then
    validate_out=""
    if validate_out="$("$FLY_BIN" config validate --config "$CONFIG_PATH" --app="$APP_NAME" 2>&1)"; then
        printf '%s\n' "$validate_out"
    elif [[ "$validate_out" == *"no access token available"* ]]; then
        log_warn "No Fly.io access token configured; skipping '$(basename "$FLY_BIN") config validate' during --dry-run (set FLY_API_TOKEN or run 'fly auth login' to validate fly.toml)."
    else
        printf '%s\n' "$validate_out" >&2
        die "Fly configuration validation failed for ${CONFIG_PATH}."
    fi
else
    "$FLY_BIN" config validate --config "$CONFIG_PATH" --app="$APP_NAME"
fi

# ------------------------------------------------------------------------------
# Print Sanitized Deployment Plan (Zero Secret Leakage)
# ------------------------------------------------------------------------------
cat <<EOF

================================================================================
  Distribuk Fly.io Deployment Plan ($( [[ "$DRY_RUN" == "true" ]] && printf 'DRY RUN' || printf 'LIVE DEPLOY' ))
================================================================================
  App Name:                ${APP_NAME}
  Organization:            ${ORG}
  Primary Region:          ${REGION}
  Public Base URL:         ${PUBLIC_BASE_URL}
  Google OAuth Callback:   ${PUBLIC_BASE_URL}/auth/callback
  Fly Config:              ${CONFIG_PATH}
  Machine Topology:        1 Machine (--ha=false, prevents /data split-brain)
  Encrypted Volume:        ${VOLUME_NAME} -> /data (${VOLUME_GB} GB)
  Blob Backend:            ${BLOB_BACKEND} (S3 provider: ${S3_PROVIDER})
  Email Provider:          ${EMAIL_PROVIDER}
  Compliance Jurisdiction: ${COMPLIANCE_JURISDICTION}
--------------------------------------------------------------------------------
  Secret & Credential Checklist (values are NEVER printed):
    DISTRIBUK_GOOGLE_CLIENT_ID       : $(secret_status DISTRIBUK_GOOGLE_CLIENT_ID)
    DISTRIBUK_GOOGLE_CLIENT_SECRET   : $(secret_status DISTRIBUK_GOOGLE_CLIENT_SECRET)
    DISTRIBUK_ADMIN_EMAILS (opt)     : $(secret_status DISTRIBUK_ADMIN_EMAILS)
EOF

if [[ "$BLOB_BACKEND" == "s3" ]]; then
    if [[ "$S3_PROVIDER" == "tigris" ]]; then
        cat <<EOF
    S3 Mode                        : Fly.io Tigris (auto-provisioned via 'fly storage create')
    Tigris Secrets                 : [AUTO-INJECTED BY FLY TIGRIS]
EOF
    else
        cat <<EOF
    S3 Bucket                      : $( [[ -n "$S3_BUCKET" ]] && printf '[SET]' || printf '[MISSING]' )
    S3 Region                      : ${S3_REGION}
    S3 Endpoint URL                : ${S3_ENDPOINT_URL:-<AWS default>}
    S3 Prefix                      : ${S3_PREFIX}
    S3 Force Path Style            : ${S3_FORCE_PATH_STYLE}
    DISTRIBUK_S3_ACCESS_KEY_ID       : $(secret_status DISTRIBUK_S3_ACCESS_KEY_ID)
    DISTRIBUK_S3_SECRET_ACCESS_KEY   : $(secret_status DISTRIBUK_S3_SECRET_ACCESS_KEY)
    DISTRIBUK_S3_SESSION_TOKEN (opt) : $(secret_status DISTRIBUK_S3_SESSION_TOKEN)
EOF
    fi
fi

case "$EMAIL_PROVIDER" in
    smtp)
        cat <<EOF
    DISTRIBUK_EMAIL_FROM             : $(secret_status DISTRIBUK_EMAIL_FROM)
    DISTRIBUK_SMTP_HOST              : $(secret_status DISTRIBUK_SMTP_HOST)
    DISTRIBUK_SMTP_USERNAME (opt)    : $(secret_status DISTRIBUK_SMTP_USERNAME)
    DISTRIBUK_SMTP_PASSWORD (opt)    : $(secret_status DISTRIBUK_SMTP_PASSWORD)
EOF
        ;;
    resend)
        cat <<EOF
    DISTRIBUK_EMAIL_FROM             : $(secret_status DISTRIBUK_EMAIL_FROM)
    DISTRIBUK_RESEND_API_KEY         : $(secret_status DISTRIBUK_RESEND_API_KEY)
EOF
        ;;
    sendgrid)
        cat <<EOF
    DISTRIBUK_EMAIL_FROM             : $(secret_status DISTRIBUK_EMAIL_FROM)
    DISTRIBUK_SENDGRID_API_KEY       : $(secret_status DISTRIBUK_SENDGRID_API_KEY)
EOF
        ;;
    mailgun)
        cat <<EOF
    DISTRIBUK_EMAIL_FROM             : $(secret_status DISTRIBUK_EMAIL_FROM)
    DISTRIBUK_MAILGUN_API_KEY        : $(secret_status DISTRIBUK_MAILGUN_API_KEY)
    DISTRIBUK_MAILGUN_DOMAIN         : $(secret_status DISTRIBUK_MAILGUN_DOMAIN)
EOF
        ;;
    noop) ;;
esac

printf '================================================================================\n\n'

if [[ "$DRY_RUN" == "true" ]]; then
    if [[ ${#MISSING_REQUIRED[@]} -gt 0 ]]; then
        log_warn "Dry run detected missing required variables for a live deploy:"
        for item in "${MISSING_REQUIRED[@]}"; do
            log_warn "  - ${item}"
        done
    else
        log_info "All required secrets are present for a live deploy."
    fi
    log_info "Dry run complete. No changes were made to Fly.io."
    exit 0
fi

# Fail fast in real deploy mode if required secrets are missing
if [[ ${#MISSING_REQUIRED[@]} -gt 0 ]]; then
    log_err "Cannot deploy — missing required environment variables:"
    for item in "${MISSING_REQUIRED[@]}"; do
        log_err "  - ${item}"
    done
    exit 1
fi

# ------------------------------------------------------------------------------
# Verify Fly.io Authentication (supports user sessions, org tokens, deploy tokens)
# ------------------------------------------------------------------------------
# Note: `fly auth whoami` calls GetCurrentUser and fails for scoped CI tokens
# (`fly tokens create org` / `fly tokens create deploy`), so fall back to
# app-scoped and org-scoped checks before failing.
log_info "Verifying Fly.io authentication..."
AUTH_OK="false"
AUTH_ERR=""
if "$FLY_BIN" auth whoami >/dev/null 2>&1; then
    AUTH_OK="true"
elif "$FLY_BIN" status --app "$APP_NAME" >/dev/null 2>&1; then
    log_info "Authenticated via scoped Fly.io token (app '${APP_NAME}' accessible)."
    AUTH_OK="true"
elif "$FLY_BIN" apps list --org "$ORG" --quiet >/dev/null 2>&1; then
    log_info "Authenticated via scoped Fly.io org token (org '${ORG}' accessible)."
    AUTH_OK="true"
else
    AUTH_ERR="$("$FLY_BIN" apps list --org "$ORG" --quiet 2>&1 || true)"
fi

if [[ "$AUTH_OK" != "true" ]]; then
    if [[ -n "$AUTH_ERR" ]]; then
        log_err "Fly.io API response: ${AUTH_ERR}"
    fi
    die "Not authenticated with Fly.io (or token lacks access to app '${APP_NAME}' / org '${ORG}'). Run 'fly auth login' or set a valid FLY_API_TOKEN (including any 'FlyV1 ' prefix)."
fi

# ------------------------------------------------------------------------------
# Step 1: Ensure Fly App Exists
# ------------------------------------------------------------------------------
if "$FLY_BIN" status --app "$APP_NAME" >/dev/null 2>&1; then
    log_info "Fly app '${APP_NAME}' already exists."
else
    log_info "Creating Fly app '${APP_NAME}' in org '${ORG}'..."
    "$FLY_BIN" apps create "$APP_NAME" --org "$ORG"
fi

# ------------------------------------------------------------------------------
# Step 2: Ensure Single Encrypted Persistent Volume Exists (${VOLUME_NAME})
# ------------------------------------------------------------------------------
log_info "Checking encrypted Fly Volume '${VOLUME_NAME}' in region '${REGION}'..."
VOLUMES_JSON="$("$FLY_BIN" volumes list --app "$APP_NAME" --json 2>/dev/null || printf '[]')"

if printf '%s' "$VOLUMES_JSON" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${VOLUME_NAME}\""; then
    log_info "Encrypted volume '${VOLUME_NAME}' already exists for app '${APP_NAME}'."
else
    log_info "Creating encrypted volume '${VOLUME_NAME}' (${VOLUME_GB} GB) in region '${REGION}'..."
    "$FLY_BIN" volumes create "$VOLUME_NAME" \
        --app "$APP_NAME" \
        --region "$REGION" \
        --size "$VOLUME_GB" \
        --yes
fi

# ------------------------------------------------------------------------------
# Step 3: Provision Fly.io Tigris S3 Bucket (if selected)
# ------------------------------------------------------------------------------
if [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "tigris" ]]; then
    log_info "Checking Fly.io Tigris object storage attachment for '${APP_NAME}'..."
    SECRETS_LIST="$("$FLY_BIN" secrets list --app "$APP_NAME" --json 2>/dev/null || printf '[]')"
    if printf '%s' "$SECRETS_LIST" | grep -q '"name"[[:space:]]*:[[:space:]]*"BUCKET_NAME"' && \
       printf '%s' "$SECRETS_LIST" | grep -q '"name"[[:space:]]*:[[:space:]]*"AWS_ENDPOINT_URL_S3"'; then
        log_info "Fly.io Tigris storage is already attached to '${APP_NAME}'."
    else
        log_info "Provisioning Fly.io Tigris S3 bucket for '${APP_NAME}' (credentials redacted from logs)..."
        # Note: `fly storage create` prints credentials to stdout; suppress stdout
        # so AWS_SECRET_ACCESS_KEY is never exposed in terminal or CI logs.
        if ! "$FLY_BIN" storage create --app "$APP_NAME" --yes >/dev/null; then
            die "Failed to provision Fly.io Tigris storage for '${APP_NAME}'."
        fi
        log_info "Fly.io Tigris bucket created and secrets attached to '${APP_NAME}'."
    fi
fi

# ------------------------------------------------------------------------------
# Step 4: Stage Secrets Securely via Stdin (`fly secrets import --stage`)
# ------------------------------------------------------------------------------
# Rejects CR/LF (dotenv newline injection) and escapes `\`, `"`, and `$` inside
# double quotes so Go's `godotenv` parser in `fly secrets import` preserves `#`,
# spaces, quotes, and literal `$VAR` sequences without variable expansion.
emit_secret_line() {
    local key="$1"
    local val="$2"
    if [[ -z "$val" ]]; then
        return 0
    fi
    validate_secret_no_newlines "$key" "$val"
    local escaped="${val//\\/\\\\}"
    escaped="${escaped//\"/\\\"}"
    escaped="${escaped//\$/\\\$}"
    printf '%s="%s"\n' "$key" "$escaped"
}

build_secrets_payload() {
    emit_secret_line "DISTRIBUK_GOOGLE_CLIENT_ID" "${DISTRIBUK_GOOGLE_CLIENT_ID}"
    emit_secret_line "DISTRIBUK_GOOGLE_CLIENT_SECRET" "${DISTRIBUK_GOOGLE_CLIENT_SECRET}"
    emit_secret_line "DISTRIBUK_ADMIN_EMAILS" "${DISTRIBUK_ADMIN_EMAILS:-}"

    if [[ "$BLOB_BACKEND" == "s3" && ( "$S3_PROVIDER" == "aws_s3" || "$S3_PROVIDER" == "r2_custom" ) ]]; then
        emit_secret_line "DISTRIBUK_S3_BUCKET" "${S3_BUCKET}"
        emit_secret_line "DISTRIBUK_S3_ACCESS_KEY_ID" "${DISTRIBUK_S3_ACCESS_KEY_ID}"
        emit_secret_line "DISTRIBUK_S3_SECRET_ACCESS_KEY" "${DISTRIBUK_S3_SECRET_ACCESS_KEY}"
        emit_secret_line "DISTRIBUK_S3_SESSION_TOKEN" "${DISTRIBUK_S3_SESSION_TOKEN:-}"
    fi

    case "$EMAIL_PROVIDER" in
        smtp)
            emit_secret_line "DISTRIBUK_SMTP_USERNAME" "${DISTRIBUK_SMTP_USERNAME:-}"
            emit_secret_line "DISTRIBUK_SMTP_PASSWORD" "${DISTRIBUK_SMTP_PASSWORD:-}"
            ;;
        resend)
            emit_secret_line "DISTRIBUK_RESEND_API_KEY" "${DISTRIBUK_RESEND_API_KEY}"
            ;;
        sendgrid)
            emit_secret_line "DISTRIBUK_SENDGRID_API_KEY" "${DISTRIBUK_SENDGRID_API_KEY}"
            ;;
        mailgun)
            emit_secret_line "DISTRIBUK_MAILGUN_API_KEY" "${DISTRIBUK_MAILGUN_API_KEY}"
            ;;
        noop) ;;
    esac
}

log_info "Staging encrypted Fly Secrets via stdin (zero secrets in process args)..."
build_secrets_payload | "$FLY_BIN" secrets import --app "$APP_NAME" --stage

# ------------------------------------------------------------------------------
# Step 5: Deploy Single Machine (--ha=false) via Remote Builder
# ------------------------------------------------------------------------------
DEPLOY_ENV_ARGS=(
    -e "DISTRIBUK_PUBLIC_BASE_URL=${PUBLIC_BASE_URL}"
    -e "DISTRIBUK_BLOB_BACKEND=${BLOB_BACKEND}"
    -e "DISTRIBUK_EMAIL_PROVIDER=${EMAIL_PROVIDER}"
    -e "DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION=${COMPLIANCE_JURISDICTION}"
    -e "DISTRIBUK_COMPLIANCE_DATA_RESIDENCY_REGION=${DISTRIBUK_COMPLIANCE_DATA_RESIDENCY_REGION:-fly:${REGION}}"
)

if [[ "$BLOB_BACKEND" == "s3" && ( "$S3_PROVIDER" == "aws_s3" || "$S3_PROVIDER" == "r2_custom" ) ]]; then
    DEPLOY_ENV_ARGS+=(
        -e "DISTRIBUK_S3_REGION=${S3_REGION}"
        -e "DISTRIBUK_S3_PREFIX=${S3_PREFIX}"
        -e "DISTRIBUK_S3_FORCE_PATH_STYLE=${S3_FORCE_PATH_STYLE}"
    )
    if [[ -n "$S3_ENDPOINT_URL" ]]; then
        DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_S3_ENDPOINT_URL=${S3_ENDPOINT_URL}")
    fi
elif [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "tigris" ]]; then
    DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_S3_PREFIX=${S3_PREFIX}")
fi

if [[ -n "${DISTRIBUK_EMAIL_FROM:-}" ]]; then
    DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_EMAIL_FROM=${DISTRIBUK_EMAIL_FROM}")
fi

case "$EMAIL_PROVIDER" in
    smtp)
        DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_SMTP_HOST=${DISTRIBUK_SMTP_HOST}")
        if [[ -n "${DISTRIBUK_SMTP_PORT:-}" ]]; then
            DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_SMTP_PORT=${DISTRIBUK_SMTP_PORT}")
        fi
        if [[ -n "${DISTRIBUK_SMTP_TLS_MODE:-}" ]]; then
            DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_SMTP_TLS_MODE=${DISTRIBUK_SMTP_TLS_MODE}")
        fi
        ;;
    mailgun)
        DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_MAILGUN_DOMAIN=${DISTRIBUK_MAILGUN_DOMAIN}")
        if [[ -n "${DISTRIBUK_MAILGUN_API_BASE:-}" ]]; then
            DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_MAILGUN_API_BASE=${DISTRIBUK_MAILGUN_API_BASE}")
        fi
        ;;
    resend)
        if [[ -n "${DISTRIBUK_RESEND_API_BASE:-}" ]]; then
            DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_RESEND_API_BASE=${DISTRIBUK_RESEND_API_BASE}")
        fi
        ;;
    sendgrid)
        if [[ -n "${DISTRIBUK_SENDGRID_API_BASE:-}" ]]; then
            DEPLOY_ENV_ARGS+=(-e "DISTRIBUK_SENDGRID_API_BASE=${DISTRIBUK_SENDGRID_API_BASE}")
        fi
        ;;
    noop) ;;
esac

log_info "Deploying '${APP_NAME}' (single Machine --ha=false, remote BuildKit builder)..."
"$FLY_BIN" deploy \
    --remote-only \
    --ha=false \
    --yes \
    --app "$APP_NAME" \
    --config "$CONFIG_PATH" \
    --primary-region "$REGION" \
    "${DEPLOY_ENV_ARGS[@]}"

# ------------------------------------------------------------------------------
# Step 6: Post-Deploy Health & PQ Cryptography Smoke Test
# ------------------------------------------------------------------------------
HEALTH_URL="${PUBLIC_BASE_URL}/api/health"
log_info "Running post-deploy health smoke test: ${HEALTH_URL}"

if ! command -v curl >/dev/null 2>&1; then
    log_warn "'curl' not installed; skipping automated HTTP smoke test."
    exit 0
fi

HEALTH_OK="false"
HEALTH_BODY=""
for attempt in $(seq 1 12); do
    if HEALTH_BODY="$(curl --silent --show-error --fail --max-time 10 "$HEALTH_URL" 2>/dev/null)"; then
        if printf '%s' "$HEALTH_BODY" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"' && \
           printf '%s' "$HEALTH_BODY" | grep -q '"pq_kem"[[:space:]]*:[[:space:]]*"ML-KEM-1024+X25519"' && \
           printf '%s' "$HEALTH_BODY" | grep -q '"pq_sig"[[:space:]]*:[[:space:]]*"ML-DSA-65"'; then
            HEALTH_OK="true"
            break
        fi
    fi
    log_info "Waiting for ${HEALTH_URL} (attempt ${attempt}/12)..."
    sleep 5
done

if [[ "$HEALTH_OK" != "true" ]]; then
    die "Post-deploy health check failed for ${HEALTH_URL}. Last response: ${HEALTH_BODY:-<empty>}"
fi

log_info "Health check PASSED: ${HEALTH_BODY}"
log_info "Distribuk is live at ${PUBLIC_BASE_URL}"
log_info "Reminder: Ensure '${PUBLIC_BASE_URL}/auth/callback' is listed as an Authorized Redirect URI in Google Cloud Console."
