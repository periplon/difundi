#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C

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
  --volume-gb N                    Encrypted /data volume size in GB, 1..=500 (default: 1; creates or grows in-place, never shrinks)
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

if [[ ! "$ORG" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
    die "Invalid --org slug '${ORG}'."
fi

if [[ ! "$VOLUME_GB" =~ ^[1-9][0-9]{0,2}$ ]] || (( VOLUME_GB < 1 || VOLUME_GB > 500 )); then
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

if [[ -n "$S3_ENDPOINT_URL" ]]; then
    if [[ ! "$S3_ENDPOINT_URL" =~ ^https://[^[:space:]]+$ ]] || [[ "$S3_ENDPOINT_URL" =~ [[:cntrl:]] ]] || [[ "$S3_ENDPOINT_URL" == *[@\[\]\{\}]* ]]; then
        die "Invalid --s3-endpoint-url '${S3_ENDPOINT_URL}'. Custom S3 endpoint URL must start with https:// and contain no whitespace, control characters, curl globbing characters, or embedded credentials."
    fi
fi

if [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "aws_s3" && -z "$S3_REGION" ]]; then
    S3_REGION="us-east-1"
elif [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "r2_custom" && -z "$S3_REGION" ]]; then
    S3_REGION="auto"
fi

if [[ -n "$S3_REGION" && ! "$S3_REGION" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    die "Invalid --s3-region '${S3_REGION}'."
fi

if [[ -n "$S3_PREFIX" && "$S3_PREFIX" =~ [[:cntrl:]] ]]; then
    die "Invalid --s3-prefix: control characters/newlines are not allowed."
fi

case "$S3_FORCE_PATH_STYLE" in
    true|false) ;;
    *) die "Invalid --s3-force-path-style '${S3_FORCE_PATH_STYLE}'. Expected: true | false" ;;
esac

case "$EMAIL_PROVIDER" in
    noop|smtp|resend|sendgrid|mailgun) ;;
    *) die "Invalid --email-provider '${EMAIL_PROVIDER}'. Expected: noop | smtp | resend | sendgrid | mailgun" ;;
esac

case "$COMPLIANCE_JURISDICTION" in
    eu_eea|uk|us_ca|br|jp|ch|ca|global_strict) ;;
    *) die "Invalid --compliance-jurisdiction '${COMPLIANCE_JURISDICTION}'. Expected one of: ${VALID_JURISDICTIONS}" ;;
esac

if [[ -z "$PUBLIC_BASE_URL" ]]; then
    PUBLIC_BASE_URL="https://${APP_NAME}.fly.dev"
fi
PUBLIC_BASE_URL="${PUBLIC_BASE_URL%/}"

if [[ ! "$PUBLIC_BASE_URL" =~ ^https?://[^[:space:]]+$ ]] || [[ "$PUBLIC_BASE_URL" =~ [[:cntrl:]] ]] || [[ "$PUBLIC_BASE_URL" == *[@\[\]\{\}]* ]]; then
    die "Invalid --public-base-url '${PUBLIC_BASE_URL}'. Must start with https:// or http:// and contain no whitespace, control characters, curl globbing characters, or embedded credentials."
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
    if validate_out="$("$FLY_BIN" config validate --config="$CONFIG_PATH" --app="$APP_NAME" 2>&1)"; then
        printf '%s\n' "$validate_out"
    elif [[ "$validate_out" == *"no access token available"* ]]; then
        log_warn "No Fly.io access token configured; skipping '$(basename "$FLY_BIN") config validate' during --dry-run (set FLY_API_TOKEN or run 'fly auth login' to validate fly.toml)."
    else
        printf '%s\n' "$validate_out" >&2
        die "Fly configuration validation failed for ${CONFIG_PATH}."
    fi
else
    "$FLY_BIN" config validate --config="$CONFIG_PATH" --app="$APP_NAME"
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
  Encrypted Volume:        ${VOLUME_NAME} -> /data (target >= ${VOLUME_GB} GB)
  Volume Resize Policy:    Create if missing; extend in-place if larger; never shrink/wipe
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
    if ! command -v jq >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
        log_warn "Neither 'jq' nor 'python3' found on PATH; one is required during a live deploy to parse Fly.io JSON responses safely."
    fi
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

if ! command -v jq >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
    die "Either 'jq' or 'python3' is required to parse Fly.io JSON responses safely."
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
elif "$FLY_BIN" apps list --org="$ORG" --quiet >/dev/null 2>&1; then
    log_info "Authenticated via scoped Fly.io org token (org '${ORG}' accessible)."
    AUTH_OK="true"
else
    AUTH_ERR="$("$FLY_BIN" apps list --org="$ORG" --quiet 2>&1 || true)"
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
    "$FLY_BIN" apps create "$APP_NAME" --org="$ORG"
fi

# ------------------------------------------------------------------------------
# Safe JSON Parsing Helpers (`jq` primary, `python3` fallback; zero injection)
# ------------------------------------------------------------------------------
# Emits one pipe-delimited line per volume matching target_name:
#   id|size_gb|region|state|attached_machine_id|encrypted|host_status
# Supports both modern snake_case and legacy PascalCase/CamelCase flyctl JSON
# with strict type parity across jq (1.6+) and python3 (3.8+).
# Rejects non-array JSON, malformed payloads, non-standard JSON constants,
# and any C0/NUL/DEL control characters or `|` delimiter characters.
parse_matching_volumes() {
    local target_name="$1"
    if command -v jq >/dev/null 2>&1; then
        jq -rs --arg name "$target_name" '
            def pick_val($keys):
                . as $obj
                | reduce $keys[] as $k (null;
                    if . != null then .
                    elif ($obj | has($k)) and ($obj[$k] != null) then $obj[$k]
                    else null
                    end);
            def pick_str($keys; $skip_empty):
                . as $obj
                | reduce $keys[] as $k (null;
                    if . != null then .
                    elif ($obj | has($k)) and ($obj[$k] != null) then
                        if ($obj[$k] | type) != "string" then error("Expected string for volume field " + $k)
                        elif ($skip_empty and $obj[$k] == "") then null
                        else $obj[$k]
                        end
                    else null
                    end) // "";
            if length != 1 then error("Expected single JSON document from fly volumes list") else .[0] end
            | if . == null then []
              elif type == "array" then .
              else error("Expected JSON array from fly volumes list")
              end
            | .[]
            | if type != "object" then error("Expected JSON object element in fly volumes list") else . end
            | pick_str(["name", "Name"]; false) as $vol_name
            | select($vol_name == $name)
            | pick_val(["size_gb", "SizeGb", "SizeGB"]) as $raw_size
            | pick_val(["encrypted", "Encrypted"]) as $raw_enc
            | (if $raw_size == null then ""
               elif ($raw_size | type) == "number" and (($raw_size | tostring) | test("^[1-9][0-9]{0,4}$")) then ($raw_size | tostring)
               else "invalid"
               end) as $size_s
            | (if $raw_enc == null then ""
               elif $raw_enc == true then "true"
               elif $raw_enc == false then "false"
               else error("Expected boolean for volume encrypted field")
               end) as $enc_s
            | [
                pick_str(["id", "ID"]; false),
                $size_s,
                (pick_str(["region", "Region"]; false) | ascii_downcase),
                (pick_str(["state", "State"]; false) | ascii_downcase),
                pick_str(["attached_machine_id", "AttachedMachineID", "AttachedMachineId", "attached_alloc_id", "AttachedAllocID"]; true),
                $enc_s,
                (pick_str(["host_status", "HostStatus"]; false) | ascii_downcase)
              ]
            | if any(.[]; (explode | any(. < 32 or . == 124 or . == 127))) then
                  error("Unsafe delimiter or control character in volume field")
              else .
              end
            | join("|")
        '
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, sys

target = sys.argv[1]

def fail(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(1)

def reject_const(val):
    raise ValueError(f"Invalid JSON constant: {val}")

try:
    raw = sys.stdin.buffer.read().decode("utf-8")
except Exception as exc:
    fail(f"Failed to read UTF-8 JSON from fly volumes list: {exc}")

if not raw.strip():
    fail("Empty JSON response from fly volumes list")

try:
    data = json.loads(raw, parse_constant=reject_const)
except Exception as exc:
    fail(f"Invalid JSON from fly volumes list: {exc}")

if data is None:
    data = []
if not isinstance(data, list):
    fail("Expected JSON array from fly volumes list")

def pick_val(obj, keys):
    for key in keys:
        if key in obj and obj[key] is not None:
            return obj[key]
    return None

def pick_str(obj, keys, skip_empty=False):
    for key in keys:
        if key in obj and obj[key] is not None:
            val = obj[key]
            if not isinstance(val, str):
                fail(f"Expected string for volume field {key}")
            if skip_empty and val == "":
                continue
            return val
    return ""

def ascii_lower(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)

for item in data:
    if not isinstance(item, dict):
        fail("Expected JSON object element in fly volumes list")
    if pick_str(item, ("name", "Name")) != target:
        continue

    raw_size = pick_val(item, ("size_gb", "SizeGb", "SizeGB"))
    if raw_size is None:
        size_s = ""
    elif type(raw_size) is int and 1 <= raw_size <= 99999:
        size_s = str(raw_size)
    else:
        size_s = "invalid"

    raw_enc = pick_val(item, ("encrypted", "Encrypted"))
    if raw_enc is None:
        enc_s = ""
    elif type(raw_enc) is bool:
        enc_s = "true" if raw_enc else "false"
    else:
        fail("Expected boolean for volume encrypted field")

    fields = [
        pick_str(item, ("id", "ID")),
        size_s,
        ascii_lower(pick_str(item, ("region", "Region"))),
        ascii_lower(pick_str(item, ("state", "State"))),
        pick_str(item, ("attached_machine_id", "AttachedMachineID", "AttachedMachineId", "attached_alloc_id", "AttachedAllocID"), skip_empty=True),
        enc_s,
        ascii_lower(pick_str(item, ("host_status", "HostStatus"))),
    ]
    for field in fields:
        if any(ord(ch) < 32 or ch == "|" or ord(ch) == 127 for ch in field):
            fail("Unsafe delimiter or control character in volume field")
    sys.stdout.write("|".join(fields) + "\n")
' "$target_name"
    else
        die "Either 'jq' or 'python3' is required to parse Fly.io JSON responses safely."
    fi
}

# Checks whether a JSON secrets array from `fly secrets list --json` contains
# all requested secret names. Prints an explicit verdict ("present" / "missing")
# internally so runtime/decode errors (which exit 1) can NEVER be mistaken for
# "confirmed missing". Returns: 0=all present, 1=confirmed missing, 2=parse/runtime error.
secrets_json_has_all() {
    local verdict=""
    if command -v jq >/dev/null 2>&1; then
        local required_json
        if ! required_json="$(printf '%s\n' "$@" | jq -Rn '[inputs]')"; then
            return 2
        fi
        if ! verdict="$(jq -rs --argjson required "$required_json" '
            if length != 1 then error("Expected single JSON document from fly secrets list") else .[0] end
            | if . == null then []
              elif type == "array" then .
              else error("Expected JSON array from fly secrets list")
              end
            | map(
                if type != "object" then error("Expected JSON object in fly secrets list")
                elif (has("name") and .name != null) then
                    if (.name | type) == "string" then .name else error("Expected string secret name") end
                elif (has("Name") and .Name != null) then
                    if (.Name | type) == "string" then .Name else error("Expected string secret Name") end
                else ""
                end
              ) as $names
            | if all($required[]; . as $req | ($names | index($req)) != null) then "present" else "missing" end
        ')"; then
            return 2
        fi
    elif command -v python3 >/dev/null 2>&1; then
        if ! verdict="$(python3 -c '
import json, sys

required = set(sys.argv[1:])

def fail(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(2)

def reject_const(val):
    raise ValueError(f"Invalid JSON constant: {val}")

try:
    raw = sys.stdin.buffer.read().decode("utf-8")
except Exception as exc:
    fail(f"Failed to read UTF-8 JSON from fly secrets list: {exc}")

if not raw.strip():
    fail("Empty JSON response from fly secrets list")

try:
    data = json.loads(raw, parse_constant=reject_const)
except Exception as exc:
    fail(f"Invalid JSON from fly secrets list: {exc}")

if data is None:
    data = []
if not isinstance(data, list):
    fail("Expected JSON array from fly secrets list")

names = set()
for item in data:
    if not isinstance(item, dict):
        fail("Expected JSON object element in fly secrets list")
    name = None
    if "name" in item and item["name"] is not None:
        name = item["name"]
    elif "Name" in item and item["Name"] is not None:
        name = item["Name"]
    if name is not None:
        if not isinstance(name, str):
            fail("Expected string secret name in fly secrets list")
        names.add(name)

sys.stdout.write("present\n" if required.issubset(names) else "missing\n")
' "$@")"; then
            return 2
        fi
    else
        return 2
    fi

    case "$verdict" in
        present) return 0 ;;
        missing) return 1 ;;
        *) return 2 ;;
    esac
}

# ------------------------------------------------------------------------------
# Step 2: Ensure Single Encrypted Persistent Volume Exists & Safe In-Place Resize
# ------------------------------------------------------------------------------
log_info "Checking encrypted Fly Volume '${VOLUME_NAME}' for app '${APP_NAME}' (target region '${REGION}', target >= ${VOLUME_GB} GB)..."
VOLUMES_JSON=""
if ! VOLUMES_JSON="$("$FLY_BIN" volumes list --app "$APP_NAME" --json)"; then
    die "Failed to query Fly Volumes for app '${APP_NAME}'. Aborting before any volume mutation to prevent accidental duplicate volume creation or split-brain."
fi

PARSED_VOLUMES=""
if ! PARSED_VOLUMES="$(parse_matching_volumes "$VOLUME_NAME" <<< "$VOLUMES_JSON")"; then
    die "Failed to parse JSON output from 'fly volumes list --app ${APP_NAME} --json'. Aborting before any volume mutation to prevent split-brain."
fi

ACTIVE_VOLUMES=()
active_count=0
if [[ -n "$PARSED_VOLUMES" ]]; then
    while IFS= read -r vol_line; do
        if [[ -z "$vol_line" ]]; then
            continue
        fi
        IFS='|' read -r vol_id vol_size vol_region vol_state vol_machine vol_encrypted vol_host_status <<< "$vol_line"

        if [[ ! "$vol_id" =~ ^vol_[a-zA-Z0-9_-]+$ ]]; then
            die "Unexpected volume ID '${vol_id}' returned by Fly API for '${VOLUME_NAME}'. Aborting for safety."
        fi
        if [[ ! "$vol_state" =~ ^[a-z0-9_-]+$ ]]; then
            die "Unexpected volume state '${vol_state}' for volume '${vol_id}'. Aborting for safety."
        fi

        case "$vol_state" in
            destroyed)
                continue
                ;;
            pending_destroy|destroying)
                log_info "Ignoring volume '${vol_id}' in state '${vol_state}'."
                continue
                ;;
        esac

        if [[ -n "$vol_host_status" && ! "$vol_host_status" =~ ^[a-z0-9_-]+$ ]]; then
            die "Unexpected host_status '${vol_host_status}' for volume '${vol_id}'. Aborting for safety."
        fi
        if [[ -n "$vol_region" && ! "$vol_region" =~ ^[a-z0-9-]+$ ]]; then
            die "Unexpected volume region '${vol_region}' for active volume '${vol_id}'. Aborting for safety."
        fi
        if [[ -n "$vol_machine" && ! "$vol_machine" =~ ^[a-zA-Z0-9_-]+$ ]]; then
            die "Unexpected attached machine ID '${vol_machine}' for volume '${vol_id}'. Aborting for safety."
        fi

        ACTIVE_VOLUMES+=("${vol_id}|${vol_size}|${vol_region}|${vol_state}|${vol_machine}|${vol_encrypted}|${vol_host_status}")
        active_count=$((active_count + 1))
    done <<< "$PARSED_VOLUMES"
fi

if [[ "$active_count" -eq 0 ]]; then
    log_info "No active volume '${VOLUME_NAME}' found; creating encrypted volume (${VOLUME_GB} GB) in region '${REGION}'..."
    "$FLY_BIN" volumes create "$VOLUME_NAME" \
        --app "$APP_NAME" \
        --region "$REGION" \
        --size "$VOLUME_GB" \
        --yes
elif [[ "$active_count" -gt 1 ]]; then
    log_err "Found ${active_count} active '${VOLUME_NAME}' volumes for app '${APP_NAME}', violating Distribuk's single-Machine (--ha=false) invariant:"
    for entry in "${ACTIVE_VOLUMES[@]}"; do
        IFS='|' read -r e_id e_size e_region e_state e_machine e_enc e_host <<< "$entry"
        if [[ -n "$e_machine" ]]; then
            e_attach="ATTACHED: ${e_machine}"
        else
            e_attach="UNATTACHED"
        fi
        e_host_suffix=""
        if [[ -n "$e_host" ]]; then
            e_host_suffix=", host_status=${e_host}"
        fi
        log_err "  - ${e_id} (region=${e_region:-unknown}, size=${e_size:-unknown}GB, state=${e_state}, ${e_attach}${e_host_suffix})"
    done
    die "Aborting to prevent split-brain. Inspect 'fly machines list --app ${APP_NAME}' and 'fly volumes list --app ${APP_NAME}', verify which volume holds /data/keys/master.key.json, back up the master key offline, and destroy unused orphaned volume(s) before redeploying."
else
    IFS='|' read -r vol_id vol_size vol_region vol_state vol_machine vol_encrypted vol_host_status <<< "${ACTIVE_VOLUMES[0]}"

    if [[ -n "$vol_host_status" && "$vol_host_status" != "ok" ]]; then
        die "Active volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region:-unknown}', size=${vol_size:-unknown}GB) reports host_status='${vol_host_status}' (expected 'ok'). Aborting to prevent creating a duplicate volume or split-brain. Inspect 'fly volumes list --app ${APP_NAME}' and restore from snapshot if the host is permanently lost (see docs/DEPLOY_FLY.md)."
    fi

    if [[ "$vol_state" != "created" ]]; then
        die "Active volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region:-unknown}', size=${vol_size:-unknown}GB) is in transitional state '${vol_state}' (expected 'created'). Wait for the ongoing operation to complete and re-run deploy."
    fi

    if [[ ! "$vol_region" =~ ^[a-z0-9-]+$ ]]; then
        die "Unexpected volume region '${vol_region}' for active volume '${vol_id}'. Aborting for safety."
    fi

    if [[ ! "$vol_size" =~ ^[1-9][0-9]{0,4}$ ]]; then
        die "Unexpected volume size '${vol_size}' for active volume '${vol_id}'. Aborting for safety."
    fi

    if [[ "$vol_region" != "$REGION" ]]; then
        die "Region mismatch: active volume '${VOLUME_NAME}' (${vol_id}, ${vol_size}GB, attached=${vol_machine:-none}) lives in region '${vol_region}', but deploy requested --region '${REGION}'. Fly Volumes cannot move across regions, and deploying to '${REGION}' would risk creating an empty second volume (split-brain). Re-run with '--region ${vol_region}' or migrate via volume snapshot (see docs/DEPLOY_FLY.md)."
    fi

    if [[ "$vol_encrypted" == "false" ]]; then
        log_warn "Existing volume '${VOLUME_NAME}' (${vol_id}) reports encrypted=false. Fly cannot enable volume encryption in-place; consider migrating to a fresh encrypted volume."
    fi

    if [[ -z "$vol_machine" ]]; then
        log_info "Reusing existing unattached volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region}', ${vol_size} GB); 'fly deploy --ha=false' will attach it."
    fi

    if (( VOLUME_GB > vol_size )); then
        log_info "Extending existing volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region}') in-place from ${vol_size} GB to ${VOLUME_GB} GB (zero data loss)..."
        if ! "$FLY_BIN" volumes extend "$vol_id" \
            --app "$APP_NAME" \
            --size "$VOLUME_GB" \
            --yes; then
            die "Failed to extend volume '${vol_id}' from ${vol_size} GB to ${VOLUME_GB} GB (volume was NOT resized). If the physical host is out of disk capacity, back up /data/keys/master.key.json, stop the Machine, create a snapshot ('fly volumes snapshots create ${vol_id} --app ${APP_NAME}'), wait until 'fly volumes snapshots list ${vol_id} --app ${APP_NAME}' shows 'created', and migrate onto a larger volume on another host (see docs/DEPLOY_FLY.md)."
        fi
        log_info "Volume '${vol_id}' extended in-place to ${VOLUME_GB} GB. Verify after deploy with: fly ssh console --app ${APP_NAME} -C \"df -h /data\" (if an older Machine init still shows ${vol_size} GB, stop and start the Machine cleanly)."
    elif (( VOLUME_GB == vol_size )); then
        log_info "Encrypted volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region}') already exists at ${vol_size} GB; no resize needed."
    else
        log_warn "Encrypted volume '${VOLUME_NAME}' (${vol_id}, region='${vol_region}') is already ${vol_size} GB, which is larger than requested --volume-gb ${VOLUME_GB} GB. Fly Volumes cannot be shrunk; keeping existing ${vol_size} GB volume untouched (zero data loss)."
    fi
fi

# ------------------------------------------------------------------------------
# Step 3: Provision Fly.io Tigris S3 Bucket (if selected)
# ------------------------------------------------------------------------------
if [[ "$BLOB_BACKEND" == "s3" && "$S3_PROVIDER" == "tigris" ]]; then
    log_info "Checking Fly.io Tigris object storage attachment for '${APP_NAME}'..."
    SECRETS_LIST=""
    if ! SECRETS_LIST="$("$FLY_BIN" secrets list --app "$APP_NAME" --json)"; then
        die "Failed to query Fly Secrets for app '${APP_NAME}'. Aborting to avoid provisioning a duplicate Tigris bucket."
    fi
    tigris_check_rc=0
    secrets_json_has_all "BUCKET_NAME" "AWS_ENDPOINT_URL_S3" <<< "$SECRETS_LIST" || tigris_check_rc=$?
    if [[ "$tigris_check_rc" -eq 0 ]]; then
        log_info "Fly.io Tigris storage is already attached to '${APP_NAME}'."
    elif [[ "$tigris_check_rc" -eq 1 ]]; then
        log_info "Provisioning Fly.io Tigris S3 bucket for '${APP_NAME}' (credentials redacted from logs)..."
        # Note: `fly storage create` prints credentials to stdout; suppress stdout
        # and capture stderr so credentials are never exposed in terminal or CI logs.
        storage_err=""
        if ! storage_err="$("$FLY_BIN" storage create --app "$APP_NAME" --yes 2>&1 >/dev/null)"; then
            if [[ -n "$storage_err" ]]; then
                log_err "$(sed -E 's/([A-Za-z0-9_]*(SECRET|TOKEN|PASSWORD|KEY)[A-Za-z0-9_]*[[:space:]]*=[[:space:]]*).*/\1[REDACTED]/g' <<< "$storage_err")"
            fi
            die "Failed to provision Fly.io Tigris storage for '${APP_NAME}'."
        fi
        log_info "Fly.io Tigris bucket created and secrets attached to '${APP_NAME}'."
    else
        die "Failed to parse JSON output from 'fly secrets list --app ${APP_NAME} --json'. Aborting to avoid provisioning a duplicate Tigris bucket."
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
    --config="$CONFIG_PATH" \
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
    if HEALTH_BODY="$(curl --silent --show-error --fail --globoff --proto '=http,https' --max-time 10 -- "$HEALTH_URL" 2>/dev/null)"; then
        if grep -q '"status"[[:space:]]*:[[:space:]]*"ok"' <<< "$HEALTH_BODY" && \
           grep -q '"pq_kem"[[:space:]]*:[[:space:]]*"ML-KEM-1024+X25519"' <<< "$HEALTH_BODY" && \
           grep -q '"pq_sig"[[:space:]]*:[[:space:]]*"ML-DSA-65"' <<< "$HEALTH_BODY"; then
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
