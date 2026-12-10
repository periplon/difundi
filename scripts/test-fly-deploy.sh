#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Fast Mock-CLI Unit & Integration Test Suite for scripts/fly-deploy.sh
# ==============================================================================
# Exercises volume creation, safe in-place extension, shrink protection,
# split-brain/region/API-failure/host_status guards, strict JSON parsing
# parity across BOTH `jq` and `python3` fallbacks, C0/NUL/ANSI smuggling
# rejection, Step 3 Tigris secret guards, dotenv secret escaping & CR/LF
# rejection, CLI input validation, and zero secret leakage (stdout/stderr/argv).
# Zero network calls, zero Fly.io account required, Bash 3.2+ compatible.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DEPLOY_SCRIPT="${REPO_ROOT}/scripts/fly-deploy.sh"

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

MOCK_BIN="${TMP_DIR}/bin"
mkdir -p "$MOCK_BIN"

cat > "${MOCK_BIN}/flyctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${MOCK_LOG:-}" ]]; then
    printf 'flyctl' >> "$MOCK_LOG"
    for arg in "$@"; do
        printf ' %s' "$arg" >> "$MOCK_LOG"
    done
    printf '\n' >> "$MOCK_LOG"
fi

if [[ -n "${MOCK_ARGV_LOG:-}" ]]; then
    printf 'flyctl' >> "$MOCK_ARGV_LOG"
    for arg in "$@"; do
        printf '\t%s' "$arg" >> "$MOCK_ARGV_LOG"
    done
    printf '\n' >> "$MOCK_ARGV_LOG"
fi

cmd1="${1:-}"
cmd2="${2:-}"

case "${cmd1}:${cmd2}" in
    config:validate)
        if [[ "${MOCK_CONFIG_VALIDATE_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_CONFIG_VALIDATE_STDERR:-Error: invalid config}" >&2
            exit "${MOCK_CONFIG_VALIDATE_EXIT}"
        fi
        printf 'Validating fly.toml\n✓ Configuration is valid\n'
        exit 0
        ;;
    auth:whoami)
        printf 'mock-user@example.test\n'
        exit 0
        ;;
    status:*)
        if [[ "${MOCK_APP_EXISTS:-true}" == "true" ]]; then
            printf 'App exists\n'
            exit 0
        fi
        exit 1
        ;;
    apps:create)
        printf 'Created app\n'
        exit 0
        ;;
    volumes:list)
        if [[ "${MOCK_VOLUMES_LIST_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_VOLUMES_LIST_STDERR:-Error: fly volumes list failed}" >&2
            exit "${MOCK_VOLUMES_LIST_EXIT}"
        fi
        if [[ -n "${MOCK_VOLUMES_LIST_FILE:-}" ]]; then
            cat "$MOCK_VOLUMES_LIST_FILE"
        else
            printf '%s' "${MOCK_VOLUMES_LIST_JSON-[]}"
        fi
        exit 0
        ;;
    volumes:create)
        if [[ "${MOCK_VOLUMES_CREATE_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_VOLUMES_CREATE_STDERR:-Error: fly volumes create failed}" >&2
            exit "${MOCK_VOLUMES_CREATE_EXIT}"
        fi
        printf 'Created volume\n'
        exit 0
        ;;
    volumes:extend)
        if [[ "${MOCK_VOLUMES_EXTEND_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_VOLUMES_EXTEND_STDERR:-Error: insufficient capacity on host}" >&2
            exit "${MOCK_VOLUMES_EXTEND_EXIT}"
        fi
        printf 'Extended volume\n'
        exit 0
        ;;
    secrets:list)
        if [[ "${MOCK_SECRETS_LIST_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_SECRETS_LIST_STDERR:-Error: fly secrets list failed}" >&2
            exit "${MOCK_SECRETS_LIST_EXIT}"
        fi
        if [[ -n "${MOCK_SECRETS_LIST_FILE:-}" ]]; then
            cat "$MOCK_SECRETS_LIST_FILE"
        else
            printf '%s' "${MOCK_SECRETS_LIST_JSON-[]}"
        fi
        exit 0
        ;;
    secrets:import)
        if [[ -n "${MOCK_SECRETS_STDIN_LOG:-}" ]]; then
            cat > "$MOCK_SECRETS_STDIN_LOG"
        else
            cat >/dev/null
        fi
        printf 'Secrets staged\n'
        exit 0
        ;;
    storage:create)
        if [[ "${MOCK_STORAGE_CREATE_EXIT:-0}" != "0" ]]; then
            printf '%s\n' "${MOCK_STORAGE_CREATE_STDERR:-AWS_SECRET_ACCESS_KEY=should-be-redacted-from-stderr}" >&2
            exit "${MOCK_STORAGE_CREATE_EXIT}"
        fi
        printf 'BUCKET_NAME=mock-bucket\nAWS_SECRET_ACCESS_KEY=should-be-suppressed\n'
        exit 0
        ;;
    deploy:*)
        printf 'Deployed successfully\n'
        exit 0
        ;;
    *)
        printf 'Unexpected mock flyctl command: %s\n' "$*" >&2
        exit 99
        ;;
esac
EOF
chmod +x "${MOCK_BIN}/flyctl"
ln -s "${MOCK_BIN}/flyctl" "${MOCK_BIN}/fly"

cat > "${MOCK_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ -n "${MOCK_LOG:-}" ]]; then
    printf 'curl %s\n' "$*" >> "$MOCK_LOG"
fi
printf '{"status":"ok","version":"0.1.0","blob_backend":"local_fs","email_provider":"noop","pq_kem":"ML-KEM-1024+X25519","pq_sig":"ML-DSA-65","fly_region":"ams"}\n'
EOF
chmod +x "${MOCK_BIN}/curl"

PASS_COUNT=0
FAIL_COUNT=0
CASE_SEQ=0
LAST_EXIT=0
LAST_STDOUT=""
LAST_STDERR=""
LAST_LOG=""
LAST_ARGV_LOG=""
LAST_SECRETS_STDIN=""
LAST_SECRET_LEAKED="false"

SECRET_GOOGLE_ID="test-google-client-id-88412"
SECRET_GOOGLE_VAL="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21"
SECRET_FLY_TOKEN="FlyV1-mock-secret-token-77321"

run_case() {
    local case_name="$1"
    shift

    CASE_SEQ=$((CASE_SEQ + 1))
    local case_dir="${TMP_DIR}/case_${CASE_SEQ}"
    mkdir -p "$case_dir"
    local out_file="${case_dir}/stdout"
    local err_file="${case_dir}/stderr"
    local log_file="${case_dir}/mock.log"
    local argv_file="${case_dir}/mock.argv"
    local secrets_file="${case_dir}/secrets.stdin"
    : > "$log_file"
    : > "$argv_file"
    : > "$secrets_file"

    local run_path="${MOCK_BIN}:${PATH}"
    if [[ "${TEST_NO_JQ:-false}" == "true" ]]; then
        # Build a clean bin dir containing real python3 + basic tools but NO jq
        local nojq_bin="${case_dir}/nojq_bin"
        mkdir -p "$nojq_bin"
        local py_bin
        py_bin="$(python3 -c 'import sys; print(sys.executable)' 2>/dev/null || type -P python3 || true)"
        if [[ -z "$py_bin" || ! -x "$py_bin" ]]; then
            printf '[FAIL] %s: could not locate executable python3 binary\n' "$case_name" >&2
            FAIL_COUNT=$((FAIL_COUNT + 1))
            return 0
        fi
        ln -s "$py_bin" "${nojq_bin}/python3"
        local tool tpath
        for tool in bash sh grep sed awk cat tr mkdir rm chmod dirname basename env seq sleep cut; do
            tpath="$(type -P "$tool" 2>/dev/null || true)"
            if [[ -n "$tpath" && ! -e "${nojq_bin}/${tool}" ]]; then
                ln -s "$tpath" "${nojq_bin}/${tool}"
            fi
        done
        run_path="${MOCK_BIN}:${nojq_bin}"
    fi

    local test_google_id="${TEST_GOOGLE_CLIENT_ID-$SECRET_GOOGLE_ID}"
    local test_google_secret="${TEST_GOOGLE_CLIENT_SECRET-$SECRET_GOOGLE_VAL}"
    local test_admin_emails="${TEST_ADMIN_EMAILS-}"

    LAST_EXIT=0
    LAST_SECRET_LEAKED="false"
    (
        # Isolate from ambient FLY_* / DISTRIBUK_* variables in caller shell
        local _v
        for _v in $(compgen -e); do
            case "$_v" in
                FLY_*|DISTRIBUK_*) unset "$_v" ;;
            esac
        done
        export PATH="$run_path"
        export MOCK_LOG="$log_file"
        export MOCK_ARGV_LOG="$argv_file"
        export MOCK_SECRETS_STDIN_LOG="$secrets_file"
        export FLY_API_TOKEN="$SECRET_FLY_TOKEN"
        export DISTRIBUK_GOOGLE_CLIENT_ID="$test_google_id"
        export DISTRIBUK_GOOGLE_CLIENT_SECRET="$test_google_secret"
        if [[ -n "$test_admin_emails" ]]; then
            export DISTRIBUK_ADMIN_EMAILS="$test_admin_emails"
        fi
        bash "$DEPLOY_SCRIPT" "$@"
    ) >"$out_file" 2>"$err_file" || LAST_EXIT=$?

    LAST_STDOUT="$(cat "$out_file")"
    LAST_STDERR="$(cat "$err_file")"
    LAST_LOG="$(cat "$log_file")"
    LAST_ARGV_LOG="$(cat "$argv_file")"
    LAST_SECRETS_STDIN="$(cat "$secrets_file")"

    # Global invariant: secrets must NEVER leak into stdout, stderr, or CLI argv logs
    local combined_surface="${LAST_STDOUT}"$'\n'"${LAST_STDERR}"$'\n'"${LAST_LOG}"$'\n'"${LAST_ARGV_LOG}"
    local sec
    for sec in "$test_google_secret" "$test_google_id" "$SECRET_FLY_TOKEN"; do
        if [[ -n "$sec" ]] && grep -Fq -- "$sec" <<< "$combined_surface"; then
            LAST_SECRET_LEAKED="true"
            fail_case "$case_name" "SECRET LEAKED into stdout/stderr/CLI argv!"
            return 0
        fi
    done
}

fail_case() {
    local case_name="$1"
    local reason="$2"
    printf '[FAIL] %s: %s\n' "$case_name" "$reason" >&2
    printf '  exit=%s\n' "$LAST_EXIT" >&2
    printf '  stdout:\n%s\n' "$LAST_STDOUT" >&2
    printf '  stderr:\n%s\n' "$LAST_STDERR" >&2
    printf '  mock_log:\n%s\n' "$LAST_LOG" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

pass_case() {
    local case_name="$1"
    if [[ "$LAST_SECRET_LEAKED" == "true" ]]; then
        return 0
    fi
    printf '[PASS] %s\n' "$case_name"
    PASS_COUNT=$((PASS_COUNT + 1))
}

assert_eq() {
    local actual="$1"
    local expected="$2"
    local msg="$3"
    if [[ "$actual" != "$expected" ]]; then
        printf '%s (expected=%s actual=%s)' "$msg" "$expected" "$actual"
        return 1
    fi
}

assert_contains() {
    local haystack="$1"
    local needle="$2"
    local msg="$3"
    if ! grep -Fq -- "$needle" <<< "$haystack"; then
        printf '%s (missing: %s)' "$msg" "$needle"
        return 1
    fi
}

assert_not_contains() {
    local haystack="$1"
    local needle="$2"
    local msg="$3"
    if grep -Fq -- "$needle" <<< "$haystack"; then
        printf '%s (unexpected: %s)' "$msg" "$needle"
        return 1
    fi
}

assert_order() {
    local haystack="$1"
    local first="$2"
    local second="$3"
    local msg="$4"
    local line1 line2
    line1="$(grep -Fn -m 1 -- "$first" <<< "$haystack" | cut -d: -f1 || true)"
    line2="$(grep -Fn -m 1 -- "$second" <<< "$haystack" | cut -d: -f1 || true)"
    if [[ -z "$line1" || -z "$line2" || "$line1" -ge "$line2" ]]; then
        printf '%s (line1=%s line2=%s)' "$msg" "${line1:-none}" "${line2:-none}"
        return 1
    fi
}

# ------------------------------------------------------------------------------
# T01: Fresh deploy (empty [] and null JSON)
# ------------------------------------------------------------------------------
t01_fresh_empty() {
    local name="T01a: Fresh deploy (empty [] JSON) creates volume"
    MOCK_VOLUMES_LIST_JSON='[]' run_case "$name" --app test-app --region ams --volume-gb 5
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_ARGV_LOG" $'flyctl\tvolumes\tlist\t--app\ttest-app\t--json' "volumes list exact argv")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_ARGV_LOG" $'flyctl\tvolumes\tcreate\tdistribuk_data\t--app\ttest-app\t--region\tams\t--size\t5\t--yes' "volumes create exact argv")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_order "$LAST_LOG" "flyctl volumes create" "flyctl deploy" "create before deploy")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "curl " "health check")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t01_fresh_null() {
    local name="T01b: Fresh deploy (null JSON) creates volume"
    MOCK_VOLUMES_LIST_JSON='null' run_case "$name" --app test-app --region ams --volume-gb 3
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_ARGV_LOG" $'flyctl\tvolumes\tcreate\tdistribuk_data\t--app\ttest-app\t--region\tams\t--size\t3\t--yes' "volumes create exact argv")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T02: Redeploy with same size (5 == 5)
# ------------------------------------------------------------------------------
t02_same_size() {
    local name="T02: Redeploy with same size (5 == 5) skips create and extend"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":"m_1","encrypted":true,"host_status":"ok"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 5
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDOUT" "already exists at 5 GB; no resize needed" "no-op message")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl deploy" "deploy runs")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T03: Redeploy with larger size (5 -> 10) extends in-place before deploy
# ------------------------------------------------------------------------------
t03_grow_volume() {
    local name="T03: Redeploy with larger size (5 -> 10) extends in-place before deploy"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":"m_1","encrypted":true}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_ARGV_LOG" $'flyctl\tvolumes\textend\tvol_111\t--app\ttest-app\t--size\t10\t--yes' "extend exact argv")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_order "$LAST_LOG" "flyctl volumes extend vol_111" "flyctl deploy" "extend before deploy")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDOUT" "from 5 GB to 10 GB" "grow log")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T04: Redeploy with smaller size (10 -> 1, e.g. GH Actions default)
# ------------------------------------------------------------------------------
t04_smaller_size_shrink_guard() {
    local name="T04: Redeploy with smaller size (10 -> 1) warns and keeps 10 GB"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":10,"state":"created","attached_machine_id":"m_1","encrypted":true}]' \
        run_case "$name" --app test-app --region ams --volume-gb 1
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes destroy" "no destroy")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "[WARN]" "warning emitted")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "cannot be shrunk" "shrink message")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "keeping existing 10 GB" "keeps 10 GB")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl deploy" "deploy still proceeds")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T05: Destroyed / pending_destroy / destroying volumes
# ------------------------------------------------------------------------------
t05a_destroyed_only() {
    local name="T05a: Destroyed/pending_destroy/destroying volumes ignored -> creates fresh"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_d1","name":"distribuk_data","region":"ams","size_gb":5,"state":"destroyed"},{"id":"vol_d2","name":"distribuk_data","region":"ams","size_gb":10,"state":"pending_destroy"},{"id":"vol_d3","name":"distribuk_data","region":"ams","size_gb":10,"state":"destroying"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 3
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes create distribuk_data --app test-app --region ams --size 3 --yes" "creates fresh")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t05b_destroyed_plus_active() {
    local name="T05b: Destroyed volume + active volume -> extends only active volume"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_old","name":"distribuk_data","region":"ams","size_gb":20,"state":"destroyed"},{"id":"vol_live","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_live --app test-app --size 10 --yes" "extends live")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "vol_old" "ignores destroyed")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T06: Other-named volumes (including substring/prefix traps)
# ------------------------------------------------------------------------------
t06a_other_named_only() {
    local name="T06a: Other-named & prefix-trap volumes ignored -> creates distribuk_data"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_o1","name":"other_vol","region":"ams","size_gb":20,"state":"created"},{"id":"vol_o2","name":"distribuk_data_backup","region":"ams","size_gb":20,"state":"created"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 5
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes create distribuk_data --app test-app --region ams --size 5 --yes" "creates distribuk_data")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t06b_other_plus_target() {
    local name="T06b: Other-named volume + distribuk_data -> extends only distribuk_data"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_other","name":"other_vol","region":"ams","size_gb":50,"state":"created"},{"id":"vol_real","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_real --app test-app --size 10 --yes" "extends real")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "vol_other" "ignores other")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T07: Single unattached volume & duplicate active volumes fail-fast
# ------------------------------------------------------------------------------
t07a_single_unattached() {
    local name="T07a: Single active unattached volume reused and extended"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_unatt","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":null,"encrypted":true}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDOUT" "unattached volume" "logs unattached reuse")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_unatt --app test-app --size 10 --yes" "extends unattached")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t07b_duplicate_attached_and_unattached() {
    local name="T07b: Duplicate active volumes (1 attached + 1 unattached + host_status) fails fast"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_a","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":"","attached_alloc_id":"alloc_1","host_status":"ok"},{"id":"vol_b","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":"","host_status":"unreachable"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "vol_a" "lists vol_a")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "ATTACHED: alloc_1" "empty attached_machine_id falls back to attached_alloc_id")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "vol_b" "lists vol_b")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "UNATTACHED" "shows unattached")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "host_status=unreachable" "shows host_status")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "secrets import" "no secrets import")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t07c_duplicate_two_attached() {
    local name="T07c: Duplicate active volumes (2 attached) fails fast"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_a","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":"m_1"},{"id":"vol_b","name":"distribuk_data","region":"fra","size_gb":5,"state":"created","attached_machine_id":"m_2"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "vol_a" "lists vol_a")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "vol_b" "lists vol_b")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T08: Region mismatch fails fast
# ------------------------------------------------------------------------------
t08_region_mismatch() {
    local name="T08: Region mismatch (vol in fra, deploy --region ams) fails fast"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_fra","name":"distribuk_data","region":"fra","size_gb":5,"state":"created","attached_machine_id":"m_fra"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "Region mismatch" "region mismatch error")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "vol_fra" "names volume")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "--region fra" "suggests --region fra")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T09: API failures, invalid JSON, adversarial/malformed entries (BOTH jq & python3!)
# ------------------------------------------------------------------------------
t09a_volumes_list_api_failure() {
    local name="T09a: fly volumes list non-zero exit fails fast (never creates duplicate)"
    MOCK_VOLUMES_LIST_EXIT=1 MOCK_VOLUMES_LIST_STDERR="Error: API 503" MOCK_VOLUMES_LIST_JSON="" \
        run_case "$name" --app test-app --region ams --volume-gb 5
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "Failed to query Fly Volumes" "error message")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "NEVER creates volume")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

run_invalid_and_adversarial_volume_matrix() {
    local mode="$1" # jq | python3
    local no_jq="false"
    if [[ "$mode" == "python3" ]]; then
        no_jq="true"
    fi

    local payload label
    for label in empty not_json object html multi_doc non_obj_elem null_elem nan_const; do
        case "$label" in
            empty) payload="" ;;
            not_json) payload="not json at all" ;;
            object) payload='{"error":"unauthorized"}' ;;
            html) payload='<html>502 Bad Gateway</html>' ;;
            multi_doc) payload='[][]' ;;
            non_obj_elem) payload='[123]' ;;
            null_elem) payload='[null]' ;;
            nan_const) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":NaN,"state":"created"}]' ;;
        esac
        local name="T09b[${mode}](${label}): Invalid volumes JSON fails fast"
        TEST_NO_JQ="$no_jq" MOCK_VOLUMES_LIST_JSON="$payload" \
            run_case "$name" --app test-app --region ams --volume-gb 5
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done

    for label in \
        all_empty_match \
        partial_unreachable \
        empty_id \
        flag_id \
        null_size \
        bool_size \
        str_size \
        float_size \
        sci_size \
        zero_size \
        neg_size \
        huge_size \
        pipe_inject \
        nul_state \
        nul_id \
        nul_pipe \
        ansi_id \
        newline_id \
        non_str_name \
        non_str_machine \
        non_bool_enc \
        kelvin_region; do
        case "$label" in
            all_empty_match) payload='[{"name":"distribuk_data"}]' ;;
            partial_unreachable) payload='[{"name":"distribuk_data","host_status":"unreachable"}]' ;;
            empty_id) payload='[{"id":"","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            flag_id) payload='[{"id":"--all","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            null_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":null,"state":"created"}]' ;;
            bool_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":true,"state":"created"}]' ;;
            str_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":"5","state":"created"}]' ;;
            float_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":5.5,"state":"created"}]' ;;
            sci_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":1e2,"state":"created"}]' ;;
            zero_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":0,"state":"created"}]' ;;
            neg_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":-5,"state":"created"}]' ;;
            huge_size) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":100000,"state":"created"}]' ;;
            pipe_inject) payload='[{"id":"vol_1|99","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            nul_state) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":5,"state":"destr\u0000oyed"}]' ;;
            nul_id) payload='[{"id":"vol_1\u0000","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            nul_pipe) payload='[{"id":"vol_1\u0000|99","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            ansi_id) payload='[{"id":"vol_1\u001b[31m","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            newline_id) payload='[{"id":"vol_1\nvol_2|5|ams|created|||","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' ;;
            non_str_name) payload='[{"name":false,"Name":"distribuk_data","id":"vol_1","region":"ams","size_gb":5,"state":"created"}]' ;;
            non_str_machine) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","attached_machine_id":0}]' ;;
            non_bool_enc) payload='[{"id":"vol_1","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","encrypted":"yes"}]' ;;
            kelvin_region) payload='[{"id":"vol_1","name":"distribuk_data","region":"h\u212ag","size_gb":5,"state":"created"}]' ;;
        esac
        local name="T09c[${mode}](${label}): Adversarial volume entry rejected"
        TEST_NO_JQ="$no_jq" MOCK_VOLUMES_LIST_JSON="$payload" \
            run_case "$name" --app test-app --region ams --volume-gb 10
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done
}

# ------------------------------------------------------------------------------
# T10: fly volumes extend failure (host out of capacity)
# ------------------------------------------------------------------------------
t10_extend_failure() {
    local name="T10: fly volumes extend failure stops deploy with recovery guidance"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
    MOCK_VOLUMES_EXTEND_EXIT=1 \
    MOCK_VOLUMES_EXTEND_STDERR="Error: insufficient capacity on host" \
        run_case "$name" --app test-app --region ams --volume-gb 50
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_111 --app test-app --size 50 --yes" "attempted extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "volume was NOT resized" "explicit not resized")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "master.key.json" "master key backup guidance")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "snapshots create" "snapshot recovery guidance")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "secrets import" "no secrets import")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T11: CamelCase/PascalCase parity, null-fallback parity, states, host_status, encrypted
# ------------------------------------------------------------------------------
t11a_camelcase_grow() {
    local name="T11a(grow): PascalCase JSON fields (ID/Name/Region/SizeGb/State) grow"
    MOCK_VOLUMES_LIST_JSON='[{"ID":"vol_cc1","Name":"distribuk_data","Region":"AMS","SizeGb":5,"State":"CREATED","AttachedMachineID":"m_1","Encrypted":true}]' \
        run_case "$name" --app test-app --region ams --volume-gb 12
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_cc1 --app test-app --size 12 --yes" "extends vol_cc1")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t11a_camelcase_shrink() {
    local name="T11a(shrink): PascalCase JSON (SizeGB) + null-fallback parity keeps existing size"
    MOCK_VOLUMES_LIST_JSON='[{"ID":"vol_cc2","Name":"distribuk_data","Region":"ams","size_gb":null,"SizeGB":8,"State":"created","AttachedMachineId":"m_1","encrypted":null,"Encrypted":false}]' \
        run_case "$name" --app test-app --region ams --volume-gb 1
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "keeping existing 8 GB" "keeps 8 GB")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "encrypted=false" "null encrypted falls back to Encrypted=false")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t11b_hydrating() {
    local name="T11b(hydrating): Transitional volume state fails fast (even with null size_gb)"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_h1","name":"distribuk_data","region":"ams","size_gb":null,"state":"hydrating"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "transitional state 'hydrating'" "diagnostic shows transitional state")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t11b_unreachable_and_unknown_host() {
    local status
    for status in unreachable unknown; do
        local name="T11b(host_status=${status}): Unhealthy host fails fast with clear diagnostic"
        MOCK_VOLUMES_LIST_JSON="[{\"id\":\"vol_u1\",\"name\":\"distribuk_data\",\"region\":\"ams\",\"size_gb\":null,\"state\":\"created\",\"host_status\":\"${status}\"}]" \
            run_case "$name" --app test-app --region ams --volume-gb 10
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_contains "$LAST_STDERR" "host_status='${status}'" "host_status error")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done
}

t11c_unencrypted_warning() {
    local name="T11c: Unencrypted volume emits warning but preserves data and deploys"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_unenc","name":"distribuk_data","region":"ams","size_gb":5,"state":"created","encrypted":false}]' \
        run_case "$name" --app test-app --region ams --volume-gb 5
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "encrypted=false" "unencrypted warning")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl deploy" "deploys")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T12: CLI validation (--volume-gb, --compliance-jurisdiction, --org, URLs)
# ------------------------------------------------------------------------------
t12_volume_gb_validation() {
    local bad
    for bad in "0" "-1" "501" "10gb" "abc" "" "01" "1.5" "18446744073709551626"; do
        local name="T12(invalid=${bad:-empty}): Rejects invalid --volume-gb"
        run_case "$name" --dry-run --app test-app --region ams --volume-gb "$bad"
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_contains "$LAST_STDERR" "Invalid --volume-gb" "invalid message")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_eq "$LAST_LOG" "" "zero flyctl calls")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done

    local name="T12(missing): Rejects trailing --volume-gb without value"
    run_case "$name" --dry-run --app test-app --region ams --volume-gb
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_STDERR" "Missing value for option: --volume-gb" "missing value msg")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi

    local good
    for good in "1" "500"; do
        name="T12(valid=${good}): Accepts boundary --volume-gb"
        run_case "$name" --dry-run --app test-app --region ams --volume-gb "$good"
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done
}

t12b_cli_hardening_validation() {
    local name="T12b(jurisdiction): Rejects space-separated multi-token --compliance-jurisdiction"
    run_case "$name" --dry-run --app test-app --region ams --compliance-jurisdiction "eu_eea uk"
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_STDERR" "Invalid --compliance-jurisdiction" "rejects multi-token")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi

    name="T12b(org): Rejects leading-hyphen --org"
    run_case "$name" --dry-run --app test-app --region ams --org "--bad"
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_STDERR" "Invalid --org" "rejects leading hyphen")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi

    name="T12b(url_creds): Rejects embedded credentials in --public-base-url"
    run_case "$name" --dry-run --app test-app --region ams --public-base-url "https://user:pass@example.test"
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_STDERR" "Invalid --public-base-url" "rejects embedded creds")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi
}

# ------------------------------------------------------------------------------
# T13: --dry-run safety & secret escaping / CR-LF dotenv injection rejection
# ------------------------------------------------------------------------------
t13_dry_run_safety() {
    local name="T13a: --dry-run makes zero mutations and prints volume resize policy"
    run_case "$name" --dry-run --app test-app --region ams --volume-gb 10
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDOUT" "Volume Resize Policy:" "prints policy")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDOUT" "Dry run complete. No changes were made to Fly.io." "dry run complete")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_LOG" "flyctl config validate" "validates config")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes list" "no volumes list")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes create" "no create")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "volumes extend" "no extend")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_LOG" "flyctl deploy" "no deploy")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

t13b_secrets_escaping_and_crlf_rejection() {
    local name="T13b(escape): Special chars in secrets escaped in stdin & never leaked"
    local tricky='a\b"c$HOME #comment space'
    TEST_GOOGLE_CLIENT_SECRET="$tricky" \
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 5
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_SECRETS_STDIN" 'DISTRIBUK_GOOGLE_CLIENT_SECRET="a\\b\"c\$HOME #comment space"' "escaped secret in stdin")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi

    name="T13b(newline): Rejects newline (dotenv injection) in secrets"
    local nl_secret=$'line1\nEVIL=1'
    TEST_GOOGLE_CLIENT_SECRET="$nl_secret" \
        run_case "$name" --dry-run --app test-app --region ams --volume-gb 5
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_contains "$LAST_STDERR" "newline" "rejects newline")" || { fail_case "$name" "$err"; return 0; }
        err="$(assert_eq "$LAST_LOG" "" "zero flyctl calls")" || { fail_case "$name" "$err"; return 0; }
        pass_case "$name"
    fi
}

# ------------------------------------------------------------------------------
# T14: Step 3 Tigris secrets list guards (BOTH jq & python3, incl. non-UTF-8!)
# ------------------------------------------------------------------------------
run_tigris_secrets_matrix() {
    local mode="$1" # jq | python3
    local no_jq="false"
    if [[ "$mode" == "python3" ]]; then
        no_jq="true"
    fi

    local name="T14a[${mode}]: Tigris secrets list API failure aborts"
    TEST_NO_JQ="$no_jq" \
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
    MOCK_SECRETS_LIST_EXIT=1 \
        run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; }
        if [[ -z "$err" ]]; then
            err="$(assert_not_contains "$LAST_LOG" "storage create" "no duplicate storage create")" || { fail_case "$name" "$err"; }
        fi
        [[ -z "$err" ]] && pass_case "$name"
    fi

    local label payload
    for label in empty not_json object multi_doc non_obj_elem non_str_name; do
        case "$label" in
            empty) payload="" ;;
            not_json) payload="not-json" ;;
            object) payload='{"error":"bad"}' ;;
            multi_doc) payload='[][]' ;;
            non_obj_elem) payload='[123]' ;;
            non_str_name) payload='[{"name":false,"Name":"BUCKET_NAME"}]' ;;
        esac
        name="T14b[${mode}](${label}): Invalid Tigris secrets JSON aborts (never runs storage create)"
        TEST_NO_JQ="$no_jq" \
        MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
        MOCK_SECRETS_LIST_JSON="$payload" \
            run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_LOG" "storage create" "no storage create")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done

    # Non-UTF-8 bytes in secrets list (regression guard against python3 exit-1 collision!)
    local bad_utf8_file="${TMP_DIR}/bad_utf8_${mode}.bin"
    printf '\xff\xfe[{"name":"BUCKET_NAME"}]' > "$bad_utf8_file"
    name="T14b[${mode}](non_utf8): Non-UTF-8 secrets payload aborts (never runs storage create)"
    TEST_NO_JQ="$no_jq" \
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
    MOCK_SECRETS_LIST_FILE="$bad_utf8_file" \
        run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; }
        if [[ -z "$err" ]]; then
            err="$(assert_not_contains "$LAST_LOG" "storage create" "no storage create on non-utf8")" || { fail_case "$name" "$err"; }
        fi
        [[ -z "$err" ]] && pass_case "$name"
    fi

    name="T14c[${mode}]: Tigris already attached skips storage create"
    TEST_NO_JQ="$no_jq" \
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
    MOCK_SECRETS_LIST_JSON='[{"name":"BUCKET_NAME"},{"Name":"AWS_ENDPOINT_URL_S3"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; }
        if [[ -z "$err" ]]; then
            err="$(assert_not_contains "$LAST_LOG" "storage create" "skips storage create")" || { fail_case "$name" "$err"; }
        fi
        [[ -z "$err" ]] && pass_case "$name"
    fi

    for label in empty_arr null_arr partial; do
        case "$label" in
            empty_arr) payload='[]' ;;
            null_arr) payload='null' ;;
            partial) payload='[{"name":"BUCKET_NAME"}]' ;;
        esac
        name="T14d[${mode}](${label}): Tigris missing secrets provisions bucket (redacting creds)"
        TEST_NO_JQ="$no_jq" \
        MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
        MOCK_SECRETS_LIST_JSON="$payload" \
            run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
        [[ "$LAST_SECRET_LEAKED" == "true" ]] && continue
        local err=""
        err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_contains "$LAST_LOG" "flyctl storage create --app test-app --yes" "provisions tigris")" || { fail_case "$name" "$err"; continue; }
        err="$(assert_not_contains "$LAST_STDOUT" "should-be-suppressed" "credentials redacted")" || { fail_case "$name" "$err"; continue; }
        pass_case "$name"
    done
}

t14e_storage_create_stderr_redaction() {
    local name="T14e: Tigris storage create failure redacts secrets in stderr"
    MOCK_VOLUMES_LIST_JSON='[{"id":"vol_111","name":"distribuk_data","region":"ams","size_gb":5,"state":"created"}]' \
    MOCK_SECRETS_LIST_JSON='[]' \
    MOCK_STORAGE_CREATE_EXIT=1 \
    MOCK_STORAGE_CREATE_STDERR="Error creating bucket: AWS_SECRET_ACCESS_KEY=super-secret-tigris-999" \
        run_case "$name" --app test-app --region ams --volume-gb 5 --blob-backend s3 --s3-provider tigris
    [[ "$LAST_SECRET_LEAKED" == "true" ]] && return 0
    local err=""
    err="$(assert_eq "$LAST_EXIT" "1" "exit code")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_not_contains "$LAST_STDERR" "super-secret-tigris-999" "stderr redacted")" || { fail_case "$name" "$err"; return 0; }
    err="$(assert_contains "$LAST_STDERR" "[REDACTED]" "redacted marker present")" || { fail_case "$name" "$err"; return 0; }
    pass_case "$name"
}

# ------------------------------------------------------------------------------
# T15: Python3 fallback grow/shrink/null-fallback parity check
# ------------------------------------------------------------------------------
t15_python3_grow_and_parity() {
    if ! command -v python3 >/dev/null 2>&1; then
        printf '[SKIP] T15: python3 not installed\n'
        return 0
    fi

    local name="T15a[python3]: Grow existing PascalCase volume without jq on PATH"
    TEST_NO_JQ=true \
    MOCK_VOLUMES_LIST_JSON='[{"ID":"vol_py1","Name":"distribuk_data","Region":"AMS","size_gb":null,"SizeGb":4,"State":"CREATED","AttachedMachineID":"m_py"}]' \
        run_case "$name" --app test-app --region ams --volume-gb 9
    if [[ "$LAST_SECRET_LEAKED" != "true" ]]; then
        local err=""
        err="$(assert_eq "$LAST_EXIT" "0" "exit code")" || { fail_case "$name" "$err"; }
        if [[ -z "$err" ]]; then
            err="$(assert_contains "$LAST_LOG" "flyctl volumes extend vol_py1 --app test-app --size 9 --yes" "extends via python3 parser")" || { fail_case "$name" "$err"; }
        fi
        [[ -z "$err" ]] && pass_case "$name"
    fi
}

# Execute full test matrix
t01_fresh_empty
t01_fresh_null
t02_same_size
t03_grow_volume
t04_smaller_size_shrink_guard
t05a_destroyed_only
t05b_destroyed_plus_active
t06a_other_named_only
t06b_other_plus_target
t07a_single_unattached
t07b_duplicate_attached_and_unattached
t07c_duplicate_two_attached
t08_region_mismatch
t09a_volumes_list_api_failure
if command -v jq >/dev/null 2>&1; then
    run_invalid_and_adversarial_volume_matrix "jq"
fi
if command -v python3 >/dev/null 2>&1; then
    run_invalid_and_adversarial_volume_matrix "python3"
fi
t10_extend_failure
t11a_camelcase_grow
t11a_camelcase_shrink
t11b_hydrating
t11b_unreachable_and_unknown_host
t11c_unencrypted_warning
t12_volume_gb_validation
t12b_cli_hardening_validation
t13_dry_run_safety
t13b_secrets_escaping_and_crlf_rejection
if command -v jq >/dev/null 2>&1; then
    run_tigris_secrets_matrix "jq"
fi
if command -v python3 >/dev/null 2>&1; then
    run_tigris_secrets_matrix "python3"
fi
t14e_storage_create_stderr_redaction
t15_python3_grow_and_parity

printf '\n========================================\n'
printf 'fly-deploy.sh tests: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
printf '========================================\n'

if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
