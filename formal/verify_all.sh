#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VERUS_BIN="${VERUS_BIN:-${REPO_ROOT}/.tools/verus/verus}"

if [[ ! -x "${VERUS_BIN}" ]]; then
    echo "ERROR: Verus binary not found or not executable at: ${VERUS_BIN}" >&2
    exit 1
fi

echo "=== Distribuk Formal Verification Suite (Verus --no-cheating) ==="
"${VERUS_BIN}" --version
echo ""

PROOFS=(
    "${SCRIPT_DIR}/expiration_and_access.rs"
    "${SCRIPT_DIR}/otp_access.rs"
    "${SCRIPT_DIR}/quota_enforcement.rs"
    "${SCRIPT_DIR}/audit_chain.rs"
    "${SCRIPT_DIR}/compliance_and_consent.rs"
    "${SCRIPT_DIR}/asset_preview.rs"
)

for proof_file in "${PROOFS[@]}"; do
    echo ">>> Verifying $(basename "${proof_file}") ..."
    "${VERUS_BIN}" --no-cheating "${proof_file}"
done

echo ""
echo "=== ALL ${#PROOFS[@]} FORMAL PROOF MODULES VERIFIED WITH 0 ERRORS (--no-cheating) ==="
