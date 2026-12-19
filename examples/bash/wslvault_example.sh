#!/usr/bin/env bash
# WSLVault Secret Lifecycle Example — bash + curl
#
# Shows the full flow:
#   0. Exchange an API key for a short-lived JWT
#   1. Write a secret (base64-encode the payload)
#   2. Read the secret back and decode it
#   3. List secrets
#   4. Read a specific version
#   5. Soft-delete a version
#
# The tenant, principal and policies all come from the signed token; services
# ignore X-Tenant-Id / X-Policies headers.
#
# Usage:
#   export VAULT_ADDR=http://localhost:8081
#   export VAULT_IDENTITY_ADDR=http://localhost:18082
#   export VAULT_API_KEY=wslv_...
#   ./wslvault_example.sh
#
# Prerequisites: curl, jq

set -euo pipefail

VAULT_ADDR="${VAULT_ADDR:-http://localhost:8081}"
VAULT_IDENTITY_ADDR="${VAULT_IDENTITY_ADDR:-http://localhost:18082}"
: "${VAULT_API_KEY:?set VAULT_API_KEY to a wslv_... API key}"

SECRET_PATH="demo/bash/db-password"

# ── 0. Exchange the API key for a short-lived JWT ─────────────────────────────
echo "==> 0. Exchanging API key for JWT..."
JWT=$(jq -n --arg k "${VAULT_API_KEY}" '{api_key: $k}' \
  | curl -s -f -X POST "${VAULT_IDENTITY_ADDR}/v1/auth/api-key" \
      -H "Content-Type: application/json" -d @- \
  | jq -r '.token // empty')
if [[ -z "${JWT}" ]]; then
  # Keys with MFA enabled answer with a challenge instead of a token.
  echo "API key login returned no token (MFA required?)" >&2
  exit 1
fi
vault_headers=(-H "Authorization: Bearer ${JWT}")

# ── 1. Write a secret (base64-encode the payload) ────────────────────────────
echo "==> 1. Writing secret to '${SECRET_PATH}'..."
PAYLOAD=$(echo -n '{"username":"db_admin","password":"hunter2","host":"postgres:5432"}' | base64 | tr -d '\n')

WRITE_RESP=$(curl -s -f -X POST "${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}" \
  -H "Content-Type: application/json" \
  "${vault_headers[@]}" \
  -d "{\"data\": \"${PAYLOAD}\"}")

echo "${WRITE_RESP}" | jq .
SECRET_ID=$(echo "${WRITE_RESP}" | jq -r '.secret_id')
VERSION=$(echo "${WRITE_RESP}" | jq -r '.version')
echo "    secret_id=${SECRET_ID}  version=${VERSION}"

# ── 2. Read the secret back ───────────────────────────────────────────────────
echo ""
echo "==> 2. Reading secret from '${SECRET_PATH}'..."
READ_RESP=$(curl -s -f "${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}" \
  "${vault_headers[@]}")

echo "${READ_RESP}" | jq .
DECODED=$(echo "${READ_RESP}" | jq -r '.data' | base64 -d)
echo "    Decoded payload: ${DECODED}"

# ── 3. List secrets ───────────────────────────────────────────────────────────
echo ""
echo "==> 3. Listing secrets..."
curl -s -f "${VAULT_ADDR}/v1/secret/list" \
  "${vault_headers[@]}" | jq .

# ── 4. Read a specific version ────────────────────────────────────────────────
echo ""
echo "==> 4. Reading version ${VERSION} explicitly..."
curl -s -f "${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}?version=${VERSION}" \
  "${vault_headers[@]}" | jq '{version, created_at, data_decoded: (.data | @base64d)}'

# ── 5. Soft-delete the secret version ────────────────────────────────────────
echo ""
echo "==> 5. Soft-deleting version ${VERSION}..."
curl -s -f -X POST "${VAULT_ADDR}/v1/secret/delete/${SECRET_PATH}" \
  -H "Content-Type: application/json" \
  "${vault_headers[@]}" \
  -d "{\"versions\": [${VERSION}]}"
echo ""
echo "    Deleted (soft — no longer readable; kept until destroyed)."

echo ""
echo "Done! All WSLVault operations completed successfully."
