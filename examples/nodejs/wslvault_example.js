#!/usr/bin/env node
// WSLVault Secret Lifecycle Example — Node.js (built-in fetch, Node 18+)
//
// Shows the full flow:
//   0. Exchange an API key for a short-lived JWT via /v1/auth/api-key
//   1. Write a secret (base64-encoded payload)
//   2. Read the secret back and decode it
//   3. List secrets
//   4. Read a specific version
//   5. Soft-delete a version
//
// The tenant, principal and policies all come from the signed token; services
// ignore X-Tenant-Id / X-Policies headers.
//
// Usage:
//   VAULT_ADDR=http://localhost:8081 \
//   VAULT_IDENTITY_ADDR=http://localhost:18082 \
//   VAULT_API_KEY=wslv_... \
//   node wslvault_example.js

'use strict';

const VAULT_ADDR = process.env.VAULT_ADDR ?? 'http://localhost:8081';
const VAULT_IDENTITY_ADDR = process.env.VAULT_IDENTITY_ADDR ?? 'http://localhost:18082';
const VAULT_API_KEY = process.env.VAULT_API_KEY;

const SECRET_PATH = 'demo/nodejs/api-key';

/** Exchange a raw API key for a short-lived JWT. */
async function authenticate(apiKey) {
  const resp = await fetch(`${VAULT_IDENTITY_ADDR}/v1/auth/api-key`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ api_key: apiKey }),
  });
  await assertOk(resp, 'API key login');
  const body = await resp.json();
  if (!body.token) {
    // Keys with MFA enabled answer with a challenge instead of a token.
    throw new Error('API key login returned no token (MFA required?)');
  }
  return body.token;
}

/** Throw a descriptive error when the HTTP response signals failure. */
async function assertOk(resp, context) {
  if (!resp.ok) {
    const body = await resp.text();
    throw new Error(`${context}: HTTP ${resp.status} — ${body}`);
  }
  return resp;
}

async function main() {
  if (!VAULT_API_KEY) throw new Error('set VAULT_API_KEY to a wslv_... API key');

  // ── 0. Log in ──────────────────────────────────────────────────────────────
  console.log('==> 0. Exchanging API key for JWT...');
  const token = await authenticate(VAULT_API_KEY);
  const vaultHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${token}`,
  };

  // ── 1. Write a secret ──────────────────────────────────────────────────────
  console.log(`==> 1. Writing secret to '${SECRET_PATH}'...`);
  const secretPayload = { api_key: 'sk-1234567890abcdef', service: 'openai', tier: 'premium' };
  // WSLVault stores opaque bytes — base64-encode the JSON payload.
  const data = Buffer.from(JSON.stringify(secretPayload)).toString('base64');

  const writeResp = await fetch(`${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}`, {
    method: 'POST',
    headers: vaultHeaders,
    body: JSON.stringify({ data }),
  });
  await assertOk(writeResp, 'write secret');
  const writeBody = await writeResp.json();
  console.log(`    secret_id=${writeBody.secret_id}  version=${writeBody.version}`);
  const version = writeBody.version;

  // ── 2. Read the secret back ────────────────────────────────────────────────
  console.log(`\n==> 2. Reading secret from '${SECRET_PATH}'...`);
  const readResp = await fetch(`${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}`, {
    headers: vaultHeaders,
  });
  await assertOk(readResp, 'read secret');
  const readBody = await readResp.json();
  const decoded = JSON.parse(Buffer.from(readBody.data, 'base64').toString('utf-8'));
  console.log('    Decoded:', decoded);

  // ── 3. List secrets ────────────────────────────────────────────────────────
  console.log('\n==> 3. Listing secrets...');
  const listResp = await fetch(`${VAULT_ADDR}/v1/secret/list`, { headers: vaultHeaders });
  await assertOk(listResp, 'list secrets');
  console.log('    Secrets:', await listResp.json());

  // ── 4. Read a specific version ─────────────────────────────────────────────
  console.log(`\n==> 4. Reading version ${version} explicitly...`);
  const verResp = await fetch(
    `${VAULT_ADDR}/v1/secret/data/${SECRET_PATH}?version=${version}`,
    { headers: vaultHeaders },
  );
  await assertOk(verResp, 'read version');
  const verBody = await verResp.json();
  console.log(`    version=${verBody.version}  created_at=${verBody.created_at}`);

  // ── 5. Soft-delete the version ─────────────────────────────────────────────
  console.log(`\n==> 5. Soft-deleting version ${version}...`);
  const delResp = await fetch(`${VAULT_ADDR}/v1/secret/delete/${SECRET_PATH}`, {
    method: 'POST',
    headers: vaultHeaders,
    body: JSON.stringify({ versions: [version] }),
  });
  await assertOk(delResp, 'delete secret');
  console.log('    Deleted (soft — no longer readable; kept until destroyed).');

  console.log('\nDone! All WSLVault operations completed successfully.');
}

main().catch((err) => {
  console.error('Error:', err.message);
  process.exit(1);
});
