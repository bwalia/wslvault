# Kubernetes and External Secrets

This page shows how workloads in Kubernetes get their secrets from WSLVault, using the External Secrets Operator (ESO) with Kubernetes service-account login, or with a token when that is not possible. It is for platform operators who set up the integration and for teams who write `ExternalSecret` resources. To deploy WSLVault itself on Kubernetes, see [Operations](/docs/operations).

## Choose an approach

| Approach | What ESO holds | Expiry | Use when |
|---|---|---|---|
| [Kubernetes auth](#use-kubernetes-auth) (recommended) | Nothing long-lived: it logs in with a service-account token on each sync | Each login token lasts 1 hour; ESO logs in again | The workloads run in the cluster WSLVault runs in |
| [Token auth with a refresher](#use-a-token-with-a-refresher) | A WSLVault token in a Kubernetes Secret | The token stops working after 1 hour unless something replaces it | The workloads run in another cluster, or Kubernetes auth is not enabled |

There is no long-lived WSLVault token. A token from an API key login is valid for one hour, a fixed value with no setting to change it, and it cannot be renewed. A static token in an ESO `SecretStore` therefore works for an hour and then every sync fails with `401`. Use Kubernetes auth where you can.

## How ESO talks to WSLVault

ESO's `vault` provider works against WSLVault's [HashiCorp Vault KV v2 compatible API](/docs/secrets#hashicorp-vault-kv-v2-compatibility). Configure it with mount `path: kv` and `version: v2`. ESO then uses these routes:

| Route | Used for |
|---|---|
| `GET /v1/kv/data/<key>` | Reading a secret |
| `PUT /v1/auth/kubernetes/login` | Kubernetes auth login (returns the token in `auth.client_token`, as Vault does) |
| `GET /v1/auth/token/lookup-self` | Checking a token: its policies, type and expiry |
| `PUT /v1/auth/token/revoke-self` | Revoking a login token when ESO is done with it |

All four are served. `remoteRef.key` is the secret's path, such as `myapp/database`. ESO reads only; `PushSecret` does not work, because the KV v2 metadata routes it writes to are not served.

## Use Kubernetes auth

With Kubernetes auth, ESO sends a service account's token to `PUT /v1/auth/kubernetes/login` (`POST` also works). identity-service asks the Kubernetes API server to confirm it (a `TokenReview`), checks the service account against a role, and returns a one-hour WSLVault token for the role's tenant and policies.

### 1. Create a read-only policy

As a tenant administrator, create a policy that can read only what the workload needs. KV v2 reads are checked against `read` on `secret/data/<path>`:

```bash
curl -sS -X PUT "$VAULT_ADDR/v1/policies/myapp-read" \
  -H "Authorization: Bearer $VAULT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"myapp-read","rules":[{"paths":["secret/data/myapp/**"],"capabilities":["read"]}]}'
```

See [Tenants, policies and access control](/docs/tenants-and-policies) for the policy format and who may change policies.

### 2. Enable Kubernetes auth in the Helm chart

Kubernetes auth is off by default. Turn it on and declare a role for each set of service accounts:

```yaml
identityService:
  kubernetesAuth:
    enabled: true
    kubernetesHost: https://kubernetes.default.svc
    apiServer:
      # The `kubernetes` Service ClusterIP and every API server endpoint.
      cidrs: ["10.96.0.1/32", "192.0.2.10/32"]
      ports: [443, 6443]
    roles:
      acme-myapp:
        bound_service_account_namespaces: [myapp]
        bound_service_account_names: [myapp-secrets]
        tenant_id: 0193e8a0-5b7c-7d2e-9f10-2a3b4c5d6e7f
        policies: [myapp-read]
        audience: wslvault
```

| Role field | Required | Meaning |
|---|---|---|
| `bound_service_account_namespaces` | yes | Namespaces whose service accounts may use the role. `["*"]` allows any. |
| `bound_service_account_names` | yes | Service account names that may use the role. `["*"]` allows any. |
| `tenant_id` | yes | The tenant's ID (a UUID), not its slug. Every login response includes it as `tenant_id`. |
| `policies` | yes | Policy names in that tenant to put in the token. |
| `audience` | no (yes in `jwks` mode) | The service account token must be issued for this audience. Set the same value in the `SecretStore`. Without it, the API server checks the token against its own audiences, so a token valid for the API server, such as a pod's default mounted token, is accepted. Set it. |

Role names may contain letters, digits, `-`, `:` and `.`. A role with a missing or unknown field, or a `tenant_id` that is not a UUID, is skipped and identity-service logs an error naming it; the other roles keep working. The chart refuses to render with `enabled: true` and no roles.

With this enabled, the chart:

- binds identity-service's service account to `system:auth-delegator`, so it may call `TokenReview`;
- mounts a projected service-account token and the cluster CA into identity-service;
- opens identity-service's NetworkPolicy egress to the API server addresses in `apiServer.cidrs` and `apiServer.ports`. List both the `kubernetes` Service ClusterIP and the API server endpoints (`kubectl get endpointslice -n default -l kubernetes.io/service-name=kubernetes`), because depending on the CNI the policy is applied before or after the Service address is translated. The chart refuses to render with `enabled: true` and no `apiServer.cidrs` while NetworkPolicies are on (the default).

The chart sets up token review against the cluster WSLVault runs in, using identity-service's own service account. For workloads in another cluster, use [a token with a refresher](#use-a-token-with-a-refresher).

identity-service reads these settings as JSON from `VAULT_K8S_CONFIG` (`{"kubernetes_host": "...", "roles": {...}}`), which the chart renders for you. Without it, `/v1/auth/kubernetes/login` answers `404`. The variable also accepts `reviewer_token` or `reviewer_token_path`, `ca_cert_path`, `tls_skip_verify`, `validation_mode` (`token_review` or `jwks`) and `issuer` (required for `jwks`) for other set-ups, which the chart does not expose. In `jwks` mode every role also needs an `audience`: from v1.0.74, a `jwks` role without one (or with `""`) refuses every login with `403`, and identity-service logs an error naming it, at startup and at each refused login. Earlier releases accept such a role's tokens whatever audience they were issued for.

### 3. Create the service account and SecretStore

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: myapp-secrets
  namespace: myapp
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: wslvault
  namespace: myapp
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: kv
      version: v2
      auth:
        kubernetes:
          mountPath: kubernetes
          role: acme-myapp
          serviceAccountRef:
            name: myapp-secrets
            audiences:
              - wslvault
```

ESO requests a short-lived token for `myapp-secrets` with the audience `wslvault`, logs in with it, reads, then revokes the WSLVault token. The service account needs no RBAC of its own.

For a `ClusterSecretStore`, use `kind: ClusterSecretStore`, drop `metadata.namespace`, and add `namespace: myapp` under `serviceAccountRef`.

The examples use the `external-secrets.io/v1` API. Older ESO releases use `external-secrets.io/v1beta1` with the same fields.

### 4. Create an ExternalSecret

Pick individual keys:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: myapp-database
  namespace: myapp
spec:
  refreshInterval: 15m
  secretStoreRef:
    kind: SecretStore
    name: wslvault
  target:
    name: myapp-database
  data:
    - secretKey: DB_USERNAME
      remoteRef:
        key: myapp/database
        property: username
    - secretKey: DB_PASSWORD
      remoteRef:
        key: myapp/database
        property: password
```

Or copy every key of a secret:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: myapp-config
  namespace: myapp
spec:
  refreshInterval: 15m
  secretStoreRef:
    kind: SecretStore
    name: wslvault
  target:
    name: myapp-config
  dataFrom:
    - extract:
        key: myapp/config
```

The secret must hold a JSON object, as it does when written through the CLI, the SDKs or `/v1/kv/data`. See [Paths and values](/docs/secrets#paths-and-values).

## Use a token with a refresher

When Kubernetes auth is not available, give ESO a token in a Kubernetes Secret and replace that token before it expires.

### 1. Create a dedicated API key

Create an API key in the tenant for this purpose only, for example `eso-myapp`:

- attach only a read-only policy such as `myapp-read` above;
- do not require MFA on it, because a refresher cannot answer a TOTP challenge.

See [Authentication](/docs/authentication) for creating API keys. The API key is the long-lived credential here, so store it where only the refresher can read it, never in the namespace ESO reads from if you can avoid it.

### 2. Exchange it for a token on a schedule

Run this every 30 minutes, from a Kubernetes `CronJob` or from CI, with an image that has `curl`, `jq` and `kubectl` and a service account allowed to update the one Secret:

```bash
#!/usr/bin/env bash
set -euo pipefail

# WSLVAULT_API_KEY comes from a Secret mounted into the job.
TOKEN=$(jq -n --arg k "$WSLVAULT_API_KEY" '{api_key: $k}' \
  | curl -sS --fail -X POST "$VAULT_ADDR/v1/auth/api-key" \
      -H "Content-Type: application/json" -d @- \
  | jq -er .token)

printf '%s' "$TOKEN" \
  | kubectl -n myapp create secret generic wslvault-token \
      --from-file=token=/dev/stdin --dry-run=client -o yaml \
  | kubectl apply -f -
```

The login response looks like this:

```json
{
  "token": "eyJhbGciOiJFZERTQSIs...",
  "expires_at": "2026-12-17T11:30:00Z",
  "tenant_id": "0193e8a0-5b7c-7d2e-9f10-2a3b4c5d6e7f",
  "policies": ["myapp-read"]
}
```

### 3. Point the SecretStore at the Secret

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: wslvault
  namespace: myapp
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: kv
      version: v2
      auth:
        tokenSecretRef:
          name: wslvault-token
          key: token
```

ESO checks the token with `lookup-self`, which reports its remaining lifetime. If the refresher stops, syncs start failing with `401` within the hour; alert on the `ExternalSecret` status. Revoking the API key ends the tokens issued from it on their next request.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Login answers `403` | The role does not exist, the service account or namespace is not bound to it, the audience does not match, the token is invalid, or (in `jwks` mode) the role has no `audience`. The answer is the same for each on purpose; identity-service's log says which. |
| Login answers `502` (`token_review_failed`) | identity-service could not complete the `TokenReview`. Check `apiServer.cidrs` and `apiServer.ports`. |
| Login answers `502` (`jwks_fetch_failed`) | In `jwks` mode, the cluster's OIDC keys could not be fetched. |
| Login answers `400` (`invalid_role_name`) | The role name has characters other than letters, digits, `-`, `:` and `.`. |
| Login answers `404` | Kubernetes auth is not enabled, or `VAULT_K8S_CONFIG` could not be loaded (for example `jwks` mode without `issuer`); identity-service logs why at startup. |
| Read answers `403` | The token's policies do not grant `read` on `secret/data/<key>`. |
| Read answers `404` | No secret at that path. `remoteRef.key` is the secret's path, such as `myapp/database`. |
| Syncs fail with `401` about an hour after setup | A static token expired. Use Kubernetes auth, or run the refresher. |
| `PushSecret` fails | Not supported (see [How ESO talks to WSLVault](#how-eso-talks-to-wslvault)). |

## Agent proxy

WSLVault also ships `agent-proxy`, a proxy that attaches API credentials stored in WSLVault to outbound requests from workloads such as AI agents, so the workload never holds the credential. It is part of the Helm chart, off by default (`agentProxy.enabled: false`), and requires Kubernetes auth. It does not check token revocation, so a revoked token keeps working through it until it expires (at most an hour). See [docs/agent-proxy.md](https://github.com/bwalia/wslvault/blob/main/docs/agent-proxy.md) for its design, configuration and limits.

## Limitations

- Kubernetes auth through the Helm chart covers only the cluster WSLVault runs in.
- Tokens are valid for one hour and are not renewable; there is no long-lived token.
- ESO can read but not write (`PushSecret`), and cannot list or delete through the KV v2 API.
