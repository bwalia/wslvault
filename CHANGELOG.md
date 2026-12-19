# Release notes

Notable changes to WSLVault, newest first, written for operators who deploy and upgrade it. Each entry says what changed, what you may notice, and what to do before and after upgrading.

How versions work:

- Every merge to `main` is tagged automatically as `v1.0.N`, and CI builds container images for that tag: `ghcr.io/bwalia/wslvault-<service>:v1.0.N`, mirrored to Docker Hub as `bwalia/wslvault-<service>:v1.0.N`.
- A tag deploys nothing by itself. You choose when to roll a release out.
- Each tag's [GitHub release](https://github.com/bwalia/wslvault/releases) lists the pull requests it contains. This file is the curated summary.
- Schema migrations ship inside the Helm chart and run automatically when you upgrade. They are forward-only: rolling back the images does not roll back the schema.
- **Upgrading from v1.0.34 or earlier?** Before you upgrade, read the whole v1.0.60 entry, and the upgrade notes of every later entry up to the version you are installing.

## v1.0.79 — 19 December 2026

### Security

These are identity-service's gRPC-only login methods: AWS IAM, Azure Workload Identity and OIDC ID tokens, served on its internal gRPC port. The OIDC device flow is also affected.

- An Azure login fetched the claimed Azure AD tenant's discovery document and key set before checking that the tenant was mapped. So any caller could make identity-service fetch, and cache keys, for any tenant id, without limit. An unmapped tenant is now refused before anything is fetched. ([#145](https://github.com/bwalia/wslvault/pull/145))
- An AWS IAM login forwarded the signed request to STS as given, so a request signed for another STS action ran with its signer's signature. The request must now be exactly a `GetCallerIdentity` call: a POST to the STS endpoint root, with `Content-Type: application/x-www-form-urlencoded` and the body `Action=GetCallerIdentity&Version=2011-06-15`. Framing headers that don't match the body, such as a wrong `Content-Length` or any `Transfer-Encoding`, are refused. ([#145](https://github.com/bwalia/wslvault/pull/145))
- A `GetCallerIdentity` request signed for another service could be replayed for its ~15-minute life. New, optional `VAULT_AWS_IAM_SERVER_ID_HEADER_VALUE` (HashiCorp Vault's `iam_server_id_header_value`): when set, the request must carry `X-Vault-AWS-IAM-Server-ID` with that value, named in its SigV4 `SignedHeaders`. Unset, nothing changes, and identity-service warns at startup. ([#145](https://github.com/bwalia/wslvault/pull/145))
- A refused login said which check failed. That revealed which AWS accounts and Azure AD tenants are mapped and which OIDC providers are configured, and passed back STS's error body and the providers' URLs. AWS, Azure and OIDC refusals now answer `UNAUTHENTICATED` with a fixed message: "AWS IAM authentication failed", "Azure Workload Identity authentication failed" or "OIDC authentication failed". The reason is in identity-service's log. Device flow errors keep their HTTP status and `code`, with a fixed `message`. ([#145](https://github.com/bwalia/wslvault/pull/145))

### Changed

- An AWS STS outage (unreachable, timed out, 5xx or throttled) answers `UNAVAILABLE` "AWS STS unavailable", which clients may retry. An Azure AD or OIDC provider out of reach is still refused like any other failure, so that the answer does not reveal which tenants or providers are configured. ([#145](https://github.com/bwalia/wslvault/pull/145))
- An AWS, Azure or OIDC method that is not configured answers `FAILED_PRECONDITION`. For OIDC this was `UNAVAILABLE`. ([#145](https://github.com/bwalia/wslvault/pull/145))
- A tenant map (`VAULT_AWS_ACCOUNT_TENANT_MAP`, `VAULT_AZURE_TENANT_MAP`) that is unset, not a JSON object of strings, or empty now leaves its method off, and identity-service logs an error naming the variable. Before, a malformed map was ignored silently, and every login was refused. Each entry is checked: AWS keys must be 12-digit account ids, Azure keys GUIDs, and values tenant UUIDs. A bad entry is dropped with an error, and the rest are kept. ([#145](https://github.com/bwalia/wslvault/pull/145))
- For AWS and Azure, the client's `tenant_id` is compared with the mapped tenant as a UUID, so any spelling of it (upper case, braces, `urn:`) logs in. The token and response carry the canonical, lowercase id. ([#145](https://github.com/bwalia/wslvault/pull/145))
- identity-service warns at startup when `VAULT_AWS_IAM_BOUND_ROLE_ARNS` or `VAULT_AZURE_BOUND_SUBSCRIPTION_IDS` is empty, because every identity in a mapped account or Azure AD tenant can then log in. ([#145](https://github.com/bwalia/wslvault/pull/145))

### Upgrade notes

- No migration. Only identity-service changes. The Helm chart sets none of these methods' variables, so an installation that hasn't enabled them through `extraEnv` sees no change.
- **AWS clients** must forward exactly what an AWS SDK signs for `GetCallerIdentity`, with `Content-Type` among the forwarded headers, posted to the endpoint root (`https://sts.amazonaws.com/`). A client that drops `Content-Type`, or posts to a URL with a path or query, is now refused.
- **Server ID:** roll it out to the clients first. Each must add `X-Vault-AWS-IAM-Server-ID: <value>` before signing, and forward the standard `Authorization` header unchanged. Then set `VAULT_AWS_IAM_SERVER_ID_HEADER_VALUE`.
- Anything that matched on the old, detailed refusal messages needs updating. A client that retried OIDC on `UNAVAILABLE` gets `FAILED_PRECONDITION` when OIDC is off.
- After upgrading, check identity-service's startup log for a disabled method or a dropped map entry.
- Azure accepts only v2.0 tokens (unchanged). Set `VAULT_AZURE_EXPECTED_AUDIENCE` to the app registration's client id, since the default, `api://wslvault`, matches no real token, and set `"requestedAccessTokenVersion": 2` in the app manifest.

## v1.0.78 — 18 December 2026

Deployment only: the project's own TEST, ACC and production environments now enforce the internal gRPC token. No change to the services, chart or migrations. If you have not enforced it yet, see `internalAuth.enforce` in [Operations](/docs/operations#hardening-checklist). ([#181](https://github.com/bwalia/wslvault/pull/181))

## v1.0.77 — 18 December 2026

Deployment only: the project's own INT environment enforces the internal gRPC token. No change to the services, chart or migrations; nothing to do. ([#180](https://github.com/bwalia/wslvault/pull/180))

## v1.0.76 — 17 December 2026

### Fixed

- A token signed by a key created just after a service last fetched the key set was refused with `401` (`token signed by an unknown key`) for up to 10 seconds. It happened mostly to a new tenant's first token, and to the first superuser token. A retry a few seconds later worked. A service now waits for its next fetch before refusing an unknown key: up to about 15 seconds (the 10-second minimum between fetches, plus the 5-second fetch timeout). Many requests waiting for the same key share one fetch. ([#177](https://github.com/bwalia/wslvault/pull/177))
- Requests that arrived while a fetch was running were refused at once, even when that fetch brought their key. This happened most right after a pod started. They are now answered by that fetch. ([#177](https://github.com/bwalia/wslvault/pull/177))

### Changed

- At most 64 requests per process wait for a key set fetch. Past that, a token with an unknown key is refused at once, as before, and counted in the new metric `wslvault_jwks_waits_refused_total`. ([#177](https://github.com/bwalia/wslvault/pull/177))
- pki-engine, transit-engine and policy-engine now check the token before they read the request body. A request without a valid token answers `401`, even if its body is malformed; before, a malformed body answered `400` first. Every route of these services already required a token. ([#177](https://github.com/bwalia/wslvault/pull/177))
- mcp-server now verifies the token itself before it forwards a request to the other services. Before, it only checked that a `Bearer` header was present. The other services still verify the token too, and check revocation, which mcp-server does not. ([#177](https://github.com/bwalia/wslvault/pull/177))

### Upgrade notes

- No migration and no configuration change. Pods can roll in any order. Each pod's key cache is in its own process, so old pods keep the old behaviour until they are replaced.
- A request with a token signed by a key that is not published (forged, or retired) now waits up to about 15 seconds before its `401`, instead of failing at once.
- Watch `wslvault_jwks_waits_refused_total`. It rises under a flood of forged tokens, or when more than 64 requests with new keys reach one pod at once.
- mcp-server needs `VAULT_JWKS_URL`, which the chart sets. Without the chart, also give it `VAULT_JWT_SECRET` if identity-service signs with HS256 (it does when it has no database or no crypto-service).

## v1.0.75 — 17 December 2026

Deployment only: the project's release promotion now rolls each release through its INT, TEST, ACC and production environments in turn. No change to the services, chart or migrations; nothing to do. ([#179](https://github.com/bwalia/wslvault/pull/179))

## v1.0.74 — 17 December 2026

### Security

- Kubernetes login in `jwks` mode accepted any service account token signed by the cluster, whatever audience it was issued for, when the role had no `audience`. A token issued to another service could be replayed against WSLVault. A `jwks` role must now have an `audience`. Without one, or with `"audience": ""`, its logins answer `403`, the same answer as an unknown role, and identity-service logs an error that names the role, at startup and at each refused login. Other roles keep working. ([#175](https://github.com/bwalia/wslvault/pull/175))
- In `jwks` mode, a token without `aud`, `iss` or `exp`, or whose `aud` is neither a string nor a list of strings, passed a role that pins an audience. These are now refused. OIDC ID tokens (gRPC OIDC login and the device flow) whose `aud` can't be read are refused too. ([#175](https://github.com/bwalia/wslvault/pull/175))

### Upgrade notes

- No migration. Only identity-service changes.
- **Roles the chart renders are unaffected.** The chart always uses TokenReview mode, where the Kubernetes API server checks the audience. `jwks` mode needs a hand-written `VAULT_K8S_CONFIG`.
- **If you use `jwks` mode,** give every role an `audience`, in this order:
  1. Switch the role's clients to tokens issued for that audience (the TokenRequest `audiences`, a projected volume's `audience`, or the External Secrets Operator's `serviceAccountRef.audiences`). Older releases accept any audience on such a role, so nothing breaks yet.
  2. Then add `"audience": "<audience>"` to the role and restart identity-service, which reads `VAULT_K8S_CONFIG` only at startup.

  If you set the audience first, clients still sending tokens without it are refused.
- After upgrading, check identity-service's startup log for errors naming roles without an audience.
- TokenReview roles without an `audience` still accept tokens valid for the API server itself. Set `audience` on them too; the chart's `values.yaml` now recommends it.

## v1.0.73 — 17 December 2026

### Fixed

- Reading a soft-deleted version by number (`?version=N`) returned its value. It now answers `404`, as reading a soft-deleted current version already did: on `/v1/secret/data/*` with `{"code": "not_found", …}`, and on `/v1/kv/data/*` with `{"errors": [...]}`. This also applies to the MCP `read_secret` tool with a `version`. Destroyed versions still answer `410`. ([#176](https://github.com/bwalia/wslvault/pull/176))

### Upgrade notes

- No migration and no configuration change. Only secret-engine changes.
- **There is no undelete.** Once this release is deployed, a soft-deleted version's value can't be read back through any API: not by number, and not by rollback (refused since v1.0.69). It stays in the database until it is destroyed or pruned. If you need such a value back, read it by number before you upgrade.
- Until every secret-engine pod is replaced, old pods still return a soft-deleted version when it is read by number.

## v1.0.72 — 17 December 2026

Deployment only: the DNS records and edge configuration of the project's own public hosts are now kept in Git. No change to the services, chart or migrations; nothing to do. ([#178](https://github.com/bwalia/wslvault/pull/178))

## v1.0.71 — 17 December 2026

Deployment only: adds the project's own INT environment. No change to the services, chart or migrations; nothing to do. ([#174](https://github.com/bwalia/wslvault/pull/174))

## v1.0.70 — 17 December 2026

### Security

- PKI `sign` built its certificate from the CSR: it kept the key usages and extended key usages the CSR asked for, its whole subject (such as `O=system:masters`, which Kubernetes reads as the client's groups), and subject alternative names other than DNS names and IP addresses, unchecked. A second common name, or one in another string type, also escaped the role's check. The certificate now takes only the CSR's public key: its subject is the one common name the role allows, its subject alternative names the DNS names and IP addresses the role allows, and its usages the role's `key_usages`. It is never a CA. ([#172](https://github.com/bwalia/wslvault/pull/172))
- `sign` now binds the CSR's key to the role's key type: an `ecdsa-p256` role takes only a valid P-256 key, in a CSR signed with ECDSA. Before, it signed whatever key the CSR carried, including one whose algorithm identifiers said P-256 but which held an Ed25519 or RSA key. The CSR's signature was, and still is, checked against its own key. ([#172](https://github.com/bwalia/wslvault/pull/172))
- Names with spaces, NUL bytes or empty labels passed the role's check and reached certificates. Every common name and DNS name, on `issue` and `sign`, must now be a hostname. ([#172](https://github.com/bwalia/wslvault/pull/172))
- A certificate that could not be recorded was still returned, and its serial could never be revoked. `issue` and `sign` now answer 500 and return nothing. ([#172](https://github.com/bwalia/wslvault/pull/172))

### Changed

- The hostname rule: ASCII letters, digits and hyphens, in labels of 1 to 63 characters that neither start nor end with a hyphen, 253 characters at most. Underscores and a trailing dot are refused, which is stricter than HashiCorp Vault's `enforce_hostnames` on the trailing dot. `*` may only be the whole first label, with at least two labels after it. ([#172](https://github.com/bwalia/wslvault/pull/172))
- A CSR must have exactly one common name. Extensions the CSR requests (basicConstraints, subjectKeyIdentifier and so on) are ignored rather than refused. ([#172](https://github.com/bwalia/wslvault/pull/172))
- A role created without `key_usages` now gets `server_auth` and `client_auth`; `[]` still means none. Two new values, `digital_signature` and `key_encipherment`, set the keyUsage extension. An unknown value answers 400, and the role response now includes `key_usages`. ([#172](https://github.com/bwalia/wslvault/pull/172))
- A `key_type` other than ECDSA P-256, on a CA or a role, answers 400. Before, an unknown one became `ecdsa-p256`, and `rsa-2048` and `rsa-4096` were accepted but could not generate keys. ([#172](https://github.com/bwalia/wslvault/pull/172))
- An `ip_sans` entry that is not an IP address answers 400; before, it was dropped. ([#172](https://github.com/bwalia/wslvault/pull/172))
- CA import checks the CA: one `CERTIFICATE` PEM block and nothing else; basicConstraints CA:TRUE; keyCertSign and cRLSign if it has a keyUsage; within its validity period; a PKCS#8 key; and a test certificate issued from it must chain to it and verify with its key. Each refusal answers 400 and keeps the current CA. Before, import checked only that `cert_pem` was PEM. ([#172](https://github.com/bwalia/wslvault/pull/172))
- The CRL number is the CRL's time in unix microseconds (it was always 1), and the CRL's authority key identifier is the CA certificate's own subject key identifier, so `openssl verify -crl_check` and the proxies built on it can match the CRL of an imported CA. ([#172](https://github.com/bwalia/wslvault/pull/172))

### Upgrade notes

- No migration and no configuration change. Only pki-engine changes.
- Nothing changes in where pki-engine keeps its data: it uses PostgreSQL whenever `DATABASE_URL` is set, and the chart has set it since v1.0.36.
- During the rollout, old pods still sign the old way, and the CRL number can fall back to 1 when an old pod answers.
- **Don't put `digital_signature` or `key_encipherment` on a role** until every pki-engine pod runs this release, and take them off every role before rolling pki-engine back: earlier releases read such a role as having no usages, and give its certificates no extended key usage, which leaves them good for any purpose.
- A role saved without `key_usages` by an earlier release keeps none, and its certificates stay unrestricted in purpose. Set `key_usages` on each such role and save it.
- A role saved earlier with `rsa-2048` or `rsa-4096` still loads, but cannot issue, and signs only RSA CSRs of at least its size, signed with RSA PKCS#1 v1.5 and SHA-256, SHA-384 or SHA-512. Save it again as `ecdsa-p256` to issue from it.
- Clients of `sign` get the role's usages and the common name alone, whatever their CSR asks for. Set `key_usages` on the role to what they need.
- Now refused with 400: a CSR without a common name or with more than one; names with an underscore (`_acme-challenge.example.com`) or a trailing dot; a wildcard with fewer than two labels after `*` (`*.com`); a CSR whose key is not of the role's type, such as an RSA, Ed25519 or P-384 key for a P-256 role; and CSR subject alternative names other than DNS names and IP addresses. CSRs signed with ECDSA and SHA-512, with RSA-PSS or with RSA and SHA-1, and P-256 keys in compressed form were already refused.
- A CA imported earlier whose keyUsage lacks cRLSign keeps failing every CRL request with 400, and importing one is now refused. Import a CA that allows cRLSign.

## v1.0.69 — 17 December 2026

### Fixed

- Secret rollback works. `POST /v1/secret/rollback/<path>` asked policy-engine for an action no policy can grant, so every rollback answered 403. It now needs `read` and `write` on `secret/data/<path>`, and writes the old value again as a new version through the normal write path: encrypted again, counted against the write quota, pruned to the newest 10 versions, and replicated as a write. ([#170](https://github.com/bwalia/wslvault/pull/170))
- A rollback takes an optional `cas`; without one, it checks against the version that was current when it read the old value. A destroyed version answers 410; a soft-deleted version, a rotation's pending version or a missing one answers 404. ([#170](https://github.com/bwalia/wslvault/pull/170))
- The `wslvault-secrets` agent skill sends `cas` with its rollback, and falls back to reading and writing the old value again only when the server answers 403, 405 or 501. ([#170](https://github.com/bwalia/wslvault/pull/170))

### Upgrade notes

- No migration and no configuration change. Only secret-engine changes.
- Until every secret-engine pod is replaced, a rollback that reaches an old pod still answers 403.
- A token that may read and write a secret's data can now roll it back. The tenant `default` policy grants both on `secret/**`.

## v1.0.68 — 17 December 2026

### Fixed

- In Helm, secret-engine, crypto-service, transit-engine, lease-manager, audit-service and pki-engine now get `REGION_ID` from `global.region.id`, as the other services with a database already did. Before, secret and data-key events named their region `default`, so when both regions wrote a secret in the same microsecond, each kept its own value. Both now keep the write from the region whose id sorts later. ([#171](https://github.com/bwalia/wslvault/pull/171))
- replication-agent could take a peer's write made in the same microsecond as a local write for a delivery of an event it had already applied, and drop it silently. It now applies such a write by the rule above. ([#171](https://github.com/bwalia/wslvault/pull/171))

### Upgrade notes

- No migration and no new values. The services can roll in any order, in either region.
- If you deploy without the Helm chart, set `REGION_ID` to the region's id on every service that has a database.
- Events already written keep `default`, and need not be rewritten. Secrets that already differ between the regions because of such a tie stay different until they are next written; nothing detects them.
- The `region="default"` series of `vault_replication_conflicts_total` and the `source_region="default"` series of `vault_replication_version_refs_unmatched_total` stop growing, and series named after your regions start. Update any dashboard or alert that filters on `default`.
- With `replicationAgent.conflictStrategy: vector_clock`, the region whose id sorts later now wins every concurrent write to an existing secret, and the other region's writes to it never apply. Use `last_write_wins`, the default.

## v1.0.67 — 17 December 2026

### Security

- identity-service's gRPC `Authenticate` accepted an `mtls` login: it checked a certificate sent as data in the request against the configured CA, without proving that the caller held the certificate's private key, so anyone holding a copy of a certificate could log in as its subject. It was enabled only by `VAULT_MTLS_ENABLED=true`, which the Helm chart does not set. The `mtls` method is now refused with `UNIMPLEMENTED`. There is no client-certificate login. ([#173](https://github.com/bwalia/wslvault/pull/173))

### Upgrade notes

- No migration and no Helm change.
- The `VAULT_MTLS_*` variables are ignored, and identity-service logs a warning at startup if `VAULT_MTLS_ENABLED` is set; remove them. Before, a missing CA path stopped identity-service from starting.
- Tokens already issued by an `mtls` login stay valid until they expire (at most an hour) or are revoked. Callers that used it must switch to another login method.

## v1.0.66 — 17 December 2026

### Security

- Destroying a secret version wiped its encrypted value from the secret's history, but the replication outbox (the table of changes waiting for peer regions, `system.replication_events`) kept a copy, as it did for versions the rotation sweep revoked. Both now also remove the value from the outbox events that carry it, in the same transaction. This reaches events written by secret-engine v1.0.63 or later; older events lose their values only when they are pruned (below). ([#166](https://github.com/bwalia/wslvault/pull/166))

### Changed

- The outbox no longer grows forever. replication-agent deletes events older than 14 days once every peer has read them. It does this on the leader every 10 minutes (the first run 10 minutes after the agent starts), in batches of 1,000 for at most 3 minutes per run. The newest deleted event is kept as a stub that marks where the outbox was pruned to. Migration 057. ([#166](https://github.com/bwalia/wslvault/pull/166))
- Each peer's position is now recorded when it polls. A configured peer that has not yet polled by position holds every event back, for up to 14 days; so does a peer that has stopped moving, until 14 days after it last moved. After that it no longer holds the outbox back, and the outbox can be pruned past it. ([#166](https://github.com/bwalia/wslvault/pull/166))
- Once the outbox has been pruned, a peer whose position is behind the cut, or that asks by offset (a new region, or one reset to replay from 0), is refused with 409 and halts, rather than being served past a gap. The refusal message names the stub. To resume, either set the halted region's cursor to the stub as the message describes, accepting the gap, or rebuild that region from a copy of the database. ([#166](https://github.com/bwalia/wslvault/pull/166))
- New replication-agent metrics: `vault_replication_peer_unread_seconds{peer_region}`, the age of the next event the peer has to read (0 when it is caught up), and `vault_replication_peer_pruned_past{peer_region}`, which is 1 once the outbox has been pruned past the peer's position. ([#166](https://github.com/bwalia/wslvault/pull/166))
- After a logical restore (`pg_dump`), run `SELECT system.rebaseline_outbox();` on the restored database. Once migration 057 has run, never use the older `UPDATE system.replication_events SET txid = '1'`: it leaves the cut at the old cluster's position, and every peer is refused. Until you rebaseline, the producer answers 503 with a message that names the function. ([#166](https://github.com/bwalia/wslvault/pull/166))

### Upgrade notes

- Migration 057 briefly locks `shared.secret_versions` and the outbox against writes while it creates two triggers and a foreign key. It scans nothing, and waits at most 10 seconds for its locks before the Job retries.
- **Roll replication-agent forward in both regions in the same window.** An agent from before this release can't apply an event whose value was scrubbed: it parks it ("missing ciphertext in secret_upsert payload"), with that secret's later events, until it is rolled forward.
- A peer is recorded the first time it asks for events by position, which every agent from v1.0.40 does. Until every configured peer has asked, nothing is pruned, for up to 14 days. A peer still on v1.0.39 or earlier after 14 days is pruned past, and needs its cursor set to the stub once it is rolled forward.
- Until a peer has asked by position, its `vault_replication_peer_unread_seconds` reports the age of the oldest event in the outbox, so an alert on it fires for a peer that is down, halted, or still on v1.0.39 or earlier.
- **Size up the first prune.** It starts on the leader's first prune run (10 minutes after the agent starts) once every configured peer has asked by position. On a 1-million-event outbox, each 3-minute run deleted about 549,000 events and wrote about 533 MB of WAL. Check WAL archive storage and standby lag first. To see what is due:

  ```sql
  SELECT pg_size_pretty(pg_total_relation_size('system.replication_events')),
         count(*) FILTER (WHERE created_at < now() - interval '14 days') AS due,
         count(*) AS total
  FROM system.replication_events;
  ```

  While it drains, replication-agent logs `pruned the replication outbox` with `more_due=true`.

- Autovacuum makes the freed space reusable and the outbox stops growing, but the table's files shrink only with `VACUUM FULL` (which takes an exclusive lock) or `pg_repack`.
- **Alert** on `vault_replication_peer_unread_seconds > 86400` (a peer a day behind, well before it is pruned past) and on `vault_replication_peer_pruned_past == 1`. replication-agent serves both on its HTTP port, the one its `prometheus.io/port` annotation names.
- **Decommissioning a region:** remove it from `global.region.peers` (`REPLICATION_PEERS`), then delete its row in `system.replication_peer_reads`. While it is still configured, it gets a row again and holds the outbox back for 14 days.
- Rolling replication-agent back stops pruning, and the outbox grows again. The scrub triggers keep running, so the older agent parks scrubbed events as above, and a peer reading from a rolled-back agent whose outbox was pruned halts; follow its halt reason.
- Good to know:
  - Versions removed by `max_versions` are deleted rather than destroyed, so their values leave the outbox only when it is pruned. So do the values in events written before v1.0.63, and the wrapped data keys in `dek_upsert` events.
  - A version the rotation sweep revokes is scrubbed from this region's outbox, but no event tells peers to revoke it, so a peer that has already read the version keeps its value.
  - There is no resync tool: a peer that has been pruned past resumes only by accepting the gap or by a rebuild from a copy of the database.
  - Peer positions are not tied to an authenticated peer: anyone holding the replication peer token can record a position under any peer's name, and so hold pruning back.
  - Rarely, a prune and a destroy of the same events deadlock. Postgres aborts one: a failed prune is retried on the next run, and a failed destroy returns an error to its caller.

## v1.0.65 — 17 December 2026

Test-only: storage tests now roll back their transactions explicitly. No change to the services, chart or migrations; nothing to do. ([#168](https://github.com/bwalia/wslvault/pull/168))

## v1.0.64 — 17 December 2026

### Security

- Revoking or rotating an API key now ends the sessions already issued from it on the next request, in every service that has a database; before, those tokens kept working for up to an hour. ([#167](https://github.com/bwalia/wslvault/pull/167))
- Finishing an MFA login now re-checks the API key, so a key revoked or expired since the challenge was issued gets 401 (`key_revoked` or `key_expired`), and the token carries the key's current policies rather than a snapshot taken at the challenge. ([#167](https://github.com/bwalia/wslvault/pull/167))

### Changed

- In the console, rotating the key you are signed in with shows the new key, then signs you out when you close the dialog, so you sign in again with the new key. ([#167](https://github.com/bwalia/wslvault/pull/167))

### Upgrade notes

- No migration and no configuration change.
- Deploy the console (`vault-ui`) no later than identity-service. An older console against the new services loses the new key when you rotate your own key.
- Pods still on the previous release accept a revoked key's tokens until they are replaced.
- Good to know: agent-proxy has no database, so it still accepts a revoked key's tokens until they expire (at most an hour).

## v1.0.63 — 17 December 2026

### Fixed

- Replicated secret deletes and destroys now name each version by its own id, so a region whose version numbers differ from its peer's no longer deletes or destroys the wrong version. Migration 056 adds `shared.secret_versions.id_shared`. ([#163](https://github.com/bwalia/wslvault/pull/163))

### Upgrade notes

- Migration 056 adds one nullable column. It takes a brief lock on `shared.secret_versions` and rewrites nothing.
- No deploy order: secret-engine and replication-agent can roll in any order, in either region.
- Versions written before 056, or by secret-engine or replication-agent pods from before v1.0.63, have no shared id. For those, a peer's delete or destroy is applied only where both regions hold the version at the same number with the same value; otherwise it is skipped and counted in `vault_replication_version_refs_unmatched_total`, with a warning that names the secret. If such a version should be gone, delete or destroy it in that region by hand.
- Deletes and destroys from a peer still on an older release still go by number and can hit the wrong version, so upgrade both regions.

## v1.0.62 — 17 December 2026

### Security

- A key's MFA state now replicates between regions that both run migration 055: a TOTP code used in one region is refused in the other once the change arrives (usually within about a second: the 500 ms default poll interval plus apply time), and wrong-code counts and lockouts are merged rather than counted separately in each region. ([#165](https://github.com/bwalia/wslvault/pull/165))
- A rotated key's enrollment now reaches the peer region with its replay window and lockout intact, instead of reset. ([#165](https://github.com/bwalia/wslvault/pull/165))

### Upgrade notes

- Migration 055 adds two nullable columns to `shared.mfa_totp` and runs before the new pods start.
- Roll the replication-agent forward in **both** regions promptly. The previous agent takes its row locks in the opposite order to key rotation and enrollment confirm, so the extra MFA events make deadlocks more likely; Postgres resolves each one by failing a side (the event parks and retries, or the rotation or confirm answers 500).
- Each TOTP login and each wrong code now writes one replication event of about 2 KB.
- A lockout set or cleared by hand in one region now reaches the other regions.
- Good to know: replication is asynchronous, so after a lockout ends each region can still take one guess before it hears of the other's.

## v1.0.61 — 17 December 2026

### Fixed

- Deleting a policy now leaves a tombstone (migration 054), so a stale or concurrent update from a peer region can no longer bring the deleted policy, and the access it granted, back. ([#164](https://github.com/bwalia/wslvault/pull/164))

### Upgrade notes

- Migration 054 backfills tombstones from the replication outbox while holding a lock that blocks policy **writes** (not reads). Measured at about 2–3 seconds for a million outbox events.
- No deploy order, and no wire change: any mix of old and new pods and regions works.
- If you roll back after 054, deletes received from a peer while rolled back leave no tombstone, and rolling forward does not recreate them.
- Good to know: inserting around 20,000 policies in a single transaction can exhaust Postgres's shared lock table, which affects every session on the cluster. No API call does this; if you load policies straight into the database, batch them.

## v1.0.60 — 17 December 2026

This entry covers every change since v1.0.34, the release before this series. Versions v1.0.35 to v1.0.59 were intermediate tags, cut automatically as each change merged; everything they contain is described here, so you don't need to read them one by one. The release adds migrations 036 to 053.

### Highlights

- Internal gRPC calls between services can now be authenticated with a shared service token, which you can switch on and rotate without an outage. ([#102](https://github.com/bwalia/wslvault/pull/102), [#126](https://github.com/bwalia/wslvault/pull/126))
- Every login method now issues tokens through one path, signed with the tenant's own Ed25519 key when per-tenant signing keys are configured, and HS256 tokens can no longer carry superuser or platform-admin rights. ([#92](https://github.com/bwalia/wslvault/pull/92), [#98](https://github.com/bwalia/wslvault/pull/98), [#111](https://github.com/bwalia/wslvault/pull/111), [#116](https://github.com/bwalia/wslvault/pull/116))
- Multi-region replication resumes from a position that can no longer skip events, applies each item's events in order (parking and retrying any that fail), keeps the original write time, and now carries policy deletes, secret deletes and destroys, API keys with their MFA enrollment, tenant settings and secret labels. ([#106](https://github.com/bwalia/wslvault/pull/106), [#110](https://github.com/bwalia/wslvault/pull/110), [#122](https://github.com/bwalia/wslvault/pull/122), [#123](https://github.com/bwalia/wslvault/pull/123), [#124](https://github.com/bwalia/wslvault/pull/124), [#138](https://github.com/bwalia/wslvault/pull/138))
- Secrets can have a rotation schedule that reminds an HTTPS webhook when rotation is due, managed from the API, console, SDKs and CLI. ([#147](https://github.com/bwalia/wslvault/pull/147), [#151](https://github.com/bwalia/wslvault/pull/151), [#153](https://github.com/bwalia/wslvault/pull/153))
- A deleted tenant can now be erased for good, in every region, with `POST /v1/tenants/:id/erase`. ([#156](https://github.com/bwalia/wslvault/pull/156))
- Transit gains Ed25519 signing keys with a public key set and versioned HMAC; its keys are now stored in Postgres, shared by every replica, and wrapped by crypto-service. ([#88](https://github.com/bwalia/wslvault/pull/88), [#100](https://github.com/bwalia/wslvault/pull/100), [#127](https://github.com/bwalia/wslvault/pull/127), [#155](https://github.com/bwalia/wslvault/pull/155))
- In Helm, new pods now wait for the schema migrations to finish before they start, so new code never runs against an old schema. ([#125](https://github.com/bwalia/wslvault/pull/125))
- External Secrets Operator can now log in with Kubernetes service-account auth. ([#90](https://github.com/bwalia/wslvault/pull/90), [#92](https://github.com/bwalia/wslvault/pull/92))
- New agent-proxy service lets AI agents call third-party APIs through WSLVault without ever holding the API key; it is off by default in Helm. ([#89](https://github.com/bwalia/wslvault/pull/89))

### Security

These describe what was exposed and how it is fixed. Upgrading fixes them, except where a bullet names a setting you must also change, such as the internal service token.

- Anything that could reach a service's internal gRPC port could call it, including crypto-service's decrypt; servers now require the shared token in `VAULT_INTERNAL_TOKEN` once you configure it. ([#102](https://github.com/bwalia/wslvault/pull/102), [#126](https://github.com/bwalia/wslvault/pull/126))
- The gRPC SecretService, which no client used, could read across tenants for any internal caller, so it has been removed; use the HTTP API. ([#115](https://github.com/bwalia/wslvault/pull/115))
- Creating and listing service accounts over identity-service gRPC needed no credentials; they now require the same administrator credentials as the HTTP admin routes. ([#97](https://github.com/bwalia/wslvault/pull/97))
- The quota routes relied on a gateway check that does nothing in Helm; they now require an administrator, and the unfinished SCIM endpoints are no longer served. ([#97](https://github.com/bwalia/wslvault/pull/97), [#116](https://github.com/bwalia/wslvault/pull/116))
- pki-engine took the tenant from a request header without checking a token; it now verifies the caller's token and asks policy-engine to authorize every route. ([#97](https://github.com/bwalia/wslvault/pull/97), [#117](https://github.com/bwalia/wslvault/pull/117))
- A token signed with one tenant's key could be accepted for another tenant or as a superuser; each published signing key now names its owner (`wslv_owner`), and verifiers enforce it. ([#98](https://github.com/bwalia/wslvault/pull/98))
- Any service holding the shared `VAULT_JWT_SECRET` could mint a token with superuser or platform-admin rights; such HS256 tokens are now refused everywhere and never issued. ([#111](https://github.com/bwalia/wslvault/pull/111), [#116](https://github.com/bwalia/wslvault/pull/116))
- Revoked tokens kept working in transit-engine, audit-service and region-health until they expired; those services now check the revocation list. ([#98](https://github.com/bwalia/wslvault/pull/98), [#116](https://github.com/bwalia/wslvault/pull/116))
- MFA codes could be guessed without limit, and a correct guess on the recovery-code route could become a lasting bypass; wrong codes now lock the key's second factor on every MFA route, with an escalating lockout. ([#99](https://github.com/bwalia/wslvault/pull/99), [#116](https://github.com/bwalia/wslvault/pull/116), [#152](https://github.com/bwalia/wslvault/pull/152))
- A platform administrator who is not a superuser could rotate a superuser's API key and so gain superuser access; rotating or revoking a superuser key now requires a superuser or the bootstrap token, and each rotation and revocation logs who did it. ([#161](https://github.com/bwalia/wslvault/pull/161))
- Rotating an API key that requires MFA produced a key with no authenticator, which whoever held the new key could enroll themselves; rotation now carries the authenticator, recovery codes and lockout to the new key in one transaction. ([#159](https://github.com/bwalia/wslvault/pull/159))
- Deleting a tenant did not stop its logins, secret writes or existing tokens; now every login method and every secret write is refused for a deleted tenant, and its existing tokens stop working on their next request. ([#97](https://github.com/bwalia/wslvault/pull/97), [#131](https://github.com/bwalia/wslvault/pull/131), [#150](https://github.com/bwalia/wslvault/pull/150))
- A signing key retired after a compromise kept verifying tokens until every pod restarted; verifiers now refresh the key set every 5 minutes, so a retired key stops working within 5 minutes. ([#139](https://github.com/bwalia/wslvault/pull/139))
- A sealed vault kept issuing tokens for tenants that had logged in since the pod started; with per-tenant signing keys, sealing now stops token issuance within 30 seconds. ([#160](https://github.com/bwalia/wslvault/pull/160))
- transit-engine wrapped its keys under the vault's root key, which it held itself; transit keys are now wrapped by crypto-service, the first step toward removing the root key from transit. ([#155](https://github.com/bwalia/wslvault/pull/155))
- `POST /v1/sys/init` could create a second root key on a vault booted from `VAULT_ROOT_KEY`, making existing keys unreadable after a restart; it is now refused whenever keys already exist. ([#97](https://github.com/bwalia/wslvault/pull/97), [#118](https://github.com/bwalia/wslvault/pull/118))
- AWS IAM login accepted any STS-like host and fell back to the tenant the caller claimed, and Azure login trusted a subscription the caller claimed; AWS now accepts only the configured STS host, Azure only the token's own subscription, and both require an explicit tenant mapping. ([#97](https://github.com/bwalia/wslvault/pull/97))
- Principal ids from different login methods could collide, so a Kubernetes service account could match another method's principal; Kubernetes principals are now `k8s:<namespace>:<serviceaccount>`, and OIDC device-flow principals `oidc:<provider>:<sub>`. ([#158](https://github.com/bwalia/wslvault/pull/158), [#162](https://github.com/bwalia/wslvault/pull/162))
- Service-account tokens could be issued with any lifetime; the lifetime is now capped at 24 hours. ([#158](https://github.com/bwalia/wslvault/pull/158))
- Kubernetes login errors revealed which roles exist and which service accounts they bind; an unknown role, a rejected token and an unbound service account now all get the same 403. ([#142](https://github.com/bwalia/wslvault/pull/142))
- A stored policy that policy-engine could not decode was skipped, so a deny in it stopped applying; it now denies everything until fixed. A policy-engine replica cut off from its database stops answering after 30 seconds instead of serving an old snapshot indefinitely. ([#134](https://github.com/bwalia/wslvault/pull/134))
- Any tenant member could list, renew or revoke other members' sessions; members now see and act on their own leases only, and administrators on every lease in their tenant. ([#133](https://github.com/bwalia/wslvault/pull/133))
- The client address in audit records came from a header the caller set; it now comes from the TCP peer, or from proxies you explicitly trust. ([#154](https://github.com/bwalia/wslvault/pull/154))
- A secret path containing `.` or `..` could make a client send the request to a different route, for example turning a write into a destroy; every SDK, the CLI, the console and the MCP server now refuse such paths and encode names in URLs. ([#130](https://github.com/bwalia/wslvault/pull/130))
- The MCP server forwarded identity headers chosen by the caller, which services would have trusted had `VAULT_TRUST_GATEWAY_HEADERS` been switched on (it is off by default); it now forwards only the caller's token, and tools no longer take a tenant argument. ([#143](https://github.com/bwalia/wslvault/pull/143))
- Dependency updates clear the TLS certificate-validation advisories in `rustls-webpki` and `webpki-roots`, and 20 further RustSec advisories. ([#93](https://github.com/bwalia/wslvault/pull/93), [#113](https://github.com/bwalia/wslvault/pull/113))

### Authentication and MFA

- Every login method (API key, Kubernetes, LDAP, OIDC and device flow, AWS IAM, Azure, gRPC service accounts) issues tokens through one path, signed with the tenant's Ed25519 key when per-tenant signing keys are configured. ([#92](https://github.com/bwalia/wslvault/pull/92), [#116](https://github.com/bwalia/wslvault/pull/116))
- Per-tenant signing keys need both `DATABASE_URL` and `CRYPTO_SERVICE_ENDPOINT` on identity-service; without them, platform administrators authenticate with `X-Admin-Token` instead of a JWT. ([#116](https://github.com/bwalia/wslvault/pull/116))
- MFA lockout: the 5th wrong code locks the key's second factor for 15 minutes, and each further wrong code doubles the lock up to 24 hours; a correct code resets the count. ([#99](https://github.com/bwalia/wslvault/pull/99), [#152](https://github.com/bwalia/wslvault/pull/152))
- The lockout applies to login (`/v1/auth/mfa/totp`), enrollment confirm and recovery-code reissue, and the 429 response states how long the lock has left. ([#116](https://github.com/bwalia/wslvault/pull/116), [#152](https://github.com/bwalia/wslvault/pull/152))
- Confirming an enrollment that is already confirmed now returns 409. ([#116](https://github.com/bwalia/wslvault/pull/116))
- `POST /v1/api-keys/:id/rotate` can now answer 409 `key_revoked` (the key is already revoked; it used to issue a replacement), 409 `enrolment_changed` (retry), 503 `crypto_unavailable` and 500 `storage_error`; a rotation that fails leaves the old key working. ([#159](https://github.com/bwalia/wslvault/pull/159))
- With crypto-service sealed or unreachable, logins now answer 503 rather than 500, and a hung crypto-service gives a 503 after 5 seconds instead of hanging. ([#160](https://github.com/bwalia/wslvault/pull/160))
- If identity-service is unreachable, other services keep verifying tokens with the keys they already have for up to an hour, then fail closed. ([#139](https://github.com/bwalia/wslvault/pull/139))
- Kubernetes login now returns a Vault-style `auth.client_token` block, accepts PUT as well as POST, and `POST|PUT /v1/auth/token/revoke-self` is served, which is what External Secrets Operator and other Vault clients expect. ([#90](https://github.com/bwalia/wslvault/pull/90), [#92](https://github.com/bwalia/wslvault/pull/92))
- Kubernetes auth gains `ca_cert_path` and `reviewer_token_path` settings (defaulting to the in-cluster files), each role can require an `audience`, and `tls_skip_verify` is now optional (it was required) and defaults to false. ([#90](https://github.com/bwalia/wslvault/pull/90))
- Kubernetes role configuration is checked at startup: `tenant_id` must be a UUID, unknown fields are refused, and an invalid role is left out with an error in the log while the others keep working. ([#142](https://github.com/bwalia/wslvault/pull/142))
- Revoking a lease now revokes its token first and reports failure (503) if it cannot, instead of answering 204 while the token stays valid; token revocations also last as long as the token. ([#104](https://github.com/bwalia/wslvault/pull/104))

### Tenants and access

- `POST /v1/tenants/:id/erase` with `{"confirm": "<tenant slug>"}` permanently removes a soft-deleted tenant's data and keys in every region, and redacts its replication-outbox events (audit records and revoked-token entries are kept). It works only with a superuser's Bearer token; `X-Admin-Token` is refused. ([#156](https://github.com/bwalia/wslvault/pull/156))
- Erasure does not reach backups or WAL archives until they expire, and restoring a backup taken before an erasure brings the tenant back; erase it again. ([#156](https://github.com/bwalia/wslvault/pull/156))
- Deleting a tenant that holds an active superuser API key now returns 409 until those keys are revoked. ([#150](https://github.com/bwalia/wslvault/pull/150))
- A token that names a tenant that is missing or deleted is now refused with 401. ([#150](https://github.com/bwalia/wslvault/pull/150))
- PKI routes now require policy grants on `pki/...` paths; the tenant `default` policy does not include them, so certificate issuance must be granted deliberately. ([#117](https://github.com/bwalia/wslvault/pull/117))
- A policy that cannot be decoded is shown with `"unreadable": true` in the API and an "unreadable: denies all" badge in the console. ([#134](https://github.com/bwalia/wslvault/pull/134))
- policy-engine now reports database errors as errors (503) instead of claiming success, and deleting a policy no longer returns 404 after it succeeds. ([#105](https://github.com/bwalia/wslvault/pull/105), [#146](https://github.com/bwalia/wslvault/pull/146))
- A custom administrator policy name (`identityService.adminPolicy`) now reaches every service that checks it, not only identity-service. ([#157](https://github.com/bwalia/wslvault/pull/157))

### Secrets

- `GET`, `PUT` and `DELETE /v1/secret/rotation-schedule/<path>` read, set and clear a secret's rotation schedule: an interval from 1 hour to 10 years and an HTTPS webhook on port 443 at a public address. ([#151](https://github.com/bwalia/wslvault/pull/151))
- Rotation schedules belong to the region they are set in and are not replicated. ([#151](https://github.com/bwalia/wslvault/pull/151))
- Rotation reminders, which used to fire only once per secret, now repeat every `ROTATION_RENOTIFY_SECS` (default one day) until a rotation is confirmed, with backoff for failing webhooks and a fair share per tenant. ([#147](https://github.com/bwalia/wslvault/pull/147), [#151](https://github.com/bwalia/wslvault/pull/151))
- Webhooks never follow redirects or use a proxy, and are refused if their host resolves to a private address. ([#151](https://github.com/bwalia/wslvault/pull/151))
- The `webhook_url` on `POST /v1/secret/rotate/<path>` is now validated by the same rules; an empty string is a 400, so omit the field or send `null` for no webhook. ([#151](https://github.com/bwalia/wslvault/pull/151))
- A rotation that was started but never confirmed no longer makes its secret unwritable for good: it expires, and the confirmation window is limited to between 60 seconds and 7 days. ([#129](https://github.com/bwalia/wslvault/pull/129))
- While a rotation is in progress, writes, rollbacks and new rotations of that secret answer 409 with the rotation's `expires_at`, and reads no longer return the unconfirmed value. ([#129](https://github.com/bwalia/wslvault/pull/129))
- Confirming a rotation that does not exist, has expired, or belongs to another path now returns 404 instead of 400, and confirm checks that the rotation belongs to the path in the URL. ([#101](https://github.com/bwalia/wslvault/pull/101), [#146](https://github.com/bwalia/wslvault/pull/146))
- Writes, including KV v2 writes, keep the secret's type, environment, tags, custom metadata and grace period unless the request sets them. ([#101](https://github.com/bwalia/wslvault/pull/101), [#115](https://github.com/bwalia/wslvault/pull/115), [#129](https://github.com/bwalia/wslvault/pull/129))
- The KV v2 compatible API accepts PUT as well as POST on `/v1/kv/data/<path>`, as HashiCorp Vault clients send it. ([#142](https://github.com/bwalia/wslvault/pull/142))
- Listing secrets during a database outage now returns an error instead of an empty list. ([#149](https://github.com/bwalia/wslvault/pull/149))
- A secret's `updated_at` now changes only when its value changes; metadata-only edits leave it alone. ([#124](https://github.com/bwalia/wslvault/pull/124))

### Transit and PKI

- Transit supports Ed25519 signing keys (`POST /v1/transit/keys/:key` with `{"type": "ed25519"}`), publishes their public keys as a JWK Set at `GET /v1/transit/keys/:key/public`, and adds versioned HMAC at `POST /v1/transit/hmac/:key`. ([#88](https://github.com/bwalia/wslvault/pull/88))
- A tenant's second transit key no longer fails to create on Postgres (migration 037). ([#88](https://github.com/bwalia/wslvault/pull/88))
- In Helm, transit-engine and pki-engine now store their keys and CAs in Postgres; before, they kept them in pod memory, so they were lost on restart and differed between replicas. ([#97](https://github.com/bwalia/wslvault/pull/97), [#100](https://github.com/bwalia/wslvault/pull/100))
- Transit reads keys from Postgres on every call, so replicas agree after a create or rotation; a duplicate create returns 400, and losing a concurrent rotation returns 409 `cas_conflict`, which is safe to retry. ([#127](https://github.com/bwalia/wslvault/pull/127))
- transit-engine requires `CRYPTO_SERVICE_ENDPOINT` whenever `DATABASE_URL` is set, reports ready on a new `GET /ready` only once crypto-service accepts it, and answers 503 within about 30 seconds of the vault being sealed. ([#155](https://github.com/bwalia/wslvault/pull/155))
- The PKI CRL (`GET /v1/pki/crl`) requires a token, like every other PKI route; unauthenticated CRL distribution points are not supported. ([#97](https://github.com/bwalia/wslvault/pull/97))

### Replication

- Policy deletes and secret soft-deletes and destroys now replicate to peer regions. ([#106](https://github.com/bwalia/wslvault/pull/106))
- A peer now resumes from a position that cannot skip events; an event that fails to apply is parked and retried, and later events for the same secret, policy, key or tenant wait behind it so they apply in order. ([#122](https://github.com/bwalia/wslvault/pull/122))
- If a peer's database no longer holds the last event read from it (a restore from backup, or a failover that lost commits), replication from that peer halts rather than guessing. ([#122](https://github.com/bwalia/wslvault/pull/122))
- Replicated rows keep the time they were written at their origin, so last-write-wins compares the right times, and every secret change is recorded for replication in the same transaction as the write. ([#124](https://github.com/bwalia/wslvault/pull/124))
- A new data-encryption key and its replication event are now committed together, so a peer can always decrypt what was written under it. ([#137](https://github.com/bwalia/wslvault/pull/137))
- API keys replicate with their MFA enrollment. Revocation, `mfa_required` and superuser status only move one way: once a key is revoked, MFA-required or superuser, no peer undoes it, so a key demoted by hand is restored by the next event for it from a peer. ([#110](https://github.com/bwalia/wslvault/pull/110), [#123](https://github.com/bwalia/wslvault/pull/123))
- Tenant kind, allowed environments, default environment and tags now replicate, as do a secret's environment, tags and custom metadata. ([#138](https://github.com/bwalia/wslvault/pull/138))
- Tenant erasures replicate. A region stops sending to a peer at the erasure until that peer's agent is new enough to apply it, shown by `vault_replication_peer_held`. ([#156](https://github.com/bwalia/wslvault/pull/156))
- Events from identity-service and policy-engine now carry the region they came from. ([#146](https://github.com/bwalia/wslvault/pull/146), [#157](https://github.com/bwalia/wslvault/pull/157))
- New replication-agent metrics: `vault_replication_parked_events`, `vault_replication_peer_halted`, `vault_replication_outbox_held_seconds` and `vault_replication_peer_held`. ([#122](https://github.com/bwalia/wslvault/pull/122), [#156](https://github.com/bwalia/wslvault/pull/156))

### Operations and Helm

- Every pod that uses the database runs a `wait-for-migrations` init container and starts only once the migration Job has applied every migration in the chart; old pods keep serving meanwhile. ([#125](https://github.com/bwalia/wslvault/pull/125))
- New values for the internal service token: `secrets.internalToken` and `secrets.internalTokenSecondary` (or the `internal-token` and `internal-token-secondary` keys of `secrets.existingSecret`), plus `internalAuth.enforce` (default `true`) and `internalAuth.revision`. ([#102](https://github.com/bwalia/wslvault/pull/102), [#126](https://github.com/bwalia/wslvault/pull/126))
- Services accept `VAULT_INTERNAL_TOKEN_SECONDARY` for rotation, `VAULT_INTERNAL_TOKEN_ENFORCE=false` sends the token without requiring it, and `wslvault_internal_calls_unverified_total`, served on each gRPC server's metrics port (9090), counts calls that arrived without it. The steps are in the [internal service token runbook](https://github.com/bwalia/wslvault/blob/main/deploy/gitops/README.md#internal-service-token). ([#126](https://github.com/bwalia/wslvault/pull/126))
- New value `global.trustedProxyCidrs` (default empty) sets `VAULT_TRUSTED_PROXIES` on secret-engine and transit-engine; set it only to proxies that append the client's address to `X-Forwarded-For`. ([#154](https://github.com/bwalia/wslvault/pull/154))
- New value `leaseManager.webhookEgress.enabled` (default `true`) lets lease-manager reach rotation webhooks on port 443 when NetworkPolicies are on. ([#151](https://github.com/bwalia/wslvault/pull/151))
- PostgreSQL now has a single NetworkPolicy that admits only this release's pods, and NetworkPolicies now let mcp-server reach secret-engine and transit-engine, so the MCP secret and transit tools work. ([#115](https://github.com/bwalia/wslvault/pull/115), [#128](https://github.com/bwalia/wslvault/pull/128))
- policy-engine and transit-engine readiness probes moved to `GET /ready`: policy-engine reports not ready while its policy snapshot is stale, and transit-engine until it has first reached crypto-service. ([#134](https://github.com/bwalia/wslvault/pull/134), [#155](https://github.com/bwalia/wslvault/pull/155))
- crypto-service refuses to start if none of the stored tenant keys unwrap under the configured root key, so a wrong `VAULT_ROOT_KEY` stalls the rollout instead of silently creating new keys. ([#135](https://github.com/bwalia/wslvault/pull/135))
- Sealing crypto-service now drops every cached key, and a sealed crypto-service answers internal calls with UNAVAILABLE. ([#103](https://github.com/bwalia/wslvault/pull/103), [#135](https://github.com/bwalia/wslvault/pull/135))
- Region promotion (`POST /v1/sys/regions/:id/promote`) and MCP tool calls are now written to the audit log, and a failed promotion answers 500 instead of 200. ([#148](https://github.com/bwalia/wslvault/pull/148))
- The audit chain check now also reports missing oldest records (migration 049), and runs in the background when the audit log is read. ([#136](https://github.com/bwalia/wslvault/pull/136))
- The `ROTATION_WEBHOOK_MAX_RETRIES` setting has been removed; a failed webhook is retried on later sweeps with backoff. ([#151](https://github.com/bwalia/wslvault/pull/151))
- The docker-compose stack now publishes its ports on `127.0.0.1` only, and its audit-service starts. ([#100](https://github.com/bwalia/wslvault/pull/100), [#146](https://github.com/bwalia/wslvault/pull/146))
- CI releases are build-only: a merge tags a release and publishes images, and deploying or publishing the website happens only when the repository variables `CI_SEED_RING_PROMOTER` or `CI_PUBLISH_WWW` are set to `true`. ([#91](https://github.com/bwalia/wslvault/pull/91))

### Clients, SDKs and MCP

- Secret writes from every SDK, the CLI and the MCP `write_secret` tool failed with 422; they now send `data` as base64-encoded JSON, as the server expects. ([#100](https://github.com/bwalia/wslvault/pull/100))
- The SDKs now read audit events with the server's field names (`event_id`, `principal`, `ip_address`, `metadata`, `verified`); code using the old names must be updated. ([#112](https://github.com/bwalia/wslvault/pull/112))
- The SDKs retry a POST or PUT only when it was never sent or was refused with 429, honor `Retry-After` up to 10 seconds, and in Go a zero `MaxRetries` now means no retries. ([#100](https://github.com/bwalia/wslvault/pull/100), [#141](https://github.com/bwalia/wslvault/pull/141), [#153](https://github.com/bwalia/wslvault/pull/153))
- The SDKs now handle a key that requires MFA: they raise a typed MFA-required error carrying the challenge, and add a call to finish the login (`LoginWithMFA` in Go, `login_with_mfa` in Python, `loginWithMfa` in TypeScript, `authenticate_mfa` in Rust). ([#141](https://github.com/bwalia/wslvault/pull/141))
- Rotation schedules are available in the console's secret page, in the Go, Python and TypeScript SDKs, and as `wslvault secret rotation-schedule get|set|clear`. ([#153](https://github.com/bwalia/wslvault/pull/153))
- The MCP server's `delete_secret` tool works, every tool call has a timeout, tools report backend errors as errors, and its docs now name the variable it reads, `VAULT_MCP_TOKEN`. ([#143](https://github.com/bwalia/wslvault/pull/143))
- The TypeScript SDK can now be loaded with `import` as well as `require`. ([#144](https://github.com/bwalia/wslvault/pull/144))
- The console's transit page offers only the key types the server accepts, and MCP `read_secret` honors its `version` argument. ([#112](https://github.com/bwalia/wslvault/pull/112))
- A new `wslvault-secrets` agent skill (in `skills/`) helps coding agents onboard a tenant's secrets, with a reviewed plan, MFA and rollback. ([#86](https://github.com/bwalia/wslvault/pull/86))

### Fixed

- crypto-service could create a new tenant key on a cache miss instead of loading the stored one, and key rotation failed after switching keys in memory; keys are now stored before they are used, so encrypted data stays readable after a restart. ([#103](https://github.com/bwalia/wslvault/pull/103))
- Tenant ids written in a non-standard form (upper case, braces) could create a key that never loaded again; crypto-service now normalizes them. ([#137](https://github.com/bwalia/wslvault/pull/137))
- Every audit record read back from Postgres failed its tamper check, and some IPv6 addresses never verified; records now verify. ([#108](https://github.com/bwalia/wslvault/pull/108), [#136](https://github.com/bwalia/wslvault/pull/136))
- A burst of concurrent MFA logins could exhaust identity-service's database connections and stall logins. ([#132](https://github.com/bwalia/wslvault/pull/132))
- Every authenticated request scanned the whole revoked-token table; the check is now a primary-key lookup. ([#150](https://github.com/bwalia/wslvault/pull/150))
- A database outage made lease operations look like "lease not found" or "no leases"; they now return 503. ([#133](https://github.com/bwalia/wslvault/pull/133))
- policy-engine returns 400 for an invalid tenant id and 500 for internal errors, keeping 503 for outages that a retry can fix. ([#146](https://github.com/bwalia/wslvault/pull/146))

### Upgrade notes

These apply when you upgrade from v1.0.34 (or any earlier release) to v1.0.60 or later. Upgrade one region at a time, and keep the time the regions run different releases short.

#### How the upgrade runs

- The Helm migration Job applies migrations 036 to 053 (and the later migrations, for later releases) before the new pods start. Each file runs in its own transaction, and the Job retries up to 6 times. ([#125](https://github.com/bwalia/wslvault/pull/125))
- New pods wait in `wait-for-migrations` until every migration is applied, while the old pods keep serving. `kubectl logs <pod> -c wait-for-migrations` shows what they are waiting for. ([#125](https://github.com/bwalia/wslvault/pull/125))
- If the Job fails for good, the rollout stops there. Redeploying the same tag does not re-run it: fix the cause, delete the Job, then redeploy. A migration that runs longer than your `helm upgrade --wait` timeout fails the deploy even though the rollout completes later. ([#125](https://github.com/bwalia/wslvault/pull/125))
- Migrations are forward-only. Rolling the images back leaves the new schema in place; see the replication-agent rules below.
- Migrations 044–046 and 050–057 wait at most 10 seconds for a lock before the Job retries; 036–043 and 047–049 set no lock timeout, so they wait as long as it takes, and hold up other sessions on that table meanwhile. The ones that touch busy tables:
  - 041 re-checks every row of the replication outbox while holding its lock; secret, policy, API key and tenant writes wait.
  - 044 renumbers the whole replication outbox while holding its lock; secret, policy, API key and tenant writes wait. Measured on a laptop at about 12 seconds per 200,000 events.
  - 045 locks `shared.api_keys`, so logins queue behind it.
  - 046, 050 and 053 lock `shared.secrets`; 050 also updates rows, about 1 second per million secrets.
  - 051 locks `system.tenants` and the outbox, and briefly blocks writes to every table that holds tenant data while it adds a trigger to each.
  - 052 locks `system.key_descriptors`.
- `postgres:16-alpine` must be pullable: the migration Job and every init container use it. ([#125](https://github.com/bwalia/wslvault/pull/125))

#### Before you upgrade

- **Check the outbox size** in each region and plan a quiet window if it is large ([#122](https://github.com/bwalia/wslvault/pull/122)):

  ```sql
  SELECT count(*), pg_size_pretty(pg_total_relation_size('system.replication_events'))
  FROM system.replication_events;
  ```

- **Find policies that will deny everything.** A stored policy that policy-engine can't decode now denies all access to its holders. The deploy notes of [#134](https://github.com/bwalia/wslvault/pull/134) have a read-only query that lists them; expect no rows, and fix any it returns first. Run it as the table owner, because the application role sees no rows.
- **Plan for transit keys and PKI CAs.** The v1.0.34 chart gave transit-engine and pki-engine no database. Unless you added `DATABASE_URL` yourself through `extraEnv`, each pod kept its own transit keys and CAs in memory: they were lost whenever the pod restarted, and the two replicas never shared them. The upgrade restarts every pod, so any that remain are lost too. Data encrypted under such a key can be decrypted only by the pod that still holds it, and only until that pod restarts. If you need such data, decrypt it through that pod before you upgrade (a request through the Service can reach either replica), then encrypt it again under a key created after the upgrade. Create CAs and roles again after the upgrade. Certificates issued by the old CAs can't be revoked through the vault, so remove those CAs from your trust stores and reissue the certificates. ([#97](https://github.com/bwalia/wslvault/pull/97), [#100](https://github.com/bwalia/wslvault/pull/100))
- **Move hand-made settings into your values file.** The upgrade re-renders everything the chart manages, so values passed with `--set` on an earlier upgrade, and `kubectl` edits to the chart's Deployments, ConfigMaps or Secrets, can be overwritten. Put them in the values file you deploy with first. If you set up Kubernetes login on v1.0.34 by adding `VAULT_K8S_CONFIG` yourself, move it to the new `identityService.kubernetesAuth` values, which render the same variable and also mount the service-account token and cluster CA it now reads by default.
- **Kubernetes auth roles:** each role's `tenant_id` must be a tenant UUID, and misspelled fields (such as `audiences` for `audience`) are now refused; such a role is left out. In JWKS mode an `issuer` is now required; without it, Kubernetes login is disabled at startup with an error in the log. ([#142](https://github.com/bwalia/wslvault/pull/142))
- **AWS IAM and Azure logins** no longer fall back to the tenant the caller claims. Map every AWS account and Azure AD tenant you accept to a tenant UUID in identity-service's `VAULT_AWS_ACCOUNT_TENANT_MAP` and `VAULT_AZURE_TENANT_MAP` (JSON objects; set them through `identityService.extraEnv`). Check that the JSON is valid: a map that doesn't parse is ignored, and every login by that method is then refused. ([#97](https://github.com/bwalia/wslvault/pull/97))
- **Confirm old secret rotations.** Migration 047 limits a pending rotation to 7 days from when it started, so any older one expires at the upgrade. Its unconfirmed value is discarded, unrecoverably, on the next write, rollback or rotation of that secret. Confirm any rotation whose new value is already in use before you upgrade. ([#129](https://github.com/bwalia/wslvault/pull/129))
- **Internal token already in your Secret?** If `secrets.existingSecret` already holds an `internal-token` key, the new chart passes it to every service. With the default `internalAuth.enforce: true`, the first new pods would refuse calls from pods not yet replaced. Set `internalAuth.enforce: false` for the upgrade, then continue from step 2 of "Switching it on" in the [runbook](https://github.com/bwalia/wslvault/blob/main/deploy/gitops/README.md#internal-service-token). ([#126](https://github.com/bwalia/wslvault/pull/126))
- **PKI callers** get 403 until you grant them, for example `{"paths": ["pki/**"], "capabilities": ["read", "write", "delete"]}` in a policy they hold. ([#117](https://github.com/bwalia/wslvault/pull/117))
- **agent-proxy routes** (only if you enabled agent-proxy): Kubernetes principals become `k8s:<namespace>:<serviceaccount>`. Routes for a namespace named `k8s`, `aws`, `azure`, `mtls` or `oidc`, and patterns that start with `k8s:`, change meaning; add the new form next to the old one before you upgrade, and remove the old one an hour after. Device-flow users become `oidc:<provider>:<sub>` in the same way. ([#158](https://github.com/bwalia/wslvault/pull/158), [#162](https://github.com/bwalia/wslvault/pull/162))
- **PostgreSQL access:** after the upgrade only this release's pods reach PostgreSQL over the pod network. If anything else connects to it that way (a backup job from another chart, for example), give it a NetworkPolicy lane first. ([#128](https://github.com/bwalia/wslvault/pull/128))
- **Remove `ROTATION_WEBHOOK_MAX_RETRIES`** from lease-manager's environment if you set it; it is no longer read. ([#151](https://github.com/bwalia/wslvault/pull/151))

#### Replication-agent rules

- **Never run a replication-agent from before v1.0.40 against the upgraded schema.** A v1.0.34 agent cannot store the data keys it receives once migration 040 has run, so secrets a peer writes under those keys become unreadable in that region for good; and an agent rolled back below migration 044 stops replicating until it is rolled forward. ([#103](https://github.com/bwalia/wslvault/pull/103), [#122](https://github.com/bwalia/wslvault/pull/122))
- To make sure of it, scale the region's replication-agent to zero just before its upgrade. `helm upgrade` sets the replica count back from the chart, with the new image, and the new pods wait for the migrations. Pausing replication is safe: the new agent resumes where the old one stopped. ([#122](https://github.com/bwalia/wslvault/pull/122))
- Once 040 has run, never run a replication-agent older than v1.0.40 again, whether you roll back its image alone or the whole release. If you must roll the release back, keep replication-agent at zero replicas until you roll forward.
- While one region still runs v1.0.34:
  - don't delete policies: that region skips the delete and never receives it again;
  - avoid deleting or destroying secret versions: that region applies them by version number, which can hit a different version where the two regions' histories differ;
  - don't erase tenants: wait until every region runs migration 051. ([#106](https://github.com/bwalia/wslvault/pull/106), [#156](https://github.com/bwalia/wslvault/pull/156))
- The first poll after the upgrade re-delivers some events. This is expected and harmless. ([#122](https://github.com/bwalia/wslvault/pull/122))
- If you ever roll a replication-agent back below migration 051 and then forward again, run `SELECT system.reannounce_erasures();` in every region. ([#156](https://github.com/bwalia/wslvault/pull/156))

#### Behavior changes to expect

- Platform administrators who are not superusers get 403 when they rotate or revoke a superuser key; use a superuser token or the bootstrap `X-Admin-Token`. ([#161](https://github.com/bwalia/wslvault/pull/161))
- Rotating a revoked key answers 409 `key_revoked` instead of issuing a replacement, and rotating a key with an authenticator needs crypto-service (503 `crypto_unavailable`). ([#159](https://github.com/bwalia/wslvault/pull/159))
- An HS256 token that carries the platform-admin policy is refused. Deployments without per-tenant signing keys must use `X-Admin-Token` for administration. ([#116](https://github.com/bwalia/wslvault/pull/116))
- A token whose tenant is missing or deleted gets 401, including tokens issued before the upgrade. ([#150](https://github.com/bwalia/wslvault/pull/150))
- The MFA lockout can last up to 24 hours per region, and there is no administrator unlock: wait for it to expire, or create a new key and enroll it again. Rotating the key does not help, because the lock moves with the authenticator. ([#152](https://github.com/bwalia/wslvault/pull/152), [#159](https://github.com/bwalia/wslvault/pull/159))
- Users without the administrator policy see only their own leases in the console and SDKs. ([#133](https://github.com/bwalia/wslvault/pull/133))
- Kubernetes callers appear under their new `k8s:` principal in audit records from the upgrade on; filter on both forms for reports that span it. ([#158](https://github.com/bwalia/wslvault/pull/158))
- Writes to a secret with a rotation in progress get 409 instead of 500. ([#129](https://github.com/bwalia/wslvault/pull/129))
- `POST /v1/secret/rotate/<path>` answers 400 when `timeout_secs` is outside 60–604800. ([#129](https://github.com/bwalia/wslvault/pull/129))
- The first rotation sweep after the upgrade sends one reminder for every overdue secret that has a rotation schedule. ([#147](https://github.com/bwalia/wslvault/pull/147))
- Alerts keyed on 500s from login will see 503s while crypto-service is sealed or unreachable. ([#160](https://github.com/bwalia/wslvault/pull/160))
- SDK clients written against the old audit field names, or relying on POST retries after timeouts, need updating. ([#112](https://github.com/bwalia/wslvault/pull/112), [#141](https://github.com/bwalia/wslvault/pull/141))

#### Transit during and after the upgrade

- Roll back transit-engine's chart and image together: the chart's readiness probe uses `/ready`, which older transit images don't serve, so an image-only rollback never becomes ready. ([#155](https://github.com/bwalia/wslvault/pull/155))
- Don't rotate transit keys until the rollout has finished. ([#127](https://github.com/bwalia/wslvault/pull/127))
- Keep `VAULT_ROOT_KEY` on transit-engine for now. New pods wrap every key through crypto-service and log `transit key sweep complete` once existing keys are migrated. **Never blank the legacy key copies by hand**: a later release removes them safely. ([#155](https://github.com/bwalia/wslvault/pull/155))
- If new transit pods don't become ready, their log says why on a line starting `not ready:` (internal token mismatch, vault sealed, or crypto-service unreachable). ([#155](https://github.com/bwalia/wslvault/pull/155))

#### After you upgrade

- **Re-send tenant settings.** Once every region runs v1.0.60 or later, run this once in each region, so tenants created before the upgrade get the same kind, environments and tags everywhere ([#138](https://github.com/bwalia/wslvault/pull/138)):

  ```sql
  SELECT system.reannounce_tenants();
  ```

- **Re-write labeled secrets.** Secret labels (environment, tags) set before the upgrade never replicated and nothing re-sends them: write such secrets again, with their labels, in the region that holds the right ones. ([#138](https://github.com/bwalia/wslvault/pull/138))
- **Check replication** in both regions: `vault_replication_parked_events` and `vault_replication_peer_halted` should read 0, and `vault_replication_outbox_held_seconds` should stay near 0. ([#122](https://github.com/bwalia/wslvault/pull/122))
- **Switch on the internal service token.** Until it is set, internal gRPC trusts any caller that can reach it. Unless your Secret already held one (see "Before you upgrade"), don't set it in the same deploy as the upgrade from v1.0.34. Afterwards, follow the [runbook](https://github.com/bwalia/wslvault/blob/main/deploy/gitops/README.md#internal-service-token): deploy with `internalAuth.enforce: false`, then check that `wslvault_internal_calls_unverified_total` stops rising on crypto-service, identity-service, policy-engine, lease-manager and audit-service. They serve it on port 9090, which the chart doesn't scrape (see below), so read it there, for example with `kubectl port-forward`. Then set `enforce` to `true`. ([#102](https://github.com/bwalia/wslvault/pull/102), [#126](https://github.com/bwalia/wslvault/pull/126))
- **Review API keys rotated before the upgrade.** Superuser keys rotated by a non-superuser, and MFA keys left without an authenticator by an earlier rotation, may be in the wrong hands. The deploy notes of [#159](https://github.com/bwalia/wslvault/pull/159) and [#161](https://github.com/bwalia/wslvault/pull/161) have read-only queries to find them; revoke any you can't account for and create fresh keys.
- **Trusted proxies.** Audit records now show the address of whatever connects to the service, usually your ingress. To record the end client, set `global.trustedProxyCidrs` once you have confirmed that every proxy in front of the services appends the client's address to `X-Forwarded-For`. ([#154](https://github.com/bwalia/wslvault/pull/154))
- **Good to know:** in the Helm chart, each pod's `prometheus.io/port` annotation names its HTTP port, but only replication-agent serves metrics there; the other services serve them on a separate port (9090), so their metrics are not scraped as shipped. Until that changes, watch the log lines "region promote ran but its audit record was not stored" and "MCP tool call ran but its audit record was not stored" rather than their counters. ([#148](https://github.com/bwalia/wslvault/pull/148))
