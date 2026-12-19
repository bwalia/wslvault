# WSLVault documentation

Everything you need to run WSLVault and to build on it: a quick start, guides for each feature, and the operator's handbook. The docs are for developers who store and read secrets from their applications, and for operators who deploy, secure and monitor WSLVault.

## What WSLVault is

WSLVault is a multi-tenant secrets vault, written in Rust, with an API in the style of HashiCorp Vault. Each tenant's secrets, policies and API keys are isolated from every other tenant's, and every secret is encrypted with AES-256-GCM under a key hierarchy that starts at one root key. Alongside versioned secrets it offers encryption as a service, a per-tenant certificate authority, a hash-chained audit log and replication between two regions. It runs as a set of small services on Kubernetes, installed with a Helm chart, with a web console for people and a CLI and SDKs for code.

## Start here

- [Getting started](/docs/getting-started): run WSLVault on one machine with Docker, then create a tenant, sign in and store your first secret.
- [Core concepts](/docs/concepts): tenants, principals, tokens, policies, secrets and the key hierarchy, and how a request is handled.

## Using WSLVault

- [Authentication](/docs/authentication): API keys, signing in, multi-factor authentication, rotation and revocation, and the other login methods.
- [Tenants and policies](/docs/tenants-and-policies): create and manage tenants, invite people, and write the policies that decide who can do what.
- [Secrets](/docs/secrets): write, read, version, delete and rotate secrets, natively or through the Vault KV v2 compatible API.
- [Transit encryption](/docs/transit): encrypt, decrypt, sign and HMAC data with keys that never leave WSLVault.
- [PKI and certificates](/docs/pki): run a certificate authority per tenant and issue, sign and revoke certificates.
- [Kubernetes and External Secrets](/docs/kubernetes): deliver secrets to workloads with the External Secrets Operator.
- [CLI and SDKs](/docs/cli-and-sdks): the `wslvault` command-line tool and the Go, Python, TypeScript and Rust SDKs.

## Operating WSLVault

- [Operations](/docs/operations): install with Helm, manage the required secrets, migrations, upgrades, sealing, backups and monitoring, plus a hardening checklist.
- [Multi-region replication](/docs/replication): run two regions that replicate to each other, what replicates and how conflicts resolve, and how to monitor and recover replication.
- [Security](/docs/security): what WSLVault protects and how, its known limitations, and how to report a vulnerability.

## Reference

- [API overview](/docs/api): base URLs, authentication headers, the route map, errors and status codes.

## Getting help

- **Questions and bugs:** open an issue on [GitHub](https://github.com/bwalia/wslvault/issues). Include the release you run, what you did, and the response or log line you got. Leave out tokens, API keys and secret values.
- **Security problems:** don't open a public issue. Follow [Reporting a vulnerability](/docs/security#reporting-a-vulnerability).
- **Releases:** the [release notes](/releases) say what changed in each release and how to upgrade. Each release is also on [GitHub](https://github.com/bwalia/wslvault/releases).
- **Source:** the code, the Helm chart and the database migrations are at [github.com/bwalia/wslvault](https://github.com/bwalia/wslvault).
