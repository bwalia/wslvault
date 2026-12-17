# CLI and SDKs

This page covers the `wslvault` command-line tool and the client libraries for Go, Python, TypeScript and Rust: how to install them, sign in, and run the common operations. It is for developers and operators who would rather not write raw HTTP calls. Everything here is built from the [WSLVault repository](https://github.com/bwalia/wslvault); there are no published binaries or registry packages.

## The wslvault CLI

### Install

Build it from source with Rust 1.94.1 or later:

```bash
git clone https://github.com/bwalia/wslvault.git
cd wslvault
cargo install --locked --path wslvault-cli
wslvault --version
```

On Linux the repository's Cargo configuration links with `lld`, so install it first (for example `apt-get install lld`). The CLI uses rustls, so it needs no OpenSSL.

### Sign in

The CLI works with a token, not with an API key. Exchange your API key for a token, then save it:

```bash
export WSLVAULT_ADDR=https://vault.example.com

jq -n --arg k "$WSLVAULT_API_KEY" '{api_key: $k}' \
  | curl -sS --fail -X POST "$WSLVAULT_ADDR/v1/auth/api-key" \
      -H "Content-Type: application/json" -d @- \
  | jq -r .token

wslvault identity login
```

`wslvault identity login` prompts for the token (so it stays out of your shell history), checks it with `GET /v1/auth/token/lookup-self`, and saves it in `~/.wslvault/config.toml` with mode `0600`. Add `--profile prod` to save it in a named profile. If your API key requires MFA, complete the login as described in [Authentication](/docs/authentication) and pass the resulting token.

The token is valid for one hour. When commands start failing with `401`, sign in again.

### Configuration

| Flag | Environment variable | Meaning |
|---|---|---|
| `--addr` | `WSLVAULT_ADDR` | Server address. Default from the config file, otherwise `http://localhost:8443`. |
| `--token` | `WSLVAULT_TOKEN` | Token, overriding the config file. |
| `--profile` | `WSLVAULT_PROFILE` | Profile section of the config file to use. |
| `--format` | | `text` (default), `json` or `yaml`. |
| `--tenant-id` | `WSLVAULT_TENANT_ID` | Sent as a header the server ignores by default. The tenant comes from your token. |

`wslvault init` writes the config file interactively. `wslvault completion bash` (or `zsh`, `fish`, `powershell`, `elvish`) prints shell completions.

### Secrets

```bash
# Write a secret: each -d adds one key, stored as a JSON string value
wslvault secret put myapp/database -d username=app -d password=example-only

# Write only if the current version is 1
wslvault secret put myapp/database -d username=app -d password=next --cas 1

# Read the newest version, a specific version, or one field
wslvault secret get myapp/database
wslvault secret get myapp/database --secret-version 1
wslvault secret get myapp/database -f password

# List paths under a prefix
wslvault secret list myapp/

# Soft delete or destroy versions
wslvault secret delete myapp/database -v 2
wslvault secret destroy myapp/database -v 1 2

# Rotation schedule (see the Secrets page)
wslvault secret rotation-schedule set myapp/database \
  --interval-seconds 2592000 --webhook https://hooks.example.com/wslvault/rotation
wslvault secret rotation-schedule get myapp/database
wslvault secret rotation-schedule clear myapp/database
```

Values given with `-d` appear in your shell history and process list. For real credentials, prefer writing through an SDK or the API with the value read from a file.

### Transit

Plaintext and data to sign are passed base64-encoded:

```bash
wslvault transit create-key payments
wslvault transit encrypt payments "$(printf '%s' '4111 1111 1111 1111' | base64)"
wslvault transit decrypt payments 'vault:v1:Wq3Jb0n7...'
wslvault transit rotate-key payments
wslvault transit sign payments "$(printf '%s' 'order-1042' | base64)"
wslvault transit verify payments "$(printf '%s' 'order-1042' | base64)" '<signature>'
```

`create-key` creates AES-256-GCM keys only. For Ed25519 keys, rewrap and HMAC, use the API (see [Transit encryption](/docs/transit)).

### Other commands

| Command | What it does | Notes |
|---|---|---|
| `wslvault api-key create --name ci-deploy --tenant-id <uuid> --policies a,b` | Create an API key | Needs an administrator token. Keys are created in the token's own tenant, whatever `--tenant-id` says. |
| `wslvault api-key list\|revoke\|rotate --tenant-id <uuid>` | Manage API keys | As above |
| `wslvault tenant list\|get\|delete` | Manage tenants | Platform administrator |
| `wslvault policy list\|get\|delete` | Read and delete policies | |
| `wslvault lease list [--state active]`, `lease renew`, `lease revoke` | Manage leases | |
| `wslvault mcp list-tools\|call\|get-secret\|list-secrets\|encrypt\|decrypt` | Call the MCP server and secret API | |
| `wslvault region ...`, `wslvault cluster ...` | Multi-region status | Platform administrator |

### Commands that do not work against a standard deployment

- `wslvault policy create` sends a body the policy service does not accept. Create policies with the API: see [Tenants, policies and access control](/docs/tenants-and-policies).
- `wslvault tenant create` does not send the required `root_key_id`, so the server refuses it. Create tenants with the API: see [Tenants, policies and access control](/docs/tenants-and-policies).
- `wslvault identity create-service-account` and `list-service-accounts` call `/v1/identity/service-accounts`, which is not served.
- `wslvault sync` and `wslvault integration` call `/v1/sys/sync` and `/v1/sys/integrations`, which the Helm chart's Ingress does not route to the service that serves them.
- `wslvault status` and `wslvault operator` probe `/health` paths that the Ingress does not route to them (with `replicationAgent.publishPeerEndpoint` set, `/health` reaches replication-agent instead, so `wslvault status` can report healthy while the API is down). Use `curl "$VAULT_ADDR/healthz"` instead (see [Health checks](/docs/api#health-checks)).

## SDKs

Four SDKs live in the repository under `sdks/`. They all:

- take a token, or exchange an API key for one (and handle the MFA challenge);
- store secrets as JSON objects and do the base64 encoding for you;
- send the token as `Authorization: Bearer`;
- accept an optional tenant ID, which they send as a header the server ignores by default. The tenant comes from the token.

Tokens expire after one hour and are not renewable. A long-running process must log in again before then, or when a call fails with an authentication error.

### What each SDK covers

| Feature | Go | Python | TypeScript | Rust |
|---|---|---|---|---|
| API key login with MFA | yes | yes | yes | yes |
| Read newest version, write, soft delete, list | yes | yes | yes | yes |
| Read a specific version | no | no | no | no |
| Destroy | yes | no | no | no |
| Rotation schedule | yes | yes | yes | no |
| Two-phase rotation, metadata, version list | no | no | no | no |
| Transit: encrypt, decrypt, sign, verify, HMAC, create and rotate AES keys | yes | yes | yes | yes |
| Transit: rewrap, Ed25519 keys, public keys | no | no | no | no |
| PKI | no | no | no | no |
| Kubernetes login | no | no | no | no |
| Tenants, API keys, policies, leases | yes | yes | yes | yes |

For anything marked "no", call the [API](/docs/api) directly with the same token.

Each SDK also has an audit section that calls `GET /v1/audit/events`. audit-service serves that path on its own port, but the Helm chart's Ingress does not route it, so through the public address those calls fail with `404`.

### Go

```bash
go get github.com/bwalia/wslvault/sdks/go@main
```

```go
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	wslvault "github.com/bwalia/wslvault/sdks/go"
)

func main() {
	ctx := context.Background()

	client, err := wslvault.NewClient(wslvault.Config{
		Endpoint:   "https://vault.example.com",
		Timeout:    10 * time.Second,
		MaxRetries: 3,
	})
	if err != nil {
		log.Fatal(err)
	}

	// Exchange an API key for a one-hour token; the client keeps it.
	if _, err := client.LoginWithAPIKey(ctx, os.Getenv("WSLVAULT_API_KEY")); err != nil {
		var mfa *wslvault.VaultMFARequiredError
		if errors.As(err, &mfa) {
			_, err = client.LoginWithMFA(ctx, mfa.Challenge, os.Getenv("WSLVAULT_TOTP_CODE"))
		}
		if err != nil {
			log.Fatal(err)
		}
	}

	if _, err := client.Secrets.Put(ctx, "myapp/database", map[string]interface{}{
		"username": "app",
		"password": "example-only",
	}); err != nil {
		log.Fatal(err)
	}

	secret, err := client.Secrets.Get(ctx, "myapp/database")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(secret.Version, secret.Data["username"])

	enc, err := client.Transit.Encrypt(ctx, "payments",
		base64.StdEncoding.EncodeToString([]byte("4111 1111 1111 1111")))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(enc.Ciphertext)
}
```

The Go SDK needs Go 1.22 and has no dependencies outside the standard library. `MaxRetries` defaults to 0 (no retries); `Timeout` defaults to 30 seconds. Retries cover network errors, `408`, `429`, `500`, `502`, `503` and `504` for reads and deletes, but a write is retried only if it was never sent or was answered `429`. `Retry-After` is honored up to 10 seconds. `Secrets.Get` returns an error if the stored value is not a JSON object.

### Python

```bash
pip install "git+https://github.com/bwalia/wslvault.git#subdirectory=sdks/python"
```

```python
import asyncio
import base64
import os

from wslvault import VaultMfaRequiredError, WslVaultClient


async def main() -> None:
    async with WslVaultClient(endpoint="https://vault.example.com") as client:
        try:
            await client.login_with_api_key(os.environ["WSLVAULT_API_KEY"])
        except VaultMfaRequiredError as mfa:
            await client.login_with_mfa(mfa.challenge, os.environ["WSLVAULT_TOTP_CODE"])

        await client.secrets.put("myapp/database", {"username": "app", "password": "example-only"})
        secret = await client.secrets.get("myapp/database")
        print(secret.version, secret.data["username"])

        enc = await client.transit.encrypt(
            "payments", base64.b64encode(b"4111 1111 1111 1111").decode()
        )
        print(enc.ciphertext)


asyncio.run(main())
```

The Python SDK is async only, needs Python 3.9 or later, and depends on `httpx` and `pydantic` 2. `max_retries` defaults to 3 and `timeout` to 30 seconds. Errors are subclasses of `VaultError`: `VaultAuthError`, `VaultPermissionError`, `VaultNotFoundError`, `VaultApiError`, `VaultConnectionError`, `VaultInvalidPathError` and `VaultMfaRequiredError`.

### TypeScript

The package is not on npm. Build it from a clone and install it into your project:

```bash
cd wslvault/sdks/typescript
npm ci
npm run build
cd /path/to/your-app
npm install /path/to/wslvault/sdks/typescript
```

```typescript
import { WslVaultClient, VaultMfaRequiredError } from "wslvault";

async function main(): Promise<void> {
  const client = new WslVaultClient({ endpoint: "https://vault.example.com" });

  try {
    await client.loginWithApiKey(process.env.WSLVAULT_API_KEY!);
  } catch (err) {
    if (!(err instanceof VaultMfaRequiredError)) throw err;
    await client.loginWithMfa(err.challenge, process.env.WSLVAULT_TOTP_CODE!);
  }

  await client.secrets.put("myapp/database", { username: "app", password: "example-only" });
  const secret = await client.secrets.get("myapp/database");
  console.log(secret.version, secret.data["username"]);

  const enc = await client.transit.encrypt(
    "payments",
    Buffer.from("4111 1111 1111 1111").toString("base64"),
  );
  console.log(enc.ciphertext);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
```

The TypeScript SDK uses the built-in `fetch`, so it needs Node.js 18 or later. Options are `endpoint`, `token`, `tenantId`, `timeoutMs` (default 30000) and `maxRetries` (default 3). Errors are subclasses of `VaultError`, as in Python, plus `VaultConflictError`.

### Rust

```toml
[dependencies]
wslvault-sdk = { git = "https://github.com/bwalia/wslvault" }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

```rust
use wslvault_sdk::VaultClient;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let login = VaultClient::builder()
        .endpoint("https://vault.example.com")
        .build()?;
    let auth = login
        .authenticate_api_key(&std::env::var("WSLVAULT_API_KEY")?)
        .await?;

    // The SDK does not install the token: build a client with it.
    let client = VaultClient::builder()
        .endpoint("https://vault.example.com")
        .token(&auth.token)
        .build()?;

    client
        .write_secret(
            "myapp/database",
            serde_json::json!({"username": "app", "password": "example-only"}),
        )
        .await?;
    let secret = client.read_secret("myapp/database").await?;
    println!("{} {}", secret.version, secret.data["username"]);
    Ok(())
}
```

A key that requires MFA makes `authenticate_api_key` return `VaultClientError::MfaRequired { challenge, .. }`; finish with `authenticate_mfa`. The builder defaults are a 30-second timeout and 3 retries.

## Examples

The repository's [`examples/`](https://github.com/bwalia/wslvault/tree/main/examples) directory has small programs in Bash (curl and jq), Go, Node.js, Java, PHP and Rust that sign in with an API key and read and write secrets.
