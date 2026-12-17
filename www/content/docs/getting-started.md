# Getting started

Placeholder for the getting started page. It exercises the renderer: code, tables, notes and links. The real content replaces this file.

## Before you begin

You need `curl` and a running vault at `$VAULT_ADDR`. See [Core concepts](/docs/concepts) and [the API overview](/docs/api#first-section).

- One item with `inline code`
- Two, with **bold** text
  - A nested item

> **Good to know:** placeholder note rendered as a blockquote.

## Log in

```bash
curl -s -X POST "$VAULT_ADDR/v1/auth/api-key" \
  -H "Content-Type: application/json" \
  -d '{"api_key": "wslv_placeholder"}'
```

```json
{
  "token": "eyJ...",
  "expires_in": 3600
}
```

### Headers

| Header | Required | Purpose |
|---|---|---|
| `X-Vault-Token` | Yes | Placeholder purpose that is long enough to wrap onto a second line in a narrow column |
| `Content-Type` | For bodies | `application/json` |

## Next steps

1. Read [Secrets](/docs/secrets).
2. Read the [release notes](/releases).
3. Visit [GitHub](https://github.com/bwalia/wslvault).
