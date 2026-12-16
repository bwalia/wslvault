#!/usr/bin/env bash
# Guards two properties of wslvault-mesh-keys.sh:
#
# 1. `apply_secret` carries `smtp-password`, `admin-token`, `internal-token`
#    and `internal-token-secondary` through a re-run. The Secret is written
#    with `kubectl create secret generic ... | kubectl apply -f -`, which
#    replaces `data` wholesale. Those keys are per-region config rather than
#    mesh material, so the script does not generate them — and before they
#    were carried forward, any re-run of adopt/create/copy-from silently
#    switched off invitation email and the bootstrap admin token. Dropping an
#    enforced internal token would stop every internal gRPC call.
# 2. `internal-token` steps refuse to run out of order, or before the region
#    runs a release with the enforce switch; `enable` refuses while any
#    deployment enforces. They patch only the token keys, swapping them in one
#    patch.
#
# Runs offline against a stubbed kubectl. No cluster, no credentials.
#
# Usage: scripts/test-mesh-keys-preservation.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="$SCRIPT_DIR/wslvault-mesh-keys.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Every `get ... jsonpath={.data.<key>}` answers from EXISTING_<KEY> (upper
# case, - as _); the mesh keys answer fixed values. `get deploy` answers each
# container's VAULT_INTERNAL_TOKEN_ENFORCE from DEPLOY_ENFORCE.
mkdir -p "$TMP/bin"
cat >"$TMP/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
args="$*"
case "$args" in
  *"create namespace"*) echo "apiVersion: v1"; exit 0 ;;
  *"apply -f -"*)       cat >/dev/null; exit 0 ;;
  *"jsonpath={.data.root-key}"*)               printf %s ROOT  | base64; exit 0 ;;
  *"jsonpath={.data.jwt-secret}"*)             printf %s JWT   | base64; exit 0 ;;
  *"jsonpath={.data.pki-root-key}"*)           printf %s PKI   | base64; exit 0 ;;
  *"jsonpath={.data.replication-peer-token}"*) printf %s PEER  | base64; exit 0 ;;
  *"jsonpath={.data.audit-signing-key}"*)      printf %s AUDIT | base64; exit 0 ;;
  *"jsonpath={.data."*)
      key="${args#*jsonpath=\{.data.}"; key="${key%%\}*}"
      var="EXISTING_$(printf %s "$key" | tr 'a-z-' 'A-Z_')"
      [ -n "${!var:-}" ] && printf %s "${!var}" | base64 || true; exit 0 ;;
  *"get secret"*)            exit 0 ;;
  *"get deploy"*)            printf %s "${DEPLOY_ENFORCE-false false }"; exit 0 ;;
  *"create secret generic"*) printf '%s\n' "$args" >>"$CAPTURE"; echo "kind: Secret"; exit 0 ;;
  *"patch secret"*)          printf '%s\n' "$args" >>"$CAPTURE"; exit 0 ;;
esac
exit 0
STUB
chmod +x "$TMP/bin/kubectl"
export CAPTURE="$TMP/cap"

fails=0
ok()   { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n        %s\n' "$1" "$2"; fails=$((fails + 1)); }

run() { # run <args...>: the script against the stub, output kept in $TMP/out
  : >"$CAPTURE"
  PATH="$TMP/bin:$PATH" NAMESPACES="target" SECRET_NAME="wslvault-mesh-keys" \
    bash "$TARGET" "$@" >"$TMP/out" 2>&1
}

literal() { # literal <key>: the value copy-from wrote for <key>
  grep -o -- "--from-literal=$1=[^ ]*" "$CAPTURE" | head -1 | cut -d= -f3- || true
}

carried() { # carried <label> <key>=<want>...
  local label="$1" pair key want got bad=""; shift
  run copy-from source || true
  for pair in "$@"; do
    key="${pair%%=*}"; want="${pair#*=}"; got="$(literal "$key")"
    [ "$got" = "$want" ] || bad="$bad $key: want '$want' got '$got';"
  done
  if [ -z "$bad" ]; then ok "$label"; else fail "$label" "$bad"; fi
}

printf 'apply_secret key preservation\n'
EXISTING_SMTP_PASSWORD=PRESERVED_PW EXISTING_ADMIN_TOKEN=PRESERVED_TOK \
EXISTING_INTERNAL_TOKEN=ITOK EXISTING_INTERNAL_TOKEN_SECONDARY=ITOK2 \
  carried "existing keys survive a re-run" smtp-password=PRESERVED_PW \
    admin-token=PRESERVED_TOK internal-token=ITOK internal-token-secondary=ITOK2
SMTP_PASSWORD=ENV_PW VAULT_ADMIN_TOKEN=ENV_TOK \
  carried "environment seeds a first value" smtp-password=ENV_PW admin-token=ENV_TOK
EXISTING_SMTP_PASSWORD=OLD_PW SMTP_PASSWORD=NEW_PW \
  carried "environment overrides what is stored" smtp-password=NEW_PW admin-token=
carried "absent on both sides stays empty" smtp-password= admin-token= \
  internal-token= internal-token-secondary=

printf '\ninternal-token steps\n'
patch_data() { # the decoded data of the one patch the last run sent
  [ "$(grep -c 'patch secret' "$CAPTURE")" = 1 ] || { echo "no single patch"; return; }
  grep -o -- "-p .*" "$CAPTURE" | cut -c4- | python3 -c '
import base64, json, sys
d = json.load(sys.stdin)["data"]
print(" ".join(f"{k}={base64.b64decode(v).decode() if v else None}" for k, v in sorted(d.items())))' \
    || echo "unreadable patch"
}

step() { # step <label> <step> <want: "refused" or the decoded patch>
  local label="$1" name="$2" want="$3" got
  if run internal-token target "$name"; then
    got="$(patch_data)"
    # A generated token is 64 hex characters; anything else is passed through.
    got="$(printf %s "$got" | sed -E 's/=[0-9a-f]{64}( |$)/=<new>\1/g')"
  else
    got="refused"
    [ ! -s "$CAPTURE" ] || got="refused, but patched anyway"
  fi
  if [ "$got" = "$want" ]; then ok "$label"; else fail "$label" "want '$want' got '$got'"; fi
}

step "enable sets a new token" enable "internal-token=<new>"
EXISTING_INTERNAL_TOKEN=OLD step "enable refuses to replace a token" enable refused
step "rotate-begin needs a token" rotate-begin refused
EXISTING_INTERNAL_TOKEN=OLD \
  step "rotate-begin adds a secondary" rotate-begin "internal-token-secondary=<new>"
EXISTING_INTERNAL_TOKEN=OLD EXISTING_INTERNAL_TOKEN_SECONDARY=NEW \
  step "rotate-begin refuses a second rotation" rotate-begin refused
EXISTING_INTERNAL_TOKEN=OLD step "rotate-swap needs a secondary" rotate-swap refused
EXISTING_INTERNAL_TOKEN=OLD EXISTING_INTERNAL_TOKEN_SECONDARY=NEW \
  step "rotate-swap swaps in one patch" rotate-swap \
    "internal-token=NEW internal-token-secondary=OLD"
EXISTING_INTERNAL_TOKEN=OLD step "rotate-end needs a secondary" rotate-end refused
EXISTING_INTERNAL_TOKEN=NEW EXISTING_INTERNAL_TOKEN_SECONDARY=OLD \
  step "rotate-end removes the secondary" rotate-end "internal-token-secondary=None"
step "an unknown step is refused" rotate refused
DEPLOY_ENFORCE="" step "every step needs a release that has the switch" enable refused
DEPLOY_ENFORCE="" EXISTING_INTERNAL_TOKEN=OLD \
  step "  rotate-begin too" rotate-begin refused
DEPLOY_ENFORCE="false true " step "enable refuses while a deployment enforces" enable refused
DEPLOY_ENFORCE="false flase " step "  and reads a typo as enforcing, as services do" enable refused
DEPLOY_ENFORCE="0 FALSE " step "  and accepts 0 and FALSE" enable "internal-token=<new>"
DEPLOY_ENFORCE="true true " EXISTING_INTERNAL_TOKEN=OLD \
  step "rotation runs while enforcing" rotate-begin "internal-token-secondary=<new>"

[ "$fails" -eq 0 ] || { printf '\n%d check(s) failed\n' "$fails"; exit 1; }
printf '\nall checks passed\n'
