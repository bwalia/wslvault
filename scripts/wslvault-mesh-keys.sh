#!/usr/bin/env bash
# Create or rotate the shared key material every wslvault region must hold.
#
# WHY THIS IS ONE SECRET IN EVERY REGION, NOT ONE PER REGION
#   region B decrypts ciphertext that region A encrypted, using its OWN root
#   key — so the root keys must be identical. A token minted by region A's
#   identity-service is verified by region B's secret-engine with its own JWT
#   secret — identical too. Peers authenticate to each other's replication API
#   with a shared bearer token. Generate these per region and the mesh looks
#   healthy while silently failing to replicate anything usable.
#
#   The keys never live in Git. This script writes them straight into each
#   region's namespace; the values files only reference the Secret by name.
#
# Usage:
#   ./scripts/wslvault-mesh-keys.sh adopt <namespace> [--release NAME]
#   ./scripts/wslvault-mesh-keys.sh create   [--dry-run]
#   ./scripts/wslvault-mesh-keys.sh copy-from <source-namespace>
#   ./scripts/wslvault-mesh-keys.sh db-secret <namespace> [--generate]
#   ./scripts/wslvault-mesh-keys.sh verify
#   ./scripts/wslvault-mesh-keys.sh internal-token <namespace> <step>
#
#   db-secret   Create the region's PostgreSQL credentials Secret
#               (wslvault-db-auth), OUTSIDE the chart's lifecycle. By default
#               it adopts the password the region's PostgreSQL already uses;
#               --generate mints a new one, which is only correct before the
#               database has been initialised. Needed because the subchart's
#               own wslvault-postgresql Secret carries no resource-policy:keep
#               and is deleted the moment auth.existingSecret is set.
#
#   adopt       Consolidate a region's EXISTING per-key Secrets
#               (<release>-root-key, -jwt-secret, -pki-root-key) into the mesh
#               Secret, preserving the exact key bytes. This is the path for
#               the first region: it already holds encrypted data, so its root
#               key must survive the move unchanged.
#   create      Generate fresh material and install it in every region. For a
#               mesh with no data yet. Refuses to overwrite an existing Secret
#               — a new root key makes every stored secret undecryptable.
#   copy-from   Copy one region's mesh Secret into the others (this is how a
#               new region joins a live mesh).
#   verify      Check that every region holds byte-identical material.
#   internal-token
#               Switch on or rotate one region's internal gRPC token. <step> is
#               enable, rotate-begin, rotate-swap or rotate-end. After each
#               step every pod restarts, and the next step waits for that:
#               deploy/gitops/README.md, "Internal service token". The token
#               is per region, not mesh material.
#
# Env:
#   KUBECONFIG   as usual
#   NAMESPACES   space-separated region namespaces
#                (default: "wslvault wslvault-b")
#   SECRET_NAME  default: wslvault-mesh-keys
set -euo pipefail

SECRET_NAME="${SECRET_NAME:-wslvault-mesh-keys}"
NAMESPACES="${NAMESPACES:-wslvault wslvault-b}"
DRY_RUN=""

die() { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
note() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# The keys the chart reads out of this Secret. Key names match
# secrets.existingSecretKeys in values.yaml.
apply_secret() {
  local ns="$1" root="$2" jwt="$3" pki="$4" peer="$5" audit="$6"
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  # `kubectl apply` of a generated Secret replaces `data` wholesale, so any key
  # not named below is silently dropped. These are not mesh material — they
  # are per-region config the chart reads out of the same Secret because
  # secrets.existingSecret redirects every lookup here — so carry forward
  # whatever the namespace already holds (smtp and admin can take a first
  # value from the environment). Without this, re-running the script switched
  # off invitation email and the bootstrap admin token, and would drop the
  # internal token, which once enforced stops every internal gRPC call.
  local smtp admin itok itok2
  smtp="${SMTP_PASSWORD:-$(current "$ns" smtp-password)}"
  admin="${VAULT_ADMIN_TOKEN:-$(current "$ns" admin-token)}"
  itok="$(current "$ns" internal-token)"
  itok2="$(current "$ns" internal-token-secondary)"

  # Empty is written rather than omitted: the chart marks these keys
  # `optional: true` and the services treat blank as unset, so an empty value
  # behaves exactly like an absent one and keeps this a single code path.
  kubectl -n "$ns" create secret generic "$SECRET_NAME" \
    --from-literal=root-key="$root" \
    --from-literal=jwt-secret="$jwt" \
    --from-literal=pki-root-key="$pki" \
    --from-literal=replication-peer-token="$peer" \
    --from-literal=audit-signing-key="$audit" \
    --from-literal=smtp-password="$smtp" \
    --from-literal=admin-token="$admin" \
    --from-literal=internal-token="$itok" \
    --from-literal=internal-token-secondary="$itok2" \
    --dry-run=client -o yaml | kubectl apply $DRY_RUN -f -
}

# One key of the namespace's mesh Secret, decoded; empty when absent.
current() {
  kubectl -n "$1" get secret "$SECRET_NAME" -o jsonpath="{.data.$2}" 2>/dev/null | base64 -d || true
}

cmd_adopt() {
  local ns="${1:-}" release="${RELEASE:-wslvault}"
  [ -n "$ns" ] || die "usage: $0 adopt <namespace> [--release NAME]"

  note "adopting existing key material from $ns (release $release)"

  # Read the keys the running region is ALREADY using. Generating new ones here
  # would orphan every secret it has encrypted so far.
  local root jwt pki
  root="$(kubectl -n "$ns" get secret "${release}-root-key" -o jsonpath='{.data.root-key}' 2>/dev/null | base64 -d)" \
    || die "${release}-root-key not found in $ns"
  jwt="$(kubectl -n "$ns" get secret "${release}-jwt-secret" -o jsonpath='{.data.jwt-secret}' 2>/dev/null | base64 -d)" \
    || die "${release}-jwt-secret not found in $ns"
  pki="$(kubectl -n "$ns" get secret "${release}-pki-root-key" -o jsonpath='{.data.pki-root-key}' 2>/dev/null | base64 -d)"

  [ -n "$root" ] || die "${release}-root-key in $ns has an empty root-key"
  [ -n "$jwt" ]  || die "${release}-jwt-secret in $ns has an empty jwt-secret"

  case "$root" in
    REPLACE_ME_WITH_A_REAL*) die "$ns is running with the chart's PLACEHOLDER root key.
       Adopting it would carry that placeholder into every region. Replace the
       key in $ns first (and re-encrypt any stored secrets)." ;;
  esac

  # The peer token is new — no existing region has one — so mint it here.
  local peer
  peer="$(openssl rand -hex 32)"

  # Same for the audit signing key, unless the region already carries one.
  local audit
  audit="$(kubectl -n "$ns" get secret "${release}-audit-signing-key" -o jsonpath='{.data.audit-signing-key}' 2>/dev/null | base64 -d || true)"
  [ -n "$audit" ] || audit="$(openssl rand -base64 48 | tr -d '\n')"

  for target in $NAMESPACES; do
    apply_secret "$target" "$root" "$jwt" "$pki" "$peer" "$audit"
    printf '  installed in %s\n' "$target"
  done
  note "done — the mesh now uses ${ns}'s existing keys, so its data stays readable"
}

cmd_create() {
  for ns in $NAMESPACES; do
    if kubectl -n "$ns" get secret "$SECRET_NAME" >/dev/null 2>&1; then
      die "$SECRET_NAME already exists in namespace $ns.
       Rotating the root key makes every secret already stored in the mesh
       undecryptable. To add a region to a live mesh use:
         $0 copy-from $ns"
    fi
  done

  note "generating shared mesh key material"
  # 32 bytes for the AES-256 keys, 64 for the HS256 signing secret, 32 for the
  # peer bearer token, 48 for the audit signing chain master key.
  local root jwt pki peer audit
  root="$(openssl rand -base64 32)"
  jwt="$(openssl rand -base64 64 | tr -d '\n')"
  pki="$(openssl rand -base64 32)"
  peer="$(openssl rand -hex 32)"
  audit="$(openssl rand -base64 48 | tr -d '\n')"

  for ns in $NAMESPACES; do
    apply_secret "$ns" "$root" "$jwt" "$pki" "$peer" "$audit"
    printf '  installed in %s\n' "$ns"
  done
  note "done — every region now holds identical key material"
}

cmd_copy_from() {
  local src="${1:-}"
  [ -n "$src" ] || die "usage: $0 copy-from <source-namespace>"
  kubectl -n "$src" get secret "$SECRET_NAME" >/dev/null 2>&1 \
    || die "$SECRET_NAME not found in namespace $src"

  note "copying $SECRET_NAME from $src"
  local root jwt pki peer audit
  root="$(kubectl -n "$src" get secret "$SECRET_NAME" -o jsonpath='{.data.root-key}' | base64 -d)"
  jwt="$(kubectl -n "$src" get secret "$SECRET_NAME" -o jsonpath='{.data.jwt-secret}' | base64 -d)"
  pki="$(kubectl -n "$src" get secret "$SECRET_NAME" -o jsonpath='{.data.pki-root-key}' | base64 -d)"
  peer="$(kubectl -n "$src" get secret "$SECRET_NAME" -o jsonpath='{.data.replication-peer-token}' | base64 -d)"
  audit="$(kubectl -n "$src" get secret "$SECRET_NAME" -o jsonpath='{.data.audit-signing-key}' | base64 -d)"

  # A region joining a mesh whose source Secret predates the peer token or the
  # audit key would otherwise get an empty value and fail closed.
  local backfill=""
  if [ -z "$peer" ]; then
    peer="$(openssl rand -hex 32)"; backfill="replication-peer-token"
  fi
  if [ -z "$audit" ]; then
    audit="$(openssl rand -base64 48 | tr -d '\n')"; backfill="${backfill:+$backfill and }audit-signing-key"
  fi
  if [ -n "$backfill" ]; then
    printf '  source has no %s; generating and\n' "$backfill"
    printf '  writing it back to %s as well\n' "$src"
    apply_secret "$src" "$root" "$jwt" "$pki" "$peer" "$audit"
  fi

  for ns in $NAMESPACES; do
    [ "$ns" = "$src" ] && continue
    apply_secret "$ns" "$root" "$jwt" "$pki" "$peer" "$audit"
    printf '  installed in %s\n' "$ns"
  done
  note "done"
}

DB_SECRET_NAME="${DB_SECRET_NAME:-wslvault-db-auth}"

cmd_db_secret() {
  local ns="${1:-}" generate="${2:-}"
  [ -n "$ns" ] || die "usage: $0 db-secret <namespace> [--generate]"
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f - >/dev/null

  local pw
  if [ "$generate" = "--generate" ]; then
    # Only safe before initdb: PostgreSQL stores the password in its data
    # directory, so changing it after the fact locks the region out.
    if kubectl -n "$ns" get statefulset wslvault-postgresql >/dev/null 2>&1; then
      die "PostgreSQL already exists in $ns.
       Its password is baked into the initialised data directory, so a
       generated one would not match. Adopt the existing password instead:
         $0 db-secret $ns"
    fi
    pw="$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-32)"
    note "generated a new database password for $ns"
  else
    # Adopt whatever the region is already using.
    pw="$(kubectl -n "$ns" get secret wslvault-postgresql -o jsonpath='{.data.password}' 2>/dev/null | base64 -d || true)"
    [ -n "$pw" ] || die "no wslvault-postgresql Secret in $ns to adopt from.
       For a region with no database yet, use: $0 db-secret $ns --generate"
    note "adopting the existing database password from $ns/wslvault-postgresql"
  fi

  # Both keys in one Secret: the PostgreSQL subchart reads postgres-password
  # (superuser) and password (app user); the wslvault services read password.
  kubectl -n "$ns" create secret generic "$DB_SECRET_NAME" \
    --from-literal=postgres-password="$pw" \
    --from-literal=password="$pw" \
    --from-literal=username=wslvault \
    --dry-run=client -o yaml | kubectl apply $DRY_RUN -f -
  printf '  %s/%s ready\n' "$ns" "$DB_SECRET_NAME"

  # The subchart's own Secret is about to disappear from the rendered manifest.
  # Without this annotation Helm deletes it on the next upgrade — and it is the
  # source this command just adopted from.
  if kubectl -n "$ns" get secret wslvault-postgresql >/dev/null 2>&1; then
    kubectl -n "$ns" annotate secret wslvault-postgresql \
      helm.sh/resource-policy=keep --overwrite >/dev/null
    printf '  annotated %s/wslvault-postgresql with resource-policy=keep\n' "$ns"
  fi
}

# Services accept internal-token or internal-token-secondary and send only
# internal-token. Pods read both when they start, so a step is safe only once
# every pod has restarted since the previous step: then any two pods, old or
# new, share a token one sends and the other accepts.
cmd_internal_token() {
  local ns="${1:-}" step="${2:-}"
  [ -n "$ns" ] && [ -n "$step" ] \
    || die "usage: $0 internal-token <namespace> enable|rotate-begin|rotate-swap|rotate-end"
  kubectl -n "$ns" get secret "$SECRET_NAME" >/dev/null 2>&1 \
    || die "$SECRET_NAME not found in namespace $ns"

  # What the running deployments do with the token, one word per container.
  # Empty: a release from before the secondary token and the enforce switch,
  # where a restart with a token set would make the first new pods refuse the
  # old ones.
  local enforce
  enforce="$(kubectl -n "$ns" get deploy \
    -o jsonpath='{.items[*].spec.template.spec.containers[*].env[?(@.name=="VAULT_INTERNAL_TOKEN_ENFORCE")].value}' 2>/dev/null || true)"
  [ -n "$enforce" ] || die "no deployment in $ns sets VAULT_INTERNAL_TOKEN_ENFORCE.
       Deploy a release with internalAuth support to $ns first."

  local cur sec patch next
  cur="$(current "$ns" internal-token)"
  sec="$(current "$ns" internal-token-secondary)"
  b64() { printf %s "$1" | base64 | tr -d '\n'; }

  case "$step" in
    enable)
      # As the services read it: anything but false or 0 enforces.
      local v
      for v in $enforce; do
        case "$(printf %s "$v" | tr 'A-Z' 'a-z')" in
          false|0) ;;
          *) die "a deployment in $ns enforces the token (VAULT_INTERNAL_TOKEN_ENFORCE=$v).
       Pods that restart with it would refuse the calls of pods that have not.
       Deploy $ns with internalAuth.enforce: false first." ;;
        esac
      done
      [ -z "$cur" ] || die "$ns already has an internal token. To replace it: rotate-begin"
      [ -z "$sec" ] || die "$ns has internal-token-secondary but no internal-token; fix it by hand"
      patch="{\"data\":{\"internal-token\":\"$(b64 "$(openssl rand -hex 32)")\"}}"
      next="Then, once wslvault_internal_calls_unverified_total stays flat, deploy with
  internalAuth.enforce: true (the region values hold false until then)." ;;
    rotate-begin)
      [ -n "$cur" ] || die "$ns has no internal token to rotate. To set one: enable"
      [ -z "$sec" ] || die "a rotation is already under way in $ns. Next: rotate-swap"
      patch="{\"data\":{\"internal-token-secondary\":\"$(b64 "$(openssl rand -hex 32)")\"}}"
      next="Then: $0 internal-token $ns rotate-swap" ;;
    rotate-swap)
      [ -n "$cur" ] && [ -n "$sec" ] || die "no rotation under way in $ns. First: rotate-begin"
      patch="{\"data\":{\"internal-token\":\"$(b64 "$sec")\",\"internal-token-secondary\":\"$(b64 "$cur")\"}}"
      next="Then: $0 internal-token $ns rotate-end" ;;
    rotate-end)
      [ -n "$sec" ] || die "no rotation under way in $ns"
      [ -n "$cur" ] || die "$ns has internal-token-secondary but no internal-token; fix it by hand"
      patch='{"data":{"internal-token-secondary":null}}'
      next="The rotation is complete once every pod has restarted." ;;
    *) die "unknown step '$step': enable, rotate-begin, rotate-swap or rotate-end" ;;
  esac

  kubectl -n "$ns" patch secret "$SECRET_NAME" --type merge -p "$patch" >/dev/null
  note "$step done in $ns"
  # Pods read the token only when they start.
  printf '  Next: restart every pod, and wait until all have restarted:\n'
  printf '    kubectl -n %s rollout restart deployment\n' "$ns"
  printf '    for d in $(kubectl -n %s get deploy -o name); do\n' "$ns"
  printf '      kubectl -n %s rollout status "$d" --timeout=10m; done\n' "$ns"
  printf '  %s\n' "$next"
  printf '  Do not run another step in %s before every pod has restarted.\n' "$ns"
}

cmd_verify() {
  note "comparing key material across regions"
  local ref="" refns="" rc=0
  for ns in $NAMESPACES; do
    if ! kubectl -n "$ns" get secret "$SECRET_NAME" >/dev/null 2>&1; then
      printf '  \033[31mFAIL\033[0m %s: %s is missing\n' "$ns" "$SECRET_NAME"; rc=1; continue
    fi
    # Fingerprint rather than print: the point is to compare, not to disclose.
    local fp
    fp="$(kubectl -n "$ns" get secret "$SECRET_NAME" \
          -o jsonpath='{.data.root-key}{.data.jwt-secret}{.data.pki-root-key}{.data.replication-peer-token}{.data.audit-signing-key}' \
          | shasum -a 256 | cut -c1-16)"
    if [ -z "$ref" ]; then
      ref="$fp"; refns="$ns"
      printf '  %s: %s\n' "$ns" "$fp"
    elif [ "$fp" = "$ref" ]; then
      printf '  \033[32mok\033[0m   %s: matches %s\n' "$ns" "$refns"
    else
      printf '  \033[31mFAIL\033[0m %s: %s differs from %s (%s)\n' "$ns" "$fp" "$refns" "$ref"
      printf '       replicated ciphertext will not decrypt between these regions\n'
      rc=1
    fi
  done
  [ "$rc" -eq 0 ] && printf '\n\033[32mAll regions hold identical key material.\033[0m\n'
  return "$rc"
}

case "${1:-}" in
  adopt)      shift
              ns="${1:-}"; shift || true
              if [ "${1:-}" = "--release" ]; then RELEASE="${2:-}"; fi
              cmd_adopt "$ns" ;;
  db-secret) shift; cmd_db_secret "${1:-}" "${2:-}" ;;
  create)     shift; [ "${1:-}" = "--dry-run" ] && DRY_RUN="--dry-run=client"; cmd_create ;;
  copy-from)  shift; cmd_copy_from "${1:-}" ;;
  verify)     cmd_verify ;;
  internal-token) shift; cmd_internal_token "${1:-}" "${2:-}" ;;
  *) sed -n '/^set -euo/q;2,$p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
