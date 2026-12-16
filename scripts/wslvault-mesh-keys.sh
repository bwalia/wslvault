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
#               enable, rotate-begin, rotate-swap or rotate-end: each writes
#               the Secret, restarts the deployments that carry the token and
#               waits until every pod from before it is gone; the next step
#               refuses to start until then. check says whether it may;
#               stop-enforcing is the emergency switch. Runbook:
#               deploy/gitops/README.md, "Internal service token". The token
#               is per region, not mesh material.
#
# Env:
#   KUBECONFIG   as usual
#   NAMESPACES   space-separated region namespaces
#                (default: "wslvault wslvault-b")
#   SECRET_NAME  default: wslvault-mesh-keys
#   INTERNAL_TOKEN_WAIT  seconds a step waits for the old pods (default 900)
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
  #
  # One read, and a failed read stops here: treating "could not read" as
  # "absent" would write the keys back empty.
  local snap smtp admin itok itok2
  snap="$(snapshot "$ns" smtp-password admin-token internal-token internal-token-secondary)" \
    || die "cannot read $SECRET_NAME in $ns; refusing to rewrite it without its current keys"
  { IFS= read -r _; IFS= read -r _; IFS= read -r smtp; IFS= read -r admin
    IFS= read -r itok; IFS= read -r itok2; } <<EOF || true
$snap
EOF
  smtp="${SMTP_PASSWORD:-$(printf %s "$smtp" | base64 -d)}"
  admin="${VAULT_ADMIN_TOKEN:-$(printf %s "$admin" | base64 -d)}"
  itok="$(printf %s "$itok" | base64 -d)"
  itok2="$(printf %s "$itok2" | base64 -d)"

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

# ---------------------------------------------------------------------------
# internal-token
#
# Services accept internal-token or internal-token-secondary and send only
# internal-token, and read both only when they start. Each step changes the
# Secret so that every pod from before it and every pod after it share a token
# that one sends and the other accepts — but pods TWO steps apart may not. So
# a step records the pods running when it writes, restarts them, and the next
# step refuses to start while any of them is still there.
# ---------------------------------------------------------------------------
PODS_ANNOTATION="wslvault.io/internal-token-pods"
INTERNAL_TOKEN_WAIT="${INTERNAL_TOKEN_WAIT:-900}"
INTERNAL_TOKEN_POLL="${INTERNAL_TOKEN_POLL:-5}"

b64e() { printf %s "$1" | base64 | tr -d '\n'; }

# One read of the namespace's mesh Secret, one field per line: its
# resourceVersion, the pods recorded by the last internal-token step, then the
# base64 of each KEY. All empty when the Secret does not exist. Fails, rather
# than answering "absent", when it cannot be read. `$(...)` drops the trailing
# empty lines, so a reader runs out of input at the first empty trailing field:
# read it with `|| true`, which leaves the rest empty.
snapshot() { # <namespace> <key>...
  local ns="$1" k
  local path='{.metadata.resourceVersion}{"\n"}{.metadata.annotations.wslvault\.io/internal-token-pods}{"\n"}'
  shift
  for k in "$@"; do path="$path{.data.$k}{\"\\n\"}"; done
  kubectl -n "$ns" get secret "$SECRET_NAME" --ignore-not-found -o jsonpath="$path"
}

# Pods that have stopped (Evicted, Completed) run nothing, and their
# ReplicaSet never deletes them, so they are left out.
LIVE_PODS="status.phase!=Succeeded,status.phase!=Failed"

# The pods that carry the internal token, one per line: "<uid> <enforce>...",
# with one VAULT_INTERNAL_TOKEN_ENFORCE value per container that sets it
# (<empty> when blank), or - for a release without the enforce switch.
token_pods() { # <namespace>
  local out line names w enforce
  out="$(kubectl -n "$1" get pods --field-selector="$LIVE_PODS" -o jsonpath='{range .items[*]}{.metadata.uid}{" "}{range .spec.containers[*].env[*]}{.name}{" "}{end}{"|"}{range .spec.containers[*].env[?(@.name=="VAULT_INTERNAL_TOKEN_ENFORCE")]}{"="}{.value}{" "}{end}{"\n"}{end}')" \
    || return 1
  while IFS= read -r line; do
    names=" ${line%%|*} "
    case "$names" in *" VAULT_INTERNAL_TOKEN "*) ;; *) continue ;; esac
    enforce=""
    for w in ${line#*|}; do
      w="${w#=}"
      enforce="$enforce ${w:-<empty>}"
    done
    enforce="${enforce# }"
    printf '%s %s\n' "${line%% *}" "${enforce:--}"
  done <<EOF
$out
EOF
}

# The deployments whose pods carry the internal token.
token_deploys() { # <namespace>
  kubectl -n "$1" get deploy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.template.spec.containers[*].env[?(@.name=="VAULT_INTERNAL_TOKEN")].name}{"\n"}{end}' \
    | awk 'NF > 1 { print $1 }'
}

# As the services read it: anything but false or 0 enforces, blank included.
enforces() { # <values>
  local v
  for v in $1; do
    case "$(printf %s "$v" | tr 'A-Z' 'a-z')" in false|0) ;; *) return 0 ;; esac
  done
  return 1
}

new_token() {
  local t
  t="$(openssl rand -hex 32)" || die "openssl rand failed"
  case "$t" in *[!0-9a-f]*) die "openssl rand gave something other than hex" ;; esac
  [ "${#t}" -eq 64 ] || die "openssl rand gave ${#t} characters, not 64"
  printf %s "$t"
}

# How many of the recorded pod uids still exist (Terminating ones included).
still_running() { # <namespace> <uids>
  local now uid n=0
  now=" $(kubectl -n "$1" get pods --field-selector="$LIVE_PODS" -o jsonpath='{.items[*].metadata.uid}') " \
    || return 1
  for uid in $2; do
    case "$now" in *" $uid "*) n=$((n + 1)) ;; esac
  done
  printf %s "$n"
}

# The uids a step waits for, space-separated: every token pod, or for
# stop-enforcing only the pods that enforce (the others don't restart).
step_uids() { # <step> <token_pods output>
  local line
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "$1" != stop-enforcing ] || enforces "${line#* }" || continue
    printf '%s ' "${line%% *}"
  done <<EOF
$2
EOF
}

cmd_internal_token() {
  local ns="${1:-}" step="${2:-}"
  case "$step" in
    enable|rotate-begin|rotate-swap|rotate-end|check|stop-enforcing) ;;
    *) die "usage: $0 internal-token <namespace> enable|rotate-begin|rotate-swap|rotate-end|check|stop-enforcing" ;;
  esac
  [ -n "$ns" ] || die "usage: $0 internal-token <namespace> <step>"

  local deploys
  deploys="$(token_deploys "$ns")" || die "cannot list the deployments in $ns"
  [ -n "$deploys" ] || die "no deployment in $ns carries VAULT_INTERNAL_TOKEN (wrong namespace?)"

  local snap rv pending cur sec
  snap="$(snapshot "$ns" internal-token internal-token-secondary)" \
    || die "cannot read $SECRET_NAME in $ns"
  { IFS= read -r rv; IFS= read -r pending; IFS= read -r cur; IFS= read -r sec; } <<EOF || true
$snap
EOF
  [ -n "$rv" ] || die "$SECRET_NAME not found in namespace $ns"

  local pods left stale enforcing=0 line
  pods="$(token_pods "$ns")" || die "cannot list the pods in $ns"
  left="$(still_running "$ns" "$pending")" || die "cannot list the pods in $ns"
  # stop-enforcing is the way out of any state, this one included: the pods it
  # waits for below include the ones still pending.
  [ "$left" -eq 0 ] || [ "$step" = stop-enforcing ] || die "$left pod(s) in $ns started before the last internal-token step and are
       still there. Wait for them to go (the last step restarted them):
         $0 internal-token $ns check"
  stale="$(printf '%s\n' "$pods" | awk '$2 == "-"' | wc -l | tr -d ' ')"
  [ "$stale" -eq 0 ] || die "$stale pod(s) in $ns run a release without internalAuth, which ignores
       VAULT_INTERNAL_TOKEN_ENFORCE (v1.0.36 to v1.0.40 enforce whenever a token
       is set). Finish deploying a release that has it first."
  while IFS= read -r line; do
    [ -n "$line" ] && enforces "${line#* }" && enforcing=$((enforcing + 1))
  done <<EOF
$pods
EOF

  local tok want_cur="$cur" want_sec="$sec" patch next
  case "$step" in
    check)
      note "$ns: every pod has restarted since the last step"
      printf '  internal-token %s, internal-token-secondary %s; %s of %s pod(s) enforce.\n' \
        "$([ -n "$cur" ] && echo set || echo unset)" "$([ -n "$sec" ] && echo set || echo unset)" \
        "$enforcing" "$(printf '%s\n' "$pods" | grep -c .)"
      return 0 ;;
    enable)
      [ "$enforcing" -eq 0 ] || die "$enforcing pod(s) in $ns enforce the token. Pods that restart with
       it would refuse the calls of pods that have not. Deploy $ns with
       internalAuth.enforce: false first."
      [ -z "$cur" ] || die "$ns already has an internal token. To replace it: rotate-begin"
      [ -z "$sec" ] || die "$ns has internal-token-secondary but no internal-token; fix it by hand"
      tok="$(new_token)" || exit 1
      want_cur="$(b64e "$tok")"
      patch="\"internal-token\":\"$want_cur\""
      next="Then, once wslvault_internal_calls_unverified_total stays flat, deploy with
  internalAuth.enforce: true (the region values hold false until then)." ;;
    rotate-begin)
      [ -n "$cur" ] || die "$ns has no internal token to rotate. To set one: enable"
      [ -z "$sec" ] || die "a rotation is already under way in $ns. Next: rotate-swap"
      tok="$(new_token)" || exit 1
      want_sec="$(b64e "$tok")"
      patch="\"internal-token-secondary\":\"$want_sec\""
      next="Next: $0 internal-token $ns rotate-swap" ;;
    rotate-swap)
      [ -n "$cur" ] && [ -n "$sec" ] || die "no rotation under way in $ns. First: rotate-begin"
      want_cur="$sec" want_sec="$cur"
      patch="\"internal-token\":\"$want_cur\",\"internal-token-secondary\":\"$want_sec\""
      next="Next: $0 internal-token $ns rotate-end" ;;
    stop-enforcing)
      # Safe in any state: a service that does not enforce refuses nothing.
      patch=""
      next="Set internalAuth.enforce: false in the region values before the next deploy,
  or that deploy switches it back on."
      if [ "$enforcing" -eq 0 ]; then
        note "$ns: no pod enforces the token; nothing to do"
        printf '  %s\n' "$next"
        return 0
      fi ;;
    rotate-end)
      [ -n "$sec" ] || die "no rotation under way in $ns"
      [ -n "$cur" ] || die "$ns has internal-token-secondary but no internal-token; fix it by hand"
      want_sec=""
      patch='"internal-token-secondary":null'
      next="The rotation is complete." ;;
  esac

  # The keys and the pods this step waits for, in one write that the API
  # server refuses if anyone changed the Secret since it was read.
  local uids
  uids="$(step_uids "$step" "$pods")"
  # stop-enforcing ran without waiting for the last step's pods: keep them.
  [ "$step" != stop-enforcing ] || uids="$uids $pending"
  # shellcheck disable=SC2086
  uids="$(echo $uids)"
  kubectl -n "$ns" patch secret "$SECRET_NAME" --type merge -p \
    "{\"metadata\":{\"resourceVersion\":\"$rv\",\"annotations\":{\"$PODS_ANNOTATION\":\"$uids\"}},\"data\":{$patch}}" \
    >/dev/null || die "could not write $SECRET_NAME (did it change since it was read?).
       Nothing was written; run the step again."

  snap="$(snapshot "$ns" internal-token internal-token-secondary)" \
    || die "wrote $SECRET_NAME but cannot read it back; check it by hand before restarting anything"
  { IFS= read -r rv; IFS= read -r pending; IFS= read -r cur; IFS= read -r sec; } <<EOF || true
$snap
EOF
  [ "$cur" = "$want_cur" ] && [ "$sec" = "$want_sec" ] \
    || die "$SECRET_NAME in $ns does not hold what was written; check it by hand before restarting anything"

  # A pod that started while the Secret was being written may hold either
  # version: wait for it too, and record it for `check`.
  local late="" uid
  if pods="$(token_pods "$ns")"; then
    for uid in $(step_uids "$step" "$pods"); do
      case " $uids " in *" $uid "*) ;; *) late="$late $uid" ;; esac
    done
  else
    printf '  warning: cannot list the pods in %s again; pods started during the write are not tracked\n' "$ns"
  fi
  if [ -n "$late" ]; then
    uids="${uids:+$uids }${late# }"
    kubectl -n "$ns" patch secret "$SECRET_NAME" --type merge -p \
      "{\"metadata\":{\"resourceVersion\":\"$rv\",\"annotations\":{\"$PODS_ANNOTATION\":\"$uids\"}}}" \
      >/dev/null || printf '  warning: could not record%s; this step still waits for them\n' "$late"
  fi

  # shellcheck disable=SC2086
  if [ "$step" = stop-enforcing ]; then
    note "switching enforcement off in $ns: $(echo $deploys)"
    kubectl -n "$ns" set env deployment $deploys VAULT_INTERNAL_TOKEN_ENFORCE=false >/dev/null \
      || die "kubectl set env failed"
  else
    note "$step written in $ns; restarting $(echo $deploys)"
    kubectl -n "$ns" rollout restart deployment $deploys >/dev/null \
      || die "the restart failed. Restart them yourself, then wait for: $0 internal-token $ns check"
  fi

  local waited=0
  while :; do
    left="$(still_running "$ns" "$uids")" || die "cannot list the pods in $ns; wait for: $0 internal-token $ns check"
    [ "$left" -eq 0 ] && break
    [ "$waited" -ge "$INTERNAL_TOKEN_WAIT" ] && die "$left pod(s) from before $step are still there after ${waited}s.
       The step is written. Find out why the rollout is stuck; the next step
       refuses until they are gone: $0 internal-token $ns check"
    [ $((waited % 60)) -eq 0 ] && printf '  waiting for %s pod(s) from before %s to go\n' "$left" "$step"
    sleep "$INTERNAL_TOKEN_POLL"
    waited=$((waited + INTERNAL_TOKEN_POLL))
    [ "$INTERNAL_TOKEN_POLL" -gt 0 ] || waited=$((waited + 1))
  done
  note "$step done in $ns: every pod has restarted"
  printf '  %s\n' "$next"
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
