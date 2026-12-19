#!/usr/bin/env bash
# Offline test of wslvault-mesh-keys.sh against a stub kubectl that keeps one
# namespace's Secret, pods and deployments in a JSON file. No cluster, no
# credentials.
#
# 1. `apply_secret` carries `smtp-password`, `admin-token`, `internal-token`
#    and `internal-token-secondary` through a re-run, and stops when it cannot
#    read them. The Secret is written with `kubectl create secret generic ...
#    | kubectl apply -f -`, so a key it does not carry is dropped, and dropping
#    an enforced internal token stops every internal gRPC call.
# 2. `internal-token` steps refuse to run out of order, while a pod from before
#    the last step remains, on pods without the enforce switch, and (`enable`)
#    while a pod enforces. A step writes only the token keys and the pods it
#    ran beside, only if the Secret has not changed since it was read; checks
#    what it wrote; restarts only the deployments that carry the token; and
#    waits for the old pods to go.
#
# Usage: scripts/test-mesh-keys-preservation.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="$SCRIPT_DIR/wslvault-mesh-keys.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export STATE="$TMP/state.json" LOG="$TMP/log"

mkdir -p "$TMP/bin"
cat >"$TMP/bin/kubectl" <<'STUB'
#!/usr/bin/env python3
import json, os, re, sys

args = sys.argv[1:]
line = " ".join(args)
st = json.load(open(os.environ["STATE"]))
log = open(os.environ["LOG"], "a")


def opt(name):
    for i, a in enumerate(args):
        if a == name:
            return args[i + 1]
    return ""


def save():
    json.dump(st, open(os.environ["STATE"], "w"))


if any(f in line for f in st.get("fail", [])):
    sys.exit(1)
sec = st.get("secret")
if "create namespace" in line:
    print("apiVersion: v1")
elif "apply" in args:
    sys.stdin.read()
elif "create secret generic" in line:
    log.write("CREATE " + line + "\n")
    print("kind: Secret")
elif "get secret" in line:
    path = opt("-o")
    if sec is None:
        sys.exit(0 if "--ignore-not-found" in args else 1)
    keys = re.findall(r"\.data\.([a-z-]+)\}", path)
    if "resourceVersion" in path:
        out = [sec["rv"], sec["annotations"].get("wslvault.io/internal-token-pods", "")]
        sys.stdout.write("\n".join(out + [sec["data"].get(k, "") for k in keys]) + "\n")
        if st.pop("race", False):  # someone else writes right after our read
            sec["rv"] = str(int(sec["rv"]) + 1)
            save()
    elif keys:
        sys.stdout.write(sec["data"].get(keys[0], ""))
elif "get pods" in line:
    # [uid, env names, ENFORCE value or one per container, phase (Running)]
    pods = st["pods"]
    if "--field-selector=status.phase!=Succeeded,status.phase!=Failed" in args:
        pods = [p for p in pods if (p[3:] or ["Running"])[0] not in ("Succeeded", "Failed")]
    if "range" in opt("-o"):
        for p in pods:
            vals = p[2] if isinstance(p[2], list) else [p[2]]
            enf = "".join(f"={v} " for v in vals) if "VAULT_INTERNAL_TOKEN_ENFORCE" in p[1] else ""
            print(f"{p[0]} {p[1]} |{enf}")
    else:
        sys.stdout.write(" ".join(p[0] for p in pods))
elif "get deploy" in line:
    for name, token in st["deploys"]:
        print(f"{name} {'VAULT_INTERNAL_TOKEN' if token else ''}")
elif "rollout restart" in line:
    log.write("RESTART " + " ".join(args[args.index("deployment") + 1:]) + "\n")
    st["pods"] = st["after_restart"]
    save()
elif "set env" in line:
    log.write("SETENV " + line + "\n")
    st["pods"] = st["after_restart"]
    save()
elif "patch secret" in line:
    log.write("PATCH " + line + "\n")
    p = json.loads(opt("-p"))
    if p.get("metadata", {}).get("resourceVersion") != sec["rv"]:
        print("Operation cannot be fulfilled: the object has been modified", file=sys.stderr)
        sys.exit(1)
    if not st.get("drop_writes"):
        sec["annotations"].update(p["metadata"].get("annotations", {}))
        for k, v in p.get("data", {}).items():
            if v is None:
                sec["data"].pop(k, None)
            else:
                sec["data"][k] = v
        sec["rv"] = str(int(sec["rv"]) + 1)
        if st.get("late_pod"):  # a pod starts while the Secret is written
            st["pods"].append(st.pop("late_pod"))
        save()
else:
    print("stub kubectl: unhandled: " + line, file=sys.stderr)
    sys.exit(2)
STUB
chmod +x "$TMP/bin/kubectl"

# A healthy region: two token pods not enforcing and one other pod; after a
# restart, one new token pod. Two token deployments and one other.
T="VAULT_INTERNAL_TOKEN VAULT_INTERNAL_TOKEN_ENFORCE"
POD_OK="\"pods\": [[\"o1\", \"$T\", \"false\"], [\"o2\", \"$T\", \"false\"], [\"u1\", \"NEXT_PUBLIC_API\", \"\"]],
  \"after_restart\": [[\"n1\", \"$T\", \"false\"], [\"u1\", \"NEXT_PUBLIC_API\", \"\"]],
  \"deploys\": [[\"crypto\", true], [\"identity\", true], [\"ui\", false]]"
pods() { # pods <enforce JSON> [<uid kept by the restart>]: one token pod
  printf '"pods": [["o1", "%s", %s]], "after_restart": [%s], "deploys": [["crypto", true]]' \
    "$T" "$1" "${2:+[\"$2\", \"$T\", $1]}"
}

state() { # state <json fields...>: "data" holds plain values
  python3 - "$@" <<'PY'
import base64, json, os, sys
f = json.loads("{" + ",".join(sys.argv[1:]) + "}")
data = {k: base64.b64encode(v.encode()).decode() for k, v in f.pop("data").items()}
for k in ("root-key", "jwt-secret", "pki-root-key", "replication-peer-token", "audit-signing-key"):
    data[k] = base64.b64encode(k.upper().encode()).decode()
f["secret"] = {"rv": "7", "data": data, "annotations": f.pop("annotations", {})}
json.dump(f, open(os.environ["STATE"], "w"))
PY
  : >"$LOG"
}

run() { # run <args...>: output in $TMP/out
  PATH="$TMP/bin:$PATH" KUBECONFIG=/dev/null NAMESPACES="target" \
    INTERNAL_TOKEN_WAIT=3 INTERNAL_TOKEN_POLL=0 bash "$TARGET" "$@" >"$TMP/out" 2>&1
}

key() { # key <name>: the Secret's value now, decoded; - when absent
  python3 -c '
import base64, json, os, sys
d = json.load(open(os.environ["STATE"]))["secret"]["data"]
print(base64.b64decode(d[sys.argv[1]]).decode() if sys.argv[1] in d else "-")' "$1"
}
pods_note() {
  python3 -c 'import json, os
print(json.load(open(os.environ["STATE"]))["secret"]["annotations"].get("wslvault.io/internal-token-pods", ""))'
}
literal() { grep -o -- "--from-literal=$1=[^ ]*" "$LOG" | head -1 | cut -d= -f3- || true; }
patches() { grep -c '^PATCH' "$LOG" || true; }
hex64() { [[ "$1" =~ ^[0-9a-f]{64}$ ]]; }

fails=0
expect() { # expect <label> <condition>
  if eval "$2"; then
    printf '  ok    %s\n' "$1"
  else
    printf '  FAIL  %s\n        not true: %s\n' "$1" "$2"
    sed 's/^/        | /' "$TMP/out"
    fails=$((fails + 1))
  fi
}

printf 'apply_secret key preservation\n'
state '"data": {"smtp-password": "PW", "admin-token": "TOK", "internal-token": "IT", "internal-token-secondary": "IT2"}' "$POD_OK"
run copy-from source || true
expect "existing keys survive a re-run" \
  '[ "$(literal smtp-password)/$(literal admin-token)/$(literal internal-token)/$(literal internal-token-secondary)" = PW/TOK/IT/IT2 ]'
state '"data": {"smtp-password": "OLD_PW"}' "$POD_OK"
SMTP_PASSWORD=NEW_PW VAULT_ADMIN_TOKEN=ENV_TOK run copy-from source || true
expect "the environment seeds or overrides smtp and admin" \
  '[ "$(literal smtp-password)/$(literal admin-token)" = NEW_PW/ENV_TOK ]'
state '"data": {}' "$POD_OK"
run copy-from source || true
expect "absent keys stay empty" \
  'grep -q CREATE "$LOG" && [ "$(literal smtp-password)$(literal admin-token)$(literal internal-token)$(literal internal-token-secondary)" = "" ]'
state '"data": {"internal-token": "IT"}' "$POD_OK" '"fail": ["resourceVersion"]'
expect "a failed read stops before writing" '! run copy-from source && ! grep -q CREATE "$LOG"'

printf '\ninternal-token steps\n'
state '"data": {}' "$POD_OK"
expect "enable writes a token and the pods it ran beside" \
  'run internal-token target enable && hex64 "$(key internal-token)" && [ "$(key internal-token-secondary)" = - ] && [ "$(pods_note)" = "o1 o2" ]'
expect "  restarts only the deployments that carry the token" '[ "$(grep ^RESTART "$LOG")" = "RESTART crypto identity" ]'
expect "  and waits for the old pods to go" 'grep -q "enable done" "$TMP/out"'
state '"data": {"internal-token": "OLD"}' "$POD_OK"
expect "enable refuses to replace a token" '! run internal-token target enable && [ "$(patches)" = 0 ]'
expect "rotate-begin adds a new secondary" \
  'run internal-token target rotate-begin && [ "$(key internal-token)" = OLD ] && hex64 "$(key internal-token-secondary)"'
state '"data": {}' "$POD_OK"
expect "rotate-begin needs a token" '! run internal-token target rotate-begin && [ "$(patches)" = 0 ]'
state '"data": {"internal-token": "OLD", "internal-token-secondary": "NEW"}' "$POD_OK"
expect "rotate-begin refuses a second rotation" '! run internal-token target rotate-begin && [ "$(patches)" = 0 ]'
expect "rotate-swap swaps in one write" \
  'run internal-token target rotate-swap && [ "$(key internal-token)/$(key internal-token-secondary)" = NEW/OLD ] && [ "$(patches)" = 1 ]'
state '"data": {"internal-token": "OLD"}' "$POD_OK"
expect "rotate-swap needs a secondary" '! run internal-token target rotate-swap && [ "$(patches)" = 0 ]'
expect "rotate-end needs a secondary" '! run internal-token target rotate-end && [ "$(patches)" = 0 ]'
state '"data": {"internal-token-secondary": "OLD"}' "$POD_OK"
expect "rotate-end needs a token" '! run internal-token target rotate-end && [ "$(patches)" = 0 ]'
expect "enable refuses a secondary without a token" '! run internal-token target enable && [ "$(patches)" = 0 ]'
state '"data": {"internal-token": "NEW", "internal-token-secondary": "OLD"}' "$POD_OK"
expect "rotate-end removes the secondary" \
  'run internal-token target rotate-end && [ "$(key internal-token)/$(key internal-token-secondary)" = NEW/- ]'
state '"data": {}' "$POD_OK"
expect "an unknown step is refused" '! run internal-token target rotate && [ "$(patches)" = 0 ]'

printf '\ninternal-token guards\n'
state '"data": {"internal-token": "OLD"}' "$POD_OK" '"annotations": {"wslvault.io/internal-token-pods": "gone o2"}'
expect "a step waits for the pods of the last one" '! run internal-token target rotate-begin && [ "$(patches)" = 0 ]'
expect "  and so does check" '! run internal-token target check'
state '"data": {"internal-token": "OLD"}' "$POD_OK" '"annotations": {"wslvault.io/internal-token-pods": "gone1 gone2"}'
expect "  which passes once they are gone" 'run internal-token target check && grep -q "0 of 2 pod(s) enforce" "$TMP/out"'
state '"data": {"internal-token": "OLD"}' "\"pods\": [[\"o1\", \"$T\", \"false\"], [\"o2\", \"VAULT_INTERNAL_TOKEN\", \"\"]], \"after_restart\": [], \"deploys\": [[\"crypto\", true]]"
expect "a pod without the enforce switch stops a step" \
  '! run internal-token target rotate-begin && grep -q "without internalAuth" "$TMP/out" && [ "$(patches)" = 0 ]'
for v in '"true"' '"flase"' '""' '["false", "true"]' '["", "false"]'; do
  state '"data": {}' "$(pods "$v")"
  expect "enable refuses while a pod enforces ($v)" '! run internal-token target enable && [ "$(patches)" = 0 ]'
done
state '"data": {}' "\"pods\": [[\"o1\", \"$T\", \"0\"], [\"o2\", \"$T\", \"FALSE\"]], \"after_restart\": [], \"deploys\": [[\"crypto\", true]]"
expect "  and reads 0 and FALSE as off" 'run internal-token target enable'
state '"data": {"internal-token": "OLD"}' "$(pods '"true"')"
expect "rotation runs while enforcing" 'run internal-token target rotate-begin'
state '"data": {}' "$POD_OK" '"fail": [".value}"]'
expect "a failed pod listing stops a step" '! run internal-token target enable && [ "$(patches)" = 0 ]'
state '"data": {}' "$POD_OK"
mkdir -p "$TMP/noopenssl" && printf '#!/bin/sh\nexit 1\n' >"$TMP/noopenssl/openssl" && chmod +x "$TMP/noopenssl/openssl"
expect "a failed openssl writes nothing" \
  '! PATH="$TMP/noopenssl:$PATH" run internal-token target enable && [ "$(patches)" = 0 ] && [ "$(key internal-token)" = - ]'
state '"data": {"internal-token": "OLD"}' "$POD_OK" '"race": true'
expect "a Secret changed since the read is not overwritten, and nothing restarts" \
  '! run internal-token target rotate-begin && [ "$(patches)" = 1 ] && [ "$(key internal-token-secondary)" = - ] && ! grep -q ^RESTART "$LOG"'
state '"data": {"internal-token": "OLD"}' "$POD_OK" '"drop_writes": true'
expect "a write that did not land stops before the restart" \
  '! run internal-token target rotate-begin && grep -q "does not hold what was written" "$TMP/out" && ! grep -q ^RESTART "$LOG"'
state '"data": {"internal-token": "OLD"}' "$(pods '"true"' o1)"
expect "a stuck rollout fails the step once the wait is over, with the step written" \
  '! run internal-token target rotate-begin && grep -q "still there after" "$TMP/out" && hex64 "$(key internal-token-secondary)"'
expect "  and the next step refuses" '! run internal-token target rotate-swap && [ "$(patches)" = 1 ]'
printf '\nstopped pods, late pods, stop-enforcing\n'
state '"data": {"internal-token": "OLD"}' "\"pods\": [[\"o1\", \"$T\", \"false\"], [\"ev\", \"VAULT_INTERNAL_TOKEN\", \"\", \"Failed\"], [\"done\", \"$T\", \"true\", \"Succeeded\"]], \"after_restart\": [], \"deploys\": [[\"crypto\", true]]"
expect "evicted and completed pods neither block a step nor are waited for" \
  'run internal-token target rotate-begin && [ "$(pods_note)" = o1 ]'
state '"data": {"internal-token": "OLD"}' "$POD_OK" '"annotations": {"wslvault.io/internal-token-pods": "ev"}' \
  "\"pods\": [[\"o1\", \"$T\", \"false\"], [\"ev\", \"$T\", \"false\", \"Failed\"]]"
expect "  and a recorded pod that was evicted doesn't hold check" 'run internal-token target check'
state '"data": {}' "$POD_OK" "\"late_pod\": [\"late\", \"$T\", \"false\"]"
expect "a pod that starts during the write is recorded and waited for" \
  'run internal-token target enable && [ "$(pods_note)" = "o1 o2 late" ] && grep -q "enable done" "$TMP/out"'
OFF="\"pods\": [[\"o1\", \"$T\", \"true\"], [\"o2\", \"$T\", \"false\"]], \"after_restart\": [[\"n1\", \"$T\", \"false\"]], \"deploys\": [[\"crypto\", true], [\"identity\", true], [\"ui\", false]]"
state '"data": {"internal-token": "OLD", "internal-token-secondary": "NEW"}' "$OFF"
expect "stop-enforcing switches off only the token deployments" \
  'run internal-token target stop-enforcing && grep -q "set env deployment crypto identity VAULT_INTERNAL_TOKEN_ENFORCE=false" "$LOG"'
expect "  changes no key" '[ "$(key internal-token)/$(key internal-token-secondary)" = OLD/NEW ]'
expect "  and records and waits for the pods that enforced" \
  '[ "$(pods_note)" = o1 ] && grep -q "stop-enforcing done" "$TMP/out" && ! grep -q ^RESTART "$LOG"'
state '"data": {"internal-token": "OLD"}' "$OFF" '"annotations": {"wslvault.io/internal-token-pods": "o2 gone"}'
expect "stop-enforcing runs while the last step's pods remain, and keeps them" \
  'run internal-token target stop-enforcing && [ "$(pods_note)" = "o1 o2 gone" ]'
state '"data": {"internal-token": "OLD"}' "$POD_OK"
expect "stop-enforcing with no pod enforcing does nothing" \
  'run internal-token target stop-enforcing && grep -q "nothing to do" "$TMP/out" && [ "$(patches)" = 0 ] && ! grep -q SETENV "$LOG"'
state '"data": {"internal-token": "OLD"}' "\"pods\": [[\"o1\", \"VAULT_INTERNAL_TOKEN\", \"\"]], \"after_restart\": [], \"deploys\": [[\"crypto\", true]]"
expect "stop-enforcing refuses pods that ignore the switch" \
  '! run internal-token target stop-enforcing && grep -q "ignores" "$TMP/out" && ! grep -q SETENV "$LOG"'
state '"data": {}' '"pods": [], "after_restart": [], "deploys": [["ui", false]]'
expect "a namespace without token deployments is refused" '! run internal-token target enable'

[ "$fails" -eq 0 ] || { printf '\n%d check(s) failed\n' "$fails"; exit 1; }
printf '\nall checks passed\n'
