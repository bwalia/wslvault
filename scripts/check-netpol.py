#!/usr/bin/env python3
"""Check rendered NetworkPolicies against the calls each pod is configured to make.

usage: check-netpol.py RENDERED.yaml RELEASE

A call is an env value of a Deployment, StatefulSet, DaemonSet, Job or CronJob
(init containers included) that names a release Service with a port: a URL,
host:port, or a *HOST variable with its *PORT sibling (PGHOST + PGPORT).
Kubernetes needs both the caller's egress and the callee's ingress to allow
it, so both are checked. Exits 1 if a call is blocked, names a Service that
does not exist or selects no pod, or if there is nothing to check.

Only what can be decided from the render counts as allowed: a same-namespace
podSelector, or a namespaceSelector of {} (every namespace). An ipBlock or any
other namespaceSelector reads as "not allowed", a hostNetwork caller matches
no selector, and a call naming another namespace, or a render spanning more
than one, is an error. So the check can report a lane blocked that is open,
never the reverse. Not seen: calls configured
outside env values (args, ConfigMaps, secrets, defaults compiled into the
binaries) and traffic to or from outside the release.
"""
import re
import sys

import yaml

docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
release = sys.argv[2]
of_kind = lambda k: [d for d in docs if d.get("kind") == k]
WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob")
namespaces = {d["metadata"].get("namespace") for d in docs
              if d.get("kind") in WORKLOAD_KINDS + ("NetworkPolicy",)} - {None}
if len(namespaces) > 1:
    sys.exit(f"workloads and policies span namespaces {sorted(namespaces)}; this check models one")
namespace = namespaces.pop() if namespaces else None

# Lanes configured but closed on purpose: (caller, env var) -> why.
KNOWN_CLOSED = {
    (f"{release}-secret-engine", "LEASE_MANAGER_ENDPOINT"):
        "secret-engine builds a lease client but never calls it; lease gRPC takes no tenant id",
    (f"{release}-mcp-server", "VAULT_AUDIT_SERVICE_ADDR"):
        "mcp-server POSTs events to audit-service's HTTP API, which serves only GET; "
        "they never land either way (ingest is gRPC EmitEvent)",
}

workloads = {}  # name -> pod labels, env, named container ports
for d in docs:
    kind = d.get("kind")
    if kind not in WORKLOAD_KINDS:
        continue
    spec = d["spec"]["jobTemplate"]["spec"] if kind == "CronJob" else d["spec"]
    tpl = spec["template"]
    containers = tpl["spec"].get("containers", []) + tpl["spec"].get("initContainers", [])
    env, ports = [], {}
    for c in containers:
        # Per container: a PORT sibling belongs to the HOST beside it.
        env.append({e["name"]: str(e["value"]) for e in c.get("env") or [] if "value" in e})
        for cp in c.get("ports") or []:
            if "name" in cp:
                ports[cp["name"]] = cp["containerPort"]
    workloads[d["metadata"]["name"]] = {
        "labels": tpl["metadata"].get("labels", {}), "env": env, "ports": ports,
        # NetworkPolicy neither selects nor protects a pod on the host network.
        "host": bool(tpl["spec"].get("hostNetwork"))}

services = {}  # name -> (selector, {port: targetPort})
for s in of_kind("Service"):
    ports = {p["port"]: p.get("targetPort", p["port"]) for p in s["spec"].get("ports", [])}
    services[s["metadata"]["name"]] = (s["spec"].get("selector", {}), ports)


def matches(selector, labels):
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in selector.get("matchExpressions") or []:
        val, op = labels.get(e["key"]), e["operator"]
        if op == "In" and val not in e["values"]:
            return False
        if op == "NotIn" and val in e["values"]:
            return False
        if op == "Exists" and e["key"] not in labels:
            return False
        if op == "DoesNotExist" and e["key"] in labels:
            return False
        if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return False
    return True


def peer_ok(peer, labels):
    if "ipBlock" in peer:
        return False
    if "namespaceSelector" in peer and peer["namespaceSelector"] != {}:
        return False  # which namespaces it selects is not in the render
    if "podSelector" in peer:
        return matches(peer["podSelector"], labels)
    return "namespaceSelector" in peer  # {}: every pod in every namespace


def port_ok(rule_ports, port, named):
    if not rule_ports:
        return True
    for p in rule_ports:
        if p.get("protocol", "TCP") != "TCP":
            continue
        want = p.get("port")
        if want is None or want == named:
            return True
        if isinstance(want, int) and want <= port <= p.get("endPort", want):
            return True
    return False


def allowed(direction, pod, other, port, named):
    """(allowed, policy names): direction is "ingress" or "egress" for pod."""
    if pod["host"]:
        return True, "hostNetwork"
    pod_labels, other_labels = pod["labels"], ({} if other["host"] else other["labels"])
    pols = []
    for p in of_kind("NetworkPolicy"):
        spec = p["spec"]
        types = spec.get("policyTypes") or (["Ingress"] + (["Egress"] if "egress" in spec else []))
        if direction.capitalize() in types and matches(spec["podSelector"], pod_labels):
            pols.append(p)
    if not pols:
        return True, "no policy"
    side = "to" if direction == "egress" else "from"
    for p in pols:
        for rule in p["spec"].get(direction) or []:
            peers = rule.get(side)
            if other["host"] and peers is not None:
                continue  # a podSelector or namespaceSelector never matches it
            if (peers is None or any(peer_ok(x, other_labels) for x in peers)) \
                    and port_ok(rule.get("ports"), port, named):
                return True, p["metadata"]["name"]
    return False, ",".join(p["metadata"]["name"] for p in pols)


name = re.escape(release) + r"-[a-z0-9-]+"
url = re.compile(
    r"(?:[a-z]+://(?:[^@/\s]*@)?)?\b(" + name + r")((?:\.[a-z0-9-]+)*):(\d+)")
host = re.compile(r"(" + name + r")((?:\.[a-z0-9-]+)*)$")


def other_namespace(domain):
    """The namespace a host's domain suffix names, if not the render's."""
    labels = [x for x in domain.split(".") if x]
    return labels[0] if labels and namespace and labels[0] != namespace else None


def calls(env):
    """(env var, service, port, other namespace) for every call an env configures."""
    for var, val in env.items():
        for m in url.finditer(val):
            yield var, m.group(1), int(m.group(3)), other_namespace(m.group(2))
        m = host.fullmatch(val)
        if "HOST" in var and m:
            port = env.get(var.replace("HOST", "PORT"), "5432" if var == "PGHOST" else None)
            yield var, m.group(1), int(port) if port and port.isdigit() else None, \
                other_namespace(m.group(2))


if not workloads or not of_kind("NetworkPolicy"):
    sys.exit(f"nothing to check in {sys.argv[1]}: no workloads or no NetworkPolicies")

problems = 0
for wname, w in sorted(workloads.items()):
    for env in w["env"]:
        for var, svc, port, elsewhere in calls(env):
            def problem(msg):
                global problems
                problems += 1
                print(f"!!      {wname}: {var}: {msg}")
            if elsewhere:
                # Most likely the release's own namespace spelled out while the
                # render used another: render with -n <the release namespace>.
                problem(f"names {svc} in namespace {elsewhere}, not {namespace}; can't check it")
                continue
            if svc not in services:
                problem(f"names {svc}, which is not a Service of the release")
                continue
            if port is None:
                problem(f"names {svc} without a port this check can read")
                continue
            sel, ports = services[svc]
            target = ports.get(port)
            if target is None:
                problem(f"uses {svc}:{port}, which the Service does not expose")
                continue
            callees = [n for n, x in workloads.items() if sel and matches({"matchLabels": sel}, x["labels"])]
            if not callees:
                problem(f"{svc} selects no pod of the release")
                continue
            for callee in callees:
                named = target if isinstance(target, str) else None
                num = workloads[callee]["ports"].get(target) if named else target
                if not isinstance(num, int):
                    problem(f"{callee} has no container port named {named}")
                    continue
                eg, egp = allowed("egress", w, workloads[callee], num, named)
                ing, ingp = allowed("ingress", workloads[callee], w, num, named)
                status = "ok" if eg and ing else "BLOCKED"
                why = KNOWN_CLOSED.get((wname, var))
                if why and status == "BLOCKED":
                    status = "closed"
                elif status == "BLOCKED":
                    problems += 1
                print(f"{status:7} {wname} -> {callee}:{num} ({var}) "
                      f"egress={egp if eg else 'DENIED'} ingress={ingp if ing else 'DENIED'}")
                if status == "closed":
                    print(f"        ({why})")
print(f"{problems} problem(s)")
sys.exit(1 if problems else 0)
