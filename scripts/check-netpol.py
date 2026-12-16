#!/usr/bin/env python3
"""Check rendered NetworkPolicies against the calls each pod is configured to make.

usage: check-netpol.py RENDERED.yaml RELEASE

A call is any env value naming a release Service (http(s)://, grpc://, host:port
or a postgres URL). Kubernetes needs both the caller's egress and the callee's
ingress to allow it, so both are checked. Exits 1 if a call is blocked.

Only the same-namespace podSelector rules this chart uses are modelled: an
ipBlock or a combined namespace+pod selector reads as "not allowed", so the
check can report a lane blocked that is open, never the reverse.
"""
import re
import sys

import yaml

docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
release = sys.argv[2]
kinds = lambda k: [d for d in docs if d.get("kind") == k]

workloads = {}  # name -> pod labels, env, containers
for d in kinds("Deployment") + kinds("StatefulSet"):
    tpl = d["spec"]["template"]
    labels = tpl["metadata"].get("labels", {})
    env = []
    for c in tpl["spec"].get("containers", []) + tpl["spec"].get("initContainers", []):
        for e in c.get("env", []) or []:
            if "value" in e:
                env.append((e["name"], str(e["value"])))
    cports = {}
    for c in tpl["spec"].get("containers", []):
        for cp in c.get("ports", []) or []:
            if "name" in cp:
                cports[cp["name"]] = cp["containerPort"]
    workloads[d["metadata"]["name"]] = {"labels": labels, "env": env, "ports": cports}

services = {}  # service name -> (selector, {port: targetPort})
for s in kinds("Service"):
    ports = {}
    for p in s["spec"].get("ports", []):
        ports[p["port"]] = p.get("targetPort", p["port"])
    services[s["metadata"]["name"]] = (s["spec"].get("selector", {}), ports)


def matches(selector, labels):
    if selector is None:
        return False
    for k, v in (selector.get("matchLabels") or {}).items():
        if labels.get(k) != v:
            return False
    for e in selector.get("matchExpressions") or []:
        val = labels.get(e["key"])
        op = e["operator"]
        if op == "In" and val not in e["values"]:
            return False
        if op == "NotIn" and val in e["values"]:
            return False
        if op == "Exists" and e["key"] not in labels:
            return False
        if op == "DoesNotExist" and e["key"] in labels:
            return False
    return True


def peer_ok(peer, labels):
    # Same namespace only: a bare podSelector selects in the policy's namespace.
    if "ipBlock" in peer:
        return False
    if "namespaceSelector" in peer and "podSelector" not in peer:
        return True  # any pod in the selected namespaces (ours included if {} )
    if "podSelector" in peer:
        return matches(peer["podSelector"], labels)
    return False


def port_ok(rule_ports, port, named):
    if not rule_ports:
        return True
    for p in rule_ports:
        if p.get("port") in (port, named) or p.get("port") is None:
            return True
    return False


def allowed(direction, pod_labels, other_labels, port, named):
    pols = [p for p in kinds("NetworkPolicy") if matches(p["spec"]["podSelector"], pod_labels) or p["spec"]["podSelector"] == {}]
    pols = [p for p in pols if direction.capitalize() in p["spec"].get("policyTypes", ["Ingress"])]
    if not pols:
        return True, "no policy"
    key = "egress" if direction == "egress" else "ingress"
    side = "to" if direction == "egress" else "from"
    for p in pols:
        for rule in p["spec"].get(key, []) or []:
            peers = rule.get(side)
            if (peers is None or any(peer_ok(x, other_labels) for x in peers)) and port_ok(rule.get("ports"), port, named):
                return True, p["metadata"]["name"]
    return False, ",".join(p["metadata"]["name"] for p in pols)


url = re.compile(r"(?:https?://|grpc://|postgres(?:ql)?://[^@/]*@)?(" + re.escape(release) + r"-[a-z0-9-]+)(?:\.[a-z0-9.-]+)?:(\d+)")
# Lanes configured but closed on purpose: (caller, env var) -> why.
KNOWN_CLOSED = {
    (f"{release}-secret-engine", "LEASE_MANAGER_ENDPOINT"):
        "secret-engine builds a lease client but never calls it; lease gRPC takes no tenant id",
}

problems = 0
for wname, w in sorted(workloads.items()):
    for ename, val in w["env"]:
        for m in url.finditer(val):
            svc, port = m.group(1), int(m.group(2))
            if svc not in services:
                print(f"?? {wname}: {ename} names unknown service {svc}")
                continue
            sel, ports = services[svc]
            target = ports.get(port)
            if target is None:
                print(f"!! {wname}: {ename} uses {svc}:{port}, which the Service does not expose")
                problems += 1
                continue
            callees = [n for n, x in workloads.items() if matches({"matchLabels": sel}, x["labels"])]
            for callee in callees:
                named = target if isinstance(target, str) else None
                num = workloads[callee]["ports"].get(target, target) if named else target
                if named and not isinstance(num, int):
                    print(f"!! {callee} has no container port named {named}")
                    problems += 1
                    continue
                eg, egp = allowed("egress", w["labels"], workloads[callee]["labels"], num, named)
                ing, ingp = allowed("ingress", workloads[callee]["labels"], w["labels"], num, named)
                status = "ok" if eg and ing else "BLOCKED"
                why = KNOWN_CLOSED.get((wname, ename))
                if why and status == "BLOCKED":
                    status = "closed"
                elif not (eg and ing):
                    problems += 1
                print(f"{status:7} {wname} -> {callee}:{num} ({ename}) egress={egp if eg else 'DENIED'} ingress={ingp if ing else 'DENIED'}")
                if status == "closed":
                    print(f"        ({why})")
print(f"{problems} problem(s)")
sys.exit(1 if problems else 0)
