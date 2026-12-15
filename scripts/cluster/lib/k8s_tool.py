#!/usr/bin/env python3
"""Offline helpers for the kubernetes/ tree. Run through scripts/cluster/*.sh, not by hand.

  k8s_tool.py sources FILE...   Print one JSON object per Argo CD Application source (jq-friendly).
  k8s_tool.py check MANIFEST_DIR  Check rendered manifests; MANIFEST_DIR holds apps.json and <app>/*.yaml.

The checks cover what kubeconform cannot see: image pins, Pod Security `restricted`, default-deny
coverage and NetworkPolicy selectors that match no pod.
"""
import json
import pathlib
import sys

import yaml

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}
RESTRICTED_VOLUMES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret", "name",
}
# Namespaces and pods that exist on the cluster but not in this tree.
EXTERNAL_NAMESPACES = {"kube-system": {"kubernetes.io/metadata.name": "kube-system"}}
EXTERNAL_PODS = {"kube-system": [{"k8s-app": "kube-dns"}]}


def load_docs(path):
    with open(path, encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if isinstance(d, dict)]


def app_sources(app):
    spec = app.get("spec", {})
    for src in spec.get("sources") or [spec["source"]]:
        out = {"app": app["metadata"]["name"], "repoURL": src.get("repoURL", ""),
               "targetRevision": str(src.get("targetRevision", ""))}
        if "chart" in src:
            helm = src.get("helm", {})
            out.update(kind="helm", chart=src["chart"], version=str(src["targetRevision"]),
                       releaseName=helm.get("releaseName", app["metadata"]["name"]),
                       valueFiles=helm.get("valueFiles", []), skipCrds=bool(helm.get("skipCrds")))
        elif "ref" in src:
            out.update(kind="ref", ref=src["ref"])
        else:
            out.update(kind="path", path=src["path"])
        yield out


def cmd_sources(files):
    for name in files:
        for app in load_docs(name):
            if app.get("kind") != "Application":
                continue
            dest = app["spec"]["destination"].get("namespace", "")
            meta = app["spec"].get("syncPolicy", {}).get("managedNamespaceMetadata", {}).get("labels", {})
            wave = app["metadata"].get("annotations", {}).get("argocd.argoproj.io/sync-wave")
            for src in app_sources(app):
                src.update(namespace=dest, namespaceLabels=meta, wave=wave)
                print(json.dumps(src))


# ---- checks -------------------------------------------------------------------------------------

def pod_template(doc):
    kind = doc["kind"]
    if kind == "Pod":
        return doc.get("metadata", {}), doc["spec"]
    if kind == "CronJob":
        tpl = doc["spec"]["jobTemplate"]["spec"]["template"]
    else:
        tpl = doc["spec"]["template"]
    return tpl.get("metadata", {}), tpl["spec"]


def containers(pod):
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in pod.get(key) or []:
            yield c


def restricted_problems(pod):
    problems = []
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if pod.get(flag):
            problems.append(f"{flag} is true")
    for vol in pod.get("volumes") or []:
        bad = set(vol) - RESTRICTED_VOLUMES
        if bad:
            problems.append(f"volume {vol['name']} uses {sorted(bad)}")
    pod_sc = pod.get("securityContext") or {}
    for c in containers(pod):
        sc = c.get("securityContext") or {}
        who = f"container {c['name']}"
        if sc.get("privileged"):
            problems.append(f"{who} is privileged")
        if sc.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{who} does not set allowPrivilegeEscalation=false")
        caps = sc.get("capabilities") or {}
        if "ALL" not in (caps.get("drop") or []):
            problems.append(f"{who} does not drop ALL capabilities")
        if set(caps.get("add") or []) - {"NET_BIND_SERVICE"}:
            problems.append(f"{who} adds capabilities {caps['add']}")
        non_root = sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot"))
        if non_root is not True:
            problems.append(f"{who} does not set runAsNonRoot=true")
        if sc.get("runAsUser", pod_sc.get("runAsUser")) == 0:
            problems.append(f"{who} runs as UID 0")
        seccomp = (sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")
        if seccomp not in ("RuntimeDefault", "Localhost"):
            problems.append(f"{who} has no RuntimeDefault seccomp profile")
        for port in c.get("ports") or []:
            if port.get("hostPort"):
                problems.append(f"{who} uses hostPort {port['hostPort']}")
    return problems


def image_problem(image):
    if "@sha256:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "has no tag"
    if last.rsplit(":", 1)[1] == "latest":
        return "uses :latest"
    return None


def selector_matches(selector, labels):
    selector = selector or {}
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr["key"], expr["operator"], expr.get("values") or []
        has = key in labels
        if op == "In" and not (has and labels[key] in values):
            return False
        if op == "NotIn" and has and labels[key] in values:
            return False
        if op == "Exists" and not has:
            return False
        if op == "DoesNotExist" and has:
            return False
    return True


def cmd_check(manifest_dir):
    root = pathlib.Path(manifest_dir)
    apps = json.loads((root / "apps.json").read_text())
    errors = []

    pods = {}  # namespace -> list of label sets
    workloads = []  # (app, doc, namespace)
    policies = []  # (app, doc, namespace)
    namespaces = {}  # namespace -> labels
    for ns, labels in EXTERNAL_NAMESPACES.items():
        namespaces[ns] = dict(labels)
    for ns, label_sets in EXTERNAL_PODS.items():
        pods.setdefault(ns, []).extend(label_sets)

    for app in apps:
        ns = app["namespace"]
        labels = {"kubernetes.io/metadata.name": ns, **app["namespaceLabels"]}
        if ns not in namespaces:
            namespaces[ns] = labels
        elif app["namespaceLabels"]:
            namespaces[ns].update(labels)
        for path in sorted((root / app["app"]).glob("*.yaml")):
            for doc in load_docs(path):
                kind = doc["kind"]
                doc_ns = doc.get("metadata", {}).get("namespace") or ns
                if kind in WORKLOADS:
                    workloads.append((app["app"], doc, doc_ns))
                    meta, spec = pod_template(doc)
                    pods.setdefault(doc_ns, []).append(meta.get("labels") or {})
                elif kind == "NetworkPolicy":
                    policies.append((app["app"], doc, doc_ns))
                elif kind == "Namespace":
                    namespaces.setdefault(doc["metadata"]["name"], {}).update(doc["metadata"].get("labels") or {})
                elif kind == "EnvoyProxy":
                    pod_labels = doc["spec"]["provider"]["kubernetes"].get("envoyDeployment", {}).get("pod", {}).get("labels")
                    if pod_labels:
                        pods.setdefault(doc_ns, []).append(pod_labels)

    # 1. Image pins.
    for app, doc, ns in workloads:
        _, spec = pod_template(doc)
        for c in containers(spec):
            why = image_problem(c["image"])
            if why:
                errors.append(f"image: {ns}/{doc['metadata']['name']} {c['name']} {c['image']} {why}")

    # 2. Pod Security restricted wherever the namespace enforces it.
    for app, doc, ns in workloads:
        if namespaces.get(ns, {}).get("pod-security.kubernetes.io/enforce") != "restricted":
            continue
        _, spec = pod_template(doc)
        for problem in restricted_problems(spec):
            errors.append(f"psa: {ns}/{doc['kind']}/{doc['metadata']['name']}: {problem}")

    # 3. Every namespace we enforce PSA on needs a default-deny for ingress and egress.
    for ns, labels in sorted(namespaces.items()):
        if labels.get("pod-security.kubernetes.io/enforce") != "restricted":
            continue
        found = any(
            n == ns and not (p["spec"].get("podSelector") or {})
            and {"Ingress", "Egress"} <= set(p["spec"].get("policyTypes") or [])
            and not p["spec"].get("ingress") and not p["spec"].get("egress")
            for _, p, n in policies
        )
        if not found:
            errors.append(f"netpol: namespace {ns} has no default-deny for Ingress and Egress")

    # 4. NetworkPolicy selectors must match at least one pod, in the right namespaces.
    for app, doc, ns in policies:
        name = f"{ns}/{doc['metadata']['name']}"
        spec = doc["spec"]
        sel = spec.get("podSelector") or {}
        if sel and not any(selector_matches(sel, labels) for labels in pods.get(ns, [])):
            errors.append(f"netpol: {name} podSelector matches no pod in {ns}")
        for direction in ("ingress", "egress"):
            for rule in spec.get(direction) or []:
                for peer in rule.get("from" if direction == "ingress" else "to") or []:
                    if "ipBlock" in peer:
                        continue
                    ns_sel = peer.get("namespaceSelector")
                    pod_sel = peer.get("podSelector")
                    targets = [n for n, lbl in namespaces.items() if selector_matches(ns_sel, lbl)] if ns_sel is not None else [ns]
                    if not targets:
                        errors.append(f"netpol: {name} {direction} namespaceSelector matches no namespace")
                    elif pod_sel:
                        if not any(selector_matches(pod_sel, lbl) for n in targets for lbl in pods.get(n, [])):
                            errors.append(f"netpol: {name} {direction} podSelector matches no pod in {targets}")

    # 5. Every child Application carries a sync wave.
    for app in apps:
        if app.get("wave") is None:
            errors.append(f"waves: Application {app['app']} has no argocd.argoproj.io/sync-wave")

    for line in errors:
        print(f"FAIL: {line}")
    counts = (len(workloads), len(policies), len(namespaces))
    print(f"checked {counts[0]} workloads, {counts[1]} network policies, {counts[2]} namespaces: "
          f"{len(errors)} problem(s)")
    return 1 if errors else 0


def main(argv):
    if len(argv) >= 3 and argv[1] == "sources":
        cmd_sources(argv[2:])
        return 0
    if len(argv) == 3 and argv[1] == "check":
        return cmd_check(argv[2])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
