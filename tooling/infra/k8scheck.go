package main

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Offline helpers for the kubernetes/ tree: Argo CD Application sources, and
// the checks kubeconform cannot do (image pins, Pod Security restricted,
// default-deny coverage, NetworkPolicy selectors that match no pod).

type obj = map[string]any

func loadDocs(path string) ([]obj, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	var docs []obj
	for {
		var d any
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if m, ok := d.(obj); ok {
			docs = append(docs, m)
		}
	}
}

// Small accessors for untyped YAML.
func m(v any, path ...string) obj {
	cur, _ := v.(obj)
	for _, k := range path {
		cur, _ = cur[k].(obj)
	}
	return cur
}
func list(v any) []any { l, _ := v.([]any); return l }
func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	default:
		return fmt.Sprint(t)
	}
}
func strMap(v any) map[string]string {
	out := map[string]string{}
	for k, val := range m(v) {
		out[k] = str(val)
	}
	return out
}

// appSource is one source of an Argo CD Application.
type appSource struct {
	App             string
	RepoURL         string
	TargetRevision  string
	Kind            string // helm, ref or path
	Chart, Version  string
	ReleaseName     string
	ValueFiles      []string
	SkipCrds        bool
	Path            string
	Namespace       string
	NamespaceLabels map[string]string
	Wave            *string
}

func appSources(files ...string) ([]appSource, error) {
	var out []appSource
	for _, f := range files {
		docs, err := loadDocs(f)
		if err != nil {
			return nil, err
		}
		for _, app := range docs {
			if app["kind"] != "Application" {
				continue
			}
			name := str(m(app, "metadata")["name"])
			spec := m(app, "spec")
			srcs := list(spec["sources"])
			if len(srcs) == 0 {
				srcs = []any{spec["source"]}
			}
			var wave *string
			if w, ok := m(app, "metadata", "annotations")["argocd.argoproj.io/sync-wave"]; ok {
				s := str(w)
				wave = &s
			}
			for _, raw := range srcs {
				src := m(raw)
				s := appSource{
					App: name, RepoURL: str(src["repoURL"]), TargetRevision: str(src["targetRevision"]),
					Namespace:       str(m(spec, "destination")["namespace"]),
					NamespaceLabels: strMap(m(spec, "syncPolicy", "managedNamespaceMetadata", "labels")),
					Wave:            wave,
				}
				switch {
				case src["chart"] != nil:
					helm := m(src, "helm")
					s.Kind, s.Chart, s.Version = "helm", str(src["chart"]), s.TargetRevision
					s.ReleaseName = or(str(helm["releaseName"]), name)
					for _, v := range list(helm["valueFiles"]) {
						s.ValueFiles = append(s.ValueFiles, str(v))
					}
					s.SkipCrds, _ = helm["skipCrds"].(bool)
				case src["ref"] != nil:
					s.Kind = "ref"
				default:
					s.Kind, s.Path = "path", str(src["path"])
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// renderedApp is one Application and the directory holding its rendered manifests.
type renderedApp struct {
	Name, Namespace string
	NamespaceLabels map[string]string
	Wave            *string
}

var workloadKinds = []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"}

var restrictedVolumes = []string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret", "name"}

// Namespaces and pods that exist on the cluster but not in this tree.
var (
	externalNamespaces = map[string]map[string]string{"kube-system": {"kubernetes.io/metadata.name": "kube-system"}}
	externalPods       = map[string][]map[string]string{"kube-system": {{"k8s-app": "kube-dns"}}}
)

// Namespaces that may skip Pod Security restricted and default-deny. kube-system is OKE-owned and runs Calico
// and the OKE add-ons privileged; keep this in sync with the exemptions of the namespace-pod-security
// admission policy.
var psaExempt = []string{"kube-system"}

func podTemplate(doc obj) (meta, spec obj) {
	switch doc["kind"] {
	case "Pod":
		return m(doc, "metadata"), m(doc, "spec")
	case "CronJob":
		t := m(doc, "spec", "jobTemplate", "spec", "template")
		return m(t, "metadata"), m(t, "spec")
	}
	t := m(doc, "spec", "template")
	return m(t, "metadata"), m(t, "spec")
}

func containers(pod obj) []obj {
	var out []obj
	for _, key := range []string{"initContainers", "containers", "ephemeralContainers"} {
		for _, c := range list(pod[key]) {
			out = append(out, m(c))
		}
	}
	return out
}

func restrictedProblems(pod obj) []string {
	var problems []string
	for _, flag := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if pod[flag] == true {
			problems = append(problems, flag+" is true")
		}
	}
	for _, v := range list(pod["volumes"]) {
		var bad []string
		for k := range m(v) {
			if !slices.Contains(restrictedVolumes, k) {
				bad = append(bad, k)
			}
		}
		if len(bad) > 0 {
			sort.Strings(bad)
			problems = append(problems, fmt.Sprintf("volume %s uses %v", str(m(v)["name"]), bad))
		}
	}
	podSC := m(pod, "securityContext")
	for _, c := range containers(pod) {
		sc := m(c, "securityContext")
		who := "container " + str(c["name"])
		if sc["privileged"] == true {
			problems = append(problems, who+" is privileged")
		}
		if sc["allowPrivilegeEscalation"] != false {
			problems = append(problems, who+" does not set allowPrivilegeEscalation=false")
		}
		caps := m(sc, "capabilities")
		if !slices.Contains(list(caps["drop"]), any("ALL")) {
			problems = append(problems, who+" does not drop ALL capabilities")
		}
		for _, a := range list(caps["add"]) {
			if a != "NET_BIND_SERVICE" {
				problems = append(problems, fmt.Sprintf("%s adds capabilities %v", who, list(caps["add"])))
				break
			}
		}
		nonRoot, ok := sc["runAsNonRoot"]
		if !ok {
			nonRoot = podSC["runAsNonRoot"]
		}
		if nonRoot != true {
			problems = append(problems, who+" does not set runAsNonRoot=true")
		}
		uid, ok := sc["runAsUser"]
		if !ok {
			uid = podSC["runAsUser"]
		}
		if uid == 0 {
			problems = append(problems, who+" runs as UID 0")
		}
		seccomp := m(sc, "seccompProfile")
		if seccomp == nil {
			seccomp = m(podSC, "seccompProfile")
		}
		if t := str(seccomp["type"]); t != "RuntimeDefault" && t != "Localhost" {
			problems = append(problems, who+" has no RuntimeDefault seccomp profile")
		}
		for _, p := range list(c["ports"]) {
			if hp := m(p)["hostPort"]; hp != nil && hp != 0 {
				problems = append(problems, fmt.Sprintf("%s uses hostPort %v", who, hp))
			}
		}
	}
	return problems
}

func imageProblem(image string) string {
	if strings.Contains(image, "@sha256:") {
		return ""
	}
	last := image[strings.LastIndex(image, "/")+1:]
	i := strings.LastIndex(last, ":")
	switch {
	case i < 0:
		return "has no tag"
	case last[i+1:] == "latest":
		return "uses :latest"
	}
	return ""
}

func selectorMatches(selector obj, labels map[string]string) bool {
	for k, v := range m(selector, "matchLabels") {
		if l, ok := labels[k]; !ok || l != str(v) {
			return false
		}
	}
	for _, e := range list(selector["matchExpressions"]) {
		expr := m(e)
		key, op := str(expr["key"]), str(expr["operator"])
		var values []string
		for _, v := range list(expr["values"]) {
			values = append(values, str(v))
		}
		val, has := labels[key]
		switch op {
		case "In":
			if !has || !slices.Contains(values, val) {
				return false
			}
		case "NotIn":
			if has && slices.Contains(values, val) {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		}
	}
	return true
}

type located struct {
	app string
	doc obj
	ns  string
}

// checkRendered runs the policy checks over root/<app>/*.yaml and returns one line per problem.
func checkRendered(root string, apps []renderedApp) ([]string, string, error) {
	var errs []string
	pods := map[string][]map[string]string{}
	namespaces := map[string]map[string]string{}
	var workloads, policies, quotas []located
	var podSpecParams obj
	for ns, labels := range externalNamespaces {
		namespaces[ns] = maps.Clone(labels)
	}
	for ns, sets := range externalPods {
		pods[ns] = append(pods[ns], sets...)
	}

	for _, app := range apps {
		ns := app.Namespace
		labels := map[string]string{"kubernetes.io/metadata.name": ns}
		for k, v := range app.NamespaceLabels {
			labels[k] = v
		}
		if _, ok := namespaces[ns]; !ok {
			namespaces[ns] = labels
		} else if len(app.NamespaceLabels) > 0 {
			for k, v := range labels {
				namespaces[ns][k] = v
			}
		}
		files, _ := filepath.Glob(filepath.Join(root, app.Name, "*.yaml"))
		sort.Strings(files)
		for _, f := range files {
			docs, err := loadDocs(f)
			if err != nil {
				return nil, "", err
			}
			for _, doc := range docs {
				kind := str(doc["kind"])
				docNS := or(str(m(doc, "metadata")["namespace"]), ns)
				switch {
				case slices.Contains(workloadKinds, kind):
					workloads = append(workloads, located{app.Name, doc, docNS})
					meta, _ := podTemplate(doc)
					pods[docNS] = append(pods[docNS], strMap(meta["labels"]))
				case kind == "NetworkPolicy":
					policies = append(policies, located{app.Name, doc, docNS})
				case kind == "ResourceQuota":
					quotas = append(quotas, located{app.Name, doc, docNS})
				case kind == "ConfigMap" && docNS == cloudflaredNamespace && str(m(doc, "metadata")["name"]) == cloudflaredSpecConfigMap:
					podSpecParams = doc
				case kind == "Namespace":
					name := str(m(doc, "metadata")["name"])
					if namespaces[name] == nil {
						namespaces[name] = map[string]string{}
					}
					for k, v := range strMap(m(doc, "metadata")["labels"]) {
						namespaces[name][k] = v
					}
				case kind == "EnvoyProxy":
					if l := m(doc, "spec", "provider", "kubernetes", "envoyDeployment", "pod")["labels"]; l != nil {
						pods[docNS] = append(pods[docNS], strMap(l))
					}
				}
			}
		}
	}

	// 1. Image pins.
	for _, w := range workloads {
		_, spec := podTemplate(w.doc)
		for _, c := range containers(spec) {
			if why := imageProblem(str(c["image"])); why != "" {
				errs = append(errs, fmt.Sprintf("image: %s/%s %s %s %s", w.ns, str(m(w.doc, "metadata")["name"]), str(c["name"]), str(c["image"]), why))
			}
		}
	}

	// 2. Every namespace outside psaExempt enforces Pod Security restricted at the latest version.
	nsNames := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		nsNames = append(nsNames, ns)
	}
	sort.Strings(nsNames)
	for _, ns := range nsNames {
		l := namespaces[ns]
		if v := l["pod-security.kubernetes.io/enforce-version"]; !slices.Contains(psaExempt, ns) && (l["pod-security.kubernetes.io/enforce"] != "restricted" || (v != "" && v != "latest")) {
			errs = append(errs, fmt.Sprintf("psa: namespace %s does not enforce Pod Security restricted", ns))
		}
	}

	// 3. Pods in every non-exempt namespace must satisfy restricted, whatever the namespace labels say.
	for _, w := range workloads {
		if slices.Contains(psaExempt, w.ns) {
			continue
		}
		_, spec := podTemplate(w.doc)
		for _, p := range restrictedProblems(spec) {
			errs = append(errs, fmt.Sprintf("psa: %s/%s/%s: %s", w.ns, str(w.doc["kind"]), str(m(w.doc, "metadata")["name"]), p))
		}
	}

	// 3b. Every non-exempt namespace needs a default-deny for ingress and egress.
	for _, ns := range nsNames {
		if slices.Contains(psaExempt, ns) {
			continue
		}
		found := slices.ContainsFunc(policies, func(p located) bool {
			spec := m(p.doc, "spec")
			types := list(spec["policyTypes"])
			return p.ns == ns && len(m(spec, "podSelector")) == 0 &&
				slices.Contains(types, any("Ingress")) && slices.Contains(types, any("Egress")) &&
				len(list(spec["ingress"])) == 0 && len(list(spec["egress"])) == 0
		})
		if !found {
			errs = append(errs, fmt.Sprintf("netpol: namespace %s has no default-deny for Ingress and Egress", ns))
		}
	}

	// 3c. Every dev-* namespace caps its pod count with a ResourceQuota.
	for _, ns := range nsNames {
		if strings.HasPrefix(ns, "dev-") && !slices.ContainsFunc(quotas, func(q located) bool {
			return q.ns == ns && m(q.doc, "spec", "hard")["pods"] != nil
		}) {
			errs = append(errs, fmt.Sprintf("quota: namespace %s has no ResourceQuota that caps pods", ns))
		}
	}

	// 4. NetworkPolicy selectors must match at least one pod, in the right namespaces.
	anyPod := func(sel obj, nss []string) bool {
		for _, n := range nss {
			for _, l := range pods[n] {
				if selectorMatches(sel, l) {
					return true
				}
			}
		}
		return false
	}
	for _, p := range policies {
		name := p.ns + "/" + str(m(p.doc, "metadata")["name"])
		spec := m(p.doc, "spec")
		if sel := m(spec, "podSelector"); len(sel) > 0 && !anyPod(sel, []string{p.ns}) {
			errs = append(errs, fmt.Sprintf("netpol: %s podSelector matches no pod in %s", name, p.ns))
		}
		for _, dir := range []string{"ingress", "egress"} {
			peerKey := map[string]string{"ingress": "from", "egress": "to"}[dir]
			for _, rule := range list(spec[dir]) {
				for _, raw := range list(m(rule)[peerKey]) {
					peer := m(raw)
					if _, ok := peer["ipBlock"]; ok {
						continue
					}
					targets := []string{p.ns}
					if nsSel, ok := peer["namespaceSelector"]; ok {
						targets = nil
						for _, n := range nsNames {
							if selectorMatches(m(nsSel), namespaces[n]) {
								targets = append(targets, n)
							}
						}
					}
					podSel := m(peer, "podSelector")
					switch {
					case len(targets) == 0:
						errs = append(errs, fmt.Sprintf("netpol: %s %s namespaceSelector matches no namespace", name, dir))
					case len(podSel) > 0 && !anyPod(podSel, targets):
						errs = append(errs, fmt.Sprintf("netpol: %s %s podSelector matches no pod in %v", name, dir, targets))
					}
				}
			}
		}
	}

	// 5. The cloudflared and tunnel-token-watcher admission policies' expected values still equal the Deployment and the CronJob.
	for _, w := range workloads {
		if w.ns == cloudflaredNamespace && str(w.doc["kind"]) == "Deployment" && str(m(w.doc, "metadata")["name"]) == "cloudflared" {
			errs = append(errs, cloudflaredSpecDrift(w.doc, podSpecParams)...)
		}
		if w.ns == cloudflaredNamespace && str(w.doc["kind"]) == "CronJob" && str(m(w.doc, "metadata")["name"]) == "tunnel-token-watcher" {
			errs = append(errs, watcherSpecDrift(w.doc, podSpecParams)...)
		}
	}

	// 6. Every child Application carries a sync wave.
	for _, a := range apps {
		if a.Wave == nil {
			errs = append(errs, fmt.Sprintf("waves: Application %s has no argocd.argoproj.io/sync-wave", a.Name))
		}
	}

	summary := fmt.Sprintf("checked %d workloads, %d network policies, %d namespaces: %d problem(s)",
		len(workloads), len(policies), len(namespaces), len(errs))
	return errs, summary, nil
}

const (
	cloudflaredNamespace     = "cloudflared"
	cloudflaredSpecConfigMap = "cloudflared-pod-spec"
)

// cloudflaredSpecDrift compares the cloudflared-pod-spec ConfigMap (the expected values the
// cloudflared-pod-spec ValidatingAdmissionPolicy checks pods against) with the Deployment's pod template.
// A drift would make the policy deny the Deployment's own pods, or let a different pod through.
func cloudflaredSpecDrift(deployment, params obj) []string {
	if params == nil {
		return []string{"admission: ConfigMap cloudflared/" + cloudflaredSpecConfigMap + " is missing, so the cloudflared pod policy has no parameters"}
	}
	_, spec := podTemplate(deployment)
	init, main := list(spec["initContainers"]), list(spec["containers"])
	if len(init) != 1 || len(main) != 1 {
		return []string{"admission: the cloudflared Deployment must have exactly one init container and one container"}
	}
	fetch, cf := m(init[0]), m(main[0])
	data := strMap(params["data"])
	want := map[string]string{
		"fetchTokenImage":    str(fetch["image"]),
		"cloudflaredImage":   str(cf["image"]),
		"cloudflaredCommand": strings.Join(strs(cf["command"]), "\n"),
		"cloudflaredArgs":    strings.Join(strs(cf["args"]), "\n") + "\n",
	}
	if c := strs(fetch["command"]); len(c) == 3 && c[0] == "sh" && c[1] == "-c" {
		want["fetchTokenScript"] = c[2]
	} else {
		want["fetchTokenScript"] = "<the init container command must be: sh -c SCRIPT>"
	}
	var errs []string
	if env := list(fetch["env"]); len(env) == 1 {
		ref := m(env[0], "valueFrom", "configMapKeyRef")
		want["endpointConfigMap"], want["endpointKey"] = str(ref["name"]), str(ref["key"])
		if str(m(env[0])["name"]) != "HOST" {
			errs = append(errs, "admission: the fetch-token init container's only env var must be HOST from a ConfigMap")
		}
	} else {
		errs = append(errs, "admission: the fetch-token init container must have exactly one env var, HOST from a ConfigMap")
	}
	return append(errs, paramsDrift(want, data, "cloudflared Deployment", "deployment.yaml")...)
}

// paramsDrift reports every key of want whose value differs in the ConfigMap data.
func paramsDrift(want, data map[string]string, from, file string) []string {
	var errs []string
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if data[k] != want[k] {
			errs = append(errs, fmt.Sprintf("admission: %s in ConfigMap %s differs from the %s (copy it from %s)", k, cloudflaredSpecConfigMap, from, file))
		}
	}
	return errs
}

// watcherSpecDrift does the same for the tunnel-token-watcher CronJob and the tunnel-token-watcher-pod-spec
// ValidatingAdmissionPolicy, which also reads the cloudflared-pod-spec ConfigMap.
func watcherSpecDrift(cronJob, params obj) []string {
	if params == nil {
		return []string{"admission: ConfigMap cloudflared/" + cloudflaredSpecConfigMap + " is missing, so the tunnel-token-watcher pod policy has no parameters"}
	}
	_, spec := podTemplate(cronJob)
	main := list(spec["containers"])
	if len(main) != 1 || len(list(spec["initContainers"])) != 0 {
		return []string{"admission: the tunnel-token-watcher CronJob must have exactly one container and no init containers"}
	}
	c := m(main[0])
	want := map[string]string{"watcherImage": str(c["image"]), "watcherScript": "<the container command must be: sh -c SCRIPT>"}
	if cmd := strs(c["command"]); len(cmd) == 3 && cmd[0] == "sh" && cmd[1] == "-c" {
		want["watcherScript"] = cmd[2]
	}
	var errs []string
	if env := list(c["env"]); len(env) == 1 && str(m(env[0])["name"]) == "HOST" {
		ref := m(env[0], "valueFrom", "configMapKeyRef")
		want["endpointConfigMap"], want["endpointKey"] = str(ref["name"]), str(ref["key"])
	} else {
		errs = append(errs, "admission: the tunnel-token-watcher container must have exactly one env var, HOST from a ConfigMap")
	}
	return append(errs, paramsDrift(want, strMap(params["data"]), "tunnel-token-watcher CronJob", "tunnel-token-watcher.yaml")...)
}

func strs(v any) []string {
	var out []string
	for _, e := range list(v) {
		out = append(out, str(e))
	}
	return out
}
