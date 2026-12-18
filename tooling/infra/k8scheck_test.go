package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const cloudflaredDeployment = `
kind: Deployment
metadata: {name: cloudflared, namespace: cloudflared}
spec:
  template:
    spec:
      initContainers:
        - name: fetch-token
          image: docker.io/curlimages/curl:8.24.0
          env:
            - name: HOST
              valueFrom: {configMapKeyRef: {name: tunnel-token-endpoint, key: host}}
          command: [sh, -c, "echo hi\n"]
      containers:
        - name: cloudflared
          image: docker.io/cloudflare/cloudflared:2026.12.0
          command: [cloudflared]
          args: [--no-autoupdate, tunnel, run]
`

const cloudflaredParams = `
kind: ConfigMap
data:
  fetchTokenImage: docker.io/curlimages/curl:8.24.0
  fetchTokenScript: "echo hi\n"
  endpointConfigMap: tunnel-token-endpoint
  endpointKey: host
  cloudflaredImage: docker.io/cloudflare/cloudflared:2026.12.0
  cloudflaredCommand: cloudflared
  cloudflaredArgs: "--no-autoupdate\ntunnel\nrun\n"
  watcherImage: docker.io/curlimages/curl:8.24.0
  watcherScript: "echo watch\n"
`

const watcherCronJob = `
kind: CronJob
metadata: {name: tunnel-token-watcher, namespace: cloudflared}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: watcher
              image: docker.io/curlimages/curl:8.24.0
              env:
                - name: HOST
                  valueFrom: {configMapKeyRef: {name: tunnel-token-endpoint, key: host}}
              command: [sh, -c, "echo watch\n"]
`

func yamlObj(t *testing.T, s string) obj {
	t.Helper()
	var o obj
	if err := yaml.Unmarshal([]byte(s), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestCloudflaredPolicyParamsMatchTheDeployment(t *testing.T) {
	if errs := cloudflaredSpecDrift(yamlObj(t, cloudflaredDeployment), yamlObj(t, cloudflaredParams)); len(errs) != 0 {
		t.Fatalf("in sync, got %v", errs)
	}
}

func TestCloudflaredPolicyParamsDriftIsReported(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, key string }{
		"image bump":   {"cloudflared:2026.12.0", "cloudflared:2026.12.1", "cloudflaredImage"},
		"extra arg":    {"[--no-autoupdate, tunnel, run]", "[--no-autoupdate, tunnel, run, --x]", "cloudflaredArgs"},
		"script edit":  {`"echo hi\n"]`, `"echo bye\n"]`, "fetchTokenScript"},
		"other host":   {"key: host}}", "key: other}}", "endpointKey"},
		"curl bump":    {"curl:8.24.0", "curl:8.25.0", "fetchTokenImage"},
		"new endpoint": {"name: tunnel-token-endpoint", "name: elsewhere", "endpointConfigMap"},
	} {
		errs := cloudflaredSpecDrift(yamlObj(t, strings.Replace(cloudflaredDeployment, tc.from, tc.to, 1)), yamlObj(t, cloudflaredParams))
		if len(errs) != 1 || !strings.Contains(errs[0], tc.key) {
			t.Errorf("%s: want one error naming %s, got %v", name, tc.key, errs)
		}
	}
	if errs := cloudflaredSpecDrift(yamlObj(t, cloudflaredDeployment), nil); len(errs) != 1 {
		t.Errorf("missing params: got %v", errs)
	}
}

func TestWatcherPolicyParamsMatchTheCronJob(t *testing.T) {
	if errs := watcherSpecDrift(yamlObj(t, watcherCronJob), yamlObj(t, cloudflaredParams)); len(errs) != 0 {
		t.Fatalf("in sync, got %v", errs)
	}
	for name, tc := range map[string]struct{ from, to, key string }{
		"image bump":   {"curl:8.24.0", "curl:8.25.0", "watcherImage"},
		"script edit":  {`"echo watch\n"]`, `"echo other\n"]`, "watcherScript"},
		"other host":   {"key: host}}", "key: other}}", "endpointKey"},
		"new endpoint": {"name: tunnel-token-endpoint", "name: elsewhere", "endpointConfigMap"},
	} {
		errs := watcherSpecDrift(yamlObj(t, strings.Replace(watcherCronJob, tc.from, tc.to, 1)), yamlObj(t, cloudflaredParams))
		if len(errs) != 1 || !strings.Contains(errs[0], tc.key) {
			t.Errorf("%s: want one error naming %s, got %v", name, tc.key, errs)
		}
	}
	if errs := watcherSpecDrift(yamlObj(t, watcherCronJob), nil); len(errs) != 1 {
		t.Errorf("missing params: got %v", errs)
	}
}

const (
	restrictedPod = `
kind: Pod
metadata: {name: p}
spec:
  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
  containers:
    - {name: c, image: "x:1", securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}}
`
	defaultDeny = `
kind: NetworkPolicy
metadata: {name: default-deny}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
`
	quota = `
kind: ResourceQuota
metadata: {name: q}
spec: {hard: {pods: "10"}}
`
)

func checkApp(t *testing.T, ns string, labels map[string]string, docs ...string) []string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "app", "x.yaml"), []byte(strings.Join(docs, "---\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	wave := "0"
	errs, _, err := checkRendered(root, []renderedApp{{Name: "app", Namespace: ns, NamespaceLabels: labels, Wave: &wave}})
	if err != nil {
		t.Fatal(err)
	}
	return errs
}

func TestNamespacesMustEnforceRestricted(t *testing.T) {
	enforce := "pod-security.kubernetes.io/enforce"
	version := "pod-security.kubernetes.io/enforce-version"
	privilegedPod := strings.Replace(restrictedPod, "allowPrivilegeEscalation: false", "privileged: true, allowPrivilegeEscalation: false", 1)
	hostNetPod := strings.Replace(restrictedPod, "spec:\n", "spec:\n  hostNetwork: true\n", 1)
	for name, tc := range map[string]struct {
		ns     string
		labels map[string]string
		docs   []string
		want   []string // substrings, one error each; nil means no psa or netpol error
	}{
		"unlabelled":           {"app-x", nil, []string{restrictedPod}, []string{"psa: namespace app-x does not enforce", "netpol: namespace app-x has no default-deny"}},
		"privileged dev":       {"dev-x", map[string]string{enforce: "privileged"}, []string{privilegedPod, defaultDeny, quota}, []string{"psa: namespace dev-x does not enforce", "psa: dev-x/Pod/p: container c is privileged"}},
		"pinned version":       {"app-x", map[string]string{enforce: "restricted", version: "v1.0"}, []string{restrictedPod, defaultDeny}, []string{"psa: namespace app-x does not enforce"}},
		"latest version":       {"app-x", map[string]string{enforce: "restricted", version: "latest"}, []string{restrictedPod, defaultDeny}, nil},
		"restricted":           {"app-x", map[string]string{enforce: "restricted"}, []string{restrictedPod, defaultDeny}, nil},
		"kube-system exempt":   {"kube-system", nil, []string{hostNetPod}, nil},
		"restricted, host pod": {"app-x", map[string]string{enforce: "restricted"}, []string{hostNetPod, defaultDeny}, []string{"psa: app-x/Pod/p: hostNetwork is true"}},
	} {
		errs := checkApp(t, tc.ns, tc.labels, tc.docs...)
		var got []string
		for _, e := range errs {
			if strings.HasPrefix(e, "psa:") || strings.HasPrefix(e, "netpol:") {
				got = append(got, e)
			}
		}
		if len(got) != len(tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, got)
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: want %q, got %q", name, w, got[i])
			}
		}
	}
}

func TestDevNamespacesNeedAPodQuota(t *testing.T) {
	restricted := map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}
	noPods := strings.Replace(quota, "pods", "cpu", 1)
	for name, tc := range map[string]struct {
		ns   string
		docs []string
		want bool
	}{
		"dev without quota":      {"dev-x", []string{restrictedPod, defaultDeny}, true},
		"dev with quota":         {"dev-x", []string{restrictedPod, defaultDeny, quota}, false},
		"dev quota without pods": {"dev-x", []string{restrictedPod, defaultDeny, noPods}, true},
		"other namespace":        {"app-x", []string{restrictedPod, defaultDeny}, false},
	} {
		errs := checkApp(t, tc.ns, restricted, tc.docs...)
		var got []string
		for _, e := range errs {
			if strings.HasPrefix(e, "quota:") {
				got = append(got, e)
			}
		}
		if tc.want != (len(got) == 1 && strings.Contains(got[0], "namespace "+tc.ns+" has no ResourceQuota that caps pods")) || len(got) > 1 {
			t.Errorf("%s: want quota error=%v, got %v", name, tc.want, got)
		}
	}
}
