package main

import (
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
