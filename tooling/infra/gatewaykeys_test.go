package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// what Terraform creates: a placeholder PEM key, the issuer and the per-route sub check, plus a route and a header rule
// that this command must leave alone.
func terraformSpec(route string) string {
	return `{
  "requestPolicies": {"authentication": {
    "type": "TOKEN_AUTHENTICATION", "tokenHeader": "Authorization", "tokenAuthScheme": "Bearer", "isAnonymousAccessAllowed": false,
    "validationPolicy": {
      "type": "STATIC_KEYS",
      "keys": [{"format": "PEM", "kid": "placeholder", "key": "-----BEGIN PUBLIC KEY-----\nMOCK\n-----END PUBLIC KEY-----\n"}],
      "additionalValidationPolicy": {
        "issuers": ["https://placeholder.example"], "audiences": ["tunnel-token"],
        "verifyClaims": [{"key": "sub", "values": ["system:serviceaccount:cloudflared:` + route + `"], "isRequired": true}]
      }
    }
  }},
  "routes": [{"path": "/", "methods": ["GET"], "backend": {"type": "ORACLE_FUNCTIONS_BACKEND", "functionId": "ocid1.fnfunc.token"},
    "requestPolicies": {"headerTransformations": {"setHeaders": {"items": [{"name": "Authorization", "values": ["${request.headers[Authorization]}"], "ifExists": "OVERWRITE"}]}}}}]
}`
}

var testClusterKeys = signingKeys{
	Issuer: "https://kubernetes.default.svc.cluster.local",
	Kids:   []string{"k1", "k2", "ec1"},
	JWKs: []jwk{
		{Kty: "RSA", Kid: "k1", Alg: "RS256", N: "nnn1", E: "AQAB"},
		{Kty: "RSA", Kid: "k2", N: "nnn2", E: "AQAB"},
		{Kty: "EC", Kid: "ec1", Crv: "P-256", X: "x", Y: "y"},
	},
}

func gatewayRepo(t *testing.T) (calls, state string) {
	t.Helper()
	calls, state = tunnelRepo(t)
	for id, route := range map[string]string{"ocid1.apideployment.tok": "cloudflared", "ocid1.apideployment.ver": "tunnel-token-watcher"} {
		os.WriteFile(filepath.Join(state, "dep-"+id+".json"), []byte(`{"data":{"specification":`+terraformSpec(route)+`},"status":"200 OK"}`), 0o644)
	}
	return calls, state
}

func writtenSpec(t *testing.T, state, id string) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(state, "spec-in-"+id))), &spec); err != nil {
		t.Fatalf("spec written to %s: %v", id, err)
	}
	return spec
}

func TestGatewayKeysAreRSAJWKsAndSkipOtherTypes(t *testing.T) {
	var keys []map[string]any
	var err error
	out := captureStderr(t, func() { keys, err = gatewayKeys(testClusterKeys) })
	if err != nil || len(keys) != 2 || !strings.Contains(out, "ec1") {
		t.Fatalf("keys %v, err %v, warnings %q", keys, err, out)
	}
	if keys[0]["format"] != "JSON_WEB_KEY" || keys[0]["kid"] != "k1" || keys[0]["n"] != "nnn1" || keys[0]["e"] != "AQAB" || keys[0]["alg"] != "RS256" || keys[0]["use"] != "sig" {
		t.Errorf("key = %v", keys[0])
	}
	if _, err := gatewayKeys(signingKeys{JWKs: []jwk{{Kty: "EC", Kid: "e"}}}); err == nil {
		t.Error("a cluster with no RSA key was accepted")
	}
}

func TestClusterKeysSetOnBothDeploymentsKeepingTheRestOfTheSpecAndConverge(t *testing.T) {
	calls, state := gatewayRepo(t)
	o := opts{cloud: "oci"}
	for run := 1; run <= 2; run++ {
		if err := syncGatewayKeys(o, testClusterKeys); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(readFile(t, filepath.Join(state, "updates"))); got != "2" {
			t.Errorf("run %d: %s updates in total, want 2 (one per deployment, none on the rerun)", run, got)
		}
	}
	if !strings.Contains(readFile(t, calls), "api-gateway deployment update --deployment-id ocid1.apideployment.ver --specification file:///dev/stdin") {
		t.Errorf("update call:\n%s", readFile(t, calls))
	}

	spec := writtenSpec(t, state, "ocid1.apideployment.ver")
	vp := spec["requestPolicies"].(map[string]any)["authentication"].(map[string]any)["validationPolicy"].(map[string]any)
	keys := vp["keys"].([]any)
	if len(keys) != 2 || keys[0].(map[string]any)["kid"] != "k1" || keys[1].(map[string]any)["kid"] != "k2" {
		t.Errorf("keys = %v, want the two RSA keys and not the placeholder", keys)
	}
	extra := vp["additionalValidationPolicy"].(map[string]any)
	if got := extra["issuers"].([]any); len(got) != 1 || got[0] != testClusterKeys.Issuer {
		t.Errorf("issuers = %v", got)
	}
	if claims, _ := json.Marshal(extra["verifyClaims"]); !strings.Contains(string(claims), "tunnel-token-watcher") || extra["audiences"].([]any)[0] != "tunnel-token" {
		t.Errorf("the sub check or audience changed: %s %v", claims, extra["audiences"])
	}
	routes, _ := json.Marshal(spec["routes"])
	if !strings.Contains(string(routes), "ORACLE_FUNCTIONS_BACKEND") || !strings.Contains(string(routes), "ifExists") {
		t.Errorf("routes were not kept: %s", routes)
	}
	if auth := spec["requestPolicies"].(map[string]any)["authentication"].(map[string]any); auth["tokenHeader"] != "Authorization" || auth["isAnonymousAccessAllowed"] != false {
		t.Errorf("authentication settings changed: %v", auth)
	}
}

func TestRotatedClusterKeysAreSetOnBothDeploymentsAgain(t *testing.T) {
	_, state := gatewayRepo(t)
	o := opts{cloud: "oci"}
	if err := syncGatewayKeys(o, testClusterKeys); err != nil {
		t.Fatal(err)
	}
	// OKE rotates: a new key joins.
	rotated := testClusterKeys
	rotated.JWKs = append([]jwk{{Kty: "RSA", Kid: "k3", Alg: "RS256", N: "nnn3", E: "AQAB"}}, testClusterKeys.JWKs...)
	if err := syncGatewayKeys(o, rotated); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(state, "updates"))); got != "4" {
		t.Errorf("%s updates, want 4 (both deployments twice)", got)
	}
	// And the old key leaves: the gateway must stop trusting it.
	retired := testClusterKeys
	retired.JWKs = rotated.JWKs[:1]
	if err := syncGatewayKeys(o, retired); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(state, "updates"))); got != "6" {
		t.Errorf("%s updates, want 6 (a key that left must be removed)", got)
	}
}

func TestSmokeCheckFlagsAGatewayThatDoesNotTrustTheClusterKeys(t *testing.T) {
	_, _ = gatewayRepo(t)
	o := opts{cloud: "oci"}
	r := gatewayKeysTrusted(o, testClusterKeys)
	if r.ok || !strings.Contains(strings.Join(r.lines, "\n"), "infra cluster-keys") {
		t.Errorf("a gateway with the placeholder key passed: %+v", r)
	}
	if err := syncGatewayKeys(o, testClusterKeys); err != nil {
		t.Fatal(err)
	}
	if r := gatewayKeysTrusted(o, testClusterKeys); !r.ok {
		t.Errorf("a synced gateway failed: %+v", r)
	}
	other := testClusterKeys
	other.Issuer = "https://other.example"
	if r := gatewayKeysTrusted(o, other); r.ok {
		t.Error("another issuer passed")
	}
}

func TestADeploymentWithoutStaticKeysIsRefused(t *testing.T) {
	_, state := gatewayRepo(t)
	os.WriteFile(filepath.Join(state, "dep-ocid1.apideployment.tok.json"), []byte(`{"data":{"specification":{"requestPolicies":{"authentication":{"type":"JWT_AUTHENTICATION"}}}},"status":"200 OK"}`), 0o644)
	if err := syncGatewayKeys(opts{cloud: "oci"}, testClusterKeys); err == nil || !strings.Contains(err.Error(), "static keys") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "updates")); err == nil {
		t.Error("updated a deployment it could not understand")
	}
}
