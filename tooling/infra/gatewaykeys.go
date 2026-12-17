package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
)

// The tunnel token gateway checks Kubernetes service-account JWTs against the cluster's
// signing keys, set as static keys on both deployments (/token and /version). Terraform
// creates the deployments with a placeholder key and then ignores the keys: this file
// owns them. Everything else in a deployment's specification is left as it is, so the
// current specification is read, only the keys and the issuer are replaced, and the
// whole thing is written back.

const maxGatewayKeys = 10 // the API Gateway takes at most ten static keys

// gatewayKeys turns the cluster's JWKS into the gateway's static keys. The gateway
// verifies RSA keys only (OKE signs service-account tokens with RSA).
func gatewayKeys(keys signingKeys) ([]map[string]any, error) {
	var out []map[string]any
	for _, k := range keys.JWKs {
		if k.Kty != "RSA" {
			warnf("Key %s is %s; the gateway verifies RSA keys only, so it is not set there.", k.Kid, or(k.Kty, "of unknown type"))
			continue
		}
		out = append(out, map[string]any{
			"format": "JSON_WEB_KEY", "kid": k.Kid, "kty": "RSA", "alg": or(k.Alg, "RS256"), "use": "sig", "n": k.N, "e": k.E,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("the cluster publishes no RSA signing key, and the gateway verifies RSA keys only")
	}
	if len(out) > maxGatewayKeys {
		return nil, fmt.Errorf("the cluster publishes %d RSA signing keys; the gateway takes at most %d", len(out), maxGatewayKeys)
	}
	return out, nil
}

// object returns m[key] as a JSON object, creating it when create is set.
func object(m map[string]any, key string, create bool) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	if !create {
		return nil
	}
	v := map[string]any{}
	m[key] = v
	return v
}

// validationPolicy returns the static-keys policy of a deployment specification.
func validationPolicy(spec map[string]any) (map[string]any, error) {
	auth := object(object(spec, "requestPolicies", false), "authentication", false)
	vp := object(auth, "validationPolicy", false)
	if vp == nil || vp["type"] != "STATIC_KEYS" {
		return nil, errors.New("the deployment does not check tokens with static keys (apply the tunnel-token stack)")
	}
	return vp, nil
}

// keyFields are the parts of a key that decide whether the gateway trusts the same key.
var keyFields = []string{"format", "kid", "kty", "alg", "use", "n", "e"}

func sameKeys(live any, want []map[string]any) bool {
	got, _ := live.([]any)
	if len(got) != len(want) {
		return false
	}
	byKid := map[string]map[string]any{}
	for _, g := range got {
		if m, ok := g.(map[string]any); ok {
			kid, _ := m["kid"].(string)
			byKid[kid] = m
		}
	}
	for _, w := range want {
		m := byKid[w["kid"].(string)]
		if m == nil {
			return false
		}
		for _, f := range keyFields {
			if m[f] != w[f] {
				return false
			}
		}
	}
	return true
}

func sameStrings(live any, want ...string) bool {
	got, _ := live.([]any)
	var gs []string
	for _, g := range got {
		s, _ := g.(string)
		gs = append(gs, s)
	}
	sort.Strings(gs)
	ws := slices.Clone(want)
	sort.Strings(ws)
	return slices.Equal(gs, ws)
}

// gatewayTrusts reports whether the specification already has exactly these keys and this issuer.
func gatewayTrusts(spec map[string]any, keys []map[string]any, issuer string) (bool, error) {
	vp, err := validationPolicy(spec)
	if err != nil {
		return false, err
	}
	extra := object(vp, "additionalValidationPolicy", false)
	return sameKeys(vp["keys"], keys) && extra != nil && sameStrings(extra["issuers"], issuer), nil
}

// setGatewayKeys replaces the keys and the issuer and nothing else.
func setGatewayKeys(spec map[string]any, keys []map[string]any, issuer string) error {
	vp, err := validationPolicy(spec)
	if err != nil {
		return err
	}
	list := make([]any, len(keys))
	for i, k := range keys {
		list[i] = k
	}
	vp["keys"] = list
	object(vp, "additionalValidationPolicy", true)["issuers"] = []any{issuer}
	return nil
}

func deploymentURL(oci *OCI, id string) string {
	return fmt.Sprintf("https://apigateway.%s.oci.oraclecloud.com/20190501/deployments/%s", oci.Region, id)
}

// getDeploymentSpec reads the specification as the REST API returns it. The oci CLI's own
// get command renames every key to kebab-case, which update would not take back.
func getDeploymentSpec(oci *OCI, id string) (map[string]any, error) {
	var r struct {
		Data struct {
			Spec map[string]any `json:"specification"`
		} `json:"data"`
	}
	if err := oci.json(&r, "raw-request", "--http-method", "GET", "--target-uri", deploymentURL(oci, id)); err != nil {
		return nil, err
	}
	if r.Data.Spec == nil {
		return nil, fmt.Errorf("deployment %s came back without a specification", id)
	}
	return r.Data.Spec, nil
}

func updateDeploymentSpec(oci *OCI, id string, spec map[string]any) error {
	body, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	cmd := oci.cmd("api-gateway", "deployment", "update", "--deployment-id", id, "--specification", "file:///dev/stdin",
		"--force", "--wait-for-state", "SUCCEEDED", "--max-wait-seconds", "600")
	cmd.Stdin = bytes.NewReader(body)
	_, err = output(cmd)
	return err
}

// syncGatewayKeys points both gateway deployments at the cluster's keys and issuer, and changes nothing that already matches.
func syncGatewayKeys(o opts, cluster signingKeys) error {
	keys, err := gatewayKeys(cluster)
	if err != nil {
		return err
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return err
	}
	stack, err := readTunnelStack(o)
	if err != nil {
		return err
	}
	for _, route := range slices.Sorted(maps.Keys(stack.Deployments)) {
		id := stack.Deployments[route]
		spec, err := getDeploymentSpec(oci, id)
		if err != nil {
			return fmt.Errorf("read the /%s deployment: %w", route, err)
		}
		same, err := gatewayTrusts(spec, keys, cluster.Issuer)
		if err != nil {
			return fmt.Errorf("/%s: %w", route, err)
		}
		if same {
			okf("The /%s gateway deployment already trusts the cluster's key(s).", route)
			continue
		}
		logf("Setting %d cluster signing key(s) on the /%s gateway deployment (issuer %s)", len(keys), route, cluster.Issuer)
		if err := setGatewayKeys(spec, keys, cluster.Issuer); err != nil {
			return err
		}
		if err := updateDeploymentSpec(oci, id, spec); err != nil {
			return fmt.Errorf("update the /%s deployment: %w", route, err)
		}
		okf("The /%s gateway deployment trusts %s tokens signed by key(s) %s.", route, cluster.Issuer, strings.Join(cluster.Kids, ", "))
	}
	return nil
}

// gatewayKeysTrusted is the drift check: both deployments must trust exactly what the cluster publishes.
func gatewayKeysTrusted(o opts, cluster signingKeys) result {
	keys, err := gatewayKeys(cluster)
	if err != nil {
		return fail(err.Error())
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return errLines("could not sign in to OCI:", err)
	}
	stack, err := readTunnelStack(o)
	if err != nil {
		return errLines("could not read the tunnel-token stack:", err)
	}
	var bad, ok []string
	for _, route := range slices.Sorted(maps.Keys(stack.Deployments)) {
		spec, err := getDeploymentSpec(oci, stack.Deployments[route])
		if err != nil {
			return errLines(fmt.Sprintf("could not read the /%s deployment:", route), err)
		}
		same, err := gatewayTrusts(spec, keys, cluster.Issuer)
		switch {
		case err != nil:
			bad = append(bad, "/"+route+": "+err.Error())
		case !same:
			bad = append(bad, "/"+route+" trusts other keys or another issuer than the cluster publishes")
		default:
			ok = append(ok, "/"+route)
		}
	}
	if len(bad) > 0 {
		return fail(append(bad, "OKE rotated its signing key? Run: infra cluster-keys")...)
	}
	return pass(fmt.Sprintf("the gateway deployments %s trust the cluster's %d key(s): %s", strings.Join(ok, " and "), len(keys), strings.Join(cluster.Kids, ", ")))
}
