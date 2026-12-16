package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	apiSecretID    = "ocid1.vaultsecret.api"
	tunnelSecretID = "ocid1.vaultsecret.tun"
)

// A stateful fake of the oci calls the tunnel token commands make. $STATE holds what it remembers:
// the secret's version and rotation script, the repositories, and each gateway deployment's specification.
const fakeTunnelOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
args="$*"
dep= secret=
while [ $# -gt 0 ]; do
  case "$1" in --deployment-id) dep=$2 ;; --secret-id) secret=$2 ;; esac
  shift
done
case "$args" in
  *"session validate"*) ;;
  *"os ns get"*) echo ns1 ;;
  *"iam compartment list"*)
    echo '{"data":[{"id":"ocid1.compartment.portfolio","name":"portfolio","compartment-id":"ocid1.tenancy.x"},{"id":"ocid1.compartment.tunnel","name":"tunnel","compartment-id":"ocid1.compartment.portfolio"},{"id":"ocid1.compartment.delivery","name":"tunnel-delivery","compartment-id":"ocid1.compartment.portfolio"},{"id":"ocid1.compartment.other","name":"tunnel","compartment-id":"ocid1.compartment.elsewhere"}]}' ;;
  *"vault secret update-base64"*)
    if [ -f "$STATE/vault-fail" ]; then echo "ServiceError: NotAuthorizedOrNotFound" >&2; exit 1; fi
    n=$(( $(cat "$STATE/puts" 2>/dev/null || echo 0) + 1 )); echo $n > "$STATE/puts"
    cat > "$STATE/put-$n" ;;
  *"vault secret get"*)
    # $STATE/script lists one "STATUS VERSION" line per get after a rotation started; the last line repeats.
    if [ -f "$STATE/rotating" ] && [ -f "$STATE/script" ]; then
      i=$(( $(cat "$STATE/gets" 2>/dev/null || echo 0) + 1 )); echo $i > "$STATE/gets"
      line=$(sed -n "${i}p" "$STATE/script"); [ -n "$line" ] || line=$(tail -n 1 "$STATE/script")
      set -- $line; status=$1; ver=$2
    else
      status=SCHEDULED ver=$(cat "$STATE/version" 2>/dev/null || echo 1)
    fi
    echo "{\"data\":{\"lifecycle-state\":\"ACTIVE\",\"rotation-status\":\"$status\",\"current-version-number\":$ver,\"last-rotation-time\":\"2026-12-16T00:00:00Z\",\"lifecycle-details\":\"$(cat "$STATE/details" 2>/dev/null)\"}}" ;;
  *"vault secret rotate"*)
    touch "$STATE/rotating" ;;
  *"artifacts container repository list"*)
    name=
    for a in $args; do [ "$prev" = --display-name ] && name=$a; prev=$a; done
    if [ -f "$STATE/repo-$name" ]; then echo "{\"data\":{\"items\":[{\"display-name\":\"$name\"}]}}"; else echo '{"data":{"items":[]}}'; fi ;;
  *"artifacts container repository create"*)
    name=
    for a in $args; do [ "$prev" = --display-name ] && name=$a; prev=$a; done
    touch "$STATE/repo-$name"; echo '{"data":{}}' ;;
  *"raw-request"*"/20180419/docker/token"*)
    if [ -f "$STATE/ocir-denied" ]; then echo '{"data":{"code":"unauthorized"},"status":"401 Unauthorized"}'; else echo '{"data":{"token":"REGTOKEN"},"status":"200 OK"}'; fi ;;
  *"raw-request"*"/deployments/"*)
    id=${args##*/deployments/}; id=${id%% *}
    cat "$STATE/dep-$id.json" ;;
  *"api-gateway deployment update"*)
    cat > "$STATE/spec-in-$dep"
    printf '{"data":{"specification":%s},"status":"200 OK"}' "$(cat "$STATE/spec-in-$dep")" > "$STATE/dep-$dep.json"
    n=$(( $(cat "$STATE/updates" 2>/dev/null || echo 0) + 1 )); echo $n > "$STATE/updates" ;;
  *) echo "unexpected: $args" >&2; exit 1 ;;
esac
`

const fakeTunnelTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
if [ "$2" = output ] && [ -z "$NOSTACK" ]; then
  echo '{"vault_id":{"value":"ocid1.vault.v","sensitive":false},"secret_ids":{"value":{"api_token":"ocid1.vaultsecret.api","tunnel_token":"ocid1.vaultsecret.tun"},"sensitive":false},"deployment_ids":{"value":{"token":"ocid1.apideployment.tok","version":"ocid1.apideployment.ver"},"sensitive":false}}'
elif [ "$2" = output ]; then
  echo '{}'
fi
`

const fakeTunnelCF = `#!/bin/sh
echo "cf $*" >> "$CALLS"
case "$*" in
  "accounts tokens permission-groups list") echo '[{"id":"g1","name":"Cloudflare Tunnel Read"},{"id":"g2","name":"Cloudflare Tunnel Write"},{"id":"g3","name":"Zone Read"}]' ;;
  "accounts tokens list --per-page 50") echo '[{"id":"old1","name":"vault-tunnel-rotate-20260101T000000Z"},{"id":"other","name":"unrelated-token"}]' ;;
  "accounts tokens create --name "*) printf '%s' "$7" > "$STATE/policies"; echo "{\"id\":\"new1\",\"name\":\"$5\",\"value\":\"cfut_SECRETVALUE\"}" ;;
  "accounts tokens delete "*" --force") ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

// tunnelRepo is repo with the tunnel-token stack and fake oci, terraform and cf. state is the fakes' memory.
func tunnelRepo(t *testing.T) (calls, state string) {
	t.Helper()
	calls = repo(t)
	bin := filepath.Dir(calls)
	os.MkdirAll("terraform/stacks/oci/tunnel-token", 0o755)
	os.WriteFile("terraform/stacks/oci/tunnel-token/versions.tf", []byte("terraform {\n  backend \"oci\" {}\n}\n"), 0o644)
	for name, body := range map[string]string{"oci": fakeTunnelOCI, "terraform": fakeTunnelTerraform, "cf": fakeTunnelCF} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	state = t.TempDir()
	t.Setenv("STATE", state)
	t.Setenv("NOSTACK", "")
	setVar(t, &rotatePoll, time.Millisecond)
	setVar(t, &rotateGrace, 150*time.Millisecond)
	setVar(t, &rotateTimeout, 2*time.Second)
	return calls, state
}

func stubFoundation() (foundation, error) {
	return foundation{AccountID: "acct", ZoneID: "zone1", ZoneName: "example.com", TunnelID: "tun-1"}, nil
}

// puts returns what the fake oci received on stdin for the n-th secret write.
func put(t *testing.T, state string, n string) (secretID string, content string) {
	t.Helper()
	var body struct {
		SecretID string `json:"secretId"`
		Content  string `json:"secretContentContent"`
		Stage    string `json:"secretContentStage"`
	}
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(state, "put-"+n))), &body); err != nil {
		t.Fatalf("put-%s: %v", n, err)
	}
	if body.Stage != "CURRENT" {
		t.Errorf("stage = %q, want CURRENT", body.Stage)
	}
	raw, err := base64.StdEncoding.DecodeString(body.Content)
	if err != nil {
		t.Fatal(err)
	}
	return body.SecretID, string(raw)
}

func TestCloudflareTokenStoresATunnelOnlyTokenInVaultAndDeletesTheOlderOnes(t *testing.T) {
	calls, state := tunnelRepo(t)
	if err := cloudflareToken(opts{cloud: "oci", yes: true}, stubFoundation); err != nil {
		t.Fatal(err)
	}
	var policies []tokenPolicy
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(state, "policies"))), &policies); err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || len(policies[0].PermissionGroups) != 2 || policies[0].PermissionGroups[0]["id"] != "g1" || policies[0].PermissionGroups[1]["id"] != "g2" ||
		len(policies[0].Resources) != 1 || policies[0].Resources["com.cloudflare.api.account.acct"] != "*" {
		t.Errorf("policies = %+v, want the two tunnel groups on the account only", policies)
	}
	secretID, content := put(t, state, "1")
	var got apiTokenSecret
	if err := json.Unmarshal([]byte(content), &got); err != nil || got != (apiTokenSecret{AccountID: "acct", TunnelID: "tun-1", APIToken: "cfut_SECRETVALUE"}) || secretID != apiSecretID {
		t.Errorf("secret %s = %q (%v)", secretID, content, err)
	}
	log := readFile(t, calls)
	if !strings.Contains(log, "cf accounts tokens delete old1 --force") {
		t.Errorf("the older token was not deleted:\n%s", log)
	}
	if strings.Contains(log, "delete new1") || strings.Contains(log, "delete other") {
		t.Errorf("deleted a token it must keep:\n%s", log)
	}
	if strings.Contains(log, "cfut_SECRETVALUE") || !strings.Contains(log, "--from-json file:///dev/stdin") {
		t.Errorf("the token reached a command line:\n%s", log)
	}
}

func TestCloudflareTokenDeletesTheNewTokenWhenVaultRefusesIt(t *testing.T) {
	calls, state := tunnelRepo(t)
	os.WriteFile(filepath.Join(state, "vault-fail"), nil, 0o644)
	err := cloudflareToken(opts{cloud: "oci", yes: true}, stubFoundation)
	if err == nil || !strings.Contains(err.Error(), "new token deleted") {
		t.Fatalf("err = %v", err)
	}
	log := readFile(t, calls)
	if !strings.Contains(log, "cf accounts tokens delete new1 --force") || strings.Contains(log, "delete old1") {
		t.Errorf("want the new token deleted and the old one kept:\n%s", log)
	}
}

func TestCloudflareTokenNeedsTheStackAndTheTunnelPermissionsBeforeCreatingAnything(t *testing.T) {
	calls, _ := tunnelRepo(t)
	t.Setenv("NOSTACK", "1")
	if err := cloudflareToken(opts{cloud: "oci", yes: true}, stubFoundation); err == nil || !strings.Contains(err.Error(), "tunnel-token") {
		t.Errorf("no stack: %v", err)
	}
	if strings.Contains(readFile(t, calls), "tokens create") {
		t.Errorf("created a token without a place to store it:\n%s", readFile(t, calls))
	}

	t.Setenv("NOSTACK", "")
	groups := &tunnelPermissions
	setVar(t, groups, []string{"Cloudflare Tunnel Read", "No Such Permission"})
	if err := cloudflareToken(opts{cloud: "oci", yes: true}, stubFoundation); err == nil || !strings.Contains(err.Error(), "No Such Permission") {
		t.Errorf("unknown permission: %v", err)
	}
	if strings.Contains(readFile(t, calls), "tokens create") {
		t.Errorf("created a token with a missing permission group:\n%s", readFile(t, calls))
	}
}

func TestCloudflareTokenAsksFirstAndRefusesInCI(t *testing.T) {
	calls, _ := tunnelRepo(t)
	if err := cloudflareToken(opts{cloud: "oci"}, stubFoundation); err == nil {
		t.Fatal("want a refusal without -y or a terminal")
	}
	if strings.Contains(readFile(t, calls), "tokens create") {
		t.Errorf("created a token without approval:\n%s", readFile(t, calls))
	}
	os.Remove(calls)
	t.Setenv("CI", "true")
	if err := dispatch([]string{"cloudflare-token", "-y"}); err == nil || !strings.Contains(err.Error(), "CI") {
		t.Errorf("in CI: %v", err)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("tools ran in CI:\n%s", readFile(t, calls))
	}
}

// rotation scripts: one "STATUS VERSION" line per read of the secret after the rotation started.
func rotationScript(t *testing.T, state string, lines ...string) {
	t.Helper()
	os.WriteFile(filepath.Join(state, "script"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

func TestTunnelRotateWaitsForTheNewVersion(t *testing.T) {
	calls, state := tunnelRepo(t)
	rotationScript(t, state, "IN_PROGRESS 1", "IN_PROGRESS 1", "IN_PROGRESS 1", "SCHEDULED 2")
	var err error
	out := captureStderr(t, func() { err = dispatch([]string{"tunnel-rotate", "-y"}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "now version 2 (was 1)") {
		t.Errorf("outcome not reported:\n%s", out)
	}
	if !strings.Contains(readFile(t, calls), "vault secret rotate --secret-id "+tunnelSecretID) {
		t.Errorf("rotation not started on the tunnel token secret:\n%s", readFile(t, calls))
	}
}

func TestTunnelRotateReportsAFailedRotation(t *testing.T) {
	_, state := tunnelRepo(t)
	rotationScript(t, state, "IN_PROGRESS 1", "SCHEDULED 1")
	os.WriteFile(filepath.Join(state, "details"), []byte("function returned 500"), 0o644)
	err := dispatch([]string{"tunnel-rotate", "-y"})
	if err == nil || !strings.Contains(err.Error(), "without a new version") || !strings.Contains(err.Error(), "function returned 500") {
		t.Errorf("err = %v", err)
	}
}

func TestTunnelRotateGivesUpOnARotationThatNeverStarts(t *testing.T) {
	_, state := tunnelRepo(t)
	rotationScript(t, state, "SCHEDULED 1")
	if err := dispatch([]string{"tunnel-rotate", "-y"}); err == nil || !strings.Contains(err.Error(), "never started") {
		t.Errorf("err = %v", err)
	}
}

func TestTunnelRotateTimesOutOnARotationThatNeverEnds(t *testing.T) {
	_, state := tunnelRepo(t)
	setVar(t, &rotateTimeout, 100*time.Millisecond)
	rotationScript(t, state, "IN_PROGRESS 1")
	if err := dispatch([]string{"tunnel-rotate", "-y"}); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Errorf("err = %v", err)
	}
}

func TestTunnelRotateRefusesWhileOneIsRunningAndAsksFirst(t *testing.T) {
	calls, state := tunnelRepo(t)
	os.WriteFile(filepath.Join(state, "rotating"), nil, 0o644)
	rotationScript(t, state, "IN_PROGRESS 1")
	if err := dispatch([]string{"tunnel-rotate", "-y"}); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Errorf("err = %v", err)
	}
	os.Remove(filepath.Join(state, "rotating"))
	os.Remove(filepath.Join(state, "gets"))
	if err := dispatch([]string{"tunnel-rotate"}); err == nil {
		t.Error("want a refusal without -y or a terminal")
	}
	if strings.Contains(readFile(t, calls), "secret rotate") {
		t.Errorf("rotated without approval:\n%s", readFile(t, calls))
	}
}
