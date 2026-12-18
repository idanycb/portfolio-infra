package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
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

// tunnelRepo is repo with the tunnel-token stack and fake oci and terraform. state is the fakes' memory.
func tunnelRepo(t *testing.T) (calls, state string) {
	t.Helper()
	calls = repo(t)
	bin := filepath.Dir(calls)
	os.MkdirAll("terraform/stacks/oci/tunnel-token", 0o755)
	os.WriteFile("terraform/stacks/oci/tunnel-token/versions.tf", []byte("terraform {\n  backend \"oci\" {}\n}\n"), 0o644)
	for name, body := range map[string]string{"oci": fakeTunnelOCI, "terraform": fakeTunnelTerraform} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	os.MkdirAll("cloudflare", 0o755)
	os.WriteFile(cloudflareFile, []byte(testConfig), 0o644)
	state = t.TempDir()
	t.Setenv("STATE", state)
	t.Setenv("NOSTACK", "")
	setVar(t, &rotatePoll, time.Millisecond)
	setVar(t, &rotateGrace, 150*time.Millisecond)
	setVar(t, &rotateTimeout, 2*time.Second)
	return calls, state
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

// tunnelAPI fakes the Cloudflare API for cloudflare-token: a tunnel-only token, which cannot read its own policy.
// verify is the status the token reports; tunnelCode is the tunnel list's HTTP status (200 lists the tunnel).
func tunnelAPI(t *testing.T, verify string, tunnelCode int) *fakeCF {
	t.Helper()
	f := newFakeCF(t)
	f.verifyOnly = verify
	f.handle("GET /accounts/"+testAccount+"/cfd_tunnel", func(w http.ResponseWriter, r *http.Request) {
		if tunnelCode != 200 {
			f.fail(w, tunnelCode, 10000, "Authentication error")
			return
		}
		f.reply(w, []json.RawMessage{json.RawMessage(testTunnelJSON)})
	})
	// A tunnel-only token is refused everything else; the fake answers 404 for the unrouted account paths.
	f.handle("GET /zones", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 403, 10000, "Authentication error") })
	return f
}

func TestCloudflareTokenChecksThenStoresTheTokenReadFromStdin(t *testing.T) {
	calls, state := tunnelRepo(t)
	f := tunnelAPI(t, "active", 200)
	giveToken(t, "  cfut_SECRETVALUE\n")
	var err error
	out := captureStderr(t, func() { err = cloudflareToken(opts{cloud: "oci", yes: true}) })
	if err != nil {
		t.Fatal(err)
	}
	// The same token verifies, finds the tunnel and is stored. It is never asked to read its own policy.
	acct := "/accounts/" + testAccount
	seen := strings.Split(f.callList(), "\n")
	if len(seen) != 5 || seen[0] != "GET "+acct+"/tokens/verify" || !strings.HasPrefix(seen[1], "GET "+acct+"/cfd_tunnel?") ||
		!strings.HasPrefix(seen[2], "GET "+acct+"/tokens?") || !strings.HasPrefix(seen[3], "GET /zones?") || !strings.Contains(seen[3], "account.id="+testAccount) ||
		!strings.HasPrefix(seen[4], "GET "+acct+"/workers/scripts?") || len(f.auths) != 1 || !f.auths["Bearer cfut_SECRETVALUE"] {
		t.Errorf("calls:\n%s\nauths %v", strings.Join(seen, "\n"), f.auths)
	}
	secretID, content := put(t, state, "1")
	var got apiTokenSecret
	if err := json.Unmarshal([]byte(content), &got); err != nil || got != (apiTokenSecret{AccountID: testAccount, TunnelID: "tun-1", APIToken: "cfut_SECRETVALUE"}) || secretID != apiSecretID {
		t.Errorf("secret %s = %q (%v)", secretID, content, err)
	}
	log := readFile(t, calls)
	if strings.Contains(log, "cfut_SECRETVALUE") || !strings.Contains(log, "--from-json file:///dev/stdin") {
		t.Errorf("the token reached a command line:\n%s", log)
	}
	if strings.Contains(out, "cfut_SECRETVALUE") || !strings.Contains(out, "Delete it in the dashboard") ||
		!strings.Contains(out, "Client IP Address Filtering") || !strings.Contains(out, "this laptop") {
		t.Errorf("output:\n%s", out)
	}
}

func TestCloudflareTokenRejectsABadTokenBeforeWriting(t *testing.T) {
	for name, tc := range map[string]struct {
		input, verify string
		code          int
		want          string
	}{
		"empty":      {"  \n", "active", 200, "no token"},
		"not active": {"cfut_SECRETVALUE", "expired", 200, "not active"},
		"tunnel 403": {"cfut_SECRETVALUE", "active", 403, "Cloudflare Tunnel Read"},
	} {
		t.Run(name, func(t *testing.T) {
			_, state := tunnelRepo(t)
			tunnelAPI(t, tc.verify, tc.code)
			giveToken(t, tc.input)
			var err error
			out := captureStderr(t, func() { err = cloudflareToken(opts{cloud: "oci", yes: true}) })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "cfut_SECRETVALUE") || strings.Contains(out, "cfut_SECRETVALUE") {
				t.Errorf("the token leaked: %v\n%s", err, out)
			}
			if _, statErr := os.Stat(filepath.Join(state, "put-1")); statErr == nil {
				t.Error("wrote to Vault")
			}
		})
	}
}

func TestCloudflareTokenRefusesATokenWithMoreThanTunnelPermissions(t *testing.T) {
	acct := "/accounts/" + testAccount
	ok := func(f *fakeCF, result any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			f.replyInfo(w, result, resultInfo{Page: 1, TotalPages: 1})
		}
	}
	for name, tc := range map[string]struct {
		route  string
		result any
		want   string
	}{
		"lists API tokens": {"GET " + acct + "/tokens", []map[string]string{{"id": "tok1"}}, "list the account's API tokens"},
		"lists zones":      {"GET /zones", []cfZone{{ID: "zone1", Name: "example.com"}}, "list the account's zones"},
		"lists Workers":    {"GET " + acct + "/workers/scripts", []map[string]string{{"id": "site"}}, "list the account's Workers scripts"},
	} {
		t.Run(name, func(t *testing.T) {
			_, state := tunnelRepo(t)
			f := tunnelAPI(t, "active", 200)
			f.handle(tc.route, ok(f, tc.result))
			giveToken(t, "cfut_SECRETVALUE")
			var err error
			out := captureStderr(t, func() { err = cloudflareToken(opts{cloud: "oci", yes: true}) })
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "Cloudflare Tunnel Read and Cloudflare Tunnel Write") {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "cfut_SECRETVALUE") || strings.Contains(out, "cfut_SECRETVALUE") {
				t.Errorf("the token leaked: %v\n%s", err, out)
			}
			if _, statErr := os.Stat(filepath.Join(state, "put-1")); statErr == nil {
				t.Error("wrote to Vault")
			}
		})
	}
}

func TestCloudflareTokenAcceptsAnEmptyZoneListButNotAnInconclusiveProbe(t *testing.T) {
	_, state := tunnelRepo(t)
	f := tunnelAPI(t, "active", 200)
	f.handle("GET /zones", func(w http.ResponseWriter, r *http.Request) { f.reply(w, []cfZone{}) })
	giveToken(t, "cfut_SECRETVALUE")
	if err := cloudflareToken(opts{cloud: "oci", yes: true}); err != nil {
		t.Fatalf("an empty zone list: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "put-1")); err != nil {
		t.Error("did not write to Vault")
	}

	// A server error says nothing about the token's permissions, so the token is not stored.
	_, state = tunnelRepo(t)
	f = tunnelAPI(t, "active", 200)
	f.handle("GET "+"/accounts/"+testAccount+"/workers/scripts", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 500, 10000, "try again") })
	giveToken(t, "cfut_SECRETVALUE")
	var err error
	captureStderr(t, func() { err = cloudflareToken(opts{cloud: "oci", yes: true}) })
	if err == nil || !strings.Contains(err.Error(), "could not check") {
		t.Errorf("err = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(state, "put-1")); statErr == nil {
		t.Error("wrote to Vault")
	}
}

func TestCloudflareTokenNeedsTheStackFirstAndAsksBeforeWriting(t *testing.T) {
	calls, state := tunnelRepo(t)
	tunnelAPI(t, "active", 200)
	t.Setenv("NOSTACK", "1")
	giveToken(t, "cfut_SECRETVALUE")
	if err := cloudflareToken(opts{cloud: "oci", yes: true}); err == nil || !strings.Contains(err.Error(), "tunnel-token") {
		t.Errorf("no stack: %v", err)
	}
	t.Setenv("NOSTACK", "")
	giveToken(t, "cfut_SECRETVALUE")
	if err := cloudflareToken(opts{cloud: "oci"}); err == nil {
		t.Fatal("want a refusal without -y or a terminal")
	}
	if _, err := os.Stat(filepath.Join(state, "put-1")); err == nil {
		t.Errorf("wrote without approval:\n%s", readFile(t, calls))
	}
}

func TestCloudflareTokenRefusesInCI(t *testing.T) {
	calls, _ := tunnelRepo(t)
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
