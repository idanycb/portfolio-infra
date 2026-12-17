package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeKeyGH is a gh that records argv in $CALLS and, for a secret, the stdin in $STATE/secret_<owner>_<repo>.
// $FAIL_REPO makes one repo's secret fail with an error that echoes what it was given on stdin.
const fakeKeyGH = `#!/bin/sh
echo "gh $*" >> "$CALLS"
case "$*" in
  "auth status") ;;
  "secret set INFRA_DISPATCH_APP_KEY --repo "*)
    cat > "$STATE/stdin"
    if [ "$5" = "$FAIL_REPO" ]; then echo "HTTP 403 while sending: $(cat "$STATE/stdin")" >&2; exit 1; fi
    mv "$STATE/stdin" "$STATE/secret_$(echo "$5" | tr / _)" ;;
  "variable set INFRA_DISPATCH_APP_ID --repo "*" --body "*)
    echo "$7" > "$STATE/var_$(echo "$5" | tr / _)" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

const twoApps = `name: other
kind: workers-static
repo: owner/Other
worker: other
domains: [other.example.com]
build:
  template: next-static
`

type fakeGitHubApp struct {
	t      *testing.T
	pub    *rsa.PublicKey
	appID  string
	mu     sync.Mutex
	calls  []string
	perms  map[string]string
	repos  []string
	tokens []string // every bearer value seen
	gone   bool     // the installation token was revoked
}

func newFakeGitHubApp(t *testing.T, pub *rsa.PublicKey) *fakeGitHubApp {
	f := &fakeGitHubApp{t: t, pub: pub, appID: "4242",
		perms: map[string]string{"actions": "write", "metadata": "read"},
		repos: []string{"idanycb/portfolio-infra"}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	setVar(t, &githubAPI, srv.URL)
	return f
}

func (f *fakeGitHubApp) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.tokens = append(f.tokens, bearer)
	reply := func(v any) { json.NewEncoder(w).Encode(v) }
	deny := func() { w.WriteHeader(401); reply(map[string]string{"message": "Bad credentials"}) }
	isInstall := bearer == "inst-token"
	if !isInstall && !f.validJWT(bearer) {
		deny()
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /app":
		reply(map[string]any{"id": 4242, "slug": "infra-dispatch", "name": "infra dispatch",
			"owner": map[string]string{"login": "idanycb", "type": "User"}})
	case "GET /repos/idanycb/portfolio-infra/installation":
		reply(map[string]any{"id": 7})
	case "POST /app/installations/7/access_tokens":
		reply(map[string]any{"token": "inst-token", "permissions": f.perms})
	case "GET /installation/repositories":
		if !isInstall {
			deny()
			return
		}
		var repos []map[string]string
		for _, n := range f.repos {
			repos = append(repos, map[string]string{"full_name": n})
		}
		reply(map[string]any{"repositories": repos})
	case "DELETE /installation/token":
		f.gone = isInstall
		w.WriteHeader(204)
	default:
		w.WriteHeader(404)
		reply(map[string]string{"message": "Not Found"})
	}
}

// validJWT checks the RS256 signature against the key the test generated, the issuer, and the lifetime GitHub allows.
func (f *fakeGitHubApp) validJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss      string `json:"iss"`
		Iat, Exp int64
	}
	json.Unmarshal(raw, &c)
	now := time.Now().Unix()
	return c.Iss == f.appID && c.Iat <= now && c.Exp > now && c.Exp-c.Iat <= 600
}

func (f *fakeGitHubApp) sawCall(want string) bool {
	for _, c := range f.calls {
		if c == want {
			return true
		}
	}
	return false
}

type keyEnv struct {
	dir, state, keyFile, pem string
	api                      *fakeGitHubApp
}

func newKeyEnv(t *testing.T, files map[string]string) *keyEnv {
	t.Helper()
	appFiles(t, files)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := &keyEnv{state: t.TempDir(), api: newFakeGitHubApp(t, &k.PublicKey)}
	e.pem = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	e.keyFile = filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(e.keyFile, []byte(e.pem), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeKeyGH), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STATE", e.state)
	t.Setenv("CALLS", filepath.Join(e.state, "calls"))
	t.Setenv("FAIL_REPO", "")
	return e
}

func (e *keyEnv) run(t *testing.T, appID string) (stdout, stderr string, err error) {
	t.Helper()
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = cmdGitHubAppRotate(opts{key: e.keyFile, appID: appID}) })
	})
	return
}

func (e *keyEnv) ghCalls() string {
	b, _ := os.ReadFile(filepath.Join(e.state, "calls"))
	return string(b)
}

func (e *keyEnv) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.state, name))
	return string(b)
}

// noPEM fails when any text carries the key, whole or in part.
func (e *keyEnv) noPEM(t *testing.T, where string, texts ...string) {
	t.Helper()
	body := strings.Split(strings.TrimSpace(e.pem), "\n")[1]
	for _, s := range texts {
		if strings.Contains(s, body) || strings.Contains(s, "PRIVATE KEY") {
			t.Errorf("the key leaked into %s:\n%s", where, s)
		}
	}
}

func TestRotateProvesTheKeyThenSetsEveryCatalogRepo(t *testing.T) {
	e := newKeyEnv(t, map[string]string{"site.yaml": testApp, "other.yaml": twoApps})
	for run := 1; run <= 2; run++ { // a rerun converges on the same state
		stdout, stderr, err := e.run(t, "4242")
		if err != nil {
			t.Fatalf("run %d: %v\n%s", run, err, stderr)
		}
		for _, repo := range []string{"owner_Site", "owner_Other"} {
			if got := e.read("secret_" + repo); got != e.pem {
				t.Errorf("run %d: %s secret differs from the key file", run, repo)
			}
			if got := strings.TrimSpace(e.read("var_" + repo)); got != "4242" {
				t.Errorf("run %d: %s variable = %q", run, repo, got)
			}
		}
		if !strings.Contains(stdout, "owner/Site, owner/Other") && !strings.Contains(stdout, "owner/Other, owner/Site") {
			t.Errorf("stdout does not list the updated repos:\n%s", stdout)
		}
		if !strings.Contains(stdout, "https://github.com/settings/apps/infra-dispatch") || !strings.Contains(stdout, "Delete the old key") {
			t.Errorf("no reminder to delete the old key:\n%s", stdout)
		}
		e.noPEM(t, "stdout or stderr", stdout, stderr)
		e.noPEM(t, "gh argv", e.ghCalls())
	}
	for _, c := range []string{"GET /app", "GET /repos/idanycb/portfolio-infra/installation", "POST /app/installations/7/access_tokens", "DELETE /installation/token"} {
		if !e.api.sawCall(c) {
			t.Errorf("the key was not proven: %s never called (%v)", c, e.api.calls)
		}
	}
	if !e.api.gone {
		t.Error("the installation token was left alive")
	}
	if !strings.Contains(e.ghCalls(), "secret set INFRA_DISPATCH_APP_KEY --repo owner/Site\n") {
		t.Errorf("the secret was not set with its value on stdin:\n%s", e.ghCalls())
	}
}

func TestRotateAcceptsAPKCS8Key(t *testing.T) {
	e := newKeyEnv(t, map[string]string{"site.yaml": testApp})
	k, _ := parseAppKey([]byte(e.pem))
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	e.pem = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	os.WriteFile(e.keyFile, []byte(e.pem), 0o600)
	if _, stderr, err := e.run(t, "4242"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
}

func TestRotateStopsBeforeTouchingAnyRepo(t *testing.T) {
	cases := map[string]struct {
		appID string
		setup func(e *keyEnv)
		want  string
	}{
		"wrong app id": {"999", func(e *keyEnv) {}, "does not accept"},
		"key of another app": {"4242", func(e *keyEnv) {
			other, _ := rsa.GenerateKey(rand.Reader, 2048)
			e.api.pub = &other.PublicKey
		}, "does not accept"},
		"extra permission": {"4242", func(e *keyEnv) { e.api.perms["contents"] = "write" }, "permission contents: write"},
		"no actions write": {"4242", func(e *keyEnv) { e.api.perms = map[string]string{"metadata": "read"} }, "lacks Actions: write"},
		"too many repos": {"4242", func(e *keyEnv) {
			e.api.repos = []string{"idanycb/portfolio-infra", "idanycb/Portfolio"}
		}, "only on idanycb/portfolio-infra"},
		"not installed":       {"4242", func(e *keyEnv) { e.api.repos = nil }, "only on idanycb/portfolio-infra"},
		"app id not a number": {"abc", func(e *keyEnv) {}, "numeric"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newKeyEnv(t, map[string]string{"site.yaml": testApp})
			c.setup(e)
			stdout, stderr, err := e.run(t, c.appID)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if strings.Contains(e.ghCalls(), "secret set") || strings.Contains(e.ghCalls(), "variable set") {
				t.Errorf("a repo was touched:\n%s", e.ghCalls())
			}
			e.noPEM(t, "output", stdout, stderr, err.Error())
		})
	}
}

func TestRotateRejectsAFileThatIsNotAnRSAKey(t *testing.T) {
	e := newKeyEnv(t, map[string]string{"site.yaml": testApp})
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, content := range map[string]string{
		"ec key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"garbage": "not a pem file with sk_live_123",
		"empty":   "",
	} {
		os.WriteFile(e.keyFile, []byte(content), 0o600)
		_, stderr, err := e.run(t, "4242")
		if err == nil || !(strings.Contains(err.Error(), "not a PEM") || strings.Contains(err.Error(), "not an RSA")) {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && strings.Contains(err.Error()+stderr, "sk_live_123") {
			t.Errorf("%s: the file's content was quoted", name)
		}
	}
	if len(e.api.calls) != 0 {
		t.Errorf("GitHub was called for an unusable key: %v", e.api.calls)
	}
}

func TestRotateReportsARepoItCouldNotUpdateWithoutQuotingTheKey(t *testing.T) {
	e := newKeyEnv(t, map[string]string{"site.yaml": testApp, "other.yaml": twoApps})
	t.Setenv("FAIL_REPO", "owner/Site")
	stdout, stderr, err := e.run(t, "4242")
	if err == nil || !strings.Contains(err.Error(), "owner/Site") || strings.Contains(err.Error(), "owner/Other") {
		t.Fatalf("err = %v", err)
	}
	if e.read("secret_owner_Other") != e.pem {
		t.Error("the repo that worked was not updated")
	}
	e.noPEM(t, "output", stdout, stderr, err.Error())
	if strings.Contains(stdout, "settings/apps") {
		t.Error("told the operator to delete the old key although a repo still uses it")
	}
}

func TestRotateRefusesInCI(t *testing.T) {
	e := newKeyEnv(t, map[string]string{"site.yaml": testApp})
	t.Setenv("CI", "true")
	if _, _, err := e.run(t, "4242"); err == nil || !strings.Contains(err.Error(), "CI") {
		t.Errorf("err = %v", err)
	}
	if len(e.api.calls) != 0 || e.ghCalls() != "" {
		t.Error("CI run called out")
	}
}

func TestParseOptsTakesTheRotateFlags(t *testing.T) {
	o, err := parseOpts("github-app-rotate", []string{"--key", "/tmp/k.pem", "--app-id", "7"})
	if err != nil || o.key != "/tmp/k.pem" || o.appID != "7" {
		t.Errorf("opts = %+v, err = %v", o, err)
	}
}
