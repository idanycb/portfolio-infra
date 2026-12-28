package main

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	acct         = "/accounts/" + testAccount
	redirectPath = "/zones/zone1/rulesets/phases/http_request_dynamic_redirect/entrypoint"
)

// fakeAppGH is a gh that keeps the deploy environment as files in $STATE and records its argv,
// but never its stdin, in $CALLS. A secret's stdin lands in $STATE/secret.
const fakeAppGH = `#!/bin/sh
echo "gh $*" >> "$CALLS"
case "$*" in
  "auth status") ;;
  "api repos/idanycb/portfolio-infra/environments/deploy-site")
    if [ -e "$STATE/env" ]; then echo '{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}'
    else echo "gh: Not Found (HTTP 404)" >&2; exit 1; fi ;;
  "api --method PUT repos/idanycb/portfolio-infra/environments/deploy-site --silent --input -")
    cat > "$STATE/envbody"; touch "$STATE/env" ;;
  "api --paginate --slurp repos/idanycb/portfolio-infra/environments/deploy-site/deployment-branch-policies?per_page=100")
    if [ -e "$STATE/branch" ]; then echo '[{"total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}]'
    else echo '[{"total_count":0,"branch_policies":[]}]'; fi ;;
  "api --method POST repos/idanycb/portfolio-infra/environments/deploy-site/deployment-branch-policies --silent --input -")
    cat > "$STATE/branch" ;;
  "variable set CLOUDFLARE_ACCOUNT_ID --repo idanycb/portfolio-infra --env deploy-site --body "*)
    for last in "$@"; do :; done; echo "$last" > "$STATE/var" ;;
  "secret set CLOUDFLARE_API_TOKEN --repo idanycb/portfolio-infra --env deploy-site")
    [ -z "$FAIL_SECRET" ] || { cat > /dev/null; echo "HTTP 500" >&2; exit 1; }
    cat > "$STATE/secret" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

type fakeTok struct {
	name, value, tagKey string
	revoked             bool
}

// fakeAccount is the Cloudflare account app-add works on, with the state a real one keeps.
type fakeAccount struct {
	t  *testing.T
	f  *fakeCF
	gh string // $STATE of the fake gh

	scripts    map[string]string // name -> tag
	uploads    int
	uploadBody string
	uploadMeta string
	uploadType string
	domains    []workerDomain
	records    []liveRecord
	rules      []map[string]any // the redirect ruleset; nil means none exists yet
	rulePuts   []string
	tokens     []*fakeTok
	tunnels    []cfTunnel
	secrets    map[string]string
	tempGone   bool
	grantsNone bool // minted tokens grant nothing, like a name-keyed one
	attached   int  // PUTs to workers/domains
	recPosts   int
}

const siteApp = `name: site
kind: workers-static
repo: owner/Site
worker: site
domains: [example.com]
redirects:
  - from: www.example.com
    to: example.com
build:
  template: next-static
`

func newAppEnv(t *testing.T) *fakeAccount {
	t.Helper()
	appFiles(t, map[string]string{"site.yaml": siteApp})
	f := newFakeCF(t)
	a := &fakeAccount{t: t, f: f, scripts: map[string]string{}, secrets: map[string]string{}}
	cat, _ := loadCatalog("example.com")
	f.grant(appAddNeeds(cat["site"]))
	setVar(t, &now, func() time.Time { return time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC) })
	setVar(t, &deployTokenSettle, time.Duration(0))

	bin := t.TempDir()
	a.gh = t.TempDir()
	os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeAppGH), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STATE", a.gh)
	t.Setenv("CALLS", filepath.Join(a.gh, "calls"))
	t.Setenv("FAIL_SECRET", "")

	a.routes()
	return a
}

func (a *fakeAccount) routes() {
	f := a.f
	f.handle("GET "+acct+"/workers/scripts", func(w http.ResponseWriter, r *http.Request) {
		var items []scriptItem
		for n, tag := range a.scripts {
			items = append(items, scriptItem{n, tag})
		}
		f.reply(w, items)
	})
	f.handle("PUT "+acct+"/workers/scripts/site", func(w http.ResponseWriter, r *http.Request) {
		if _, exists := a.scripts["site"]; exists {
			a.t.Error("the Worker's code was uploaded over an existing Worker")
		}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			a.t.Fatal(err)
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			b, _ := io.ReadAll(p)
			switch p.FormName() {
			case "metadata":
				a.uploadMeta = string(b)
			case "index.js":
				a.uploadBody, a.uploadType = string(b), p.Header.Get("Content-Type")
			}
		}
		a.uploads++
		a.scripts["site"] = "tag-site"
		f.reply(w, map[string]string{"id": "site", "tag": "tag-site"})
	})
	f.handle("GET "+acct+"/workers/scripts/site/settings", func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		for _, tk := range a.tokens {
			if tk.value == bearer && !tk.revoked && !a.grantsNone && tk.tagKey == workersEditorKeyPrefix+"tag-site" {
				f.reply(w, map[string]any{})
				return
			}
		}
		f.fail(w, 403, 10000, "Authentication error")
	})
	f.handle("GET "+acct+"/workers/scripts/site/secrets", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.scripts["site"]; !ok {
			f.fail(w, 404, 10007, "workers.api.error.script_not_found")
			return
		}
		items := []map[string]string{}
		for k := range a.secrets {
			items = append(items, map[string]string{"name": k, "type": "secret_text"})
		}
		f.reply(w, items)
	})
	f.handle("PUT "+acct+"/workers/scripts/site/secrets", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		json.NewDecoder(r.Body).Decode(&b)
		if b["type"] != "secret_text" {
			a.t.Errorf("secret body = %v", b)
		}
		a.secrets[b["name"]] = b["text"]
		w.WriteHeader(201)
		f.reply(w, map[string]string{"name": b["name"], "type": "secret_text"})
	})
	f.handle("GET "+acct+"/workers/domains", func(w http.ResponseWriter, r *http.Request) { f.reply(w, a.domains) })
	f.handle("PUT "+acct+"/workers/domains", func(w http.ResponseWriter, r *http.Request) {
		var d workerDomain
		json.NewDecoder(r.Body).Decode(&d)
		if d.ZoneID != "zone1" || d.Environment != "production" || d.Service != "site" {
			a.t.Errorf("domain body = %+v", d)
		}
		a.attached++
		d.ID = fmt.Sprintf("dom%d", a.attached)
		a.domains = append(a.domains, d)
		f.reply(w, d)
	})
	f.handle("GET /zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var out []liveRecord
		for _, rec := range a.records {
			if strings.EqualFold(rec.Name, r.URL.Query().Get("name")) {
				out = append(out, rec)
			}
		}
		f.reply(w, out)
	})
	f.handle("POST /zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		redirected := b["type"] == "AAAA" && b["content"] == "100::" && b["comment"] == "redirect, managed by infra app-add"
		api := b["type"] == "CNAME" && b["content"] == "tun-1.cfargotunnel.com" && b["comment"] == "API behind the tunnel, managed by infra app-add"
		if b["proxied"] != true || !redirected && !api {
			a.t.Errorf("record body = %v", b)
		}
		a.recPosts++
		a.records = append(a.records, liveRecord{fmt.Sprintf("rec%d", a.recPosts), dnsRecord{b["type"].(string), b["name"].(string), b["content"].(string), true}})
		f.reply(w, b)
	})
	f.handle("GET "+acct+"/cfd_tunnel", func(w http.ResponseWriter, r *http.Request) { f.reply(w, a.tunnels) })
	f.handle("GET "+redirectPath, func(w http.ResponseWriter, r *http.Request) {
		if a.rules == nil {
			f.fail(w, 404, 10003, "could not find entrypoint ruleset")
			return
		}
		f.reply(w, map[string]any{"id": "rs1", "rules": a.rules})
	})
	f.handle("PUT "+redirectPath, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b struct {
			Rules []map[string]any `json:"rules"`
		}
		json.Unmarshal(raw, &b)
		a.rulePuts = append(a.rulePuts, string(raw))
		a.rules = b.Rules
		f.reply(w, map[string]any{"id": "rs1", "rules": a.rules})
	})
	f.handle("POST "+acct+"/tokens", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Name     string `json:"name"`
			Policies []struct {
				Effect string              `json:"effect"`
				Groups []map[string]string `json:"permission_groups"`
				Res    map[string]any      `json:"resources"`
			} `json:"policies"`
			ExpiresOn string `json:"expires_on"`
		}
		json.NewDecoder(r.Body).Decode(&b)
		if b.ExpiresOn != "" || len(b.Policies) != 1 || b.Policies[0].Groups[0]["id"] != permIndividualWorkers.id {
			a.t.Errorf("token body = %+v", b)
		}
		tk := &fakeTok{name: b.Name, value: fmt.Sprintf("cfut_MINTED_%d", len(a.tokens)+1)}
		if inner, ok := b.Policies[0].Res["com.cloudflare.api.account."+testAccount].(map[string]any); ok {
			for k := range inner {
				tk.tagKey = k
			}
		}
		a.tokens = append(a.tokens, tk)
		f.reply(w, map[string]any{"id": fmt.Sprintf("minted%d", len(a.tokens)), "name": tk.name, "value": tk.value})
	})
	f.handle("GET "+acct+"/tokens", func(w http.ResponseWriter, r *http.Request) {
		items := []cfToken{{"tok1", "temporary"}, {"other", "deploy:site-two:2026-01-01"}}
		for i, tk := range a.tokens {
			if !tk.revoked {
				items = append(items, cfToken{fmt.Sprintf("minted%d", i+1), tk.name})
			}
		}
		f.reply(w, items)
	})
	f.fallback = func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		if r.Method == "DELETE" && strings.HasPrefix(path, acct+"/tokens/") {
			id := strings.TrimPrefix(path, acct+"/tokens/")
			if id == "tok1" {
				a.tempGone = true
			}
			for i, tk := range a.tokens {
				if id == fmt.Sprintf("minted%d", i+1) {
					tk.revoked = true
				}
			}
			f.reply(w, map[string]string{"id": id})
			return
		}
		if r.Method == "DELETE" && strings.HasPrefix(path, acct+"/workers/scripts/site/secrets/") {
			delete(a.secrets, strings.TrimPrefix(path, acct+"/workers/scripts/site/secrets/"))
			f.reply(w, nil)
			return
		}
		f.fail(w, 404, 7003, "no route "+r.Method+" "+path)
	}
}

// answers scripts the secrets prompt: each call returns the next answer, then end of input.
func answers(t *testing.T, in ...string) *[]string {
	t.Helper()
	var asked []string
	setVar(t, &promptLine, func(prompt string, hidden bool) (string, error) {
		asked = append(asked, prompt)
		if len(in) == 0 {
			return "", io.EOF
		}
		next := in[0]
		in = in[1:]
		return next, nil
	})
	return &asked
}

// run is one app-add: the token on stdin, then the output and the error.
func (a *fakeAccount) run(args ...string) (stdout, stderr string, err error) {
	a.t.Helper()
	giveToken(a.t, testToken+"\n")
	a.tempGone = false
	stdout = captureStdout(a.t, func() {
		stderr = captureStderr(a.t, func() { err = cmdAppAdd(opts{args: args}) })
	})
	return
}

func (a *fakeAccount) ghCalls() string {
	b, _ := os.ReadFile(filepath.Join(a.gh, "calls"))
	return string(b)
}

func (a *fakeAccount) live() (names []string) {
	for _, tk := range a.tokens {
		if !tk.revoked {
			names = append(names, tk.name)
		}
	}
	return
}

func noMinted(t *testing.T, a *fakeAccount, outputs ...string) {
	t.Helper()
	noToken(t, outputs...)
	for _, tk := range a.tokens {
		for _, o := range append(outputs, a.ghCalls()) {
			if strings.Contains(o, tk.value) {
				t.Errorf("the minted token %s leaked into:\n%s", tk.value, o)
			}
		}
	}
}

func TestAppAddConvergesOnAnEmptyAccount(t *testing.T) {
	a := newAppEnv(t)
	answers(t, "API_KEY", "s3cr3t-value", "bad name", "DB_URL", "postgres://x", "")
	stdout, stderr, err := a.run("site")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}

	// The Worker is a placeholder, created once.
	if a.uploads != 1 || a.uploadType != "application/javascript+module" || !strings.Contains(a.uploadBody, "503") ||
		!strings.Contains(a.uploadMeta, `"main_module":"index.js"`) || !strings.Contains(a.uploadMeta, "compatibility_date") {
		t.Errorf("upload: %d, %q, %q, %q", a.uploads, a.uploadType, a.uploadBody, a.uploadMeta)
	}
	if len(a.domains) != 1 || a.domains[0].Hostname != "example.com" {
		t.Errorf("domains = %+v", a.domains)
	}
	if len(a.records) != 1 || a.records[0].Name != "www.example.com" {
		t.Errorf("records = %+v", a.records)
	}
	if len(a.rules) != 1 {
		t.Fatalf("rules = %v", a.rules)
	}
	rule := a.rules[0]
	params, _ := json.Marshal(rule["action_parameters"])
	if rule["ref"] != "infra-redirect-site-www.example.com" || rule["action"] != "redirect" || rule["expression"] != `(http.host eq "www.example.com")` ||
		!strings.Contains(string(params), `"status_code":301`) || !strings.Contains(string(params), `concat(\"https://example.com\", http.request.uri.path)`) ||
		!strings.Contains(string(params), `"preserve_query_string":true`) {
		t.Errorf("rule = %v", rule)
	}

	// One deploy token, keyed by the tag, stored without its value in argv.
	if got := a.live(); len(got) != 1 || got[0] != "deploy:site:2026-12-16" {
		t.Errorf("live tokens = %v", got)
	}
	secret, _ := os.ReadFile(filepath.Join(a.gh, "secret"))
	if string(secret) != a.tokens[0].value {
		t.Errorf("stored secret = %q, want the minted token", secret)
	}
	if v, _ := os.ReadFile(filepath.Join(a.gh, "var")); strings.TrimSpace(string(v)) != testAccount {
		t.Errorf("CLOUDFLARE_ACCOUNT_ID = %q", v)
	}
	if body, _ := os.ReadFile(filepath.Join(a.gh, "envbody")); !strings.Contains(string(body), `"custom_branch_policies":true`) || !strings.Contains(string(body), `"protected_branches":false`) {
		t.Errorf("environment body = %s", body)
	}
	if body, _ := os.ReadFile(filepath.Join(a.gh, "branch")); string(body) != `{"name":"main","type":"branch"}` {
		t.Errorf("branch policy body = %q, want only main", body)
	}
	if calls := a.ghCalls(); !strings.Contains(calls, "secret set CLOUDFLARE_API_TOKEN --repo idanycb/portfolio-infra --env deploy-site\n") {
		t.Errorf("gh calls:\n%s", calls)
	}

	// Secrets: the bad name was refused, the others set.
	if len(a.secrets) != 2 || a.secrets["API_KEY"] != "s3cr3t-value" || a.secrets["DB_URL"] != "postgres://x" {
		t.Errorf("secrets = %v", a.secrets)
	}
	if !a.tempGone {
		t.Error("the temporary token was not revoked")
	}
	for _, want := range []string{"Worker:       site (tag tag-site)", "Domains:      example.com", "Redirects:    www.example.com -> example.com",
		"deploy:site:2026-12-16", "environment deploy-site", "API_KEY, DB_URL"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary lacks %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stderr, `"bad name" is not a valid name`) {
		t.Errorf("a bad secret name was not refused:\n%s", stderr)
	}
	noMinted(t, a, stdout, stderr)
	for _, v := range []string{"s3cr3t-value", "postgres://x"} {
		for _, o := range []string{stdout, stderr, a.ghCalls()} {
			if strings.Contains(o, v) {
				t.Errorf("secret value %q leaked into:\n%s", v, o)
			}
		}
	}
}

func TestAppAddRerunChangesNothingButTheDeployToken(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	if _, stderr, err := a.run("site"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	first := a.tokens[0]
	uploads, attached, recs, puts := a.uploads, a.attached, a.recPosts, len(a.rulePuts)

	stdout, stderr, err := a.run("site")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if a.uploads != uploads || a.attached != attached || a.recPosts != recs || len(a.rulePuts) != puts {
		t.Errorf("a rerun changed the Worker (%d uploads), its domains (%d), its record (%d) or its rules (%d puts)", a.uploads, a.attached, a.recPosts, len(a.rulePuts))
	}
	if len(a.tokens) != 2 || !first.revoked || a.tokens[1].revoked {
		t.Errorf("tokens: first revoked=%v, tokens=%d", first.revoked, len(a.tokens))
	}
	if got := a.live(); len(got) != 1 {
		t.Errorf("live tokens = %v", got)
	}
	secret, _ := os.ReadFile(filepath.Join(a.gh, "secret"))
	if string(secret) != a.tokens[1].value {
		t.Errorf("stored secret is not the new token: %q", secret)
	}
	if strings.Contains(a.f.callList(), "DELETE "+acct+"/tokens/other") {
		t.Error("revoked another app's token")
	}
	if !a.tempGone {
		t.Error("the temporary token was not revoked")
	}
	noMinted(t, a, stdout, stderr)
}

func TestAppAddRevokesATokenThatGrantsNothing(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.grantsNone = true
	stdout, stderr, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "cannot reach Worker site, so it was revoked") {
		t.Fatalf("err = %v", err)
	}
	if len(a.live()) != 0 {
		t.Errorf("a useless token stayed live: %v", a.live())
	}
	if strings.Contains(a.ghCalls(), "secret set") {
		t.Errorf("a useless token was stored:\n%s", a.ghCalls())
	}
	if !a.tempGone {
		t.Error("the temporary token was not revoked after the failure")
	}
	noMinted(t, a, stdout, stderr, err.Error())
}

func TestAppAddKeepsTheOldTokenAndRevokesTheNewOneWhenStoringFails(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	if _, stderr, err := a.run("site"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	t.Setenv("FAIL_SECRET", "1")
	stdout, stderr, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "could not store the deploy token, so it was revoked") {
		t.Fatalf("err = %v", err)
	}
	if len(a.tokens) != 2 || a.tokens[0].revoked || !a.tokens[1].revoked {
		t.Errorf("the old token must stay and the new one go: %+v %+v", a.tokens[0], a.tokens[1])
	}
	if !a.tempGone {
		t.Error("the temporary token was not revoked after the failure")
	}
	noMinted(t, a, stdout, stderr, err.Error())
}

func TestAppAddRevokesTheTemporaryTokenWhenAStepFails(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.scripts["site"] = "tag-site"
	a.domains = []workerDomain{{ID: "d1", Hostname: "example.com", Service: "other-worker", ZoneID: "zone1"}}
	_, _, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "already a custom domain of Worker other-worker") {
		t.Fatalf("err = %v", err)
	}
	if !a.tempGone {
		t.Error("the temporary token was not revoked")
	}
	if a.uploads != 0 || a.attached != 0 || len(a.tokens) != 0 {
		t.Errorf("work went on after the failure: uploads %d, attached %d, tokens %d", a.uploads, a.attached, len(a.tokens))
	}
}

func TestAppAddNeverOverwritesAnExistingWorkersCode(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.scripts["site"] = "tag-site"
	if _, stderr, err := a.run("site"); err != nil { // the fake fails the test on an upload
		t.Fatalf("%v\n%s", err, stderr)
	}
	if a.uploads != 0 {
		t.Errorf("uploads = %d", a.uploads)
	}
}

func TestRedirectRulesChangeOnlyTheAppsOwnRules(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	other := map[string]any{"id": "r-other", "ref": "infra-redirect-blog-www.blog.example.com", "expression": `(http.host eq "x")`, "action": "redirect",
		"version": "3", "last_updated": "2026-01-01T00:00:00Z", "enabled": true, "action_parameters": map[string]any{"from_value": map[string]any{"status_code": 302}}}
	manual := map[string]any{"id": "r-manual", "description": "by hand", "expression": `(http.host eq "old.example.com")`, "action": "redirect", "enabled": false}
	// An older redirect of this app that the catalog no longer has, and a stale copy of the current one.
	gone := map[string]any{"id": "r-gone", "ref": "infra-redirect-site-old.example.com", "expression": "(true)", "action": "redirect", "enabled": true}
	stale := map[string]any{"id": "r-ours", "ref": "infra-redirect-site-www.example.com", "expression": `(http.host eq "www.example.com")`, "action": "redirect", "enabled": true,
		"action_parameters": map[string]any{"from_value": map[string]any{"status_code": 302}}}
	a.rules = []map[string]any{other, gone, manual, stale}

	_, stderr, err := a.run("site")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if len(a.rulePuts) != 1 || len(a.rules) != 3 {
		t.Fatalf("puts = %d, rules = %v", len(a.rulePuts), a.rules)
	}
	if a.rules[0]["id"] != "r-other" || a.rules[1]["id"] != "r-manual" || a.rules[2]["id"] != "r-ours" {
		t.Errorf("order or ids changed: %v", a.rules)
	}
	for _, key := range []string{"ref", "expression", "action", "enabled", "action_parameters"} {
		if fmt.Sprint(a.rules[0][key]) != fmt.Sprint(other[key]) {
			t.Errorf("an unrelated rule's %s changed: %v", key, a.rules[0][key])
		}
	}
	if a.rules[1]["description"] != "by hand" || a.rules[1]["enabled"] != false {
		t.Errorf("the manual rule changed: %v", a.rules[1])
	}
	if _, has := a.rules[0]["version"]; has {
		t.Error("a read-only field went back in the PUT")
	}
	if fmt.Sprint(a.rules[2]["action_parameters"]) == fmt.Sprint(stale["action_parameters"]) || strings.Contains(a.rulePuts[0], "infra-redirect-site-old") {
		t.Errorf("our rule was not replaced or the removed one stayed: %s", a.rulePuts[0])
	}
}

func TestAppAddRefusesAnUnproxiedRedirectRecord(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.records = []liveRecord{{"x1", dnsRecord{"A", "www.example.com", "192.0.2.1", false}}}
	_, _, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "not proxied") || a.recPosts != 0 || !a.tempGone {
		t.Errorf("err = %v, posts %d, temp revoked %v", err, a.recPosts, a.tempGone)
	}
}

func TestAppAddRefusesInCIAndForAnUnknownApp(t *testing.T) {
	a := newAppEnv(t)
	t.Setenv("CI", "true")
	in := strings.NewReader(testToken)
	setVar(t, &tokenInput, io.Reader(in))
	if err := cmdAppAdd(opts{args: []string{"site"}}); err == nil || !strings.Contains(err.Error(), "CI") {
		t.Errorf("err = %v", err)
	}
	if in.Len() != len(testToken) || a.f.callList() != "" || a.ghCalls() != "" {
		t.Errorf("CI run read the token or called out:\n%s\n%s", a.f.callList(), a.ghCalls())
	}
	t.Setenv("CI", "")
	if err := cmdAppAdd(opts{args: []string{"nope"}}); err == nil || !strings.Contains(err.Error(), "Available: site") {
		t.Errorf("err = %v", err)
	}
	if err := cmdAppAdd(opts{}); err == nil {
		t.Error("no app named, and no error")
	}
	if a.f.callList() != "" {
		t.Errorf("called Cloudflare:\n%s", a.f.callList())
	}
}

func TestAppAddAsksForZonePermissionsOnlyWhenTheAppHasHostnames(t *testing.T) {
	names := func(a app) string {
		var out []string
		for _, n := range appAddNeeds(a) {
			out = append(out, n.perm.name)
		}
		return strings.Join(out, ", ")
	}
	full := names(app{Domains: []string{"x.example.com"}, Redirects: []redirect{{"w.example.com", "x.example.com"}}})
	if full != "Account API Tokens Write, Workers Admin, Workers Routes Write, DNS Write, Dynamic URL Redirects Write" {
		t.Errorf("full = %s", full)
	}
	if got := names(app{Domains: []string{"x.example.com"}}); strings.Contains(got, "Redirects") || !strings.Contains(got, "Workers Routes Write") {
		t.Errorf("domains only = %s", got)
	}
	if got := names(app{APIHostname: "api.example.com"}); got != "Account API Tokens Write, Workers Admin, DNS Write, Cloudflare Tunnel Read" {
		t.Errorf("API hostname only = %s", got)
	}
	if got := names(app{}); got != "Account API Tokens Write, Workers Admin" {
		t.Errorf("no hostnames = %s", got)
	}
}

func TestWorkerSecretsListSetDelete(t *testing.T) {
	a := newAppEnv(t)
	a.scripts["site"] = "tag-site"
	a.secrets["OLD"] = "keep-me-hidden"
	a.f.grant(needs(permWorkersScripts))
	run := func(yes bool, args ...string) (string, string, error) {
		giveToken(t, testToken+"\n")
		var err error
		var stderr string
		stdout := captureStdout(t, func() {
			stderr = captureStderr(t, func() { err = cmdWorkerSecrets(opts{args: args, yes: yes}) })
		})
		return stdout, stderr, err
	}

	answers(t)
	stdout, stderr, err := run(false, "list", "site")
	if err != nil || !strings.Contains(stdout, "OLD") || strings.Contains(stdout+stderr, "keep-me-hidden") {
		t.Errorf("list: %v\n%s\n%s", err, stdout, stderr)
	}

	asked := answers(t, "new-value")
	if _, stderr, err = run(false, "set", "site", "NEW_ONE"); err != nil || a.secrets["NEW_ONE"] != "new-value" {
		t.Errorf("set: %v %v\n%s", err, a.secrets, stderr)
	}
	if len(*asked) != 1 || !strings.Contains((*asked)[0], "Value for NEW_ONE") {
		t.Errorf("prompts = %v", *asked)
	}
	answers(t, "again")
	if _, stderr, err = run(false, "set", "site", "NEW_ONE"); err != nil || a.secrets["NEW_ONE"] != "again" || !strings.Contains(stderr, "Overwrote NEW_ONE") {
		t.Errorf("overwrite: %v %v\n%s", err, a.secrets, stderr)
	}

	setVar(t, &stdinIsTerminal, func() bool { return false })
	if _, _, err = run(false, "delete", "site", "OLD"); err == nil || a.secrets["OLD"] == "" {
		t.Errorf("delete without confirmation: %v %v", err, a.secrets)
	}
	if _, stderr, err = run(true, "delete", "site", "OLD"); err != nil || len(a.secrets) != 1 {
		t.Errorf("delete -y: %v %v\n%s", err, a.secrets, stderr)
	}
	if _, stderr, err = run(true, "delete", "site", "GONE"); err != nil || !strings.Contains(stderr, "nothing to delete") {
		t.Errorf("delete missing: %v\n%s", err, stderr)
	}

	for _, bad := range [][]string{{"list"}, {"set", "site"}, {"set", "site", "lower"}, {"list", "site", "X"}, {"nuke", "site", "X"}} {
		if _, _, err := run(false, bad...); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, _, err := run(false, "list", "nope"); err == nil || !strings.Contains(err.Error(), "Available: site") {
		t.Errorf("unknown app: %v", err)
	}
	for _, c := range strings.Split(a.f.callList(), "\n") {
		if strings.Contains(c, "tokens/permission_groups") || !strings.Contains(c, "DELETE") {
			continue
		}
		if strings.Contains(c, "/tokens/") {
			t.Errorf("worker-secrets revoked a token it was not asked to: %s", c)
		}
	}
}

func TestWorkerSecretsRefusesInCI(t *testing.T) {
	a := newAppEnv(t)
	t.Setenv("CI", "true")
	if err := cmdWorkerSecrets(opts{args: []string{"list", "site"}}); err == nil || !strings.Contains(err.Error(), "CI") || a.f.callList() != "" {
		t.Errorf("err = %v, calls:\n%s", err, a.f.callList())
	}
}

func (a *fakeAccount) use(yaml string) {
	a.t.Helper()
	os.WriteFile(appsDir+"/site.yaml", []byte(yaml), 0o644)
	cat, err := loadCatalog("example.com")
	if err != nil {
		a.t.Fatal(err)
	}
	a.f.grant(appAddNeeds(cat["site"]))
}

const apiApp = siteApp + "api_hostname: api.example.com\n"

func (a *fakeAccount) recordsAt(host string) (out []dnsRecord) {
	for _, r := range a.records {
		if r.Name == host {
			out = append(out, r.dnsRecord)
		}
	}
	return
}

func TestAppAddCreatesTheAPIRecordOnce(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.tunnels = []cfTunnel{{ID: "tun-1", Name: "portfolio"}}
	a.use(apiApp)
	stdout, stderr, err := a.run("site")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	want := dnsRecord{"CNAME", "api.example.com", "tun-1.cfargotunnel.com", true}
	if got := a.recordsAt("api.example.com"); len(got) != 1 || got[0] != want {
		t.Errorf("records = %+v", got)
	}
	if !strings.Contains(stdout, "API:          api.example.com (CNAME to the tunnel)") {
		t.Errorf("summary:\n%s", stdout)
	}
	posts := a.recPosts
	_, stderr, err = a.run("site")
	if err != nil || a.recPosts != posts || !strings.Contains(stderr, "api.example.com already points to the tunnel") {
		t.Errorf("rerun: err = %v, posts %d then %d\n%s", err, posts, a.recPosts, stderr)
	}
}

func TestAppAddNeedsNoOtherHostnameForTheAPIRecord(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.tunnels = []cfTunnel{{ID: "tun-1", Name: "portfolio"}}
	a.use("name: site\nkind: workers-static\nrepo: owner/Site\nworker: site\napi_hostname: api.example.com\nbuild:\n  template: next-static\n")
	if _, stderr, err := a.run("site"); err != nil || a.recPosts != 1 || a.attached != 0 {
		t.Errorf("err = %v, posts %d, attached %d\n%s", err, a.recPosts, a.attached, stderr)
	}
}

func TestAppAddLeavesAnotherRecordAtTheAPIHostnameAlone(t *testing.T) {
	for name, have := range map[string]dnsRecord{
		"another target": {"CNAME", "api.example.com", "tun-9.cfargotunnel.com", true},
		"not proxied":    {"CNAME", "api.example.com", "tun-1.cfargotunnel.com", false},
		"an address":     {"A", "API.example.com", "192.0.2.1", true},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAppEnv(t)
			answers(t)
			a.tunnels = []cfTunnel{{ID: "tun-1", Name: "portfolio"}}
			a.use(apiApp)
			a.records = []liveRecord{{"x1", have}}
			_, _, err := a.run("site")
			if err == nil || !strings.Contains(err.Error(), "Nothing was changed there") || !strings.Contains(err.Error(), have.Content) {
				t.Fatalf("err = %v", err)
			}
			if got := a.recordsAt(have.Name); len(got) != 1 || got[0] != have || len(a.tokens) != 0 || !a.tempGone {
				t.Errorf("records %+v, tokens %d, temp revoked %v", got, len(a.tokens), a.tempGone)
			}
			for _, call := range strings.Split(a.f.callList(), "\n") {
				if strings.Contains(call, "/dns_records/") {
					t.Errorf("touched an existing record: %s", call)
				}
			}
		})
	}
}

func TestAppAddNeedsTheTunnelForTheAPIRecord(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.use(apiApp)
	_, _, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "infra cloudflare-apply") || len(a.recordsAt("api.example.com")) != 0 || len(a.tokens) != 0 {
		t.Errorf("err = %v, records %+v", err, a.records)
	}
}

func TestAppAddStopsBeforeAnyChangeWithoutTunnelRead(t *testing.T) {
	a := newAppEnv(t)
	answers(t)
	a.use(siteApp)
	os.WriteFile(appsDir+"/site.yaml", []byte(apiApp), 0o644)
	_, _, err := a.run("site")
	if err == nil || !strings.Contains(err.Error(), "Cloudflare Tunnel Read") {
		t.Fatalf("err = %v", err)
	}
	for _, call := range strings.Split(a.f.callList(), "\n") {
		if !strings.HasPrefix(call, "GET ") {
			t.Errorf("changed something: %s", call)
		}
	}
}

func TestAppAddOnboardsAnAssetsOnlyApp(t *testing.T) {
	a := newAppEnv(t)
	asked := answers(t, "API_KEY", "never-asked")
	a.tunnels = []cfTunnel{{ID: "tun-1", Name: "portfolio"}}
	a.use(apiApp + "assets_only: true\n")
	for range 2 {
		stdout, stderr, err := a.run("site")
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		if !strings.Contains(stdout, "Secrets:      none") || !strings.Contains(stderr, "assets only") {
			t.Errorf("output:\n%s\n%s", stdout, stderr)
		}
		noMinted(t, a, stdout, stderr)
	}
	if len(*asked) != 0 || a.f.called("GET "+acct+"/workers/scripts/site/secrets") || a.f.called("PUT "+acct+"/workers/scripts/site/secrets") {
		t.Errorf("secrets were touched: prompts %v\n%s", *asked, a.f.callList())
	}
	if a.uploads != 1 || a.attached != 1 || len(a.live()) != 1 || a.ghCalls() == "" {
		t.Errorf("uploads %d, attached %d, live %v", a.uploads, a.attached, a.live())
	}
}

func TestWorkerSecretsRefusesAnAssetsOnlyAppWithoutAskingForAToken(t *testing.T) {
	a := newAppEnv(t)
	a.use(siteApp + "assets_only: true\n")
	in := strings.NewReader(testToken)
	setVar(t, &tokenInput, io.Reader(in))
	for _, args := range [][]string{{"list", "site"}, {"set", "site", "KEY"}, {"delete", "site", "KEY"}} {
		if err := cmdWorkerSecrets(opts{args: args}); err == nil || !strings.Contains(err.Error(), "assets only") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	if in.Len() != len(testToken) || a.f.callList() != "" {
		t.Errorf("asked for a token or called out:\n%s", a.f.callList())
	}
}
