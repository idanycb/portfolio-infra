package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	testAccount = "0123456789abcdef0123456789abcdef"
	testToken   = "cfut_SECRETVALUE"
)

// fakeCF is a fake Cloudflare API. Routes are "METHOD /path" without the /client/v4 prefix.
// It records every call and fails the test if the token ever appears in a URL.
type fakeCF struct {
	t     *testing.T
	mu    sync.Mutex
	calls []string // "METHOD /path?query"
	auths map[string]bool
	route map[string]http.HandlerFunc

	token      tokenInfo        // the token's own policy, as GET /accounts/{id}/tokens/tok1 returns it
	userOwned  bool             // account verify answers 1000 Invalid API Token; user verify works
	verifyOnly string           // when set, replaces the verify status ("active")
	groups     []permGroup      // the permission groups Cloudflare offers; every permission in the table by default
	fallback   http.HandlerFunc // answers what no route and no built-in path does
}

// everyPermission is the whole permission table, as Cloudflare would list it if every name were right.
func everyPermission() []permGroup {
	var out []permGroup
	for _, p := range []permission{permTokensRead, permTokensWrite, permWorkersAdmin, permWorkersScripts, permIndividualWorkers,
		permDNSRead, permDNSWrite, permWorkersRoutes, permWorkersRoutesRead, permRedirectsWrite, permZoneRead, permTunnelRead, permTunnelWrite,
		permZeroTrustRead, permAppsRead, permAppsWrite, permSvcTokensRead, permSvcTokensWrite} {
		id := p.id
		if id == "" {
			id = "id-" + strings.ReplaceAll(strings.ToLower(p.name), " ", "-")
		}
		out = append(out, permGroup{ID: id, Name: p.name})
	}
	return out
}

func newFakeCF(t *testing.T) *fakeCF {
	t.Helper()
	f := &fakeCF{t: t, auths: map[string]bool{}, route: map[string]http.HandlerFunc{}}
	f.token = tokenWith(testExpiry, "203.0.113.7", needs(permTokensRead)...)
	f.groups = everyPermission()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+strings.TrimPrefix(r.URL.RequestURI(), "/client/v4"))
		f.auths[r.Header.Get("Authorization")] = true
		f.mu.Unlock()
		if strings.Contains(r.URL.String(), testToken) {
			t.Errorf("the token is in a URL: %s", r.URL)
		}
		path := strings.TrimPrefix(r.URL.Path, "/client/v4")
		if h, ok := f.route[r.Method+" "+path]; ok {
			h(w, r)
			return
		}
		switch path {
		case "/accounts/" + testAccount + "/tokens/verify":
			if f.userOwned {
				f.fail(w, 401, 1000, "Invalid API Token")
				return
			}
			f.reply(w, map[string]string{"id": "tok1", "status": or(f.verifyOnly, "active")})
		case "/zones":
			f.reply(w, []cfZone{{ID: "zone1", Name: "example.com", Status: "active"}})
		case "/user/tokens/verify":
			if f.userOwned {
				f.reply(w, map[string]string{"id": "tok1", "status": "active"})
				return
			}
			f.fail(w, 401, 1000, "Invalid API Token")
		case "/accounts/" + testAccount + "/tokens/tok1":
			if r.Method != http.MethodGet && f.fallback != nil {
				f.fallback(w, r)
				return
			}
			f.reply(w, f.token)
		case "/accounts/" + testAccount + "/tokens/permission_groups":
			f.reply(w, f.groups)
		default:
			if f.fallback != nil {
				f.fallback(w, r)
				return
			}
			f.fail(w, 404, 7003, "no route "+r.Method+" "+path)
		}
	}))
	t.Cleanup(srv.Close)
	setVar(t, &cloudflareAPI, srv.URL)
	return f
}

func (f *fakeCF) handle(route string, h http.HandlerFunc) { f.route[route] = h }

func (f *fakeCF) reply(w http.ResponseWriter, result any) { f.replyInfo(w, result, resultInfo{}) }

func (f *fakeCF) replyInfo(w http.ResponseWriter, result any, info resultInfo) {
	json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result, "result_info": info})
}

func (f *fakeCF) fail(w http.ResponseWriter, status, code int, msg string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []apiError{{code, msg}}, "result": nil})
}

// callList is every call so far, in order.
func (f *fakeCF) callList() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, "\n")
}

func (f *fakeCF) called(prefix string) bool {
	for _, c := range strings.Split(f.callList(), "\n") {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// tokenWith is a token whose policies grant exactly perms, each on the scope its permission lives on.
func tokenWith(expires, ip string, perms ...need) tokenInfo {
	var t tokenInfo
	t.ID, t.Status = "tok1", "active"
	if expires != "" {
		t.ExpiresOn = &expires
	}
	if ip != "" {
		t.Condition.RequestIP.In = []string{ip}
	}
	for _, n := range perms {
		res := map[string]any{"com.cloudflare.api.account." + testAccount: "*"}
		switch n.perm.scope {
		case zoneScope:
			res = map[string]any{"com.cloudflare.api.account." + testAccount: map[string]any{"com.cloudflare.api.account.zone.*": "*"}}
		case workerScriptScope:
			res = map[string]any{"com.cloudflare.edge.worker.script." + n.target: "*"}
		}
		t.Policies = append(t.Policies, tokenPolicy{
			Effect: "allow", Resources: res,
			PermissionGroups: []permGroup{{ID: n.perm.id, Name: n.perm.name}},
		})
	}
	return t
}

const testExpiry = "2026-12-16T23:59:59Z"

// grant sets the token's policy to exactly what needed asks for (plus what askToken adds), with an expiry and an IP condition.
func (f *fakeCF) grant(needed []need) {
	f.token = tokenWith(testExpiry, "203.0.113.7", withImplied(needed)...)
}

// asking runs askToken on the config in the current directory and returns what it printed to stderr.
func asking(t *testing.T, command string, needed []need) (c *cfClient, stderr string, err error) {
	t.Helper()
	giveToken(t, "  "+testToken+"\n")
	stderr = captureStderr(t, func() { c, err = askToken(command, needed) })
	return c, stderr, err
}

func giveToken(t *testing.T, s string) { setVar(t, &tokenInput, io.Reader(strings.NewReader(s))) }

// cfDir is a working directory holding cloudflare/cloudflare.yaml, with CI off.
func cfDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(dir+"/"+"cloudflare", 0o755)
	os.WriteFile(dir+"/"+cloudflareFile, []byte(testConfig), 0o644)
	t.Chdir(dir)
	t.Setenv("CI", "")
}

func noToken(t *testing.T, outputs ...string) {
	t.Helper()
	for _, o := range outputs {
		if strings.Contains(o, testToken) {
			t.Errorf("the token leaked into output:\n%s", o)
		}
	}
}

func TestAskTokenFailsBeforeAnyOtherCallWhenAPermissionIsMissing(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.token = tokenWith(testExpiry, "203.0.113.7", needs(permTokensRead, permZoneRead, permZeroTrustRead)...)
	_, stderr, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil {
		t.Fatal("a token without DNS Read, Cloudflare Tunnel Read, Workers Routes Read and Access Apps Read passed")
	}
	for _, want := range []string{"Zone › DNS › Read, with Zone Resources: Include › All zones from an account (or Specific zone › example.com)", "Account › Cloudflare Tunnel › Read", "Zone › Workers Routes › Read", "Account › Access: Apps and Policies › Read", "4 permission(s)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "Zone Read") || strings.Contains(err.Error(), "Zero Trust Read") {
		t.Errorf("error lists permissions the token has:\n%v", err)
	}
	acct := "/accounts/" + testAccount
	wantCalls := "GET " + acct + "/tokens/verify\nGET " + acct + "/tokens/tok1\nGET " + acct + "/tokens/permission_groups?page=1&per_page=100"
	if got := f.callList(); got != wantCalls {
		t.Errorf("calls:\n%s\nwant only the token's own:\n%s", got, wantCalls)
	}
	noToken(t, stderr, err.Error())
}

func TestAskTokenWithoutTokenReadSaysHowToFix(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.handle("GET /accounts/"+testAccount+"/tokens/tok1", func(w http.ResponseWriter, r *http.Request) {
		f.fail(w, 403, 9109, "Unauthorized to access requested resource")
	})
	_, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil || !strings.Contains(err.Error(), "Add Account API Tokens Read") {
		t.Errorf("err = %v", err)
	}
}

func TestAskTokenPrintsWhatTheCommandNeedsAndHowToMakeTheToken(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.grant(cloudflareApplyNeeds)
	c, stderr, err := asking(t, "cloudflare-apply", cloudflareApplyNeeds)
	if err != nil {
		t.Fatal(err)
	}
	if c.accountID != testAccount || c.cfg.Zone != "example.com" {
		t.Errorf("client = %+v", c.cfg)
	}
	for _, want := range []string{"infra cloudflare-apply needs", "Account › Account API Tokens › Read", "Zone › Zone › Read, with Zone Resources: Include › All zones from an account (or Specific zone › example.com)", "Zone › DNS › Read, with Zone Resources: Include › All zones from an account (or Specific zone › example.com)",
		"Account › Cloudflare Tunnel › Edit", "Manage Account > Account API Tokens", "expiry today", "client IP filter"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "[warn]") {
		t.Errorf("a minimal token drew a warning:\n%s", stderr)
	}
	noToken(t, stderr)
}

func TestAskTokenWarnsButDoesNotFail(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.token = tokenWith("", "", withImplied(cloudflareCheckNeeds)...)
	f.token.Policies = append(f.token.Policies, tokenWith("", "", need{perm: permWorkersAdmin}).Policies...)
	_, stderr, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"does not need: Workers Admin", "no expiry", "no client IP filter"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	noToken(t, stderr)
}

func TestAskTokenSaysWhenTheTokenIsUserOwned(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.userOwned = true
	_, stderr, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil || !strings.Contains(err.Error(), "user-owned token") || !strings.Contains(err.Error(), "Manage Account") {
		t.Fatalf("err = %v", err)
	}
	if !f.called("GET /user/tokens/verify") || f.called("GET /accounts/"+testAccount+"/tokens/tok1") {
		t.Errorf("calls:\n%s", f.callList())
	}
	noToken(t, stderr, err.Error())
}

func TestAskTokenRejectsATokenCloudflareDoesNotKnow(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.handle("GET /accounts/"+testAccount+"/tokens/verify", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 401, 1000, "Invalid API Token") })
	_, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil || strings.Contains(err.Error(), "user-owned") || !strings.Contains(err.Error(), "does not accept the token") {
		t.Errorf("err = %v", err)
	}
	f.verifyOnly = "expired"
	f.route = map[string]http.HandlerFunc{}
	if _, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Errorf("expired: %v", err)
	}
}

func TestAskTokenRefusesInCIWithoutReadingOrCalling(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	t.Setenv("CI", "true")
	in := strings.NewReader(testToken)
	setVar(t, &tokenInput, io.Reader(in))
	if _, err := askToken("cloudflare-check", cloudflareCheckNeeds); err == nil || !strings.Contains(err.Error(), "CI") {
		t.Errorf("err = %v", err)
	}
	if in.Len() != len(testToken) || f.callList() != "" {
		t.Errorf("read the token (%d left) or called:\n%s", in.Len(), f.callList())
	}
}

func TestAskTokenChecksTheZoneScope(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.handle("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		f.reply(w, []cfZone{{ID: "zone1", Name: "example.com", Status: "active"}})
	})
	needed := needs(permDNSRead)
	zoneGrant := func(zone string) []tokenPolicy {
		return []tokenPolicy{{
			Effect:           "allow",
			Resources:        map[string]any{"com.cloudflare.api.account.zone." + zone: "*"},
			PermissionGroups: []permGroup{{Name: permDNSRead.name}, {Name: permZoneRead.name}},
		}}
	}
	base := tokenWith(testExpiry, "203.0.113.7", needs(permTokensRead)...)

	f.token = base
	f.token.Policies = append(f.token.Policies, zoneGrant("zone-other")...)
	_, _, err := asking(t, "check", needed)
	if err == nil || !strings.Contains(err.Error(), "Zone › DNS › Read, with Zone Resources: Include › All zones from an account (or Specific zone › example.com)") {
		t.Errorf("a grant on another zone passed: %v", err)
	}

	f.token = base
	f.token.Policies = append(f.token.Policies, zoneGrant("zone1")...)
	if _, _, err := asking(t, "check", needed); err != nil {
		t.Errorf("a grant on the zone failed: %v", err)
	}
}

func TestPermissionScopes(t *testing.T) {
	acct := "com.cloudflare.api.account." + testAccount
	ids := scopeIDs{account: testAccount, zone: "z1", tags: map[string]string{"blog": "tag-blog", "other": "tag-other"}}
	grant := func(res map[string]any) tokenPolicy {
		return tokenPolicy{Effect: "allow", Resources: res, PermissionGroups: []permGroup{{Name: "X"}}}
	}
	cases := []struct {
		name string
		res  map[string]any
		need need
		want bool
	}{
		{"account", map[string]any{acct: "*"}, need{perm: permTunnelRead}, true},
		{"other account", map[string]any{"com.cloudflare.api.account.ffffffffffffffffffffffffffffffff": "*"}, need{perm: permTunnelRead}, false},
		{"all zones does not give the account", map[string]any{acct: map[string]any{"com.cloudflare.api.account.zone.*": "*"}}, need{perm: permTunnelRead}, false},
		{"all zones", map[string]any{acct: map[string]any{"com.cloudflare.api.account.zone.*": "*"}}, need{perm: permDNSRead}, true},
		{"this zone", map[string]any{"com.cloudflare.api.account.zone.z1": "*"}, need{perm: permDNSRead}, true},
		{"another zone", map[string]any{"com.cloudflare.api.account.zone.z2": "*"}, need{perm: permDNSRead}, false},
		{"account covers a zone", map[string]any{acct: "*"}, need{perm: permDNSRead}, true},
		{"every script", map[string]any{"com.cloudflare.edge.worker.script.*": "*"}, need{permIndividualWorkers, "blog"}, true},
		{"this script by tag", map[string]any{acct: map[string]any{"com.cloudflare.edge.worker.script.tag-blog": "*"}}, need{permIndividualWorkers, "blog"}, true},
		{"another script by tag", map[string]any{acct: map[string]any{"com.cloudflare.edge.worker.script.tag-other": "*"}}, need{permIndividualWorkers, "blog"}, false},
		{"a key holding the name grants nothing", map[string]any{acct: map[string]any{"com.cloudflare.edge.worker.script.blog": "*"}}, need{permIndividualWorkers, "blog"}, false},
		{"a script with no tag found", map[string]any{acct: map[string]any{"com.cloudflare.edge.worker.script.tag-gone": "*"}}, need{permIndividualWorkers, "gone"}, false},
	}
	for _, c := range cases {
		if got := grant(c.res).covers(c.need, ids); got != c.want {
			t.Errorf("%s: covers = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPermissionMatchesByNameOrKnownID(t *testing.T) {
	g := tokenPolicy{Effect: "allow", PermissionGroups: []permGroup{{ID: permDNSRead.id, Name: "DNS Read (renamed)"}, {ID: "x", Name: "zone read"}}}
	if !g.grants(permDNSRead) || !g.grants(permZoneRead) || g.grants(permDNSWrite) {
		t.Error("name or id matching is wrong")
	}
	g.Effect = "deny"
	if g.grants(permDNSRead) {
		t.Error("a deny policy granted a permission")
	}
}

func TestWithImpliedAddsTheTokenReadAndTheZoneLookup(t *testing.T) {
	names := func(ns []need) (out []string) {
		for _, n := range ns {
			out = append(out, n.perm.name)
		}
		return
	}
	if got := strings.Join(names(withImplied(needs(permTunnelRead))), ","); got != "Account API Tokens Read,Cloudflare Tunnel Read" {
		t.Errorf("account only: %s", got)
	}
	if got := strings.Join(names(withImplied(needs(permDNSRead, permTokensRead, permDNSRead))), ","); got != "Account API Tokens Read,Zone Read,DNS Read" {
		t.Errorf("zone: %s", got)
	}
}

func TestClientFollowsPaginationAndHidesTheToken(t *testing.T) {
	f := newFakeCF(t)
	setVar(t, &pageSize, 2)
	f.handle("GET /widgets", func(w http.ResponseWriter, r *http.Request) {
		all := []string{"a", "b", "c", "d", "e"}
		var page int
		fmt.Sscan(r.URL.Query().Get("page"), &page)
		if r.URL.Query().Get("per_page") != "2" || r.URL.Query().Get("kind") != "x" {
			t.Errorf("query = %s", r.URL.RawQuery)
		}
		lo, hi := (page-1)*2, min(page*2, len(all))
		f.replyInfo(w, all[lo:hi], resultInfo{Page: page, PerPage: 2, TotalPages: 3, TotalCount: 5})
	})
	c := newCFClient(testToken, cfConfig{AccountID: testAccount})
	got, err := listAll[string](c, "/widgets", map[string][]string{"kind": {"x"}})
	if err != nil || strings.Join(got, "") != "abcde" {
		t.Fatalf("got %v, %v", got, err)
	}
	if n := strings.Count(f.callList(), "GET /widgets"); n != 3 {
		t.Errorf("%d requests, want 3", n)
	}
	if !f.auths["Bearer "+testToken] || len(f.auths) != 1 {
		t.Errorf("authorization headers: %v", f.auths)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		noToken(t, fmt.Sprintf(format, c))
	}
}

func TestClientErrorsCarryCloudflaresMessageNotTheToken(t *testing.T) {
	f := newFakeCF(t)
	f.handle("GET /boom", func(w http.ResponseWriter, r *http.Request) {
		f.fail(w, 400, 1234, "bad request from "+testToken)
	})
	f.handle("GET /html", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		fmt.Fprint(w, "<html>"+testToken+"</html>")
	})
	f.handle("GET /unsuccessful", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":false,"errors":[{"code":9999,"message":"access.api.error.not_enabled"}],"result":null}`)
	})
	c := newCFClient(testToken, cfConfig{AccountID: testAccount})
	for path, want := range map[string]string{"/boom": "[1234] bad request from [token]", "/html": "502 Bad Gateway: not a Cloudflare API response", "/unsuccessful": "access.api.error.not_enabled"} {
		err := c.get(path, nil, nil)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
			continue
		}
		noToken(t, err.Error())
	}
	if !hasMessage(c.get("/unsuccessful", nil, nil), "not_enabled") {
		t.Error("hasMessage missed the error")
	}
	// A dead server: the error says what failed, without the URL or token.
	cloudflareAPI = "http://127.0.0.1:1"
	err := c.get("/x", nil, nil)
	if err == nil || strings.Contains(err.Error(), "127.0.0.1:1/") {
		t.Errorf("dial error = %v", err)
	}
}

func TestDeleteTreatsAGoneObjectAsDeleted(t *testing.T) {
	f := newFakeCF(t)
	c := newCFClient(testToken, cfConfig{AccountID: testAccount})
	if err := c.delete("/nothing/here"); err != nil {
		t.Errorf("404: %v", err)
	}
	f.handle("DELETE /forbidden", func(w http.ResponseWriter, r *http.Request) { f.fail(w, 403, 10000, "Authentication error") })
	if err := c.delete("/forbidden"); err == nil {
		t.Error("403 was swallowed")
	}
}

func TestConfigNeedsA32HexAccountID(t *testing.T) {
	for name, yaml := range map[string]string{
		"missing":   strings.Replace(testConfig, "account_id: "+testAccount+"\n", "", 1),
		"short":     strings.Replace(testConfig, testAccount, "0123abcd", 1),
		"not hex":   strings.Replace(testConfig, testAccount, "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", 1),
		"uppercase": strings.Replace(testConfig, testAccount, strings.ToUpper(testAccount), 1),
	} {
		if _, err := parseCloudflareConfig([]byte(yaml)); err == nil || !strings.Contains(err.Error(), "account_id") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestAskTokenFailsOnAPermissionNameCloudflareDoesNotHave(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.groups = slicesWithout(everyPermission(), permZoneRead.name, permTunnelRead.name)
	f.groups = append(f.groups, permGroup{ID: "z", Name: "Zone Settings Read"}, permGroup{ID: "t", Name: "Cloudflare Tunnel Edit"})
	f.grant(cloudflareCheckNeeds)
	_, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil {
		t.Fatal("a need Cloudflare does not have passed")
	}
	for _, want := range []string{`asks for permission group "Zone Read", which Cloudflare doesn't have`, `"Zone Settings Read"`,
		`asks for permission group "Cloudflare Tunnel Read", which Cloudflare doesn't have`, `"Cloudflare Tunnel Edit"`, "bug"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), `asks for permission group "DNS Read"`) {
		t.Errorf("error names a group that exists:\n%v", err)
	}
}

func TestAskTokenResolvesAPermissionByItsKnownIDWhenCloudflareRenamedIt(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.groups = append(slicesWithout(everyPermission(), permDNSRead.name), permGroup{ID: permDNSRead.id, Name: "DNS Records Read"})
	f.token = tokenWith(testExpiry, "203.0.113.7", withImplied(cloudflareCheckNeeds)...)
	f.token.Policies = append(f.token.Policies, tokenPolicy{Effect: "allow", Resources: map[string]any{"com.cloudflare.api.account." + testAccount: "*"},
		PermissionGroups: []permGroup{{ID: permDNSRead.id, Name: "DNS Records Read"}}})
	if _, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds); err != nil {
		t.Errorf("a renamed group with a known id failed: %v", err)
	}
}

func slicesWithout(groups []permGroup, names ...string) []permGroup {
	var out []permGroup
	for _, g := range groups {
		if !slices.Contains(names, g.Name) {
			out = append(out, g)
		}
	}
	return out
}

func TestAskTokenReadsWorkerTagsForAWorkerScopedPermission(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.handle("GET /accounts/"+testAccount+"/workers/scripts", func(w http.ResponseWriter, r *http.Request) {
		f.reply(w, []scriptItem{{ID: "blog", Tag: "tag-blog"}, {ID: "other", Tag: "tag-other"}})
	})
	needed := []need{{permIndividualWorkers, "blog"}}
	grant := func(tag string) {
		f.token = tokenWith(testExpiry, "203.0.113.7", needs(permTokensRead)...)
		f.token.Policies = append(f.token.Policies, tokenPolicy{Effect: "allow",
			Resources:        map[string]any{"com.cloudflare.api.account." + testAccount: map[string]any{"com.cloudflare.edge.worker.script." + tag: "*"}},
			PermissionGroups: []permGroup{{Name: permIndividualWorkers.name}}})
	}
	grant("blog") // keyed by name
	if _, _, err := asking(t, "worker-secrets", needed); err == nil || !strings.Contains(err.Error(), "Individual Workers Editor on Worker blog") {
		t.Errorf("a name-keyed token passed: %v", err)
	}
	grant("tag-blog")
	if _, _, err := asking(t, "worker-secrets", needed); err != nil {
		t.Errorf("a tag-keyed token failed: %v", err)
	}
}

func TestTokenTemplateURLTicksEveryKnownGroupAndNamesTheRest(t *testing.T) {
	needed := withImplied(cloudflareApplyNeeds)
	link, manual := tokenTemplateURL("cloudflare-apply", needed)
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "dash.cloudflare.com" || u.Query().Get("to") != "/:account/api-tokens" || u.Query().Get("name") != "infra cloudflare-apply" {
		t.Errorf("link = %s", link)
	}
	if strings.Contains(link, "+") {
		t.Errorf("spaces encoded as +: %s", link)
	}
	var keys []struct{ Key, Type string }
	if err := json.Unmarshal([]byte(u.Query().Get("permissionGroupKeys")), &keys); err != nil {
		t.Fatalf("permissionGroupKeys is not a JSON array: %v", err)
	}
	for _, n := range needed {
		ticked := slices.ContainsFunc(keys, func(k struct{ Key, Type string }) bool { return n.perm.id != "" && k.Key == n.perm.id })
		named := slices.ContainsFunc(manual, func(m need) bool { return m.perm.name == n.perm.name })
		if ticked == named {
			t.Errorf("%s: ticked=%v, listed as manual=%v; want exactly one", n.perm.name, ticked, named)
		}
	}
	for _, k := range keys {
		if k.Key == permDNSRead.id && k.Type != "read" {
			t.Errorf("DNS Read has type %q", k.Type)
		}
	}
}

func TestAskTokenPrintsTheTokenLinkAndTheIDsItLearned(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.grant(cloudflareApplyNeeds)
	_, stderr, err := asking(t, "cloudflare-apply", cloudflareApplyNeeds)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://dash.cloudflare.com/?to=/:account/api-tokens&", "add them by hand: Cloudflare Tunnel Write", `"Cloudflare Tunnel Write": "id-cloudflare-tunnel-write"`} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
}

func TestAskTokenFailsWhenTheTableHasTheWrongIDForAGroup(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.groups = append(slicesWithout(everyPermission(), permZeroTrustRead.name), permGroup{ID: "ffffffffffffffffffffffffffffffff", Name: permZeroTrustRead.name})
	f.grant(cloudflareCheckNeeds)
	_, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds)
	if err == nil || !strings.Contains(err.Error(), `"Zero Trust Read" the id `+permZeroTrustRead.id+`, but Cloudflare says its id is ffffffffffffffffffffffffffffffff`) {
		t.Errorf("a wrong id in the table passed: %v", err)
	}
}

func TestAskTokenAcceptsTheTableIDWhenTwoGroupsShareTheName(t *testing.T) {
	cfDir(t)
	f := newFakeCF(t)
	f.groups = append([]permGroup{{ID: "eb258a38ea634c86a0c89da6b27cb6b6", Name: permAppsRead.name}}, everyPermission()...)
	f.grant(cloudflareCheckNeeds)
	if _, _, err := asking(t, "cloudflare-check", cloudflareCheckNeeds); err != nil {
		t.Errorf("the zone group listed first hid the account group in the table: %v", err)
	}
}
