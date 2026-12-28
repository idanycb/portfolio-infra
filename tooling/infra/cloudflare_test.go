package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const testConfig = `account_id: 0123456789abcdef0123456789abcdef
zone: example.com
tunnel:
  name: portfolio
  ingress:
    - hostname: "*.example.com"
      service: http://gateway:80
    - service: http_status:404
dns:
  - type: CNAME
    name: send.example.com
    content: send.mail.net
  - type: TXT
    name: example.com
    content: v=spf1 -all
  - type: TXT
    name: resend._domainkey.example.com
`

func mustConfig(t *testing.T) cfConfig {
	t.Helper()
	cfg, err := parseCloudflareConfig([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// goodState is a live account that matches testConfig exactly.
func goodState(cfg cfConfig) cfState {
	remote := true
	return cfState{
		ZoneID: "zone1", ZoneStatus: "active", ZeroTrust: true,
		Tunnels: []cfTunnel{{ID: "tun-1", Name: "portfolio", RemoteConfig: &remote}},
		Ingress: append([]ingressRule(nil), cfg.Tunnel.Ingress...),
		DNS: []liveRecord{
			{"r1", dnsRecord{"CNAME", "send.example.com", "send.mail.net", false}},
			{"r2", dnsRecord{"TXT", "example.com", `"v=spf1 -all"`, false}},
			{"r3", dnsRecord{"TXT", "resend._domainkey.example.com", "p=MIGf...", false}},
		},
	}
}

func failing(rs []checkResult) []string {
	var out []string
	for _, r := range rs {
		if !r.ok {
			out = append(out, r.label)
		}
	}
	return out
}

func allText(r checkResult) string { return r.label + "\n" + strings.Join(r.lines, "\n") }

func TestCheckPassesOnAMatchingAccount(t *testing.T) {
	cfg := mustConfig(t)
	rs := checkCloudflare(cfg, goodState(cfg), nil)
	if len(rs) != 6 {
		t.Fatalf("got %d checks, want 6", len(rs))
	}
	if f := failing(rs); len(f) > 0 {
		t.Errorf("failing: %v", f)
	}
}

func TestCheckFlagsEachProblemOnItsOwnCheck(t *testing.T) {
	cfg := mustConfig(t)
	two := func(st *cfState) { st.Tunnels = append(st.Tunnels, cfTunnel{ID: "tun-0", Name: "portfolio"}) }
	cases := []struct {
		name   string
		mutate func(*cfState)
		want   []string // labels (prefix) that must fail, in order, and no others
		text   string   // must appear in the failing output
	}{
		{"zone inactive", func(st *cfState) { st.ZoneStatus = "pending" }, []string{"zone:"}, "pending"},
		{"zero trust off", func(st *cfState) { st.ZeroTrust = false }, []string{"zero trust:"}, "pick a team name"},
		{"no tunnel", func(st *cfState) { st.Tunnels, st.Ingress = nil, nil }, []string{"tunnel: exactly", "tunnel: ingress"}, "infra cloudflare-apply"},
		{"two tunnels", two, []string{"tunnel: exactly", "tunnel: ingress"}, "tun-0\ntun-1"},
		{"ingress drift", func(st *cfState) { st.Ingress = st.Ingress[1:] }, []string{"tunnel: ingress"}, "- *.example.com -> http://gateway:80"},
		{"unexpected record", func(st *cfState) {
			st.DNS = append(st.DNS, liveRecord{"old9", dnsRecord{"A", "api.example.com", "1.2.3.4", false}})
		}, []string{"dns:"}, "delete record old9 in the dashboard (example.com > DNS > Records), or: curl -X DELETE -H \"Authorization: Bearer $TOKEN\" https://api.cloudflare.com/client/v4/zones/zone1/dns_records/old9"},
		{"declared record missing", func(st *cfState) { st.DNS = st.DNS[:2] }, []string{"dns:"}, "missing: TXT resend._domainkey.example.com"},
		{"proxied differs", func(st *cfState) { st.DNS[0].Proxied = true }, []string{"dns:"}, "missing: CNAME send.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := goodState(cfg)
			c.mutate(&st)
			rs := checkCloudflare(cfg, st, nil)
			got := failing(rs)
			if len(got) != len(c.want) {
				t.Fatalf("failing = %v, want prefixes %v", got, c.want)
			}
			var text string
			for i, l := range got {
				if !strings.HasPrefix(l, c.want[i]) {
					t.Errorf("failing[%d] = %q, want prefix %q", i, l, c.want[i])
				}
			}
			for _, r := range rs {
				if !r.ok {
					text += allText(r) + "\n"
				}
			}
			if !strings.Contains(text, c.text) {
				t.Errorf("output lacks %q:\n%s", c.text, text)
			}
		})
	}
}

func TestCheckAcceptsAppCNAMEsToTheTunnel(t *testing.T) {
	cfg := mustConfig(t)
	st := goodState(cfg)
	st.AccessHosts = []string{"echo.example.com"}
	st.DNS = append(st.DNS,
		liveRecord{"a1", dnsRecord{"CNAME", "echo.example.com", "tun-1.cfargotunnel.com", true}},
		liveRecord{"a2", dnsRecord{"CNAME", "bad.example.com", "tun-1.cfargotunnel.com", false}},  // not proxied
		liveRecord{"a3", dnsRecord{"CNAME", "other.example.com", "tun-9.cfargotunnel.com", true}}, // another tunnel
	)
	dns := checkCloudflare(cfg, st, nil)[4]
	text := allText(dns)
	if dns.ok || strings.Contains(text, "dns_records/a1") || !strings.Contains(text, "dns_records/a2") || !strings.Contains(text, "dns_records/a3") {
		t.Errorf("dns check:\n%s", text)
	}
}

func TestCheckAcceptsTheWorkerAppRecordsOfTheCatalog(t *testing.T) {
	cfg := mustConfig(t)
	st := goodState(cfg)
	st.DNS = append(st.DNS,
		liveRecord{"w1", dnsRecord{"AAAA", "example.com", "100::", true}},         // a custom domain's record, beside the SPF TXT
		liveRecord{"w2", dnsRecord{"A", "WWW.example.com", "192.0.2.1", true}},    // a redirect source, any type
		liveRecord{"w3", dnsRecord{"AAAA", "other.example.com", "100::", true}},   // not in the catalog
		liveRecord{"w4", dnsRecord{"AAAA", "static.example.com", "100::", false}}, // in the catalog, but not proxied
	)
	apps := map[string]string{"example.com": "site", "www.example.com": "site", "static.example.com": "site"}
	dns := checkCloudflare(cfg, st, apps)[4]
	text := allText(dns)
	if dns.ok || strings.Contains(text, "dns_records/w1") || strings.Contains(text, "dns_records/w2") ||
		!strings.Contains(text, "dns_records/w3") || !strings.Contains(text, "dns_records/w4") {
		t.Errorf("dns check:\n%s", text)
	}
	st.DNS = st.DNS[:5]
	dns = checkCloudflare(cfg, st, apps)[4]
	if !dns.ok || !strings.Contains(allText(dns), "2 Worker app record(s): example.com, www.example.com") {
		t.Errorf("dns check:\n%s", allText(dns))
	}
}

func TestCheckAcceptsAnAPIHostnameOnlyAsACNAMEToTheTunnel(t *testing.T) {
	cfg := mustConfig(t)
	hosts := map[string]string{"api.example.com": ""}
	for name, c := range map[string]struct {
		record dnsRecord
		ok     bool
	}{
		"the tunnel":     {dnsRecord{"CNAME", "api.example.com", "tun-1.cfargotunnel.com", true}, true},
		"other case":     {dnsRecord{"CNAME", "API.example.com", "tun-1.cfargotunnel.com.", true}, true},
		"not proxied":    {dnsRecord{"CNAME", "api.example.com", "tun-1.cfargotunnel.com", false}, false},
		"another tunnel": {dnsRecord{"CNAME", "api.example.com", "tun-9.cfargotunnel.com", true}, false},
		"an address":     {dnsRecord{"A", "api.example.com", "192.0.2.1", true}, false},
		"another name":   {dnsRecord{"CNAME", "api2.example.com", "tun-1.cfargotunnel.com", true}, false},
	} {
		st := goodState(cfg)
		st.DNS = append(st.DNS, liveRecord{"api1", c.record})
		if dns := checkCloudflare(cfg, st, hosts)[4]; dns.ok != c.ok {
			t.Errorf("%s: ok = %v\n%s", name, dns.ok, allText(dns))
		}
	}

	st := goodState(cfg)
	st.Routes = []workerRoute{{ID: "rt1", Pattern: "api.example.com/*", Script: "site"}}
	if routes := checkCloudflare(cfg, st, hosts)[5]; routes.ok || !strings.Contains(allText(routes), "takes over api.example.com") {
		t.Errorf("routes check:\n%s", allText(routes))
	}
	st.Routes[0].Script = "" // Workers disabled there: the tunnel still answers
	if routes := checkCloudflare(cfg, st, hosts)[5]; !routes.ok {
		t.Errorf("routes check:\n%s", allText(routes))
	}
}

func TestCheckOutputIsIdenticalForIdenticalState(t *testing.T) {
	cfg := mustConfig(t)
	a, b := goodState(cfg), goodState(cfg)
	extra := []liveRecord{
		{"z1", dnsRecord{"A", "z.example.com", "1.1.1.1", false}},
		{"a1", dnsRecord{"A", "a.example.com", "2.2.2.2", false}},
		{"m1", dnsRecord{"AAAA", "m.example.com", "::1", true}},
	}
	a.DNS = append(a.DNS, extra...)
	b.DNS = append(b.DNS, extra[2], extra[0], extra[1])
	b.DNS[0], b.DNS[1] = b.DNS[1], b.DNS[0]
	a.Tunnels = append(a.Tunnels, cfTunnel{ID: "tun-0", Name: "portfolio"})
	b.Tunnels = []cfTunnel{{ID: "tun-0", Name: "portfolio"}, b.Tunnels[0]}
	render := func(st cfState) string {
		var sb strings.Builder
		for _, r := range checkCloudflare(cfg, st, nil) {
			sb.WriteString(allText(r) + "\n")
		}
		return sb.String()
	}
	if render(a) != render(b) {
		t.Errorf("order changed the output:\n%s\n---\n%s", render(a), render(b))
	}
	if !strings.Contains(render(a), "a.example.com") || strings.Index(render(a), "a.example.com") > strings.Index(render(a), "z.example.com") {
		t.Errorf("records are not sorted by name:\n%s", render(a))
	}
}

func TestPlan(t *testing.T) {
	cfg := mustConfig(t)
	kinds := func(as []cfAction) []cfActionKind {
		var out []cfActionKind
		for _, a := range as {
			out = append(out, a.Kind)
		}
		return out
	}
	st := goodState(cfg)
	if as, err := planCloudflare(cfg, st); err != nil || len(as) != 0 {
		t.Errorf("converged: %v, %v", as, err)
	}

	st.Ingress = nil
	as, err := planCloudflare(cfg, st)
	if err != nil || len(as) != 1 || as[0].Kind != putIngress {
		t.Errorf("drift: %v, %v", as, err)
	}

	st = goodState(cfg)
	st.Tunnels, st.Ingress = nil, nil
	as, err = planCloudflare(cfg, st)
	if err != nil || len(as) != 2 || as[0].Kind != createTunnel || as[1].Kind != putIngress {
		t.Errorf("no tunnel: %v, %v", kinds(as), err)
	}

	st = goodState(cfg)
	st.Tunnels = append(st.Tunnels, cfTunnel{ID: "tun-2", Name: "portfolio"})
	if _, err := planCloudflare(cfg, st); err == nil {
		t.Error("two tunnels: want an error")
	}

	// Apply never plans DNS, Zero Trust or zone work.
	st = goodState(cfg)
	st.ZeroTrust, st.ZoneStatus, st.DNS = false, "pending", nil
	if as, err := planCloudflare(cfg, st); err != nil || len(as) != 0 {
		t.Errorf("non-tunnel drift planned %v, %v", as, err)
	}
}

func TestParseRejectsBadConfig(t *testing.T) {
	for name, yaml := range map[string]string{
		"unknown key":       testConfig + "extra: 1\n",
		"unknown nested":    strings.Replace(testConfig, "service: http_status:404", "service: http_status:404\n      bogus: x", 1),
		"no catch-all":      strings.Replace(testConfig, "    - service: http_status:404\n", "", 1),
		"catch-all first":   strings.Replace(testConfig, "- hostname: \"*.example.com\"\n      service: http://gateway:80\n    - service: http_status:404", "- service: http_status:404\n    - hostname: a.example.com\n      service: http://gateway:80", 1),
		"no account id":     strings.Replace(testConfig, "account_id: "+testAccount+"\n", "", 1),
		"no zone":           strings.Replace(testConfig, "zone: example.com\n", "", 1),
		"record off zone":   strings.Replace(testConfig, "name: send.example.com", "name: send.other.org", 1),
		"empty":             "",
		"missing tunnel":    "zone: example.com\n",
		"service is absent": strings.Replace(testConfig, "      service: http://gateway:80\n", "", 1),
	} {
		if _, err := parseCloudflareConfig([]byte(yaml)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestRepoConfigIsValid(t *testing.T) {
	b, err := os.ReadFile("../../" + cloudflareFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCloudflareConfig(b); err != nil {
		t.Error(err)
	}
}

// cfAccount is a fake Cloudflare account that matches testConfig, whose tunnel and ingress persist between runs.
type cfAccount struct {
	*fakeCF
	tunnel    bool
	ingress   string // the tunnel's configuration result; "" is none yet
	zeroTrust bool
	writes    []string
}

const liveDNS = `[{"id":"r1","type":"CNAME","name":"send.example.com","content":"send.mail.net","proxied":false},{"id":"r2","type":"TXT","name":"example.com","content":"\"v=spf1 -all\"","proxied":false},{"id":"r3","type":"TXT","name":"resend._domainkey.example.com","content":"p=MIGf","proxied":false}]`

const testTunnelJSON = `{"id":"tun-1","name":"portfolio","remote_config":true,"deleted_at":null}`

// fakeCloudflare is repo-less: a directory with cloudflare.yaml, CI off, and a fake API that grants every needed permission.
func fakeCloudflare(t *testing.T) *cfAccount {
	t.Helper()
	cfDir(t)
	a := &cfAccount{fakeCF: newFakeCF(t), zeroTrust: true}
	acct := "/accounts/" + testAccount
	a.grant(append(slices.Clone(cloudflareApplyNeeds), smokeCloudflareNeeds...))
	a.handle("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("name") != "example.com" || q.Get("account.id") != testAccount {
			t.Errorf("zone query = %s", r.URL.RawQuery)
		}
		a.reply(w, []cfZone{{ID: "zone1", Name: "example.com", Status: "active"}})
	})
	a.handle("GET "+acct+"/access/organizations", func(w http.ResponseWriter, r *http.Request) {
		if !a.zeroTrust {
			a.fail(w, 403, 9999, "access.api.error.not_enabled: Access is not enabled")
			return
		}
		a.reply(w, map[string]string{"name": "team"})
	})
	a.handle("GET "+acct+"/cfd_tunnel", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("name") != "portfolio" || q.Get("is_deleted") != "false" {
			t.Errorf("tunnel query = %s", r.URL.RawQuery)
		}
		var list []json.RawMessage
		if a.tunnel {
			list = append(list, json.RawMessage(testTunnelJSON), json.RawMessage(`{"id":"gone","name":"portfolio","deleted_at":"2025-01-01T00:00:00Z"}`))
		}
		a.replyInfo(w, list, resultInfo{Page: 1, TotalPages: 1})
	})
	a.handle("POST "+acct+"/cfd_tunnel", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.writes = append(a.writes, "create "+string(body))
		a.tunnel = true
		a.reply(w, map[string]string{"id": "tun-1", "name": "portfolio", "token": "SUPERSECRETTOKEN"})
	})
	a.handle("GET "+acct+"/cfd_tunnel/tun-1/configurations", func(w http.ResponseWriter, r *http.Request) {
		if a.ingress == "" {
			a.reply(w, map[string]any{"config": nil})
			return
		}
		a.reply(w, json.RawMessage(a.ingress))
	})
	a.handle("PUT "+acct+"/cfd_tunnel/tun-1/configurations", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.writes = append(a.writes, "put "+string(body))
		a.ingress = string(body)
		a.reply(w, map[string]any{})
	})
	a.handle("GET /zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		a.replyInfo(w, json.RawMessage(liveDNS), resultInfo{Page: 1, TotalPages: 1})
	})
	a.handle("GET /zones/zone1/workers/routes", func(w http.ResponseWriter, r *http.Request) {
		a.reply(w, []workerRoute{})
	})
	a.handle("GET "+acct+"/access/apps", func(w http.ResponseWriter, r *http.Request) {
		a.replyInfo(w, []accessApp{}, resultInfo{Page: 1, TotalPages: 1})
	})
	return a
}

func (a *cfAccount) converge() {
	a.tunnel = true
	a.ingress = `{"config":{"ingress":[{"hostname":"*.example.com","service":"http://gateway:80"},{"service":"http_status:404"}]}}`
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, err := r.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				done <- b.String()
				return
			}
		}
	}()
	fn()
	w.Close()
	os.Stderr = old
	return <-done
}

func TestCloudflareCheckExitsNonZeroOnAFail(t *testing.T) {
	a := fakeCloudflare(t)
	run := func() (string, error) {
		var err error
		giveToken(t, testToken)
		var out string
		stderr := captureStderr(t, func() { out = captureStdout(t, func() { err = dispatch([]string{"cloudflare-check"}) }) })
		noToken(t, out, stderr)
		return out, err
	}

	// No tunnel yet: FAIL, exit 1.
	out, err := run()
	var code exitCode
	if !errors.As(err, &code) || code != 1 {
		t.Fatalf("err = %v, want exit 1", err)
	}
	if !strings.Contains(out, "FAIL  tunnel: exactly one") || !strings.Contains(out, "PASS  zone: example.com is active") {
		t.Errorf("output:\n%s", out)
	}

	// Converged: exit 0.
	a.converge()
	if out, err := run(); err != nil {
		t.Errorf("converged account: %v\n%s", err, out)
	}
	if strings.Contains(a.callList(), "POST") || strings.Contains(a.callList(), "PUT") || len(a.writes) > 0 {
		t.Errorf("check wrote:\n%s", a.callList())
	}

	// Zero Trust disabled is a FAIL, and only that.
	a.zeroTrust = false
	out, err = run()
	if err == nil || strings.Count(out, "FAIL") != 1 || !strings.Contains(out, "FAIL  zero trust") {
		t.Errorf("zero trust off: %v\n%s", err, out)
	}
}

func TestCloudflareCheckNeedsOnlyReadPermissions(t *testing.T) {
	a := fakeCloudflare(t)
	a.grant(cloudflareCheckNeeds) // no Cloudflare Tunnel Write
	giveToken(t, testToken)
	var err error
	captureStderr(t, func() { captureStdout(t, func() { err = dispatch([]string{"cloudflare-check"}) }) })
	var code exitCode
	if !errors.As(err, &code) || code != 1 {
		t.Errorf("a read-only token: %v", err)
	}
	// ... while apply, which writes, refuses the same token before any account call.
	a.writes = nil
	giveToken(t, testToken)
	stderr := captureStderr(t, func() { err = dispatch([]string{"cloudflare-apply", "-y"}) })
	if err == nil || !strings.Contains(err.Error(), "Account › Cloudflare Tunnel › Edit") {
		t.Errorf("apply with a read-only token: %v\n%s", err, stderr)
	}
}

func TestCloudflareApplyCreatesTheTunnelThenConverges(t *testing.T) {
	a := fakeCloudflare(t)
	var err error
	stdout, stderr := "", ""
	giveToken(t, testToken)
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = dispatch([]string{"cloudflare-apply", "-y"}) })
	})
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, stderr)
	}
	want := []string{
		`create {"config_src":"cloudflare","name":"portfolio"}`,
		`put {"config":{"ingress":[{"hostname":"*.example.com","service":"http://gateway:80"},{"service":"http_status:404"}]}}`,
	}
	if strings.Join(a.writes, "\n") != strings.Join(want, "\n") {
		t.Errorf("writes:\n%s\nwant create then put-ingress:\n%s", strings.Join(a.writes, "\n"), strings.Join(want, "\n"))
	}
	noToken(t, stdout, stderr, strings.Join(a.writes, "\n"))
	if strings.Contains(a.callList()+stdout+stderr, "SUPERSECRETTOKEN") {
		t.Errorf("the tunnel token leaked:\n%s\n%s\n%s", a.callList(), stdout, stderr)
	}
	for _, mutating := range []string{"POST /zones", "DELETE", "POST /accounts/" + testAccount + "/access", "PUT /accounts/" + testAccount + "/access"} {
		if strings.Contains(a.callList(), mutating) {
			t.Errorf("apply called %q:\n%s", mutating, a.callList())
		}
	}

	// Second run: nothing differs, nothing is written.
	a.writes = nil
	giveToken(t, testToken)
	stderr = captureStderr(t, func() { err = dispatch([]string{"cloudflare-apply", "-y"}) })
	if err != nil {
		t.Fatalf("second apply: %v\n%s", err, stderr)
	}
	if !strings.Contains(strings.ToLower(stderr), "nothing to change") || len(a.writes) > 0 {
		t.Errorf("second run said:\n%s\nwrote %v", stderr, a.writes)
	}
}

func TestCloudflareApplyAsksBeforeWriting(t *testing.T) {
	a := fakeCloudflare(t)
	giveToken(t, testToken)
	// No terminal in tests, so confirm refuses and nothing is written.
	if err := dispatch([]string{"cloudflare-apply"}); err == nil {
		t.Fatal("want a refusal without -y or a terminal")
	}
	if len(a.writes) > 0 {
		t.Errorf("wrote without approval: %v", a.writes)
	}
}

func TestCloudflareCommandsRefuseInCI(t *testing.T) {
	a := fakeCloudflare(t)
	t.Setenv("CI", "true")
	for _, c := range []string{"cloudflare-check", "cloudflare-apply"} {
		giveToken(t, testToken)
		if err := dispatch([]string{c, "-y"}); err == nil {
			t.Errorf("%s ran in CI", c)
		}
	}
	if a.callList() != "" {
		t.Errorf("the API was called in CI:\n%s", a.callList())
	}
}

func TestFoundationNeedsExactlyOneTunnel(t *testing.T) {
	a := fakeCloudflare(t)
	c := newCFClient(testToken, mustConfig(t))
	if _, err := cloudflareFoundation(c, c.cfg); err == nil || !strings.Contains(err.Error(), "cloudflare-apply") {
		t.Errorf("no tunnel: %v", err)
	}
	a.tunnel = true
	f, err := cloudflareFoundation(c, c.cfg)
	want := foundation{AccountID: testAccount, ZoneID: "zone1", ZoneName: "example.com", TunnelID: "tun-1"}
	if err != nil || f != want {
		t.Errorf("foundation = %+v, %v", f, err)
	}
}

func TestReadStatePagesThroughTheDNSRecords(t *testing.T) {
	a := fakeCloudflare(t)
	a.converge()
	setVar(t, &pageSize, 2)
	var all []json.RawMessage
	json.Unmarshal([]byte(liveDNS), &all)
	a.handle("GET /zones/zone1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		lo, hi := (page-1)*2, min(page*2, len(all))
		a.replyInfo(w, all[lo:hi], resultInfo{Page: page, PerPage: 2, TotalPages: 2, TotalCount: 3})
	})
	cfg := mustConfig(t)
	st, err := readCloudflareState(newCFClient(testToken, cfg), cfg)
	if err != nil || len(st.DNS) != 3 {
		t.Fatalf("%d records, %v", len(st.DNS), err)
	}
	if f := failing(checkCloudflare(cfg, st, nil)); len(f) > 0 {
		t.Errorf("failing: %v", f)
	}
}

func TestCheckWorkerRoutes(t *testing.T) {
	cfg := mustConfig(t)
	hosts := map[string]string{"example.com": "site", "www.example.com": "site"}
	cases := []struct {
		name   string
		routes []workerRoute
		bad    bool
		text   []string
	}{
		{"exact host to another Worker", []workerRoute{{"r1", "example.com/*", "maintenance"}}, true,
			[]string{"route r1, pattern example.com/*, Worker maintenance, takes over example.com",
				"example.com > Workers Routes", "curl -X DELETE -H \"Authorization: Bearer $TOKEN\" https://api.cloudflare.com/client/v4/zones/zone1/workers/routes/r1"}},
		{"wildcard prefix", []workerRoute{{"r2", "*example.com/*", "maintenance"}}, true, []string{"takes over example.com, www.example.com"}},
		{"wildcard subdomain", []workerRoute{{"r3", "*.example.com/*", "maintenance"}}, true, []string{"takes over www.example.com"}},
		{"none route", []workerRoute{{"r4", "example.com/*", ""}}, true, []string{"(none: Workers disabled)"}},
		{"route to the right Worker", []workerRoute{{"r5", "*example.com/*", "site"}}, false, nil},
		{"unrelated host", []workerRoute{{"r6", "api.example.com/*", "maintenance"}, {"r7", "*.other.net/*", ""}}, false, nil},
		{"subdomain wildcard leaves the apex", []workerRoute{{"r8", "*.example.com/*", "site"}, {"r9", "x.*.example.com/*", "other"}}, false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := goodState(cfg)
			st.Routes = c.routes
			r := checkWorkerRoutes(cfg, st, hosts)
			text := strings.Join(r.lines, "\n")
			if r.ok == c.bad {
				t.Fatalf("ok = %v:\n%s", r.ok, text)
			}
			for _, want := range c.text {
				if !strings.Contains(text, want) {
					t.Errorf("output lacks %q:\n%s", want, text)
				}
			}
			if f := failing(checkCloudflare(cfg, st, hosts)); c.bad != (len(f) == 1 && strings.HasPrefix(f[0], "worker routes:")) {
				t.Errorf("failing = %v", f)
			}
		})
	}
}

func TestReadStateListsTheWorkerRoutes(t *testing.T) {
	a := fakeCloudflare(t)
	a.converge()
	a.handle("GET /zones/zone1/workers/routes", func(w http.ResponseWriter, r *http.Request) {
		a.reply(w, []workerRoute{{"r1", "example.com/*", "maintenance"}})
	})
	cfg := mustConfig(t)
	st, err := readCloudflareState(newCFClient(testToken, cfg), cfg)
	if err != nil || len(st.Routes) != 1 || st.Routes[0].Script != "maintenance" {
		t.Fatalf("routes %v, %v", st.Routes, err)
	}
}

func TestCloudflareCheckNeedsWorkersRoutesRead(t *testing.T) {
	if !slices.ContainsFunc(cloudflareCheckNeeds, func(n need) bool { return n.perm == permWorkersRoutesRead }) {
		t.Fatal("cloudflareCheckNeeds lacks Workers Routes Read")
	}
	if permWorkersRoutesRead.id != "2072033d694d415a936eaeb94e6405b8" || permWorkersRoutesRead.scope != zoneScope {
		t.Errorf("permission = %+v", permWorkersRoutesRead)
	}
}

func TestCheckFlagsTunnelCNAMEsWithoutAnAccessApp(t *testing.T) {
	cfg := mustConfig(t)
	cname := func(id, name string) liveRecord {
		return liveRecord{id, dnsRecord{"CNAME", name, "tun-1.cfargotunnel.com", true}}
	}
	cases := []struct {
		name   string
		access []string
		record liveRecord
		hosts  map[string]string
		want   string // "" means the dns check passes
	}{
		{"covered", []string{"echo.example.com"}, cname("c1", "echo.example.com"), nil, ""},
		{"covered, case differs", []string{"echo.example.com"}, cname("c1", "Echo.Example.com"), nil, ""},
		{"uncovered", []string{"other.example.com"}, cname("c2", "echo.example.com"), nil, "public: CNAME echo.example.com -> tun-1.cfargotunnel.com (proxied) is reachable through the tunnel and no Access app covers it\n    delete record c2 in the dashboard"},
		{"no Access apps", nil, cname("c2", "echo.example.com"), nil, "no Access app covers it"},
		{"wildcard Access", []string{"*.example.com"}, cname("c3", "echo.example.com"), nil, ""},
		{"wildcard covers one label", []string{"*.example.com"}, cname("c4", "a.b.example.com"), nil, "dns_records/c4"},
		{"wildcard is not the apex", []string{"*.example.com"}, cname("c5", "example.com"), nil, "dns_records/c5"},
		{"catalog hostname", nil, cname("c6", "echo.example.com"), map[string]string{"echo.example.com": "site"}, ""},
		{"smoke leftover, even with Access", []string{"echo-smoke.example.com"}, cname("c7", "echo-smoke.example.com"), nil, "leftover of infra smoke: CNAME echo-smoke.example.com"},
		{"smoke leftover, any case", []string{"*.example.com"}, cname("c8", "Echo-Smoke.Example.com"), nil, "leftover of infra smoke"},
		{"smoke leftover, any type", nil, liveRecord{"c9", dnsRecord{"A", "echo-smoke.example.com", "192.0.2.1", false}}, nil, "leftover of infra smoke"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := goodState(cfg)
			st.AccessHosts = c.access
			st.DNS = append(st.DNS, c.record)
			dns := checkCloudflare(cfg, st, c.hosts)[4]
			if c.want == "" {
				if !dns.ok {
					t.Errorf("dns check failed:\n%s", allText(dns))
				}
				return
			}
			if dns.ok || !strings.Contains(allText(dns), c.want) {
				t.Errorf("dns check (ok %v) lacks %q:\n%s", dns.ok, c.want, allText(dns))
			}
		})
	}
}

func TestAccessAppHosts(t *testing.T) {
	var apps []accessApp
	err := json.Unmarshal([]byte(`[
		{"type":"self_hosted","domain":"Echo.example.com/admin"},
		{"type":"self_hosted","domain":"a.example.com","self_hosted_domains":["b.example.com","https://c.example.com/","g.example.com/*"]},
		{"type":"self_hosted","destinations":[{"type":"public","uri":"d.example.com/p"},{"uri":"*.e.example.com"},{"type":"private","uri":"10.0.0.1"}]},
		{"type":"bookmark","domain":"f.example.com"}
	]`), &apps)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range apps {
		got = append(got, strings.Join(a.hosts(), ","))
	}
	want := []string{"", "a.example.com,b.example.com,c.example.com,g.example.com", "*.e.example.com", ""}
	if !slices.Equal(got, want) {
		t.Errorf("hosts = %q, want %q", got, want)
	}
}

func TestReadStateListsTheAccessApps(t *testing.T) {
	a := fakeCloudflare(t)
	a.converge()
	a.handle("GET /accounts/"+testAccount+"/access/apps", func(w http.ResponseWriter, r *http.Request) {
		a.replyInfo(w, json.RawMessage(`[{"type":"self_hosted","domain":"echo.example.com"},{"type":"self_hosted","destinations":[{"type":"public","uri":"*.example.com"}]}]`), resultInfo{Page: 1, TotalPages: 1})
	})
	cfg := mustConfig(t)
	st, err := readCloudflareState(newCFClient(testToken, cfg), cfg)
	if err != nil || !slices.Equal(st.AccessHosts, []string{"echo.example.com", "*.example.com"}) {
		t.Fatalf("access hosts %v, %v", st.AccessHosts, err)
	}
	a.handle("GET /accounts/"+testAccount+"/access/apps", func(w http.ResponseWriter, r *http.Request) {
		a.fail(w, 403, 10000, "Authentication error")
	})
	if _, err := readCloudflareState(newCFClient(testToken, cfg), cfg); err == nil || !strings.Contains(err.Error(), "Access: Apps and Policies Read") {
		t.Errorf("a token without Access read: %v", err)
	}
}

func TestCloudflareCheckNeedsAccessAppsRead(t *testing.T) {
	if !slices.ContainsFunc(cloudflareCheckNeeds, func(n need) bool { return n.perm == permAppsRead }) {
		t.Fatal("cloudflareCheckNeeds lacks Access: Apps and Policies Read")
	}
}
