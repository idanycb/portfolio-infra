package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testConfig = `zone: example.com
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
		ZoneID: "zone1", AccountID: "acct", ZoneStatus: "active", ZeroTrust: true,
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
	rs := checkCloudflare(cfg, goodState(cfg))
	if len(rs) != 5 {
		t.Fatalf("got %d checks, want 5", len(rs))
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
		}, []string{"dns:"}, "cf dns records delete old9 --zone example.com --force"},
		{"declared record missing", func(st *cfState) { st.DNS = st.DNS[:2] }, []string{"dns:"}, "missing: TXT resend._domainkey.example.com"},
		{"proxied differs", func(st *cfState) { st.DNS[0].Proxied = true }, []string{"dns:"}, "missing: CNAME send.example.com"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := goodState(cfg)
			c.mutate(&st)
			rs := checkCloudflare(cfg, st)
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
	st.DNS = append(st.DNS,
		liveRecord{"a1", dnsRecord{"CNAME", "echo.example.com", "tun-1.cfargotunnel.com", true}},
		liveRecord{"a2", dnsRecord{"CNAME", "bad.example.com", "tun-1.cfargotunnel.com", false}},  // not proxied
		liveRecord{"a3", dnsRecord{"CNAME", "other.example.com", "tun-9.cfargotunnel.com", true}}, // another tunnel
	)
	dns := checkCloudflare(cfg, st)[4]
	text := allText(dns)
	if dns.ok || strings.Contains(text, "delete a1") || !strings.Contains(text, "delete a2") || !strings.Contains(text, "delete a3") {
		t.Errorf("dns check:\n%s", text)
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
		for _, r := range checkCloudflare(cfg, st) {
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

func TestParseTunnelToken(t *testing.T) {
	for in, want := range map[string]string{
		"eyJhIjoiYiJ9\n":            "eyJhIjoiYiJ9",
		`"eyJhIjoiYiJ9"` + "\n":     "eyJhIjoiYiJ9",
		`{"result":"eyJhIjoiYiJ9"}`: "eyJhIjoiYiJ9",
	} {
		if got, err := parseTunnelToken(in); err != nil || got != want {
			t.Errorf("parseTunnelToken(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := parseTunnelToken(`""`); err == nil {
		t.Error("empty token accepted")
	}
}

// A fake cf whose tunnel and ingress persist in $STATE between runs.
const statefulCF = `#!/bin/sh
echo "cf $*" >> "$CALLS"
case "$*" in
  "zones list --name example.com") echo '[{"id":"zone1","name":"example.com","status":"active","account":{"id":"acct"}}]' ;;
  "zero-trust organization get")
    if [ -n "$ZT_OFF" ]; then echo "[9999] access.api.error.not_enabled: Access is not enabled" >&2; exit 1; fi
    echo '{"name":"team"}' ;;
  "tunnels list "*)
    if [ -f "$STATE/tunnel" ]; then echo '[{"id":"tun-1","name":"portfolio","remote_config":true,"deleted_at":null},{"id":"gone","name":"portfolio","deleted_at":"2025-01-01T00:00:00Z"}]'; else echo '[]'; fi ;;
  "tunnels create --body "*) touch "$STATE/tunnel"; echo '{"id":"tun-1","name":"portfolio","token":"SUPERSECRETTOKEN"}' ;;
  "tunnels config get tun-1") if [ -f "$STATE/ingress" ]; then cat "$STATE/ingress"; else echo '{"config":null}'; fi ;;
  "tunnels config update tun-1 --body "*) printf '%s' "$6" > "$STATE/ingress"; echo '{}' ;;
  "tunnels token get tun-1") echo '"SUPERSECRETTOKEN"' ;;
  "dns records list --zone zone1 --per-page 1000")
    echo '[{"id":"r1","type":"CNAME","name":"send.example.com","content":"send.mail.net","proxied":false},{"id":"r2","type":"TXT","name":"example.com","content":"\"v=spf1 -all\"","proxied":false},{"id":"r3","type":"TXT","name":"resend._domainkey.example.com","content":"p=MIGf","proxied":false}]' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func fakeCloudflare(t *testing.T) (calls string) {
	t.Helper()
	dir, bin := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dir, cloudflareFile), []byte(testConfig), 0o644)
	os.WriteFile(filepath.Join(bin, "cf"), []byte(statefulCF), 0o755)
	t.Chdir(dir)
	calls = filepath.Join(bin, "calls")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	t.Setenv("STATE", bin)
	t.Setenv("CI", "")
	t.Setenv("ZT_OFF", "")
	return calls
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
	fakeCloudflare(t)
	run := func() (string, error) {
		var err error
		out := captureStdout(t, func() { err = dispatch([]string{"cloudflare-check"}) })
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
	os.WriteFile(os.Getenv("STATE")+"/tunnel", nil, 0o644)
	os.WriteFile(os.Getenv("STATE")+"/ingress", []byte(`{"config":{"ingress":[{"hostname":"*.example.com","service":"http://gateway:80"},{"service":"http_status:404"}]}}`), 0o644)
	if out, err := run(); err != nil {
		t.Errorf("converged account: %v\n%s", err, out)
	}

	// Zero Trust disabled is a FAIL, and only that.
	t.Setenv("ZT_OFF", "1")
	out, err = run()
	if err == nil || strings.Count(out, "FAIL") != 1 || !strings.Contains(out, "FAIL  zero trust") {
		t.Errorf("zero trust off: %v\n%s", err, out)
	}
}

func TestCloudflareApplyCreatesTheTunnelThenConverges(t *testing.T) {
	calls := fakeCloudflare(t)
	var err error
	stdout, stderr := "", ""
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = dispatch([]string{"cloudflare-apply", "-y"}) })
	})
	if err != nil {
		t.Fatalf("apply: %v\n%s", err, stderr)
	}
	log := readFile(t, calls)
	create := strings.Index(log, `cf tunnels create --body {"config_src":"cloudflare","name":"portfolio"}`)
	put := strings.Index(log, `cf tunnels config update tun-1 --body {"config":{"ingress":[{"hostname":"*.example.com","service":"http://gateway:80"},{"service":"http_status:404"}]}}`)
	if create < 0 || put < 0 || create > put {
		t.Errorf("want create then put-ingress:\n%s", log)
	}
	if strings.Contains(log+stdout+stderr, "SUPERSECRETTOKEN") {
		t.Errorf("the tunnel token leaked:\n%s\n%s\n%s", log, stdout, stderr)
	}
	for _, mutating := range []string{"dns records create", "dns records delete", "zero-trust access"} {
		if strings.Contains(log, mutating) {
			t.Errorf("apply ran %q:\n%s", mutating, log)
		}
	}

	// Second run: nothing differs, nothing is written.
	os.Remove(calls)
	stderr = captureStderr(t, func() { err = dispatch([]string{"cloudflare-apply", "-y"}) })
	if err != nil {
		t.Fatalf("second apply: %v\n%s", err, stderr)
	}
	if !strings.Contains(strings.ToLower(stderr), "nothing to change") {
		t.Errorf("second run said:\n%s", stderr)
	}
	if log := readFile(t, calls); strings.Contains(log, "tunnels create") || strings.Contains(log, "config update") {
		t.Errorf("second run wrote:\n%s", log)
	}
}

func TestCloudflareApplyAsksBeforeWriting(t *testing.T) {
	calls := fakeCloudflare(t)
	// No terminal in tests, so confirm refuses and nothing is written.
	if err := dispatch([]string{"cloudflare-apply"}); err == nil {
		t.Fatal("want a refusal without -y or a terminal")
	}
	if log := readFile(t, calls); strings.Contains(log, "tunnels create") || strings.Contains(log, "config update") {
		t.Errorf("wrote without approval:\n%s", log)
	}
}

func TestCloudflareCommandsRefuseInCI(t *testing.T) {
	calls := fakeCloudflare(t)
	t.Setenv("CI", "true")
	for _, c := range []string{"cloudflare-check", "cloudflare-apply"} {
		if err := dispatch([]string{c, "-y"}); err == nil {
			t.Errorf("%s ran in CI", c)
		}
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("cf ran in CI:\n%s", readFile(t, calls))
	}
}

func TestFoundationNeedsExactlyOneTunnel(t *testing.T) {
	fakeCloudflare(t)
	if _, err := cloudflareFoundation(); err == nil || !strings.Contains(err.Error(), "cloudflare-apply") {
		t.Errorf("no tunnel: %v", err)
	}
	os.WriteFile(os.Getenv("STATE")+"/tunnel", nil, 0o644)
	f, err := cloudflareFoundation()
	want := foundation{AccountID: "acct", ZoneID: "zone1", ZoneName: "example.com", TunnelID: "tun-1"}
	if err != nil || f != want {
		t.Errorf("foundation = %+v, %v", f, err)
	}
	tok, err := cloudflareTunnelToken()
	if err != nil || tok != "SUPERSECRETTOKEN" {
		t.Errorf("token = %q, %v", tok, err)
	}
}
