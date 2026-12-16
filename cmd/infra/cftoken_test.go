package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fakeCF = `#!/bin/sh
echo "cf $*" >> "$CALLS"
case "$*" in
  "accounts tokens permission-groups list") echo '[{"id":"g-tunnel","name":"Cloudflare Tunnel Write"},{"id":"g-access","name":"Access: Apps and Policies Write"},{"id":"g-zone","name":"Zone Read"},{"id":"g-dns","name":"DNS Write"},{"id":"g-waf","name":"Zone WAF Write"}]' ;;
  "accounts tokens list"*) echo '{"result":[{"id":"old1","name":"github-ci-cloudflare-20250101T000000Z"},{"id":"keep","name":"someone-else"}]}' ;;
  "accounts tokens create"*) echo '{"id":"new1","name":"x","value":"s3cret"}' ;;
  "accounts tokens delete"*) ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

const fakeGH = `#!/bin/sh
echo "gh $*" >> "$CALLS"
case "$*" in
  "repo view"*) echo "owner/repo" ;;
  "api repos/owner/repo/environments/production") echo '{}' ;;
  "secret set"*) cat > "$SECRET"; [ -z "$FAIL_SECRET" ] || exit 1 ;;
  "variable set"*) ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func fakeFoundation() (foundation, error) {
	return foundation{AccountID: "acct", ZoneID: "zone123", ZoneName: "example.com", TunnelID: "tun-1"}, nil
}

func run() error { return cloudflareCIToken(true, fakeFoundation) }

func setup(t *testing.T) (calls, secret string) {
	t.Helper()
	bin := t.TempDir()
	for name, body := range map[string]string{"cf": fakeCF, "gh": fakeGH} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	calls, secret = filepath.Join(bin, "calls"), filepath.Join(bin, "secret")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	t.Setenv("SECRET", secret)
	t.Setenv("CI", "")
	return calls, secret
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotatesToken(t *testing.T) {
	calls, secret := setup(t)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if got := read(t, secret); got != "s3cret" {
		t.Errorf("stored secret = %q, want the new token value", got)
	}
	log := read(t, calls)
	for _, want := range []string{
		`"permission_groups":[{"id":"g-access"}],"resources":{"com.cloudflare.api.account.acct":"*"}`,
		`"permission_groups":[{"id":"g-zone"},{"id":"g-dns"},{"id":"g-waf"}],"resources":{"com.cloudflare.api.account.zone.zone123":"*"}`,
		"gh secret set CLOUDFLARE_API_TOKEN --env production --repo owner/repo",
		"gh variable set CLOUDFLARE_ACCOUNT_ID --env production --repo owner/repo --body acct",
		"gh variable set CLOUDFLARE_ZONE_ID --env production --repo owner/repo --body zone123",
		"gh variable set CLOUDFLARE_TUNNEL_ID --env production --repo owner/repo --body tun-1",
		"cf accounts tokens delete old1 --force",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing call %q in:\n%s", want, log)
		}
	}
	for _, bad := range []string{"g-tunnel", "delete keep", "delete new1", "s3cret"} {
		if strings.Contains(log, bad) {
			t.Errorf("unexpected %q in calls:\n%s", bad, log)
		}
	}
}

func TestDeletesNewTokenWhenSecretFails(t *testing.T) {
	calls, _ := setup(t)
	t.Setenv("FAIL_SECRET", "1")
	if err := run(); err == nil {
		t.Fatal("want an error when the secret cannot be stored")
	}
	log := read(t, calls)
	if !strings.Contains(log, "cf accounts tokens delete new1 --force") {
		t.Errorf("new token not rolled back:\n%s", log)
	}
	if strings.Contains(log, "delete old1") {
		t.Errorf("old token deleted although the new one never reached GitHub:\n%s", log)
	}
}

func TestRefusesInCI(t *testing.T) {
	calls, _ := setup(t)
	t.Setenv("CI", "true")
	if err := run(); err == nil {
		t.Fatal("want a refusal in CI")
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("cf or gh was called in CI:\n%s", read(t, calls))
	}
}

func TestStopsBeforeAnyCallWhenTheLookupFails(t *testing.T) {
	calls, _ := setup(t)
	err := cloudflareCIToken(true, func() (foundation, error) { return foundation{}, errors.New("no tunnel") })
	if err == nil || !strings.Contains(err.Error(), "no tunnel") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("cf or gh was called without IDs:\n%s", read(t, calls))
	}
}
