package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeConnectorsCF answers `cf tunnels connections list` with $CONNECTORS and records the call.
func fakeConnectorsCF(t *testing.T, connectors string) (calls string) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
echo "cf $*" >> "$CALLS"
case "$*" in
  "tunnels connections list --tunnel-id tun-1") printf '%s' "$CONNECTORS" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`
	os.WriteFile(filepath.Join(bin, "cf"), []byte(script), 0o755)
	calls = filepath.Join(bin, "calls")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	t.Setenv("CONNECTORS", connectors)
	return calls
}

func TestSmokeConnectorsPassWhenAllComeFromTheNAT(t *testing.T) {
	calls := fakeConnectorsCF(t, `[{"id":"a","conns":[{"client_id":"a","origin_ip":"203.0.113.10"},{"client_id":"a","origin_ip":"203.0.113.10"}]},{"id":"b","conns":[{"client_id":"b","origin_ip":"203.0.113.10"}]}]`)
	r := connectorsFromNAT(cfCLI{accountID: "acct"}, "tun-1", "203.0.113.10")
	if !r.ok || !strings.Contains(strings.Join(r.lines, "\n"), "2 connector(s)") {
		t.Fatalf("%+v", r)
	}
	if got := readFile(t, calls); !strings.Contains(got, "cf tunnels connections list --tunnel-id tun-1") {
		t.Errorf("calls:\n%s", got)
	}
}

func TestSmokeConnectorsFailOnAForeignIP(t *testing.T) {
	fakeConnectorsCF(t, `{"result":[{"id":"a","conns":[{"client_id":"a","origin_ip":"203.0.113.10"}]},{"id":"x","conns":[{"client_id":"x","origin_ip":"203.0.113.9"}]}]}`)
	r := connectorsFromNAT(cfCLI{accountID: "acct"}, "tun-1", "203.0.113.10")
	out := strings.Join(r.lines, "\n")
	if r.ok || !strings.Contains(out, "connector x connects from 203.0.113.9") || strings.Contains(out, "connector a ") {
		t.Fatalf("%+v", r)
	}
}

func TestSmokeConnectorsWithNoneConnectedPass(t *testing.T) {
	fakeConnectorsCF(t, `[]`)
	if r := connectorsFromNAT(cfCLI{accountID: "acct"}, "tun-1", "203.0.113.10"); !r.ok {
		t.Fatalf("%+v", r)
	}
}

func TestSmokeConnectorsFailWhenCFFailsOrTheNATIPIsBad(t *testing.T) {
	fakeConnectorsCF(t, `[]`)
	if r := connectorsFromNAT(cfCLI{accountID: "acct"}, "other-tunnel", "203.0.113.10"); r.ok {
		t.Error("a cf failure passed")
	}
	if r := connectorsFromNAT(cfCLI{accountID: "acct"}, "tun-1", "not-an-ip"); r.ok {
		t.Error("a bad NAT IP passed")
	}
}
