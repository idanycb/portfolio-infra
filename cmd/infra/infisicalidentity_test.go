package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeMember struct{ id, name, role string }

// fakeProject serves the project lookup and its identity memberships, and counts the calls.
func fakeProject(t *testing.T, members ...fakeMember) (*infisical, *int) {
	t.Helper()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/api/v2/workspace/my-project":
			json.NewEncoder(w).Encode(map[string]any{"id": "proj-1"})
		case "/api/v2/workspace/proj-1/identity-memberships":
			var ms []map[string]any
			for _, m := range members {
				ms = append(ms, map[string]any{
					"identity": map[string]any{"id": m.id, "name": m.name},
					"roles":    []map[string]any{{"role": m.role}},
				})
			}
			json.NewEncoder(w).Encode(map[string]any{"identityMemberships": ms})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return &infisical{api: srv.URL, token: "user-token", client: srv.Client()}, &calls
}

// stubIdentityEnv fixes what the cluster binds and whether a terminal is attached; typed is what the operator types.
func stubIdentityEnv(t *testing.T, bound string, tty bool, typed string) {
	t.Helper()
	oldBound, oldTTY, oldIn := boundIdentityID, stdinIsTerminal, pickInput
	boundIdentityID = func() (string, bool) { return bound, bound != "" }
	stdinIsTerminal = func() bool { return tty }
	pickInput = strings.NewReader(typed)
	t.Cleanup(func() { boundIdentityID, stdinIsTerminal, pickInput = oldBound, oldTTY, oldIn })
}

func TestBoundIdentityWinsWithoutPrompting(t *testing.T) {
	inf, _ := fakeProject(t, fakeMember{"id-a", "alpha", "viewer"}, fakeMember{"id-b", "beta", "viewer"})
	stubIdentityEnv(t, "id-b", false, "")
	for _, choose := range []bool{true, false} {
		id, name, err := resolveIdentity(inf, "my-project", opts{}, choose)
		if err != nil || id != "id-b" || name != "beta" {
			t.Errorf("choose=%v: %q %q %v", choose, id, name, err)
		}
	}
}

func TestBoundIdentityNeedsNoMembership(t *testing.T) {
	inf, _ := fakeProject(t)
	stubIdentityEnv(t, "id-x", false, "")
	if id, _, err := resolveIdentity(inf, "my-project", opts{}, false); err != nil || id != "id-x" {
		t.Errorf("%q %v", id, err)
	}
}

func TestOneIdentityIsUsedWithYes(t *testing.T) {
	inf, _ := fakeProject(t, fakeMember{"id-a", "alpha", "viewer"})
	stubIdentityEnv(t, "", false, "")
	id, name, err := resolveIdentity(inf, "my-project", opts{yes: true}, true)
	if err != nil || id != "id-a" || name != "alpha" {
		t.Errorf("%q %q %v", id, name, err)
	}
}

func TestOneIdentityWithoutTerminalOrYesIsAnError(t *testing.T) {
	inf, _ := fakeProject(t, fakeMember{"id-a", "alpha", "viewer"})
	stubIdentityEnv(t, "", false, "")
	_, _, err := resolveIdentity(inf, "my-project", opts{}, true)
	if err == nil || !strings.Contains(err.Error(), "-y") {
		t.Errorf("err = %v", err)
	}
}

func TestSeveralIdentitiesWithoutTerminalListNames(t *testing.T) {
	inf, _ := fakeProject(t, fakeMember{"id-b", "beta", "viewer"}, fakeMember{"id-a", "alpha", "admin"})
	stubIdentityEnv(t, "", false, "1\n")
	for _, yes := range []bool{false, true} {
		_, _, err := resolveIdentity(inf, "my-project", opts{yes: yes}, true)
		if err == nil || !strings.Contains(err.Error(), "alpha") || !strings.Contains(err.Error(), "beta") || !strings.Contains(err.Error(), "terminal") {
			t.Errorf("yes=%v err = %v", yes, err)
		}
	}
}

func TestSeveralIdentitiesOnATerminalTakeTheTypedNumber(t *testing.T) {
	members := []fakeMember{{"id-b", "beta", "viewer"}, {"id-a", "alpha", "viewer"}}
	inf, _ := fakeProject(t, members...)
	stubIdentityEnv(t, "", true, "2\n")
	id, name, err := resolveIdentity(inf, "my-project", opts{}, true)
	if err != nil || id != "id-b" || name != "beta" { // sorted by name: 1 alpha, 2 beta
		t.Errorf("%q %q %v", id, name, err)
	}
	for _, typed := range []string{"3\n", "0\n", "alpha\n", ""} {
		stubIdentityEnv(t, "", true, typed)
		if _, _, err := resolveIdentity(inf, "my-project", opts{}, true); err == nil {
			t.Errorf("%q accepted", typed)
		}
	}
}

func TestNoIdentityTellsHowToCreateOne(t *testing.T) {
	inf, _ := fakeProject(t)
	stubIdentityEnv(t, "", true, "")
	_, _, err := resolveIdentity(inf, "my-project", opts{yes: true}, true)
	if err == nil || !strings.Contains(err.Error(), "Machine Identities") || !strings.Contains(err.Error(), "Viewer") {
		t.Errorf("err = %v", err)
	}
}

func TestReadOnlyCommandsNeverPromptOrListTheProject(t *testing.T) {
	inf, calls := fakeProject(t, fakeMember{"id-a", "alpha", "viewer"})
	stubIdentityEnv(t, "", true, "1\n")
	_, _, err := resolveIdentity(inf, "my-project", opts{}, false)
	if err == nil || !strings.Contains(err.Error(), "infra cluster-bootstrap first") {
		t.Errorf("err = %v", err)
	}
	if *calls != 0 {
		t.Errorf("made %d Infisical calls", *calls)
	}
	if pickInput.(*strings.Reader).Len() != len("1\n") {
		t.Error("read the operator's input")
	}
}
