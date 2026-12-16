package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fake docker. A push prints the digest line the real one does; the login password lands in $STATE/login.
const fakeDocker = `#!/bin/sh
echo "docker $*" >> "$CALLS"
case "$1" in
  login) cat > "$STATE/login" ;;
  build) ;;
  push)
    case "$2" in
      *tunnel-rotate*) d=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
      *) d=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb ;;
    esac
    echo "The push refers to repository [${2%:*}]"
    [ -f "$STATE/no-digest" ] || echo "20261216-000000: digest: sha256:$d size: 1234" ;;
  logout) ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func pushRepo(t *testing.T) (calls, state string) {
	t.Helper()
	calls, state = tunnelRepo(t)
	os.WriteFile(filepath.Join(filepath.Dir(calls), "docker"), []byte(fakeDocker), 0o755)
	return calls, state
}

func TestFunctionsPushBuildsForArmPushesWithTheSessionTokenAndPrintsDigestRefs(t *testing.T) {
	calls, state := pushRepo(t)
	var err error
	out := captureStdout(t, func() { err = dispatch([]string{"functions-push"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"rotate_image": "eu-frankfurt-1.ocir.io/ns1/tunnel-rotate@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`,
		`"token_image": "eu-frankfurt-1.ocir.io/ns1/tunnel-token@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %s:\n%s", want, out)
		}
	}
	log := readFile(t, calls)
	for _, want := range []string{
		"docker login -u BEARER_TOKEN --password-stdin eu-frankfurt-1.ocir.io",
		"docker build --platform linux/arm64 --build-arg FUNCTION=tunnel-rotate -t eu-frankfurt-1.ocir.io/ns1/tunnel-rotate:",
		"docker build --platform linux/arm64 --build-arg FUNCTION=tunnel-token -t eu-frankfurt-1.ocir.io/ns1/tunnel-token:",
		"https://eu-frankfurt-1.ocir.io/20180419/docker/token",
		"docker logout eu-frankfurt-1.ocir.io",
		"artifacts container repository create --compartment-id ocid1.compartment.tunnel --display-name tunnel-rotate --is-public false",
		"artifacts container repository create --compartment-id ocid1.compartment.delivery --display-name tunnel-token --is-public false",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("calls lack %q:\n%s", want, log)
		}
	}
	if got := readFile(t, filepath.Join(state, "login")); got != "REGTOKEN" || strings.Contains(log, "REGTOKEN") {
		t.Errorf("the registry token must reach docker over stdin only (stdin %q, in calls: %v)", got, strings.Contains(log, "REGTOKEN"))
	}
}

func TestFunctionsPushKeepsRepositoriesThatExist(t *testing.T) {
	calls, state := pushRepo(t)
	os.WriteFile(filepath.Join(state, "repo-tunnel-rotate"), nil, 0o644)
	captureStdout(t, func() {
		if err := dispatch([]string{"functions-push"}); err != nil {
			t.Fatal(err)
		}
	})
	log := readFile(t, calls)
	if strings.Contains(log, "repository create --compartment-id ocid1.compartment.tunnel") || !strings.Contains(log, "--display-name tunnel-token") {
		t.Errorf("want only the missing repository created:\n%s", log)
	}
}

func TestFunctionsPushStopsBeforeBuildingWhenOCIRRefusesTheToken(t *testing.T) {
	calls, state := pushRepo(t)
	os.WriteFile(filepath.Join(state, "ocir-denied"), nil, 0o644)
	if err := dispatch([]string{"functions-push"}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("err = %v", err)
	}
	if log := readFile(t, calls); strings.Contains("\n"+log, "\ndocker ") {
		t.Errorf("docker ran without a registry token:\n%s", log)
	}
}

func TestFunctionsPushNeedsADigestAndRefusesInCI(t *testing.T) {
	calls, state := pushRepo(t)
	os.WriteFile(filepath.Join(state, "no-digest"), nil, 0o644)
	var err error
	captureStdout(t, func() { err = dispatch([]string{"functions-push"}) })
	if err == nil || !strings.Contains(err.Error(), "no digest") {
		t.Errorf("err = %v", err)
	}
	os.Remove(calls)
	t.Setenv("CI", "true")
	if err := dispatch([]string{"functions-push"}); err == nil {
		t.Error("ran in CI")
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("tools ran in CI:\n%s", readFile(t, calls))
	}
}
