package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeCIGH keeps the lock, the environment and its branch policies as files in $STATE.
const fakeCIGH = `#!/bin/sh
echo "gh $*" >> "$CALLS"
lock="$STATE/lock"
case "$*" in
  "auth status") ;;
  "repo view"*) echo "owner/repo" ;;
  "api repos/owner/repo --jq .id") echo 42 ;;
  "api --method POST repos/owner/repo/actions/variables "*)
    [ -e "$lock" ] && { echo "HTTP 409: Already exists" >&2; exit 1; }
    for a in "$@"; do case "$a" in value=*) echo "${a#value=}" > "$lock" ;; esac; done ;;
  "api --method PATCH repos/owner/repo/actions/variables/OCI_CREDENTIAL_ROTATION_LOCK"*)
    for a in "$@"; do case "$a" in value=*) echo "${a#value=}" > "$lock" ;; esac; done ;;
  "api --method DELETE repos/owner/repo/actions/variables/OCI_CREDENTIAL_ROTATION_LOCK"*) rm -f "$lock" ;;
  "api repos/owner/repo/actions/variables/OCI_CREDENTIAL_ROTATION_LOCK --jq .value")
    [ -e "$lock" ] || { echo "HTTP 404" >&2; exit 1; }; cat "$lock" ;;
  "api --paginate --slurp repos/owner/repo/environments?per_page=100")
    if [ -e "$STATE/env" ]; then echo '[{"total_count":1,"environments":[{"name":"maintenance"}]}]'
    else echo '[{"total_count":0,"environments":[]}]'; fi ;;
  "api --method PUT repos/owner/repo/environments/maintenance"*) cat > "$STATE/env" ;;
  "api --method POST repos/owner/repo/environments/maintenance/deployment-branch-policies"*)
    [ -z "$FAIL_POLICY" ] || exit 1; echo main >> "$STATE/policies" ;;
  "api repos/owner/repo/environments/maintenance")
    echo '{"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false},"protection_rules":[{"type":"branch_policy"}'"$RULES"']}' ;;
  "api --paginate --slurp repos/owner/repo/environments/maintenance/deployment-branch-policies?per_page=100")
    n=0; p=""
    if [ -e "$STATE/policies" ]; then
      while read -r b; do n=$((n+1)); p="$p${p:+,}{\"type\":\"branch\",\"name\":\"$b\"}"; done < "$STATE/policies"
    fi
    echo "[{\"total_count\":$n,\"branch_policies\":[$p]}]" ;;
  "variable set"*) ;;
  "secret set"*) cat > /dev/null ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

// fakeCIOCI serves the bootstrap stack's github_ci output.
const fakeCIOCI = `#!/bin/sh
echo "oci $* PASS=${OCI_CLI_PASSPHRASE:-}" >> "$CALLS"
case "$*" in
  *"session validate"*) ;;
  *"identity-domains apps list"*) echo "{\"data\":{\"resources\":[$(cat "$STATE/apps")]}}" ;;
  *"identity-domains app create"*) echo '{"data":{"id":"new-id","name":"new-client","client-secret":"s3cret"}}' ;;
  *"identity-propagation-trust get"*) echo '{"etag":"e1","data":{"oauth-clients":["old-client","other-client"]}}' ;;
  *"identity-propagation-trust patch"*|*"app-status-changer put"*|*"identity-domains app delete"*) ;;
  *"resource-manager stack list"*) echo '{"data":[{"id":"stk"}]}' ;;
  *"get-stack-tf-state"*)
    while [ $# -gt 0 ]; do [ "$1" = --file ] && f="$2"; shift; done
    echo '{"outputs":{"github_ci":{"value":{"repository_id":"42","domain_url":"https://idcs","trust_id":"t1","environment":"maintenance","branch":"main","audience":"a","resource_type":"r","tenancy_ocid":"ten","region":"eu-frankfurt-1"}}}}' > "$f" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

func ciRepo(t *testing.T) (state string) {
	t.Helper()
	repo(t)
	bin := t.TempDir()
	state = t.TempDir()
	os.WriteFile(filepath.Join(bin, "gh"), []byte(fakeCIGH), 0o755)
	os.WriteFile(filepath.Join(bin, "oci"), []byte(fakeCIOCI), 0o755)
	os.WriteFile("oci-config", []byte("[DEFAULT]\ntenancy = ocid1.tenancy.x\nregion = eu-frankfurt-1\n"), 0o600)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STATE", state)
	t.Setenv("FAIL_POLICY", "")
	t.Setenv("RULES", "")
	return state
}

func holdLock(t *testing.T, state string, since time.Time) string {
	t.Helper()
	v := since.UTC().Format(time.RFC3339)
	os.WriteFile(filepath.Join(state, "lock"), []byte(v+"\n"), 0o644)
	return v
}

func TestStaleLockIsTakenOverAndReleased(t *testing.T) {
	state := ciRepo(t)
	holdLock(t, state, time.Now().Add(-2*time.Hour))
	if err := dispatch([]string{"setup-ci", "-y"}); err != nil {
		t.Fatalf("setup-ci with a stale lock: %v", err)
	}
	if _, err := os.Stat(filepath.Join(state, "lock")); err == nil {
		t.Error("the lock is still held after the run")
	}
}

func TestRecentLockStillBlocks(t *testing.T) {
	state := ciRepo(t)
	held := holdLock(t, state, time.Now().Add(-time.Minute))
	if err := dispatch([]string{"setup-ci", "-y"}); err == nil {
		t.Fatal("setup-ci ran while another run holds the lock")
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(state, "lock"))); got != held {
		t.Errorf("lock = %q, want the other run's %q untouched", got, held)
	}
}

func TestHalfCreatedEnvironmentIsRepaired(t *testing.T) {
	state := ciRepo(t)
	t.Setenv("FAIL_POLICY", "1")
	if err := dispatch([]string{"setup-ci", "-y"}); err == nil {
		t.Fatal("first run should fail when the branch policy cannot be added")
	}
	t.Setenv("FAIL_POLICY", "")
	if err := dispatch([]string{"setup-ci", "-y"}); err != nil {
		t.Fatalf("rerun after a half-created environment: %v", err)
	}
	if got := readFile(t, filepath.Join(state, "policies")); got != "main\n" {
		t.Errorf("branch policies = %q, want exactly main", got)
	}
}

func TestEnvironmentIsCreatedWithoutReviewers(t *testing.T) {
	state := ciRepo(t)
	if err := dispatch([]string{"setup-ci", "-y"}); err != nil {
		t.Fatal(err)
	}
	want := `{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}`
	if got := readFile(t, filepath.Join(state, "env")); got != want {
		t.Errorf("created the environment with %s, want %s", got, want)
	}
}

func TestEnvironmentThatWouldHoldUpTheScheduledJobIsRefused(t *testing.T) {
	for name, rule := range map[string]string{
		"reviewers":  `,{"type":"required_reviewers","reviewers":[{"type":"User"}]}`,
		"wait timer": `,{"type":"wait_timer","wait_timer":30}`,
	} {
		for _, cmd := range []string{"setup-ci", "rotate-secret"} {
			t.Run(cmd+" "+name, func(t *testing.T) {
				state := ciRepo(t)
				t.Setenv("RULES", rule)
				os.WriteFile(filepath.Join(state, "env"), nil, 0o644)
				os.WriteFile(filepath.Join(state, "policies"), []byte("main\n"), 0o644)
				err := dispatch([]string{cmd, "-y"})
				if err == nil || !strings.Contains(err.Error(), "would hold up the scheduled job") {
					t.Errorf("err = %v, want a refusal that names the reason", err)
				}
			})
		}
	}
}

func TestRotationRetiresEveryEarlierAppOfThisRepoOnly(t *testing.T) {
	state := ciRepo(t)
	os.WriteFile(filepath.Join(state, "env"), nil, 0o644)
	os.WriteFile(filepath.Join(state, "policies"), []byte("main\n"), 0o644)
	os.WriteFile(filepath.Join(state, "apps"), []byte(`
{"id":"old-id","name":"old-client","display-name":"github-actions-ci-42-20261213T082806Z","description":"GitHub Actions token exchange for repository 42. Rotate with: make rotate-secret"},
{"id":"other-id","name":"other-client","display-name":"github-actions-ci-99-20261213T082806Z","description":"GitHub Actions token exchange for repository 99. Rotate with: infra rotate-secret"}`), 0o644)
	if err := dispatch([]string{"rotate-secret", "-y"}); err != nil {
		t.Fatal(err)
	}
	calls := readFile(t, os.Getenv("CALLS"))
	var lastPatch string
	for _, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, "identity-propagation-trust patch") {
			lastPatch = l
		}
	}
	if !strings.Contains(lastPatch, `"value":["new-client","other-client"]`) {
		t.Errorf("trust should keep only the new client and the other repo's, last patch:\n%s", lastPatch)
	}
	if !strings.Contains(calls, "app delete --app-id old-id") {
		t.Errorf("the earlier app of this repo was not deleted:\n%s", calls)
	}
	if strings.Contains(calls, "--app-id other-id") {
		t.Errorf("touched another repository's app:\n%s", calls)
	}
}
