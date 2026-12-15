package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const fakeOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
case "$*" in
  *"session validate"*) ;;
  *"os ns get"*) echo ns1 ;;
  *"os object put"*) ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

const fakeTerraform = `#!/bin/sh
echo "terraform $* TS=${TAILSCALE_API_KEY:-}" >> "$CALLS"
for a in "$@"; do
  case "$a" in -out=*) echo "plan-$PLAN_VERSION" > "${1#-chdir=}/${a#-out=}" ;; esac
done
case "$2" in
  plan) if [ "$3" = -json ]; then echo '{"type":"planned_change","@message":"null_resource.x: Plan to create"}' && echo '{"type":"version","@message":"Terraform 1.17"}'; fi ;;
  output) echo '{"name":{"value":"net","sensitive":false},"secret":{"value":"hunter2","sensitive":true}}' ;;
esac
`

// repo builds a repository with one local stack and fake oci and terraform on PATH.
func repo(t *testing.T) (calls string) {
	t.Helper()
	root, bin := t.TempDir(), t.TempDir()
	stack := filepath.Join(root, "terraform", "stacks", "oci", "network")
	os.MkdirAll(stack, 0o755)
	os.WriteFile(filepath.Join(stack, "versions.tf"), []byte("terraform {\n  backend \"oci\" {}\n}\n"), 0o644)
	os.MkdirAll(filepath.Join(root, "terraform", "bootstrap", "oci"), 0o755)
	os.WriteFile(filepath.Join(root, "terraform", "bootstrap", "oci", "main.tf"), nil, 0o644)
	os.WriteFile(filepath.Join(root, "oci-config"), []byte("[DEFAULT]\ntenancy=root\n[TERRAFORM]\ntenancy = ocid1.tenancy.x\nregion = eu-frankfurt-1\n"), 0o600)
	os.WriteFile(filepath.Join(bin, "oci"), []byte(fakeOCI), 0o755)
	os.WriteFile(filepath.Join(bin, "terraform"), []byte(fakeTerraform), 0o755)
	t.Chdir(root)
	calls = filepath.Join(bin, "calls")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALLS", calls)
	t.Setenv("OCI_CLI_CONFIG_FILE", filepath.Join(root, "oci-config"))
	t.Setenv("PLAN_VERSION", "1")
	t.Setenv("CI", "")
	t.Setenv("TAILSCALE_API_KEY", "")
	return calls
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(p)
	return string(b)
}

func TestPlanThenApplyUsesTheSavedPlanAndRemoteState(t *testing.T) {
	calls := repo(t)
	if err := dispatch([]string{"plan", "network"}); err != nil {
		t.Fatal(err)
	}
	if err := dispatch([]string{"apply", "network", "-y"}); err != nil {
		t.Fatal(err)
	}
	log := readFile(t, calls)
	for _, want := range []string{
		"-backend-config=bucket=tf-state -backend-config=namespace=ns1 -backend-config=key=network/oci/terraform.tfstate -backend-config=region=eu-frankfurt-1 -backend-config=config_file_profile=TERRAFORM -backend-config=auth=SecurityToken",
		"plan -input=false -out=.terraform/infra.tfplan",
		"apply -input=false .terraform/infra.tfplan",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in:\n%s", want, log)
		}
	}
	if _, err := os.Stat("terraform/stacks/oci/network/.terraform/infra.tfplan"); err == nil {
		t.Error("the plan is still saved after apply")
	}
	if err := dispatch([]string{"apply", "network", "-y"}); err == nil || !strings.Contains(err.Error(), "no plan saved") {
		t.Errorf("second apply: %v, want no plan saved", err)
	}
}

func TestApplyRefusesAChangedPlan(t *testing.T) {
	repo(t)
	if err := dispatch([]string{"plan", "network"}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile("terraform/stacks/oci/network/.terraform/infra.tfplan", []byte("tampered"), 0o644)
	err := dispatch([]string{"apply", "network", "-y"})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("apply after the plan changed: %v", err)
	}
}

func TestLocalOnlyStacksNeverRunInCIAndKeepStateApart(t *testing.T) {
	calls := repo(t)
	os.Rename("terraform/stacks/oci/network", "terraform/stacks/oci/cloudflare")
	t.Setenv("CI", "true")
	for _, cmd := range []string{"plan", "apply", "output", "init"} {
		if err := dispatch([]string{cmd, "cloudflare"}); err == nil || !strings.Contains(err.Error(), "laptop only") {
			t.Errorf("%s cloudflare in CI: %v", cmd, err)
		}
	}
	if _, err := os.Stat(calls); err == nil {
		t.Errorf("tools ran in CI:\n%s", readFile(t, calls))
	}
	t.Setenv("CI", "")
	if err := dispatch([]string{"init", "cloudflare"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readFile(t, calls), "-backend-config=bucket=tf-state-local") {
		t.Errorf("cloudflare state not in tf-state-local:\n%s", readFile(t, calls))
	}
}

func TestCIPlanPrintsOnlyTheSummaryAndSavesTheFullLog(t *testing.T) {
	calls := repo(t)
	t.Setenv("CI", "true")
	t.Setenv("GITHUB_RUN_ID", "42")
	stdout := captureStdout(t, func() {
		if err := dispatch([]string{"plan", "network"}); err != nil {
			t.Fatal(err)
		}
	})
	if !strings.Contains(stdout, "Plan to create") || strings.Contains(stdout, "Terraform 1.17") {
		t.Errorf("summary = %q", stdout)
	}
	if !strings.Contains(readFile(t, calls), "--bucket-name ci-runs --name network/oci/42-1/plan.txt") {
		t.Errorf("full log not saved:\n%s", readFile(t, calls))
	}
}

func TestOutputHidesSensitiveValues(t *testing.T) {
	repo(t)
	stdout := captureStdout(t, func() {
		if err := dispatch([]string{"output", "network"}); err != nil {
			t.Fatal(err)
		}
	})
	if strings.Contains(stdout, "hunter2") || !strings.Contains(stdout, `"secret": "(sensitive)"`) || !strings.Contains(stdout, `"name": "net"`) {
		t.Errorf("output = %s", stdout)
	}
}

func TestFlagsGoAnywhereAndTFPassesArgsThrough(t *testing.T) {
	o, err := parseOpts("apply", []string{"network", "-y", "-p", "OTHER"})
	if err != nil || !o.yes || o.profile != "OTHER" || !slices.Equal(o.args, []string{"network"}) {
		t.Errorf("apply opts = %+v, %v", o, err)
	}
	o, err = parseOpts("tf", []string{"-p", "X", "network", "state", "rm", "-dry-run", "a.b"})
	if err != nil || o.profile != "X" || !slices.Equal(o.args, []string{"network", "state", "rm", "-dry-run", "a.b"}) {
		t.Errorf("tf opts = %+v, %v", o, err)
	}
}

func TestUploadExcludesStateAndSecrets(t *testing.T) {
	for rel, want := range map[string]bool{
		"main.tf": false, "tests/x.tftest.hcl": false, "terraform.tfvars.json.example": false, ".terraform.lock.hcl": false,
		"terraform.tfvars.json": true, "x.tfvars": true, "terraform.tfstate": true, "terraform.tfstate.backup": true,
		".terraform/providers/x": true, "crash.log": true, "override.tf": true, "a_override.tf": true, "sub/plan.tfplan": true,
	} {
		if got := excluded(rel); got != want {
			t.Errorf("excluded(%q) = %v, want %v", rel, got, want)
		}
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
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
	os.Stdout = old
	return <-done
}
