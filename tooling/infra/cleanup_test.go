package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Belongs to cleanup.go and goes with it.

// The fakes answer from files in $FAKE. A missing file is a failed call, and an unknown command fails too.
const fakeCleanupOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
case "$*" in
  *"session validate"*) ;;
  *"region-subscription list"*) echo '{"data":[{"is-home-region":true,"region-name":"eu-frankfurt-1"}]}' ;;
  *"os ns get"*) echo ns1 ;;
  *"iam compartment list"*) echo '{"data":[{"id":"c-port","name":"portfolio","compartment-id":"ocid1.tenancy.x"},{"id":"c-tf","name":"terraform","compartment-id":"c-port"},{"id":"c-app","name":"app","compartment-id":"c-port"},{"id":"c-other","name":"app","compartment-id":"c-else"}]}' ;;
  *"os bucket list"*"--compartment-id c-tf"*) cat "$FAKE/buckets" ;;
  *"os object list "*) cat "$FAKE/objects" ;;
  *"list-object-versions"*) cat "$FAKE/versions" ;;
  *"multipart list"*) cat "$FAKE/uploads" ;;
  *"preauth-request list"*) cat "$FAKE/requests" ;;
  *"bulk-delete-versions"*) : > "$FAKE/versions" ;;
  *"bulk-delete"*) : > "$FAKE/objects" ;;
  *"multipart abort"*) : > "$FAKE/uploads" ;;
  *"preauth-request delete"*) : > "$FAKE/requests" ;;
  *"stack list"*) echo '{"data":[{"id":"stack1"}]}' ;;
  *"get-stack-tf-state"*) for f; do :; done; cp "$FAKE/bootstrap-state" "$f" ;;
  *"node-pool get"*) echo '{"data":{"nodes":[{"id":"i-node","lifecycle-state":"ACTIVE","availability-domain":"AD-1"}]}}' ;;
  *"boot-volume-attachment list"*) echo '{"data":[{"boot-volume-id":"bv-node"}]}' ;;
  *"vnic-attachment list"*) echo '{"data":[{"vnic-id":"vnic-node"}]}' ;;
  *"structured-search"*"c-app"*"--page p2"*) cat "$FAKE/search-app-2" ;;
  *"structured-search"*"c-app"*) cat "$FAKE/search-app" ;;
  *"structured-search"*) echo '{"data":{"items":[]}}' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

const fakeCleanupGH = `#!/bin/sh
echo "gh $*" >> "$CALLS"
case "$*" in
  "repo view"*) echo o/r ;;
  *"--method"*) ;;
  *"/environments?"*) cat "$FAKE/environments" ;;
  *"/environments/maintenance/secrets?"*) cat "$FAKE/new-secrets" ;;
  *"/environments/production/secrets?"*) echo '[{"total_count":1,"secrets":[{"name":"OCI_CLIENT_CREDENTIALS"}]}]' ;;
  *"/environments/production/variables?"*) echo '[{"total_count":1,"variables":[{"name":"OCI_REGION","value":"r"}]}]' ;;
  *"/actions/variables?"*) cat "$FAKE/variables" ;;
  *"/runs?"*"status=waiting"*) cat "$FAKE/runs" ;;
  *"/runs?"*) echo '[{"total_count":0,"workflow_runs":[]}]' ;;
  *"ref=old"*) printf 'jobs:\n  deploy:\n    environment: production\n' ;;
  *"ref=new"*) printf 'jobs:\n  validate:\n    runs-on: x\n' ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

const fakeCleanupTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
case "$*" in
  *" show -json") cat "$FAKE/state-$(basename "${1#-chdir=}")" ;;
  *" plan "*) for a; do case "$a" in -out=*) echo plan > "${1#-chdir=}/${a#-out=}" ;; esac; done ;;
esac
`

type cleanupEnv struct {
	t    *testing.T
	fake string // $FAKE
}

// newCleanupEnv is a checkout after the merge and before the bootstrap apply: ci-runs is full, only production exists.
func newCleanupEnv(t *testing.T) *cleanupEnv {
	t.Helper()
	root, bin := t.TempDir(), t.TempDir()
	e := &cleanupEnv{t, t.TempDir()}
	t.Chdir(root)
	for name, body := range map[string]string{"oci": fakeCleanupOCI, "gh": fakeCleanupGH, "terraform": fakeCleanupTerraform} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	os.WriteFile("oci-config", []byte("[DEFAULT]\ntenancy=ocid1.tenancy.x\nregion=eu-frankfurt-1\n[TERRAFORM]\ntenancy=ocid1.tenancy.x\nregion=eu-frankfurt-1\n"), 0o600)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CALLS", filepath.Join(e.fake, "calls"))
	t.Setenv("FAKE", e.fake)
	t.Setenv("OCI_CLI_CONFIG_FILE", filepath.Join(root, "oci-config"))
	t.Setenv("CI", "")

	write(t, "terraform/bootstrap/oci/main.tf", "# ci-runs is gone\n")
	for _, s := range cleanupStacks {
		write(t, "terraform/stacks/oci/"+s+"/versions.tf", "terraform {\n  backend \"oci\" {}\n}\n")
	}
	write(t, okeStackDir+"variables.tf", "variable \"region\" {\n  default = \"x\"\n}\n\nvariable \"kubernetes_version\" {\n  type    = string\n  default = \"v1.37.1\"\n}\n")
	write(t, okeTFVars, `{"kubernetes_version": "v1.37.1"}`)
	write(t, ".github/workflows/terraform.yml", "jobs:\n  validate:\n    runs-on: x\n")

	e.set("buckets", `{"data":[{"name":"tf-state"},{"name":"tf-state-local"},{"name":"ci-runs"}]}`)
	e.set("objects", `{"data":[{"name":"a"},{"name":"b"}],"prefixes":[]}`)
	e.set("versions", `{"data":{"items":[{"name":"a","version-id":"v1"}],"prefixes":[]}}`)
	e.set("uploads", `{"data":[{"object":"c","upload-id":"u1"}]}`)
	e.set("requests", `{"data":[{"id":"par1"}]}`)
	e.set("environments", `[{"total_count":1,"environments":[{"name":"production"}]}]`)
	e.set("variables", `[{"total_count":0,"variables":[]}]`)
	e.set("runs", `[{"total_count":0,"workflow_runs":[]}]`)
	return e
}

func write(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e *cleanupEnv) set(name, body string) { write(e.t, filepath.Join(e.fake, name), body) }
func (e *cleanupEnv) calls() string         { return readFile(e.t, filepath.Join(e.fake, "calls")) }

// writes are the calls that change something.
func (e *cleanupEnv) writes() (out []string) {
	for _, line := range strings.Split(e.calls(), "\n") {
		for _, verb := range []string{"delete", "abort", "--method", " put", " apply", " create", " update"} {
			if strings.Contains(line, verb) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// run runs one section. A typed word means --execute.
func (e *cleanupEnv) run(section, typed string) (out string, err error) {
	e.t.Helper()
	args := []string{"cleanup", section}
	if typed != "" {
		args = append(args, "--execute")
		in := filepath.Join(e.fake, "stdin")
		write(e.t, in, typed+"\n")
		f, _ := os.Open(in)
		defer f.Close()
		setVar(e.t, &os.Stdin, f)
		setVar(e.t, &stdinIsTerminal, func() bool { return true })
	}
	var stderr string
	stdout := captureStdout(e.t, func() { stderr = captureStderr(e.t, func() { err = dispatch(args) }) })
	return stdout + stderr, err
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want %q", err, want)
	}
}

func wantOut(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
}

func TestCleanupRefusesToRunUnattended(t *testing.T) {
	e := newCleanupEnv(t)
	setVar(t, &stdinIsTerminal, func() bool { return false })
	wantErr(t, dispatch([]string{"cleanup", "-y"}), "takes no -y")
	wantErr(t, dispatch([]string{"cleanup", "--execute"}), "needs a terminal")
	wantErr(t, dispatch([]string{"cleanup", "vault"}), "no section")
	t.Setenv("CI", "true")
	wantErr(t, dispatch([]string{"cleanup"}), "never from CI")
	if c := e.calls(); c != "" {
		t.Errorf("tools ran:\n%s", c)
	}
}

func TestCleanupDryRunWritesNothing(t *testing.T) {
	e := newCleanupEnv(t)
	e.set("environments", `[{"total_count":2,"environments":[{"name":"production"},{"name":"maintenance"}]}]`)
	e.set("new-secrets", `[{"total_count":1,"secrets":[{"name":"OCI_CLIENT_CREDENTIALS"}]}]`)
	e.set("variables", `[{"total_count":1,"variables":[{"name":"OCI_CREDENTIAL_ROTATION_LOCK","value":"2026-01-01T00:00:00Z"}]}]`)
	e.set("runs", `[{"total_count":1,"workflow_runs":[{"id":12345678901,"event":"push","head_sha":"old"}]}]`)
	for section, want := range map[string]string{
		"bucket": "2 objects, 1 object versions, 1 unfinished uploads, 1 preauthenticated requests",
		"github": "12345678901",
		"files":  "Would delete " + okeTFVars,
	} {
		out, err := e.run(section, "")
		if err != nil {
			t.Errorf("%s: %v", section, err)
		}
		wantOut(t, out, want, "infra cleanup --execute")
	}
	if w := e.writes(); len(w) > 0 {
		t.Errorf("a dry run wrote: %v", w)
	}
	if _, err := os.Stat(okeTFVars); err != nil {
		t.Error("a dry run deleted the tfvars file")
	}
}

func TestCleanupChecksAgainAfterTheConfirmation(t *testing.T) {
	e := newCleanupEnv(t)
	e.set("word", "go\n")
	f, _ := os.Open(filepath.Join(e.fake, "word"))
	defer f.Close()
	setVar(t, &os.Stdin, f)
	setVar(t, &stdinIsTerminal, func() bool { return true })
	seen := []string{"delete a", "delete a and b"}
	err := (&cleanup{o: opts{execute: true}}).act("go", func() (string, error) {
		what := seen[0]
		seen = seen[1:]
		return what, nil
	}, func() error {
		t.Error("deleted something the operator did not confirm")
		return nil
	})
	wantErr(t, err, "changed while you were confirming")
}

func TestCleanupBucket(t *testing.T) {
	t.Run("wrong confirmation", func(t *testing.T) {
		e := newCleanupEnv(t)
		out, err := e.run("bucket", "yes")
		wantErr(t, err, "did not finish: bucket")
		wantOut(t, out, `got "yes", not "empty-ci-runs"`)
		if w := e.writes(); len(w) > 0 {
			t.Errorf("wrote: %v", w)
		}
	})
	t.Run("empties it and keeps it", func(t *testing.T) {
		e := newCleanupEnv(t)
		out, err := e.run("bucket", "empty-ci-runs")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		wantOut(t, out, "infra apply bootstrap")
		w := e.writes()
		if len(w) != 4 {
			t.Errorf("writes: %v", w)
		}
		for _, line := range w {
			if !strings.Contains(line, "--profile DEFAULT ") || !strings.Contains(line, "--bucket-name ci-runs --force") || strings.Contains(line, "bucket delete") {
				t.Errorf("unexpected write: %s", line)
			}
		}
		out, err = e.run("bucket", "")
		if err != nil || len(e.writes()) != 4 {
			t.Errorf("second run: %v", err)
		}
		wantOut(t, out, "ci-runs is empty")
	})
	t.Run("still declared", func(t *testing.T) {
		e := newCleanupEnv(t)
		write(t, "terraform/bootstrap/oci/ci_runs.tf", "resource \"oci_objectstorage_bucket\" \"ci_runs\" {}\n")
		out, err := e.run("bucket", "empty-ci-runs")
		if err != nil || e.calls() != "" {
			t.Errorf("%v, calls %q", err, e.calls())
		}
		wantOut(t, out, "Nothing to do yet", "merge the change")
	})
	t.Run("gone", func(t *testing.T) {
		e := newCleanupEnv(t)
		e.set("buckets", `{"data":[{"name":"tf-state"}]}`)
		out, err := e.run("bucket", "empty-ci-runs")
		if err != nil {
			t.Error(err)
		}
		wantOut(t, out, "already gone")
	})
	for name, buckets := range map[string]string{
		"an empty list proves nothing":           "",
		"a list without tf-state proves nothing": `{"data":[{"name":"else"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newCleanupEnv(t)
			e.set("buckets", buckets)
			out, err := e.run("bucket", "empty-ci-runs")
			wantErr(t, err, "did not finish")
			if strings.Contains(out, "already gone") || len(e.writes()) > 0 {
				t.Errorf("treated as gone:\n%s", out)
			}
		})
	}
	t.Run("a refused list is not gone", func(t *testing.T) {
		e := newCleanupEnv(t)
		os.Remove(filepath.Join(e.fake, "buckets"))
		out, err := e.run("bucket", "empty-ci-runs")
		wantErr(t, err, "did not finish")
		if strings.Contains(out, "already gone") || len(e.writes()) > 0 {
			t.Errorf("treated as gone:\n%s", out)
		}
	})
}

func TestCleanupRefusesStateBuckets(t *testing.T) {
	e := newCleanupEnv(t)
	oci, err := opts{}.ociFor(Stack{Name: "bootstrap", Cloud: "oci"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"tf-state", "tf-state-local", "", "other"} {
		b := runsBucketRef{oci, name, "ns1"}
		held := map[string][]cleanupRow{"preauth-request list": {{"id": "x"}}}
		wantErr(t, b.empty(held), "refusing")
		wantErr(t, b.empty(nil), "refusing")
	}
	if e.calls() != "" {
		t.Errorf("oci ran:\n%s", e.calls())
	}
}

func TestCleanupProductionEnvironment(t *testing.T) {
	const both = `[{"total_count":2,"environments":[{"name":"production"},{"name":"maintenance"}]}]`
	const withSecret = `[{"total_count":1,"secrets":[{"name":"OCI_CLIENT_CREDENTIALS"}]}]`
	for name, c := range map[string]struct {
		envs, secrets, workflow string
		want, wantError         string
		deleted                 bool
	}{
		"maintenance missing":        {want: "infra setup-ci, then infra rotate-secret"},
		"maintenance has no secret":  {envs: both, secrets: `[{"total_count":1,"secrets":[{"name":"OTHER"}]}]`, want: "stays until 'maintenance' has OCI_CLIENT_CREDENTIALS"},
		"secrets cannot be read":     {envs: both, wantError: "github"},
		"incomplete list":            {envs: `[{"total_count":2,"environments":[{"name":"maintenance"}]}]`, wantError: "github"},
		"a workflow still uses it":   {envs: both, secrets: withSecret, workflow: "jobs:\n  d:\n    environment:\n      name: production\n", want: "still uses 'production'"},
		"already gone":               {envs: `[{"total_count":1,"environments":[{"name":"deploy-site"}]}]`, want: "'production' is already gone"},
		"replaced, so it is deleted": {envs: both, secrets: withSecret, want: "with OCI_CLIENT_CREDENTIALS, OCI_REGION", deleted: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCleanupEnv(t)
			if c.envs != "" {
				e.set("environments", c.envs)
			}
			if c.secrets != "" {
				e.set("new-secrets", c.secrets)
			}
			if c.workflow != "" {
				write(t, ".github/workflows/other.yaml", c.workflow)
			}
			out, err := e.run("github", "delete-production")
			if c.wantError != "" {
				wantErr(t, err, c.wantError)
			} else if err != nil {
				t.Error(err)
			}
			wantOut(t, out, c.want)
			w := e.writes()
			if c.deleted && (len(w) != 1 || w[0] != "gh api --method DELETE repos/o/r/environments/production --silent") || !c.deleted && len(w) > 0 {
				t.Errorf("writes: %v", w)
			}
		})
	}
}

func TestCleanupCancelsOnlyOldDeployRuns(t *testing.T) {
	e := newCleanupEnv(t)
	e.set("environments", `[{"total_count":0,"environments":[]}]`)
	e.set("runs", `[{"total_count":3,"workflow_runs":[{"id":11,"event":"push","head_sha":"old"},{"id":12,"event":"push","head_sha":"new"},{"id":13,"event":"pull_request","head_sha":"old"}]}]`)
	if out, err := e.run("github", "cancel-runs"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if w := e.writes(); len(w) != 1 || !strings.Contains(w[0], "/actions/runs/11/cancel") {
		t.Errorf("writes: %v", w)
	}
}

func TestCleanupRotationLock(t *testing.T) {
	for name, c := range map[string]struct {
		value   string
		deleted bool
	}{
		"fresh":  {time.Now().UTC().Format(time.RFC3339), false},
		"stale":  {time.Now().Add(-2 * ciLockStale).UTC().Format(time.RFC3339), true},
		"unread": {"someone", false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCleanupEnv(t)
			e.set("environments", `[{"total_count":0,"environments":[]}]`)
			e.set("variables", `[{"total_count":1,"variables":[{"name":"OCI_CREDENTIAL_ROTATION_LOCK","value":"`+c.value+`"}]}]`)
			out, _ := e.run("github", "delete-lock")
			if w := e.writes(); (len(w) == 1) != c.deleted {
				t.Errorf("writes: %v\n%s", w, out)
			}
		})
	}
}

func TestCleanupTFVars(t *testing.T) {
	for name, c := range map[string]struct {
		tfvars, variables, want string
		deleted                 bool
	}{
		"same as the default": {want: "Done", deleted: true},
		"another version":     {tfvars: `{"kubernetes_version": "v1.36.0"}`, want: "the file wins"},
		"another key":         {tfvars: `{"kubernetes_version": "v1.37.1", "x": "y"}`, want: "alone"},
		"no default yet":      {variables: "variable \"kubernetes_version\" {\n  type = string\n}\n\nvariable \"b\" {\n  default = \"v1.37.1\"\n}\n", want: "Nothing to do yet"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCleanupEnv(t)
			if c.tfvars != "" {
				write(t, okeTFVars, c.tfvars)
			}
			if c.variables != "" {
				write(t, okeStackDir+"variables.tf", c.variables)
			}
			out, err := e.run("files", "delete-tfvars")
			if err != nil {
				t.Error(err)
			}
			wantOut(t, out, c.want)
			if _, err := os.Stat(okeTFVars); (err != nil) != c.deleted {
				t.Errorf("stat after the run: %v\n%s", err, out)
			}
		})
	}
}

func TestCleanupWorktrees(t *testing.T) {
	e := newCleanupEnv(t)
	for k, v := range map[string]string{"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"} {
		t.Setenv(k, v)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	write(t, ".gitignore", ".claude/\n.cache/\n*.tfvars.json\n.terraform/\n")
	write(t, "terraform/x/main.tf", "")
	git("add", ".gitignore", "terraform/x/main.tf")
	git("commit", "-qm", "init")
	git("branch", "feat/old")
	tree := func(name string) string { return ".claude/worktrees/" + name }
	for _, name := range []string{"merged", "cached", "dirty", "secret", "unmerged", "locked", "elsewhere"} {
		git("worktree", "add", "-q", tree(name), "-b", "worktree-"+name)
	}
	write(t, tree("cached")+"/terraform/x/.terraform/provider", "x")
	write(t, tree("cached")+"/.cache/kubeconfig", "x")
	write(t, tree("dirty")+"/new.txt", "x")
	write(t, tree("secret")+"/x.tfvars.json", "{}")
	git("-C", tree("unmerged"), "commit", "-q", "--allow-empty", "-m", "more")
	git("worktree", "lock", tree("locked"))
	git("-C", tree("elsewhere"), "switch", "-qc", "feat/other")

	kept := []string{"dirty", "secret", "unmerged", "locked", "elsewhere"}
	check := func(removed ...string) {
		t.Helper()
		for _, name := range append(kept, removed...) {
			_, err := os.Stat(tree(name))
			branch := exec.Command("git", "rev-parse", "-q", "--verify", "refs/heads/worktree-"+name).Run()
			want := len(removed) > 0 && (name == "merged" || name == "cached")
			if (err != nil) != want || (branch != nil) != want {
				t.Errorf("%s: directory %v, branch %v", name, err, branch)
			}
		}
		git("rev-parse", "--verify", "refs/heads/feat/old")
	}

	out, err := e.run("git", "")
	if err != nil {
		t.Fatal(err)
	}
	wantOut(t, out, "Would remove these clean, merged worktrees and their branches: cached, merged.", "feat/old", "unmerged stays: not merged into main", "locked stays")
	check()
	_, err = e.run("git", "no")
	wantErr(t, err, "git")
	check()
	if out, err = e.run("git", "remove-worktrees"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	check("merged", "cached")
	if e.calls() != "" {
		t.Errorf("the git section called other tools:\n%s", e.calls())
	}
}

func TestCleanupDriftPlansEveryStackAndNeverApplies(t *testing.T) {
	e := newCleanupEnv(t)
	os.RemoveAll("terraform/stacks/oci/network")
	_, err := e.run("drift", "")
	wantErr(t, err, "drift")
	for _, s := range []string{"oke", "tunnel-token"} {
		wantOut(t, e.calls(), "terraform -chdir=terraform/stacks/oci/"+s+" plan -input=false")
	}
	if strings.Contains(e.calls(), " apply") {
		t.Errorf("applied:\n%s", e.calls())
	}
}

func TestCleanupOrphans(t *testing.T) {
	e := newCleanupEnv(t)
	e.set("bootstrap-state", `{"version":4,"resources":[{"mode":"managed","type":"oci_kms_vault","instances":[{"attributes":{"id":"vault1","secret":"hunter2"}}]}]}`)
	e.set("state-network", `{"values":{"root_module":{"child_modules":[{"child_modules":[{"resources":[{"mode":"managed","type":"oci_core_vcn","values":{"id":"vcn1","default_route_table_id":"rt0"}}]}]}]}}}`)
	e.set("state-oke", `{"values":{"root_module":{"resources":[{"mode":"managed","type":"oci_containerengine_node_pool","values":{"id":"pool1"}},{"mode":"data","type":"oci_core_instance","values":{"id":"i-stray"}}]}}}`)
	e.set("state-tunnel-token", `{"values":{"root_module":{"resources":[{"mode":"managed","type":"oci_kms_key","values":{"id":"key1"}}]}}}`)
	row := func(id, kind, state string) string {
		return `{"identifier":"` + id + `","resource-type":"` + kind + `","display-name":"name-` + id + `","lifecycle-state":"` + state + `"}`
	}
	e.set("search-app", `{"data":{"items":[`+strings.Join([]string{row("vault1", "Vault", "ACTIVE"), row("vcn1", "Vcn", "AVAILABLE"), row("rt0", "RouteTable", "AVAILABLE"),
		row("i-node", "Instance", "Running"), row("bv-node", "BootVolume", "AVAILABLE"), row("vnic-node", "Vnic", "AVAILABLE"),
		row("ip1", "PrivateIp", "AVAILABLE"), row("i-dead", "Instance", "Terminated")}, ",")+`]},"opc-next-page":"p2"}`)
	e.set("search-app-2", `{"data":{"items":[`+row("i-stray", "Instance", "Running")+`]}}`)

	out, err := e.run("orphans", "")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(out, "name-"); n != 1 || strings.Contains(out, "hunter2") {
		t.Errorf("want only name-i-stray:\n%s", out)
	}
	wantOut(t, out, "Not in Terraform state, review by hand", "name-i-stray")
	if w := e.writes(); len(w) > 0 {
		t.Errorf("wrote: %v", w)
	}

	for name, state := range map[string]string{"empty": `{"format_version":"1.0"}`, "broken": "hunter2"} {
		e.set("state-network", state)
		out, err = e.run("orphans", "")
		wantErr(t, err, "orphans")
		wantOut(t, out, "skipped", "network")
		if strings.Contains(out, "name-") || strings.Contains(out, "hunter2") {
			t.Errorf("%s state still gave a list or leaked:\n%s", name, out)
		}
	}
	e.set("state-network", `{"resources":[{"mode":"managed","type":"oci_core_vcn","instances":[{"attributes":{"id":"vcn1"}}]}]}`)
	e.set("search-app", `{"data":{"items":[]}}`)
	out, err = e.run("orphans", "")
	wantErr(t, err, "orphans")
	wantOut(t, out, "search shows none")
	os.Remove(filepath.Join(e.fake, "bootstrap-state"))
	out, err = e.run("orphans", "")
	wantErr(t, err, "orphans")
	if strings.Contains(out, "name-") {
		t.Errorf("an unreadable state still gave a list:\n%s", out)
	}
}
