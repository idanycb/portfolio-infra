package main

// ONE-TIME: `infra cleanup` clears what moving `terraform apply` from CI to the
// laptop left behind, and reports drift and resources Terraform does not know.
// When it finds nothing more, delete this file, cleanup_test.go, and the cleanup
// line and --execute flag in main.go. Nothing else uses them.
//
// All it can delete: what is inside the ci-runs bucket, waiting terraform.yml
// runs (cancelled), the production environment, a stale rotation lock, one
// tfvars file, and merged worktrees with their branches.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	oldRunsBucket = "ci-runs"
	oldCIEnv      = "production"
	newCIEnv      = "maintenance"
	ciSecretName  = "OCI_CLIENT_CREDENTIALS"
	ciWorkflow    = "terraform.yml"
	okeStackDir   = "terraform/stacks/oci/oke/"
	okeTFVars     = okeStackDir + "terraform.tfvars.json"
)

type cleanup struct {
	o    opts
	root *ormStack // the bootstrap stack, opened once
	next []string
}

var cleanupSections = []struct {
	name, title string
	run         func(*cleanup) error
}{
	{"bucket", "The ci-runs bucket", (*cleanup).bucket},
	{"github", "GitHub: old runs, the old environment, the rotation lock", (*cleanup).github},
	{"files", "Local files", (*cleanup).files},
	{"git", "Worktrees and branches", (*cleanup).git},
	{"drift", "Drift (report only)", (*cleanup).drift},
	{"orphans", "Resources outside Terraform (report only)", (*cleanup).orphans},
}

func cmdCleanup(o opts) error {
	switch {
	case o.yes:
		return errors.New("cleanup takes no -y: every deletion is confirmed by hand")
	case inCI():
		return errors.New("cleanup runs from the laptop only, never from CI")
	case o.profile != "":
		return errors.New("cleanup takes no -p: it needs both the DEFAULT and the TERRAFORM profile")
	case o.execute && !stdinIsTerminal():
		return errors.New("cleanup --execute needs a terminal to confirm on")
	}
	if _, err := findStack(o.cloud, "bootstrap"); err != nil {
		return err
	}
	var names, failed []string
	for _, s := range cleanupSections {
		names = append(names, s.name)
	}
	for _, a := range o.args {
		if !slices.Contains(names, a) {
			return fmt.Errorf("no section %q. Available: %s", a, strings.Join(names, " "))
		}
	}
	if !o.execute {
		warnf("Dry run: nothing is deleted without --execute.")
	}
	c := &cleanup{o: o}
	for _, s := range cleanupSections {
		if len(o.args) > 0 && !slices.Contains(o.args, s.name) {
			continue
		}
		logf("%s", s.title)
		if err := s.run(c); err != nil {
			errorf("%s: %v", s.name, err)
			failed = append(failed, s.name)
		}
	}
	for i, step := range c.next {
		logf("Next %d: %s", i+1, step)
	}
	if len(failed) > 0 {
		return fmt.Errorf("these sections did not finish: %s", strings.Join(failed, ", "))
	}
	if len(c.next) == 0 && len(o.args) == 0 {
		okf("No leftovers. If the plans and the list above are fine too, remove this command (see cleanup.go).")
	}
	return nil
}

func (c *cleanup) then(step string) {
	if !slices.Contains(c.next, step) {
		c.next = append(c.next, step)
	}
}

func (c *cleanup) needsMerge(why string) {
	infof("Nothing to do yet: %s.", why)
	c.then("merge the change that stops applying from CI into this checkout, then rerun infra cleanup")
}

// act is the only way anything gets deleted. find says what do would delete, or "" for nothing. It is
// asked again after the typed confirmation, so do only ever runs on what the operator read.
func (c *cleanup) act(word string, find func() (string, error), do func() error) error {
	what, err := find()
	if err != nil || what == "" {
		return err
	}
	if !c.o.execute {
		infof("Would %s.", what)
		c.then("infra cleanup --execute")
		return nil
	}
	if err := confirm(word, "This will "+what+".", false); err != nil {
		return err
	}
	quiet = true
	again, err := find()
	quiet = false
	if err != nil {
		return err
	}
	if again != what {
		return errors.New("this changed while you were confirming. Nothing was deleted, rerun infra cleanup")
	}
	if err := do(); err != nil {
		return err
	}
	okf("Done: %s.", what)
	return nil
}

// cleanupRow is one entry of an oci or gh list, or the attributes of a resource in a state.
type cleanupRow map[string]any

func (r cleanupRow) str(key string) string {
	s, _ := r[key].(string)
	return s
}

func rowNames(rows []cleanupRow) (names []string) {
	for _, r := range rows {
		names = append(names, r.str("name"))
	}
	return names
}

// ociRows reads every page of an oci list command, which prints nothing at all for an empty list.
func ociRows(oci *OCI, args ...string) ([]cleanupRow, error) {
	out, err := oci.out(append(args, "--all")...)
	if err != nil || strings.TrimSpace(out) == "" {
		return nil, err
	}
	var res struct{ Data json.RawMessage }
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, fmt.Errorf("oci %s: unexpected output: %w", strings.Join(args[:3], " "), err)
	}
	return items[cleanupRow](res.Data)
}

// ghRows reads a GitHub list to the end and checks it is complete, so a name that is missing does not exist.
func ghRows(path, key string) ([]cleanupRow, error) {
	var pages []map[string]json.RawMessage
	if err := ghJSON(&pages, "api", "--paginate", "--slurp", path); err != nil {
		return nil, fmt.Errorf("cannot list %s: %w", key, err)
	}
	var all []cleanupRow
	total := -1
	for _, p := range pages {
		var page []cleanupRow
		if err := errors.Join(json.Unmarshal(p["total_count"], &total), json.Unmarshal(p[key], &page)); err != nil {
			return nil, fmt.Errorf("unexpected list of %s: %w", key, err)
		}
		all = append(all, page...)
	}
	if len(all) != total {
		return nil, fmt.Errorf("the list of %s is incomplete, try again", key)
	}
	return all, nil
}

// bootstrap signs in as the administrator (DEFAULT). The TERRAFORM profile may only read ci-runs,
// and search silently leaves out what it may not see.
func (c *cleanup) bootstrap() (*ormStack, error) {
	if c.root != nil {
		return c.root, nil
	}
	s, err := findStack(c.o.cloud, "bootstrap")
	if err != nil {
		return nil, err
	}
	m, err := openORM(c.o, s)
	if err != nil {
		return nil, err
	}
	if err := m.requireHomeRegion(); err != nil {
		return nil, err
	}
	c.root = m
	return m, nil
}

// portfolioCompartments returns the portfolio compartment and its children, name to OCID.
func portfolioCompartments(oci *OCI) (map[string]string, error) {
	all, err := ociRows(oci, "iam", "compartment", "list", "--compartment-id", oci.Tenancy,
		"--compartment-id-in-subtree", "true", "--lifecycle-state", "ACTIVE")
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	for _, parent := range all {
		if parent.str("name") != parentCompartment || parent.str("compartment-id") != oci.Tenancy {
			continue
		}
		found[parentCompartment] = parent.str("id")
		for _, x := range all {
			if x.str("compartment-id") == parent.str("id") {
				found[x.str("name")] = x.str("id")
			}
		}
	}
	if found["terraform"] == "" || found["app"] == "" {
		return nil, fmt.Errorf("could not find the compartments under %s", parentCompartment)
	}
	return found, nil
}

// 1. The ci-runs bucket. Terraform cannot delete a bucket that holds anything, so this
// empties it and leaves deleting the bucket itself to the bootstrap apply.

type runsBucketRef struct {
	oci      *OCI
	name, ns string
}

// exists looks in the terraform compartment's list. A direct get answers 404 both for "gone" and for
// "not allowed", so a missing name only counts when the same list shows the state bucket.
func (b runsBucketRef) exists() (bool, error) {
	compartments, err := portfolioCompartments(b.oci)
	if err != nil {
		return false, err
	}
	buckets, err := ociRows(b.oci, "os", "bucket", "list", "--namespace", b.ns, "--compartment-id", compartments["terraform"])
	if err != nil {
		return false, err
	}
	if !slices.Contains(rowNames(buckets), stateBucket) {
		return false, fmt.Errorf("the terraform compartment does not list %s either, so this proves nothing about %s. Check the DEFAULT profile", stateBucket, b.name)
	}
	return slices.Contains(rowNames(buckets), b.name), nil
}

// contents lists what keeps the bucket from being deleted, by list command.
func (b runsBucketRef) contents() (held map[string][]cleanupRow, total int, err error) {
	held = map[string][]cleanupRow{}
	for _, list := range []string{"object list", "object list-object-versions", "multipart list", "preauth-request list"} {
		rows, err := ociRows(b.oci, append(append([]string{"os"}, strings.Fields(list)...), "--namespace", b.ns, "--bucket-name", b.name)...)
		if err != nil {
			return nil, 0, err
		}
		held[list] = rows
		total += len(rows)
	}
	return held, total, nil
}

// delete is the only call here that changes Object Storage, so it refuses every other bucket, and the state
// buckets by name in case oldRunsBucket is ever edited.
func (b runsBucketRef) delete(args ...string) error {
	if b.name != oldRunsBucket || b.name == stateBucket || b.name == ciHiddenStateBucket {
		return fmt.Errorf("refusing to delete anything in bucket %s", b.name)
	}
	_, err := b.oci.out(append(append([]string{"os"}, args...), "--namespace", b.ns, "--bucket-name", b.name, "--force")...)
	return err
}

func (b runsBucketRef) empty(held map[string][]cleanupRow) error {
	// Requests go first, so nobody can upload through one while the rest is deleted.
	for _, r := range held["preauth-request list"] {
		if err := b.delete("preauth-request", "delete", "--par-id", r.str("id")); err != nil {
			return err
		}
	}
	for _, u := range held["multipart list"] {
		if err := b.delete("multipart", "abort", "--object-name", u.str("object"), "--upload-id", u.str("upload-id")); err != nil {
			return err
		}
	}
	for _, bulk := range []string{"bulk-delete", "bulk-delete-versions"} {
		if err := b.delete("object", bulk); err != nil {
			return err
		}
	}
	_, left, err := b.contents()
	if err == nil && left > 0 {
		err = fmt.Errorf("bucket %s still holds something. A run may be writing to it: rerun infra cleanup", b.name)
	}
	return err
}

// declaresRunsBucket matches a line that still configures the bucket, comments aside.
var declaresRunsBucket = regexp.MustCompile(`(?m)^[^#\n]*(ci_runs|` + oldRunsBucket + `)`)

func (c *cleanup) bucket() error {
	files, _ := filepath.Glob("terraform/bootstrap/oci/*.tf")
	for _, f := range files {
		if b, err := os.ReadFile(f); err != nil {
			return err
		} else if declaresRunsBucket.Match(b) {
			c.needsMerge(f + " still configures " + oldRunsBucket)
			return nil
		}
	}
	m, err := c.bootstrap()
	if err != nil {
		return err
	}
	ns, err := m.oci.out("os", "ns", "get", "--query", "data", "--raw-output")
	if err != nil {
		return err
	}
	b := runsBucketRef{m.oci, oldRunsBucket, strings.TrimSpace(ns)}
	there := false
	var held map[string][]cleanupRow
	err = c.act("empty-"+b.name, func() (string, error) {
		var err error
		if there, err = b.exists(); err != nil {
			return "", err
		}
		if !there {
			okf("%s is already gone.", b.name)
			return "", nil
		}
		total := 0
		if held, total, err = b.contents(); err != nil {
			return "", err
		}
		if total == 0 {
			okf("%s is empty.", b.name)
			return "", nil
		}
		return fmt.Sprintf("delete everything in bucket %s for good (%d objects, %d object versions, %d unfinished uploads, %d preauthenticated requests) and keep the bucket",
			b.name, len(held["object list"]), len(held["object list-object-versions"]), len(held["multipart list"]), len(held["preauth-request list"])), nil
	}, func() error { return b.empty(held) })
	if there && err == nil {
		c.then("infra plan bootstrap, review it, infra apply bootstrap: deletes the empty " + b.name + " and moves CI to '" + newCIEnv + "'")
	}
	return err
}

// 2. GitHub.

func (c *cleanup) github() error {
	if err := requireCmd("gh"); err != nil {
		return err
	}
	out, err := gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
	if err != nil {
		return fmt.Errorf("could not resolve the GitHub repository: %w", err)
	}
	repo := "repos/" + strings.TrimSpace(out)
	return errors.Join(c.oldRuns(repo), c.oldEnvironment(repo), c.rotationLock(repo))
}

// usesOldCIEnv reports whether a job runs in the old environment. A name that is all expression could be any, so it counts.
func usesOldCIEnv(workflow []byte) (bool, error) {
	var w struct {
		Jobs map[string]struct{ Environment any }
	}
	if err := yaml.Unmarshal(workflow, &w); err != nil {
		return false, err
	}
	for _, j := range w.Jobs {
		env := j.Environment
		if m, ok := env.(map[string]any); ok {
			env = m["name"]
		}
		if name, _ := env.(string); strings.EqualFold(name, oldCIEnv) || strings.HasPrefix(name, "${{") {
			return true, nil
		}
	}
	return false, nil
}

// oldRuns cancels runs that have not started and whose commit still has the deploy job: approving one would apply from CI.
func (c *cleanup) oldRuns(repo string) error {
	var ids []string
	return c.act("cancel-runs", func() (string, error) {
		ids = nil
		for _, status := range []string{"queued", "waiting", "pending"} {
			runs, err := ghRows(repo+"/actions/workflows/"+ciWorkflow+"/runs?per_page=100&status="+status, "workflow_runs")
			if err != nil {
				return "", err
			}
			for _, r := range runs {
				if r.str("event") == "pull_request" {
					continue // never deploys
				}
				file, err := gh("api", "-H", "Accept: application/vnd.github.raw+json", repo+"/contents/.github/workflows/"+ciWorkflow+"?ref="+r.str("head_sha"))
				if err != nil {
					return "", err
				}
				if deploys, err := usesOldCIEnv([]byte(file)); err != nil {
					return "", err
				} else if deploys {
					ids = append(ids, fmt.Sprintf("%.0f", r["id"]))
				}
			}
		}
		if len(ids) == 0 {
			okf("No old %s run is waiting.", ciWorkflow)
			return "", nil
		}
		return fmt.Sprintf("cancel the waiting %s runs %s, which still hold the deploy job", ciWorkflow, strings.Join(ids, ", ")), nil
	}, func() error {
		var errs []error
		for _, id := range ids {
			_, err := gh("api", "--method", "POST", repo+"/actions/runs/"+id+"/cancel", "--silent")
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	})
}

func (c *cleanup) oldEnvironment(repo string) error {
	return c.act("delete-"+oldCIEnv, func() (string, error) {
		envs, err := ghRows(repo+"/environments?per_page=100", "environments")
		if err != nil {
			return "", err
		}
		if !slices.Contains(rowNames(envs), oldCIEnv) {
			okf("Environment '%s' is already gone.", oldCIEnv)
			return "", nil
		}
		workflows, _ := filepath.Glob(".github/workflows/*.y*ml")
		for _, f := range workflows {
			b, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			if uses, err := usesOldCIEnv(b); err != nil {
				return "", fmt.Errorf("%s: %w", f, err)
			} else if uses {
				c.needsMerge(f + " still uses '" + oldCIEnv + "'")
				return "", nil
			}
		}

		var secrets []cleanupRow
		if slices.Contains(rowNames(envs), newCIEnv) {
			if secrets, err = ghRows(repo+"/environments/"+newCIEnv+"/secrets?per_page=100", "secrets"); err != nil {
				return "", err
			}
		}
		if !slices.Contains(rowNames(secrets), ciSecretName) {
			infof("Environment '%s' stays until '%s' has %s.", oldCIEnv, newCIEnv, ciSecretName)
			c.then("infra setup-ci, then infra rotate-secret: they create '" + newCIEnv + "' and give it its credentials")
			c.then("infra cleanup github --execute: deletes '" + oldCIEnv + "'")
			return "", nil
		}

		held, err := ghRows(repo+"/environments/"+oldCIEnv+"/secrets?per_page=100", "secrets")
		if err != nil {
			return "", err
		}
		vars, err := ghRows(repo+"/environments/"+oldCIEnv+"/variables?per_page=30", "variables")
		if err != nil {
			return "", err
		}
		return "delete the GitHub environment '" + oldCIEnv + "' with " + or(strings.Join(rowNames(append(held, vars...)), ", "), "nothing in it"), nil
	}, func() error {
		_, err := gh("api", "--method", "DELETE", repo+"/environments/"+oldCIEnv, "--silent")
		return err
	})
}

func (c *cleanup) rotationLock(repo string) error {
	return c.act("delete-lock", func() (string, error) {
		vars, err := ghRows(repo+"/actions/variables?per_page=30", "variables")
		if err != nil {
			return "", err
		}
		i := slices.Index(rowNames(vars), ciLock)
		if i < 0 {
			okf("No %s is left over.", ciLock)
			return "", nil
		}
		since, err := time.Parse(time.RFC3339, vars[i].str("value"))
		if err != nil {
			return "", fmt.Errorf("%s holds no time, so its age is unknown. Look at it by hand", ciLock)
		}
		if time.Since(since) <= ciLockStale {
			infof("%s stays: a setup-ci or rotate-secret took it at %s and may be running.", ciLock, since.Format(time.RFC3339))
			return "", nil
		}
		return "delete " + ciLock + ", left behind at " + since.Format(time.RFC3339), nil
	}, func() error {
		_, err := gh("api", "--method", "DELETE", repo+"/actions/variables/"+ciLock, "--silent")
		return err
	})
}

// 3. Local files.

var versionDefault = regexp.MustCompile(`(?ms)^variable "kubernetes_version" \{$[^}]*?^\s*default\s*=\s*"([^"]+)"`)

// files removes the oke tfvars file once the tracked default says the same.
func (c *cleanup) files() error {
	return c.act("delete-tfvars", func() (string, error) {
		b, err := os.ReadFile(okeTFVars)
		if errors.Is(err, os.ErrNotExist) {
			okf("%s is already gone.", okeTFVars)
			return "", nil
		}
		if err != nil {
			return "", err
		}
		config, err := os.ReadFile(okeStackDir + "variables.tf")
		if err != nil {
			return "", err
		}
		tracked := versionDefault.FindSubmatch(config)
		if tracked == nil {
			c.needsMerge("kubernetes_version has no default in " + okeStackDir + "variables.tf")
			return "", nil
		}
		var vars cleanupRow
		if json.Unmarshal(b, &vars) != nil {
			return "", fmt.Errorf("%s is not a JSON object", okeTFVars)
		}
		pinned := vars.str("kubernetes_version")
		if len(vars) != 1 || pinned == "" {
			warnf("%s does not hold kubernetes_version alone. Left alone: sort it out by hand.", okeTFVars)
			return "", nil
		}
		if pinned != string(tracked[1]) {
			warnf("%s says %s, the tracked default says %s, and the file wins. Left alone: decide which is right.", okeTFVars, pinned, tracked[1])
			return "", nil
		}
		return "delete " + okeTFVars + ", which only repeats the tracked default " + pinned, nil
	}, func() error { return os.Remove(okeTFVars) })
}

// 4. Local git.

func gitOut(args ...string) (string, error) { return output(exec.Command("git", args...)) }

// keepTree says why a worktree stays, or "" when it holds nothing main lacks.
func keepTree(t map[string]string, main, branch string) (string, error) {
	path := t["worktree"]
	_, locked := t["locked"]
	_, prunable := t["prunable"]
	switch {
	case locked:
		return "locked, so something is using it", nil
	case prunable:
		return "its directory is gone. git worktree prune forgets it", nil
	case filepath.Dir(path) != filepath.Join(main, ".claude", "worktrees"):
		return "not under .claude/worktrees", nil
	case t["branch"] != "refs/heads/"+branch:
		return "not on its own branch " + branch, nil
	}
	here, err := os.Stat(".")
	if err != nil {
		return "", err
	}
	there, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if os.SameFile(here, there) {
		return "this command runs in it", nil
	}
	// git worktree remove deletes ignored files without asking, so only the caches of Terraform and this CLI may be there.
	status, err := gitOut("-C", path, "status", "--porcelain", "--ignored")
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(status) {
		line = strings.TrimSpace(line)
		if line != "!! .cache/" && !(strings.HasPrefix(line, "!! ") && strings.HasSuffix(line, "/.terraform/")) {
			return "it holds a changed, untracked or ignored file (" + line + ")", nil
		}
	}
	_, err = gitOut("merge-base", "--is-ancestor", t["branch"], "refs/heads/main")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "not merged into main", nil
	}
	return "", err
}

func (c *cleanup) git() error {
	refs, err := gitOut("for-each-ref", "--format=%(if)%(worktreepath)%(then)%(else)%(refname:short)%(end)", "refs/heads")
	if err != nil {
		return err
	}
	if others := strings.Fields(refs); len(others) > 0 {
		infof("Branches outside any worktree, only listed: %s.", strings.Join(others, ", "))
	}

	var main string
	var merged []string
	return c.act("remove-worktrees", func() (string, error) {
		out, err := gitOut("worktree", "list", "--porcelain")
		if err != nil {
			return "", err
		}
		merged = nil
		for i, record := range strings.Split(strings.TrimSpace(out), "\n\n") {
			t := map[string]string{}
			for _, line := range strings.Split(record, "\n") {
				key, value, _ := strings.Cut(line, " ")
				t[key] = value
			}
			if i == 0 {
				main = t["worktree"] // git lists the main worktree first
				continue
			}
			name := filepath.Base(t["worktree"])
			keep, err := keepTree(t, main, "worktree-"+name)
			if err != nil {
				return "", fmt.Errorf("%s: %w", name, err)
			}
			if keep != "" {
				infof("%s stays: %s.", name, keep)
				continue
			}
			merged = append(merged, name)
		}
		if len(merged) == 0 {
			okf("No merged worktree is left over.")
			return "", nil
		}
		return "remove these clean, merged worktrees and their branches: " + strings.Join(merged, ", "), nil
	}, func() error {
		var errs []error
		for _, name := range merged {
			// No --force and no -D, so git refuses by itself if either is no longer clean or merged.
			_, err := gitOut("worktree", "remove", filepath.Join(main, ".claude", "worktrees", name))
			if err == nil {
				_, err = gitOut("-C", main, "branch", "-d", "worktree-"+name)
			}
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	})
}

// 5. Drift. The same as infra plan for each stack, so infra apply can use the saved plan.

var cleanupStacks = []string{"network", "oke", "tunnel-token"}

func (c *cleanup) open(name string) (*localStack, error) {
	s, err := findStack(c.o.cloud, name)
	if err != nil {
		return nil, err
	}
	return openLocal(c.o, s)
}

func (c *cleanup) drift() error {
	var errs []error
	for _, name := range cleanupStacks {
		l, err := c.open(name)
		if err == nil {
			err = l.plan()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// 6. Resources outside Terraform. Only listed: nothing here can delete one.

type stateModule struct {
	Resources []struct {
		Mode, Type string
		Values     cleanupRow                        // terraform show -json
		Instances  []struct{ Attributes cleanupRow } // the raw state Resource Manager returns
	}
	Children []stateModule `json:"child_modules"`
}

// ids adds the OCIDs of the managed resources to known, and returns the node pools among them.
func (m stateModule) ids(known map[string]bool) (pools []string) {
	for _, r := range m.Resources {
		if r.Mode != "managed" {
			continue
		}
		rows := []cleanupRow{r.Values}
		for _, i := range r.Instances {
			rows = append(rows, i.Attributes)
		}
		for _, v := range rows {
			known[v.str("id")] = true
			known[v.str("bucket_id")] = true // a bucket's id is a path, not its OCID
			switch r.Type {
			case "oci_core_vcn": // the VCN creates these itself
				for _, k := range []string{"default_route_table_id", "default_security_list_id", "default_dhcp_options_id"} {
					known[v.str(k)] = true
				}
			case "oci_containerengine_node_pool":
				pools = append(pools, v.str("id"))
			}
		}
	}
	for _, child := range m.Children {
		pools = append(pools, child.ids(known)...)
	}
	return pools
}

func (c *cleanup) bootstrapState() ([]byte, error) {
	m, err := c.bootstrap()
	if err != nil {
		return nil, err
	}
	if err := m.requireID(); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "infra-state-*") // 0700
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	file := filepath.Join(tmp, "state.json")
	if _, err := m.oci.out("resource-manager", "stack", "get-stack-tf-state", "--stack-id", m.id, "--file", file); err != nil {
		return nil, err
	}
	return os.ReadFile(file)
}

// stateIDs reads every state. A missing one looks empty to Terraform, so an empty state is an error too.
func (c *cleanup) stateIDs() (known map[string]bool, pools []string, err error) {
	known = map[string]bool{}
	for _, name := range append([]string{"bootstrap"}, cleanupStacks...) {
		var raw []byte
		if name == "bootstrap" {
			raw, err = c.bootstrapState()
		} else if l, openErr := c.open(name); openErr != nil {
			err = openErr
		} else if err = l.init(); err == nil {
			var out string
			out, err = output(l.tf("show", "-json"))
			raw = []byte(out)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the state of %s: %w", name, err)
		}
		var state struct {
			stateModule
			Values struct {
				Root stateModule `json:"root_module"`
			}
		}
		if json.Unmarshal(raw, &state) != nil {
			return nil, nil, fmt.Errorf("the state of %s is not readable JSON", name)
		}
		before := len(known)
		pools = append(append(pools, state.ids(known)...), state.Values.Root.ids(known)...)
		delete(known, "")
		if len(known) == before {
			return nil, nil, fmt.Errorf("the state of %s holds no resources", name)
		}
	}
	return known, pools, nil
}

// nodeIDs adds what OKE creates for a node pool: its instances with their boot volumes and VNICs.
func nodeIDs(oci *OCI, app, pool string, known map[string]bool) error {
	var p ociPool
	if err := oci.json(&p, "ce", "node-pool", "get", "--node-pool-id", pool); err != nil {
		return err
	}
	for _, n := range p.Data.Nodes {
		known[n.ID] = true
		if n.State == "DELETED" {
			continue
		}
		for _, kind := range []string{"boot-volume", "vnic"} {
			attached, err := ociRows(oci, "compute", kind+"-attachment", "list", "--compartment-id", app, "--availability-domain", n.AD, "--instance-id", n.ID)
			if err != nil {
				return err
			}
			for _, a := range attached {
				known[a.str(kind+"-id")] = true
			}
		}
	}
	return nil
}

func searchCompartment(oci *OCI, id string) (found []cleanupRow, err error) {
	args := []string{"search", "resource", "structured-search", "--limit", "1000", "--query-text", "query all resources where compartmentId = '" + id + "'"}
	for page := []string{}; ; {
		var res struct {
			Data struct{ Items []cleanupRow }
			Next string `json:"opc-next-page"`
		}
		if err := oci.json(&res, slices.Concat(args, page)...); err != nil {
			return nil, err
		}
		found = append(found, res.Data.Items...)
		if res.Next == "" {
			return found, nil
		}
		page = []string{"--page", res.Next}
	}
}

func (c *cleanup) orphans() error {
	known, pools, err := c.stateIDs()
	if err != nil {
		return fmt.Errorf("skipped, because managed resources would be listed as orphans: %w", err)
	}
	oci := c.root.oci
	compartments, err := portfolioCompartments(oci)
	if err != nil {
		return err
	}
	for _, p := range pools {
		if err := nodeIDs(oci, compartments["app"], p, known); err != nil {
			return fmt.Errorf("skipped, because the nodes would be listed as orphans: %w", err)
		}
	}
	var lines []string
	matched := false
	for name, id := range compartments {
		found, err := searchCompartment(oci, id)
		if err != nil {
			return fmt.Errorf("search in %s: %w", name, err)
		}
		for _, r := range found {
			matched = matched || known[r.str("identifier")]
			state, kind := strings.ToUpper(r.str("lifecycle-state")), r.str("resource-type")
			// Private IPs come and go with the VNICs of nodes, pods and gateways.
			if known[r.str("identifier")] || state == "TERMINATED" || state == "DELETED" || strings.EqualFold(kind, "PrivateIp") {
				continue
			}
			lines = append(lines, fmt.Sprintf("  %-16s %-24s %s", name, kind, r.str("display-name")))
		}
	}
	if !matched {
		return errors.New("search shows none of the resources Terraform manages, so it proves nothing. Check the DEFAULT profile")
	}
	if len(lines) == 0 {
		okf("Every resource in the %s compartments is in a Terraform state.", parentCompartment)
		return nil
	}
	slices.Sort(lines)
	fmt.Printf("Not in Terraform state, review by hand (compartment, type, name):\n%s\n", strings.Join(lines, "\n"))
	return nil
}
