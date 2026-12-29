package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	tfRoot              = "terraform"
	stateBucket         = "tf-state"
	ciHiddenStateBucket = "tf-state-local"

	// The newest Terraform that Resource Manager runs. Renovate moves it, together with
	// BOOTSTRAP_TERRAFORM in terraform.yml, when Oracle's list of supported versions grows.
	ormTFVersion = "1.5.7"
)

// ormTFSeries is ormTFVersion the way Resource Manager takes it: 1.5.x.
func ormTFSeries() string { return ormTFVersion[:strings.LastIndex(ormTFVersion, ".")] + ".x" }

// ciHiddenStacks hold or create credentials CI must not reach. Their state
// lives in a bucket CI cannot read, and the maintenance check skips them.
var ciHiddenStacks = []string{"database", "tunnel-token"}

// Stack is one Terraform root module: terraform/bootstrap/<cloud> or terraform/stacks/<cloud>/<name>.
type Stack struct {
	Name, Cloud, Dir string
}

func (s Stack) Key() string { return s.Name + "/" + s.Cloud }

// InORM reports whether the stack runs in OCI Resource Manager under the root identity.
func (s Stack) InORM() bool { return s.Key() == "bootstrap/oci" }

func (s Stack) HiddenFromCI() bool { return slices.Contains(ciHiddenStacks, s.Name) }

func (s Stack) StateBucket() string {
	if s.HiddenFromCI() {
		return ciHiddenStateBucket
	}
	return stateBucket
}

func (s Stack) StateKey() string { return s.Name + "/" + s.Cloud + "/terraform.tfstate" }

var stackName = regexp.MustCompile(`^[a-z0-9_-]+$`)

func discoverStacks() []Stack {
	var out []Stack
	seen := map[string]bool{}
	add := func(s Stack) {
		if !seen[s.Dir] && stackName.MatchString(s.Name) {
			seen[s.Dir] = true
			out = append(out, s)
		}
	}
	boot, _ := filepath.Glob(filepath.Join(tfRoot, "bootstrap", "*", "*.tf"))
	for _, f := range boot {
		dir := filepath.Dir(f)
		add(Stack{Name: "bootstrap", Cloud: filepath.Base(dir), Dir: dir})
	}
	stacks, _ := filepath.Glob(filepath.Join(tfRoot, "stacks", "*", "*", "*.tf"))
	for _, f := range stacks {
		dir := filepath.Dir(f)
		add(Stack{Name: filepath.Base(dir), Cloud: filepath.Base(filepath.Dir(dir)), Dir: dir})
	}
	slices.SortFunc(out, func(a, b Stack) int { return strings.Compare(a.Key(), b.Key()) })
	return out
}

func stackKeys() []string {
	var keys []string
	for _, s := range discoverStacks() {
		keys = append(keys, s.Key())
	}
	return keys
}

func findStack(cloud, name string) (Stack, error) {
	if _, err := os.Stat(tfRoot); err != nil {
		return Stack{}, fmt.Errorf("run from the repository root (no %s/ here)", tfRoot)
	}
	for _, s := range discoverStacks() {
		if s.Name == name && s.Cloud == cloud {
			return s, nil
		}
	}
	return Stack{}, fmt.Errorf("no stack %s/%s. Available (stack/cloud): %s", name, cloud, strings.Join(stackKeys(), " "))
}

// ociFor picks the OCI identity for a stack: the root profile for
// Resource Manager (a session, or an API key if the profile has no session),
// and the session-only TERRAFORM profile for everything else.
func (o opts) ociFor(s Stack) (*OCI, error) {
	if s.InORM() {
		return loadOCI(or(o.profile, "DEFAULT"), o.region)
	}
	return loadSession(or(o.profile, "TERRAFORM"), o.region)
}

func or(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func cmdStacks(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	for _, k := range stackKeys() {
		fmt.Println(k)
	}
	return nil
}

func terraform(s Stack, args ...string) []string {
	return append([]string{"terraform", "-chdir=" + s.Dir}, args...)
}

func cmdFmt(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	return runArgv(terraform(s, "fmt", "-recursive"))
}

func cmdValidate(o opts) error {
	s, err := o.onlyStack()
	if err != nil {
		return err
	}
	if err := runArgv(terraform(s, "fmt", "-check", "-recursive")); err != nil {
		return err
	}
	if _, err := output(cmdArgv(terraform(s, "init", "-backend=false", "-input=false"))); err != nil {
		return err
	}
	return runArgv(terraform(s, "validate"))
}
