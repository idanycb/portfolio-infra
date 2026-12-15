package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// A local stack runs Terraform on this machine (or the CI runner) against
// state in Object Storage.

const (
	planFile     = ".terraform/infra.tfplan"
	planMetaFile = planFile + ".json"
	lockFile     = ".terraform/infra.lock"
)

type localStack struct {
	s         Stack
	oci       *OCI
	namespace string
	env       []string
}

// planMeta pins a saved plan to the plan file and the context it was made in.
type planMeta struct {
	Tenancy   string `json:"tenancy"`
	Profile   string `json:"profile"`
	Auth      string `json:"auth"`
	Region    string `json:"region"`
	Bucket    string `json:"bucket"`
	Namespace string `json:"namespace"`
	Key       string `json:"key"`
	SHA256    string `json:"sha256"`
}

var backendBlock = regexp.MustCompile(`(?m)^\s*backend\s+"oci"`)

// openLocal signs in, takes the stack lock and checks the stack keeps remote
// state. The lock is held until the process exits.
func openLocal(o opts, s Stack) (*localStack, error) {
	if s.InORM() {
		return nil, fmt.Errorf("%s runs in Resource Manager, not locally", s.Key())
	}
	if s.Cloud != "oci" {
		return nil, fmt.Errorf("local runs for %q are not implemented yet", s.Cloud)
	}
	if inCI() && s.LocalOnly() {
		return nil, fmt.Errorf("%s is applied from the laptop only, never from CI", s.Name)
	}
	oci, err := o.authFor(s)
	if err != nil {
		return nil, err
	}
	if err := requireCmd("terraform", "oci"); err != nil {
		return nil, err
	}
	if err := lockStack(s); err != nil {
		return nil, err
	}

	tf, _ := filepath.Glob(filepath.Join(s.Dir, "*.tf"))
	found := false
	for _, f := range tf {
		b, err := os.ReadFile(f)
		if err == nil && backendBlock.Match(b) {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf(`%s has no 'backend "oci" {}' block; state would stay on this machine`, s.Dir)
	}

	return &localStack{s: s, oci: oci, env: envWith(os.Environ(),
		"TF_VAR_oci_profile="+oci.Profile,
		"TF_VAR_region="+oci.Region,
		"TF_VAR_tenancy_ocid="+oci.Tenancy,
		"TF_IN_AUTOMATION=1",
		"OCI_CLI_AUTH="+oci.Auth,
	)}, nil
}

// heldLocks keeps each stack's lock file open, so the lock lasts as long as
// the process and a second use of the same stack in this process reuses it.
var heldLocks = map[string]*os.File{}

func lockStack(s Stack) error {
	path, err := filepath.Abs(filepath.Join(s.Dir, lockFile))
	if err != nil {
		return err
	}
	if heldLocks[path] != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("another Terraform command is running in %s", s.Dir)
	}
	heldLocks[path] = f
	return nil
}

func (l *localStack) tf(args ...string) *exec.Cmd {
	cmd := cmdArgv(terraform(l.s, args...))
	cmd.Env = l.env
	return cmd
}

func (l *localStack) init() error {
	ns, err := l.oci.out("os", "ns", "get", "--query", "data", "--raw-output")
	if err != nil {
		return fmt.Errorf("could not read the Object Storage namespace with profile [%s]: %w", l.oci.Profile, err)
	}
	l.namespace = strings.TrimSpace(ns)
	config := []string{
		"bucket=" + l.s.StateBucket(),
		"namespace=" + l.namespace,
		"key=" + l.s.StateKey(),
		"region=" + l.oci.Region,
		"config_file_profile=" + l.oci.Profile,
		"auth=SecurityToken",
	}
	args := []string{"init", "-input=false", "-reconfigure"}
	for _, c := range config {
		args = append(args, "-backend-config="+c)
	}
	logf("Initialising %s (state: %s/%s)", l.s.Dir, l.s.StateBucket(), l.s.StateKey())
	cmd := l.tf(args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		os.Stderr.Write(out.Bytes())
		return errors.New("terraform init failed")
	}
	return nil
}

func (l *localStack) planMeta() (planMeta, error) {
	b, err := os.ReadFile(filepath.Join(l.s.Dir, planFile))
	if err != nil {
		return planMeta{}, fmt.Errorf("cannot checksum saved plan: %w", err)
	}
	sum := sha256.Sum256(b)
	return planMeta{
		Tenancy: l.oci.Tenancy, Profile: l.oci.Profile, Auth: l.oci.Auth, Region: l.oci.Region,
		Bucket: l.s.StateBucket(), Namespace: l.namespace, Key: l.s.StateKey(), SHA256: hex.EncodeToString(sum[:]),
	}, nil
}

func (l *localStack) clearPlan() {
	os.Remove(filepath.Join(l.s.Dir, planMetaFile))
	os.Remove(filepath.Join(l.s.Dir, planFile))
}

func (l *localStack) plan() error {
	l.clearPlan()
	if err := l.init(); err != nil {
		return err
	}
	logf("Planning")
	if err := l.logged("plan", "-input=false", "-out="+planFile); err != nil {
		return err
	}
	meta, err := l.planMeta()
	if err != nil {
		return err
	}
	b, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(l.s.Dir, planMetaFile), b, 0o644); err != nil {
		return err
	}
	okf("Review the plan above, then run: infra apply %s", l.s.Name)
	return nil
}

func (l *localStack) apply(yes bool) error {
	saved, err := os.ReadFile(filepath.Join(l.s.Dir, planMetaFile))
	if fi, statErr := os.Stat(filepath.Join(l.s.Dir, planFile)); err != nil || statErr != nil || fi.Size() == 0 || len(saved) == 0 {
		return fmt.Errorf("no plan saved in this checkout. Run: infra plan %s", l.s.Name)
	}
	if err := l.init(); err != nil {
		return err
	}
	current, err := l.planMeta()
	if err != nil {
		return err
	}
	var want planMeta
	if json.Unmarshal(saved, &want) != nil || want != current {
		return fmt.Errorf("saved plan or OCI execution context changed. Run: infra plan %s", l.s.Name)
	}
	if err := confirm("apply", fmt.Sprintf("Apply the saved plan to %s?", l.s.Dir), yes); err != nil {
		return err
	}
	logf("Applying")
	if err := l.logged("apply", "-input=false", planFile); err != nil {
		return err
	}
	l.clearPlan()
	okf("Applied.")
	return nil
}

// tfOutput is one entry of terraform output -json, or of the outputs map in a state file.
type tfOutput struct {
	Value     json.RawMessage `json:"value"`
	Sensitive bool            `json:"sensitive"`
}

// publicOutputs replaces sensitive values with "(sensitive)".
func publicOutputs(all map[string]tfOutput) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(all))
	for k, v := range all {
		if v.Sensitive {
			out[k] = json.RawMessage(`"(sensitive)"`)
		} else {
			out[k] = v.Value
		}
	}
	return out
}

// outputs returns every output, sensitive ones included. Callers decide what to print.
func (l *localStack) outputs() (map[string]tfOutput, error) {
	if err := l.init(); err != nil {
		return nil, err
	}
	out, err := output(l.tf("output", "-json"))
	if err != nil {
		return nil, err
	}
	var all map[string]tfOutput
	if err := json.Unmarshal([]byte(out), &all); err != nil {
		return nil, fmt.Errorf("terraform output: %w", err)
	}
	return all, nil
}

// logged runs a plan or apply. In CI it prints a summary of the JSON stream
// and saves the full output to the private runs bucket, so public logs never
// show values.
func (l *localStack) logged(action string, args ...string) error {
	if !inCI() {
		return runAttached(l.tf(append([]string{action}, args...)...))
	}
	cmd := l.tf(append([]string{action, "-json"}, args...)...)
	cmd.Stdin, cmd.Stderr = os.Stdin, os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	var stream bytes.Buffer
	sc := bufio.NewScanner(io.TeeReader(pipe, &stream))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if line := summaryLine(sc.Bytes()); line != "" {
			fmt.Println(line)
		}
	}
	io.Copy(io.Discard, pipe)
	runErr := cmd.Wait()
	l.saveRunLog(action, runErr, stream.Bytes())
	return runErr
}

type tfEvent struct {
	Type       string `json:"type"`
	Message    string `json:"@message"`
	Diagnostic struct {
		Severity, Summary, Detail, Address string
	} `json:"diagnostic"`
	Outputs map[string]tfOutput `json:"outputs"`
}

func summaryLine(raw []byte) string {
	var e tfEvent
	if json.Unmarshal(raw, &e) != nil {
		return ""
	}
	switch e.Type {
	case "diagnostic":
		s := e.Diagnostic.Severity + ": " + e.Diagnostic.Summary
		if e.Diagnostic.Address != "" {
			s += " (" + e.Diagnostic.Address + ")"
		}
		return s
	case "planned_change", "resource_drift", "change_summary":
		return e.Message
	}
	return ""
}

func (l *localStack) saveRunLog(action string, runErr error, stream []byte) {
	rc := 0
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		rc = exitErr.ExitCode()
	} else if runErr != nil {
		rc = 1
	}
	var body bytes.Buffer
	g := os.Getenv
	fmt.Fprintf(&body, "Run:    %s/%s/actions/runs/%s (attempt %s)\n", g("GITHUB_SERVER_URL"), g("GITHUB_REPOSITORY"), g("GITHUB_RUN_ID"), g("GITHUB_RUN_ATTEMPT"))
	fmt.Fprintf(&body, "Commit: %s\nAction: %s (exit %d)\n\n", g("GITHUB_SHA"), action, rc)
	for _, raw := range bytes.Split(stream, []byte("\n")) {
		var e tfEvent
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		fmt.Fprintln(&body, e.Message)
		if e.Type == "diagnostic" && e.Diagnostic.Detail != "" {
			fmt.Fprintln(&body, "  "+e.Diagnostic.Detail)
		}
		if e.Type == "outputs" {
			b, _ := json.Marshal(publicOutputs(e.Outputs))
			fmt.Fprintln(&body, string(b))
		}
	}
	if action == "plan" && rc == 0 {
		show, err := output(l.tf("show", "-no-color", planFile))
		fmt.Fprintf(&body, "\n%s", show)
		if err != nil {
			warnf("The full %s output may be incomplete.", action)
		}
	}

	tmp, err := os.CreateTemp("", "infra-run-*.txt")
	if err != nil {
		warnf("Could not save the full %s output: %v", action, err)
		return
	}
	defer os.Remove(tmp.Name())
	tmp.Write(body.Bytes())
	tmp.Close()

	object := fmt.Sprintf("%s/%s/%s-%s/%s.txt", l.s.Name, l.s.Cloud, or(g("GITHUB_RUN_ID"), "unknown"), or(g("GITHUB_RUN_ATTEMPT"), "1"), action)
	if _, err := l.oci.out("os", "object", "put", "--namespace", l.namespace, "--bucket-name", runsBucket,
		"--name", object, "--file", tmp.Name(), "--content-type", "text/plain; charset=utf-8", "--no-multipart", "--force"); err != nil {
		warnf("Could not save the full %s output to bucket %s; only the summary above exists.", action, runsBucket)
		return
	}
	infof("Full %s output (private): oci os object get --bucket-name %s --name %s --file -", action, runsBucket, object)
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}
