package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// An ORM stack runs in OCI Resource Manager under the tenancy's root identity.

const ormPlanFile = ".terraform/orm-plan-id"

type ormStack struct {
	s   Stack
	oci *OCI
	id  string
}

func openORM(o opts, s Stack) (*ormStack, error) {
	if inCI() {
		return nil, ciRefusal(s)
	}
	oci, err := o.authFor(s)
	if err != nil {
		return nil, err
	}
	if err := requireCmd("oci"); err != nil {
		return nil, err
	}
	return &ormStack{s: s, oci: oci}, nil
}

func (m *ormStack) displayName() string { return "portfolio-" + m.s.Name + "-" + m.s.Cloud }

func (m *ormStack) requireHomeRegion() error {
	var res struct {
		Data []struct {
			Home bool   `json:"is-home-region"`
			Name string `json:"region-name"`
		} `json:"data"`
	}
	if err := m.oci.json(&res, "iam", "region-subscription", "list", "--tenancy-id", m.oci.Tenancy, "--all"); err != nil {
		return fmt.Errorf("could not determine the tenancy home region: %w", err)
	}
	for _, r := range res.Data {
		if r.Home {
			if r.Name != m.oci.Region {
				return fmt.Errorf("bootstrap requires the home region %s. Retry with -r %s", r.Name, r.Name)
			}
			return nil
		}
	}
	return errors.New("could not determine the tenancy home region")
}

func (m *ormStack) findID() (string, error) {
	var res struct {
		Data json.RawMessage `json:"data"`
	}
	if err := m.oci.json(&res, "resource-manager", "stack", "list", "--all", "--compartment-id", m.oci.Tenancy,
		"--display-name", m.displayName(), "--lifecycle-state", "ACTIVE"); err != nil {
		return "", fmt.Errorf("could not list Resource Manager stacks: %w", err)
	}
	list, err := items[struct{ ID string }](res.Data)
	if err != nil {
		return "", err
	}
	switch len(list) {
	case 0:
		return "", nil
	case 1:
		return list[0].ID, nil
	}
	return "", fmt.Errorf("found %d stacks named '%s'. Remove the duplicates in the console", len(list), m.displayName())
}

func (m *ormStack) requireID() error {
	id, err := m.findID()
	if err != nil {
		return err
	}
	if id == "" {
		return fmt.Errorf("stack '%s' does not exist yet. Run: infra plan %s", m.displayName(), m.s.Name)
	}
	m.id = id
	return nil
}

// runJob starts a job, waits for any terminal state, prints the log and fails unless it succeeded.
func (m *ormStack) runJob(action string, extra ...string) (string, error) {
	logf("Starting %s job", action)
	var job struct {
		Data struct {
			ID    string `json:"id"`
			State string `json:"lifecycle-state"`
		} `json:"data"`
	}
	args := append([]string{"resource-manager", "job", "create-" + action + "-job",
		"--stack-id", m.id, "--display-name", action + "-" + time.Now().UTC().Format("20060102T150405Z"),
		"--wait-for-state", "SUCCEEDED", "--wait-for-state", "FAILED", "--wait-for-state", "CANCELED",
		"--max-wait-seconds", "1800", "--wait-interval-seconds", "5"}, extra...)
	if err := m.oci.json(&job, args...); err != nil {
		return "", fmt.Errorf("could not start or finish waiting for %s. Check Resource Manager before retrying: %w", action, err)
	}
	if job.Data.ID == "" || job.Data.State == "" {
		return "", errors.New("the job came back without an id or state")
	}

	logf("Job log")
	logs, err := m.oci.out("resource-manager", "job", "get-job-logs-content", "--job-id", job.Data.ID, "--query", "data", "--raw-output")
	switch {
	case err == nil && strings.TrimSpace(logs) != "" && strings.TrimSpace(logs) != "null":
		fmt.Println(strings.TrimRight(logs, "\n"))
	case action == "plan" && job.Data.State == "SUCCEEDED":
		return "", fmt.Errorf("plan log unavailable. No plan saved. Run: infra plan %s", m.s.Name)
	default:
		warnf("Could not fetch the job log.")
	}
	if job.Data.State != "SUCCEEDED" {
		return "", fmt.Errorf("job %s ended as %s", job.Data.ID, job.Data.State)
	}
	okf("Job %s succeeded.", job.Data.ID)
	return job.Data.ID, nil
}

// zipExcludes keeps state, secrets and local artefacts out of the upload (zip -x semantics: * crosses /).
var zipExcludes = []string{".terraform/*", "*.tfstate", "*.tfstate.*", "*.tfvars", "*.tfvars.json", "*.tfplan",
	"crash*.log", "override.tf", "override.tf.json", "*_override.tf", "*_override.tf.json"}

func excluded(rel string) bool {
	for _, p := range zipExcludes {
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
		if strings.HasPrefix(p, "*") {
			if ok, _ := path.Match(p, path.Base(rel)); ok {
				return true
			}
		}
		if strings.HasSuffix(p, "/*") && strings.HasPrefix(rel, strings.TrimSuffix(p, "*")) {
			return true
		}
	}
	return false
}

func zipStack(dir, dest string) error {
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	var files []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".terraform" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || excluded(rel) {
			return nil
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, rel := range files {
		w, err := zw.Create(rel)
		if err != nil {
			return err
		}
		f, err := os.Open(filepath.Join(dir, rel))
		if err != nil {
			return err
		}
		_, err = io.Copy(w, f)
		f.Close()
		if err != nil {
			return err
		}
	}
	return zw.Close()
}

// stackVariables merges terraform.tfvars.json (string values only, as Resource Manager wants) with the identity.
func (m *ormStack) stackVariables() (string, error) {
	vars := map[string]string{}
	file := filepath.Join(m.s.Dir, "terraform.tfvars.json")
	if b, err := os.ReadFile(file); err == nil {
		if json.Unmarshal(b, &vars) != nil {
			return "", fmt.Errorf("%s must be a JSON object of string values", file)
		}
		keys := make([]string, 0, len(vars))
		for k := range vars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		infof("Variables from %s: %s", file, strings.Join(keys, ", "))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	vars["tenancy_ocid"] = m.oci.Tenancy
	vars["region"] = m.oci.Region
	b, err := json.Marshal(vars)
	return string(b), err
}

func (m *ormStack) plan() error {
	if err := m.requireHomeRegion(); err != nil {
		return err
	}
	planPath := filepath.Join(m.s.Dir, ormPlanFile)
	if err := os.MkdirAll(filepath.Dir(planPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(planPath, nil, 0o644); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "infra-orm-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	logf("Packaging %s", m.s.Dir)
	zipFile := filepath.Join(tmp, "stack.zip")
	if err := zipStack(m.s.Dir, zipFile); err != nil {
		return err
	}
	variables, err := m.stackVariables()
	if err != nil {
		return err
	}

	if m.id, err = m.findID(); err != nil {
		return err
	}
	if m.id == "" {
		logf("Creating stack '%s' (Terraform %s)", m.displayName(), ormTFSeries())
		id, err := m.oci.out("resource-manager", "stack", "create", "--compartment-id", m.oci.Tenancy,
			"--display-name", m.displayName(), "--description", "Managed from the repository's infra CLI.",
			"--config-source", zipFile, "--terraform-version", ormTFSeries(), "--variables", variables,
			"--query", "data.id", "--raw-output")
		if err != nil {
			return fmt.Errorf("stack creation failed: %w", err)
		}
		m.id = strings.TrimSpace(id)
	} else {
		logf("Updating stack '%s'", m.displayName())
		if _, err := m.oci.out("resource-manager", "stack", "update", "--stack-id", m.id, "--config-source", zipFile,
			"--terraform-version", ormTFSeries(), "--variables", variables, "--force"); err != nil {
			return fmt.Errorf("stack update failed: %w", err)
		}
	}
	infof("Stack: %s", m.id)

	jobID, err := m.runJob("plan", "--job-operation-details-is-provider-upgrade-required", "true")
	if err != nil {
		return err
	}
	if err := os.WriteFile(planPath, []byte(jobID+"\n"), 0o644); err != nil {
		return err
	}
	okf("Review plan %s above, then run: infra apply %s", jobID, m.s.Name)
	return nil
}

func (m *ormStack) apply(yes bool) error {
	if err := m.requireHomeRegion(); err != nil {
		return err
	}
	b, _ := os.ReadFile(filepath.Join(m.s.Dir, ormPlanFile))
	saved := strings.TrimSpace(string(b))
	if saved == "" {
		return fmt.Errorf("no plan saved in this checkout. Run: infra plan %s", m.s.Name)
	}
	if err := m.requireID(); err != nil {
		return err
	}
	var res struct {
		Data json.RawMessage `json:"data"`
	}
	if err := m.oci.json(&res, "resource-manager", "job", "list", "--stack-id", m.id,
		"--sort-by", "TIMECREATED", "--sort-order", "DESC", "--limit", "1"); err != nil {
		return fmt.Errorf("could not list jobs: %w", err)
	}
	jobs, err := items[struct {
		ID        string `json:"id"`
		Operation string `json:"operation"`
		State     string `json:"lifecycle-state"`
		Created   string `json:"time-created"`
	}](res.Data)
	if err != nil {
		return err
	}
	if len(jobs) == 0 {
		return fmt.Errorf("the stack has no jobs yet. Run: infra plan %s", m.s.Name)
	}
	latest := jobs[0]
	switch {
	case latest.Operation != "PLAN":
		return fmt.Errorf("the latest job is a %s, not a plan. Run: infra plan %s", latest.Operation, m.s.Name)
	case latest.State != "SUCCEEDED":
		return fmt.Errorf("the latest plan job ended as %s. Fix it and run: infra plan %s", latest.State, m.s.Name)
	case latest.ID != saved:
		return fmt.Errorf("latest plan differs from the saved plan. Run: infra plan %s", m.s.Name)
	}
	infof("Plan job: %s", latest.ID)
	infof("Created:  %s", latest.Created)
	if err := confirm("apply", fmt.Sprintf("Apply this plan to stack '%s'?", m.displayName()), yes); err != nil {
		return err
	}
	_, err = m.runJob("apply", "--execution-plan-strategy", "FROM_PLAN_JOB_ID", "--execution-plan-job-id", latest.ID)
	return err
}

// outputs downloads the stack state into a private temp dir and returns its outputs.
func (m *ormStack) outputs() (map[string]tfOutput, error) {
	if err := m.requireID(); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "infra-state-*") // 0700
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	stateFile := filepath.Join(tmp, "state.json")
	if _, err := m.oci.out("resource-manager", "stack", "get-stack-tf-state", "--stack-id", m.id, "--file", stateFile); err != nil {
		return nil, fmt.Errorf("could not download the stack state: %w", err)
	}
	b, err := os.ReadFile(stateFile)
	if err != nil {
		return nil, err
	}
	var state struct {
		Outputs map[string]tfOutput `json:"outputs"`
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return nil, fmt.Errorf("stack state: %w", err)
	}
	return state.Outputs, nil
}
