package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// The weekly maintenance workflow: maintenance-check looks for work, read-only, and maintenance-report keeps one
// GitHub issue in step with it. The repo is public, so both print and post fixed phrases and stack names only.
// Whatever terraform and oci say, errors included, is dropped.

const (
	checkOK      = "ok"
	checkChanged = "changed"
	checkFailed  = "failed"

	nodeImageCheck = "node-image"

	maintenanceLabel  = "maintenance"
	maintenanceAuthor = "github-actions[bot]"
	maintenanceMarker = "<!-- infra-maintenance:" // followed by the findings, so a change shows
)

// maintenanceStacks are the stacks CI may read.
func maintenanceStacks() []Stack {
	return slices.DeleteFunc(discoverStacks(), func(s Stack) bool {
		return s.Cloud != "oci" || s.InORM() || s.HiddenFromCI()
	})
}

// checkIDs names every check: one per stack, then the node image.
func checkIDs() []string {
	var ids []string
	for _, s := range maintenanceStacks() {
		ids = append(ids, s.Name)
	}
	return append(ids, nodeImageCheck)
}

// advice says what to do about a check on the laptop, where the detail may be printed.
func advice(id, status string) string {
	switch {
	case status == checkOK:
		return ""
	case id == nodeImageCheck && status == checkChanged:
		return "A newer OKE node image is available: run `infra nodes`"
	case id == nodeImageCheck:
		return "The node image check failed: run `infra nodes`"
	case status == checkChanged:
		return fmt.Sprintf("Drift or an unapplied change in `%s`: run `infra plan %s`", id, id)
	}
	return fmt.Sprintf("The drift check of `%s` failed: run `infra plan %s`", id, id)
}

func cmdMaintenanceCheck(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	stacks := maintenanceStacks()
	if len(stacks) == 0 {
		return errors.New("no OCI stacks to check. Run from the repository root")
	}
	o.maintenance = true
	result := map[string]string{}
	for _, s := range stacks {
		result[s.Name] = checkStatus(drifted(o, s))
	}
	result[nodeImageCheck] = checkStatus(newerNodeImage(o))

	failed := false
	for _, id := range checkIDs() {
		fmt.Printf("%-12s %-8s %s\n", id, result[id], advice(id, result[id]))
		failed = failed || result[id] == checkFailed
	}
	if path := os.Getenv("GITHUB_OUTPUT"); path != "" {
		// A failed check doesn't fail this job: the report job needs the result, and fails the run itself.
		return writeCheckResult(path, result)
	}
	if failed {
		return errors.New("a check failed")
	}
	return nil
}

// checkStatus drops the error on purpose: it can carry terraform or oci output.
func checkStatus(changed bool, err error) string {
	switch {
	case err != nil:
		return checkFailed
	case changed:
		return checkChanged
	}
	return checkOK
}

// drifted reports whether the live stack differs from this checkout. It writes nothing: no state lock, which CI
// has no right to take, and no plan file, so a plan saved for infra apply stays.
func drifted(o opts, s Stack) (bool, error) {
	l, err := openLocal(o, s)
	if err != nil {
		return false, err
	}
	if err := l.init(); err != nil {
		return false, err
	}
	// OCI answers a denied read with a 404, which Terraform takes for an empty state: it would then plan to create
	// everything and look like drift.
	if resources, err := output(l.tf("state", "list")); err != nil || strings.TrimSpace(resources) == "" {
		return false, errors.Join(errors.New("the state is empty or can't be read"), err)
	}
	logf("Comparing %s with the live state", s.Name)
	_, err = output(l.tf("plan", "-detailed-exitcode", "-lock=false", "-input=false"))
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		return true, nil
	}
	return false, err
}

// newerNodeImage compares the pool's image only. Whether a node lags it takes the boot volumes, which CI can't
// read, and the cluster, which it can't reach.
func newerNodeImage(o opts) (bool, error) {
	e, err := findNodePool(o)
	if err != nil {
		return false, err
	}
	want, err := wantedK8s()
	if err != nil {
		return false, err
	}
	_, current, newest, err := e.pool(want)
	return newest.ID != current.ID, err
}

func writeCheckResult(path string, result map[string]string) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "result=%s\n", b)
	return errors.Join(err, f.Close())
}

// parseCheckResult accepts only a finished check job and exactly the known checks and statuses.
func parseCheckResult(job, raw string) (map[string]string, bool) {
	var result map[string]string
	ids := checkIDs()
	if job != "success" || json.Unmarshal([]byte(raw), &result) != nil || len(result) != len(ids) {
		return nil, false
	}
	for _, id := range ids {
		if !slices.Contains([]string{checkOK, checkChanged, checkFailed}, result[id]) {
			return nil, false
		}
	}
	return result, true
}

func cmdMaintenanceReport(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	if os.Getenv("GITHUB_ACTIONS") != "true" || repo == "" {
		return errors.New("maintenance-report runs only in the maintenance workflow")
	}

	var findings, set []string
	failed := false
	result, ok := parseCheckResult(os.Getenv("MAINTENANCE_JOB_RESULT"), os.Getenv("MAINTENANCE_RESULT"))
	if !ok {
		failed = true
		findings, set = []string{"- The maintenance check itself failed: open the workflow run"}, []string{"check=" + checkFailed}
	}
	for _, id := range checkIDs() {
		if text := advice(id, result[id]); ok && text != "" {
			findings, set = append(findings, "- "+text), append(set, id+"="+result[id])
			failed = failed || result[id] == checkFailed
		}
	}

	if err := syncMaintenanceIssue(repo, findings, maintenanceMarker+" "+strings.Join(set, " ")+" -->"); err != nil {
		return err
	}
	if failed {
		return errors.New("a check failed; the maintenance issue says which")
	}
	return nil
}

type maintenanceIssue struct {
	Number      int
	State, Body string
	User        struct{ Login string }
}

// findMaintenanceIssue returns the issue this command keeps, the open one first, or nil. Anyone can open an issue
// here and copy the marker, so only the Actions bot's own count.
func findMaintenanceIssue(repo string) (*maintenanceIssue, error) {
	var pages [][]maintenanceIssue
	if err := ghJSON(&pages, "api", "--paginate", "--slurp", "repos/"+repo+"/issues?creator=github-actions%5Bbot%5D&state=all&per_page=100"); err != nil {
		return nil, fmt.Errorf("could not list the issues: %w", err)
	}
	var found *maintenanceIssue
	for _, i := range slices.Concat(pages...) {
		if i.User.Login == maintenanceAuthor && strings.Contains(i.Body, maintenanceMarker) && (found == nil || (found.State != "open" && i.State == "open")) {
			found = &i
		}
	}
	return found, nil
}

// syncMaintenanceIssue comments before it edits the body: a run that dies in between comments again next time
// instead of leaving a change nobody was told about.
func syncMaintenanceIssue(repo string, findings []string, marker string) error {
	issue, err := findMaintenanceIssue(repo)
	if err != nil {
		return err
	}
	issues := "repos/" + repo + "/issues"
	list := strings.Join(findings, "\n")
	body := "The weekly maintenance check found work for the laptop:\n\n" + list +
		"\n\nThe repo is public, so only the laptop shows the detail. This issue follows the check: a comment when the findings change, closed after a clean run.\n\n" + marker

	switch {
	case len(findings) == 0:
		if issue == nil || issue.State != "open" {
			okf("Nothing to do.")
			return nil
		}
		logf("All clean: closing issue #%d", issue.Number)
		_, err = gh("api", "--method", "PATCH", fmt.Sprintf("%s/%d", issues, issue.Number), "-f", "state=closed", "--silent")
	case issue == nil:
		logf("Opening the maintenance issue")
		if _, err = gh("label", "create", maintenanceLabel, "--repo", repo, "--force", "--color", "fbca04", "--description", "Work for the laptop, found by the maintenance check"); err != nil {
			return err
		}
		_, err = gh("api", "--method", "POST", issues, "-f", "title=Infrastructure maintenance", "-f", "body="+body, "-f", "labels[]="+maintenanceLabel, "--silent")
	case issue.State == "open" && strings.Contains(issue.Body, marker):
		okf("Issue #%d is up to date.", issue.Number)
	default:
		logf("The findings changed: updating issue #%d", issue.Number)
		run := fmt.Sprintf("%s/%s/actions/runs/%s", os.Getenv("GITHUB_SERVER_URL"), repo, os.Getenv("GITHUB_RUN_ID"))
		if _, err = gh("api", "--method", "POST", fmt.Sprintf("%s/%d/comments", issues, issue.Number), "-f", "body=The findings are now ("+run+"):\n\n"+list, "--silent"); err != nil {
			return err
		}
		_, err = gh("api", "--method", "PATCH", fmt.Sprintf("%s/%d", issues, issue.Number), "-f", "state=open", "-f", "body="+body, "--silent")
	}
	return err
}
