package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// leak stands for anything terraform or oci may say that must never reach a public log.
const leak = "ocid1.leak.oc1..hunter2"

// Every call says leak on stderr, and on stdout where the output isn't parsed. $STATE/plan-<stack> is the plan's
// exit code. $FAIL names the one call that fails, $EMPTY the stack whose state holds nothing.
const fakeCheckTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
echo "Error: ` + leak + `" >&2
s=${1##*/}
[ "$FAIL" != "$2 $s" ] || { echo "` + leak + `"; exit 1; }
case "$2 $s" in
  init*) echo "` + leak + `" ;;
  state*) [ "$EMPTY" = "$s" ] || echo 'x.y["` + leak + `"]' ;;
  plan*) echo "id = ` + leak + `"; exit "$(cat "$STATE/plan-$s")" ;;
  "output oke") echo '{"cluster_id":{"value":"ocid1.cluster.x","sensitive":false}}' ;;
  "output network") echo '{"compartment_ids":{"value":{"app":"ocid1.compartment.app"},"sensitive":false}}' ;;
esac
`

// It knows no Bastion, boot volume or cluster call, so using one fails the check.
const fakeCheckOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
echo "ServiceError: ` + leak + `" >&2
case "$*" in *"$FAIL"*) [ -z "$FAIL" ] || { echo "` + leak + `"; exit 1; } ;; esac
case "$*" in
  *"session validate"*) ;;
  *"os ns get"*) echo ns1 ;;
  *"ce node-pool list"*) echo '{"data":[{"id":"ocid1.nodepool.x","name":"portfolio-oke-a1"}]}' ;;
  *"ce node-pool get"*) cat "$STATE/pool.json" ;;
  *"ce node-pool-options get"*) cat "$STATE/options.json" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac
`

// checkRepo is repo with network, oke and the local-only tunnel-token, and the fakes above.
func checkRepo(t *testing.T) (calls, state string) {
	t.Helper()
	calls, state = repo(t), t.TempDir()
	for _, s := range []string{"oke", "tunnel-token"} {
		os.MkdirAll("terraform/stacks/oci/"+s, 0o755)
		os.WriteFile("terraform/stacks/oci/"+s+"/versions.tf", []byte("terraform {\n  backend \"oci\" {}\n}\n"), 0o644)
	}
	writeOKEVersion(t, "v1.37.1")
	bin := filepath.Dir(calls)
	os.WriteFile(filepath.Join(bin, "terraform"), []byte(fakeCheckTerraform), 0o755)
	os.WriteFile(filepath.Join(bin, "oci"), []byte(fakeCheckOCI), 0o755)
	os.WriteFile(filepath.Join(state, "options.json"), []byte(optionsJSON), 0o644)
	t.Setenv("STATE", state)
	t.Setenv("FAIL", "")
	t.Setenv("EMPTY", "")
	t.Setenv("GITHUB_OUTPUT", "")
	return calls, state
}

// public is everything a command prints, its final error included.
func public(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() {
		stderr := os.Stderr
		os.Stderr = os.Stdout
		defer func() { os.Stderr = stderr }()
		if err = dispatch(args); err != nil {
			errorf("%v", err)
		}
	})
	return out, err
}

func TestMaintenanceCheckInCI(t *testing.T) {
	const newImage, oldImage = "ocid1.image.new", "ocid1.image.old"
	for _, tc := range []struct {
		name         string
		network, oke int // exit codes of terraform plan
		image, fail  string
		want         string
	}{
		{"clean", 0, 0, newImage, "", `{"network":"ok","node-image":"ok","oke":"ok"}`},
		{"drift and a newer image", 0, 2, oldImage, "", `{"network":"ok","node-image":"changed","oke":"changed"}`},
		{"a failed plan is not drift and stops nothing", 1, 2, oldImage, "", `{"network":"failed","node-image":"changed","oke":"changed"}`},
		{"an unknown exit code is a failure", 0, 3, newImage, "", `{"network":"ok","node-image":"ok","oke":"failed"}`},
		{"init fails", 0, 0, newImage, "init oke", `{"network":"ok","node-image":"failed","oke":"failed"}`},
		{"no state object", 0, 2, newImage, "state oke", `{"network":"ok","node-image":"ok","oke":"failed"}`},
		{"the session is gone", 0, 0, newImage, "session", `{"network":"failed","node-image":"failed","oke":"failed"}`},
		{"the node pool can't be read", 0, 0, newImage, "ce node-pool get", `{"network":"ok","node-image":"failed","oke":"ok"}`},
		{"the images can't be listed", 0, 0, newImage, "ce node-pool-options", `{"network":"ok","node-image":"failed","oke":"ok"}`},
		{"the pool's image is unknown", 0, 0, "ocid1.image.gone", "", `{"network":"ok","node-image":"failed","oke":"ok"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, state := checkRepo(t)
			os.WriteFile(filepath.Join(state, "plan-network"), []byte(strconv.Itoa(tc.network)), 0o644)
			os.WriteFile(filepath.Join(state, "plan-oke"), []byte(strconv.Itoa(tc.oke)), 0o644)
			os.WriteFile(filepath.Join(state, "pool.json"), []byte(poolJSON(tc.image)), 0o644)
			t.Setenv("FAIL", tc.fail)
			t.Setenv("CI", "true")
			result := filepath.Join(state, "github-output")
			t.Setenv("GITHUB_OUTPUT", result)

			out, err := public(t, "maintenance-check")
			if err != nil {
				t.Errorf("the job fails instead of handing over its result: %v", err)
			}
			if got := readFile(t, result); got != "result="+tc.want+"\n" {
				t.Errorf("result %s, want %s", got, tc.want)
			}
			if strings.Contains(out, "ocid1.") || strings.Contains(out, "hunter2") || strings.Contains(out, "Error:") {
				t.Errorf("printed tool output:\n%s", out)
			}
			for _, call := range strings.Split(readFile(t, calls), "\n") {
				if strings.Contains(call, " plan ") && !strings.HasSuffix(call, " plan -detailed-exitcode -lock=false -input=false") {
					t.Errorf("not a read-only plan: %s", call)
				}
				for _, never := range []string{"apply", "tunnel-token", "bootstrap", "bastion", "boot-volume", "object put"} {
					if strings.Contains(call, never) {
						t.Errorf("must not run: %s", call)
					}
				}
			}
		})
	}
}

// A denied read of the state object looks like an empty state, and its plan creates everything (exit 2).
func TestMaintenanceCheckNeverTakesAnEmptyStateForDrift(t *testing.T) {
	_, state := checkRepo(t)
	for _, s := range []string{"network", "oke"} {
		os.WriteFile(filepath.Join(state, "plan-"+s), []byte("2"), 0o644)
	}
	t.Setenv("CI", "true")
	t.Setenv("EMPTY", "oke")
	out, _ := public(t, "maintenance-check")
	if !strings.Contains(out, "The drift check of `oke` failed") || !strings.Contains(out, "unapplied change in `network`") {
		t.Errorf("printed:\n%s", out)
	}
}

func TestMaintenanceCheckOnTheLaptopFailsLoudlyAndKeepsTheSavedPlan(t *testing.T) {
	repo(t) // no oke stack, so the node image check can't find the pool
	t.Setenv("GITHUB_OUTPUT", "")
	if err := dispatch([]string{"plan", "network"}); err != nil {
		t.Fatal(err)
	}
	out, err := public(t, "maintenance-check")
	if err == nil || !strings.Contains(out, "run `infra nodes`") {
		t.Errorf("err %v, printed:\n%s", err, out)
	}
	if err := dispatch([]string{"apply", "network", "-y"}); err != nil {
		t.Errorf("the plan saved before the check no longer applies: %v", err)
	}
}

func TestParseCheckResult(t *testing.T) {
	checkRepo(t)
	const good = `{"network":"ok","oke":"changed","node-image":"failed"}`
	if r, ok := parseCheckResult("success", good); !ok || r["oke"] != checkChanged || r["node-image"] != checkFailed {
		t.Errorf("%s: %v %v", good, r, ok)
	}
	for _, tc := range [][2]string{
		{"failure", good}, {"cancelled", good}, {"skipped", good}, {"", good},
		{"success", ""}, {"success", "null"}, {"success", "{}"}, {"success", good + good},
		{"success", `{"network":"ok","oke":"ok"}`},
		{"success", `{"network":"ok","oke":"ok","node-image":"fine"}`},
		{"success", `{"network":"ok","oke":"ok","node-image":""}`},
		{"success", `{"network":"ok","oke":"ok","node-image":"ok","@everyone":"ok"}`},
		{"success", `{"network":"ok","oke":"ok","tunnel-token":"ok"}`},
		{"success", `{"network":"ok","oke":"ok","node-image":1}`},
	} {
		if r, ok := parseCheckResult(tc[0], tc[1]); ok {
			t.Errorf("job %q, result %q accepted as %v", tc[0], tc[1], r)
		}
	}
}

// The fake gh is this test binary: it keeps the issues in $STATE/issues.json.
const fakeIssuesGH = `#!/bin/sh
GO_WANT_FAKE_GH=1 exec "$INFRA_TEST_BIN" -test.run='^TestFakeIssuesGH$' -- "$@"
`

type fakeIssue struct {
	Number   int               `json:"number"`
	State    string            `json:"state"`
	Body     string            `json:"body"`
	User     map[string]string `json:"user"`
	Labels   []string          `json:"labels"`
	Comments []string          `json:"comments"`
}

func TestFakeIssuesGH(t *testing.T) {
	if os.Getenv("GO_WANT_FAKE_GH") != "1" {
		t.Skip("only runs as the fake gh")
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	file := filepath.Join(os.Getenv("STATE"), "issues.json")
	var issues []fakeIssue
	b, _ := os.ReadFile(file)
	json.Unmarshal(b, &issues)
	fields := map[string]string{}
	for i, a := range args {
		if a == "-f" {
			k, v, _ := strings.Cut(args[i+1], "=")
			fields[k] = v
		}
	}
	const root = "repos/owner/repo/issues"
	line := strings.Join(args[:min(4, len(args))], " ")
	var n int
	switch {
	case line == "api --paginate --slurp "+root+"?creator=github-actions%5Bbot%5D&state=all&per_page=100":
		json.NewEncoder(os.Stdout).Encode([][]fakeIssue{issues}) // strangers' too, so the client's own author check is tested
		os.Exit(0)
	case strings.HasPrefix(line, "label create maintenance --repo") && slices.Contains(args, "--force"):
		os.Exit(0)
	case line == "api --method POST "+root:
		issues = append(issues, fakeIssue{Number: len(issues) + 1, State: "open", Body: fields["body"],
			User: map[string]string{"login": "github-actions[bot]"}, Labels: []string{fields["labels[]"]}})
	case strings.HasSuffix(line, "/comments"):
		fmt.Sscanf(line, "api --method POST "+root+"/%d/comments", &n)
		issues[n-1].Comments = append(issues[n-1].Comments, fields["body"])
	case strings.HasPrefix(line, "api --method PATCH "):
		fmt.Sscanf(line, "api --method PATCH "+root+"/%d", &n)
		issues[n-1].State = fields["state"]
		if body, ok := fields["body"]; ok {
			issues[n-1].Body = body
		}
	default:
		fmt.Fprintln(os.Stderr, "unexpected:", args)
		os.Exit(1)
	}
	b, _ = json.Marshal(issues)
	os.WriteFile(file, b, 0o644)
	os.Exit(0)
}

func TestMaintenanceReportKeepsOneIssue(t *testing.T) {
	calls, state := checkRepo(t)
	exe, _ := os.Executable()
	os.WriteFile(filepath.Join(filepath.Dir(calls), "gh"), []byte(fakeIssuesGH), 0o755)
	for k, v := range map[string]string{"INFRA_TEST_BIN": exe, "GITHUB_ACTIONS": "true", "CI": "true", "GITHUB_REPOSITORY": "owner/repo",
		"GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "42", "MAINTENANCE_JOB_RESULT": "success"} {
		t.Setenv(k, v)
	}
	// Anyone can open an issue in a public repo and copy the marker.
	stranger := fakeIssue{Number: 1, State: "open", Body: maintenanceMarker + " oke=changed -->", User: map[string]string{"login": "mallory"}}
	file := filepath.Join(state, "issues.json")
	b, _ := json.Marshal([]fakeIssue{stranger})
	os.WriteFile(file, b, 0o644)

	const clean = `{"network":"ok","oke":"ok","node-image":"ok"}`
	const drift = `{"network":"ok","oke":"changed","node-image":"ok"}`
	const driftLine = "Drift or an unapplied change in `oke`: run `infra plan oke`"
	const imageLine = "A newer OKE node image is available: run `infra nodes`"
	for _, step := range []struct {
		name, job, result string
		fails             bool
		state             string // of the issue afterwards; empty when there is none
		comments          int
		has, hasNot       string
	}{
		{"clean, no issue", "success", clean, false, "", 0, "", ""},
		{"drift opens it", "success", drift, false, "open", 0, driftLine, imageLine},
		{"unchanged says nothing", "success", drift, false, "open", 0, driftLine, imageLine},
		{"another finding", "success", `{"network":"ok","oke":"changed","node-image":"changed"}`, false, "open", 1, imageLine, "network"},
		{"a failure is reported, not closed", "success", `{"network":"failed","oke":"ok","node-image":"ok"}`, true, "open", 2, "The drift check of `network` failed", "`oke`"},
		{"no result", "failure", "", true, "open", 3, "The maintenance check itself failed", "`network`"},
		{"still no result", "cancelled", "", true, "open", 3, "The maintenance check itself failed", ""},
		{"clean closes it", "success", clean, false, "closed", 3, "", ""},
		{"clean again", "success", clean, false, "closed", 3, "", ""},
		{"findings return", "success", drift, false, "open", 4, driftLine, "itself failed"},
	} {
		t.Setenv("MAINTENANCE_JOB_RESULT", step.job)
		t.Setenv("MAINTENANCE_RESULT", step.result)
		before := readFile(t, file)
		if _, err := public(t, "maintenance-report"); (err != nil) != step.fails {
			t.Fatalf("%s: %v", step.name, err)
		}
		if strings.Contains(step.name, "unchanged") && readFile(t, file) != before {
			t.Errorf("%s: wrote to GitHub", step.name)
		}
		var issues []fakeIssue
		json.Unmarshal([]byte(readFile(t, file)), &issues)
		if issues[0].State != "open" || issues[0].Body != stranger.Body || issues[0].Comments != nil {
			t.Fatalf("%s: touched a stranger's issue: %+v", step.name, issues[0])
		}
		if step.state == "" {
			if len(issues) != 1 {
				t.Fatalf("%s: opened an issue", step.name)
			}
			continue
		}
		if len(issues) != 2 {
			t.Fatalf("%s: %d issues, want the stranger's and ours", step.name, len(issues))
		}
		ours := issues[1]
		if ours.State != step.state || len(ours.Comments) != step.comments || !slices.Equal(ours.Labels, []string{"maintenance"}) {
			t.Errorf("%s: %+v", step.name, ours)
		}
		if !strings.Contains(ours.Body, step.has) || step.hasNot != "" && strings.Contains(ours.Body, step.hasNot) {
			t.Errorf("%s: body:\n%s", step.name, ours.Body)
		}
	}
}

func TestMaintenanceReportRunsOnlyInActions(t *testing.T) {
	repo(t)
	t.Setenv("GITHUB_ACTIONS", "")
	if err := dispatch([]string{"maintenance-report"}); err == nil || !strings.Contains(err.Error(), "only in the maintenance workflow") {
		t.Errorf("got %v", err)
	}
}
