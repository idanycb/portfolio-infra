package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppResolvePrintsOnlyWhatTheWorkflowMayTrust(t *testing.T) {
	appFiles(t, map[string]string{"site.yaml": testApp})
	var err error
	out := captureStdout(t, func() { err = cmdAppResolve(opts{args: []string{"site"}}) })
	if err != nil {
		t.Fatal(err)
	}
	want := "repo=owner/Site\nworker=site\nkind=workers-static\ntemplate=next-static\npath=\n"
	if out != want {
		t.Errorf("output = %q, want %q", out, want)
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if k, _, ok := strings.Cut(line, "="); !ok || strings.ContainsAny(k, " \t") {
			t.Errorf("%q is not a key=value line for $GITHUB_OUTPUT", line)
		}
	}
}

func TestAppResolvePrintsThePath(t *testing.T) {
	appFiles(t, map[string]string{"site.yaml": strings.Replace(testApp, "worker: site", "worker: site\npath: apps/site", 1)})
	var err error
	out := captureStdout(t, func() { err = cmdAppResolve(opts{args: []string{"site"}}) })
	if err != nil || !strings.HasSuffix(out, "\npath=apps/site\n") {
		t.Errorf("output = %q, err = %v", out, err)
	}
}

func TestAppResolveRejectsWhatItCannotBuild(t *testing.T) {
	cases := map[string]struct {
		files map[string]string
		args  []string
		want  string
	}{
		"unknown app": {map[string]string{"site.yaml": testApp}, []string{"other"}, `no app "other"`},
		"no catalog":  {map[string]string{}, []string{"site"}, "no catalog files"},
		"no app":      {map[string]string{"site.yaml": testApp}, nil, "name one app"},
		"oke kind": {map[string]string{"site.yaml": strings.Replace(testApp, "kind: workers-static", "kind: oke", 1)},
			[]string{"site"}, `kind "oke" is not supported`},
		"other kind": {map[string]string{"site.yaml": strings.Replace(testApp, "kind: workers-static", "kind: pages", 1)},
			[]string{"site"}, "is not one of"},
		"unknown template": {map[string]string{"site.yaml": strings.Replace(testApp, "next-static", "rails", 1)},
			[]string{"site"}, `build.template "rails" is not one of next-static`},
		"path outside the repo": {map[string]string{"site.yaml": strings.Replace(testApp, "worker: site", "worker: site\npath: ../infra", 1)},
			[]string{"site"}, "must be a folder in the repo"},
		"newline in path": {map[string]string{"site.yaml": strings.Replace(testApp, "worker: site", "worker: site\npath: \"a\\nkind=x\"", 1)},
			[]string{"site"}, "must be a folder in the repo"},
		"newline in input": {map[string]string{"site.yaml": testApp}, []string{"site\nkind=oke"}, "no app"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			appFiles(t, c.files)
			var err error
			out := captureStdout(t, func() { err = cmdAppResolve(opts{args: c.args}) })
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
			if out != "" {
				t.Errorf("printed %q despite failing", out)
			}
		})
	}
}

// Every template the catalog accepts needs a composite action, or the workflow would build nothing.
func TestEveryBuildTemplateHasACompositeAction(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range buildTemplates {
		if _, err := os.Stat(filepath.Join(root, ".github", "app-templates", name, "action.yml")); err != nil {
			t.Errorf("template %s has no composite action: %v", name, err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, ".github", "app-templates"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		found := false
		for _, n := range buildTemplates {
			found = found || n == e.Name()
		}
		if !found {
			t.Errorf(".github/app-templates/%s is not in buildTemplates, so no app can use it", e.Name())
		}
	}
}
