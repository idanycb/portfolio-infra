package main

import (
	"errors"
	"fmt"
)

// infra app-resolve APP: what the central workflow's validate job learns from the catalog.
// The workflow trusts these values and nothing the dispatch carried except the app name,
// so every one is checked here: the repo, worker and path by pattern, the kind and template against fixed lists.

// resolveApp loads the catalog and finds the app. It is offline.
func resolveApp(name string) (app, error) {
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return app{}, err
	}
	a, err := cat.find(name)
	if err != nil {
		return app{}, err
	}
	switch a.Kind {
	case kindWorkersStatic, kindWorkers:
	default:
		return app{}, fmt.Errorf("app %s has kind %q, which the central workflow cannot build", name, a.Kind)
	}
	return a, nil
}

// cmdAppResolve prints key=value lines that can be appended to $GITHUB_OUTPUT as they are.
// Every value is single-line and drawn from a pattern or a fixed list, so none can inject another output.
func cmdAppResolve(o opts) error {
	if len(o.args) != 1 {
		return errors.New("name one app: infra app-resolve APP")
	}
	a, err := resolveApp(o.args[0])
	if err != nil {
		return err
	}
	fmt.Printf("repo=%s\nworker=%s\nkind=%s\ntemplate=%s\npath=%s\n", a.Repo, a.Worker, a.Kind, a.Build.Template, a.Path)
	return nil
}
