package main

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Offline check of Argo CD's AppProject rules (kubernetes/projects) against every Application and what it
// renders, so a project that is too narrow shows up here and not as a sync error on the cluster. It follows
// Argo CD's own rules: an absent namespaceResourceWhitelist allows every namespaced kind, an absent or empty
// clusterResourceWhitelist allows no cluster-scoped kind, and the blacklists win.

const inCluster = "https://kubernetes.default.svc"

// argoGlob matches Argo CD's project patterns: `*` is any run of characters.
func argoGlob(pattern, s string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
	ok, _ := regexp.MatchString(re, s)
	return ok
}

func kindInList(group, kind string, entries []any) bool {
	return slices.ContainsFunc(entries, func(e any) bool {
		return argoGlob(str(m(e)["group"]), group) && argoGlob(str(m(e)["kind"]), kind)
	})
}

// kindPermitted is Argo CD's AppProject.IsGroupKindPermitted.
func kindPermitted(spec obj, group, kind string, namespaced bool) bool {
	if namespaced {
		white, hasWhite := spec["namespaceResourceWhitelist"]
		allowed := !hasWhite || len(list(white)) > 0 && kindInList(group, kind, list(white))
		return allowed && !kindInList(group, kind, list(spec["namespaceResourceBlacklist"]))
	}
	return kindInList(group, kind, list(spec["clusterResourceWhitelist"])) && !kindInList(group, kind, list(spec["clusterResourceBlacklist"]))
}

func destinationPermitted(spec obj, server, namespace string) bool {
	return slices.ContainsFunc(list(spec["destinations"]), func(d any) bool {
		return argoGlob(str(m(d)["server"]), server) && argoGlob(str(m(d)["namespace"]), namespace)
	})
}

func repoPermitted(spec obj, repo string) bool {
	return slices.ContainsFunc(list(spec["sourceRepos"]), func(r any) bool { return argoGlob(str(r), repo) })
}

// checkProjects needs `rendered`, the directory k8s-validate wrote: children.yaml (the root app's output) and
// one directory of rendered manifests per Application.
func checkProjects(rendered string) ([]string, error) {
	projects := map[string]obj{}
	files, _ := filepath.Glob(filepath.Join(k8sDir, "projects", "*.yaml"))
	for _, f := range files {
		docs, err := loadDocs(f)
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			if d["kind"] == "AppProject" {
				projects[str(m(d, "metadata")["name"])] = m(d, "spec")
			}
		}
	}
	var errs []string
	// The default project exists on every cluster with every right. It must be emptied.
	if d, ok := projects["default"]; !ok {
		errs = append(errs, "projects: kubernetes/projects has no default AppProject, so Argo CD's stock one (which allows everything) stays")
	} else if _, ok := d["namespaceResourceWhitelist"]; len(list(d["sourceRepos"])) > 0 || len(list(d["destinations"])) > 0 ||
		len(list(d["clusterResourceWhitelist"])) > 0 || !ok || len(list(d["namespaceResourceWhitelist"])) > 0 {
		errs = append(errs, "projects: the default AppProject must have no sourceRepos, destinations or whitelisted kinds (write every list out, empty)")
	}

	children, err := loadDocs(filepath.Join(rendered, "children.yaml"))
	if err != nil {
		return nil, err
	}
	root, err := loadDocs(filepath.Join(k8sDir, "root.yaml"))
	if err != nil {
		return nil, err
	}
	type app struct {
		doc  obj
		made []obj
	}
	var apps []app
	for _, r := range root {
		apps = append(apps, app{r, children})
	}
	for _, c := range children {
		var made []obj
		files, _ := filepath.Glob(filepath.Join(rendered, str(m(c, "metadata")["name"]), "*.yaml"))
		sort.Strings(files)
		for _, f := range files {
			docs, err := loadDocs(f)
			if err != nil {
				return nil, err
			}
			made = append(made, docs...)
		}
		apps = append(apps, app{c, made})
	}

	for _, a := range apps {
		name := str(m(a.doc, "metadata")["name"])
		spec := m(a.doc, "spec")
		pname := str(spec["project"])
		proj, ok := projects[pname]
		if !ok {
			errs = append(errs, fmt.Sprintf("projects: Application %s uses project %q, which kubernetes/projects does not define", name, pname))
			continue
		}
		fail := func(format string, args ...any) {
			errs = append(errs, fmt.Sprintf("projects: Application %s in project %s: ", name, pname)+fmt.Sprintf(format, args...))
		}
		srcs := list(spec["sources"])
		if len(srcs) == 0 {
			srcs = []any{spec["source"]}
		}
		for _, s := range srcs {
			if repo := str(m(s)["repoURL"]); !repoPermitted(proj, repo) {
				fail("source %s is not in sourceRepos", repo)
			}
		}
		dest := m(spec, "destination")
		server, destNS := str(dest["server"]), str(dest["namespace"])
		if !destinationPermitted(proj, server, destNS) {
			fail("destination %s %s is not in destinations", server, destNS)
		}
		if slices.Contains(list(m(spec, "syncPolicy")["syncOptions"]), any("CreateNamespace=true")) && !kindPermitted(proj, "", "Namespace", false) {
			fail("CreateNamespace=true needs Namespace in clusterResourceWhitelist")
		}
		seen := map[string]bool{}
		for _, d := range a.made {
			group, _, _ := strings.Cut(str(d["apiVersion"]), "/")
			if !strings.Contains(str(d["apiVersion"]), "/") {
				group = ""
			}
			kind, ns := str(d["kind"]), str(m(d, "metadata")["namespace"])
			// A rendered manifest with no namespace is taken as cluster-scoped, which is the strict reading.
			namespaced := ns != ""
			key := fmt.Sprintf("%s/%s/%s", group, kind, ns)
			if seen[key] {
				continue
			}
			seen[key] = true
			switch {
			case !kindPermitted(proj, group, kind, namespaced):
				scope := "cluster-scoped"
				if namespaced {
					scope = "namespaced"
				}
				fail("renders %s %s (%s), which the project does not permit", scope, strings.Trim(group+"/"+kind, "/"), ns)
			case namespaced && !destinationPermitted(proj, server, ns):
				fail("renders %s into namespace %s, which is not in destinations", kind, ns)
			}
		}
	}
	return errs, nil
}
