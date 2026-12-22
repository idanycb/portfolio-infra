package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	k8sDir       = "kubernetes"
	k8sCache     = ".cache/k8s-validate"
	okeVariables = tfRoot + "/stacks/oci/oke/variables.tf"
	datreeSchema = "https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"
)

// The default sits above the variable's validation block, so the match can't run into another variable.
var okeVersionDefault = regexp.MustCompile(`variable "kubernetes_version" \{[^}]*?\sdefault\s*=\s*"v(\d+\.\d+\.\d+)"`)

// okeVersion reads the Kubernetes version the cluster runs (without the v) from the oke stack's variables.
func okeVersion(file string) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("read the cluster's Kubernetes version: %w", err)
	}
	m := okeVersionDefault.FindSubmatch(b)
	if m == nil {
		return "", fmt.Errorf("no kubernetes_version default like \"v1.37.1\" in %s; set K8S_VERSION to validate against another version", file)
	}
	return string(m[1]), nil
}

// cmdK8sValidate renders everything Argo CD would render and checks it, with no cluster.
func cmdK8sValidate(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := requireCmd("kustomize", "helm", "kubeconform", "yamllint"); err != nil {
		return err
	}
	kubeVersion := os.Getenv("K8S_VERSION")
	if kubeVersion == "" {
		v, err := okeVersion(okeVariables)
		if err != nil {
			return err
		}
		kubeVersion = v
	}
	cache, err := filepath.Abs(k8sCache)
	if err != nil {
		return err
	}
	for _, d := range []string{"charts", "schemas"} {
		if err := os.MkdirAll(filepath.Join(cache, d), 0o755); err != nil {
			return err
		}
	}
	helmEnv := envWith(os.Environ(), "HELM_CACHE_HOME="+cache+"/helm/cache", "HELM_CONFIG_HOME="+cache+"/helm/config", "HELM_DATA_HOME="+cache+"/helm/data")
	tmp, err := os.MkdirTemp("", "infra-k8s-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "rendered")

	logf("yamllint")
	if err := runAttached(exec.Command("yamllint", "-c", ".yamllint", "-f", "parsable", k8sDir)); err != nil {
		return fmt.Errorf("yamllint: %w", err)
	}
	okf("yamllint clean.")

	logf("Rendering the Applications under kubernetes/apps")
	children, err := output(exec.Command("kustomize", "build", filepath.Join(k8sDir, "apps")))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	childrenFile := filepath.Join(out, "children.yaml")
	if err := os.WriteFile(childrenFile, []byte(children), 0o644); err != nil {
		return err
	}
	sources, err := appSources(childrenFile)
	if err != nil {
		return err
	}

	var apps []renderedApp
	seen := map[string]bool{}
	for i, src := range sources {
		if !seen[src.App] {
			seen[src.App] = true
			apps = append(apps, renderedApp{src.App, src.Namespace, src.NamespaceLabels, src.Wave})
		}
		if src.Kind == "ref" {
			continue
		}
		dir := filepath.Join(out, src.App)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		file := filepath.Join(dir, fmt.Sprintf("%02d-%s.yaml", i+1, src.Kind))
		var rendered string
		switch src.Kind {
		case "helm":
			chart, err := fetchChart(helmEnv, filepath.Join(cache, "charts"), src)
			if err != nil {
				return fmt.Errorf("%s: %w", src.App, err)
			}
			args := []string{"template", src.ReleaseName, chart, "--namespace", src.Namespace, "--kube-version", kubeVersion}
			if !src.SkipCrds {
				args = append(args, "--include-crds")
			}
			for _, v := range src.ValueFiles {
				args = append(args, "--values", strings.TrimPrefix(v, "$values/"))
			}
			cmd := exec.Command("helm", args...)
			cmd.Env = helmEnv
			if rendered, err = output(cmd); err != nil {
				return fmt.Errorf("%s: %w", src.App, err)
			}
			infof("%s: helm %s %s", src.App, src.Chart, src.Version)
		case "path":
			if fi, err := os.Stat(src.Path); err != nil || !fi.IsDir() {
				return fmt.Errorf("%s: path %s does not exist", src.App, src.Path)
			}
			if _, err := os.Stat(filepath.Join(src.Path, "kustomization.yaml")); err == nil {
				if rendered, err = output(exec.Command("kustomize", "build", src.Path)); err != nil {
					return fmt.Errorf("%s: %w", src.App, err)
				}
			} else {
				files, _ := filepath.Glob(filepath.Join(src.Path, "*.yaml"))
				var b strings.Builder
				for _, f := range files {
					data, err := os.ReadFile(f)
					if err != nil {
						return err
					}
					b.Write(data)
					b.WriteString("\n---\n")
				}
				rendered = b.String()
			}
			infof("%s: path %s", src.App, src.Path)
		}
		if err := os.WriteFile(file, []byte(rendered), 0o644); err != nil {
			return err
		}
	}
	okf("Rendered %d Applications.", len(apps))

	logf("kubeconform (Kubernetes %s, CRD schemas from the Datree catalog)", kubeVersion)
	root, err := os.ReadFile(filepath.Join(k8sDir, "root.yaml"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "root.yaml"), root, 0o644); err != nil {
		return err
	}
	projectsYAML, err := output(exec.Command("kustomize", "build", filepath.Join(k8sDir, "projects")))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, "projects.yaml"), []byte(projectsYAML), 0o644); err != nil {
		return err
	}
	var manifests []string
	filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yaml") {
			manifests = append(manifests, p)
		}
		return nil
	})
	sort.Strings(manifests)
	kc := exec.Command("kubeconform", append([]string{"-strict", "-ignore-missing-schemas", "-output", "json", "-summary", "-verbose",
		"-kubernetes-version", kubeVersion, "-cache", filepath.Join(cache, "schemas"),
		"-schema-location", "default", "-schema-location", datreeSchema}, manifests...)...)
	var kcOut bytes.Buffer
	kc.Stdout, kc.Stderr = &kcOut, os.Stderr
	kcErr := kc.Run()
	var result struct {
		Resources []struct {
			Filename, Kind, Name, Version, Status, Msg string
		}
		Summary struct{ Valid, Invalid, Errors, Skipped int }
	}
	if err := json.Unmarshal(kcOut.Bytes(), &result); err != nil {
		return fmt.Errorf("kubeconform output: %w", err)
	}
	if kcErr != nil {
		for _, r := range result.Resources {
			if r.Status != "statusValid" && r.Status != "statusSkipped" {
				fmt.Fprintf(os.Stderr, "FAIL: %s/%s in %s: %s\n", r.Kind, or(r.Name, "?"), strings.TrimPrefix(r.Filename, out+"/"), r.Msg)
			}
		}
		return fmt.Errorf("kubeconform found invalid manifests")
	}
	s := result.Summary
	okf("kubeconform: valid %d, invalid %d, errors %d, skipped %d", s.Valid, s.Invalid, s.Errors, s.Skipped)
	skipped := map[string]int{}
	for _, r := range result.Resources {
		if r.Status == "statusSkipped" {
			// Only CRD groups must contain a dot. A skipped v1 or apps/v1 means there are no schemas for this version.
			if group, _, _ := strings.Cut(r.Version, "/"); !strings.Contains(group, ".") {
				return fmt.Errorf("kubeconform has no %s %s schema for Kubernetes %s, so core manifests would go unvalidated", r.Version, r.Kind, kubeVersion)
			}
			skipped[r.Kind]++
		}
	}
	if len(skipped) > 0 {
		var parts []string
		for k, n := range skipped {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
		sort.Strings(parts)
		warnf("No schema, so not validated: %s.", strings.Join(parts, ", "))
	}

	// K8S_VALIDATE_KEEP=<dir> keeps the rendered manifests for inspection.
	if keep := os.Getenv("K8S_VALIDATE_KEEP"); keep != "" {
		if err := os.CopyFS(keep, os.DirFS(out)); err != nil {
			return err
		}
		os.WriteFile(filepath.Join(keep, "kubeconform.json"), kcOut.Bytes(), 0o644)
	}

	logf("Pins, Pod Security, default-deny and NetworkPolicy selectors")
	problems, summary, err := checkRendered(out, apps)
	if err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Println("FAIL: " + p)
	}
	fmt.Println(summary)
	if len(problems) > 0 {
		return exitCode(1)
	}

	logf("Argo CD projects against every Application")
	projectProblems, err := checkProjects(out)
	if err != nil {
		return err
	}
	for _, p := range projectProblems {
		fmt.Println("FAIL: " + p)
	}
	if len(projectProblems) > 0 {
		return exitCode(1)
	}
	okf("Every Application fits its project; default is empty.")

	if matches := placeholders(); len(matches) > 0 {
		warnf("Placeholders still to fill before 'infra cluster-bootstrap':")
		for _, l := range matches {
			infof("%s", l)
		}
	}
	okf("kubernetes/ validates.")
	return nil
}

// fetchChart pulls the Application's chart once into the cache, so reruns need no registry.
func fetchChart(env []string, cache string, src appSource) (string, error) {
	dest := filepath.Join(cache, src.Chart, src.Version)
	if found, _ := filepath.Glob(filepath.Join(dest, "*.tgz")); len(found) > 0 {
		return found[0], nil
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", err
	}
	args := []string{"pull", src.Chart, "--repo", src.RepoURL, "--version", src.Version, "--destination", dest}
	if !strings.HasPrefix(src.RepoURL, "http") {
		args = []string{"pull", "oci://" + src.RepoURL + "/" + src.Chart, "--version", src.Version, "--destination", dest}
	}
	cmd := exec.Command("helm", args...)
	cmd.Env = env
	if _, err := output(cmd); err != nil {
		return "", err
	}
	found, _ := filepath.Glob(filepath.Join(dest, "*.tgz"))
	if len(found) == 0 {
		return "", fmt.Errorf("helm pull left no chart in %s", dest)
	}
	return found[0], nil
}

var placeholderLine = regexp.MustCompile(`^[^#]*REPLACE_WITH_`)

// placeholders lists file:line:text for every uncommented REPLACE_WITH_ under kubernetes/.
func placeholders() []string {
	var out []string
	filepath.WalkDir(k8sDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for i, line := range strings.Split(string(b), "\n") {
			if placeholderLine.MatchString(line) {
				out = append(out, fmt.Sprintf("%s:%d:%s", p, i+1, line))
			}
		}
		return nil
	})
	return out
}
