package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// cluster-bootstrap: secret zero, Argo CD, projects, root app. Safe to run again at any point.

const storeFile = "kubernetes/platform/external-secrets-config/clustersecretstore.yaml"

func cmdClusterBootstrap(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := requireCmd("kubectl", "helm", "oci", "infisical"); err != nil {
		return err
	}
	if err := bootstrapPreflight(); err != nil {
		return err
	}
	closeCluster, err := clusterAccess(o)
	if err != nil {
		return err
	}
	defer closeCluster()
	if err := createNamespaces(argocdNamespace, esoNamespace); err != nil {
		return err
	}
	setup, err := openInfisicalSetup(o, true)
	if err != nil {
		return err
	}
	if err := setup.registerKeys(o); err != nil {
		return err
	}
	if err := seedIdentity(setup.identity); err != nil {
		return err
	}
	if _, err := kube("-n", esoNamespace, "get", "secret", "infisical-universal-auth"); err == nil {
		warnf("The old secret %s/infisical-universal-auth still exists. Delete it, and remove Universal Auth from the identity in Infisical.", esoNamespace)
	}
	if err := installArgoCD(); err != nil {
		return err
	}
	if err := applyRoot(); err != nil {
		return err
	}
	fmt.Fprint(os.Stderr, `
Next:
  infra cluster-keys              set the cluster's signing keys on the tunnel token gateway too (after the tunnel-token stack is applied)
  infra smoke                     wait for the first sync and run the milestone 1 checks
  infra tunnel                    in a second terminal, for the kubectl commands below (export the KUBECONFIG it prints)
  kubectl -n argocd get applications
  kubectl -n argocd port-forward svc/argocd-server 8080:443    the UI
  kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d
`)
	return nil
}

var (
	projectSlugLine = regexp.MustCompile(`(?m)^ *projectSlug: *(\S+)`)
	hostAPILine     = regexp.MustCompile(`(?m)^ *hostAPI: *(\S+)`)
)

// infisicalProject reads the project slug and API URL from the ClusterSecretStore.
func infisicalProject() (project, api string, err error) {
	b, err := os.ReadFile(storeFile)
	if err != nil {
		return "", "", err
	}
	if m := projectSlugLine.FindSubmatch(b); m != nil {
		project = string(m[1])
	}
	if m := hostAPILine.FindSubmatch(b); m != nil {
		api = string(m[1])
	}
	api = strings.TrimRight(or(os.Getenv("INFISICAL_API_URL"), api), "/")
	if project == "" || api == "" || strings.HasPrefix(project, "REPLACE_WITH_") {
		return "", "", fmt.Errorf("could not read projectSlug and hostAPI from %s", storeFile)
	}
	return project, api, nil
}

// bootstrapPreflight checks no placeholder is left, the ClusterSecretStore names
// its Infisical project, and GitHub serves the same kubernetes/ tree.
func bootstrapPreflight() error {
	if p := placeholders(); len(p) > 0 {
		fmt.Fprintln(os.Stderr, strings.Join(p, "\n"))
		return errors.New("fill in the placeholders above first")
	}
	if _, _, err := infisicalProject(); err != nil {
		return err
	}

	// Argo CD reads GitHub, not this checkout. A tree that is not pushed yet bootstraps something else.
	if os.Getenv("SKIP_REMOTE_CHECK") == "1" {
		return nil
	}
	root, err := rootSource()
	if err != nil {
		return err
	}
	logf("Checking that GitHub %s matches kubernetes/ here", root.TargetRevision)
	raw := strings.Replace(root.RepoURL, "https://github.com/", "https://raw.githubusercontent.com/", 1)
	raw = strings.TrimSuffix(raw, ".git") + "/" + root.TargetRevision
	client := &http.Client{Timeout: 20 * time.Second}
	var stale []string
	err = filepath.WalkDir(k8sDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		local, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		resp, err := client.Get(raw + "/" + filepath.ToSlash(p))
		if err != nil {
			stale = append(stale, p)
			return nil
		}
		remote, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !bytes.Equal(remote, local) {
			stale = append(stale, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(stale) > 0 {
		for _, s := range stale {
			fmt.Fprintln(os.Stderr, "    "+s)
		}
		return fmt.Errorf("these files differ from (or are missing on) %s@%s. Push kubernetes/ first, or set SKIP_REMOTE_CHECK=1", root.RepoURL, root.TargetRevision)
	}
	okf("kubernetes/ on GitHub matches.")
	return nil
}

// clusterAccess opens the Bastion tunnel and checks this user is cluster-admin on it. The caller defers the returned close.
func clusterAccess(o opts) (func(), error) {
	logf("Opening the Bastion tunnel and writing the kubeconfig")
	_, closeCluster, err := openCluster(o)
	if err != nil {
		return nil, err
	}
	if err := checkClusterAdmin(o); err != nil {
		closeCluster()
		return nil, err
	}
	return closeCluster, nil
}

func checkClusterAdmin(o opts) error {
	if _, err := kube("--request-timeout=20s", "get", "--raw", "/readyz"); err != nil {
		return errors.New("the private API endpoint does not answer through the Bastion tunnel")
	}
	if can, _ := kube("auth", "can-i", "*", "*"); strings.TrimSpace(can) != "yes" {
		userID := "<terraform_local_user_id>"
		boot := o
		boot.profile = "" // the bootstrap outputs need the root API-key profile
		if outs, err := stackOutputs(boot, "bootstrap"); err == nil {
			if id, _ := outputString(outs, "terraform_local_user_id"); strings.HasPrefix(id, "ocid1.user.") {
				userID = id
			}
		}
		return fmt.Errorf(`the OKE user behind this kubeconfig is not cluster-admin, and OKE grants no RBAC roles to non-Administrators by default.
A tenancy Administrators member must run this once, then re-run infra cluster-bootstrap:
    kubectl create clusterrolebinding terraform-local-admin --clusterrole=cluster-admin --user=%s
The ID is the terraform_local_user_id output of the bootstrap stack (infra output bootstrap)`, userID)
	}
	okf("Cluster reachable and this user can do everything.")
	return nil
}

func createNamespaces(names ...string) error {
	for _, ns := range names {
		if _, err := kube("get", "namespace", ns); err == nil {
			infof("namespace %s exists", ns)
			continue
		}
		manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
`, ns)
		if err := kubeApply(manifest); err != nil {
			return err
		}
		okf("Created namespace %s.", ns)
	}
	return nil
}

// infisical talks REST, so the CLI version does not matter; the CLI only supplies the login.
type infisical struct {
	api, token string
	client     *http.Client
}

func infisicalLogin(api string) (*infisical, error) {
	token, err := output(exec.Command("infisical", "user", "get", "token", "--plain", "--domain", api))
	if err != nil || strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("run 'infisical login --domain %s' first", api)
	}
	return &infisical{api: api, token: strings.TrimSpace(token), client: &http.Client{Timeout: 30 * time.Second}}, nil
}

// call sends a JSON request and returns the status and body.
func (i *infisical) call(method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, i.api+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+i.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := i.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("could not reach %s: %w", i.api, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// do is call for requests that must succeed, decoding the response into out.
func (i *infisical) do(what, method, path string, body, out any) error {
	status, b, err := i.call(method, path, body)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		var e struct{ Message string }
		msg := string(b)
		if json.Unmarshal(b, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		return fmt.Errorf("infisical: %s failed (HTTP %d): %.300s", what, status, msg)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func installArgoCD() error {
	srcs, err := appSources(filepath.Join(k8sDir, "apps", "argocd.yaml"))
	if err != nil {
		return err
	}
	var chart *appSource
	for i := range srcs {
		if srcs[i].Kind == "helm" {
			chart = &srcs[i]
		}
	}
	if chart == nil {
		return errors.New("kubernetes/apps/argocd.yaml has no Helm source")
	}
	if _, err := output(exec.Command("helm", "status", "argocd", "-n", argocdNamespace)); err == nil {
		infof("Argo CD is installed; it manages itself from kubernetes/apps/argocd.yaml now")
	} else {
		logf("Installing Argo CD %s with Helm", chart.Version)
		if err := runAttached(exec.Command("helm", "upgrade", "--install", "argocd", chart.Chart, "--repo", chart.RepoURL,
			"--version", chart.Version, "--namespace", argocdNamespace,
			"--values", filepath.Join(k8sDir, "platform", "argocd", "values.yaml"), "--wait", "--timeout", "10m")); err != nil {
			return err
		}
		okf("Argo CD installed.")
	}
	_, err = kube("wait", "--for=condition=Established", "--timeout=60s", "crd/applications.argoproj.io")
	return err
}

// cmdClusterProjects applies the Argo CD projects and then the root app. Argo CD never syncs the projects (a
// commit that can widen a project defeats it), so this is how a change under kubernetes/projects reaches the
// cluster. The root app comes along because its project has to exist first, and it is the one object that
// moves from the default project to root when the projects are first introduced.
func cmdClusterProjects(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := requireCmd("kubectl"); err != nil {
		return err
	}
	closeCluster, err := clusterAccess(o)
	if err != nil {
		return err
	}
	defer closeCluster()
	return applyRoot()
}

// applyProjects applies kubernetes/projects. It runs before the root app, whose project must exist first, and
// it empties the default project that Argo CD creates with every right.
func applyProjects() error {
	logf("Applying the Argo CD projects")
	if _, err := kube("wait", "--for=condition=Established", "--timeout=60s", "crd/appprojects.argoproj.io"); err != nil {
		return err
	}
	if _, err := kube("apply", "-k", filepath.Join(k8sDir, "projects")); err != nil {
		return err
	}
	okf("Projects root, platform, workloads applied; default is empty.")
	return nil
}

func applyRoot() error {
	if err := applyProjects(); err != nil {
		return err
	}
	logf("Applying the root app")
	if _, err := kube("apply", "-f", filepath.Join(k8sDir, "root.yaml")); err != nil {
		return err
	}
	root, err := rootSource()
	if err != nil {
		return err
	}
	okf("root applied; Argo CD syncs the rest from %s@%s.", root.RepoURL, root.TargetRevision)
	return nil
}
