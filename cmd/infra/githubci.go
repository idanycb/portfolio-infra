package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// setup-ci and rotate-secret: the GitHub environment CI deploys from, and the
// OCI identity-domain app whose client credentials CI exchanges its OIDC token with.

const (
	ciLock      = "OCI_CREDENTIAL_ROTATION_LOCK"
	ciLockStale = 30 * time.Minute
)

type githubCI struct {
	o                                  opts
	oci                                *OCI
	repo, repoID                       string
	ci                                 map[string]string // the bootstrap stack's github_ci output
	domain, trust, environment, branch string
	appPrefix, appDescription, envPath string
	lockPath                           string
}

func cmdSetupCI(o opts) error      { return githubCIRun(o, "setup-ci") }
func cmdRotateSecret(o opts) error { return githubCIRun(o, "rotate-secret") }

func gh(args ...string) (string, error) { return output(exec.Command("gh", args...)) }

func ghJSON(into any, args ...string) error {
	out, err := gh(args...)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(out), into)
}

// ghInput runs gh with body on stdin.
func ghInput(body string, args ...string) error {
	cmd := exec.Command("gh", args...)
	cmd.Stdin = strings.NewReader(body)
	_, err := output(cmd)
	return err
}

func githubCIRun(o opts, mode string) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := requireCmd("gh", "oci"); err != nil {
		return err
	}
	if _, err := gh("auth", "status"); err != nil {
		return errors.New("gh is not signed in. Run: gh auth login")
	}
	g := &githubCI{o: o}
	repo, err := gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
	if err != nil {
		return fmt.Errorf("could not resolve the GitHub repository: %w", err)
	}
	g.repo = strings.TrimSpace(repo)
	id, err := gh("api", "repos/"+g.repo, "--jq", ".id")
	if err != nil {
		return fmt.Errorf("could not read %s: %w", g.repo, err)
	}
	g.repoID = strings.TrimSpace(id)
	if _, err := strconv.ParseUint(g.repoID, 10, 64); err != nil {
		return errors.New("invalid GitHub repository ID")
	}

	boot, err := findStack(o.cloud, "bootstrap")
	if err != nil {
		return err
	}
	if !boot.InORM() {
		return errors.New("setup-ci and rotate-secret only work for Resource Manager stacks")
	}
	logf("Reading bootstrap outputs")
	m, err := openORM(o, boot)
	if err != nil {
		return err
	}
	g.oci = m.oci
	outs, err := m.outputs()
	if err != nil {
		return err
	}
	ci, ok := outs["github_ci"]
	if !ok || len(ci.Value) == 0 || string(ci.Value) == "null" {
		return errors.New("the bootstrap has no github_ci output yet. Run: infra plan bootstrap && infra apply bootstrap")
	}
	if g.ci, err = stringMap(ci.Value); err != nil {
		return fmt.Errorf("github_ci output: %w", err)
	}
	if g.ci["repository_id"] != g.repoID {
		return fmt.Errorf("the bootstrap trusts repository ID %s, but %s is %s. Fix github_repository_id", g.ci["repository_id"], g.repo, g.repoID)
	}
	g.domain, g.trust, g.environment, g.branch = g.ci["domain_url"], g.ci["trust_id"], g.ci["environment"], g.ci["branch"]
	g.appPrefix = "github-actions-ci-" + g.repoID + "-"
	g.appDescription = "GitHub Actions token exchange for repository " + g.repoID + ". Rotate with: infra rotate-secret"
	g.envPath = "repos/" + g.repo + "/environments/" + g.environment
	g.lockPath = "repos/" + g.repo + "/actions/variables"

	if mode == "setup-ci" {
		if err := confirm("configure", fmt.Sprintf("Set up '%s' and sync OCI variables for %s?", g.environment, g.repo), o.yes); err != nil {
			return err
		}
	} else {
		logf("Rotating credentials for %s in %s", g.repo, g.domain)
		if err := confirm("configure", fmt.Sprintf("Replace OCI_CLIENT_CREDENTIALS in '%s' and retire previous clients?", g.environment), o.yes); err != nil {
			return err
		}
	}

	if err := g.acquireLock(); err != nil {
		return err
	}
	defer func() {
		if _, err := gh("api", "--method", "DELETE", g.lockPath+"/"+ciLock, "--silent"); err != nil {
			warnf("Could not release %s.", ciLock)
		}
	}()

	if err := g.ensureEnvironment(mode == "setup-ci"); err != nil {
		return err
	}
	if mode == "setup-ci" {
		return g.syncVariables()
	}
	return g.rotate()
}

// acquireLock creates the lock variable holding the current time. A lock older
// than ciLockStale outlives any real run, so it was left by a killed one and is taken over.
func (g *githubCI) acquireLock() error {
	now := time.Now().UTC()
	_, err := gh("api", "--method", "POST", g.lockPath, "-f", "name="+ciLock, "-f", "value="+now.Format(time.RFC3339), "--silent")
	if err == nil {
		return nil
	}
	held, getErr := gh("api", g.lockPath+"/"+ciLock, "--jq", ".value")
	if getErr != nil {
		return fmt.Errorf("cannot acquire %s. Check repository variable permissions: %w", ciLock, err)
	}
	since, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(held))
	if parseErr == nil && now.Sub(since) < ciLockStale {
		return fmt.Errorf("another setup or rotation has held %s since %s. Retry after it finishes, or after %s if it was killed",
			ciLock, since.Format(time.RFC3339), since.Add(ciLockStale).Format(time.RFC3339))
	}
	warnf("Taking over %s, stale since %s.", ciLock, strings.TrimSpace(held))
	if _, err := gh("api", "--method", "PATCH", g.lockPath+"/"+ciLock, "-f", "name="+ciLock, "-f", "value="+now.Format(time.RFC3339), "--silent"); err != nil {
		return fmt.Errorf("cannot take over the stale %s: %w", ciLock, err)
	}
	return nil
}

// stringMap flattens a JSON object of scalars into strings (numbers keep their digits).
func stringMap(raw json.RawMessage) (map[string]string, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out[k] = s
		} else {
			out[k] = string(v)
		}
	}
	return out, nil
}

func (g *githubCI) ensureEnvironment(create bool) error {
	var pages []struct {
		TotalCount   int `json:"total_count"`
		Environments []struct {
			Name string `json:"name"`
		} `json:"environments"`
	}
	if err := ghJSON(&pages, "api", "--paginate", "--slurp", "repos/"+g.repo+"/environments?per_page=100"); err != nil {
		return fmt.Errorf("cannot list GitHub environments: %w", err)
	}
	var names []string
	for _, p := range pages {
		for _, e := range p.Environments {
			names = append(names, strings.ToLower(e.Name))
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(pages) == 0 || len(names) != pages[0].TotalCount {
		return errors.New("cannot verify existing environments: incomplete environment list")
	}

	if !slices.Contains(names, strings.ToLower(g.environment)) {
		if !create {
			return fmt.Errorf("missing environment '%s'. Run: infra setup-ci", g.environment)
		}
		reviewer, err := gh("api", "user", "--jq", ".id")
		if err != nil {
			return err
		}
		logf("Creating environment '%s' with the signed-in user as reviewer", g.environment)
		body := fmt.Sprintf(`{"reviewers":[{"type":"User","id":%s}],"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}`, strings.TrimSpace(reviewer))
		if err := ghInput(body, "api", "--method", "PUT", g.envPath, "--silent", "--input", "-"); err != nil {
			return fmt.Errorf("could not create environment '%s': %w", g.environment, err)
		}
		if err := g.addBranchPolicy(); err != nil {
			return err
		}
	}

	var env struct {
		Policy struct {
			Custom    bool `json:"custom_branch_policies"`
			Protected bool `json:"protected_branches"`
		} `json:"deployment_branch_policy"`
		Rules []struct {
			Type      string            `json:"type"`
			Reviewers []json.RawMessage `json:"reviewers"`
		} `json:"protection_rules"`
	}
	if err := ghJSON(&env, "api", g.envPath); err != nil {
		return err
	}
	reviewed := slices.ContainsFunc(env.Rules, func(r struct {
		Type      string            `json:"type"`
		Reviewers []json.RawMessage `json:"reviewers"`
	}) bool {
		return r.Type == "required_reviewers" && len(r.Reviewers) > 0
	})
	if !env.Policy.Custom || env.Policy.Protected || !reviewed {
		return fmt.Errorf("verify required reviewers and custom deployment branches on '%s', then retry", g.environment)
	}

	type branchPolicy struct{ Type, Name string }
	var policyPages []struct {
		TotalCount int            `json:"total_count"`
		Policies   []branchPolicy `json:"branch_policies"`
	}
	if err := ghJSON(&policyPages, "api", "--paginate", "--slurp", g.envPath+"/deployment-branch-policies?per_page=100"); err != nil {
		return fmt.Errorf("cannot list deployment policies for '%s': %w", g.environment, err)
	}
	var all []branchPolicy
	for _, p := range policyPages {
		all = append(all, p.Policies...)
	}
	// An earlier setup-ci that died right after creating the environment leaves it with no branch policy.
	if create && len(policyPages) > 0 && policyPages[0].TotalCount == 0 {
		logf("Restricting '%s' to branch '%s'", g.environment, g.branch)
		return g.addBranchPolicy()
	}
	if len(policyPages) == 0 || policyPages[0].TotalCount != 1 || !slices.Equal(all, []branchPolicy{{"branch", g.branch}}) {
		return fmt.Errorf("restrict '%s' to branch '%s' only. Remove additional branch or tag rules and retry", g.environment, g.branch)
	}
	return nil
}

func (g *githubCI) addBranchPolicy() error {
	if _, err := gh("api", "--method", "POST", g.envPath+"/deployment-branch-policies", "-f", "name="+g.branch, "-f", "type=branch", "--silent"); err != nil {
		return fmt.Errorf("add '%s' as the only deployment branch for '%s' and retry: %w", g.branch, g.environment, err)
	}
	return nil
}

func (g *githubCI) syncVariables() error {
	for _, v := range [][2]string{
		{"OCI_DOMAIN_URL", "domain_url"}, {"OCI_AUDIENCE", "audience"}, {"OCI_RES_TYPE", "resource_type"},
		{"OCI_TENANCY_OCID", "tenancy_ocid"}, {"OCI_REGION", "region"},
	} {
		if _, err := gh("variable", "set", v[0], "--repo", g.repo, "--env", g.environment, "--body", g.ci[v[1]]); err != nil {
			return fmt.Errorf("could not set variable %s on '%s': %w", v[0], g.environment, err)
		}
	}
	okf("Configured '%s'. For initial credentials, run: infra rotate-secret", g.environment)
	return nil
}

func (g *githubCI) idcs(args ...string) (string, error) {
	return g.oci.out(append(append([]string{"identity-domains"}, args...), "--endpoint", g.domain)...)
}

type ciApp struct{ id, clientID, name string }

func (g *githubCI) listApps() ([]ciApp, error) {
	out, err := g.idcs("apps", "list", "--all", "--filter", `displayName sw "github-actions-ci-"`, "--attributes", "id,name,displayName,description")
	if err != nil {
		return nil, err
	}
	var res struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, err
	}
	var wrapped struct {
		Resources json.RawMessage `json:"resources"`
	}
	if json.Unmarshal(res.Data, &wrapped) == nil && len(wrapped.Resources) > 0 {
		res.Data = wrapped.Resources
	}
	var apps []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"display-name"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(res.Data, &apps); err != nil {
		return nil, err
	}
	named := regexp.MustCompile(`^(` + regexp.QuoteMeta(g.appPrefix) + `|github-actions-ci-)[0-9]{8}T[0-9]{6}Z$`)
	owned, _, _ := strings.Cut(g.appDescription, " Rotate with:")
	var out2 []ciApp
	for _, a := range apps {
		// Match only up to the repository: the rotation hint after it changed when the Makefile went away.
		if strings.HasPrefix(a.Description, owned) && named.MatchString(a.DisplayName) && a.ID != "" && a.Name != "" {
			out2 = append(out2, ciApp{a.ID, a.Name, a.DisplayName})
		}
	}
	return out2, nil
}

// updateClients replaces the trust's allowed OAuth clients, guarded by its etag.
func (g *githubCI) updateClients(add string, remove []string) error {
	out, err := g.idcs("identity-propagation-trust", "get", "--identity-propagation-trust-id", g.trust)
	if err != nil {
		return err
	}
	var trust struct {
		Etag string `json:"etag"`
		Data struct {
			Clients []string `json:"oauth-clients"`
			Meta    struct {
				Version string `json:"version"`
			} `json:"meta"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &trust); err != nil {
		return err
	}
	version := or(trust.Etag, trust.Data.Meta.Version)
	if version == "" {
		return errors.New("trust has no etag or version")
	}
	var clients []string
	for _, c := range trust.Data.Clients {
		if !slices.Contains(remove, c) {
			clients = append(clients, c)
		}
	}
	if add != "" {
		clients = append(clients, add)
	}
	slices.Sort(clients)
	clients = slices.Compact(clients)
	if clients == nil {
		clients = []string{}
	}
	ops, _ := json.Marshal([]map[string]any{{"op": "replace", "path": "oauthClients", "value": clients}})
	_, err = g.idcs("identity-propagation-trust", "patch", "--identity-propagation-trust-id", g.trust,
		"--if-match", version, "--schemas", `["urn:ietf:params:scim:api:messages:2.0:PatchOp"]`, "--operations", string(ops))
	return err
}

func (g *githubCI) deleteApp(id string) error {
	g.idcs("app-status-changer", "put", "--app-status-changer-id", id, "--active", "false", "--force",
		"--schemas", `["urn:ietf:params:scim:schemas:oracle:idcs:AppStatusChanger"]`)
	_, err := g.idcs("app", "delete", "--app-id", id, "--force-delete", "true", "--force")
	return err
}

func (g *githubCI) rotate() error {
	old, err := g.listApps()
	if err != nil {
		return fmt.Errorf("could not list the CI apps in %s: %w", g.domain, err)
	}

	name := g.appPrefix + time.Now().UTC().Format("20060102T150405Z")
	logf("Creating app %s", name)
	out, err := g.idcs("app", "create",
		"--schemas", `["urn:ietf:params:scim:schemas:oracle:idcs:App"]`,
		"--display-name", name,
		"--description", g.appDescription,
		"--based-on-template", `{"value": "CustomWebAppTemplateId"}`,
		"--client-type", "confidential",
		"--is-o-auth-client", "true",
		"--allowed-grants", `["client_credentials"]`,
		"--active", "true")
	if err != nil {
		return fmt.Errorf("could not create the app: %w", err)
	}
	var created struct {
		Data struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Secret string `json:"client-secret"`
		} `json:"data"`
	}
	json.Unmarshal([]byte(out), &created)
	out = ""
	app := created.Data
	if app.ID == "" || app.Name == "" || app.Secret == "" {
		return errors.New("the new app came back without an id or secret")
	}

	stored, attached := false, false
	defer func() {
		if stored {
			return
		}
		warnf("Rolling back the new app.")
		if attached {
			if err := g.updateClients("", []string{app.Name}); err != nil {
				warnf("Could not detach the new client.")
			}
		}
		if err := g.deleteApp(app.ID); err != nil {
			warnf("Could not delete app %s.", app.ID)
		}
	}()

	logf("Allowing the new app on the trust")
	if err := g.updateClients(app.Name, nil); err != nil {
		return fmt.Errorf("could not update trust %s: %w", g.trust, err)
	}
	attached = true

	logf("Storing the credentials in GitHub")
	if err := ghInput(app.Name+":"+app.Secret, "secret", "set", "OCI_CLIENT_CREDENTIALS", "--repo", g.repo, "--env", g.environment); err != nil {
		return fmt.Errorf("could not store the credentials in GitHub. Previous OCI credentials have been retained: %w", err)
	}
	stored = true
	app.Secret = ""

	logf("Retiring previous clients for %s", g.repo)
	var stale []ciApp
	var staleClients []string
	for _, a := range old {
		if a.id != app.ID {
			stale = append(stale, a)
			staleClients = append(staleClients, a.clientID)
		}
	}
	if err := g.updateClients(app.Name, staleClients); err != nil {
		return fmt.Errorf("GitHub credentials updated, but old apps remain. Retry infra rotate-secret: %w", err)
	}
	for _, a := range stale {
		if err := g.deleteApp(a.id); err != nil {
			warnf("Could not delete %s; the next run retries.", a.name)
		} else {
			infof("Deleted %s", a.name)
		}
	}
	okf("CI credentials are fresh (%s).", name)
	return nil
}
