package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/term"
)

// infra app-add: onboard one catalog app on Cloudflare. Every step converges, so a rerun
// changes nothing but the deploy token, which it rotates.

// centralRepo holds the deploy-<app> environments and runs every app's build and deploy.
const centralRepo = "idanycb/portfolio-infra"

// deployBranch is the only central-repo branch whose runs may use a deploy-<app> environment.
const deployBranch = "main"

// now is a variable so tests can fix the date in a token's name.
var now = time.Now

var secretKeyPattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// appAddNeeds are the temporary token's permissions. The zone ones only matter when the app has hostnames.
func appAddNeeds(a app) []need {
	perms := []permission{permTokensWrite, permWorkersAdmin}
	if len(a.Domains) > 0 || len(a.Redirects) > 0 {
		perms = append(perms, permWorkersRoutes, permDNSWrite)
	}
	if len(a.Redirects) > 0 {
		perms = append(perms, permRedirectsWrite)
	}
	if a.APIHostname != "" {
		perms = append(perms, permDNSWrite, permTunnelRead)
	}
	return needs(perms...)
}

func cmdAppAdd(o opts) error {
	if len(o.args) != 1 {
		return errors.New("name one app: infra app-add APP")
	}
	if err := laptopOnly(); err != nil {
		return err
	}
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return err
	}
	a, err := cat.find(o.args[0])
	if err != nil {
		return err
	}
	if err := requireGitHub(); err != nil {
		return err
	}
	c, err := askToken("app-add", appAddNeeds(a))
	if err != nil {
		return err
	}
	// The temporary token dies with the command, whatever happens in between.
	defer func() {
		if err := c.revokeToken(c.tokenID); err != nil {
			warnf("Could not revoke the temporary token: %v. It expires today; revoke it in the dashboard if you can.", err)
		} else {
			okf("Revoked the temporary token.")
		}
	}()
	return appAdd(c, a)
}

func requireGitHub() error {
	if err := requireCmd("gh"); err != nil {
		return err
	}
	if _, err := gh("auth", "status"); err != nil {
		return errors.New("gh is not signed in. Run: gh auth login")
	}
	return nil
}

// summary is what app-add did, printed at the end. It holds no secret value.
type summary struct {
	worker, tag, token string
	domains, redirects []string
	secrets            []string
}

func appAdd(c *cfClient, a app) error {
	var sum summary
	sum.worker = a.Worker
	var zoneID string
	if len(a.Domains) > 0 || len(a.Redirects) > 0 || a.APIHostname != "" {
		z, err := c.zone(c.cfg.Zone)
		if err != nil {
			return err
		}
		zoneID = z.ID
	}

	logf("Worker %s", a.Worker)
	tag, created, err := c.ensureWorker(a.Worker)
	if err != nil {
		return err
	}
	sum.tag = tag
	if created {
		okf("Created Worker %s with a placeholder that answers 503.", a.Worker)
	} else {
		infof("Worker %s exists; its code is left alone.", a.Worker)
	}

	if len(a.Domains) > 0 {
		logf("Custom domains")
		attached, err := c.ensureDomains(a, zoneID)
		if err != nil {
			return err
		}
		for _, h := range attached {
			okf("Attached %s.", h)
		}
		if len(attached) == 0 {
			infof("Every domain is already attached.")
		}
		sum.domains = a.Domains
	}

	if len(a.Redirects) > 0 {
		logf("Redirects")
		for _, r := range a.Redirects {
			created, err := c.ensureRedirectRecord(zoneID, r.From)
			if err != nil {
				return err
			}
			if created {
				okf("Created the proxied DNS record for %s.", r.From)
			}
			sum.redirects = append(sum.redirects, r.From+" -> "+r.To)
		}
		changed, err := c.ensureRedirectRules(a, zoneID)
		if err != nil {
			return err
		}
		if changed {
			okf("Updated the redirect rules.")
		} else {
			infof("The redirect rules are already right.")
		}
	}

	if a.APIHostname != "" {
		logf("API hostname")
		created, err := c.ensureAPIRecord(zoneID, a.APIHostname)
		if err != nil {
			return err
		}
		if created {
			okf("Created the proxied CNAME from %s to tunnel %s.", a.APIHostname, c.cfg.Tunnel.Name)
		} else {
			infof("%s already points to the tunnel.", a.APIHostname)
		}
	}

	logf("Deploy token")
	name, err := rotateDeployToken(c, a, tag)
	if err != nil {
		return err
	}
	sum.token = name

	if a.AssetsOnly {
		infof("Worker %s is assets only, so it has no secrets to ask for.", a.Worker)
	} else {
		logf("Worker secrets")
		if sum.secrets, err = promptSecrets(c, a.Worker); err != nil {
			return err
		}
	}
	printSummary(a, sum)
	return nil
}

// rotateDeployToken mints this run's token, proves it works, stores it in the app's
// GitHub environment, and only then revokes the older ones.
func rotateDeployToken(c *cfClient, a app, tag string) (string, error) {
	name := deployTokenName(a.Name, now())
	id, value, err := c.mintDeployToken(name, tag)
	if err != nil {
		return "", err
	}
	revokeNew := func(why error) error {
		if err := c.revokeToken(id); err != nil {
			warnf("Could not revoke the new token %s (%s). Revoke it in the dashboard.", name, id)
		}
		return why
	}
	if err := c.deployTokenWorks(value, a.Worker); err != nil {
		return "", revokeNew(fmt.Errorf("the new token %s cannot reach Worker %s, so it was revoked: %w", name, a.Worker, err))
	}
	if err := storeDeployToken(a, c.accountID, value); err != nil {
		return "", revokeNew(fmt.Errorf("could not store the deploy token, so it was revoked: %s", strings.ReplaceAll(err.Error(), value, "[token]")))
	}
	okf("Stored %s in %s, environment %s.", name, centralRepo, deployEnv(a))

	stale, err := c.staleDeployTokens(a.Name, id)
	if err != nil {
		return name, fmt.Errorf("the new token is stored, but the old ones were not revoked. Rerun infra app-add %s: %w", a.Name, err)
	}
	var failed []string
	for _, t := range stale {
		if err := c.revokeToken(t.ID); err != nil {
			warnf("Could not revoke %s (%s): %v", t.Name, t.ID, err)
			failed = append(failed, t.Name)
			continue
		}
		infof("Revoked %s (%s).", t.Name, t.ID)
	}
	if len(failed) > 0 {
		return name, fmt.Errorf("the new token is stored, but %d old deploy token(s) are still valid. Rerun infra app-add %s", len(failed), a.Name)
	}
	return name, nil
}

func deployEnv(a app) string { return "deploy-" + a.Name }

// storeDeployToken puts the token in the app's environment of the central repo. The value goes in on stdin only.
func storeDeployToken(a app, accountID, value string) error {
	env := deployEnv(a)
	if err := ensureDeployEnvironment(env); err != nil {
		return err
	}
	if _, err := gh("variable", "set", "CLOUDFLARE_ACCOUNT_ID", "--repo", centralRepo, "--env", env, "--body", accountID); err != nil {
		return fmt.Errorf("set variable CLOUDFLARE_ACCOUNT_ID on '%s': %w", env, err)
	}
	cmd := exec.Command("gh", "secret", "set", "CLOUDFLARE_API_TOKEN", "--repo", centralRepo, "--env", env)
	cmd.Stdin = strings.NewReader(value)
	if _, err := output(cmd); err != nil {
		return fmt.Errorf("set secret CLOUDFLARE_API_TOKEN on '%s': %w", env, err)
	}
	return nil
}

// ensureDeployEnvironment converges the environment on "deploys only from branch main", creating it
// when missing. A custom branch policy rather than "protected branches", because the central repo's
// main has no branch protection (the operator pushes to it directly), so that setting would refuse
// every deploy.
func ensureDeployEnvironment(env string) error {
	path := "repos/" + centralRepo + "/environments/" + env
	var e struct {
		Policy *struct {
			Custom    bool `json:"custom_branch_policies"`
			Protected bool `json:"protected_branches"`
		} `json:"deployment_branch_policy"`
	}
	out, err := gh("api", path)
	switch {
	case err == nil:
		if err := json.Unmarshal([]byte(out), &e); err != nil {
			return fmt.Errorf("could not read environment '%s': %w", env, err)
		}
	case strings.Contains(err.Error(), "404"):
		logf("Creating environment '%s'", env)
	default:
		return fmt.Errorf("could not read environment '%s': %w", env, err)
	}
	if e.Policy == nil || !e.Policy.Custom || e.Policy.Protected {
		logf("Limiting environment '%s' to deployments from branch %s", env, deployBranch)
		body := `{"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}`
		if err := ghInput(body, "api", "--method", "PUT", path, "--silent", "--input", "-"); err != nil {
			return fmt.Errorf("could not set the branch policy of environment '%s': %w", env, err)
		}
	}
	var pages []struct {
		Policies []struct{ Name, Type string } `json:"branch_policies"`
	}
	if err := ghJSON(&pages, "api", "--paginate", "--slurp", path+"/deployment-branch-policies?per_page=100"); err != nil {
		return fmt.Errorf("could not list the branch policies of environment '%s': %w", env, err)
	}
	for _, p := range pages {
		for _, b := range p.Policies {
			if b.Name == deployBranch && b.Type != "tag" {
				return nil
			}
		}
	}
	body := fmt.Sprintf(`{"name":%q,"type":"branch"}`, deployBranch)
	if err := ghInput(body, "api", "--method", "POST", path+"/deployment-branch-policies", "--silent", "--input", "-"); err != nil {
		return fmt.Errorf("could not allow branch %s on environment '%s': %w", deployBranch, env, err)
	}
	return nil
}

// promptLine asks one question on the terminal. A variable so tests can answer.
var promptLine = func(prompt string, hidden bool) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if hidden && stdinIsTerminal() {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	return readLine(os.Stdin)
}

// readLine reads one line a byte at a time, so it leaves the rest of stdin to the next reader.
func readLine(r io.Reader) (string, error) {
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := r.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				return strings.TrimRight(string(line), "\r"), nil
			}
			line = append(line, buf[0])
		}
		if err != nil {
			if err == io.EOF && len(line) > 0 {
				return string(line), nil
			}
			return string(line), err
		}
	}
}

// promptSecrets asks for secrets as a name (shown) then a value (hidden) until the name is empty,
// writing each as a Worker secret. It returns the Worker's secret names afterwards.
func promptSecrets(c *cfClient, worker string) ([]string, error) {
	have, err := c.workerSecretNames(worker)
	if err != nil {
		return nil, err
	}
	if len(have) > 0 {
		infof("Worker %s has secrets: %s. A name already there is overwritten.", worker, strings.Join(have, ", "))
	}
	for {
		key, err := promptLine("Secret name (empty to finish): ", false)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read a secret name: %w", err)
		}
		key = strings.TrimSpace(key)
		if key == "" {
			break
		}
		if !secretKeyPattern.MatchString(key) {
			warnf("%q is not a valid name: use upper-case letters, digits and underscores, not starting with a digit.", key)
			continue
		}
		value, err := promptLine("Value for "+key+" (input is hidden): ", true)
		if err != nil {
			return nil, fmt.Errorf("read the value of %s: %w", key, err)
		}
		if value == "" {
			warnf("The value of %s is empty, so it was skipped.", key)
			continue
		}
		if err := c.putWorkerSecret(worker, key, value); err != nil {
			return nil, err
		}
		okf("Set %s.", key)
	}
	return c.workerSecretNames(worker)
}

func printSummary(a app, s summary) {
	list := func(items []string) string { return or(strings.Join(items, ", "), "none") }
	fmt.Printf("\nApp %s is onboarded.\n", a.Name)
	fmt.Printf("  Worker:       %s (tag %s)\n", s.worker, s.tag)
	fmt.Printf("  Domains:      %s\n", list(s.domains))
	fmt.Printf("  Redirects:    %s\n", list(s.redirects))
	if a.APIHostname != "" {
		fmt.Printf("  API:          %s (CNAME to the tunnel)\n", a.APIHostname)
	}
	fmt.Printf("  Deploy token: %s, in %s environment %s\n", s.token, centralRepo, deployEnv(a))
	fmt.Printf("  Secrets:      %s\n", list(slices.Clone(s.secrets)))
}
