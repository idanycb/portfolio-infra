package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	environment = "production"
	secretName  = "CLOUDFLARE_API_TOKEN"
	tokenPrefix = "github-ci-cloudflare-"
)

// What the cloudflare-apps stack touches. No tunnel permission: the tunnel and
// its ingress belong to cloudflare.yaml, applied from the laptop.
var (
	accountPermissions = []string{"Access: Apps and Policies Write"}
	zonePermissions    = []string{"Zone Read", "DNS Write", "Zone WAF Write"}
)

type permissionGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type token struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type policy struct {
	Effect           string            `json:"effect"`
	PermissionGroups []permissionRef   `json:"permission_groups"`
	Resources        map[string]string `json:"resources"`
}

type permissionRef struct {
	ID string `json:"id"`
}

// cmdCloudflareCIToken creates the Cloudflare account API token CI uses for
// the cloudflare-apps stack (DNS records, Access, WAF; never the tunnel),
// stores it as the CLOUDFLARE_API_TOKEN secret of the GitHub "production"
// environment with the account, zone and tunnel IDs as variables, then deletes
// the tokens it replaced. Rerunning it rotates the token. It looks the IDs up
// from cloudflare.yaml and uses the logged-in cf and gh CLIs.
func cmdCloudflareCIToken(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	return cloudflareCIToken(o.yes, cloudflareFoundation)
}

func cloudflareCIToken(yes bool, lookup func() (foundation, error)) error {
	if inCI() {
		return errors.New("refusing to run in CI: the token is created from the laptop")
	}
	if err := requireCmd("cf", "gh"); err != nil {
		return err
	}
	f, err := lookup()
	if err != nil {
		return err
	}
	cf := cfCLI{accountID: f.AccountID}

	repo, err := output(exec.Command("gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"))
	if err != nil {
		return fmt.Errorf("resolve GitHub repository (gh auth login?): %w", err)
	}
	repo = strings.TrimSpace(repo)
	if _, err := output(exec.Command("gh", "api", fmt.Sprintf("repos/%s/environments/%s", repo, environment))); err != nil {
		return fmt.Errorf("GitHub environment %q not found in %s; run infra setup-ci first: %w", environment, repo, err)
	}

	var groups []permissionGroup
	if err := cf.decode(&groups, "accounts", "tokens", "permission-groups", "list"); err != nil {
		return fmt.Errorf("list permission groups (cf auth login?): %w", err)
	}
	policies, err := buildPolicies(groups, f.AccountID, f.ZoneID)
	if err != nil {
		return err
	}

	var existing []token
	if err := cf.decode(&existing, "accounts", "tokens", "list", "--per-page", "50"); err != nil {
		return fmt.Errorf("list account tokens: %w", err)
	}
	var stale []token
	for _, t := range existing {
		if strings.HasPrefix(t.Name, tokenPrefix) {
			stale = append(stale, t)
		}
	}

	name := tokenPrefix + time.Now().UTC().Format("20060102T150405Z")
	fmt.Fprintf(os.Stderr, "Create token %s (%s on account, %s on zone %s),\nstore it as secret %s of environment %s in %s, then delete %d older %s* token(s).\n",
		name, strings.Join(accountPermissions, ", "), strings.Join(zonePermissions, ", "), f.ZoneName,
		secretName, environment, repo, len(stale), tokenPrefix)
	if err := confirm("rotate", "Proceed?", yes); err != nil {
		return err
	}

	policiesJSON, err := json.Marshal(policies)
	if err != nil {
		return err
	}
	var created token
	if err := cf.decode(&created, "accounts", "tokens", "create", "--name", name, "--policies", string(policiesJSON)); err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	if created.ID == "" || created.Value == "" {
		return errors.New("cf returned no token id or value; check the account tokens list for " + name)
	}

	set := exec.Command("gh", "secret", "set", secretName, "--env", environment, "--repo", repo)
	set.Stdin = strings.NewReader(created.Value)
	if _, err := output(set); err != nil {
		if _, delErr := cf.run("accounts", "tokens", "delete", created.ID, "--force"); delErr != nil {
			return fmt.Errorf("store secret: %w; also failed to delete new token %s, delete it by hand: %v", err, name, delErr)
		}
		return fmt.Errorf("store secret (new token deleted): %w", err)
	}
	for _, v := range f.variables() {
		if _, err := output(exec.Command("gh", "variable", "set", v[0], "--env", environment, "--repo", repo, "--body", v[1])); err != nil {
			return fmt.Errorf("set variable %s: %w", v[0], err)
		}
	}
	fmt.Fprintf(os.Stderr, "Stored %s and the account, zone and tunnel IDs in environment %s.\n", secretName, environment)

	var failed []string
	for _, t := range stale {
		if _, err := cf.run("accounts", "tokens", "delete", t.ID, "--force"); err != nil {
			failed = append(failed, t.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("new token is live, but deleting old tokens failed (rerun to retry): %s", strings.Join(failed, ", "))
	}
	return nil
}

func buildPolicies(groups []permissionGroup, accountID, zoneID string) ([]policy, error) {
	byName := make(map[string]string, len(groups))
	for _, g := range groups {
		byName[g.Name] = g.ID
	}
	refs := func(names []string) ([]permissionRef, error) {
		out := make([]permissionRef, 0, len(names))
		for _, n := range names {
			id, ok := byName[n]
			if !ok {
				return nil, fmt.Errorf("permission group %q not found; list them with: cf accounts tokens permission-groups list", n)
			}
			out = append(out, permissionRef{ID: id})
		}
		return out, nil
	}
	account, err := refs(accountPermissions)
	if err != nil {
		return nil, err
	}
	zone, err := refs(zonePermissions)
	if err != nil {
		return nil, err
	}
	return []policy{
		{Effect: "allow", PermissionGroups: account, Resources: map[string]string{"com.cloudflare.api.account." + accountID: "*"}},
		{Effect: "allow", PermissionGroups: zone, Resources: map[string]string{"com.cloudflare.api.account.zone." + zoneID: "*"}},
	}, nil
}

// cfCLI runs the logged-in cf CLI. An empty accountID is for account-independent calls such as the zone lookup.
type cfCLI struct{ accountID string }

func (c cfCLI) run(args ...string) (string, error) {
	cmd := exec.Command("cf", args...)
	cmd.Env = append(os.Environ(), "CF_QUIET=1")
	if c.accountID != "" {
		cmd.Env = append(cmd.Env, "CLOUDFLARE_ACCOUNT_ID="+c.accountID)
	}
	return output(cmd)
}

// cf prints the API's result field as JSON; list endpoints may still wrap it.
func (c cfCLI) decode(into any, args ...string) error {
	out, err := c.run(args...)
	if err != nil {
		return err
	}
	data := []byte(out)
	var wrapped struct {
		Result json.RawMessage `json:"result"`
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) && json.Unmarshal(data, &wrapped) == nil && len(wrapped.Result) > 0 {
		data = wrapped.Result
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("unexpected output from cf %s: %w", strings.Join(args[:min(3, len(args))], " "), err)
	}
	return nil
}
