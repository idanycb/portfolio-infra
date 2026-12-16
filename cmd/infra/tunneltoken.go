package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// The tunnel token lives in OCI Vault. The laptop writes the Cloudflare API token
// (cloudflare-token) and starts rotations (tunnel-rotate); the rotation function and
// the delivery function do the rest. Everything OCI goes through the oci CLI, like
// the rest of this tool, and Cloudflare through the logged-in cf CLI.

const (
	tunnelStackName     = "tunnel-token"
	apiTokenPrefix      = "vault-tunnel-rotate-"
	parentCompartment   = "portfolio"
	tunnelCompartment   = "tunnel"
	deliveryCompartment = "tunnel-delivery"
)

// tunnelPermissions are the Cloudflare permission groups of the API token: read and edit tunnels, nothing else.
var tunnelPermissions = []string{"Cloudflare Tunnel Read", "Cloudflare Tunnel Write"}

// tunnelStack is what the CLI reads from the tunnel-token stack's outputs.
type tunnelStack struct {
	VaultID        string
	APISecretID    string
	TunnelSecretID string
	Deployments    map[string]string // route ("token", "version") to the gateway deployment's OCID
}

func readTunnelStack(o opts) (tunnelStack, error) {
	outs, err := stackOutputs(o, tunnelStackName)
	if err != nil {
		return tunnelStack{}, fmt.Errorf("could not read the %s stack outputs. Is the stack applied? %w", tunnelStackName, err)
	}
	s, err := parseTunnelStack(outs)
	if err != nil {
		return s, fmt.Errorf("the %s stack outputs are incomplete. Is the stack applied? %w", tunnelStackName, err)
	}
	return s, nil
}

func parseTunnelStack(outs map[string]tfOutput) (s tunnelStack, err error) {
	if s.VaultID, err = outputString(outs, "vault_id"); err != nil {
		return s, err
	}
	secrets, err := outputMap(outs, "secret_ids")
	if err != nil {
		return s, err
	}
	s.APISecretID, s.TunnelSecretID = secrets["api_token"], secrets["tunnel_token"]
	if s.APISecretID == "" || s.TunnelSecretID == "" {
		return s, errors.New("secret_ids has no api_token or tunnel_token")
	}
	s.Deployments, err = outputMap(outs, "deployment_ids")
	return s, err
}

// outputMap reads an output that maps names to strings.
func outputMap(outs map[string]tfOutput, name string) (map[string]string, error) {
	out := map[string]string{}
	if o, ok := outs[name]; ok {
		json.Unmarshal(o.Value, &out)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s output", name)
	}
	return out, nil
}

// tunnelOCI signs in for the tunnel-token stack's identity (the TERRAFORM session by default).
func tunnelOCI(o opts) (*OCI, error) {
	s, err := findStack(o.cloud, tunnelStackName)
	if err != nil {
		return nil, err
	}
	return o.authFor(s)
}

// Vault.

// putSecretVersion stores content as a new current version of the secret. The value travels over stdin, so it never appears in a process list.
func putSecretVersion(oci *OCI, secretID, content string) error {
	body, err := json.Marshal(map[string]string{
		"secretId":             secretID,
		"secretContentContent": base64.StdEncoding.EncodeToString([]byte(content)),
		"secretContentStage":   "CURRENT",
	})
	if err != nil {
		return err
	}
	cmd := oci.cmd("vault", "secret", "update-base64", "--from-json", "file:///dev/stdin")
	cmd.Stdin = bytes.NewReader(body)
	_, err = output(cmd)
	return err
}

// secretInfo is the part of a secret's metadata (never its content) that rotation reports on.
type secretInfo struct {
	LifecycleState string `json:"lifecycle-state"`
	RotationStatus string `json:"rotation-status"`
	Version        int64  `json:"current-version-number"`
	LastRotation   string `json:"last-rotation-time"`
	Details        string `json:"lifecycle-details"`
}

func getSecret(oci *OCI, secretID string) (secretInfo, error) {
	var r struct {
		Data secretInfo `json:"data"`
	}
	err := oci.json(&r, "vault", "secret", "get", "--secret-id", secretID)
	return r.Data, err
}

// tunnelCompartments finds the tunnel and tunnel-delivery compartments under portfolio by name.
func tunnelCompartments(oci *OCI) (tunnel, delivery string, err error) {
	var r struct {
		Data []struct {
			ID     string `json:"id"`
			Name   string `json:"name"`
			Parent string `json:"compartment-id"`
		} `json:"data"`
	}
	if err := oci.json(&r, "iam", "compartment", "list", "--compartment-id", oci.Tenancy, "--compartment-id-in-subtree", "true",
		"--access-level", "ACCESSIBLE", "--lifecycle-state", "ACTIVE", "--all"); err != nil {
		return "", "", err
	}
	find := func(name, parent string) (string, error) {
		var ids []string
		for _, c := range r.Data {
			if c.Name == name && c.Parent == parent {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) != 1 {
			return "", fmt.Errorf("want exactly one active compartment %s here, found %d. Is the bootstrap stack applied?", name, len(ids))
		}
		return ids[0], nil
	}
	parent, err := find(parentCompartment, oci.Tenancy)
	if err != nil {
		return "", "", err
	}
	if tunnel, err = find(tunnelCompartment, parent); err != nil {
		return "", "", err
	}
	delivery, err = find(deliveryCompartment, parent)
	return tunnel, delivery, err
}

// cloudflare-token.

type permissionGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfToken struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

type tokenPolicy struct {
	Effect           string              `json:"effect"`
	PermissionGroups []map[string]string `json:"permission_groups"`
	Resources        map[string]string   `json:"resources"`
}

// apiTokenSecret is the content of the cloudflare-api-token secret, as the rotation function reads it.
type apiTokenSecret struct {
	AccountID string `json:"account_id"`
	TunnelID  string `json:"tunnel_id"`
	APIToken  string `json:"api_token"`
}

func tunnelTokenPolicy(groups []permissionGroup, accountID string) ([]tokenPolicy, error) {
	byName := make(map[string]string, len(groups))
	for _, g := range groups {
		byName[g.Name] = g.ID
	}
	var refs []map[string]string
	for _, n := range tunnelPermissions {
		id, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("permission group %q not found; list them with: cf accounts tokens permission-groups list", n)
		}
		refs = append(refs, map[string]string{"id": id})
	}
	return []tokenPolicy{{Effect: "allow", PermissionGroups: refs, Resources: map[string]string{"com.cloudflare.api.account." + accountID: "*"}}}, nil
}

// cmdCloudflareToken creates a Cloudflare account API token limited to the tunnel,
// stores it as a new version of the cloudflare-api-token secret, then deletes the tokens
// it replaced. Rerunning it rotates the token. It needs the logged-in cf CLI.
func cmdCloudflareToken(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	return cloudflareToken(o, cloudflareFoundation)
}

func cloudflareToken(o opts, lookup func() (foundation, error)) error {
	if inCI() {
		return errors.New("refusing to run in CI: the token is created from the laptop")
	}
	if err := requireCmd("cf", "oci"); err != nil {
		return err
	}
	f, err := lookup()
	if err != nil {
		return err
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return err
	}
	stack, err := readTunnelStack(o) // before any token exists, so a missing stack leaves nothing behind
	if err != nil {
		return err
	}
	cf := cfCLI{accountID: f.AccountID}

	var groups []permissionGroup
	if err := cf.decode(&groups, "accounts", "tokens", "permission-groups", "list"); err != nil {
		return fmt.Errorf("list permission groups (cf auth login?): %w", err)
	}
	policies, err := tunnelTokenPolicy(groups, f.AccountID)
	if err != nil {
		return err
	}
	var existing []cfToken
	if err := cf.decode(&existing, "accounts", "tokens", "list", "--per-page", "50"); err != nil {
		return fmt.Errorf("list account tokens: %w", err)
	}
	var stale []cfToken
	for _, t := range existing {
		if strings.HasPrefix(t.Name, apiTokenPrefix) {
			stale = append(stale, t)
		}
	}

	name := apiTokenPrefix + time.Now().UTC().Format("20060102T150405Z")
	fmt.Fprintf(os.Stderr, "Create token %s (%s on account %s),\nstore it as a new version of the Vault secret cloudflare-api-token, then delete %d older %s* token(s).\n",
		name, strings.Join(tunnelPermissions, ", "), f.AccountID, len(stale), apiTokenPrefix)
	if err := confirm("rotate", "Proceed?", o.yes); err != nil {
		return err
	}

	policiesJSON, err := json.Marshal(policies)
	if err != nil {
		return err
	}
	var created cfToken
	if err := cf.decode(&created, "accounts", "tokens", "create", "--name", name, "--policies", string(policiesJSON)); err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	if created.ID == "" || created.Value == "" {
		return errors.New("cf returned no token id or value; check the account tokens list for " + name)
	}

	content, err := json.Marshal(apiTokenSecret{AccountID: f.AccountID, TunnelID: f.TunnelID, APIToken: created.Value})
	if err != nil {
		return err
	}
	if err := putSecretVersion(oci, stack.APISecretID, string(content)); err != nil {
		if _, delErr := cf.run("accounts", "tokens", "delete", created.ID, "--force"); delErr != nil {
			return fmt.Errorf("write to Vault: %w; also failed to delete the new token %s, delete it by hand: %v", err, name, delErr)
		}
		return fmt.Errorf("write to Vault (new token deleted): %w", err)
	}
	fmt.Fprintf(os.Stderr, "Stored %s as a new version of cloudflare-api-token.\n", name)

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

// tunnel-rotate.

// Rotation waits. They are variables so tests can shorten them.
var (
	rotatePoll    = 10 * time.Second
	rotateGrace   = 2 * time.Minute  // how long a rotation may take to show as started
	rotateTimeout = 15 * time.Minute // how long it may run
)

// cmdTunnelRotate starts a Vault rotation of the tunnel token now and waits for its outcome.
// The first run is what fills the tunnel token secret, which starts as a placeholder.
func cmdTunnelRotate(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return err
	}
	stack, err := readTunnelStack(o)
	if err != nil {
		return err
	}
	return rotateTunnelToken(oci, stack.TunnelSecretID, o.yes)
}

func rotateTunnelToken(oci *OCI, secretID string, yes bool) error {
	before, err := getSecret(oci, secretID)
	if err != nil {
		return fmt.Errorf("read the tunnel token secret: %w", err)
	}
	switch {
	case before.LifecycleState != "ACTIVE":
		return fmt.Errorf("the tunnel token secret is %s, not ACTIVE", before.LifecycleState)
	case before.RotationStatus == "IN_PROGRESS":
		return errors.New("a rotation of the tunnel token is already in progress; wait for it to finish")
	}
	if err := confirm("rotate", fmt.Sprintf("Rotate the tunnel token now? It is version %d; the old token stops opening new connections once cloudflared restarts.", before.Version), yes); err != nil {
		return err
	}
	logf("Starting the rotation")
	if _, err := oci.out("vault", "secret", "rotate", "--secret-id", secretID); err != nil {
		return fmt.Errorf("start the rotation: %w", err)
	}

	start := time.Now()
	seenRunning := false
	for {
		cur, err := getSecret(oci, secretID)
		if err != nil {
			return fmt.Errorf("read the tunnel token secret: %w", err)
		}
		running := cur.RotationStatus == "IN_PROGRESS"
		seenRunning = seenRunning || running
		switch {
		case cur.Version > before.Version && !running:
			okf("Rotated: the tunnel token is now version %d (was %d), last rotation %s.", cur.Version, before.Version, or(cur.LastRotation, "unknown"))
			infof("cloudflared picks it up within 15 minutes (the tunnel-token-watcher CronJob).")
			return nil
		case seenRunning && !running:
			return rotationFailed("the rotation finished without a new version of the tunnel token", cur)
		case !seenRunning && time.Since(start) > rotateGrace:
			return rotationFailed("the rotation never started", cur)
		case time.Since(start) > rotateTimeout:
			return rotationFailed(fmt.Sprintf("the rotation is still running after %s", rotateTimeout), cur)
		}
		time.Sleep(rotatePoll)
	}
}

func rotationFailed(what string, s secretInfo) error {
	msg := fmt.Sprintf("%s (rotation status %s, version %d)", what, or(s.RotationStatus, "unknown"), s.Version)
	if s.Details != "" {
		msg += ": " + s.Details
	}
	return errors.New(msg + ". Check the tunnel-rotate function's logs and the cloudflare-api-token secret")
}
