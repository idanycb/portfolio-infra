package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// The tunnel token lives in OCI Vault. The laptop writes the Cloudflare API token
// (cloudflare-token) and starts rotations (tunnel-rotate); the rotation function and
// the delivery function do the rest. Everything OCI goes through the oci CLI, like
// the rest of this tool. The Cloudflare API token is created by hand in the dashboard.

const (
	tunnelStackName     = "tunnel-token"
	parentCompartment   = "portfolio"
	tunnelCompartment   = "tunnel"
	deliveryCompartment = "tunnel-delivery"
)

// tunnelPermissions are the permissions the API token needs: read and edit tunnels, nothing else.
var tunnelPermissions = []string{permTunnelRead.name, permTunnelWrite.name}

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

// apiTokenSecret is the content of the cloudflare-api-token secret, as the rotation function reads it.
type apiTokenSecret struct {
	AccountID string `json:"account_id"`
	TunnelID  string `json:"tunnel_id"`
	APIToken  string `json:"api_token"`
}

// cmdCloudflareToken stores a Cloudflare API token that the operator created in the dashboard
// as a new version of the cloudflare-api-token secret. Rerunning it with a new token rotates it.
func cmdCloudflareToken(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	return cloudflareToken(o)
}

// cloudflareToken reads the tunnel-only token once and uses it for both the tunnel lookup and the
// Vault write. It cannot read its own policy (it has no token permissions), so it is only verified.
func cloudflareToken(o opts) error {
	if inCI() {
		return errors.New("refusing to run in CI: the token is stored from the laptop")
	}
	if err := requireCmd("oci"); err != nil {
		return err
	}
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return err
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return err
	}
	stack, err := readTunnelStack(o) // before reading the token, so a missing stack fails early
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Create an account-owned API token in the Cloudflare dashboard (Manage Account > Account API Tokens) with only these permissions: %s.\n",
		strings.Join(tunnelPermissions, " and "))
	token, err := readAPIToken()
	if err != nil {
		return err
	}
	c := newCFClient(token, cfg)
	if _, err := c.verify(); err != nil {
		return err
	}
	tunnel, err := findTunnel(c, cfg.Tunnel.Name)
	if err != nil {
		return fmt.Errorf("read the tunnel with the token (does it have Cloudflare Tunnel Read?): %w", err)
	}
	okf("The token is active and can read tunnel %s.", tunnel.ID)
	if err := probeTunnelTokenIsNarrow(c); err != nil {
		return err
	}
	okf("The token cannot list API tokens, list the account's zones or list its Workers.")
	infof("Also add a Client IP Address Filtering to the token in the dashboard (the token's Edit page), so a leaked copy is useless elsewhere.")
	infof("This laptop uses the token during this command, so the filter must allow this laptop's public IP at this moment; add the other addresses that use it as well.")

	fmt.Fprintf(os.Stderr, "Store a new version of the Vault secret cloudflare-api-token for account %s, tunnel %s.\n", cfg.AccountID, tunnel.ID)
	if err := confirm("store", "Proceed?", o.yes); err != nil {
		return err
	}
	content, err := json.Marshal(apiTokenSecret{AccountID: cfg.AccountID, TunnelID: tunnel.ID, APIToken: token})
	if err != nil {
		return err
	}
	if err := putSecretVersion(oci, stack.APISecretID, string(content)); err != nil {
		return fmt.Errorf("write to Vault: %w", err)
	}
	okf("Stored a new version of cloudflare-api-token.")
	infof("The old token is not deleted automatically. Delete it in the dashboard once the next rotation has worked (infra tunnel-rotate).")
	return nil
}

// probeTunnelTokenIsNarrow checks that the token has no more than the tunnel permissions. The token
// cannot read its own policy, so it asks for things a tunnel-only token must be refused. A probe that
// fails for any reason but a Cloudflare refusal proves nothing, so that refuses too.
func probeTunnelTokenIsNarrow(c *cfClient) error {
	probes := []struct {
		what string
		path string
		q    url.Values
		// open reports whether a successful answer means the token can do it.
		open func(raw json.RawMessage) bool
	}{
		{"list the account's API tokens", c.account("/tokens"), url.Values{"per_page": {"5"}}, func(json.RawMessage) bool { return true }},
		{"list the account's zones", "/zones", url.Values{"account.id": {c.accountID}, "per_page": {"5"}}, func(raw json.RawMessage) bool {
			var zones []json.RawMessage
			return json.Unmarshal(raw, &zones) != nil || len(zones) > 0
		}},
		{"list the account's Workers scripts", c.account("/workers/scripts"), url.Values{"per_page": {"5"}}, func(json.RawMessage) bool { return true }},
	}
	for _, p := range probes {
		env, err := c.call(http.MethodGet, p.path, p.q, nil)
		if err == nil {
			if !p.open(env.Result) {
				continue
			}
			return fmt.Errorf("refusing to store the token: it can %s (GET %s). It must have only %s", p.what, p.path, strings.Join(tunnelPermissions, " and "))
		}
		var f *apiFailure
		if errors.As(err, &f) && f.status >= 400 && f.status < 500 && f.status != http.StatusRequestTimeout && f.status != http.StatusTooManyRequests {
			continue // refused, as it should be
		}
		return fmt.Errorf("could not check that the token cannot %s (GET %s), so it is not stored: %w", p.what, p.path, err)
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
