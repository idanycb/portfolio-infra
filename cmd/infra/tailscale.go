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
	"strings"
	"time"
)

const (
	routerFile        = "terraform/stacks/oci/management/router.json"
	keyTTL            = time.Hour
	scopes            = "auth_keys policy_file"
	tailscaleChildArg = "__tailscale-exchange"
)

type router struct {
	Hostname string `json:"hostname"`
	Tag      string `json:"tag"`
}

// tailscaleEnv returns TAILSCALE_API_KEY with a one-hour access token and,
// with mintKey, TF_VAR_tailscale_auth_key with a single-use router key.
//
// The OAuth client is pasted on every run, or, if you opt in, kept age-encrypted
// on disk. Only a short-lived child process (see tailscale_vault.go) ever holds
// it: this process, which outlives the whole Terraform run, sees only the
// access token.
func tailscaleEnv(mintKey bool) ([]string, error) {
	if inCI() {
		return nil, errors.New("refusing to run in CI: the management stack is applied from the laptop only")
	}
	r, err := readRouter()
	if err != nil {
		return nil, err
	}
	vault, err := vaultPath()
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	child := exec.Command(self, tailscaleChildArg, "-vault", vault, "-tags", r.Tag)
	child.Env = childEnv()
	child.Stderr = os.Stderr
	out, err := child.Output()
	if err != nil {
		return nil, fmt.Errorf("token exchange failed: %w", err)
	}
	token := strings.TrimSpace(string(out))
	if token == "" {
		return nil, errors.New("token exchange returned nothing")
	}
	env := []string{"TAILSCALE_API_KEY=" + token}
	if mintKey {
		key, err := createAuthKey(apiBase(), token, r)
		if err != nil {
			return nil, err
		}
		env = append(env, "TF_VAR_tailscale_auth_key="+key)
	}
	return env, nil
}

func createAuthKey(base, token string, r router) (string, error) {
	var req struct {
		Capabilities struct {
			Devices struct {
				Create struct {
					Reusable      bool     `json:"reusable"`
					Ephemeral     bool     `json:"ephemeral"`
					Preauthorized bool     `json:"preauthorized"`
					Tags          []string `json:"tags"`
				} `json:"create"`
			} `json:"devices"`
		} `json:"capabilities"`
		ExpirySeconds int64  `json:"expirySeconds"`
		Description   string `json:"description"`
	}
	req.Capabilities.Devices.Create.Preauthorized = true
	req.Capabilities.Devices.Create.Tags = []string{r.Tag}
	req.ExpirySeconds = int64(keyTTL.Seconds())
	req.Description = r.Hostname + " first boot"
	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}

	httpReq, err := http.NewRequest(http.MethodPost, base+"/api/v2/tailnet/"+tailnet()+"/keys", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Authorization", "Bearer "+token)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("create auth key: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("create auth key: %s: %s (the OAuth client needs the auth_keys scope and must own %s)", resp.Status, bytes.TrimSpace(msg), r.Tag)
	}
	var key struct {
		ID      string    `json:"id"`
		Key     string    `json:"key"`
		Expires time.Time `json:"expires"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&key); err != nil || key.Key == "" {
		return "", fmt.Errorf("create auth key: unexpected response: %v", err)
	}
	fmt.Fprintf(os.Stderr, "Minted Tailscale auth key %s for %s (single use, expires %s).\n", key.ID, r.Tag, key.Expires.Local().Format(time.Kitchen))
	return key.Key, nil
}

var httpClient = &http.Client{Timeout: 30 * time.Second}

// TAILSCALE_BASE_URL and TAILSCALE_TAILNET are the Terraform provider's own variables.
func apiBase() string {
	if b := os.Getenv("TAILSCALE_BASE_URL"); b != "" {
		return strings.TrimRight(b, "/")
	}
	return "https://api.tailscale.com"
}

func tailnet() string {
	if t := os.Getenv("TAILSCALE_TAILNET"); t != "" {
		return t
	}
	return "-"
}

func vaultPath() (string, error) {
	if p := os.Getenv("TAILSCALE_OAUTH_VAULT"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "portfolio-infra", "tailscale-oauth.age"), nil
}

// isYes accepts y or yes in any case; anything else, including an empty answer, is no.
func isYes(answer []byte) bool {
	a := strings.ToLower(strings.TrimSpace(string(answer)))
	return a == "y" || a == "yes"
}

func readRouter() (router, error) {
	var r router
	b, err := os.ReadFile(routerFile)
	if err != nil {
		return r, fmt.Errorf("run from the repository root: %w", err)
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: %w", routerFile, err)
	}
	if r.Hostname == "" || r.Tag == "" {
		return r, fmt.Errorf("%s must set hostname and tag", routerFile)
	}
	return r, nil
}

// The child needs only enough environment to resolve DNS, verify TLS and find the vault.
func childEnv() []string {
	var env []string
	for _, k := range []string{"PATH", "HOME", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "NO_PROXY", "TAILSCALE_BASE_URL"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func withoutTailscaleCreds(env []string) []string {
	out := env[:0:0]
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "TAILSCALE_API_KEY", "TAILSCALE_OAUTH_CLIENT_ID", "TAILSCALE_OAUTH_CLIENT_SECRET", "TF_VAR_tailscale_auth_key":
			continue
		}
		out = append(out, kv)
	}
	return out
}
