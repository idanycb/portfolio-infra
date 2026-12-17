package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// infra github-app-rotate --key PEM: the GitHub App's private key is a secret in every
// catalog app repo, and each app's trigger workflow mints a short-lived token from it to dispatch
// the central build. This command proves a new key works and distributes it.
//
// The App must be installed only on the central repo, with only Actions: write. The key is checked
// against that before any repo is touched, and it never reaches argv, stdout or an error.

const (
	dispatchKeySecret = "INFRA_DISPATCH_APP_KEY"
	dispatchIDVar     = "INFRA_DISPATCH_APP_ID"
)

// githubAPI is a variable so tests can serve a fake.
var githubAPI = "https://api.github.com"

// dispatchAppID is the dispatch GitHub App's numeric ID (not secret, shown on its settings page).
// The App itself is permanent; only its private key rotates. A variable so tests can change it.
var dispatchAppID = "6259797"

func cmdGitHubAppRotate(o opts) error {
	if inCI() {
		return errors.New("refusing to run in CI: the App's private key is handled from the laptop only")
	}
	if len(o.args) > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(o.args, " "))
	}
	if o.key == "" {
		return errors.New("usage: infra github-app-rotate --key PEM_FILE")
	}
	pemBytes, err := os.ReadFile(o.key)
	if err != nil {
		return fmt.Errorf("read the key: %w", err)
	}
	key, err := parseAppKey(pemBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", o.key, err)
	}
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return err
	}
	repos := catalogRepos(cat)
	if len(repos) == 0 {
		return fmt.Errorf("%s has no catalog files", appsDir)
	}
	if err := requireGitHub(); err != nil {
		return err
	}

	logf("Checking the key against GitHub")
	info, err := proveAppKey(key, dispatchAppID)
	if err != nil {
		return err
	}
	okf("The key signs for App %s (%s), installed on %s with only Actions: write.", info.Name, dispatchAppID, centralRepo)

	logf("Distributing the key to %d repo(s)", len(repos))
	var updated, failed []string
	for _, r := range repos {
		if err := setDispatchCredentials(r, string(pemBytes), dispatchAppID); err != nil {
			warnf("%s: %v", r, redactKey(err.Error(), string(pemBytes)))
			failed = append(failed, r)
			continue
		}
		okf("%s: set secret %s and variable %s.", r, dispatchKeySecret, dispatchIDVar)
		updated = append(updated, r)
	}
	fmt.Printf("\nUpdated: %s\n", or(strings.Join(updated, ", "), "none"))
	if len(failed) > 0 {
		return fmt.Errorf("could not update %s. Fix gh access to them and rerun; the command is safe to repeat", strings.Join(failed, ", "))
	}
	fmt.Printf("\nGitHub has no API to delete an App key. Delete the old key by hand:\n  %s\n  (Private keys, then Delete next to the key you replaced)\n", info.settingsURL())
	return nil
}

// redactKey blanks every line of the PEM in s, whatever a failing tool chose to echo of it.
func redactKey(s, pemText string) string {
	for _, line := range strings.Split(pemText, "\n") {
		if line = strings.TrimSpace(line); len(line) >= 8 {
			s = strings.ReplaceAll(s, line, "[key]")
		}
	}
	return s
}

func catalogRepos(cat catalog) []string {
	var repos []string
	for _, n := range cat.names() {
		if r := cat[n].Repo; !slices.Contains(repos, r) {
			repos = append(repos, r)
		}
	}
	return repos
}

// setDispatchCredentials writes the secret (value on stdin) and the variable into one repo.
func setDispatchCredentials(repo, pemText, appID string) error {
	if err := ghInput(pemText, "secret", "set", dispatchKeySecret, "--repo", repo); err != nil {
		return fmt.Errorf("set secret %s: %w", dispatchKeySecret, err)
	}
	if _, err := gh("variable", "set", dispatchIDVar, "--repo", repo, "--body", appID); err != nil {
		return fmt.Errorf("set variable %s: %w", dispatchIDVar, err)
	}
	return nil
}

// parseAppKey accepts a PKCS#1 or PKCS#8 PEM holding an RSA private key. Errors never quote the input.
func parseAppKey(b []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("not an RSA private key")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return rk, nil
}

// appJWT is the short-lived token that authenticates as the App itself.
func appJWT(key *rsa.PrivateKey, appID string, at time.Time) (string, error) {
	enc := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, _ := json.Marshal(map[string]any{"iat": at.Add(-time.Minute).Unix(), "exp": at.Add(9 * time.Minute).Unix(), "iss": appID})
	signed := enc(header) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signed + "." + enc(sig), nil
}

type appInfo struct {
	ID    int64  `json:"id"`
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	Owner struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
}

func (a appInfo) settingsURL() string {
	if a.Owner.Type == "Organization" {
		return "https://github.com/organizations/" + a.Owner.Login + "/settings/apps/" + a.Slug
	}
	return "https://github.com/settings/apps/" + a.Slug
}

// githubCall sends one API request. bearer is a JWT or an installation token, and neither is ever put in an error.
func githubCall(method, path, bearer string, body any, into any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, githubAPI+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "portfolio-infra-cli")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(data, &e)
		return fmt.Errorf("%s %s: HTTP %d %s", method, path, resp.StatusCode, e.Message)
	}
	if into == nil {
		return nil
	}
	return json.Unmarshal(data, into)
}

// proveAppKey signs an App JWT and checks what GitHub says about the App and its install.
// The installation token it mints is revoked at once.
func proveAppKey(key *rsa.PrivateKey, appID string) (appInfo, error) {
	var info appInfo
	jwt, err := appJWT(key, appID, time.Now())
	if err != nil {
		return info, err
	}
	if err := githubCall("GET", "/app", jwt, nil, &info); err != nil {
		return info, fmt.Errorf("GitHub does not accept this key for the App: %w", err)
	}
	if fmt.Sprint(info.ID) != appID {
		return info, fmt.Errorf("dispatchAppID in githubapp.go is %s but this key belongs to App %d (%s)", appID, info.ID, info.Name)
	}
	var inst struct {
		ID int64 `json:"id"`
	}
	if err := githubCall("GET", "/repos/"+centralRepo+"/installation", jwt, nil, &inst); err != nil {
		return info, fmt.Errorf("App %s is not installed on %s: %w", info.Name, centralRepo, err)
	}
	var tok struct {
		Token       string            `json:"token"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := githubCall("POST", fmt.Sprintf("/app/installations/%d/access_tokens", inst.ID), jwt, map[string]any{}, &tok); err != nil {
		return info, err
	}
	defer githubCall("DELETE", "/installation/token", tok.Token, nil, nil)

	for perm, level := range tok.Permissions {
		if perm == "metadata" && level == "read" || perm == "actions" && level == "write" {
			continue
		}
		return info, fmt.Errorf("App %s has permission %s: %s. It may have only Actions: write (and the mandatory metadata: read). Remove the rest in its settings", info.Name, perm, level)
	}
	if tok.Permissions["actions"] != "write" {
		return info, fmt.Errorf("App %s lacks Actions: write, so it cannot dispatch the central workflow", info.Name)
	}
	var repos struct {
		Repositories []struct {
			FullName string `json:"full_name"`
		} `json:"repositories"`
	}
	if err := githubCall("GET", "/installation/repositories?per_page=100", tok.Token, nil, &repos); err != nil {
		return info, err
	}
	if len(repos.Repositories) != 1 || !strings.EqualFold(repos.Repositories[0].FullName, centralRepo) {
		var names []string
		for _, r := range repos.Repositories {
			names = append(names, r.FullName)
		}
		return info, fmt.Errorf("App %s is installed on %s. It must be installed only on %s", info.Name, strings.Join(names, ", "), centralRepo)
	}
	return info, nil
}
