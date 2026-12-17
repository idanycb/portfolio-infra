package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// functions-push builds the two function images for arm64 and pushes them to OCIR.
//
// No auth token exists (the user has can_use_auth_tokens = false), so the registry login
// is a short-lived bearer token that OCIR issues to a signed request: the OCI session
// signs GET https://<region>.ocir.io/20180419/docker/token (oci raw-request does the
// signing), and the returned token is the password of `docker login -u BEARER_TOKEN`.
// This flow is described in Oracle's A-Team article on OCIR authentication; the exact
// response field and the BEARER_TOKEN username were not confirmed against Oracle's
// reference docs, so the first live run is the confirmation.

// functionImage is one function: its directory under functions/, its repository name, and the
// compartment its repository lives in and the stack variable that takes its reference.
type functionImage struct {
	Name       string
	InDelivery bool
	TFVar      string
}

var functionImages = []functionImage{
	{Name: "tunnel-rotate", TFVar: "rotate_image"},
	{Name: "tunnel-token", InDelivery: true, TFVar: "token_image"},
}

const (
	functionsDir  = "functions"
	ocirTokenPath = "/20180419/docker/token"
	ocirUser      = "BEARER_TOKEN"
)

var pushedDigest = regexp.MustCompile(`digest: (sha256:[0-9a-f]{64})`)

func ocirHost(region string) string { return region + ".ocir.io" }

func cmdFunctionsPush(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if inCI() {
		return errors.New("refusing to run in CI: the images are pushed from the laptop")
	}
	if err := requireCmd("oci", "docker"); err != nil {
		return err
	}
	oci, err := tunnelOCI(o)
	if err != nil {
		return err
	}
	ns, err := ociNamespace(oci)
	if err != nil {
		return fmt.Errorf("read the Object Storage namespace: %w", err)
	}
	tunnel, delivery, err := tunnelCompartments(oci)
	if err != nil {
		return err
	}
	host := ocirHost(oci.Region)

	// OCIR creates a missing repository in the root compartment, where the Terraform group has no rights, so create them in place.
	for _, img := range functionImages {
		compartment := tunnel
		if img.InDelivery {
			compartment = delivery
		}
		if err := ensureRepository(oci, compartment, img.Name); err != nil {
			return err
		}
	}

	logf("Logging in to %s with a token from the OCI session", host)
	token, err := ocirToken(oci, host)
	if err != nil {
		return err
	}
	login := dockerCmd("login", "-u", ocirUser, "--password-stdin", host)
	login.Stdin = strings.NewReader(token)
	if _, err := output(login); err != nil {
		return fmt.Errorf("docker login to %s: %w", host, err)
	}
	defer dockerCmd("logout", host).Run()

	tag := time.Now().UTC().Format("20060102-150405")
	refs := map[string]string{}
	for _, img := range functionImages {
		tagged := fmt.Sprintf("%s/%s/%s:%s", host, ns, img.Name, tag)
		logf("Building %s for linux/arm64", img.Name)
		build := dockerCmd("build", "--platform", "linux/arm64", "--build-arg", "FUNCTION="+img.Name, "-t", tagged, functionsDir)
		if err := runAttached(build); err != nil {
			return fmt.Errorf("build %s: %w", img.Name, err)
		}
		logf("Pushing %s", tagged)
		var pushed bytes.Buffer
		push := dockerCmd("push", tagged)
		push.Stdout, push.Stderr = io.MultiWriter(&pushed, os.Stderr), os.Stderr
		if err := push.Run(); err != nil {
			return fmt.Errorf("push %s: %w", tagged, err)
		}
		m := pushedDigest.FindSubmatch(pushed.Bytes())
		if m == nil {
			return fmt.Errorf("docker push of %s printed no digest; read it with: docker inspect --format '{{index .RepoDigests 0}}' %s", img.Name, tagged)
		}
		refs[img.TFVar] = fmt.Sprintf("%s/%s/%s:%s@%s", host, ns, img.Name, tag, m[1])
	}

	okf("Pushed both images.")
	fmt.Fprintln(os.Stderr, "Put these in terraform/stacks/oci/tunnel-token/terraform.tfvars.json, then apply the stack:")
	for _, img := range functionImages {
		fmt.Printf("  %q: %q,\n", img.TFVar, refs[img.TFVar])
	}
	return nil
}

func dockerCmd(args ...string) *exec.Cmd { return exec.Command("docker", args...) }

func ociNamespace(oci *OCI) (string, error) {
	out, err := oci.out("os", "ns", "get", "--query", "data", "--raw-output")
	return strings.TrimSpace(out), err
}

// ensureRepository creates the private repository in the compartment unless it is already there.
func ensureRepository(oci *OCI, compartmentID, name string) error {
	var r struct {
		Data json.RawMessage `json:"data"`
	}
	if err := oci.json(&r, "artifacts", "container", "repository", "list", "--compartment-id", compartmentID, "--display-name", name, "--all"); err != nil {
		return fmt.Errorf("list repositories: %w", err)
	}
	repos, err := items[struct {
		DisplayName string `json:"display-name"`
	}](r.Data)
	if err != nil {
		return err
	}
	for _, repo := range repos {
		if repo.DisplayName == name {
			infof("repository %s exists", name)
			return nil
		}
	}
	if _, err := oci.out("artifacts", "container", "repository", "create", "--compartment-id", compartmentID, "--display-name", name, "--is-public", "false"); err != nil {
		return fmt.Errorf("create repository %s: %w", name, err)
	}
	okf("Created private repository %s.", name)
	return nil
}

// ocirToken asks OCIR for a bearer token with a request the OCI session signs.
func ocirToken(oci *OCI, host string) (string, error) {
	out, err := oci.out("raw-request", "--http-method", "GET", "--target-uri", "https://"+host+ocirTokenPath)
	if err != nil {
		return "", fmt.Errorf("ask %s for a registry token: %w", host, err)
	}
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Status string          `json:"status"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		return "", fmt.Errorf("unexpected raw-request output: %w", err)
	}
	if resp.Status != "" && !strings.HasPrefix(resp.Status, "2") {
		return "", fmt.Errorf("%s answered %s to the token request", host, resp.Status)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(resp.Data, &body); err != nil {
		return "", fmt.Errorf("the registry token response is not a JSON object with a token: %w", err)
	}
	if t := or(body.Token, body.AccessToken); t != "" {
		return t, nil
	}
	return "", errors.New("the registry token response has no token field")
}
