package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Cluster commands always use the local Terraform stacks with profile -p (default TERRAFORM).

const argocdNamespace = "argocd"

func kubectl(args ...string) *exec.Cmd { return exec.Command("kubectl", args...) }

func kube(args ...string) (string, error) { return output(kubectl(args...)) }

// kubeApply pipes a manifest to kubectl apply, so its content never shows in a process list.
func kubeApply(manifest string, args ...string) error {
	cmd := kubectl(append([]string{"apply", "-f", "-"}, args...)...)
	cmd.Stdin = strings.NewReader(manifest)
	_, err := output(cmd)
	return err
}

// outputString reads a string output, failing when it is missing or empty.
func outputString(outs map[string]tfOutput, name string) (string, error) {
	var s string
	if o, ok := outs[name]; ok {
		json.Unmarshal(o.Value, &s)
	}
	if s == "" {
		return "", fmt.Errorf("no %s output", name)
	}
	return s, nil
}

// rootSource is where Argo CD reads this repository from.
func rootSource() (appSource, error) {
	srcs, err := appSources(filepath.Join(k8sDir, "root.yaml"))
	if err != nil {
		return appSource{}, err
	}
	if len(srcs) == 0 {
		return appSource{}, errors.New("kubernetes/root.yaml has no Application source")
	}
	return srcs[0], nil
}

// writeKubeconfig writes a fresh kubeconfig for the OKE private endpoint (a
// rebuilt cluster never leaves a stale one) and points KUBECONFIG at it.
func writeKubeconfig(o opts) (string, error) {
	if err := requireCmd("oci", "kubectl"); err != nil {
		return "", err
	}
	outs, err := stackOutputs(o, "oke")
	if err != nil {
		return "", fmt.Errorf("could not read the oke stack outputs. Is the stack applied? %w", err)
	}
	clusterID, err := outputString(outs, "cluster_id")
	if err != nil {
		return "", errors.New("the oke stack has no cluster_id output")
	}
	oci, err := loadSession(or(o.profile, "TERRAFORM"), o.region)
	if err != nil {
		return "", err
	}
	if err := oci.require(); err != nil {
		return "", err
	}

	file, err := filepath.Abs(or(os.Getenv("PORTFOLIO_KUBECONFIG"), ".cache/kubeconfig"))
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return "", err
	}
	if _, err := oci.out("ce", "cluster", "create-kubeconfig", "--cluster-id", clusterID, "--file", file,
		"--token-version", "2.0.0", "--kube-endpoint", "PRIVATE_ENDPOINT", "--overwrite"); err != nil {
		return "", err
	}
	if err := os.Chmod(file, 0o600); err != nil {
		return "", err
	}
	user, err := kube("config", "--kubeconfig", file, "view", "-o", "jsonpath={.users[0].name}")
	if err != nil {
		return "", err
	}
	// Spell out the exec plugin so the session-token profile is used no matter what the CLI wrote.
	args := []string{"config", "--kubeconfig", file, "set-credentials", strings.TrimSpace(user),
		"--exec-api-version=client.authentication.k8s.io/v1beta1", "--exec-command=oci", "--exec-interactive-mode=Never"}
	for _, a := range []string{"ce", "cluster", "generate-token", "--cluster-id", clusterID, "--region", oci.Region,
		"--profile", oci.Profile, "--auth", "security_token"} {
		args = append(args, "--exec-arg="+a)
	}
	if _, err := kube(args...); err != nil {
		return "", err
	}
	os.Setenv("KUBECONFIG", file)
	wd, _ := os.Getwd()
	rel, _ := filepath.Rel(wd, file)
	okf("Kubeconfig for %s written to %s.", clusterID, rel)
	return file, nil
}
