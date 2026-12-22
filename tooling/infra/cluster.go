package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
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

// openCluster is the laptop's admin path to the private OKE API: it points the
// Bastion allowlist at this laptop, opens a port-forwarding session and writes a
// fresh kubeconfig (a rebuilt cluster never leaves a stale one) whose server is
// the local end of the tunnel. KUBECONFIG points at the file. Call the close
// func when done: it ends ssh and deletes the session.
func openCluster(o opts) (string, func(), error) {
	// Its own file: the shared one belongs to a running `infra tunnel`, whose port this command must not overwrite.
	file, t, err := connectCluster(o, fmt.Sprintf(".cache/kubeconfig-%d", os.Getpid()))
	if err != nil {
		return "", nil, err
	}
	return file, func() { t.close(); os.Remove(file) }, nil
}

func connectCluster(o opts, kubeconfig string) (string, *bastionTunnel, error) {
	if err := requireCmd("oci", "kubectl", "ssh", "ssh-keygen"); err != nil {
		return "", nil, err
	}
	okeOuts, err := stackOutputs(o, "oke")
	if err != nil {
		return "", nil, fmt.Errorf("could not read the oke stack outputs. Is the stack applied? %w", err)
	}
	clusterID, err := outputString(okeOuts, "cluster_id")
	if err != nil {
		return "", nil, errors.New("the oke stack has no cluster_id output")
	}
	endpoint, err := outputString(okeOuts, "private_endpoint")
	if err != nil {
		return "", nil, errors.New("the oke stack has no private_endpoint output")
	}
	target, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return "", nil, fmt.Errorf("the oke private_endpoint %q is not ip:port: %w", endpoint, err)
	}
	netOuts, err := stackOutputs(o, "network")
	if err != nil {
		return "", nil, fmt.Errorf("could not read the network stack outputs. Is the stack applied? %w", err)
	}
	bastionID, err := outputString(netOuts, "bastion_id")
	if err != nil {
		return "", nil, errors.New("the network stack has no bastion_id output")
	}
	oci, err := loadSession(or(o.profile, "TERRAFORM"), o.region)
	if err != nil {
		return "", nil, err
	}
	if err := oci.require(); err != nil {
		return "", nil, err
	}

	ip, err := laptopIPv4()
	if err != nil {
		return "", nil, err
	}
	if err := ensureBastionAllowlist(oci, bastionID, ip); err != nil {
		return "", nil, err
	}
	t, err := openTunnel(oci, bastionID, target)
	if err != nil {
		return "", nil, err
	}
	file, err := writeTunnelKubeconfig(oci, clusterID, t, kubeconfig)
	if err != nil {
		t.close()
		return "", nil, err
	}
	os.Setenv("KUBECONFIG", file)
	wd, _ := os.Getwd()
	rel, _ := filepath.Rel(wd, file)
	okf("Kubeconfig for %s written to %s, through 127.0.0.1:%d.", clusterID, rel, t.localPort)
	return file, t, nil
}

func writeTunnelKubeconfig(oci *OCI, clusterID string, t *bastionTunnel, kubeconfig string) (string, error) {
	file, err := filepath.Abs(kubeconfig)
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
	// The API certificate is valid for the private endpoint's IP, not for 127.0.0.1.
	cluster, err := kube("config", "--kubeconfig", file, "view", "-o", "jsonpath={.clusters[0].name}")
	if err != nil {
		return "", err
	}
	if _, err := kube("config", "--kubeconfig", file, "set-cluster", strings.TrimSpace(cluster),
		fmt.Sprintf("--server=https://127.0.0.1:%d", t.localPort), "--tls-server-name="+t.target.Addr().String()); err != nil {
		return "", err
	}
	return file, nil
}

func cmdTunnel(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	file, t, err := connectCluster(o, or(os.Getenv("PORTFOLIO_KUBECONFIG"), ".cache/kubeconfig"))
	if err != nil {
		return err
	}
	defer t.close()
	releaseLocks() // the outputs are read: other infra commands may run next to the tunnel
	fmt.Fprintf(os.Stderr, "Tunnel up on 127.0.0.1:%d. In another terminal:\n", t.localPort)
	fmt.Printf("export KUBECONFIG=%s\n", file)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return t.keepUp(ctx)
}
