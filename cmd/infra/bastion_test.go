package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A stateful fake of the oci calls the tunnel makes. $STATE holds the bastion allowlist and a session counter.
const fakeBastionOCI = `#!/bin/sh
echo "oci $*" >> "$CALLS"
args="$*"
sid= file= list=
while [ $# -gt 0 ]; do
  case "$1" in --session-id) sid=$2 ;; --file) file=$2 ;; --client-cidr-list) list=$2 ;; esac
  shift
done
case "$args" in
  *"session validate"*) ;;
  *"os ns get"*) echo ns1 ;;
  *"bastion bastion get"*) printf '{"data":{"lifecycle-state":"ACTIVE","client-cidr-block-allow-list":%s}}\n' "$(cat "$STATE/allow")" ;;
  *"bastion bastion update"*) echo "$list" > "$STATE/allow" ;;
  *"bastion session create-port-forwarding"*)
    n=$(( $(cat "$STATE/n" 2>/dev/null || echo 0) + 1 )); echo $n > "$STATE/n"
    echo "{\"data\":{\"id\":\"ocid1.bastionsession.s$n\",\"lifecycle-state\":\"CREATING\"}}" ;;
  *"bastion session get"*)
    echo "{\"data\":{\"lifecycle-state\":\"ACTIVE\",\"ssh-metadata\":{\"command\":\"ssh -i <privateKey> -N -L <localPort>:10.0.0.7:6443 -p 22 $sid@host.bastion.test-1.oci.oraclecloud.com\"}}}" ;;
  *"bastion session delete"*) ;;
  *"ce cluster create-kubeconfig"*)
    cat > "$file" <<KUBE
apiVersion: v1
kind: Config
clusters:
- name: cluster-x
  cluster:
    server: https://10.0.0.7:6443
users:
- name: user-x
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: oci
      args: [ce, cluster, generate-token]
contexts:
- name: ctx
  context: {cluster: cluster-x, user: user-x}
current-context: ctx
KUBE
    ;;
  *) echo "unexpected: $args" >&2; exit 1 ;;
esac
`

const fakeBastionTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
if [ "$2" = output ]; then
  case "$1" in
    *oke) echo '{"cluster_id":{"value":"ocid1.cluster.x","sensitive":false},"private_endpoint":{"value":"10.0.0.7:6443","sensitive":false}}' ;;
    *network) echo '{"bastion_id":{"value":"ocid1.bastion.x","sensitive":false}}' ;;
  esac
fi
`

// The fake ssh is this test binary: it listens on the -L port and stays up until killed.
const fakeSSH = `#!/bin/sh
GO_WANT_FAKE_SSH=1 exec "$INFRA_TEST_BIN" -test.run='^TestFakeSSH$' -- "$@"
`

func TestFakeSSH(t *testing.T) {
	if os.Getenv("GO_WANT_FAKE_SSH") != "1" {
		t.Skip("only runs as the fake ssh")
	}
	args := os.Args
	// STATE/ssh-deny holds how many more connections the Bastion refuses, like a session key not yet propagated.
	deny := filepath.Join(os.Getenv("STATE"), "ssh-deny")
	if b, err := os.ReadFile(deny); err == nil {
		if n, _ := strconv.Atoi(strings.TrimSpace(string(b))); n > 0 {
			os.WriteFile(deny, []byte(strconv.Itoa(n-1)), 0o644)
			fmt.Fprintln(os.Stderr, "session@host: Permission denied (publickey).")
			os.Exit(255)
		}
	}
	for i, a := range args {
		if a == "-L" && i+1 < len(args) {
			f, _, _ := strings.Cut(strings.TrimPrefix(args[i+1], "127.0.0.1:"), ":")
			l, err := net.Listen("tcp4", "127.0.0.1:"+f)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(255)
			}
			go func() {
				for {
					if c, err := l.Accept(); err == nil {
						c.Close()
					}
				}
			}()
		}
	}
	f, _ := os.OpenFile(os.Getenv("CALLS"), os.O_APPEND|os.O_WRONLY, 0o644)
	fmt.Fprintln(f, "ssh", strings.Join(args[slices.Index(args, "--")+1:], " "))
	f.Close()
	os.WriteFile(filepath.Join(os.Getenv("STATE"), "ssh.pid"), []byte(strconv.Itoa(os.Getpid())), 0o644)
	select {}
}

// bastionRepo is repo with a stateful fake oci, a fake terraform that knows the oke and network outputs, a fake ssh,
// and a local server standing in for Cloudflare's trace that reports 93.184.216.34.
func bastionRepo(t *testing.T) (calls, state string) {
	t.Helper()
	for _, bin := range []string{"ssh-keygen", "kubectl"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	calls = repo(t)
	bin := filepath.Dir(calls)
	os.MkdirAll("terraform/stacks/oci/oke", 0o755)
	os.WriteFile("terraform/stacks/oci/oke/versions.tf", []byte("terraform {\n  backend \"oci\" {}\n}\n"), 0o644)
	exe, _ := os.Executable()
	for name, body := range map[string]string{"oci": fakeBastionOCI, "terraform": fakeBastionTerraform, "ssh": fakeSSH} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	state = t.TempDir()
	os.WriteFile(filepath.Join(state, "allow"), []byte(`["198.51.100.1/32","198.51.100.2/32"]`), 0o644)
	t.Setenv("STATE", state)
	t.Setenv("INFRA_TEST_BIN", exe)
	t.Setenv("KUBECONFIG", "")
	t.Setenv("PORTFOLIO_KUBECONFIG", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "fl=1\nip=93.184.216.34\nts=1\n")
	}))
	t.Cleanup(srv.Close)
	setVar(t, &traceURL, srv.URL)
	setVar(t, &bastionPoll, time.Millisecond)
	setVar(t, &sshRetryDelay, time.Millisecond)
	return calls, state
}

func setVar[T any](t *testing.T, v *T, val T) {
	t.Helper()
	old := *v
	*v = val
	t.Cleanup(func() { *v = old })
}

func ociFor(t *testing.T) *OCI {
	t.Helper()
	oci, err := loadSession("TERRAFORM", "")
	if err != nil {
		t.Fatal(err)
	}
	return oci
}

func TestAllowlistIsReplacedOnceAndThenLeftAlone(t *testing.T) {
	calls, state := bastionRepo(t)
	oci := ociFor(t)
	ip := netip.MustParseAddr("93.184.216.34")
	for run := 1; run <= 2; run++ {
		if err := ensureBastionAllowlist(oci, "ocid1.bastion.x", ip); err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(readFile(t, filepath.Join(state, "allow"))); got != `["93.184.216.34/32"]` {
			t.Errorf("run %d: allowlist = %s, want only the laptop's /32 (the two old entries replaced)", run, got)
		}
		if n := strings.Count(readFile(t, calls), "bastion bastion update"); n != 1 {
			t.Errorf("run %d: %d updates, want exactly 1 in total", run, n)
		}
	}
	if !strings.Contains(readFile(t, calls), `--bastion-id ocid1.bastion.x --client-cidr-list ["93.184.216.34/32"] --force`) {
		t.Errorf("update call:\n%s", readFile(t, calls))
	}
}

func TestAllowlistAlreadyExactlyTheLaptopIsNotTouched(t *testing.T) {
	calls, state := bastionRepo(t)
	os.WriteFile(filepath.Join(state, "allow"), []byte(`["93.184.216.34/32"]`), 0o644)
	if err := ensureBastionAllowlist(ociFor(t), "ocid1.bastion.x", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readFile(t, calls), "bastion update") {
		t.Errorf("updated an allowlist that was already right:\n%s", readFile(t, calls))
	}
}

func TestLaptopIPv4AcceptsOnlyAPublicIPv4(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string // empty: must succeed
	}{
		{"public", "fl=1\nip=93.184.216.34\nts=1\n", 200, ""},
		{"ipv6", "ip=2606:4700:4700::1111\n", 200, "not a public IPv4"},
		{"ipv4-mapped ipv6", "ip=::ffff:93.184.216.34\n", 200, "not a public IPv4"},
		{"private 10/8", "ip=10.1.2.3\n", 200, "not a public IPv4"},
		{"private 172.16/12", "ip=172.16.0.9\n", 200, "not a public IPv4"},
		{"private 192.168/16", "ip=192.168.1.20\n", 200, "not a public IPv4"},
		{"loopback", "ip=127.0.0.1\n", 200, "not a public IPv4"},
		{"link-local", "ip=169.254.1.1\n", 200, "not a public IPv4"},
		{"garbage", "ip=banana\n", 200, "not a public IPv4"},
		{"no ip line", "fl=1\n", 200, "without an ip= line"},
		{"server error", "ip=93.184.216.34\n", 500, "HTTP 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			setVar(t, &traceURL, srv.URL)
			ip, err := laptopIPv4()
			switch {
			case tc.want == "" && (err != nil || ip.String() != "93.184.216.34"):
				t.Errorf("got %v, %v", ip, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, %v, want an error containing %q", ip, err, tc.want)
			}
		})
	}
}

func accepts(port string) bool {
	c, err := net.DialTimeout("tcp4", "127.0.0.1:"+port, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func TestTunnelWaitsForTheBastionToAcceptAFreshSessionKey(t *testing.T) {
	calls, state := bastionRepo(t)
	os.WriteFile(filepath.Join(state, "ssh-deny"), []byte("2"), 0o644)
	_, closeCluster, err := openCluster(opts{cloud: "oci"})
	if err != nil {
		t.Fatal(err)
	}
	defer closeCluster()
	if n := strings.Count(readFile(t, calls), "\nssh "); n != 1 {
		t.Errorf("want the forward to come up on the third ssh attempt, saw %d lasting ssh runs:\n%s", n, readFile(t, calls))
	}
	if got := strings.TrimSpace(readFile(t, filepath.Join(state, "ssh-deny"))); got != "0" {
		t.Errorf("ssh-deny = %s, want both refusals used up", got)
	}
}

func TestOpenClusterWritesAKubeconfigThroughTheTunnelAndCloseCleansUp(t *testing.T) {
	calls, _ := bastionRepo(t)
	file, closeCluster, err := openCluster(opts{cloud: "oci"})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			closeCluster()
		}
	}()
	if os.Getenv("KUBECONFIG") != file {
		t.Errorf("KUBECONFIG = %q, want %q", os.Getenv("KUBECONFIG"), file)
	}
	view := func(path string) string {
		out, err := exec.Command("kubectl", "--kubeconfig", file, "config", "view", "--minify", "-o", "jsonpath="+path).Output()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	server := view("{.clusters[0].cluster.server}")
	port, ok := strings.CutPrefix(server, "https://127.0.0.1:")
	if !ok {
		t.Fatalf("server = %q, want https://127.0.0.1:<port>", server)
	}
	if got := view("{.clusters[0].cluster.tls-server-name}"); got != "10.0.0.7" {
		t.Errorf("tls-server-name = %q, want the private endpoint IP", got)
	}
	if !accepts(port) {
		t.Errorf("127.0.0.1:%s does not accept connections", port)
	}
	if !strings.Contains(view("{.users[0].user.exec.command}"), "oci") {
		t.Errorf("kubeconfig lost its oci exec credential plugin")
	}

	log := readFile(t, calls)
	for _, want := range []string{
		`--client-cidr-list ["93.184.216.34/32"]`,
		"--target-private-ip 10.0.0.7 --target-port 6443",
		"--session-ttl 10800",
		"-L 127.0.0.1:" + port + ":10.0.0.7:6443",
		"ocid1.bastionsession.s1@host.bastion.test-1.oci.oraclecloud.com",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %q in:\n%s", want, log)
		}
	}
	keyDir := ""
	if _, rest, ok := strings.Cut(log, "-i "); ok {
		keyDir = filepath.Dir(strings.Fields(rest)[0])
	}
	if _, err := os.Stat(filepath.Join(keyDir, "key")); keyDir == "" || err != nil {
		t.Fatalf("no key to authenticate ssh with (%q): %v", keyDir, err)
	}

	closeCluster()
	closed = true
	if !strings.Contains(readFile(t, calls), "bastion session delete --session-id ocid1.bastionsession.s1 --force") {
		t.Errorf("session not deleted:\n%s", readFile(t, calls))
	}
	if _, err := os.Stat(keyDir); err == nil {
		t.Error("the throwaway key is still on disk")
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("the command's own kubeconfig is still on disk")
	}
	if filepath.Base(file) == "kubeconfig" {
		t.Error("a command's tunnel wrote the shared kubeconfig that a running `infra tunnel` uses")
	}
	for i := 0; i < 50 && accepts(port); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if accepts(port) {
		t.Errorf("127.0.0.1:%s still accepts connections after close", port)
	}
}

func TestTunnelRenewsOnTheSamePortWhenSSHDies(t *testing.T) {
	calls, state := bastionRepo(t)
	_, tun, err := connectCluster(opts{cloud: "oci"}, ".cache/kubeconfig")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.close()
	port := strconv.Itoa(tun.localPort)

	ctx, cancel := contextWithCancel(t)
	done := make(chan error, 1)
	go func() { done <- tun.keepUp(ctx) }()

	pid, _ := strconv.Atoi(strings.TrimSpace(readFile(t, filepath.Join(state, "ssh.pid"))))
	syscall.Kill(pid, syscall.SIGKILL)

	const deleted = "bastion session delete --session-id ocid1.bastionsession.s1 --force"
	deadline := time.Now().Add(20 * time.Second)
	for strings.Count(readFile(t, calls), "bastion session create-port-forwarding") < 2 || !accepts(port) ||
		!strings.Contains(readFile(t, calls), deleted) {
		if time.Now().After(deadline) {
			t.Fatalf("no renewed tunnel on port %s with the old session deleted:\n%s", port, readFile(t, calls))
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("keepUp after cancel: %v", err)
	}
}

func contextWithCancel(t *testing.T) (ctx context.Context, cancel context.CancelFunc) {
	t.Helper()
	ctx, cancel = context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return ctx, cancel
}
