package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// simCluster stands in for OCI and Kubernetes. It lives in $STATE/sim.json, and the fake oci and kubectl are this
// test binary acting on it. It writes VIOLATION to the call log whenever the update would take the service down.
type simCluster struct {
	Cluster, Pool, PoolImage string
	Cycling                  bool
	Nodes                    []*simNode
	Tokens                   map[string]string // join tokens in kube-system, id to secret
	Broken                   string            // a Deployment that is unhealthy from the start
	Fault                    string
	Starts                   int // START calls
	AgentsDue, AppsDue       int // how often the DaemonSet and echo are still seen unhealthy after a node is back
	DNSDue                   int // how often CoreDNS is still seen scaled down to the one copy on the other node
}

type simNode struct {
	ID, IP, Image, Volume, Kubelet, Instance string
	Boots                                    int
	Ready, Cordoned, Drained                 bool
	Metadata                                 map[string]any
	NextImage                                string // of an accepted replacement that hasn't begun
	Looks                                    int    // how often the instance is still seen running before it begins
}

const oldToken = "abcdef.0123456789abcdef"

func joinConf(token string) string {
	return base64.StdEncoding.EncodeToString([]byte("apiVersion: v1\nkind: Config\nusers:\n- name: kubelet\n  user:\n    token: " + token + "\n"))
}

func newSim(version, image string) *simCluster {
	s := &simCluster{Cluster: version, Pool: version, PoolImage: image, Tokens: map[string]string{}}
	for i, id := range []string{"a", "b"} {
		s.Nodes = append(s.Nodes, &simNode{ID: "ocid1.instance." + id, IP: fmt.Sprintf("10.0.1.1%d", i), Image: image, Volume: "ocid1.bootvolume." + id + "0",
			Kubelet: version, Instance: "RUNNING", Boots: 1, Ready: true,
			Metadata: map[string]any{joinConfKey: joinConf(oldToken), "oke-k8version": version, "inventory_tmpl": "[all]\nk8s_version=" + version + " cni=1.4.0",
				"oke-node-package-install-profile": "oci-oke-node-all-" + version[1:], "user_data": "c2FtZQ==", "ssh_authorized_keys": version, "oke-max-pods": "31"}})
	}
	return s
}

func simPath() string { return filepath.Join(os.Getenv("STATE"), "sim.json") }

func (s *simCluster) save() {
	b, _ := json.Marshal(s)
	os.WriteFile(simPath(), b, 0o644)
}

func loadSim() *simCluster {
	b, _ := os.ReadFile(simPath())
	s := &simCluster{}
	if err := json.Unmarshal(b, s); err != nil {
		panic(err)
	}
	return s
}

func (s *simCluster) node(key string) *simNode {
	for _, n := range s.Nodes {
		if key != "" && (n.ID == key || n.IP == key || n.Volume == key) {
			return n
		}
	}
	return nil
}

var simImages = map[string]string{"ocid1.image.prev": "v1.36.6", "ocid1.image.old": "v1.37.1", "ocid1.image.new": "v1.37.1"}

// step moves an instance on by one stage each time somebody looks at it.
func (s *simCluster) step(n *simNode) {
	switch n.Instance {
	case "STOPPING":
		n.Ready = false
		if s.Fault == "capacity" {
			n.Instance = "STOPPED"
			return
		}
		n.Instance = "STARTING"
	case "STARTING":
		n.Instance = "RUNNING"
		n.Boots++
	case "RUNNING":
		if n.Looks > 0 { // accepted, but the node still runs and reports Ready
			if n.Looks--; n.Looks == 0 {
				n.Instance = "STOPPING"
				if n.NextImage != "" {
					n.Image, n.NextImage = n.NextImage, ""
					n.Volume = n.Volume[:len(n.Volume)-1] + fmt.Sprint(n.Boots)
				}
			}
			return
		}
		if n.Ready || s.Fault == "never-back" {
			return
		}
		conf, _ := base64.StdEncoding.DecodeString(n.Metadata[joinConfKey].(string))
		m := regexp.MustCompile(`token: ([a-z0-9]{6})\.([a-z0-9]{16})`).FindStringSubmatch(string(conf))
		if m != nil && s.Tokens[m[1]] == m[2] { // only a registered token lets the kubelet in
			n.Ready, n.Kubelet = true, simImages[n.Image]
			s.AgentsDue = 2
		}
	}
}

func TestFakeNodes(t *testing.T) {
	tool := os.Getenv("FAKE_NODES")
	if tool == "" {
		t.Skip("only runs as the fake oci and kubectl")
	}
	args := os.Args[slices.Index(os.Args, "--")+1:]
	line := strings.Join(args, " ")
	log := func(format string, a ...any) {
		f, _ := os.OpenFile(os.Getenv("CALLS"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		fmt.Fprintf(f, format+"\n", a...)
		f.Close()
	}
	flag := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	fail := func(msg string) { fmt.Fprintln(os.Stderr, msg); os.Exit(1) }
	reply := func(v any) {
		b, _ := json.Marshal(v)
		fmt.Println(string(b))
	}
	type m = map[string]any
	has := func(sub string) bool { return strings.Contains(line, sub) }
	s := loadSim()
	log("%s %s", tool, line)

	if tool == "kubectl" {
		switch {
		case has("get nodes"):
			var items []m
			for _, n := range s.Nodes {
				items = append(items, m{"metadata": m{"name": n.IP}, "spec": m{"unschedulable": n.Cordoned}, "status": m{
					"addresses":   []m{{"type": "InternalIP", "address": n.IP}},
					"conditions":  []m{{"type": "Ready", "status": map[bool]string{true: "True", false: "Unknown"}[n.Ready]}},
					"allocatable": m{"pods": "31"}, "nodeInfo": m{"kubeletVersion": n.Kubelet, "bootID": fmt.Sprint(n.ID, n.Boots)}}})
			}
			reply(m{"items": items})
		case has("get pods"):
			var items []m
			for _, n := range s.Nodes {
				items = append(items, m{"metadata": m{"ownerReferences": []m{{"kind": "DaemonSet"}}}, "spec": m{"nodeName": n.IP}})
				if !n.Drained {
					items = append(items, m{"metadata": m{"ownerReferences": []m{{"kind": "ReplicaSet"}}}, "spec": m{"nodeName": n.IP}})
				}
			}
			reply(m{"items": items})
		case has("get deployments"):
			ready := 0
			for _, n := range s.Nodes {
				if n.Ready {
					ready++
				}
			}
			apps := 2
			if s.AgentsDue > 0 {
				s.AgentsDue--
				ready--
			}
			if s.AppsDue > 0 {
				s.AppsDue--
				apps--
			}
			dns := 2
			if s.DNSDue > 0 {
				s.DNSDue--
				dns--
			}
			for _, n := range s.Nodes {
				if n.Cordoned {
					dns = 1
				}
			}
			s.save()
			items := []m{
				{"kind": "Deployment", "metadata": m{"namespace": "kube-system", "name": "coredns"}, "spec": m{"replicas": dns}, "status": m{"readyReplicas": dns}},
				{"kind": "DaemonSet", "metadata": m{"namespace": "kube-system", "name": "calico-node"}, "status": m{"desiredNumberScheduled": 2, "numberReady": ready}},
				{"kind": "Deployment", "metadata": m{"namespace": "echo", "name": "echo"}, "spec": m{"replicas": 2}, "status": m{"readyReplicas": apps}},
				{"kind": "Deployment", "metadata": m{"namespace": "argocd", "name": "server"}, "spec": m{"replicas": 1}, "status": m{"readyReplicas": 1}},
			}
			if s.Broken != "" {
				items = append(items, m{"kind": "Deployment", "metadata": m{"namespace": "x", "name": s.Broken}, "spec": m{"replicas": 1}, "status": m{}})
			}
			reply(m{"items": items})
		case args[0] == "drain":
			n := s.node(args[1])
			if s.AppsDue > 0 {
				log("VIOLATION: %s drained before the apps recovered from the last node", n.IP)
			}
			if s.DNSDue > 0 {
				log("VIOLATION: %s drained with the cluster's only DNS copy on it", n.IP)
			}
			n.Cordoned = true
			if s.Fault != "drain" {
				n.Drained = true
			}
			s.save()
			if s.Fault == "drain" {
				fail("error when evicting pods: global timeout reached: 15m0s")
			}
		case args[0] == "uncordon":
			n := s.node(args[1])
			if s.AgentsDue > 0 {
				log("VIOLATION: %s takes pods before its network agents run", n.IP)
			}
			if n.Drained {
				s.AppsDue, s.DNSDue = 3, 6
			}
			n.Cordoned, n.Drained = false, false
			s.save()
		case args[0] == "apply":
			var secret struct {
				Metadata   struct{ Labels map[string]string }
				StringData map[string]string
			}
			if err := json.NewDecoder(os.Stdin).Decode(&secret); err != nil {
				fail(err.Error())
			}
			if secret.Metadata.Labels[joinTokenLabel] == "" {
				fail("a join token without the label is never cleaned up")
			}
			s.Tokens[secret.StringData["token-id"]] = secret.StringData["token-secret"]
			s.save()
		case has("get secret"):
			fail("not found")
		case has("delete secret"):
			if !has("-l " + joinTokenLabel) {
				log("VIOLATION: may delete a secret this command didn't make: %s", line)
			}
			clear(s.Tokens)
			s.save()
		default:
			out, err := exec.Command(os.Getenv("REAL_KUBECTL"), args...).CombinedOutput()
			fmt.Print(string(out))
			if err != nil {
				os.Exit(1)
			}
		}
		os.Exit(0)
	}

	switch {
	case has("session refresh"):
	case has("ce node-pool list"):
		reply(m{"data": []m{{"id": "ocid1.nodepool.x", "name": nodePoolName}, {"id": "ocid1.nodepool.other", "name": "other"}}})
	case has("ce node-pool-options get"):
		fmt.Println(optionsJSON)
	case has("ce node-pool get"):
		nodes := []m{{"id": "ocid1.instance.gone", "name": "gone", "private-ip": "10.0.1.99", "lifecycle-state": "DELETED"}}
		for _, n := range s.Nodes {
			nodes = append(nodes, m{"id": n.ID, "name": n.IP, "private-ip": n.IP, "lifecycle-state": "ACTIVE", "availability-domain": "AD-1", "kubernetes-version": n.Kubelet})
		}
		reply(m{"data": m{"id": "ocid1.nodepool.x", "kubernetes-version": s.Pool, "lifecycle-state": "ACTIVE", "nodes": nodes,
			"node-source-details": m{"image-id": s.PoolImage, "boot-volume-size-in-gbs": 50}, "node-pool-cycling-details": m{"is-node-cycling-enabled": s.Cycling}}})
	case has("ce node-pool update"):
		var src struct{ ImageID string }
		json.Unmarshal([]byte(flag("--node-source-details")), &src)
		if v := flag("--kubernetes-version"); v == "" || simImages[src.ImageID] != v {
			fail("409 Cannot update Kubernetes version which has already been set by OKE worker node image")
		}
		if v := flag("--kubernetes-version"); v != s.Cluster {
			log("VIOLATION: node pool on %s before the control plane (%s)", v, s.Cluster)
		}
		if s.Cycling && !has(`{"isNodeCyclingEnabled":false}`) {
			fail("400 You have selected a feature restricted to Enhanced clusters")
		}
		s.Pool, s.PoolImage, s.Cycling = flag("--kubernetes-version"), src.ImageID, false
		s.save()
		reply(m{"opc-work-request-id": "ocid1.wr.x"})
	case has("ce cluster get"):
		reply(m{"data": m{"kubernetes-version": s.Cluster, "lifecycle-state": "ACTIVE", "available-kubernetes-upgrades": []string{"v1.37.1"}}})
	case has("ce cluster update"):
		if s.Fault != "control-plane" {
			s.Cluster = flag("--kubernetes-version")
			s.save()
		}
		reply(m{"opc-work-request-id": "ocid1.wr.x"})
	case has("ce work-request get"):
		reply(m{"data": m{"status": map[bool]string{true: "FAILED", false: "SUCCEEDED"}[s.Fault == "control-plane"]}})
	case has("ce work-request-error list"):
		reply(m{"data": []m{{"code": "Broken", "message": "no upgrade today"}}})
	case has("boot-volume-attachment list"):
		n := s.node(flag("--instance-id"))
		reply(m{"data": []m{{"boot-volume-id": "ocid1.bootvolume.earlier", "lifecycle-state": "DETACHED"}, {"boot-volume-id": n.Volume, "lifecycle-state": "ATTACHED"}}})
	case has("bv boot-volume get"):
		reply(m{"data": m{"image-id": s.node(flag("--boot-volume-id")).Image}})
	case has("bv boot-volume delete"):
		if n := s.node(flag("--boot-volume-id")); n != nil {
			log("VIOLATION: deleted the boot volume %s runs on", n.IP)
		}
	case has("compute instance get"):
		n := s.node(flag("--instance-id"))
		s.step(n)
		s.save()
		reply(m{"etag": "etag-1", "data": m{"lifecycle-state": n.Instance, "metadata": n.Metadata}})
	case has("compute instance action"):
		n := s.node(flag("--instance-id"))
		s.Starts++
		if s.Starts < 3 {
			s.save()
			fail("500 Out of host capacity.")
		}
		s.Fault, n.Instance = "", "STARTING"
		s.save()
	case has("update-instance-source-via-image-details"):
		n := s.node(flag("--instance-id"))
		for _, other := range s.Nodes {
			if other != n && (!other.Ready || other.Cordoned) {
				log("VIOLATION: %s replaced while %s is out of service", n.IP, other.IP)
			}
		}
		if !n.Drained {
			log("VIOLATION: %s replaced without a drain", n.IP)
		}
		if s.Fault == "refuse" {
			fail("409 IncorrectState")
		}
		path := strings.TrimPrefix(flag("--metadata"), "file://")
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			log("VIOLATION: the metadata file is not private")
		}
		b, _ := os.ReadFile(path)
		before := n.Metadata
		n.Metadata = nil
		json.Unmarshal(b, &n.Metadata)
		if n.Metadata["user_data"] != before["user_data"] || n.Metadata["ssh_authorized_keys"] != before["ssh_authorized_keys"] {
			fail("400 user_data and ssh_authorized_keys can't be changed")
		}
		n.Looks = 3
		if s.Fault != "rollback" {
			n.NextImage = flag("--source-details-image-id")
		}
		s.save()
		if s.Fault == "lost-answer" {
			fail("RequestException: The read operation timed out")
		}
	default:
		cmd := exec.Command(os.Getenv("BASTION_OCI"), args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if cmd.Run() != nil {
			os.Exit(1)
		}
	}
	os.Exit(0)
}

const fakeNodesTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
if [ "$2" = output ]; then
  case "$1" in
    *oke) echo '{"cluster_id":{"value":"ocid1.cluster.x","sensitive":false},"private_endpoint":{"value":"10.0.0.7:6443","sensitive":false}}' ;;
    *network) echo '{"bastion_id":{"value":"ocid1.bastion.x","sensitive":false},"compartment_ids":{"value":{"app":"ocid1.compartment.app","network":"ocid1.compartment.net"},"sensitive":false}}' ;;
  esac
fi
`

// simRepo is bastionRepo with s behind the fake oci and kubectl. The oke stack asks for v1.37.1, whose newest image
// is ocid1.image.new.
func simRepo(t *testing.T, s *simCluster) (calls string) {
	t.Helper()
	calls, _ = bastionRepo(t)
	bin := filepath.Dir(calls)
	real, _ := exec.LookPath("kubectl")
	t.Setenv("REAL_KUBECTL", real)
	t.Setenv("BASTION_OCI", filepath.Join(bin, "oci-bastion"))
	os.Rename(filepath.Join(bin, "oci"), filepath.Join(bin, "oci-bastion"))
	os.WriteFile(filepath.Join(bin, "terraform"), []byte(fakeNodesTerraform), 0o755)
	for _, tool := range []string{"oci", "kubectl"} {
		os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nFAKE_NODES="+tool+" exec \"$INFRA_TEST_BIN\" -test.run='^TestFakeNodes$' -- \"$@\"\n"), 0o755)
	}
	writeOKEVersion(t, "v1.37.1")
	s.save()
	setVar(t, &nodesPoll, time.Millisecond)
	setVar(t, &stoppedGrace, 0)
	setVar(t, &nodeWait, 10*time.Second)
	setVar(t, &workloadWait, 5*time.Second)
	return calls
}

// events are the calls that change something, shortened.
func events(t *testing.T, calls string) (out []string) {
	t.Helper()
	for _, l := range strings.Split(readFile(t, calls), "\n") {
		f := strings.Fields(l)
		for _, e := range []struct{ match, name, flag string }{
			{"ce cluster update", "control plane", "--kubernetes-version"},
			{"ce node-pool update", "pool", "--kubernetes-version"},
			{"kubectl drain", "drain", "drain"},
			{"via-image-details", "swap", "--instance-id"},
			{"kubectl uncordon", "uncordon", "uncordon"},
			{"boot-volume delete", "delete", "--boot-volume-id"},
			{"delete-node", "DELETE NODE", ""},
			{"instance terminate", "TERMINATE", ""},
		} {
			if strings.Contains(l, e.match) {
				v := ""
				if i := slices.Index(f, e.flag); i >= 0 {
					v = " " + f[i+1]
				}
				out = append(out, e.name+v)
			}
		}
		if strings.HasPrefix(l, "VIOLATION") {
			t.Error(l)
		}
	}
	return out
}

func wantEvents(t *testing.T, calls string, want ...string) {
	t.Helper()
	if got := events(t, calls); !slices.Equal(got, want) {
		t.Errorf("events:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

var (
	rollA = []string{"drain 10.0.1.10", "swap ocid1.instance.a", "uncordon 10.0.1.10", "delete ocid1.bootvolume.a0"}
	rollB = []string{"drain 10.0.1.11", "swap ocid1.instance.b", "uncordon 10.0.1.11", "delete ocid1.bootvolume.b0"}
)

func wantUpgraded(t *testing.T) {
	t.Helper()
	s := loadSim()
	if s.Cluster != "v1.37.1" || s.Pool != "v1.37.1" || s.PoolImage != "ocid1.image.new" {
		t.Errorf("control plane %s, pool %s on %s", s.Cluster, s.Pool, s.PoolImage)
	}
	for _, n := range s.Nodes {
		if n.Kubelet != "v1.37.1" || n.Image != "ocid1.image.new" || !n.Ready || n.Cordoned || n.Instance != "RUNNING" {
			t.Errorf("node %+v", n)
		}
		for key, want := range map[string]string{"oke-k8version": "v1.37.1", "inventory_tmpl": "[all]\nk8s_version=v1.37.1 cni=1.4.0",
			"oke-node-package-install-profile": "oci-oke-node-all-1.37.1", "oke-max-pods": "31"} {
			if n.Metadata[key] != want {
				t.Errorf("metadata %s is %v, want %s", key, n.Metadata[key], want)
			}
		}
	}
	if len(s.Tokens) != 0 {
		t.Errorf("join tokens left behind: %v", s.Tokens)
	}
}

func TestNodesUpdateUpgradesKubernetesOneNodeAtATime(t *testing.T) {
	calls := simRepo(t, newSim("v1.36.6", "ocid1.image.prev"))
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls, append(append([]string{"control plane v1.37.1", "pool v1.37.1"}, rollA...), rollB...)...)
	wantUpgraded(t)
	log := readFile(t, calls)
	for _, n := range loadSim().Nodes {
		conf, _ := base64.StdEncoding.DecodeString(n.Metadata[joinConfKey].(string))
		_, token, _ := strings.Cut(strings.TrimSpace(string(conf)), "token: ")
		if token == oldToken || len(token) != 23 {
			t.Fatalf("join token %q was not renewed", token)
		}
		if strings.Contains(log, token) || strings.Contains(log, token[7:]) {
			t.Error("the join token shows in a command line")
		}
	}

	// A second run finds nothing to do.
	before := len(events(t, calls))
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	if after := len(events(t, calls)); after != before {
		t.Errorf("the second run changed something: %v", events(t, calls)[before:])
	}
}

func TestNodesUpdateRollsANewImageWithoutTouchingTheControlPlane(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.old")
	s.Cycling = true // from before the stack stopped asking for it; the fake refuses the update unless it is turned off
	s.Broken = "already-broken"
	calls := simRepo(t, s)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls, append(append([]string{"pool v1.37.1"}, rollA...), rollB...)...)
	wantUpgraded(t)
}

func TestNodesUpdateStopsSafely(t *testing.T) {
	for _, tc := range []struct {
		name, fault string
		change      func(*simCluster)
		want        string
		events      []string
	}{
		{"a node is not Ready", "", func(s *simCluster) { s.Nodes[1].Ready = false }, "10.0.1.11 is not Ready", nil},
		{"only one node", "", func(s *simCluster) { s.Nodes = s.Nodes[:1] }, "1 node(s)", nil},
		{"the other node is cordoned", "", func(s *simCluster) { s.Nodes[1].Cordoned = true }, "10.0.1.11 is out of service", []string{"pool v1.37.1"}},
		{"no join token in the metadata", "", func(s *simCluster) { delete(s.Nodes[0].Metadata, joinConfKey) }, "could not rejoin", []string{"pool v1.37.1"}},
		{"the control plane upgrade fails", "control-plane", func(s *simCluster) {
			s.Cluster, s.Pool = "v1.36.6", "v1.36.6"
		}, "no upgrade today", []string{"control plane v1.37.1"}},
		{"the drain is blocked", "drain", nil, "did not drain", []string{"pool v1.37.1", "drain 10.0.1.10", "uncordon 10.0.1.10"}},
		{"OCI refuses the replacement", "refuse", nil, "keeps its old one", []string{"pool v1.37.1", "drain 10.0.1.10", "swap ocid1.instance.a", "uncordon 10.0.1.10"}},
		{"OCI rolls the replacement back", "rollback", nil, "came back on " + imgOld, []string{"pool v1.37.1", "drain 10.0.1.10", "swap ocid1.instance.a", "uncordon 10.0.1.10"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim("v1.37.1", "ocid1.image.old")
			s.Fault = tc.fault
			if tc.change != nil {
				tc.change(s)
			}
			calls := simRepo(t, s)
			err := dispatch([]string{"nodes-update", "-y"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			wantEvents(t, calls, tc.events...)
			if strings.Contains(err.Error(), "ocid1.bootvolume.a0") {
				t.Errorf("suggests deleting the boot volume the node runs on: %v", err)
			}
			if b := loadSim().Nodes; len(b) == 2 && b[1].Boots != 1 {
				t.Error("the second node was touched")
			}
		})
	}
}

func TestNodesUpdateContinuesWithTheNodeItLost(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.old")
	s.Fault = "never-back"
	calls := simRepo(t, s)
	setVar(t, &nodeWait, 300*time.Millisecond)
	err := dispatch([]string{"nodes-update", "-y"})
	if err == nil || !strings.Contains(err.Error(), "10.0.1.10 is not back") || !strings.Contains(err.Error(), "ocid1.bootvolume.a0") {
		t.Fatalf("got %v, want the lost node and its kept boot volume", err)
	}
	first := []string{"pool v1.37.1", "drain 10.0.1.10", "swap ocid1.instance.a"}
	wantEvents(t, calls, first...)

	s = loadSim()
	s.Fault = ""
	s.Nodes[0], s.Nodes[1] = s.Nodes[1], s.Nodes[0] // whatever order OKE lists them in, the lost node goes first
	s.save()
	setVar(t, &nodeWait, 10*time.Second)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	again := []string{"drain 10.0.1.10", "swap ocid1.instance.a", "uncordon 10.0.1.10"}
	got := events(t, calls)[len(first):]
	if len(got) != 8 || !slices.Equal(got[:3], again) || !slices.Equal(got[4:], rollB) {
		t.Errorf("events after the rerun:\n  %s", strings.Join(got, "\n  "))
	}
	wantUpgraded(t)
}

// A repeated replacement that OCI rolls back leaves the node on the very volume it had, already of the right image.
func TestNodesUpdateNeverDeletesTheVolumeInUse(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.new")
	s.Nodes[0].Ready, s.Nodes[0].Cordoned, s.Nodes[0].Drained = false, true, true
	s.Fault = "rollback"
	calls := simRepo(t, s)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls, rollA[:3]...)
}

func TestNodesUpdateReplacesANodeSomeoneCordoned(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.old")
	s.PoolImage, s.Nodes[1].Image = "ocid1.image.new", "ocid1.image.new"
	s.Nodes[0].Cordoned = true
	calls := simRepo(t, s)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls, append([]string{"uncordon 10.0.1.10"}, rollA...)...)
	wantUpgraded(t)
}

func TestNodesUpdateKeepsStartingANodeThatFindsNoCapacity(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.old")
	s.Fault = "capacity"
	calls := simRepo(t, s)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	if n := loadSim().Starts; n != 3 {
		t.Errorf("%d start calls, want 3 (two refused)", n)
	}
	wantEvents(t, calls, append(append([]string{"pool v1.37.1"}, rollA...), rollB...)...)
	wantUpgraded(t)
}

func TestNodesUpdateFollowsAReplacementWhoseAnswerWasLost(t *testing.T) {
	s := newSim("v1.37.1", "ocid1.image.old")
	s.Fault = "lost-answer"
	calls := simRepo(t, s)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls, append(append([]string{"pool v1.37.1"}, rollA...), rollB...)...)
	wantUpgraded(t)
}

func TestNodesUpdateKeepsItsSessionAlive(t *testing.T) {
	calls := simRepo(t, newSim("v1.36.6", "ocid1.image.prev"))
	setVar(t, &sessionAge, 0)
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	// Once before the control plane, in both work requests, before each node and while each node boots.
	log := readFile(t, calls)
	for _, part := range []string{log[:strings.Index(log, "ce cluster update")], log[strings.Index(log, "via-image-details"):strings.Index(log, "kubectl uncordon")]} {
		if !strings.Contains(part[strings.LastIndex(part, "session validate")+1:], "session refresh") {
			t.Errorf("no session refresh in:\n%s", part)
		}
	}
}

func TestNodesOnlyReads(t *testing.T) {
	calls := simRepo(t, newSim("v1.36.6", "ocid1.image.prev"))
	var err error
	out := captureStdout(t, func() { err = dispatch([]string{"nodes"}) })
	if err != nil {
		t.Fatal(err)
	}
	wantEvents(t, calls)
	for _, want := range []string{"1. Upgrade the control plane from v1.36.6 to v1.37.1", "2. Point the node pool at " + imgNew, "3. Drain 10.0.1.10", "4. Drain 10.0.1.11"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

func TestRoomFor(t *testing.T) {
	node := func(name string, ready, cordoned bool, pods int) kubeNode {
		return kubeNode{Name: name, Ready: ready, Cordoned: cordoned, MaxPods: pods}
	}
	pod := func(node, owner string) string {
		return `{"metadata":{"ownerReferences":[{"kind":"` + owner + `"}]},"spec":{"nodeName":"` + node + `"}}`
	}
	pods := `{"items":[` + strings.Join([]string{pod("a", "ReplicaSet"), pod("a", "StatefulSet"), pod("a", "DaemonSet"), pod("a", "Node"), pod("b", "DaemonSet")}, ",") + `]}`
	for _, tc := range []struct {
		name  string
		b     *kubeNode
		wants string
	}{
		{"fits exactly", &kubeNode{Name: "b", Ready: true, MaxPods: 3}, ""},
		{"one slot short", &kubeNode{Name: "b", Ready: true, MaxPods: 2}, "its 2 pods don't fit"},
		{"the other is not Ready", &kubeNode{Name: "b", MaxPods: 31}, "b is out of service"},
		{"the other is cordoned", &kubeNode{Name: "b", Ready: true, Cordoned: true, MaxPods: 31}, "b is out of service"},
		{"no other node", nil, "no other node"},
	} {
		nodes := map[string]kubeNode{"a": node("a", true, false, 31), "10.0.0.1": node("a", true, false, 31)}
		if tc.b != nil {
			nodes["b"], nodes["10.0.0.2"] = *tc.b, *tc.b
		}
		err := roomFor("a", nodes, pods)
		if (err == nil) != (tc.wants == "") || (err != nil && !strings.Contains(err.Error(), tc.wants)) {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.wants)
		}
	}
}

func TestNodeMetadata(t *testing.T) {
	from, _ := parseNodeImage(imgPrev, "ocid1.image.prev")
	to, _ := parseNodeImage(imgNew, "ocid1.image.new")
	token := joinToken{"newtok", "fedcba9876543210"}
	old := map[string]any{joinConfKey: joinConf(oldToken), "user_data": "v1.36.6", "ssh_authorized_keys": "1.36.6", "number": 3.0}
	want := map[string]any{joinConfKey: joinConf("newtok.fedcba9876543210"), "user_data": "v1.36.6", "ssh_authorized_keys": "1.36.6", "number": 3.0}
	var wantChanged []string
	for i, tc := range [][2]string{
		{"v1.36.6", "v1.37.1"}, {"1.36.6", "1.37.1"}, {imgPrev, imgNew}, {"ocid1.image.prev", "ocid1.image.new"},
		{"k8s_version=v1.36.6\nx=1", "k8s_version=v1.37.1\nx=1"}, {"oci-oke-node-all-1.36.6", "oci-oke-node-all-1.37.1"},
		{"1.36.6 1.36.6,1.36.6", "1.37.1 1.37.1,1.37.1"}, {"on 1.36.6.", "on 1.37.1."},
		{"1.36.60", "1.36.60"}, {"11.36.6", "11.36.6"}, {"1.36.6.2", "1.36.6.2"}, {"0.1.36.6", "0.1.36.6"}, {"", ""},
	} {
		key := fmt.Sprintf("key-%02d", i)
		old[key], want[key] = tc[0], tc[1]
		if tc[0] != tc[1] {
			wantChanged = append(wantChanged, key)
		}
	}
	got, changed, oldID, err := nodeMetadata(old, token, from, to)
	if err != nil {
		t.Fatal(err)
	}
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("%s: %q became %q, want %q", k, old[k], got[k], want[k])
		}
	}
	if len(got) != len(want) || !slices.Equal(changed, append([]string{joinConfKey}, wantChanged...)) || oldID != "abcdef" {
		t.Errorf("%d keys, changed %v, old token id %q", len(got), changed, oldID)
	}
	for name, conf := range map[string]any{"missing": nil, "not base64": "token: " + oldToken, "no token": base64.StdEncoding.EncodeToString([]byte("kind: Config"))} {
		if _, _, _, err := nodeMetadata(map[string]any{joinConfKey: conf}, token, from, to); err == nil {
			t.Errorf("%s: accepted metadata the node can't rejoin with", name)
		}
	}
}

// The capacity question has to be about the shape the pool really uses.
func TestCapacityShapeMatchesTheOKEStack(t *testing.T) {
	tf := readFile(t, "../../terraform/stacks/oci/oke/main.tf")
	for name, want := range map[string]int{"node_ocpus": nodeOCPUs, "node_ram": nodeMemoryGB} {
		if !regexp.MustCompile(fmt.Sprintf(`(?m)^\s*%s\s*=\s*%d$`, name, want)).MatchString(tf) {
			t.Errorf("the oke stack's %s is not %d", name, want)
		}
	}
}

func TestCapacity(t *testing.T) {
	for _, tc := range []struct {
		status string
		ok     bool
	}{{"AVAILABLE", true}, {"OUT_OF_HOST_CAPACITY", false}} {
		calls := repo(t)
		os.WriteFile(os.Getenv("OCI_CLI_CONFIG_FILE"), []byte("[DEFAULT]\ntenancy=ocid1.tenancy.root\nregion=eu-frankfurt-1\n"), 0o600)
		os.WriteFile(filepath.Join(filepath.Dir(calls), "oci"), []byte(`#!/bin/sh
echo "oci $*" >> "$CALLS"
case "$*" in
  *"availability-domain list"*) echo '{"data":[{"name":"AD-1"}]}' ;;
  *"capacity-report create"*) echo '{"data":{"shape-availabilities":[{"availability-status":"`+tc.status+`","available-count":null}]}}' ;;
esac
`), 0o755)
		var err error
		out := captureStdout(t, func() { err = dispatch([]string{"capacity"}) })
		if (err == nil) != tc.ok || !strings.Contains(out, tc.status) {
			t.Errorf("%s: %v\n%s", tc.status, err, out)
		}
		if !strings.Contains(readFile(t, calls), `"ocpus":2,"memoryInGBs":12`) {
			t.Errorf("wrong shape asked for:\n%s", readFile(t, calls))
		}
	}
}
