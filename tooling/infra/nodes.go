package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the cluster and its worker nodes run, against what the oke stack asks for. nodesupdate.go acts on it.

const nodePoolName = "portfolio-oke-a1"

// nodeImage is an Oracle Linux 9 style OKE worker image, parsed from its name,
// e.g. Oracle-Linux-9.8-aarch64-2026.11.20-0-OKE-1.37.1-2322.
type nodeImage struct {
	Major, Minor int
	Built        time.Time // build date in the name
	Build        int       // the number after the date
	K8s          string    // Kubernetes version without the leading v
	Release      int       // the number after the Kubernetes version
	Name, ID     string
}

var nodeImageName = regexp.MustCompile(`^Oracle-Linux-(\d+)\.(\d+)-aarch64-(\d{4}\.\d{2}\.\d{2})-(\d+)-OKE-(\d+\.\d+\.\d+)-(\d+)$`)

// parseNodeImage accepts only aarch64 Oracle Linux OKE images. GPU, x86 and
// anything else the name does not spell out is rejected.
func parseNodeImage(name, id string) (nodeImage, error) {
	m := nodeImageName.FindStringSubmatch(name)
	if m == nil {
		return nodeImage{}, fmt.Errorf("%q is not an Oracle Linux aarch64 OKE node image name", name)
	}
	built, err := time.Parse("2006.01.02", m[3])
	if err != nil {
		return nodeImage{}, fmt.Errorf("%q: %w", name, err)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	build, _ := strconv.Atoi(m[4])
	release, _ := strconv.Atoi(m[6])
	return nodeImage{Major: major, Minor: minor, Built: built, Build: build, K8s: m[5], Release: release, Name: name, ID: id}, nil
}

// newerThan compares builds for the same Kubernetes version.
func (a nodeImage) newerThan(b nodeImage) bool {
	return cmp.Or(a.Built.Compare(b.Built), cmp.Compare(a.Major, b.Major), cmp.Compare(a.Minor, b.Minor),
		cmp.Compare(a.Build, b.Build), cmp.Compare(a.Release, b.Release)) > 0
}

// imageSource is one entry of the node pool options: an image OKE offers.
type imageSource struct{ Name, ID string }

// newestImage is the newest image of current's OS major built for k8s
// (a version with or without the leading v). It is current itself when nothing
// eligible is newer, so an update never downgrades. When current was built for
// another Kubernetes version (the pool was just upgraded), every eligible image
// beats it, whatever its build date.
func newestImage(sources []imageSource, current nodeImage, k8s string) nodeImage {
	k8s = strings.TrimPrefix(k8s, "v")
	best := current
	for _, s := range sources {
		img, err := parseNodeImage(s.Name, s.ID)
		if err == nil && img.Major == current.Major && img.K8s == k8s && (best.K8s != k8s || img.newerThan(best)) {
			best = img
		}
	}
	return best
}

type nodeView struct {
	ID, AD               string // the compute instance
	Name, State, Details string // as OKE reports them
	OKEVersion           string // the Kubernetes version OKE records for the node
	KubeName             string // empty when Kubernetes doesn't know the node
	Kubelet, BootID      string
	Ready, Cordoned      bool
	Image                nodeImage // of the attached boot volume; ID always set, Name when OCI can still name it
}

// interrupted reports a node an earlier update took out of service and never got back.
func (n nodeView) interrupted() bool { return n.Cordoned && !n.Ready }

// snapshot is everything the two commands decide on.
type snapshot struct {
	Want         string // the Kubernetes version the oke stack asks for, like v1.37.1
	Cluster      string // the control plane's
	ClusterState string
	Upgrades     []string // versions OKE lets the control plane go to from here
	Pool         string   // the version new nodes get
	PoolState    string
	Cycling      bool      // OKE's own node cycling is on
	BootGB       int       // the pool's boot volume size, resent so an update keeps it
	Current      nodeImage // the pool's image
	Target       nodeImage // the newest image for Want
	Nodes        []nodeView
}

func (s snapshot) outdated(n nodeView) bool {
	return n.Image.ID != s.Target.ID || n.Kubelet != s.Want
}

func (s snapshot) poolOutdated() bool { return s.Pool != s.Want || s.Current.ID != s.Target.ID }

// queue is the nodes that need a new boot volume. A node that is already down goes first: until it is back,
// touching the other one would be an outage.
func (s snapshot) queue() (out []nodeView) {
	for _, n := range s.Nodes {
		if n.interrupted() {
			out = append(out, n)
		}
	}
	for _, n := range s.Nodes {
		if !n.interrupted() && s.outdated(n) {
			out = append(out, n)
		}
	}
	return out
}

// steps is the work left, in order. Empty means up to date.
func (s snapshot) steps() (out []string) {
	if s.Cluster != s.Want {
		out = append(out, fmt.Sprintf("Upgrade the control plane from %s to %s", s.Cluster, s.Want))
	}
	if s.poolOutdated() {
		out = append(out, fmt.Sprintf("Point the node pool at %s", imageLabel(s.Target)))
	}
	for _, n := range s.queue() {
		why := ""
		if n.interrupted() {
			why = " (an earlier update stopped here)"
		}
		out = append(out, fmt.Sprintf("Drain %s, replace its boot volume and wait until it is healthy%s", n.Name, why))
	}
	for _, n := range s.Nodes {
		if n.Cordoned && n.Ready && !s.outdated(n) {
			out = append(out, fmt.Sprintf("Put %s back into service (it is up to date but cordoned)", n.Name))
		}
	}
	return out
}

func busy(state string) bool {
	return slices.Contains([]string{"CREATING", "UPDATING", "DELETING"}, state)
}

// blockers lists why no update may start.
func (s snapshot) blockers() (out []string) {
	if busy(s.ClusterState) {
		out = append(out, "the cluster is "+s.ClusterState)
	}
	if busy(s.PoolState) {
		out = append(out, "the node pool is "+s.PoolState)
	}
	if len(s.Nodes) < 2 {
		out = append(out, fmt.Sprintf("the node pool has %d node(s), so draining one would stop everything", len(s.Nodes)))
	}
	down := 0
	for _, n := range s.Nodes {
		switch {
		case busy(n.State) || n.State == "FAILING":
			out = append(out, fmt.Sprintf("%s is %s", n.Name, n.State))
		case n.KubeName == "":
			out = append(out, fmt.Sprintf("%s is not in Kubernetes", n.Name))
		case n.interrupted():
			down++
		case !n.Ready:
			out = append(out, fmt.Sprintf("%s is not Ready in Kubernetes", n.Name))
		}
	}
	if down > 1 {
		out = append(out, fmt.Sprintf("%d nodes are down", down))
	}
	return out
}

// checkVersion refuses a control plane move OKE would refuse, or that would leave the cluster behind the stack.
func (s snapshot) checkVersion() error {
	if s.Cluster == s.Want {
		return nil
	}
	have, err1 := parseK8s(s.Cluster)
	want, err2 := parseK8s(s.Want)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if slices.Compare(want[:], have[:]) < 0 {
		return fmt.Errorf("the oke stack asks for %s but the cluster already runs %s, and OKE can't downgrade", s.Want, s.Cluster)
	}
	if want[0] != have[0] || want[1] > have[1]+1 {
		return fmt.Errorf("%s to %s skips a minor version. Set kubernetes_version to a v%d.%d release first", s.Cluster, s.Want, have[0], have[1]+1)
	}
	if !slices.Contains(s.Upgrades, s.Want) {
		return fmt.Errorf("OKE doesn't offer %s from %s (offered: %s)", s.Want, s.Cluster, or(strings.Join(s.Upgrades, ", "), "nothing"))
	}
	return nil
}

func parseK8s(v string) (out [3]int, err error) {
	if n, _ := fmt.Sscanf(v, "v%d.%d.%d", &out[0], &out[1], &out[2]); n != 3 {
		return out, fmt.Errorf("%q is not a Kubernetes version like v1.37.1", v)
	}
	return out, nil
}

func (s snapshot) print() {
	fmt.Printf("Kubernetes        wanted %s, control plane %s, node pool %s\n", s.Want, s.Cluster, s.Pool)
	fmt.Printf("Node pool image   %s\n", imageLabel(s.Current))
	fmt.Printf("Newest image      %s\n", imageLabel(s.Target))
	for _, n := range s.Nodes {
		ready := "Ready"
		if !n.Ready {
			ready = "NotReady"
		}
		if n.Cordoned {
			ready += ",cordoned"
		}
		fmt.Printf("  %-18s %-10s %-18s %-9s %s\n", n.Name, n.State, ready, n.Kubelet, imageLabel(n.Image))
	}
	steps := s.steps()
	if len(steps) == 0 {
		fmt.Println("Up to date.")
		return
	}
	fmt.Println("To do:")
	for i, step := range steps {
		fmt.Printf("  %d. %s\n", i+1, step)
	}
}

func imageLabel(i nodeImage) string {
	if i.Name == "" {
		return i.ID + " (unnamed)"
	}
	return i.Name
}

type kubeNode struct {
	Name, Kubelet, BootID string
	Ready, Cordoned       bool
	MaxPods               int
}

// parseKubeNodes reads kubectl get nodes -o json into nodes by name and by InternalIP.
func parseKubeNodes(raw string) (map[string]kubeNode, error) {
	var l struct {
		Items []struct {
			Metadata struct{ Name string }
			Spec     struct{ Unschedulable bool }
			Status   struct {
				Addresses   []struct{ Type, Address string }
				Conditions  []struct{ Type, Status string }
				Allocatable struct{ Pods string }
				NodeInfo    struct{ KubeletVersion, BootID string }
			}
		}
	}
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		return nil, fmt.Errorf("kubectl get nodes: unexpected output: %w", err)
	}
	nodes := map[string]kubeNode{}
	for _, it := range l.Items {
		n := kubeNode{Name: it.Metadata.Name, Kubelet: it.Status.NodeInfo.KubeletVersion, BootID: it.Status.NodeInfo.BootID, Cordoned: it.Spec.Unschedulable}
		n.MaxPods, _ = strconv.Atoi(it.Status.Allocatable.Pods)
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" {
				n.Ready = c.Status == "True"
			}
		}
		nodes[n.Name] = n
		for _, a := range it.Status.Addresses {
			if a.Type == "InternalIP" {
				nodes[a.Address] = n
			}
		}
	}
	return nodes, nil
}

func kubeNodes() (map[string]kubeNode, error) {
	raw, err := kube("get", "nodes", "-o", "json", "--request-timeout=30s")
	if err != nil {
		return nil, err
	}
	return parseKubeNodes(raw)
}

// wantedK8s is the Kubernetes version the oke stack asks for: the operator's local tfvars, else the default.
func wantedK8s() (string, error) {
	var vars struct {
		Version string `json:"kubernetes_version"`
	}
	file := filepath.Join(filepath.Dir(okeVariables), "terraform.tfvars.json")
	if b, err := os.ReadFile(file); err == nil {
		if err := json.Unmarshal(b, &vars); err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if vars.Version != "" {
		_, err := parseK8s(vars.Version)
		return vars.Version, err
	}
	v, err := okeVersion(okeVariables)
	return "v" + strings.TrimPrefix(v, "v"), err
}

// nodeEnv is the OCI and cluster side of the commands.
type nodeEnv struct {
	oci                    *OCI
	app, clusterID, poolID string
	names                  map[string]string // image id -> name
	sources                []imageSource
	refreshed              time.Time // when keepSession last ran
}

type ociPool struct {
	Data struct {
		ID                string `json:"id"`
		K8s               string `json:"kubernetes-version"`
		State             string `json:"lifecycle-state"`
		NodeSourceDetails struct {
			ImageID string `json:"image-id"`
			BootGB  int    `json:"boot-volume-size-in-gbs"`
		} `json:"node-source-details"`
		Cycling struct {
			Enabled bool `json:"is-node-cycling-enabled"`
		} `json:"node-pool-cycling-details"`
		Nodes []struct {
			ID      string `json:"id"`
			K8s     string `json:"kubernetes-version"`
			Name    string `json:"name"`
			State   string `json:"lifecycle-state"`
			Details string `json:"lifecycle-details"`
			IP      string `json:"private-ip"`
			AD      string `json:"availability-domain"`
		} `json:"nodes"`
	} `json:"data"`
}

// findNodePool locates the pool through the network and oke outputs with OCI API calls only: no cluster, no Bastion.
func findNodePool(o opts) (*nodeEnv, error) {
	netOuts, err := stackOutputs(o, "network")
	if err != nil {
		return nil, fmt.Errorf("could not read the network stack outputs. Is the stack applied? %w", err)
	}
	var comps map[string]string
	if c, ok := netOuts["compartment_ids"]; ok {
		json.Unmarshal(c.Value, &comps)
	}
	if comps["app"] == "" {
		return nil, errors.New("the network stack has no compartment_ids.app output")
	}
	okeOuts, err := stackOutputs(o, "oke")
	if err != nil {
		return nil, fmt.Errorf("could not read the oke stack outputs. Is the stack applied? %w", err)
	}
	clusterID, err := outputString(okeOuts, "cluster_id")
	if err != nil {
		return nil, errors.New("the oke stack has no cluster_id output")
	}
	oci, err := loadSession(or(o.profile, "TERRAFORM"), o.region)
	if err != nil {
		return nil, err
	}
	if err := oci.require(); err != nil {
		return nil, err
	}
	if err := oci.ensureSession(); err != nil {
		return nil, err
	}
	var pools struct {
		Data []struct{ ID, Name string }
	}
	if err := oci.json(&pools, "ce", "node-pool", "list", "--compartment-id", comps["app"], "--cluster-id", clusterID, "--all"); err != nil {
		return nil, err
	}
	e := &nodeEnv{oci: oci, app: comps["app"], clusterID: clusterID, names: map[string]string{}}
	for _, p := range pools.Data {
		if p.Name == nodePoolName {
			e.poolID = p.ID
		}
	}
	if e.poolID == "" {
		return nil, fmt.Errorf("no node pool %s in cluster %s", nodePoolName, clusterID)
	}
	return e, nil
}

func newNodeEnv(o opts) (*nodeEnv, func(), error) {
	e, err := findNodePool(o)
	if err != nil {
		return nil, nil, err
	}
	_, closeCluster, err := openCluster(o)
	if err != nil {
		return nil, nil, err
	}
	return e, closeCluster, nil
}

func (e *nodeEnv) imageSources() ([]imageSource, error) {
	if e.sources != nil {
		return e.sources, nil
	}
	var res struct {
		Data struct {
			Sources []struct {
				Name string `json:"source-name"`
				ID   string `json:"image-id"`
			}
		}
	}
	// Without all patch versions OKE may leave out the images for the pool's own version once a newer patch exists.
	if err := e.oci.json(&res, "ce", "node-pool-options", "get", "--node-pool-option-id", "all", "--compartment-id", e.app,
		"--should-list-all-patch-versions", "true"); err != nil {
		return nil, err
	}
	if len(res.Data.Sources) == 0 {
		return nil, errors.New("OKE listed no node images")
	}
	for _, s := range res.Data.Sources {
		e.sources = append(e.sources, imageSource{s.Name, s.ID})
		e.names[s.ID] = s.Name
	}
	return e.sources, nil
}

// image names an image id: from the pool options, else from Compute (an older image OKE no longer offers).
func (e *nodeEnv) image(id string) nodeImage {
	if id == "" {
		return nodeImage{}
	}
	if _, err := e.imageSources(); err == nil {
		if name, ok := e.names[id]; ok {
			img, _ := parseNodeImage(name, id)
			img.Name, img.ID = name, id
			return img
		}
	}
	var res struct {
		Data struct {
			Name string `json:"display-name"`
		}
	}
	if err := e.oci.json(&res, "compute", "image", "get", "--image-id", id); err != nil || res.Data.Name == "" {
		return nodeImage{ID: id}
	}
	e.names[id] = res.Data.Name
	img, _ := parseNodeImage(res.Data.Name, id)
	img.Name, img.ID = res.Data.Name, id
	return img
}

// bootVolume is the volume a node boots from and the image it was made of. Both are empty while it is being replaced.
func (e *nodeEnv) bootVolume(ad, instance string) (id, image string, err error) {
	var att struct {
		Data []struct {
			Volume string `json:"boot-volume-id"`
			State  string `json:"lifecycle-state"`
		}
	}
	if err := e.oci.json(&att, "compute", "boot-volume-attachment", "list", "--compartment-id", e.app,
		"--availability-domain", ad, "--instance-id", instance); err != nil {
		return "", "", err
	}
	for _, a := range att.Data {
		if a.State != "ATTACHED" {
			continue
		}
		var bv struct {
			Data struct {
				ImageID string `json:"image-id"`
			}
		}
		if err := e.oci.json(&bv, "bv", "boot-volume", "get", "--boot-volume-id", a.Volume); err != nil {
			return "", "", err
		}
		return a.Volume, bv.Data.ImageID, nil
	}
	return "", "", nil
}

// pool reads the node pool, its image and the newest image for the Kubernetes version want.
func (e *nodeEnv) pool(want string) (pool ociPool, current, newest nodeImage, err error) {
	if err = e.oci.json(&pool, "ce", "node-pool", "get", "--node-pool-id", e.poolID); err != nil {
		return
	}
	sources, err := e.imageSources()
	if err != nil {
		return
	}
	current = e.image(pool.Data.NodeSourceDetails.ImageID)
	if current.Name == "" || current.K8s == "" {
		err = fmt.Errorf("the node pool image %s is not an Oracle Linux aarch64 OKE image I can read", current.ID)
		return
	}
	newest = newestImage(sources, current, want)
	if "v"+newest.K8s != want {
		// Not "up to date": the pool would keep booting an image of another version.
		err = fmt.Errorf("OKE lists no Oracle Linux %d aarch64 image for Kubernetes %s", current.Major, want)
	}
	return
}

func (e *nodeEnv) snapshot() (snapshot, error) {
	want, err := wantedK8s()
	if err != nil {
		return snapshot{}, err
	}
	var cluster struct {
		Data struct {
			K8s      string   `json:"kubernetes-version"`
			State    string   `json:"lifecycle-state"`
			Upgrades []string `json:"available-kubernetes-upgrades"`
		}
	}
	if err := e.oci.json(&cluster, "ce", "cluster", "get", "--cluster-id", e.clusterID); err != nil {
		return snapshot{}, err
	}
	pool, cur, target, err := e.pool(want)
	if err != nil {
		return snapshot{}, err
	}
	if pool.Data.NodeSourceDetails.BootGB == 0 {
		return snapshot{}, fmt.Errorf("the node pool %s reports no boot volume size", e.poolID)
	}
	kubeByName, err := kubeNodes()
	if err != nil {
		return snapshot{}, err
	}
	s := snapshot{Want: want, Cluster: cluster.Data.K8s, ClusterState: cluster.Data.State, Upgrades: cluster.Data.Upgrades,
		Pool: pool.Data.K8s, PoolState: pool.Data.State, Cycling: pool.Data.Cycling.Enabled,
		BootGB: pool.Data.NodeSourceDetails.BootGB, Current: cur, Target: target}
	for _, n := range pool.Data.Nodes {
		if n.State == "DELETED" { // OKE lists a replaced node for a while
			continue
		}
		_, image, err := e.bootVolume(n.AD, n.ID)
		if err != nil {
			return snapshot{}, err
		}
		k, ok := kubeByName[n.IP]
		if !ok {
			k = kubeByName[n.Name]
		}
		s.Nodes = append(s.Nodes, nodeView{ID: n.ID, AD: n.AD, Name: n.Name, State: n.State, Details: n.Details, OKEVersion: n.K8s,
			KubeName: k.Name, Kubelet: k.Kubelet, BootID: k.BootID, Ready: k.Ready, Cordoned: k.Cordoned, Image: e.image(image)})
	}
	return s, nil
}

func cmdNodes(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	e, closeCluster, err := newNodeEnv(o)
	if err != nil {
		return err
	}
	defer closeCluster()
	s, err := e.snapshot()
	if err != nil {
		return err
	}
	s.print()
	return nil
}
