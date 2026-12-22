package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// OKE worker OS updates: swap the node pool's image and let OKE replace each
// node's boot volume in place, one node at a time (the A1 instances stay).

const nodePoolName = "portfolio-oke-a1"

var (
	nodesPoll = 20 * time.Second
	// nodesWait stays under the Bastion session lifetime (3h), which carries this command's kubectl.
	nodesWait = 2*time.Hour + 30*time.Minute
)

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
	Name, State, Details string
	Ready                bool
	Image                nodeImage // ID always set, Name when OKE can still name it
}

// snapshot is everything the two commands decide on.
type snapshot struct {
	PoolID  string
	BootGB  int       // the pool's boot volume size, resent so the update changes only the image
	Current nodeImage // the pool's image
	Newest  nodeImage
	Nodes   []nodeView
}

type verdict int

const (
	upToDate verdict = iota
	updateAvailable
	lagging // a node is not on the pool's image: an earlier cycle stopped
)

func (s snapshot) verdict() verdict {
	for _, n := range s.Nodes {
		if n.Image.ID != s.Current.ID {
			return lagging
		}
	}
	if s.Newest.ID != s.Current.ID {
		return updateAvailable
	}
	return upToDate
}

func (v verdict) String() string {
	return [...]string{"up to date", "update available", "nodes lagging the pool image (an earlier update stopped)"}[v]
}

// target is the image an update issues: the pool's own when nodes lag (so OKE
// resumes), else the newest.
func (s snapshot) target() nodeImage {
	if s.verdict() == lagging {
		return s.Current
	}
	return s.Newest
}

// blockers lists why no update may start.
func (s snapshot) blockers() []string {
	var out []string
	if len(s.Nodes) == 0 {
		out = append(out, "the node pool has no nodes")
	}
	for _, n := range s.Nodes {
		if n.State != "ACTIVE" {
			out = append(out, fmt.Sprintf("%s is %s", n.Name, n.State))
		} else if !n.Ready {
			out = append(out, fmt.Sprintf("%s is not Ready in Kubernetes", n.Name))
		}
	}
	return out
}

func (s snapshot) converged(target nodeImage) bool {
	return len(s.blockers()) == 0 && !slices.ContainsFunc(s.Nodes, func(n nodeView) bool { return n.Image.ID != target.ID })
}

func (s snapshot) print() {
	fmt.Printf("Node pool image   %s\n", imageLabel(s.Current))
	fmt.Printf("Newest eligible   %s\n", imageLabel(s.Newest))
	for _, n := range s.Nodes {
		ready := "Ready"
		if !n.Ready {
			ready = "NotReady"
		}
		fmt.Printf("  %-18s %-10s %-9s %s\n", n.Name, n.State, ready, imageLabel(n.Image))
	}
	fmt.Printf("Verdict: %s\n", s.verdict())
}

func imageLabel(i nodeImage) string {
	if i.Name == "" {
		return i.ID + " (unnamed)"
	}
	return i.Name
}

// kubeReady parses kubectl get nodes -o json into the Ready state of each node
// by name and by InternalIP.
func kubeReady(raw string) (map[string]bool, error) {
	var l struct {
		Items []struct {
			Metadata struct{ Name string }
			Status   struct {
				Addresses  []struct{ Type, Address string }
				Conditions []struct{ Type, Status string }
			}
		}
	}
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		return nil, fmt.Errorf("kubectl get nodes: unexpected output: %w", err)
	}
	ready := map[string]bool{}
	for _, it := range l.Items {
		r := false
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" {
				r = c.Status == "True"
			}
		}
		ready[it.Metadata.Name] = r
		for _, a := range it.Status.Addresses {
			if a.Type == "InternalIP" {
				ready[a.Address] = r
			}
		}
	}
	return ready, nil
}

// nodeEnv is the OCI and cluster side of the commands.
type nodeEnv struct {
	oci         *OCI
	app, poolID string
	kubeNodes   func() (string, error)
	names       map[string]string // image id -> name
	sources     []imageSource
}

type ociPool struct {
	Data struct {
		ID                string `json:"id"`
		K8s               string `json:"kubernetes-version"`
		NodeSourceDetails struct {
			ImageID string `json:"image-id"`
			BootGB  int    `json:"boot-volume-size-in-gbs"`
		} `json:"node-source-details"`
		Nodes []struct {
			ID      string `json:"id"`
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
	e := &nodeEnv{oci: oci, app: comps["app"], names: map[string]string{}}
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
	e.kubeNodes = func() (string, error) { return kube("get", "nodes", "-o", "json") }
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

// bootImageID follows instance -> boot volume -> image. Empty while a node has no boot volume (mid-replacement).
func (e *nodeEnv) bootImageID(ad, instance string) (string, error) {
	var att struct {
		Data []struct {
			Volume string `json:"boot-volume-id"`
			State  string `json:"lifecycle-state"`
		}
	}
	if err := e.oci.json(&att, "compute", "boot-volume-attachment", "list", "--compartment-id", e.app,
		"--availability-domain", ad, "--instance-id", instance); err != nil {
		return "", err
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
			return "", err
		}
		return bv.Data.ImageID, nil
	}
	return "", nil
}

// pool reads the node pool, its image and the newest image it could run.
func (e *nodeEnv) pool() (pool ociPool, current, newest nodeImage, err error) {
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
	newest = newestImage(sources, current, pool.Data.K8s)
	if "v"+newest.K8s != pool.Data.K8s {
		// Not "up to date": the pool was upgraded and still boots an image of the old version.
		err = fmt.Errorf("OKE lists no Oracle Linux %d aarch64 image for the pool's Kubernetes %s", current.Major, pool.Data.K8s)
	}
	return
}

func (e *nodeEnv) snapshot() (snapshot, error) {
	pool, cur, newest, err := e.pool()
	if err != nil {
		return snapshot{}, err
	}
	if pool.Data.NodeSourceDetails.BootGB == 0 {
		return snapshot{}, fmt.Errorf("the node pool %s reports no boot volume size", e.poolID)
	}
	raw, err := e.kubeNodes()
	if err != nil {
		return snapshot{}, err
	}
	ready, err := kubeReady(raw)
	if err != nil {
		return snapshot{}, err
	}
	s := snapshot{PoolID: e.poolID, BootGB: pool.Data.NodeSourceDetails.BootGB, Current: cur, Newest: newest}
	for _, n := range pool.Data.Nodes {
		id, err := e.bootImageID(n.AD, n.ID)
		if err != nil {
			return snapshot{}, err
		}
		s.Nodes = append(s.Nodes, nodeView{Name: n.Name, State: n.State, Details: n.Details,
			Ready: ready[n.IP] || ready[n.Name], Image: e.image(id)})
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

const cyclingDetails = `{"isNodeCyclingEnabled":true,"cycleModes":["BOOT_VOLUME_REPLACE"],"maximumSurge":"0","maximumUnavailable":"1"}`

func cmdNodesUpdate(o opts) error {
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
	if b := s.blockers(); len(b) > 0 {
		return fmt.Errorf("not updating while %s", strings.Join(b, ", "))
	}
	if s.verdict() == upToDate {
		okf("Every node is on %s. Nothing to do.", s.Current.Name)
		return nil
	}
	target := s.target()
	if s.verdict() == lagging {
		warnf("Resuming: reissuing the pool's current image %s so OKE finishes the nodes that lag.", target.Name)
	}
	fmt.Printf("Plan: %s -> %s, one node at a time, boot volume replacement (instances kept)\n", s.Current.Name, target.Name)
	if err := confirm("update", fmt.Sprintf("Replace the boot volumes of %d nodes with %s?", len(s.Nodes), target.Name), o.yes); err != nil {
		return err
	}
	out, err := e.oci.out("ce", "node-pool", "update", "--node-pool-id", e.poolID,
		"--node-source-details", fmt.Sprintf(`{"sourceType":"IMAGE","imageId":%q,"bootVolumeSizeInGBs":%d}`, target.ID, s.BootGB),
		"--node-pool-cycling-details", cyclingDetails, "--force")
	if err != nil {
		return err
	}
	var wr struct {
		ID string `json:"opc-work-request-id"`
	}
	json.Unmarshal([]byte(out), &wr)
	if wr.ID == "" {
		warnf("OCI returned no work request id; following the nodes only.")
	}
	return e.follow(wr.ID, target)
}

// follow polls the nodes (and the work request) until all are ACTIVE, Ready and on target, printing each change.
func (e *nodeEnv) follow(workRequest string, target nodeImage) error {
	logf("Following the update (every %s). Ctrl-C leaves it running; rerun `infra nodes` to check.", nodesPoll)
	deadline := time.Now().Add(nodesWait)
	seen := map[string]string{}
	failures := 0
	for {
		s, err := e.snapshot()
		if err != nil {
			if failures++; failures >= 5 {
				return err
			}
			warnf("%v (retrying)", err)
		} else {
			failures = 0
			for _, n := range s.Nodes {
				line := fmt.Sprintf("%s %s ready=%v image=%s", n.Name, n.State, n.Ready, imageLabel(n.Image))
				if seen[n.Name] != line {
					seen[n.Name] = line
					infof("%s", line)
				}
			}
			if s.converged(target) {
				okf("All %d nodes are ACTIVE, Ready and on %s.", len(s.Nodes), target.Name)
				return nil
			}
		}
		if workRequest != "" {
			if err := e.checkWorkRequest(workRequest); err != nil {
				return err
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the nodes are not on %s after %s. Check with `infra nodes`", target.Name, nodesWait)
		}
		time.Sleep(nodesPoll)
	}
}

func (e *nodeEnv) checkWorkRequest(id string) error {
	var wr struct {
		Data struct {
			Status string `json:"status"`
		}
	}
	if err := e.oci.json(&wr, "ce", "work-request", "get", "--work-request-id", id); err != nil {
		warnf("%v", err)
		return nil
	}
	if wr.Data.Status != "FAILED" && wr.Data.Status != "CANCELED" {
		return nil
	}
	var errs struct {
		Data []struct{ Code, Message string }
	}
	msg := ""
	if err := e.oci.json(&errs, "ce", "work-request-error", "list", "--compartment-id", e.app, "--work-request-id", id); err == nil {
		for _, x := range errs.Data {
			msg += fmt.Sprintf("\n  %s: %s", x.Code, x.Message)
		}
	}
	return fmt.Errorf("work request %s is %s%s", id, wr.Data.Status, msg)
}
