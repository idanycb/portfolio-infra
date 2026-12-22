package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kubernetes upgrades and node OS updates. OKE's own node cycling needs an Enhanced cluster, so each node's boot
// volume is replaced through the Compute API: the A1 instance, its address and its VNICs stay, and no free
// capacity has to be won back. The method follows Oracle's script for managed nodes:
// https://github.com/oracle-quickstart/oci-hpc-oke/blob/main/docs/replacing-the-boot-volume-of-self-managed-nodes.md
//
// One node at a time, and never while another node is out of service. Every step can be repeated: after a stop,
// rerunning the command continues with what is left.

var (
	nodesPoll        = 20 * time.Second
	controlPlaneWait = time.Hour
	poolWait         = 20 * time.Minute
	drainWait        = 15 * time.Minute
	nodeWait         = 45 * time.Minute // boot, join and pass health checks
	workloadWait     = 15 * time.Minute
	stoppedGrace     = 3 * time.Minute // a replacement passes through STOPPED; longer means it won't start by itself
	// The waits above add up to 105 minutes for one node, and the Bastion session that carries kubectl lives 3h.
	lastNodeStart = 75 * time.Minute
	sessionAge    = 15 * time.Minute // an OCI session lives an hour, less than an update may take
)

const joinTokenTTL = time.Hour

func cmdNodesUpdate(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	started := time.Now()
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
	if err := s.checkVersion(); err != nil {
		return err
	}
	if b := s.blockers(); len(b) > 0 {
		return fmt.Errorf("not updating while %s", strings.Join(b, ", "))
	}
	if len(s.steps()) == 0 {
		okf("Every node runs %s on %s. Nothing to do.", s.Want, imageLabel(s.Target))
		return nil
	}
	loads, err := workloads()
	if err != nil {
		return err
	}
	// Broken before the update started, so not a reason to stop it. With a node down everything counts.
	base := baseline{ignore: map[string]bool{}, replicas: map[string]int{}}
	for _, w := range loads {
		if w.Kind != "DaemonSet" {
			base.replicas[w.Name] = w.Want
		}
	}
	base.replicas[coreDNS] = 2 // whatever a cordoned node has left of it now
	if !slices.ContainsFunc(s.Nodes, nodeView.interrupted) {
		for _, w := range loads {
			if !w.healthy() {
				base.ignore[w.Name] = true
				warnf("%s is already unhealthy (%d of %d ready), so its health is not checked between nodes.", w.Name, w.Ready, w.Want)
			}
		}
	}
	if single := singleReplicas(loads); len(s.queue()) > 0 && len(single) > 0 {
		warnf("These run a single replica and are unavailable for a moment when their node drains: %s", strings.Join(single, ", "))
	}
	if err := confirm("update", "Do the steps above? Each node's old boot volume is deleted once the node is healthy again.", o.yes); err != nil {
		return err
	}

	e.keepSession()
	if s.Cluster != s.Want {
		if err := e.upgradeControlPlane(s.Want); err != nil {
			return err
		}
	}
	if s.poolOutdated() {
		if err := e.updatePool(s); err != nil {
			return err
		}
	}
	for _, n := range s.queue() {
		if time.Since(started) > lastNodeStart {
			return fmt.Errorf("stopped before %s: the Bastion session would end during its replacement. Rerun to continue", n.Name)
		}
		if err := e.replaceNode(n, s, base); err != nil {
			return err
		}
	}
	return e.finish(s)
}

// finish puts up-to-date nodes back into service and proves the whole cluster is where it should be.
func (e *nodeEnv) finish(before snapshot) error {
	s, err := e.snapshot()
	if err != nil {
		return err
	}
	for i, n := range s.Nodes {
		if n.Cordoned && n.Ready && n.Image.ID == before.Target.ID && n.Kubelet == before.Want {
			if err := uncordon(n.KubeName); err != nil {
				return err
			}
			s.Nodes[i].Cordoned = false
		}
	}
	s.Target = before.Target // a newer image published meanwhile is the next update's work
	s.print()
	if len(s.steps()) > 0 || len(s.blockers()) > 0 {
		return errors.New("the update ended but the cluster is not where it should be (see above). Rerun to continue")
	}
	for _, n := range s.Nodes {
		if n.OKEVersion != "" && n.OKEVersion != s.Want {
			warnf("OKE still records %s for %s although it runs %s. The next control plane upgrade may be refused over it.", n.OKEVersion, n.Name, n.Kubelet)
		}
	}
	okf("Control plane and all %d nodes run %s on %s. Same instances as before.", len(s.Nodes), s.Want, s.Target.Name)
	return nil
}

// keepSession refreshes the OCI session, which kubectl signs in with too, before it can end in the middle of a node.
func (e *nodeEnv) keepSession() {
	if e.oci.Auth != "security_token" || time.Since(e.refreshed) < sessionAge {
		return
	}
	if _, err := e.oci.out("session", "refresh"); err != nil {
		warnf("Could not refresh the OCI session: %v", err)
	}
	e.refreshed = time.Now()
}

func (e *nodeEnv) upgradeControlPlane(want string) error {
	logf("Upgrading the control plane to %s. Running pods are not affected.", want)
	if err := e.work("the control plane upgrade", controlPlaneWait, "ce", "cluster", "update",
		"--cluster-id", e.clusterID, "--kubernetes-version", want, "--force"); err != nil {
		return err
	}
	deadline := time.Now().Add(poolWait)
	for {
		_, err := kubeNodes()
		if err == nil {
			okf("The control plane runs %s.", want)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the control plane was upgraded but its API doesn't answer: %w", err)
		}
		time.Sleep(nodesPoll)
	}
}

// updatePool sends version and image in one call: OKE refuses the version alone, because the image pins it.
// It only decides what new nodes get; the running ones stay as they are.
func (e *nodeEnv) updatePool(s snapshot) error {
	logf("Pointing the node pool at %s", s.Target.Name)
	args := []string{"ce", "node-pool", "update", "--node-pool-id", e.poolID, "--kubernetes-version", s.Want,
		"--node-source-details", fmt.Sprintf(`{"sourceType":"IMAGE","imageId":%q,"bootVolumeSizeInGBs":%d}`, s.Target.ID, s.BootGB)}
	if s.Cycling {
		args = append(args, "--node-pool-cycling-details", `{"isNodeCyclingEnabled":false}`)
	}
	return e.work("the node pool update", poolWait, append(args, "--force")...)
}

// work runs an OKE call and waits for its work request.
func (e *nodeEnv) work(what string, wait time.Duration, args ...string) error {
	out, err := e.oci.out(args...)
	if err != nil {
		return err
	}
	var wr struct {
		ID string `json:"opc-work-request-id"`
	}
	json.Unmarshal([]byte(out), &wr)
	if wr.ID == "" {
		return fmt.Errorf("OCI accepted %s but returned no work request to follow. Check with `infra nodes`, then rerun", what)
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(nodesPoll) {
		e.keepSession()
		done, err := e.workDone(wr.ID)
		if done || err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s is not done after %s. Check with `infra nodes`, then rerun", what, wait)
		}
	}
}

func (e *nodeEnv) workDone(id string) (bool, error) {
	var wr struct {
		Data struct {
			Status string `json:"status"`
		}
	}
	if err := e.oci.json(&wr, "ce", "work-request", "get", "--work-request-id", id); err != nil {
		warnf("%v (retrying)", err)
		return false, nil
	}
	switch wr.Data.Status {
	case "SUCCEEDED":
		return true, nil
	case "FAILED", "CANCELED":
	default:
		return false, nil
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
	return false, fmt.Errorf("work request %s is %s%s", id, wr.Data.Status, msg)
}

type ociInstance struct {
	ETag string `json:"etag"`
	Data struct {
		State    string         `json:"lifecycle-state"`
		Metadata map[string]any `json:"metadata"`
	} `json:"data"`
}

// replaceNode swaps one node's boot volume. Until OCI accepts the swap, any failure puts the node back into service.
func (e *nodeEnv) replaceNode(n nodeView, s snapshot, base baseline) (err error) {
	logf("%s: starting", n.Name)
	e.keepSession()
	if err := e.othersCarry(n); err != nil {
		return fmt.Errorf("not draining %s: %w", n.Name, err)
	}
	if n.Cordoned && n.Ready { // someone cordoned it: back into service first, so CoreDNS gets its second replica
		if err := uncordon(n.KubeName); err != nil {
			return err
		}
		n.Cordoned = false
	}
	if !n.interrupted() {
		if err := waitWorkloads(base, false); err != nil {
			return fmt.Errorf("not draining %s: %w", n.Name, err)
		}
	}
	oldVolume, _, err := e.bootVolume(n.AD, n.ID)
	if err != nil {
		return err
	}
	if oldVolume == "" {
		return fmt.Errorf("not draining %s: it has no attached boot volume", n.Name)
	}
	// Checked before the drain: a node that can't rejoin must never be taken out.
	token := newJoinToken()
	if _, err := e.prepareSwap(n, s, token); err != nil {
		return fmt.Errorf("not draining %s: %w", n.Name, err)
	}

	swapped := false
	defer func() {
		if err != nil && !swapped && !n.Cordoned {
			err = errors.Join(err, uncordon(n.KubeName))
		}
	}()
	logf("%s: draining (up to %s)", n.Name, drainWait)
	if _, err := kube("drain", n.KubeName, "--ignore-daemonsets", "--delete-emptydir-data", "--timeout="+drainWait.String()); err != nil {
		return fmt.Errorf("%s did not drain, so nothing was replaced: %w", n.Name, err)
	}
	w, err := e.prepareSwap(n, s, token) // again: the drain takes minutes
	if err != nil {
		return fmt.Errorf("%s: nothing was replaced: %w", n.Name, err)
	}
	if err := token.create(w.oldTokenID); err != nil {
		return fmt.Errorf("%s: could not create its join token, so nothing was replaced: %w", n.Name, err)
	}
	if err := e.swapBootVolume(n.ID, s, w); err != nil {
		// A lost answer is not a refusal. Only an instance that stays as it was for a while proves nothing happened.
		if !e.changing(n, oldVolume, w.state) {
			return errors.Join(fmt.Errorf("OCI refused the boot volume replacement of %s, so it keeps its old one: %w", n.Name, err), removeJoinTokens())
		}
		warnf("%s: the replacement call failed (%v), but the instance is changing. Following it.", n.Name, err)
	}
	swapped = true
	okf("%s: OCI is replacing the boot volume (updated metadata: %s)", n.Name, strings.Join(w.changed, ", "))

	if err := e.waitNode(n, s, base); err != nil {
		return fmt.Errorf("%w\nThe other nodes still serve. Rerun `infra nodes-update` to try this node again.%s", err, e.keptVolume(n, oldVolume))
	}
	// Before pods may land on the node, its network and policy agents have to run.
	if err := waitWorkloads(base, true); err != nil {
		return fmt.Errorf("%s is Ready but stays out of service: %w%s", n.Name, err, e.keptVolume(n, oldVolume))
	}
	if err := uncordon(n.KubeName); err != nil {
		return err
	}
	if err := removeJoinTokens(); err != nil {
		warnf("Could not delete the join token of %s, which expires within the hour: %v", n.Name, err)
	}
	if err := waitWorkloads(base, false); err != nil {
		return fmt.Errorf("%s is back, but %w%s", n.Name, err, e.keptVolume(n, oldVolume))
	}
	e.dropVolume(n, oldVolume)
	okf("%s: back in service on %s", n.Name, s.Target.Name)
	return nil
}

// swap is what the replacement call needs from the instance as it is now.
type swap struct {
	etag, state string
	metadata    map[string]any
	changed     []string // metadata keys that get a new value
	oldTokenID  string
}

func (e *nodeEnv) prepareSwap(n nodeView, s snapshot, token joinToken) (w swap, err error) {
	var inst ociInstance
	if err := e.oci.json(&inst, "compute", "instance", "get", "--instance-id", n.ID); err != nil {
		return w, err
	}
	w.etag, w.state = inst.ETag, inst.Data.State
	if w.state != "RUNNING" && !(n.interrupted() && w.state == "STOPPED") {
		return w, fmt.Errorf("its instance is %s", w.state)
	}
	w.metadata, w.changed, w.oldTokenID, err = nodeMetadata(inst.Data.Metadata, token, n.Image, s.Target)
	return w, err
}

// changing watches a node for two minutes and reports whether its instance or boot volume moves. Not being able
// to tell counts as moving.
func (e *nodeEnv) changing(n nodeView, volume, state string) bool {
	for range 6 {
		time.Sleep(nodesPoll)
		var inst ociInstance
		err := e.oci.json(&inst, "compute", "instance", "get", "--instance-id", n.ID)
		now, _, volumeErr := e.bootVolume(n.AD, n.ID)
		if err != nil || volumeErr != nil || inst.Data.State != state || now != volume {
			return true
		}
	}
	return false
}

func uncordon(node string) error {
	_, err := kube("uncordon", node)
	return err
}

// othersCarry checks right before a drain that every other node is in service and has room for this node's pods.
func (e *nodeEnv) othersCarry(n nodeView) error {
	nodes, err := kubeNodes()
	if err != nil {
		return err
	}
	raw, err := kube("get", "pods", "-A", "-o", "json", "--field-selector=status.phase!=Succeeded,status.phase!=Failed")
	if err != nil {
		return err
	}
	return roomFor(n.KubeName, nodes, raw)
}

func roomFor(leaving string, nodes map[string]kubeNode, rawPods string) error {
	var pods struct {
		Items []struct {
			Metadata struct {
				OwnerReferences []struct{ Kind string }
			}
			Spec struct{ NodeName string }
		}
	}
	if err := json.Unmarshal([]byte(rawPods), &pods); err != nil {
		return fmt.Errorf("kubectl get pods: unexpected output: %w", err)
	}
	used, moving := map[string]int{}, 0
	for _, p := range pods.Items {
		used[p.Spec.NodeName]++
		// A DaemonSet's pods and the kubelet's own (owned by the Node) stay where they are.
		stays := slices.ContainsFunc(p.Metadata.OwnerReferences, func(o struct{ Kind string }) bool { return o.Kind == "DaemonSet" || o.Kind == "Node" })
		if p.Spec.NodeName == leaving && !stays {
			moving++
		}
	}
	room, others := 0, 0
	for key, k := range nodes {
		if key != k.Name || k.Name == leaving { // the map also lists nodes by address
			continue
		}
		if !k.Ready || k.Cordoned {
			return fmt.Errorf("%s is out of service, and only one node may be at a time", k.Name)
		}
		others++
		room += k.MaxPods - used[k.Name]
	}
	if others == 0 {
		return errors.New("no other node is there to take over")
	}
	if moving > room {
		return fmt.Errorf("its %d pods don't fit on the other nodes, which have room for %d", moving, room)
	}
	return nil
}

// swapBootVolume starts the replacement. The metadata holds the join token, so it goes through a private file and
// never shows in a process list.
func (e *nodeEnv) swapBootVolume(instance string, s snapshot, w swap) error {
	b, err := json.Marshal(w.metadata)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp("", "infra-node-*.json") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	args := []string{"compute", "instance", "update-instance-update-instance-source-via-image-details",
		"--instance-id", instance, "--source-details-image-id", s.Target.ID,
		"--source-details-boot-volume-size-in-gbs", fmt.Sprint(s.BootGB),
		"--source-details-is-preserve-boot-volume-enabled", "true",
		"--metadata", "file://" + f.Name(), "--force"}
	if w.etag != "" { // refused if anything changed the instance since it was read
		args = append(args, "--if-match", w.etag)
	}
	_, err = e.oci.out(args...)
	return err
}

// waitNode returns once the node has rebooted into the target image and is Ready on the wanted version.
func (e *nodeEnv) waitNode(n nodeView, s snapshot, base baseline) error {
	logf("%s: waiting for it to boot and rejoin (up to %s)", n.Name, nodeWait)
	var stopped time.Time
	last, lastProblem := "", ""
	problem := func(err error) {
		if err != nil && err.Error() != lastProblem {
			lastProblem = err.Error()
			warnf("%s: %v (retrying)", n.Name, err)
		}
	}
	for deadline := time.Now().Add(nodeWait); time.Now().Before(deadline); time.Sleep(nodesPoll) {
		e.keepSession()
		var inst ociInstance
		if err := e.oci.json(&inst, "compute", "instance", "get", "--instance-id", n.ID); err != nil {
			problem(err)
			continue
		}
		nodes, err := kubeNodes()
		if err != nil {
			problem(err)
			continue
		}
		k := nodes[n.KubeName]
		rebooted := k.BootID != "" && k.BootID != n.BootID
		if line := fmt.Sprintf("%s: instance %s, rebooted=%v, ready=%v, %s", n.Name, inst.Data.State, rebooted, k.Ready, k.Kubelet); line != last {
			last = line
			infof("%s", line)
		}
		switch inst.Data.State {
		case "TERMINATING", "TERMINATED":
			return fmt.Errorf("the instance of %s is %s", n.Name, inst.Data.State)
		case "STOPPED":
			if stopped.IsZero() {
				stopped = time.Now()
			}
			// Out of host capacity shows up here. The instance still exists, so keep asking.
			if time.Since(stopped) >= stoppedGrace {
				_, err := e.oci.out("compute", "instance", "action", "--instance-id", n.ID, "--action", "START")
				problem(err)
				if err == nil {
					stopped = time.Time{}
				}
			}
			continue
		}
		stopped = time.Time{}
		if !rebooted || !k.Ready { // Ready alone may be the state from before the reboot
			continue
		}
		_, image, err := e.bootVolume(n.AD, n.ID)
		if err != nil {
			problem(err)
			continue
		}
		if image != s.Target.ID || k.Kubelet != s.Want {
			// Healthy, just not updated: it can serve again.
			err := waitWorkloads(base, true)
			if err == nil {
				err = uncordon(n.KubeName)
			}
			return errors.Join(fmt.Errorf("%s came back on %s with Kubernetes %s, not on %s", n.Name, imageLabel(e.image(image)), k.Kubelet, s.Target.Name), err)
		}
		return nil
	}
	return fmt.Errorf("%s is not back after %s (last seen: %s)", n.Name, nodeWait, last)
}

// keptVolume tells which boot volume a stopped run leaves behind. A node OCI rolled back still runs on it.
func (e *nodeEnv) keptVolume(n nodeView, old string) string {
	switch now, _, err := e.bootVolume(n.AD, n.ID); {
	case err != nil || now == "":
		return fmt.Sprintf("\nIts previous boot volume may still be needed, so check before deleting it: %s", old)
	case now == old:
		return ""
	}
	return fmt.Sprintf("\nIts previous boot volume is kept, and counts towards the free 200 GB until you delete it: %s", old)
}

// dropVolume deletes the replaced boot volume, but only when the node demonstrably boots from another one.
func (e *nodeEnv) dropVolume(n nodeView, old string) {
	now, _, err := e.bootVolume(n.AD, n.ID)
	if err == nil && (now == "" || now == old) {
		err = errors.New("the node doesn't show another boot volume")
	}
	if err == nil {
		_, err = e.oci.out("bv", "boot-volume", "delete", "--boot-volume-id", old, "--force")
	}
	if err != nil {
		warnf("The previous boot volume of %s was not deleted and counts towards the free 200 GB: %s (%v)", n.Name, old, err)
	}
}

// joinToken is a kubeadm bootstrap token. The new boot volume has no kubelet certificate, and the token OKE put in
// the instance metadata at launch has expired.
type joinToken struct{ id, secret string }

const (
	joinConfKey    = "bootstrap-kubelet-conf"
	joinTokenLabel = "infra.danycb.com/node-join-token"
)

var joinTokenLine = regexp.MustCompile(`(token:\s*"?)([a-z0-9]{6})\.[a-z0-9]{16}\b`)

func newJoinToken() joinToken {
	return joinToken{strings.ToLower(rand.Text())[:6], strings.ToLower(rand.Text())[:16]}
}

// create registers the token with the groups of the node's previous one when OKE still has it.
func (t joinToken) create(previous string) error {
	groups := "system:bootstrappers:kubeadm:default-node-token"
	if b64, err := kube("-n", "kube-system", "get", "secret", "bootstrap-token-"+previous, "-o", "jsonpath={.data.auth-extra-groups}"); err == nil {
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); err == nil && len(b) > 0 {
			groups = string(b)
		}
	}
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "bootstrap.kubernetes.io/token",
		"metadata": map[string]any{"name": "bootstrap-token-" + t.id, "namespace": "kube-system", "labels": map[string]string{joinTokenLabel: "true"}},
		"stringData": map[string]string{
			"token-id": t.id, "token-secret": t.secret, "auth-extra-groups": groups,
			"expiration":                     time.Now().Add(joinTokenTTL).UTC().Format(time.RFC3339),
			"usage-bootstrap-authentication": "true", "usage-bootstrap-signing": "true",
			"description": "infra nodes-update: lets one node rejoin after its boot volume was replaced",
		},
	})
	if err != nil {
		return err
	}
	return kubeApply(string(manifest))
}

// removeJoinTokens deletes every token this command made, one left by a stopped run included.
func removeJoinTokens() error {
	_, err := kube("-n", "kube-system", "delete", "secret", "-l", joinTokenLabel)
	return err
}

// nodeMetadata is the instance metadata for the new boot volume: a fresh join token, and the new image and
// Kubernetes version wherever OKE wrote the old ones. The node sets itself up from these values on its first boot,
// and some hold the version inside a longer text (k8s_version=v1.37.1, oci-oke-node-all-1.37.1). The rest stays,
// because OCI replaces the whole map and refuses changes to user_data and ssh_authorized_keys. It also returns the
// changed keys and the old token's id.
func nodeMetadata(old map[string]any, token joinToken, from, to nodeImage) (out map[string]any, changed []string, oldID string, err error) {
	// Never part of a longer number: 1.36.6 is not in 1.36.60 or 11.36.6.
	versions := regexp.MustCompile(`(^|[^0-9.])` + regexp.QuoteMeta(from.K8s) + `($|[^0-9.]|\.($|[^0-9]))`)
	out = map[string]any{}
	for k, v := range old {
		out[k] = v
		s, ok := v.(string)
		if !ok || k == "user_data" || k == "ssh_authorized_keys" || k == joinConfKey {
			continue
		}
		switch {
		case s != "" && s == from.Name:
			s = to.Name
		case s != "" && s == from.ID:
			s = to.ID
		case from.K8s != "":
			for range 2 { // a match takes the character before the next one with it
				s = versions.ReplaceAllString(s, "${1}"+to.K8s+"${2}")
			}
		}
		if s != v {
			out[k] = s
			changed = append(changed, k)
		}
	}
	conf, _ := old[joinConfKey].(string)
	raw, decodeErr := base64.StdEncoding.DecodeString(conf)
	m := joinTokenLine.FindSubmatch(raw)
	if conf == "" || decodeErr != nil || m == nil {
		return nil, nil, "", fmt.Errorf("its instance metadata has no %s with a join token, so it could not rejoin the cluster", joinConfKey)
	}
	out[joinConfKey] = base64.StdEncoding.EncodeToString(joinTokenLine.ReplaceAll(raw, []byte("${1}"+token.id+"."+token.secret)))
	changed = append(changed, joinConfKey)
	slices.Sort(changed)
	return out, changed, string(m[2]), nil
}

type workload struct {
	Kind, Name  string // Name is Kind namespace/name
	Want, Ready int
}

func (w workload) healthy() bool { return w.Ready >= w.Want }

// OKE's autoscaler cuts CoreDNS to one replica while a node is cordoned. That one is "1 of 1 ready", and draining its
// node takes the cluster's DNS down. A PodDisruptionBudget is no answer: with one replica left it blocks the drain.
const coreDNS = "Deployment kube-system/coredns"

// baseline is what ran before the update.
type baseline struct {
	ignore   map[string]bool // already unhealthy
	replicas map[string]int
}

func workloads() ([]workload, error) {
	raw, err := kube("get", "deployments,statefulsets,daemonsets", "-A", "-o", "json", "--request-timeout=30s")
	if err != nil {
		return nil, err
	}
	return parseWorkloads(raw)
}

func parseWorkloads(raw string) (out []workload, err error) {
	var l struct {
		Items []struct {
			Kind     string
			Metadata struct{ Namespace, Name string }
			Spec     struct{ Replicas *int }
			Status   struct{ ReadyReplicas, DesiredNumberScheduled, NumberReady int }
		}
	}
	if err := json.Unmarshal([]byte(raw), &l); err != nil {
		return nil, fmt.Errorf("kubectl get deployments: unexpected output: %w", err)
	}
	for _, it := range l.Items {
		w := workload{Kind: it.Kind, Name: fmt.Sprintf("%s %s/%s", it.Kind, it.Metadata.Namespace, it.Metadata.Name), Want: 1, Ready: it.Status.ReadyReplicas}
		if it.Kind == "DaemonSet" {
			w.Want, w.Ready = it.Status.DesiredNumberScheduled, it.Status.NumberReady
		} else if it.Spec.Replicas != nil {
			w.Want = *it.Spec.Replicas
		}
		out = append(out, w)
	}
	return out, nil
}

func singleReplicas(loads []workload) (out []string) {
	for _, w := range loads {
		if w.Kind != "DaemonSet" && w.Want == 1 {
			_, name, _ := strings.Cut(w.Name, " ")
			out = append(out, name)
		}
	}
	return out
}

// waitWorkloads waits until everything that was healthy before the update is again, with as many replicas as then,
// or only until the DaemonSets are.
func waitWorkloads(base baseline, daemonSetsOnly bool) error {
	for deadline := time.Now().Add(workloadWait); ; time.Sleep(nodesPoll) {
		loads, err := workloads()
		var bad []string
		for _, w := range loads {
			w.Want = max(w.Want, base.replicas[w.Name])
			if !w.healthy() && !base.ignore[w.Name] && (!daemonSetsOnly || w.Kind == "DaemonSet") {
				bad = append(bad, fmt.Sprintf("%s (%d of %d ready)", w.Name, w.Ready, w.Want))
			}
		}
		if err == nil && len(bad) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("still unhealthy after %s: %s", workloadWait, strings.Join(bad, ", "))
		}
	}
}

// The worker node shape; must match node_ocpus and node_ram in the oke stack.
const nodeOCPUs, nodeMemoryGB = 2, 12

// cmdCapacity asks for OCI's capacity report. It is a snapshot and reserves nothing. Only an administrator may
// read it, for the root compartment.
func cmdCapacity(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	oci, err := loadOCI(or(o.profile, "DEFAULT"), o.region)
	if err != nil {
		return err
	}
	if err := oci.require(); err != nil {
		return err
	}
	if err := oci.ensureSession(); err != nil {
		return err
	}
	var ads struct{ Data []struct{ Name string } }
	if err := oci.json(&ads, "iam", "availability-domain", "list", "--compartment-id", oci.Tenancy); err != nil {
		return err
	}
	shape := fmt.Sprintf(`[{"instanceShape":"VM.Standard.A1.Flex","instanceShapeConfig":{"ocpus":%d,"memoryInGBs":%d}}]`, nodeOCPUs, nodeMemoryGB)
	found := false
	for _, ad := range ads.Data {
		var report struct {
			Data struct {
				Shapes []struct {
					Status string `json:"availability-status"`
					Count  *int   `json:"available-count"`
				} `json:"shape-availabilities"`
			}
		}
		if err := oci.json(&report, "compute", "compute-capacity-report", "create", "--compartment-id", oci.Tenancy,
			"--availability-domain", ad.Name, "--shape-availabilities", shape); err != nil {
			return err
		}
		for _, s := range report.Data.Shapes {
			count := ""
			if s.Count != nil {
				count = fmt.Sprintf(" (%d)", *s.Count)
			}
			fmt.Printf("%-28s %s%s\n", ad.Name, s.Status, count)
			found = found || s.Status == "AVAILABLE"
		}
	}
	if !found {
		return fmt.Errorf("OCI has no room for a %d OCPU / %d GB A1 node right now", nodeOCPUs, nodeMemoryGB)
	}
	okf("OCI has room for a %d OCPU / %d GB A1 node right now. This reserves nothing.", nodeOCPUs, nodeMemoryGB)
	return nil
}
