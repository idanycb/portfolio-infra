package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	imgOld    = "Oracle-Linux-9.8-aarch64-2026.10.01-0-OKE-1.37.1-2000"
	imgNew    = "Oracle-Linux-9.8-aarch64-2026.11.20-0-OKE-1.37.1-2322"
	imgMinor  = "Oracle-Linux-9.9-aarch64-2026.12.05-0-OKE-1.37.1-2400"
	imgOL8    = "Oracle-Linux-8.10-aarch64-2026.12.01-0-OKE-1.37.1-2399"
	imgGPU    = "Oracle-Linux-9.8-Gen2-GPU-2026.12.02-0-OKE-1.37.1-2401"
	imgX86    = "Oracle-Linux-9.8-2026.12.03-0-OKE-1.37.1-2402"
	imgOtherK = "Oracle-Linux-9.8-aarch64-2026.12.04-0-OKE-1.38.0-2403"
)

func TestParseNodeImage(t *testing.T) {
	img, err := parseNodeImage(imgNew, "ocid1.image.new")
	if err != nil {
		t.Fatal(err)
	}
	if img.Major != 9 || img.Minor != 8 || img.Build != 0 || img.K8s != "1.37.1" || img.Built.Format("2006-01-02") != "2026-11-20" || img.ID != "ocid1.image.new" {
		t.Errorf("parsed %+v", img)
	}
	for _, bad := range []string{imgGPU, imgX86, "Oracle-Linux-9.8-aarch64-2026.11.20-0", "Ubuntu-22.04", ""} {
		if _, err := parseNodeImage(bad, "id"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestNewestImage(t *testing.T) {
	src := func(names ...string) (out []imageSource) {
		for _, n := range names {
			out = append(out, imageSource{n, "id:" + n})
		}
		return out
	}
	cur := func(name string) nodeImage {
		i, err := parseNodeImage(name, "id:"+name)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	for _, tc := range []struct {
		name    string
		sources []imageSource
		current string
		want    string
	}{
		{"picks the newest build date", src(imgOld, imgNew), imgOld, imgNew},
		{"ignores GPU, x86 and another Kubernetes version", src(imgOld, imgGPU, imgX86, imgOtherK), imgOld, imgOld},
		{"a pool on OL9 stays on OL9 although OL8 is newer", src(imgNew, imgOL8), imgOld, imgNew},
		{"a pool on OL8 stays on OL8", src(imgNew, imgOL8), imgOL8, imgOL8},
		{"a minor bump 9.8 to 9.9 is accepted", src(imgNew, imgMinor), imgOld, imgMinor},
		{"never downgrades when the pool image is newer than every offer", src(imgOld), imgNew, imgNew},
		{"keeps the pool image when OKE no longer lists it", nil, imgOld, imgOld},
		{"compares the release number as a number", src(imgOld, "Oracle-Linux-9.8-aarch64-2026.10.01-0-OKE-1.37.1-10000"), imgOld, "Oracle-Linux-9.8-aarch64-2026.10.01-0-OKE-1.37.1-10000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := newestImage(tc.sources, cur(tc.current), "v1.37.1"); got.Name != tc.want {
				t.Errorf("got %s, want %s", got.Name, tc.want)
			}
		})
	}

	// The pool was upgraded and still boots the old version's image: the new version's images win on any build date.
	const (
		img2      = "Oracle-Linux-9.8-aarch64-2026.11.20-0-OKE-1.35.2-2322"
		img10     = "Oracle-Linux-9.8-aarch64-2026.11.20-0-OKE-1.35.10-2322"
		img10Prev = "Oracle-Linux-9.8-aarch64-2026.09.01-0-OKE-1.35.10-2100"
	)
	for _, tc := range []struct {
		name    string
		sources []imageSource
		want    string
	}{
		{"same build date and number", src(img2, img10), img10},
		{"only an older build", src(img2, img10Prev), img10Prev},
		{"the newest of several", src(img10Prev, img10, img2), img10},
		{"none for the new version", src(img2), img2},
	} {
		t.Run("upgraded pool: "+tc.name, func(t *testing.T) {
			if got := newestImage(tc.sources, cur(img2), "v1.35.10"); got.Name != tc.want {
				t.Errorf("got %s, want %s", got.Name, tc.want)
			}
		})
	}
}

func TestVerdict(t *testing.T) {
	img := func(id string) nodeImage { return nodeImage{ID: id} }
	node := func(id string) nodeView { return nodeView{Image: img(id)} }
	for _, tc := range []struct {
		name         string
		cur, newest  string
		nodes        []nodeView
		want         verdict
		wantTargetID string
	}{
		{"all on the newest", "n", "n", []nodeView{node("n"), node("n")}, upToDate, "n"},
		{"pool and nodes on an older image", "o", "n", []nodeView{node("o"), node("o")}, updateAvailable, "n"},
		{"a node lags the pool image", "n", "n", []nodeView{node("n"), node("o")}, lagging, "n"},
		{"lagging wins over a newer image so the pool image resumes", "m", "n", []nodeView{node("m"), node("o")}, lagging, "m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := snapshot{Current: img(tc.cur), Newest: img(tc.newest), Nodes: tc.nodes}
			if s.verdict() != tc.want || s.target().ID != tc.wantTargetID {
				t.Errorf("verdict %v target %s, want %v %s", s.verdict(), s.target().ID, tc.want, tc.wantTargetID)
			}
		})
	}
}

// A fake oci for the node pool calls; every other call goes to the Bastion fake. $STATE holds pool.json,
// options.json and one img-<instance> file per node. A node-pool update points every node at the new image.
const fakeNodesOCI = `#!/bin/sh
case "$*" in
  *"ce node-pool list"*) echo "oci $*" >> "$CALLS"; echo '{"data":[{"id":"ocid1.nodepool.x","name":"portfolio-oke-a1"},{"id":"ocid1.nodepool.other","name":"other"}]}' ;;
  *"ce node-pool get"*) echo "oci $*" >> "$CALLS"; cat "$STATE/pool.json" ;;
  *"ce node-pool-options get"*) echo "oci $*" >> "$CALLS"; cat "$STATE/options.json" ;;
  *"boot-volume-attachment list"*) echo "oci $*" >> "$CALLS"
    inst=$(echo "$*" | sed 's/.*--instance-id \([^ ]*\).*/\1/')
    echo "{\"data\":[{\"boot-volume-id\":\"bv-$inst\",\"lifecycle-state\":\"ATTACHED\"}]}" ;;
  *"bv boot-volume get"*) echo "oci $*" >> "$CALLS"
    bv=$(echo "$*" | sed 's/.*--boot-volume-id \([^ ]*\).*/\1/')
    echo "{\"data\":{\"image-id\":\"$(cat "$STATE/img-${bv#bv-ocid1.instance.}")\"}}" ;;
  *"ce node-pool update"*) echo "oci $*" >> "$CALLS"
    new=$(echo "$*" | sed 's/.*"imageId":"\([^"]*\)".*/\1/')
    for f in "$STATE"/img-*; do echo "$new" > "$f"; done
    echo '{"opc-work-request-id":"ocid1.wr.x"}' ;;
  *"ce work-request get"*) echo "oci $*" >> "$CALLS"; echo '{"data":{"status":"SUCCEEDED"}}' ;;
  *) exec "$BASTION_OCI" "$@" ;;
esac
`

const fakeNodesKubectl = `#!/bin/sh
case "$*" in
  *"get nodes"*) echo "kubectl $*" >> "$CALLS"; cat "$STATE/kube.json" ;;
  *) exec "$REAL_KUBECTL" "$@" ;;
esac
`

const fakeNodesTerraform = `#!/bin/sh
echo "terraform $*" >> "$CALLS"
if [ "$2" = output ]; then
  case "$1" in
    *oke) echo '{"cluster_id":{"value":"ocid1.cluster.x","sensitive":false},"private_endpoint":{"value":"10.0.0.7:6443","sensitive":false}}' ;;
    *network) echo '{"bastion_id":{"value":"ocid1.bastion.x","sensitive":false},"compartment_ids":{"value":{"app":"ocid1.compartment.app","network":"ocid1.compartment.net"},"sensitive":false}}' ;;
  esac
fi
`

const optionsJSON = `{"data":{"sources":[
 {"source-name":"` + imgOld + `","image-id":"ocid1.image.old"},
 {"source-name":"` + imgNew + `","image-id":"ocid1.image.new"},
 {"source-name":"` + imgOL8 + `","image-id":"ocid1.image.ol8"},
 {"source-name":"` + imgGPU + `","image-id":"ocid1.image.gpu"},
 {"source-name":"` + imgX86 + `","image-id":"ocid1.image.x86"},
 {"source-name":"` + imgOtherK + `","image-id":"ocid1.image.k38"}]}}`

func poolJSON(poolImage string) string {
	node := func(id, ip string) string {
		return `{"id":"ocid1.instance.` + id + `","name":"` + ip + `","private-ip":"` + ip + `","lifecycle-state":"ACTIVE","availability-domain":"AD-1"}`
	}
	return `{"data":{"id":"ocid1.nodepool.x","kubernetes-version":"v1.37.1","node-source-details":{"image-id":"` + poolImage + `","boot-volume-size-in-gbs":50},"nodes":[` +
		node("a", "10.0.1.10") + "," + node("b", "10.0.1.11") + `]}}`
}

func kubeJSON(readyB string) string {
	n := func(ip, ready string) string {
		return `{"metadata":{"name":"` + ip + `"},"status":{"addresses":[{"type":"InternalIP","address":"` + ip + `"}],"conditions":[{"type":"Ready","status":"` + ready + `"}]}}`
	}
	return `{"items":[` + n("10.0.1.10", "True") + "," + n("10.0.1.11", readyB) + `]}`
}

// nodesRepo is bastionRepo with the node pool fakes. imgA and imgB are the image ids of the two nodes.
func nodesRepo(t *testing.T, poolImage, imgA, imgB, readyB string) (calls string) {
	t.Helper()
	calls, state := bastionRepo(t)
	bin := filepath.Dir(calls)
	realKubectl, _ := exec.LookPath("kubectl")
	t.Setenv("BASTION_OCI", filepath.Join(bin, "oci-bastion"))
	t.Setenv("REAL_KUBECTL", realKubectl)
	os.Rename(filepath.Join(bin, "oci"), filepath.Join(bin, "oci-bastion"))
	for name, body := range map[string]string{"oci": fakeNodesOCI, "kubectl": fakeNodesKubectl, "terraform": fakeNodesTerraform} {
		os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755)
	}
	for name, body := range map[string]string{"pool.json": poolJSON(poolImage), "options.json": optionsJSON, "kube.json": kubeJSON(readyB),
		"img-a": imgA, "img-b": imgB} {
		os.WriteFile(filepath.Join(state, name), []byte(body), 0o644)
	}
	setVar(t, &nodesPoll, time.Millisecond)
	setVar(t, &nodesWait, 20*time.Second)
	return calls
}

func updates(t *testing.T, calls string) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(readFile(t, calls), "\n") {
		if strings.Contains(l, "ce node-pool update") {
			out = append(out, l)
		}
	}
	return out
}

func TestNodesUpdateRefusesWhileANodeIsNotReady(t *testing.T) {
	calls := nodesRepo(t, "ocid1.image.old", "ocid1.image.old", "ocid1.image.old", "False")
	err := dispatch([]string{"nodes-update", "-y"})
	if err == nil || !strings.Contains(err.Error(), "10.0.1.11 is not Ready") {
		t.Fatalf("got %v, want a refusal naming the node that is not Ready", err)
	}
	if n := updates(t, calls); len(n) != 0 {
		t.Errorf("updated anyway: %v", n)
	}
}

func TestNodesUpdateIsANoOpWhenUpToDate(t *testing.T) {
	calls := nodesRepo(t, "ocid1.image.new", "ocid1.image.new", "ocid1.image.new", "True")
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	if n := updates(t, calls); len(n) != 0 {
		t.Errorf("updated anyway: %v", n)
	}
}

func TestNodesUpdateIssuesOneBootVolumeReplacingUpdateWithTheNewestImage(t *testing.T) {
	calls := nodesRepo(t, "ocid1.image.old", "ocid1.image.old", "ocid1.image.old", "True")
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	got := updates(t, calls)
	if len(got) != 1 {
		t.Fatalf("%d node-pool updates, want exactly 1:\n%s", len(got), readFile(t, calls))
	}
	for _, want := range []string{
		"--node-pool-id ocid1.nodepool.x",
		`"imageId":"ocid1.image.new"`, `"bootVolumeSizeInGBs":50`,
		`"cycleModes":["BOOT_VOLUME_REPLACE"]`, `"maximumSurge":"0"`, `"maximumUnavailable":"1"`, `"isNodeCyclingEnabled":true`,
	} {
		if !strings.Contains(got[0], want) {
			t.Errorf("update call lacks %s:\n%s", want, got[0])
		}
	}
}

func TestNodesUpdateResumesWithThePoolImageWhenANodeLags(t *testing.T) {
	calls := nodesRepo(t, "ocid1.image.new", "ocid1.image.new", "ocid1.image.old", "True")
	if err := dispatch([]string{"nodes-update", "-y"}); err != nil {
		t.Fatal(err)
	}
	got := updates(t, calls)
	if len(got) != 1 || !strings.Contains(got[0], `"imageId":"ocid1.image.new"`) {
		t.Errorf("want one update with the pool image, got %v", got)
	}
}
