package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	imgPrev   = "Oracle-Linux-9.8-aarch64-2026.09.20-0-OKE-1.36.6-1900"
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

const optionsJSON = `{"data":{"sources":[
 {"source-name":"` + imgPrev + `","image-id":"ocid1.image.prev"},
 {"source-name":"` + imgOld + `","image-id":"ocid1.image.old"},
 {"source-name":"` + imgNew + `","image-id":"ocid1.image.new"},
 {"source-name":"` + imgOL8 + `","image-id":"ocid1.image.ol8"},
 {"source-name":"` + imgGPU + `","image-id":"ocid1.image.gpu"},
 {"source-name":"` + imgX86 + `","image-id":"ocid1.image.x86"},
 {"source-name":"` + imgOtherK + `","image-id":"ocid1.image.k38"}]}}`

// poolJSON is the node pool as the maintenance check reads it.
func poolJSON(image string) string {
	return `{"data":{"id":"ocid1.nodepool.x","kubernetes-version":"v1.37.1","node-source-details":{"image-id":"` + image + `","boot-volume-size-in-gbs":50}}}`
}

// writeOKEVersion gives the test repository the variable the wanted version is read from.
func writeOKEVersion(t *testing.T, version string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(okeVariables), 0o755)
	if err := os.WriteFile(okeVariables, []byte("variable \"kubernetes_version\" {\n  default     = \""+version+"\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWantedK8s(t *testing.T) {
	repo(t)
	if _, err := wantedK8s(); err == nil {
		t.Error("no error without the oke stack's variables")
	}
	writeOKEVersion(t, "v1.37.1")
	tfvars := filepath.Join(filepath.Dir(okeVariables), "terraform.tfvars.json")
	for _, tc := range []struct{ tfvars, want string }{
		{"", "v1.37.1"}, {`{}`, "v1.37.1"}, {`{"kubernetes_version":"v1.36.6"}`, "v1.36.6"}, {`{"kubernetes_version":"1.36"}`, ""}, {`{`, ""},
	} {
		if tc.tfvars != "" {
			os.WriteFile(tfvars, []byte(tc.tfvars), 0o644)
		}
		if got, err := wantedK8s(); (err != nil) != (tc.want == "") || (err == nil && got != tc.want) {
			t.Errorf("tfvars %q: got %q, %v, want %q", tc.tfvars, got, err, tc.want)
		}
	}
}

func TestCheckVersion(t *testing.T) {
	offered := []string{"v1.36.7", "v1.37.0", "v1.37.1"}
	for _, tc := range []struct{ have, want, refusal string }{
		{"v1.37.1", "v1.37.1", ""},
		{"v1.36.6", "v1.36.7", ""},
		{"v1.36.6", "v1.37.1", ""},
		{"v1.37.1", "v1.36.6", "can't downgrade"},
		{"v1.37.10", "v1.37.9", "can't downgrade"},
		{"v1.35.2", "v1.37.1", "a v1.36 release first"},
		{"v1.36.6", "v1.37.2", "doesn't offer v1.37.2"},
		{"v1.36.6", "latest", "not a Kubernetes version"},
	} {
		err := snapshot{Cluster: tc.have, Want: tc.want, Upgrades: offered}.checkVersion()
		if (err == nil) != (tc.refusal == "") || (err != nil && !strings.Contains(err.Error(), tc.refusal)) {
			t.Errorf("%s to %s: got %v, want %q", tc.have, tc.want, err, tc.refusal)
		}
	}
}
