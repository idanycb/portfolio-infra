package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestOKEVersionComesFromTheStackDefault(t *testing.T) {
	got, err := okeVersion(filepath.Join("..", "..", okeVariables))
	if err != nil || !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(got) {
		t.Errorf("okeVersion = %q, %v", got, err)
	}

	file := filepath.Join(t.TempDir(), "variables.tf")
	if _, err := okeVersion(file); err == nil {
		t.Error("no error for a missing file")
	}
	for name, tf := range map[string]string{
		"no default":      "variable \"kubernetes_version\" {\n  type = string\n}\n\nvariable \"other\" {\n  default = \"v1.2.3\"\n}\n",
		"not a version":   "variable \"kubernetes_version\" {\n  default = \"latest\"\n}\n",
		"only validation": "variable \"kubernetes_version\" {\n  type = string\n  validation {\n  }\n}\n",
	} {
		os.WriteFile(file, []byte(tf), 0o644)
		if v, err := okeVersion(file); err == nil || !strings.Contains(err.Error(), "K8S_VERSION") {
			t.Errorf("%s: okeVersion = %q, %v", name, v, err)
		}
	}
}
