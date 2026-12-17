package main

import "testing"

func TestProjectRulesFollowArgoCD(t *testing.T) {
	proj := yamlObj(t, `
sourceRepos: ["https://github.com/o/r"]
destinations:
  - {server: "https://kubernetes.default.svc", namespace: echo}
  - {server: "https://kubernetes.default.svc", namespace: "dev-*"}
clusterResourceWhitelist:
  - {group: "", kind: Namespace}
namespaceResourceBlacklist:
  - {group: rbac.authorization.k8s.io, kind: Role}
`)
	for _, tc := range []struct {
		name      string
		got, want bool
	}{
		{"own repo", repoPermitted(proj, "https://github.com/o/r"), true},
		{"other repo", repoPermitted(proj, "https://github.com/o/other"), false},
		{"named namespace", destinationPermitted(proj, inCluster, "echo"), true},
		{"dev glob", destinationPermitted(proj, inCluster, "dev-foo"), true},
		{"other namespace", destinationPermitted(proj, inCluster, "kube-system"), false},
		{"other cluster", destinationPermitted(proj, "https://elsewhere", "echo"), false},
		{"Namespace", kindPermitted(proj, "", "Namespace", false), true},
		{"ClusterRole", kindPermitted(proj, "rbac.authorization.k8s.io", "ClusterRole", false), false},
		{"VAP", kindPermitted(proj, "admissionregistration.k8s.io", "ValidatingAdmissionPolicy", false), false},
		{"Deployment, no namespace whitelist", kindPermitted(proj, "apps", "Deployment", true), true},
		{"blacklisted Role", kindPermitted(proj, "rbac.authorization.k8s.io", "Role", true), false},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
	rootish := yamlObj(t, "clusterResourceWhitelist: []\nnamespaceResourceWhitelist: [{group: argoproj.io, kind: Application}]")
	if !kindPermitted(rootish, "argoproj.io", "Application", true) || kindPermitted(rootish, "apps", "Deployment", true) {
		t.Error("an explicit namespaceResourceWhitelist must allow only what it lists")
	}
	locked := yamlObj(t, "namespaceResourceWhitelist: []")
	if kindPermitted(locked, "apps", "Deployment", true) {
		t.Error("an empty namespaceResourceWhitelist allows nothing")
	}
}
