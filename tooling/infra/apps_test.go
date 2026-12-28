package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testApp = `name: site
kind: workers-static
repo: owner/Site
worker: site
domains: [example.com]
redirects:
  - from: www.example.com
    to: example.com
build:
  template: next-static
  node: "22"
`

// appFiles is a working directory with the config and these apps/<name>.yaml files.
func appFiles(t *testing.T, files map[string]string) {
	t.Helper()
	cfDir(t)
	os.Mkdir(appsDir, 0o755)
	for name, body := range files {
		if err := os.WriteFile(appsDir+"/"+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseAppReadsEveryField(t *testing.T) {
	a, err := parseApp([]byte(testApp), "apps/site.yaml", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != kindWorkersStatic || a.Repo != "owner/Site" || a.Worker != "site" || a.Domains[0] != "example.com" ||
		a.Redirects[0] != (redirect{"www.example.com", "example.com"}) || a.Build.Template != "next-static" || a.Build.Extra["node"] != "22" {
		t.Errorf("app = %+v", a)
	}
}

func TestParseAppRejectsWhatItCannotUse(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"oke":                {"kind: workers-static", "kind: oke", "not supported yet"},
		"unknown kind":       {"kind: workers-static", "kind: pages", "is not one of"},
		"name vs file":       {"name: site", "name: other", "must match the file name"},
		"bad repo":           {"repo: owner/Site", "repo: Site", "owner/name"},
		"bad worker":         {"worker: site", "worker: Site_1", "worker"},
		"domain elsewhere":   {"domains: [example.com]", "domains: [example.org]", "in zone example.com"},
		"domain uppercase":   {"domains: [example.com]", "domains: [Example.com]", "lower-case hostname"},
		"duplicate domain":   {"domains: [example.com]", "domains: [example.com, example.com]", "listed twice"},
		"redirect elsewhere": {"from: www.example.com", "from: www.example.org", "in zone example.com"},
		"to not a domain":    {"to: example.com", "to: blog.example.com", "must be one of domains"},
		"from is a domain":   {"domains: [example.com]", "domains: [example.com, www.example.com]", "also a domain"},
		"no template":        {"template: next-static", "template: \"\"", "build.template"},
		"unknown key":        {"worker: site", "worker: site\nsecrets: [A]", "secrets"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := parseApp([]byte(strings.Replace(testApp, c.from, c.to, 1)), "apps/site.yaml", "example.com")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
	if _, err := parseApp(nil, "apps/site.yaml", "example.com"); err == nil {
		t.Error("an empty file passed")
	}
}

func TestParseAppChecksThePath(t *testing.T) {
	withPath := func(p string) (app, error) {
		return parseApp([]byte(strings.Replace(testApp, "worker: site", "worker: site\npath: "+p, 1)), "apps/site.yaml", "example.com")
	}
	for _, p := range []string{"frontend", "apps/web-site", "a_b/v1.2", `""`} {
		if a, err := withPath(p); err != nil || a.Path != strings.Trim(p, `"`) {
			t.Errorf("%s: path = %q, err = %v", p, a.Path, err)
		}
	}
	for _, p := range []string{".", "..", "./frontend", "../infra", "frontend/..", "frontend/../..", "a/./b", "/etc", "/", "frontend/", "a//b",
		".github", "frontend/.next", "node_modules", "frontend/node_modules/x", "Node_Modules", "-rf", "a/-b", "a b", "a:b", "~", `"~root"`,
		`"a\nkind=x"`, `"frontend\n"`, `"a\rb"`, `'a\b'`, "$HOME", `"${{ github.token }}"`, "'`id`'", "a;b", `"*"`, "caf\u00e9"} {
		a, err := withPath(p)
		if p == "~" {
			if err != nil || a.Path != "" {
				t.Errorf("null: path = %q, err = %v", a.Path, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "must be a folder in the repo") {
			t.Errorf("path %s: err = %v", p, err)
		}
	}
}

func TestDirInFindsTheFolderAndRefusesSymlinks(t *testing.T) {
	outside := appDir(t, map[string]string{"site/wrangler.jsonc": "{}"})
	repo := appDir(t, map[string]string{"apps/site/wrangler.jsonc": "{}", "file": "x"})
	for link, target := range map[string]string{"out-abs": outside, "in": "apps", "apps/link": outside + "/site"} {
		if err := os.Symlink(target, filepath.Join(repo, link)); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{"": repo, "apps": repo + "/apps", "apps/site": repo + "/apps/site"} {
		if got, err := (app{Path: path}).dirIn(repo); err != nil || got != want {
			t.Errorf("%q: %q, %v", path, got, err)
		}
	}
	for path, want := range map[string]string{"out-abs": "not a real folder", "out-abs/site": "not a real folder", "in/site": "not a real folder",
		"apps/link": "not a real folder", "file": "not a real folder", "gone": "no such file"} {
		if got, err := (app{Path: path}).dirIn(repo); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %q, err = %v, want %q", path, got, err, want)
		}
	}
}

func TestCatalogRejectsTwoAppsOnOneWorkerOrHostname(t *testing.T) {
	appFiles(t, map[string]string{
		"site.yaml":  testApp,
		"other.yaml": strings.NewReplacer("name: site", "name: other").Replace(testApp),
	})
	_, err := loadCatalog("example.com")
	if err == nil || !strings.Contains(err.Error(), `worker "site" is already used`) || !strings.Contains(err.Error(), `hostname "example.com" is already used`) {
		t.Errorf("err = %v", err)
	}
}

func TestCatalogReportsEveryBadFileAndIgnoresDotfiles(t *testing.T) {
	appFiles(t, map[string]string{
		"site.yaml":  testApp,
		"bad.yaml":   "name: bad\nkind: oke\n",
		"typo.yml":   testApp,
		".keep":      "",
		"worse.yaml": "name: [",
	})
	_, err := loadCatalog("example.com")
	if err == nil {
		t.Fatal("bad files passed")
	}
	for _, want := range []string{"apps/bad.yaml: kind", "apps/typo.yml: catalog files end in .yaml", "apps/worse.yaml"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), ".keep") || strings.Contains(err.Error(), "site.yaml") {
		t.Errorf("error blames a fine file:\n%v", err)
	}
}

func TestCatalogFindListsTheApps(t *testing.T) {
	appFiles(t, map[string]string{"site.yaml": testApp})
	cat, err := loadCatalog("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.find("site"); err != nil {
		t.Error(err)
	}
	if _, err := cat.find("nope"); err == nil || !strings.Contains(err.Error(), "Available: site") {
		t.Errorf("err = %v", err)
	}
	if h := cat.hosts(); h["example.com"] != "site" || h["www.example.com"] != "site" || len(h) != 2 {
		t.Errorf("hosts = %v", h)
	}
}

func TestAppValidateIsOfflineAndNeedsNoToken(t *testing.T) {
	appFiles(t, map[string]string{"site.yaml": testApp})
	t.Setenv("CI", "true") // CI-friendly
	var err error
	out := captureStderr(t, func() { err = cmdAppValidate(opts{}) })
	if err != nil || !strings.Contains(out, "site: workers-static, worker site, 1 domain(s), 1 redirect(s)") {
		t.Errorf("err = %v, out:\n%s", err, out)
	}
	os.WriteFile(appsDir+"/bad.yaml", []byte("name: bad\nkind: oke\n"), 0o644)
	if err := cmdAppValidate(opts{}); err == nil || !strings.Contains(err.Error(), "not supported yet") {
		t.Errorf("err = %v", err)
	}
}

func TestTheRealCatalogIsValid(t *testing.T) {
	cfg, err := parseCloudflareConfigFile("../../cloudflare/cloudflare.yaml")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir("../..")
	cat, err := loadCatalog(cfg.Zone)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := cat.find("portfolio"); err != nil || a.Worker != "portfolio" || a.Repo != "idanycb/Portfolio" || a.Redirects[0].From != "www.danycb.com" {
		t.Errorf("portfolio = %+v, %v", a, err)
	}
	if a, err := cat.find("portfolio"); err != nil || a.Path != "" || a.APIHostname != "" || a.AssetsOnly {
		t.Errorf("portfolio must build from its repo's root, with its Worker script and no API hostname: %+v, %v", a, err)
	}
	if a, err := cat.find("findoc"); err != nil || a.Worker != "findoc" || a.Repo != "idanycb/findoc-rag" || a.Path != "frontend" || a.Domains[0] != "findoc.danycb.com" ||
		a.APIHostname != "findoc-api.danycb.com" || !a.AssetsOnly {
		t.Errorf("findoc = %+v, %v", a, err)
	}
}

func parseCloudflareConfigFile(path string) (cfConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return cfConfig{}, err
	}
	return parseCloudflareConfig(b)
}

func TestParseAppChecksTheAPIHostname(t *testing.T) {
	with := func(h string) (app, error) {
		body := strings.Replace(testApp, "domains: [example.com]", "domains: [example.com, site.example.com]", 1)
		return parseApp([]byte(body+"api_hostname: "+h+"\n"), "apps/site.yaml", "example.com")
	}
	for _, h := range []string{"api.example.com", "site-api.example.com"} {
		if a, err := with(h); err != nil || a.APIHostname != h {
			t.Errorf("%s: %q, %v", h, a.APIHostname, err)
		}
	}
	for h, want := range map[string]string{
		"example.com":          "one label below example.com",
		"api.site.example.com": "one label below example.com",
		"api.example.org":      "one label below example.com",
		"apiexample.com":       "one label below example.com",
		"API.example.com":      "one label below example.com",
		".example.com":         "one label below example.com",
		`"*.example.com"`:      "one label below example.com",
		`"a\n.example.com"`:    "one label below example.com",
		"site.example.com":     "also a domain or a redirect",
		"www.example.com":      "also a domain or a redirect",
	} {
		if _, err := with(h); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", h, err, want)
		}
	}
}

func TestCatalogRejectsAnAPIHostnameAnotherAppHas(t *testing.T) {
	other := "name: blog\nkind: workers\nrepo: owner/blog\nworker: blog\nbuild:\n  template: next-static\n"
	for _, c := range []struct{ site, blog, want string }{
		{"api_hostname: api.example.com\n", "api_hostname: api.example.com\n", `hostname "api.example.com" is already used by`},
		{"api_hostname: api.example.com\n", "domains: [api.example.com]\n", `hostname "api.example.com" is already used by`},
		{"", "api_hostname: www.example.com\n", `hostname "www.example.com" is already used by`},
	} {
		appFiles(t, map[string]string{"site.yaml": testApp + c.site, "blog.yaml": other + c.blog})
		if _, err := loadCatalog("example.com"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q + %q: err = %v", c.site, c.blog, err)
		}
	}
}

func TestAppValidateNamesTheAPIHostnameAndAssetsOnly(t *testing.T) {
	appFiles(t, map[string]string{"site.yaml": testApp + "api_hostname: api.example.com\nassets_only: true\n"})
	var err error
	out := captureStderr(t, func() { err = cmdAppValidate(opts{}) })
	if err != nil || !strings.Contains(out, "1 redirect(s), API api.example.com, assets only") {
		t.Errorf("err = %v\n%s", err, out)
	}
	cat, _ := loadCatalog("example.com")
	if h := cat.hosts(); h["example.com"] != "site" || h["api.example.com"] != "" || len(h) != 3 {
		t.Errorf("hosts = %v", h)
	}
}
