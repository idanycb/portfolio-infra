package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The app catalog: apps/<app>.yaml registers each app this repo builds and deploys.
// Files are parsed and validated once, here, into typed values the commands trust.
// There are no secret names in it: Cloudflare is the only source of truth for Worker secrets.

const appsDir = "apps"

// buildTemplates are the build.template values the central workflow can build:
// each has a composite action at .github/app-templates/<name>/action.yml, and a test keeps both in step.
var buildTemplates = []string{"next-static"}

type appKind string

const (
	kindWorkersStatic appKind = "workers-static"
	kindWorkers       appKind = "workers"
)

type redirect struct {
	From string `yaml:"from"`
	To   string `yaml:"to"`
}

type buildSpec struct {
	Template string         `yaml:"template"`
	Extra    map[string]any `yaml:",inline"` // free-form fields for the build templates
}

// app is one catalog entry.
type app struct {
	Name        string     `yaml:"name"`
	Kind        appKind    `yaml:"kind"`
	Repo        string     `yaml:"repo"` // owner/name of the app's own repository
	Path        string     `yaml:"path"`
	Worker      string     `yaml:"worker"` // the Workers script name
	Domains     []string   `yaml:"domains"`
	Redirects   []redirect `yaml:"redirects"`
	Build       buildSpec  `yaml:"build"`
	APIHostname string     `yaml:"api_hostname"`
	AssetsOnly  bool       `yaml:"assets_only"`
}

var (
	appNamePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	workerPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	repoPattern     = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	hostnamePattern = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	appPathPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$`)
)

// parseApp decodes one catalog file and checks it against the zone it must live in.
func parseApp(data []byte, file, zone string) (app, error) {
	var a app
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&a); err != nil {
		if errors.Is(err, io.EOF) {
			return a, errors.New("empty file")
		}
		return a, err
	}
	return a, a.validate(file, zone)
}

func (a app) validate(file, zone string) error {
	if want := strings.TrimSuffix(filepath.Base(file), ".yaml"); a.Name != want {
		return fmt.Errorf("name %q must match the file name (%s)", a.Name, want)
	}
	if !appNamePattern.MatchString(a.Name) {
		return fmt.Errorf("name %q must be lower-case letters, digits and dashes", a.Name)
	}
	switch a.Kind {
	case kindWorkersStatic, kindWorkers:
	case "oke":
		return errors.New(`kind "oke" is not supported yet`)
	default:
		return fmt.Errorf("kind %q is not one of %s, %s", a.Kind, kindWorkersStatic, kindWorkers)
	}
	if !repoPattern.MatchString(a.Repo) {
		return fmt.Errorf("repo %q must be owner/name", a.Repo)
	}
	if a.Path != "" && (!appPathPattern.MatchString(a.Path) || forbiddenSegment(a.Path) != "") {
		return fmt.Errorf("path %q must be a folder in the repo, like frontend or apps/site: letters, digits, _ . - and no hidden or node_modules folder. Leave it out for the root", a.Path)
	}
	if !workerPattern.MatchString(a.Worker) {
		return fmt.Errorf("worker %q must be lower-case letters, digits and dashes", a.Worker)
	}
	if a.Build.Template == "" {
		return errors.New("build.template is required")
	}
	if !slices.Contains(buildTemplates, a.Build.Template) {
		return fmt.Errorf("build.template %q is not one of %s", a.Build.Template, strings.Join(buildTemplates, ", "))
	}
	inZone := func(host string) bool {
		return host == strings.ToLower(zone) || strings.HasSuffix(host, "."+strings.ToLower(zone))
	}
	for _, d := range a.Domains {
		if !hostnamePattern.MatchString(d) || !inZone(d) {
			return fmt.Errorf("domain %q must be a lower-case hostname in zone %s", d, zone)
		}
	}
	if dup := firstDuplicate(a.Domains); dup != "" {
		return fmt.Errorf("domain %q is listed twice", dup)
	}
	for i, r := range a.Redirects {
		switch {
		case !hostnamePattern.MatchString(r.From) || !inZone(r.From):
			return fmt.Errorf("redirects[%d].from %q must be a lower-case hostname in zone %s", i, r.From, zone)
		case !slices.Contains(a.Domains, r.To):
			return fmt.Errorf("redirects[%d].to %q must be one of domains", i, r.To)
		case slices.Contains(a.Domains, r.From):
			return fmt.Errorf("redirects[%d].from %q is also a domain of the Worker", i, r.From)
		}
	}
	froms := make([]string, len(a.Redirects))
	for i, r := range a.Redirects {
		froms[i] = r.From
	}
	if dup := firstDuplicate(froms); dup != "" {
		return fmt.Errorf("redirect from %q is listed twice", dup)
	}
	if h := a.APIHostname; h != "" {
		label, ok := strings.CutSuffix(h, "."+strings.ToLower(zone))
		if !ok || !hostnamePattern.MatchString(h) || strings.Contains(label, ".") {
			return fmt.Errorf("api_hostname %q must be a lower-case hostname one label below %s, which is as far as the free certificate reaches", h, zone)
		}
		if slices.Contains(a.Domains, h) || slices.Contains(froms, h) {
			return fmt.Errorf("api_hostname %q is also a domain or a redirect of the Worker", h)
		}
	}
	return nil
}

func (a app) dirIn(checkout string) (string, error) {
	dir := checkout
	if a.Path == "" {
		return dir, nil
	}
	for _, seg := range strings.Split(a.Path, "/") {
		dir = filepath.Join(dir, seg)
		fi, err := os.Lstat(dir)
		if err != nil {
			return "", fmt.Errorf("path %q of app %s: %w", a.Path, a.Name, err)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("path %q of app %s: %s is not a real folder", a.Path, a.Name, dir)
		}
	}
	return dir, nil
}

func firstDuplicate(s []string) string {
	seen := map[string]bool{}
	for _, x := range s {
		if seen[x] {
			return x
		}
		seen[x] = true
	}
	return ""
}

// catalog is every app, by name.
type catalog map[string]app

// loadCatalog reads apps/*.yaml. A missing directory is an empty catalog.
func loadCatalog(zone string) (catalog, error) {
	entries, err := os.ReadDir(appsDir)
	if errors.Is(err, os.ErrNotExist) {
		return catalog{}, nil
	}
	if err != nil {
		return nil, err
	}
	cat := catalog{}
	var problems []string
	owner := map[string]string{} // hostname or worker -> app
	claim := func(what, key, name string) {
		if prev, taken := owner[what+key]; taken {
			problems = append(problems, fmt.Sprintf("%s: %s %q is already used by %s", name, what, key, prev))
			return
		}
		owner[what+key] = name
	}
	for _, e := range entries {
		file := filepath.Join(appsDir, e.Name())
		switch {
		case e.IsDir() || strings.HasPrefix(e.Name(), "."):
			continue
		case !strings.HasSuffix(e.Name(), ".yaml"):
			problems = append(problems, file+": catalog files end in .yaml")
			continue
		}
		b, err := os.ReadFile(file)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		a, err := parseApp(b, file, zone)
		if err != nil {
			problems = append(problems, file+": "+err.Error())
			continue
		}
		cat[a.Name] = a
		claim("worker", a.Worker, a.Name)
		for _, h := range append(slices.Clone(a.Domains), redirectSources(a)...) {
			claim("hostname", h, a.Name)
		}
		if a.APIHostname != "" {
			claim("hostname", a.APIHostname, a.Name)
		}
	}
	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "\n"))
	}
	return cat, nil
}

func redirectSources(a app) []string {
	out := make([]string, len(a.Redirects))
	for i, r := range a.Redirects {
		out[i] = r.From
	}
	return out
}

func (c catalog) names() []string {
	var out []string
	for n := range c {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// find resolves the app named on the command line.
func (c catalog) find(name string) (app, error) {
	if a, ok := c[name]; ok {
		return a, nil
	}
	if len(c) == 0 {
		return app{}, fmt.Errorf("no app %q: %s has no catalog files", name, appsDir)
	}
	return app{}, fmt.Errorf("no app %q in %s. Available: %s", name, appsDir, strings.Join(c.names(), " "))
}

// hosts maps each catalog hostname to the Worker that serves it, or to "" for an app's API hostname.
// cloudflare-check must not call these unexpected, and no Worker route may send them to another script.
func (c catalog) hosts() map[string]string {
	out := map[string]string{}
	for _, a := range c {
		for _, h := range append(slices.Clone(a.Domains), redirectSources(a)...) {
			out[h] = a.Worker
		}
		if a.APIHostname != "" {
			out[a.APIHostname] = ""
		}
	}
	return out
}

// loadCatalogForConfig is the catalog checked against the zone in cloudflare/cloudflare.yaml.
func loadCatalogForConfig() (catalog, cfConfig, error) {
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return nil, cfg, err
	}
	cat, err := loadCatalog(cfg.Zone)
	return cat, cfg, err
}

func cmdAppValidate(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	cat, _, err := loadCatalogForConfig()
	if err != nil {
		return err
	}
	if len(cat) == 0 {
		return fmt.Errorf("%s has no catalog files", appsDir)
	}
	for _, n := range cat.names() {
		a := cat[n]
		line := fmt.Sprintf("%s: %s, worker %s, %d domain(s), %d redirect(s)", n, a.Kind, a.Worker, len(a.Domains), len(a.Redirects))
		if a.APIHostname != "" {
			line += ", API " + a.APIHostname
		}
		if a.AssetsOnly {
			line += ", assets only"
		}
		okf("%s", line)
	}
	return nil
}
