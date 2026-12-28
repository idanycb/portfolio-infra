package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// cloudflare/cloudflare.yaml declares what the laptop owns in Cloudflare: the tunnel, its
// ingress and the DNS records that are not an app's. cloudflare-check compares
// it with the live account, cloudflare-apply reconciles the tunnel. Everything
// goes through the Cloudflare API with a per-run token (see cfapi.go).

const cloudflareFile = "cloudflare/cloudflare.yaml"

// cfConfig is cloudflare/cloudflare.yaml.
type cfConfig struct {
	AccountID string      `yaml:"account_id"` // 32 hex characters
	Zone      string      `yaml:"zone"`
	Tunnel    tunnelSpec  `yaml:"tunnel"`
	DNS       []dnsRecord `yaml:"dns"` // records that are not an app's (mail etc.)
}

type tunnelSpec struct {
	Name    string        `yaml:"name"`
	Ingress []ingressRule `yaml:"ingress"` // the last rule has no hostname (catch-all)
}

type ingressRule struct {
	Hostname string `yaml:"hostname" json:"hostname,omitempty"`
	Path     string `yaml:"path" json:"path,omitempty"`
	Service  string `yaml:"service" json:"service"`
}

type dnsRecord struct {
	Type    string `yaml:"type" json:"type"`
	Name    string `yaml:"name" json:"name"` // fully qualified
	Content string `yaml:"content" json:"content"`
	Proxied bool   `yaml:"proxied" json:"proxied"`
}

func loadCloudflareConfig() (cfConfig, error) {
	b, err := os.ReadFile(cloudflareFile)
	if err != nil {
		return cfConfig{}, fmt.Errorf("%w (run from the repository root)", err)
	}
	cfg, err := parseCloudflareConfig(b)
	if err != nil {
		return cfg, fmt.Errorf("%s: %w", cloudflareFile, err)
	}
	return cfg, nil
}

// parseCloudflareConfig rejects unknown keys and an inconsistent file.
func parseCloudflareConfig(data []byte) (cfConfig, error) {
	var cfg cfConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return cfg, errors.New("empty file")
		}
		return cfg, err
	}
	return cfg, cfg.validate()
}

var accountIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (c cfConfig) validate() error {
	if !accountIDPattern.MatchString(c.AccountID) {
		return errors.New("account_id is required: the account's 32-character hex ID (dashboard URL or the account's Overview page)")
	}
	if c.Zone == "" {
		return errors.New("zone is required")
	}
	if c.Tunnel.Name == "" {
		return errors.New("tunnel.name is required")
	}
	rules := c.Tunnel.Ingress
	if len(rules) == 0 {
		return errors.New("tunnel.ingress needs at least the catch-all rule (no hostname)")
	}
	for i, r := range rules {
		if r.Service == "" {
			return fmt.Errorf("tunnel.ingress[%d] has no service", i)
		}
		last := i == len(rules)-1
		if last && r.Hostname != "" {
			return errors.New("the last tunnel.ingress rule must have no hostname (catch-all)")
		}
		if !last && r.Hostname == "" {
			return fmt.Errorf("tunnel.ingress[%d] has no hostname, so it must be the last rule", i)
		}
	}
	zone := strings.ToLower(c.Zone)
	for i, d := range c.DNS {
		name := strings.ToLower(d.Name)
		if d.Type == "" || d.Name == "" {
			return fmt.Errorf("dns[%d] needs a type and a name", i)
		}
		if name != zone && !strings.HasSuffix(name, "."+zone) {
			return fmt.Errorf("dns[%d] name %q is not in zone %s (use the fully qualified name)", i, d.Name, c.Zone)
		}
	}
	return nil
}

// Observed state, read once at the boundary.

type cfState struct {
	ZoneID, ZoneStatus string
	ZeroTrust          bool       // false when the API reports access.api.error.not_enabled
	Tunnels            []cfTunnel // non-deleted cfd_tunnels with the configured name
	Ingress            []ingressRule
	DNS                []liveRecord
	Routes             []workerRoute // the zone's Worker routes
	AccessHosts        []string      // hostnames the account's Access apps cover as a whole, lowercase
}

// accessApp is the part of an Access application that says which hostnames it covers.
type accessApp struct {
	Type              string   `json:"type"`
	Domain            string   `json:"domain"`
	SelfHostedDomains []string `json:"self_hosted_domains"`
	Destinations      []struct {
		Type string `json:"type"`
		URI  string `json:"uri"`
	} `json:"destinations"`
}

// hosts lists the public hostnames the app covers. A bookmark or launcher entry has a domain but guards nothing.
func (a accessApp) hosts() []string {
	switch a.Type {
	case "bookmark", "app_launcher", "warp", "dash_sso", "saas":
		return nil
	}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if i := strings.Index(s, "://"); i >= 0 {
			s = s[i+3:]
		}
		// An app on a path guards only that path, and the rest of the host stays public.
		s, p, _ := strings.Cut(s, "/")
		if p != "" && p != "*" {
			return
		}
		if s != "" {
			out = append(out, s)
		}
	}
	add(a.Domain)
	for _, d := range a.SelfHostedDomains {
		add(d)
	}
	for _, d := range a.Destinations {
		if d.Type == "" || d.Type == "public" {
			add(d.URI)
		}
	}
	return out
}

// accessCovers reports whether an Access host list covers name: the same hostname, or a
// wildcard `*.<suffix>` with exactly one label in place of the star.
func accessCovers(hosts []string, name string) bool {
	name = strings.ToLower(name)
	for _, h := range hosts {
		if h == name {
			return true
		}
		if suffix, ok := strings.CutPrefix(h, "*."); ok {
			if label, ok := strings.CutSuffix(name, "."+suffix); ok && label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
	}
	return false
}

// workerRoute is one entry of GET /zones/{id}/workers/routes. An empty Script is a "none" route,
// which disables Workers for the pattern.
type workerRoute struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Script  string `json:"script"`
}

type cfTunnel struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	ConfigSrc    string  `json:"config_src"`
	RemoteConfig *bool   `json:"remote_config"`
	DeletedAt    *string `json:"deleted_at"`
}

// remote is false only when Cloudflare says the tunnel is configured locally.
func (t cfTunnel) remote() bool {
	if t.ConfigSrc != "" {
		return t.ConfigSrc == "cloudflare"
	}
	return t.RemoteConfig == nil || *t.RemoteConfig
}

type liveRecord struct {
	ID string `json:"id"`
	dnsRecord
}

type cfZone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

// foundation is the one owner of the IDs every caller needs.
type foundation struct {
	AccountID, ZoneID, ZoneName, TunnelID string
}

func (f foundation) tunnelCNAME() string { return f.TunnelID + ".cfargotunnel.com" }

// cloudflareFoundation looks up the zone and the one tunnel named in cloudflare/cloudflare.yaml.
func cloudflareFoundation(c *cfClient, cfg cfConfig) (foundation, error) {
	z, err := c.zone(cfg.Zone)
	if err != nil {
		return foundation{}, err
	}
	t, err := findTunnel(c, cfg.Tunnel.Name)
	if err != nil {
		return foundation{}, err
	}
	return foundation{AccountID: c.accountID, ZoneID: z.ID, ZoneName: z.Name, TunnelID: t.ID}, nil
}

// zone looks up a zone of the account by name, once per client.
func (c *cfClient) zone(name string) (cfZone, error) {
	if z, ok := c.zones[strings.ToLower(name)]; ok {
		return z, nil
	}
	zones, err := listAll[cfZone](c, "/zones", url.Values{"name": {name}, "account.id": {c.accountID}})
	if err != nil {
		return cfZone{}, fmt.Errorf("look up zone %s: %w", name, err)
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) {
			c.zones[strings.ToLower(name)] = z
			return z, nil
		}
	}
	return cfZone{}, fmt.Errorf("zone %s is not visible to the token in account %s (is it the account in cloudflare.yaml, and does the token cover the zone?)", name, c.accountID)
}

// listTunnels lists the account's non-deleted tunnels with this name.
func (c *cfClient) listTunnels(name string) ([]cfTunnel, error) {
	all, err := listAll[cfTunnel](c, c.account("/cfd_tunnel"), url.Values{"name": {name}, "is_deleted": {"false"}})
	if err != nil {
		return nil, fmt.Errorf("list tunnels: %w", err)
	}
	var out []cfTunnel
	for _, t := range all {
		if t.Name == name && t.DeletedAt == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

// findTunnel returns the one tunnel with this name.
func findTunnel(c *cfClient, name string) (cfTunnel, error) {
	tunnels, err := c.listTunnels(name)
	if err != nil {
		return cfTunnel{}, err
	}
	if len(tunnels) != 1 {
		return cfTunnel{}, fmt.Errorf("want exactly one tunnel named %q in the account, found %d; run infra cloudflare-apply", name, len(tunnels))
	}
	return tunnels[0], nil
}

func readCloudflareState(c *cfClient, cfg cfConfig) (cfState, error) {
	var st cfState
	z, err := c.zone(cfg.Zone)
	if err != nil {
		return st, err
	}
	st.ZoneID, st.ZoneStatus = z.ID, z.Status

	// Zero Trust is "enabled" once the account has an Access organization.
	if err := c.get(c.account("/access/organizations"), nil, nil); err == nil {
		st.ZeroTrust = true
	} else if !hasMessage(err, "access.api.error.not_enabled") {
		return st, fmt.Errorf("read the Zero Trust organization: %w", err)
	}

	if st.Tunnels, err = c.listTunnels(cfg.Tunnel.Name); err != nil {
		return st, err
	}
	if len(st.Tunnels) == 1 && st.Tunnels[0].remote() {
		var conf struct {
			Config struct {
				Ingress []ingressRule `json:"ingress"`
			} `json:"config"`
		}
		if err := c.get(c.account("/cfd_tunnel/"+st.Tunnels[0].ID+"/configurations"), nil, &conf); err != nil {
			return st, fmt.Errorf("read the tunnel's ingress: %w", err)
		}
		st.Ingress = conf.Config.Ingress
	}

	if st.DNS, err = listAll[liveRecord](c, "/zones/"+st.ZoneID+"/dns_records", nil); err != nil {
		return st, fmt.Errorf("list DNS records: %w", err)
	}
	if st.Routes, err = listAll[workerRoute](c, "/zones/"+st.ZoneID+"/workers/routes", nil); err != nil {
		return st, fmt.Errorf("list Worker routes: %w", err)
	}
	apps, err := listAll[accessApp](c, c.account("/access/apps"), nil)
	if err != nil {
		return st, fmt.Errorf("list Access apps (does the token have %s?): %w", permAppsRead.name, err)
	}
	for _, a := range apps {
		st.AccessHosts = append(st.AccessHosts, a.hosts()...)
	}
	return st, nil
}

// Checks: pure functions of (config, state).

type checkResult struct {
	label string
	result
}

// checkCloudflare compares the account with cloudflare.yaml. hosts is the catalog's hostnames (see catalog.hosts).
func checkCloudflare(cfg cfConfig, st cfState, hosts map[string]string) []checkResult {
	return []checkResult{
		{fmt.Sprintf("zone: %s is active", cfg.Zone), checkZone(cfg, st)},
		{"zero trust: Access is enabled", checkZeroTrust(st)},
		{fmt.Sprintf("tunnel: exactly one remotely managed tunnel named %s", cfg.Tunnel.Name), checkTunnel(cfg, st)},
		{"tunnel: ingress matches " + cloudflareFile, checkIngress(cfg, st)},
		{"dns: every record is declared in " + cloudflareFile + ", an app CNAME to the tunnel behind an Access app (or a catalog hostname) or a Worker app hostname, no echo-smoke leftover, and every declared record exists", checkDNS(cfg, st, hosts)},
		{"worker routes: no route sends a catalog hostname to another Worker", checkWorkerRoutes(cfg, st, hosts)},
	}
}

func checkZone(cfg cfConfig, st cfState) result {
	if st.ZoneStatus != "active" {
		return fail(fmt.Sprintf("zone %s status is %q", cfg.Zone, st.ZoneStatus))
	}
	return pass()
}

func checkZeroTrust(st cfState) result {
	if !st.ZeroTrust {
		return fail("Zero Trust is not enabled on the account.",
			"Enable it in the Cloudflare dashboard and pick a team name; the API cannot do the first enable.")
	}
	return pass()
}

func checkTunnel(cfg cfConfig, st cfState) result {
	switch len(st.Tunnels) {
	case 0:
		return fail(fmt.Sprintf("no tunnel named %s; run: infra cloudflare-apply", cfg.Tunnel.Name))
	case 1:
		t := st.Tunnels[0]
		if !t.remote() {
			return fail(fmt.Sprintf("tunnel %s is managed locally, not remotely (delete it, then run: infra cloudflare-apply)", t.ID))
		}
		return pass("id " + t.ID)
	}
	ids := make([]string, len(st.Tunnels))
	for i, t := range st.Tunnels {
		ids[i] = t.ID
	}
	slices.Sort(ids)
	return fail(append([]string{fmt.Sprintf("%d tunnels are named %s; delete the extras:", len(ids), cfg.Tunnel.Name)}, ids...)...)
}

func checkIngress(cfg cfConfig, st cfState) result {
	if len(st.Tunnels) != 1 || !st.Tunnels[0].remote() {
		return fail("needs exactly one remotely managed tunnel")
	}
	if slices.Equal(cfg.Tunnel.Ingress, st.Ingress) {
		return pass(fmt.Sprintf("%d rules", len(st.Ingress)))
	}
	return fail(append([]string{"- in " + cloudflareFile + " only, + on the tunnel only; fix with: infra cloudflare-apply"}, ingressDiff(cfg.Tunnel.Ingress, st.Ingress)...)...)
}

func fmtRule(r ingressRule) string {
	host := r.Hostname
	if host == "" {
		host = "(catch-all)"
	}
	return host + r.Path + " -> " + r.Service
}

// ingressDiff lists the rules on one side only, in order of appearance. Order
// matters to cloudflared (first match wins), so a pure reorder is reported too.
func ingressDiff(want, have []ingressRule) []string {
	var out []string
	count := func(rules []ingressRule) map[ingressRule]int {
		m := map[ingressRule]int{}
		for _, r := range rules {
			m[r]++
		}
		return m
	}
	diff := func(sign string, from, other []ingressRule) {
		left := count(other)
		for _, r := range from {
			if left[r] > 0 {
				left[r]--
				continue
			}
			out = append(out, sign+" "+fmtRule(r))
		}
	}
	diff("-", want, have)
	diff("+", have, want)
	if len(out) == 0 {
		out = append(out, "same rules in a different order (the first match wins)")
	}
	return out
}

// normContent makes live and declared record contents comparable.
func normContent(typ, s string) string {
	s = strings.TrimSpace(s)
	switch strings.ToUpper(typ) {
	case "TXT":
		if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
			s = s[1 : len(s)-1]
		}
	case "CNAME":
		s = strings.TrimSuffix(strings.ToLower(s), ".")
	}
	return s
}

// matches reports whether live record r satisfies declared record d. An empty declared content matches any content.
func (d dnsRecord) matches(r dnsRecord) bool {
	return strings.EqualFold(d.Type, r.Type) && strings.EqualFold(d.Name, r.Name) && d.Proxied == r.Proxied &&
		(d.Content == "" || normContent(d.Type, d.Content) == normContent(r.Type, r.Content))
}

func (d dnsRecord) String() string {
	s := fmt.Sprintf("%s %s", d.Type, strings.ToLower(d.Name))
	if d.Content != "" {
		s += " -> " + d.Content
	}
	if d.Proxied {
		s += " (proxied)"
	}
	return s
}

func compareRecords(a, b dnsRecord) int {
	return cmp.Or(
		strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
		strings.Compare(a.Type, b.Type),
		strings.Compare(a.Content, b.Content),
		cmp.Compare(boolInt(a.Proxied), boolInt(b.Proxied)),
	)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// checkDNS compares the zone's records with cloudflare.yaml. apps is the catalog's hostnames:
// Cloudflare creates a proxied record for a custom domain, and app-add makes one for a redirect
// source and a CNAME to the tunnel for an API hostname. They are the apps' own, never to be deleted.
func checkDNS(cfg cfConfig, st cfState, apps map[string]string) result {
	owned := map[string]bool{} // targets of the app CNAMEs that may point at the tunnel
	for _, t := range st.Tunnels {
		owned[t.ID+".cfargotunnel.com"] = true
	}
	live := slices.Clone(st.DNS)
	slices.SortFunc(live, func(a, b liveRecord) int {
		return cmp.Or(compareRecords(a.dnsRecord, b.dnsRecord), strings.Compare(a.ID, b.ID))
	})

	// The tunnel's ingress is a wildcard, so a proxied CNAME to the tunnel is public unless an Access app covers it.
	deleteHint := func(r liveRecord) string {
		return fmt.Sprintf("    delete record %s in the dashboard (%s > DNS > Records), or: curl -X DELETE -H \"Authorization: Bearer $TOKEN\" %s/client/v4/zones/%s/dns_records/%s",
			r.ID, cfg.Zone, cloudflareOrigin, st.ZoneID, r.ID)
	}
	smokeHost := smokeHostLabel + "." + strings.ToLower(cfg.Zone)
	var lines, cnames, workers []string
	for _, r := range live {
		name := strings.ToLower(r.Name)
		switch {
		case name == smokeHost:
			lines = append(lines, "leftover of infra smoke: "+r.dnsRecord.String(), deleteHint(r))
		case slices.ContainsFunc(cfg.DNS, func(d dnsRecord) bool { return d.matches(r.dnsRecord) }):
		case strings.EqualFold(r.Type, "CNAME") && r.Proxied && owned[normContent("CNAME", r.Content)]:
			if _, listed := apps[name]; !listed && !accessCovers(st.AccessHosts, name) {
				lines = append(lines, "public: "+r.dnsRecord.String()+" is reachable through the tunnel and no Access app covers it", deleteHint(r))
				continue
			}
			cnames = append(cnames, name)
		case r.Proxied && apps[name] != "":
			workers = append(workers, name)
		default:
			lines = append(lines, "unexpected: "+r.dnsRecord.String(), deleteHint(r))
		}
	}

	declared := slices.Clone(cfg.DNS)
	slices.SortFunc(declared, compareRecords)
	for _, d := range declared {
		if !slices.ContainsFunc(live, func(r liveRecord) bool { return d.matches(r.dnsRecord) }) {
			lines = append(lines, "missing: "+d.String())
		}
	}
	if len(lines) > 0 {
		return fail(lines...)
	}
	out := []string{fmt.Sprintf("%d declared record(s) present", len(declared))}
	if len(cnames) > 0 {
		out = append(out, fmt.Sprintf("%d app CNAME(s) to the tunnel: %s", len(cnames), strings.Join(cnames, ", ")))
	}
	if len(workers) > 0 {
		out = append(out, fmt.Sprintf("%d Worker app record(s): %s", len(workers), strings.Join(workers, ", ")))
	}
	return pass(out...)
}

// routeHostPattern turns the host part of a route pattern into a matcher. Cloudflare's `*` matches
// any run of characters, so `*danycb.com` covers the apex and every subdomain while `*.danycb.com`
// covers subdomains only.
func routeHostPattern(pattern string) (*regexp.Regexp, error) {
	host := strings.ToLower(pattern)
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	host, _, _ = strings.Cut(host, "/")
	return regexp.Compile("^" + strings.ReplaceAll(regexp.QuoteMeta(host), `\*`, ".*") + "$")
}

// checkWorkerRoutes finds Worker routes that take a catalog hostname away from its Worker. A route
// beats a Worker custom domain, so a stale one (an old maintenance Worker) hides the real site. A
// "none" route (no script) disables Workers for its pattern, which conflicts just the same.
func checkWorkerRoutes(cfg cfConfig, st cfState, hosts map[string]string) result {
	names := make([]string, 0, len(hosts))
	for h := range hosts {
		names = append(names, h)
	}
	slices.Sort(names)
	routes := slices.Clone(st.Routes)
	slices.SortFunc(routes, func(a, b workerRoute) int {
		return cmp.Or(strings.Compare(a.Pattern, b.Pattern), strings.Compare(a.ID, b.ID))
	})

	var lines []string
	for _, r := range routes {
		re, err := routeHostPattern(r.Pattern)
		if err != nil {
			lines = append(lines, fmt.Sprintf("route %s has a pattern that cannot be read: %q", r.ID, r.Pattern))
			continue
		}
		var hit []string
		for _, h := range names {
			if re.MatchString(strings.ToLower(h)) && r.Script != hosts[h] {
				hit = append(hit, h)
			}
		}
		if len(hit) == 0 {
			continue
		}
		script := r.Script
		if script == "" {
			script = "(none: Workers disabled)"
		}
		lines = append(lines, fmt.Sprintf("conflict: route %s, pattern %s, Worker %s, takes over %s", r.ID, r.Pattern, script, strings.Join(hit, ", ")),
			fmt.Sprintf("    delete route %s in the dashboard (%s > Workers Routes), or: curl -X DELETE -H \"Authorization: Bearer $TOKEN\" %s/client/v4/zones/%s/workers/routes/%s",
				r.ID, cfg.Zone, cloudflareOrigin, st.ZoneID, r.ID))
	}
	if len(lines) > 0 {
		return fail(lines...)
	}
	return pass(fmt.Sprintf("%d route(s), none on a catalog hostname", len(routes)))
}

// Plan and apply. Apply never touches DNS, Zero Trust or the zone.

type cfActionKind string

const (
	createTunnel cfActionKind = "create-tunnel"
	putIngress   cfActionKind = "put-ingress"
)

type cfAction struct {
	Kind   cfActionKind
	Desc   string
	Detail []string
}

func planCloudflare(cfg cfConfig, st cfState) ([]cfAction, error) {
	var rules []string
	for _, r := range cfg.Tunnel.Ingress {
		rules = append(rules, fmtRule(r))
	}
	switch len(st.Tunnels) {
	case 0:
		return []cfAction{
			{createTunnel, fmt.Sprintf("create remotely managed tunnel %s", cfg.Tunnel.Name), nil},
			{putIngress, "put the ingress on the new tunnel", rules},
		}, nil
	case 1:
		t := st.Tunnels[0]
		if !t.remote() {
			return nil, fmt.Errorf("tunnel %s (%s) is managed locally; delete it so apply can create a remotely managed one", cfg.Tunnel.Name, t.ID)
		}
		if slices.Equal(cfg.Tunnel.Ingress, st.Ingress) {
			return nil, nil
		}
		return []cfAction{{putIngress, "put the ingress on tunnel " + t.ID, ingressDiff(cfg.Tunnel.Ingress, st.Ingress)}}, nil
	}
	return nil, fmt.Errorf("%d tunnels are named %s; delete the extras first (Zero Trust dashboard > Networks > Tunnels)", len(st.Tunnels), cfg.Tunnel.Name)
}

func executeCloudflare(c *cfClient, cfg cfConfig, st cfState, actions []cfAction) error {
	tunnelID := ""
	if len(st.Tunnels) == 1 {
		tunnelID = st.Tunnels[0].ID
	}
	for _, a := range actions {
		switch a.Kind {
		case createTunnel:
			// The result also carries the tunnel's token, which is deliberately not decoded.
			var created struct {
				ID string `json:"id"`
			}
			if err := c.do(http.MethodPost, c.account("/cfd_tunnel"), nil, map[string]string{"name": cfg.Tunnel.Name, "config_src": "cloudflare"}, &created); err != nil {
				return fmt.Errorf("create tunnel: %w", err)
			}
			if created.ID == "" {
				return errors.New("Cloudflare returned no tunnel id; check the Zero Trust dashboard > Networks > Tunnels for " + cfg.Tunnel.Name)
			}
			tunnelID = created.ID
			okf("Created tunnel %s (%s).", cfg.Tunnel.Name, tunnelID)
		case putIngress:
			body := map[string]any{"config": map[string]any{"ingress": cfg.Tunnel.Ingress}}
			if err := c.do(http.MethodPut, c.account("/cfd_tunnel/"+tunnelID+"/configurations"), nil, body, nil); err != nil {
				return fmt.Errorf("put the ingress: %w", err)
			}
			okf("Ingress set on tunnel %s.", tunnelID)
		}
	}
	return nil
}

// Commands.

// What each command needs from its token. DNS Read and the rest are zone-scoped to cloudflare.yaml's zone.
var (
	cloudflareCheckNeeds = needs(permZoneRead, permZeroTrustRead, permTunnelRead, permDNSRead, permWorkersRoutesRead, permAppsRead)
	cloudflareApplyNeeds = append(slices.Clone(cloudflareCheckNeeds), need{perm: permTunnelWrite})
)

func cmdCloudflareCheck(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	c, err := askToken("cloudflare-check", cloudflareCheckNeeds)
	if err != nil {
		return err
	}
	cfg := c.cfg
	cat, err := loadCatalog(cfg.Zone)
	if err != nil {
		return err
	}
	st, err := readCloudflareState(c, cfg)
	if err != nil {
		return err
	}
	if failed := printChecks(checkCloudflare(cfg, st, cat.hosts())); failed > 0 {
		return exitCode(1)
	}
	return nil
}

func printChecks(rs []checkResult) (failed int) {
	for _, r := range rs {
		printCheck(r.label, r.result)
		if !r.ok {
			failed++
		}
	}
	fmt.Printf("\n%d passed, %d failed\n", len(rs)-failed, failed)
	return failed
}

func cmdCloudflareApply(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	c, err := askToken("cloudflare-apply", cloudflareApplyNeeds)
	if err != nil {
		return err
	}
	cfg := c.cfg
	cat, err := loadCatalog(cfg.Zone)
	if err != nil {
		return err
	}
	st, err := readCloudflareState(c, cfg)
	if err != nil {
		return err
	}
	actions, err := planCloudflare(cfg, st)
	if err != nil {
		return err
	}
	if len(actions) == 0 {
		okf("Nothing to change: tunnel %s and its ingress match %s.", cfg.Tunnel.Name, cloudflareFile)
		return nil
	}
	logf("Plan for zone %s", cfg.Zone)
	for _, a := range actions {
		fmt.Fprintf(os.Stderr, "  %s: %s\n", a.Kind, a.Desc)
		for _, d := range a.Detail {
			fmt.Fprintf(os.Stderr, "      %s\n", d)
		}
	}
	if err := confirm("apply", "Apply the plan above?", o.yes); err != nil {
		return err
	}
	if err := executeCloudflare(c, cfg, st, actions); err != nil {
		return err
	}

	st, err = readCloudflareState(c, cfg)
	if err != nil {
		return err
	}
	failed := printChecks(checkCloudflare(cfg, st, cat.hosts()))
	left, err := planCloudflare(cfg, st)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return errors.New("the tunnel still differs from " + cloudflareFile + " after applying")
	}
	okf("Applied.")
	if failed > 0 {
		infof("Apply manages only the tunnel and its ingress. Zero Trust and DNS FAILs above are yours to fix.")
	}
	return nil
}
