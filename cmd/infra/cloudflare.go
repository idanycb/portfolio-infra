package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// cloudflare.yaml declares what the laptop owns in Cloudflare: the tunnel, its
// ingress and the DNS records that are not an app's. cloudflare-check compares
// it with the live account, cloudflare-apply reconciles the tunnel. Everything
// goes through the logged-in cf CLI, so no API token is involved.

const cloudflareFile = "cloudflare.yaml"

// cfConfig is cloudflare.yaml. The account ID is derived from the zone.
type cfConfig struct {
	Zone   string      `yaml:"zone"`
	Tunnel tunnelSpec  `yaml:"tunnel"`
	DNS    []dnsRecord `yaml:"dns"` // records that are not an app's (mail etc.)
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

func (c cfConfig) validate() error {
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
	ZoneID, AccountID, ZoneStatus string
	ZeroTrust                     bool       // false when cf reports access.api.error.not_enabled
	Tunnels                       []cfTunnel // non-deleted cfd_tunnels with the configured name
	Ingress                       []ingressRule
	DNS                           []liveRecord
}

type cfTunnel struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	ConfigSrc    string  `json:"config_src"`
	RemoteConfig *bool   `json:"remote_config"`
	DeletedAt    *string `json:"deleted_at"`
}

// remote is false only when cf says the tunnel is configured locally.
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

// cloudflareFoundation looks up the zone, its account and the one tunnel named in cloudflare.yaml.
func cloudflareFoundation() (foundation, error) {
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return foundation{}, err
	}
	z, err := lookupZone(cfCLI{}, cfg.Zone)
	if err != nil {
		return foundation{}, err
	}
	tunnels, err := listTunnels(cfCLI{accountID: z.Account.ID}, cfg.Tunnel.Name)
	if err != nil {
		return foundation{}, err
	}
	if len(tunnels) != 1 {
		return foundation{}, fmt.Errorf("want exactly one tunnel named %q in the account, found %d; run infra cloudflare-apply", cfg.Tunnel.Name, len(tunnels))
	}
	return foundation{AccountID: z.Account.ID, ZoneID: z.ID, ZoneName: z.Name, TunnelID: tunnels[0].ID}, nil
}

// cloudflareTunnelToken returns the token cloudflared runs with. It is a secret: never print it.
func cloudflareTunnelToken() (string, error) {
	f, err := cloudflareFoundation()
	if err != nil {
		return "", err
	}
	out, err := cfCLI{accountID: f.AccountID}.run("tunnels", "token", "get", f.TunnelID)
	if err != nil {
		return "", fmt.Errorf("read the tunnel token: %w", err)
	}
	return parseTunnelToken(out)
}

// parseTunnelToken accepts the token raw, as a JSON string, or as a result object.
func parseTunnelToken(out string) (string, error) {
	out = strings.TrimSpace(out)
	var wrapped struct {
		Result string `json:"result"`
	}
	var quoted string
	switch {
	case json.Unmarshal([]byte(out), &quoted) == nil:
		out = quoted
	case json.Unmarshal([]byte(out), &wrapped) == nil:
		out = wrapped.Result
	}
	if out == "" {
		return "", errors.New("cf returned an empty tunnel token")
	}
	return out, nil
}

// cfCLI runs the logged-in cf CLI. An empty accountID is for account-independent calls such as the zone lookup.
type cfCLI struct{ accountID string }

func (c cfCLI) run(args ...string) (string, error) {
	cmd := exec.Command("cf", args...)
	cmd.Env = append(os.Environ(), "CF_QUIET=1")
	if c.accountID != "" {
		cmd.Env = append(cmd.Env, "CLOUDFLARE_ACCOUNT_ID="+c.accountID)
	}
	return output(cmd)
}

// cf prints the API's result field as JSON; list endpoints may still wrap it.
func (c cfCLI) decode(into any, args ...string) error {
	out, err := c.run(args...)
	if err != nil {
		return err
	}
	data := []byte(out)
	var wrapped struct {
		Result json.RawMessage `json:"result"`
	}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) && json.Unmarshal(data, &wrapped) == nil && len(wrapped.Result) > 0 {
		data = wrapped.Result
	}
	if err := json.Unmarshal(data, into); err != nil {
		return fmt.Errorf("unexpected output from cf %s: %w", strings.Join(args[:min(3, len(args))], " "), err)
	}
	return nil
}

func lookupZone(cf cfCLI, name string) (cfZone, error) {
	var zones []cfZone
	if err := cf.decode(&zones, "zones", "list", "--name", name); err != nil {
		return cfZone{}, fmt.Errorf("look up zone %s (cf auth login?): %w", name, err)
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) {
			return z, nil
		}
	}
	return cfZone{}, fmt.Errorf("zone %s is not visible to the cf login", name)
}

func listTunnels(cf cfCLI, name string) ([]cfTunnel, error) {
	var all []cfTunnel
	if err := cf.decode(&all, "tunnels", "list", "--name", name, "--is-deleted=false", "--tun-types", "cfd_tunnel"); err != nil {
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

func readCloudflareState(cfg cfConfig) (cfState, error) {
	var st cfState
	z, err := lookupZone(cfCLI{}, cfg.Zone)
	if err != nil {
		return st, err
	}
	st.ZoneID, st.AccountID, st.ZoneStatus = z.ID, z.Account.ID, z.Status
	cf := cfCLI{accountID: st.AccountID}

	if _, err := cf.run("zero-trust", "organization", "get"); err == nil {
		st.ZeroTrust = true
	} else if !strings.Contains(err.Error(), "access.api.error.not_enabled") {
		return st, fmt.Errorf("read the Zero Trust organization: %w", err)
	}

	if st.Tunnels, err = listTunnels(cf, cfg.Tunnel.Name); err != nil {
		return st, err
	}
	if len(st.Tunnels) == 1 && st.Tunnels[0].remote() {
		var conf struct {
			Config struct {
				Ingress []ingressRule `json:"ingress"`
			} `json:"config"`
		}
		if err := cf.decode(&conf, "tunnels", "config", "get", st.Tunnels[0].ID); err != nil {
			return st, fmt.Errorf("read the tunnel's ingress: %w", err)
		}
		st.Ingress = conf.Config.Ingress
	}

	if err := cf.decode(&st.DNS, "dns", "records", "list", "--zone", st.ZoneID, "--per-page", "1000"); err != nil {
		return st, fmt.Errorf("list DNS records: %w", err)
	}
	return st, nil
}

// Checks: pure functions of (config, state).

type checkResult struct {
	label string
	result
}

func checkCloudflare(cfg cfConfig, st cfState) []checkResult {
	return []checkResult{
		{fmt.Sprintf("zone: %s is active", cfg.Zone), checkZone(cfg, st)},
		{"zero trust: Access is enabled", checkZeroTrust(st)},
		{fmt.Sprintf("tunnel: exactly one remotely managed tunnel named %s", cfg.Tunnel.Name), checkTunnel(cfg, st)},
		{"tunnel: ingress matches " + cloudflareFile, checkIngress(cfg, st)},
		{"dns: every record is declared in " + cloudflareFile + " or is an app CNAME to the tunnel, and every declared record exists", checkDNS(cfg, st)},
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

func checkDNS(cfg cfConfig, st cfState) result {
	owned := map[string]bool{} // targets of the app CNAMEs that may point at the tunnel
	for _, t := range st.Tunnels {
		owned[t.ID+".cfargotunnel.com"] = true
	}
	live := slices.Clone(st.DNS)
	slices.SortFunc(live, func(a, b liveRecord) int {
		return cmp.Or(compareRecords(a.dnsRecord, b.dnsRecord), strings.Compare(a.ID, b.ID))
	})

	var lines, apps []string
	for _, r := range live {
		switch {
		case slices.ContainsFunc(cfg.DNS, func(d dnsRecord) bool { return d.matches(r.dnsRecord) }):
		case strings.EqualFold(r.Type, "CNAME") && r.Proxied && owned[normContent("CNAME", r.Content)]:
			apps = append(apps, strings.ToLower(r.Name))
		default:
			lines = append(lines, "unexpected: "+r.dnsRecord.String(),
				fmt.Sprintf("    cf dns records delete %s --zone %s --force", r.ID, cfg.Zone))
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
	if len(apps) > 0 {
		out = append(out, fmt.Sprintf("%d app CNAME(s) to the tunnel: %s", len(apps), strings.Join(apps, ", ")))
	}
	return pass(out...)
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
	return nil, fmt.Errorf("%d tunnels are named %s; delete the extras first (cf tunnels list --name %s --is-deleted=false)", len(st.Tunnels), cfg.Tunnel.Name, cfg.Tunnel.Name)
}

func executeCloudflare(cfg cfConfig, st cfState, actions []cfAction) error {
	cf := cfCLI{accountID: st.AccountID}
	tunnelID := ""
	if len(st.Tunnels) == 1 {
		tunnelID = st.Tunnels[0].ID
	}
	for _, a := range actions {
		switch a.Kind {
		case createTunnel:
			body, _ := json.Marshal(map[string]string{"name": cfg.Tunnel.Name, "config_src": "cloudflare"})
			var created struct {
				ID string `json:"id"`
			}
			if err := cf.decode(&created, "tunnels", "create", "--body", string(body)); err != nil {
				return fmt.Errorf("create tunnel: %w", err)
			}
			if created.ID == "" {
				return errors.New("cf returned no tunnel id; check: cf tunnels list --name " + cfg.Tunnel.Name)
			}
			tunnelID = created.ID
			okf("Created tunnel %s (%s).", cfg.Tunnel.Name, tunnelID)
		case putIngress:
			body, _ := json.Marshal(map[string]any{"config": map[string]any{"ingress": cfg.Tunnel.Ingress}})
			if _, err := cf.run("tunnels", "config", "update", tunnelID, "--body", string(body)); err != nil {
				return fmt.Errorf("put the ingress: %w", err)
			}
			okf("Ingress set on tunnel %s.", tunnelID)
		}
	}
	return nil
}

// Commands.

func laptopOnly() error {
	if inCI() {
		return errors.New("refusing to run in CI: Cloudflare is managed from the laptop with the logged-in cf CLI")
	}
	return requireCmd("cf")
}

func cmdCloudflareCheck(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := laptopOnly(); err != nil {
		return err
	}
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return err
	}
	st, err := readCloudflareState(cfg)
	if err != nil {
		return err
	}
	if failed := printChecks(checkCloudflare(cfg, st)); failed > 0 {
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
	if err := laptopOnly(); err != nil {
		return err
	}
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return err
	}
	st, err := readCloudflareState(cfg)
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
	if err := executeCloudflare(cfg, st, actions); err != nil {
		return err
	}

	st, err = readCloudflareState(cfg)
	if err != nil {
		return err
	}
	failed := printChecks(checkCloudflare(cfg, st))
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
