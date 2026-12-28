package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"
)

// What app-add and worker-secrets do to Cloudflare: Workers scripts, their custom domains and
// secrets, the redirect behind a www record, the record of an API hostname, and deploy tokens.

// placeholderWorker answers until the first real deploy. Its code is never put over an existing Worker's.
const placeholderWorker = `export default {
  fetch() {
    return new Response("not deployed yet", { status: 503 });
  },
};
`

const (
	workerCompatibilityDate = "2026-12-01"
	redirectRecordComment   = "redirect, managed by infra app-add"
	workersEditorKeyPrefix  = "com.cloudflare.edge.worker.script."
)

// findScript returns the tag of the Workers script, and whether it exists.
func (c *cfClient) findScript(name string) (tag string, found bool, err error) {
	tags, err := c.scriptTags()
	if err != nil {
		return "", false, err
	}
	tag, found = tags[name]
	return tag, found, nil
}

// createPlaceholder uploads the placeholder module as a new Worker and returns its tag.
func (c *cfClient) createPlaceholder(name string) (string, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	meta, _ := json.Marshal(map[string]string{"main_module": "index.js", "compatibility_date": workerCompatibilityDate})
	h := textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="metadata"`)
	h.Set("Content-Type", "application/json")
	part, _ := mw.CreatePart(h)
	part.Write(meta)
	h = textproto.MIMEHeader{}
	h.Set("Content-Disposition", `form-data; name="index.js"; filename="index.js"`)
	h.Set("Content-Type", "application/javascript+module")
	part, _ = mw.CreatePart(h)
	part.Write([]byte(placeholderWorker))
	if err := mw.Close(); err != nil {
		return "", err
	}
	env, err := c.callRaw(http.MethodPut, c.account("/workers/scripts/"+name), nil, &body, mw.FormDataContentType())
	if err != nil {
		return "", fmt.Errorf("create Worker %s: %w", name, err)
	}
	var res struct {
		Tag string `json:"tag"`
	}
	json.Unmarshal(env.Result, &res)
	if res.Tag != "" {
		return res.Tag, nil
	}
	tag, found, err := c.findScript(name)
	if err != nil || !found || tag == "" {
		return "", fmt.Errorf("Worker %s was created, but Cloudflare gave no tag for it (%v)", name, or(errString(err), "not listed"))
	}
	return tag, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ensureWorker returns the Worker's tag, creating the Worker first if it is missing.
func (c *cfClient) ensureWorker(name string) (tag string, created bool, err error) {
	tag, found, err := c.findScript(name)
	if err != nil {
		return "", false, err
	}
	if found && tag != "" {
		return tag, false, nil
	}
	if found {
		return "", false, fmt.Errorf("Cloudflare lists Worker %s without a tag", name)
	}
	tag, err = c.createPlaceholder(name)
	return tag, err == nil, err
}

// Custom domains.

type workerDomain struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Service     string `json:"service"`
	ZoneID      string `json:"zone_id"`
	Environment string `json:"environment"`
}

// ensureDomains attaches each hostname to the Worker as a custom domain. A hostname already on
// this Worker is left alone, and one on another Worker is an error: it is never taken over.
func (c *cfClient) ensureDomains(a app, zoneID string) (attached []string, err error) {
	live, err := listAll[workerDomain](c, c.account("/workers/domains"), nil)
	if err != nil {
		return nil, fmt.Errorf("list the Workers custom domains: %w", err)
	}
	for _, host := range a.Domains {
		if i := slices.IndexFunc(live, func(d workerDomain) bool { return strings.EqualFold(d.Hostname, host) }); i >= 0 {
			if live[i].Service != a.Worker {
				return attached, fmt.Errorf("%s is already a custom domain of Worker %s, not %s. Detach it there first", host, live[i].Service, a.Worker)
			}
			continue
		}
		body := map[string]any{"hostname": host, "service": a.Worker, "zone_id": zoneID, "environment": "production"}
		if err := c.do(http.MethodPut, c.account("/workers/domains"), nil, body, nil); err != nil {
			return attached, fmt.Errorf("attach %s to Worker %s: %w", host, a.Worker, err)
		}
		attached = append(attached, host)
	}
	return attached, nil
}

// Redirects.

func (c *cfClient) dnsRecordsAt(zoneID, host string) ([]liveRecord, error) {
	live, err := listAll[liveRecord](c, "/zones/"+zoneID+"/dns_records", url.Values{"name": {host}})
	if err != nil {
		return nil, fmt.Errorf("list the DNS records of %s: %w", host, err)
	}
	return slices.DeleteFunc(live, func(r liveRecord) bool { return !strings.EqualFold(r.Name, host) }), nil
}

// ensureRedirectRecord makes sure a proxied DNS record exists at host, so requests reach
// Cloudflare's edge, where the redirect rule answers them before any Worker runs.
func (c *cfClient) ensureRedirectRecord(zoneID, host string) (created bool, err error) {
	live, err := c.dnsRecordsAt(zoneID, host)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(live, func(r liveRecord) bool { return r.Proxied }) {
		return false, nil
	}
	if len(live) > 0 {
		return false, fmt.Errorf("%s has a DNS record that is not proxied (%s), so Cloudflare never sees its requests. Proxy it in the dashboard or delete it, then rerun", host, live[0].dnsRecord)
	}
	body := map[string]any{"type": "AAAA", "name": host, "content": "100::", "proxied": true, "ttl": 1, "comment": redirectRecordComment}
	if err := c.do(http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, body, nil); err != nil {
		return false, fmt.Errorf("create the DNS record for %s: %w", host, err)
	}
	return true, nil
}

const apiRecordComment = "API behind the tunnel, managed by infra app-add"

func (c *cfClient) ensureAPIRecord(zoneID, host string) (created bool, err error) {
	t, err := findTunnel(c, c.cfg.Tunnel.Name)
	if err != nil {
		return false, err
	}
	want := dnsRecord{Type: "CNAME", Name: host, Content: t.ID + ".cfargotunnel.com", Proxied: true}
	live, err := c.dnsRecordsAt(zoneID, host)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(live, func(r liveRecord) bool { return want.matches(r.dnsRecord) }) {
		return false, nil
	}
	if len(live) > 0 {
		return false, fmt.Errorf("%s already has a DNS record (%s), but it must be the %s. Nothing was changed there: fix or delete it in the dashboard, then rerun", host, live[0].dnsRecord, want)
	}
	body := map[string]any{"type": want.Type, "name": host, "content": want.Content, "proxied": true, "ttl": 1, "comment": apiRecordComment}
	if err := c.do(http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, body, nil); err != nil {
		return false, fmt.Errorf("create the DNS record for %s: %w", host, err)
	}
	return true, nil
}

const redirectPhase = "http_request_dynamic_redirect"

func redirectRefPrefix(appName string) string { return "infra-redirect-" + appName + "-" }

// redirectRule is the Single Redirect rule for one catalog redirect: 301 to the target host,
// keeping the path and the query string.
func redirectRule(appName string, r redirect) map[string]any {
	return map[string]any{
		"ref":         redirectRefPrefix(appName) + r.From,
		"description": fmt.Sprintf("redirect %s to %s, managed by infra app-add %s", r.From, r.To, appName),
		"expression":  fmt.Sprintf(`(http.host eq %q)`, r.From),
		"action":      "redirect",
		"action_parameters": map[string]any{"from_value": map[string]any{
			"status_code":           301,
			"target_url":            map[string]any{"expression": fmt.Sprintf(`concat("https://%s", http.request.uri.path)`, r.To)},
			"preserve_query_string": true,
		}},
		"enabled": true,
	}
}

// jsonValue round-trips v through JSON so it compares equal to a decoded API result.
func jsonValue(v any) any {
	b, _ := json.Marshal(v)
	var out any
	json.Unmarshal(b, &out)
	return out
}

// sameRule compares the fields infra sets, ignoring what Cloudflare adds (id, version, last_updated).
func sameRule(have, want map[string]any) bool {
	for _, k := range []string{"ref", "description", "expression", "action", "action_parameters", "enabled"} {
		if !reflect.DeepEqual(have[k], jsonValue(want[k])) {
			return false
		}
	}
	return true
}

// ensureRedirectRules makes the zone's redirect ruleset hold this app's rules. The PUT replaces the
// whole list, so it reads first and changes only the rules whose ref is this app's: every other rule goes back as it came.
func (c *cfClient) ensureRedirectRules(a app, zoneID string) (changed bool, err error) {
	path := "/zones/" + zoneID + "/rulesets/phases/" + redirectPhase + "/entrypoint"
	var set struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := c.get(path, nil, &set); err != nil && !isNotFound(err) {
		return false, fmt.Errorf("read the zone's redirect rules: %w", err)
	}
	want := map[string]map[string]any{}
	var order []string
	for _, r := range a.Redirects {
		rule := redirectRule(a.Name, r)
		want[rule["ref"].(string)] = rule
		order = append(order, rule["ref"].(string))
	}
	rules := []map[string]any{}
	placed := map[string]bool{}
	for _, have := range set.Rules {
		ref, _ := have["ref"].(string)
		if !strings.HasPrefix(ref, redirectRefPrefix(a.Name)) {
			rules = append(rules, have)
			continue
		}
		rule, wanted := want[ref]
		switch {
		case !wanted: // a redirect the catalog no longer has
			changed = true
		case placed[ref]: // a duplicate
			changed = true
		default:
			placed[ref] = true
			if !sameRule(have, rule) {
				changed = true
			}
			if id, ok := have["id"]; ok {
				rule["id"] = id
			}
			rules = append(rules, rule)
		}
	}
	for _, ref := range order {
		if !placed[ref] {
			rules = append(rules, want[ref])
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	for _, r := range rules {
		delete(r, "version")
		delete(r, "last_updated")
	}
	if err := c.do(http.MethodPut, path, nil, map[string]any{"rules": rules}, nil); err != nil {
		return false, fmt.Errorf("write the zone's redirect rules: %w", err)
	}
	return true, nil
}

// Worker secrets.

func (c *cfClient) secretsPath(worker string) string {
	return c.account("/workers/scripts/" + worker + "/secrets")
}

// workerSecretNames lists the names of the Worker's secrets. Cloudflare never returns values.
func (c *cfClient) workerSecretNames(worker string) ([]string, error) {
	var items []struct {
		Name string `json:"name"`
	}
	if err := c.get(c.secretsPath(worker), nil, &items); err != nil {
		if isNotFound(err) {
			return nil, fmt.Errorf("Worker %s does not exist yet. Run: infra app-add: %w", worker, err)
		}
		return nil, fmt.Errorf("list the secrets of Worker %s: %w", worker, err)
	}
	names := make([]string, len(items))
	for i, it := range items {
		names[i] = it.Name
	}
	slices.Sort(names)
	return names, nil
}

func (c *cfClient) putWorkerSecret(worker, key, value string) error {
	body := map[string]string{"name": key, "text": value, "type": "secret_text"}
	if err := c.do(http.MethodPut, c.secretsPath(worker), nil, body, nil); err != nil {
		return fmt.Errorf("set secret %s on Worker %s: %w", key, worker, err)
	}
	return nil
}

func (c *cfClient) deleteWorkerSecret(worker, key string) error {
	return c.delete(c.secretsPath(worker) + "/" + url.PathEscape(key))
}

// Deploy tokens.

// deployTokenSettle is how long Cloudflare gets to start honouring a new token. A variable so tests do not wait.
var (
	deployTokenSettle   = 2 * time.Second
	deployTokenAttempts = 5
)

type cfToken struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func deployTokenName(app string, day time.Time) string {
	return "deploy:" + app + ":" + day.UTC().Format("2006-01-02")
}

// mintDeployToken creates a token that can edit the one Worker. The resource is keyed by the
// Worker's tag: a name-keyed token is accepted but grants nothing. The value comes back only here.
func (c *cfClient) mintDeployToken(name, tag string) (id, value string, err error) {
	group, ok := c.groupID(permIndividualWorkers)
	if !ok {
		return "", "", fmt.Errorf("Cloudflare has no permission group %q", permIndividualWorkers.name)
	}
	body := map[string]any{"name": name, "policies": []map[string]any{{
		"effect":            "allow",
		"permission_groups": []map[string]string{{"id": group}},
		"resources": map[string]any{
			"com.cloudflare.api.account." + c.accountID: map[string]any{workersEditorKeyPrefix + tag: "*"},
		},
	}}}
	var res struct {
		ID    string `json:"id"`
		Value string `json:"value"`
	}
	if err := c.do(http.MethodPost, c.account("/tokens"), nil, body, &res); err != nil {
		return "", "", fmt.Errorf("create token %s: %w", name, err)
	}
	if res.ID == "" || res.Value == "" {
		if res.ID != "" {
			c.revokeToken(res.ID)
		}
		return "", "", errors.New("Cloudflare created the token without an id or a value")
	}
	return res.ID, res.Value, nil
}

// revokeToken deletes a token by ID.
func (c *cfClient) revokeToken(id string) error { return c.delete(c.account("/tokens/" + id)) }

// deployTokenWorks proves the token can reach its Worker, with the token itself.
func (c *cfClient) deployTokenWorks(value, worker string) error {
	own := newCFClient(value, c.cfg)
	own.http = c.http
	var err error
	for i := 0; i < deployTokenAttempts; i++ {
		if i > 0 {
			time.Sleep(deployTokenSettle)
		}
		if err = own.get(own.account("/workers/scripts/"+worker+"/settings"), nil, nil); err == nil {
			return nil
		}
		var f *apiFailure
		if !errors.As(err, &f) || (f.status != http.StatusUnauthorized && f.status != http.StatusForbidden) {
			break
		}
	}
	return err
}

// staleDeployTokens lists the account's deploy tokens for the app other than keep.
func (c *cfClient) staleDeployTokens(app, keep string) ([]cfToken, error) {
	all, err := listAll[cfToken](c, c.account("/tokens"), nil)
	if err != nil {
		return nil, fmt.Errorf("list the account's tokens: %w", err)
	}
	var out []cfToken
	for _, t := range all {
		if strings.HasPrefix(t.Name, "deploy:"+app+":") && t.ID != keep {
			out = append(out, t)
		}
	}
	return out, nil
}
