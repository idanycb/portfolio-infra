package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

// The Cloudflare API client and the per-run API token behind it. No Cloudflare
// credential persists on the laptop: every command asks for a short-lived
// account-owned token at a hidden prompt, checks that the token's own policy
// holds exactly what the command needs, and drops it when the command ends.

const cloudflareOrigin = "https://api.cloudflare.com"

// cloudflareAPI is the Cloudflare API's origin. A variable so tests can point it at httptest.
var cloudflareAPI = cloudflareOrigin

// pageSize is the per_page of paginated lists. A variable so tests can force several pages.
var pageSize = 100

// The API's envelope, parsed once at the boundary.

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo resultInfo      `json:"result_info"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type resultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// apiFailure is a call that did not succeed. It never contains the token.
type apiFailure struct {
	method, path string
	status       int // HTTP status; 0 when the request never got an answer
	errs         []apiError
	detail       string // set when there is no envelope to read
}

func (e *apiFailure) Error() string {
	var parts []string
	if e.status != 0 {
		parts = append(parts, fmt.Sprintf("%d %s", e.status, http.StatusText(e.status)))
	}
	for _, x := range e.errs {
		parts = append(parts, fmt.Sprintf("[%d] %s", x.Code, x.Message))
	}
	if e.detail != "" {
		parts = append(parts, e.detail)
	}
	return fmt.Sprintf("%s %s: %s", e.method, e.path, strings.Join(parts, ": "))
}

// has reports whether the API answered with this error code.
func (e *apiFailure) has(code int) bool {
	return slices.ContainsFunc(e.errs, func(x apiError) bool { return x.Code == code })
}

func hasMessage(err error, substr string) bool {
	var f *apiFailure
	return errors.As(err, &f) && slices.ContainsFunc(f.errs, func(x apiError) bool { return strings.Contains(x.Message, substr) })
}

func isNotFound(err error) bool {
	var f *apiFailure
	return errors.As(err, &f) && f.status == http.StatusNotFound
}

func isForbidden(err error) bool {
	var f *apiFailure
	return errors.As(err, &f) && f.status == http.StatusForbidden
}

// cfClient talks to the Cloudflare API on behalf of one account with one token.
type cfClient struct {
	token     string // never printed, logged, or put in argv or env
	accountID string
	cfg       cfConfig // cloudflare.yaml, which the token was checked against
	http      *http.Client
	zones     map[string]cfZone // by lower-case name
}

func newCFClient(token string, cfg cfConfig) *cfClient {
	return &cfClient{token: token, accountID: cfg.AccountID, cfg: cfg, http: &http.Client{Timeout: 30 * time.Second}, zones: map[string]cfZone{}}
}

// String and GoString keep a stray %v or %+v from printing the token.
func (c *cfClient) String() string   { return "Cloudflare client for account " + c.accountID }
func (c *cfClient) GoString() string { return c.String() }

func (c *cfClient) scrub(s string) string {
	if c.token == "" {
		return s
	}
	return strings.ReplaceAll(s, c.token, "[token]")
}

func (c *cfClient) account(path string) string { return "/accounts/" + c.accountID + path }

// call makes one request and returns the successful envelope. Any other outcome is an *apiFailure.
func (c *cfClient) call(method, path string, query url.Values, body any) (envelope, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return envelope{}, err
		}
		reader = bytes.NewReader(b)
	}
	u := strings.TrimRight(cloudflareAPI, "/") + "/client/v4" + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequest(method, u, reader)
	if err != nil {
		return envelope{}, &apiFailure{method: method, path: path, detail: c.scrub(err.Error())}
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// A *url.Error repeats the URL; its inner error says what went wrong.
		if inner := errors.Unwrap(err); inner != nil {
			err = inner
		}
		return envelope{}, &apiFailure{method: method, path: path, detail: c.scrub(err.Error())}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, &apiFailure{method: method, path: path, status: resp.StatusCode, detail: "not a Cloudflare API response"}
	}
	if resp.StatusCode/100 != 2 || !env.Success {
		f := &apiFailure{method: method, path: path, status: resp.StatusCode, errs: env.Errors}
		for i := range f.errs {
			f.errs[i].Message = c.scrub(f.errs[i].Message)
		}
		if len(f.errs) == 0 {
			f.detail = "no error given"
		}
		return env, f
	}
	return env, nil
}

// do makes a request and decodes its result into into, which may be nil.
func (c *cfClient) do(method, path string, query url.Values, body, into any) error {
	env, err := c.call(method, path, query, body)
	if err != nil {
		return err
	}
	if into == nil || len(env.Result) == 0 || string(env.Result) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Result, into); err != nil {
		return fmt.Errorf("%s %s: unexpected result: %w", method, path, err)
	}
	return nil
}

func (c *cfClient) get(path string, query url.Values, into any) error {
	return c.do(http.MethodGet, path, query, nil, into)
}

// delete treats an object that is already gone as deleted, so cleanups can be rerun.
func (c *cfClient) delete(path string) error {
	if err := c.do(http.MethodDelete, path, nil, nil, nil); err != nil && !isNotFound(err) {
		return err
	}
	return nil
}

// listAll reads every page of a list endpoint.
func listAll[T any](c *cfClient, path string, query url.Values) ([]T, error) {
	var all []T
	for page := 1; page <= 1000; page++ {
		q := url.Values{}
		for k, v := range query {
			q[k] = v
		}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(pageSize))
		env, err := c.call(http.MethodGet, path, q, nil)
		if err != nil {
			return nil, err
		}
		var items []T
		if len(env.Result) > 0 && string(env.Result) != "null" {
			if err := json.Unmarshal(env.Result, &items); err != nil {
				return nil, fmt.Errorf("GET %s: unexpected result: %w", path, err)
			}
		}
		all = append(all, items...)
		if len(items) == 0 || page >= env.ResultInfo.TotalPages {
			return all, nil
		}
	}
	return nil, fmt.Errorf("GET %s: more than 1000 pages", path)
}

// Permissions.

type scopeKind int

const (
	accountScope      scopeKind = iota // the whole account
	zoneScope                          // the zone named in cloudflare.yaml
	workerScriptScope                  // one Workers script
)

func (k scopeKind) String() string {
	return [...]string{"account", "zone", "worker script"}[k]
}

// permission is a Cloudflare API token permission group. The name is its identity;
// the id, when known, only rescues a group Cloudflare renamed.
type permission struct {
	name, id string
	scope    scopeKind
}

// The permission groups the commands use, in one table. The ids were measured on the
// account; an empty id is a name not yet confirmed live, so a wrong name is a one-line fix here.
var (
	permTokensRead        = permission{"Account API Tokens Read", "eb56a6953c034b9d97dd838155666f06", accountScope}
	permTokensWrite       = permission{"Account API Tokens Write", "5bc3f8b21c554832afc660159ab75fa4", accountScope}
	permWorkersAdmin      = permission{"Workers Admin", "98d78cd2433d4c3687191bc0244ef948", accountScope}
	permWorkersScripts    = permission{"Workers Scripts Write", "e086da7e2179491d91ee5f35b3ca210a", accountScope}
	permIndividualWorkers = permission{"Individual Workers Editor", "7e79ec33834341f28dd431ab73884400", workerScriptScope}
	permDNSRead           = permission{"DNS Read", "82e64a83756745bbbb1c9c2701bf816b", zoneScope}
	permDNSWrite          = permission{"DNS Write", "4755a26eedb94da69e1066d98aa820be", zoneScope}
	permWorkersRoutes     = permission{"Workers Routes Write", "28f4b596e7d643029c524985477ae49a", zoneScope}
	permRedirectsWrite    = permission{"Dynamic URL Redirects Write", "74e1036f577a48528b78d2413b40538d", zoneScope}

	permZoneRead       = permission{"Zone Read", "", zoneScope}
	permTunnelRead     = permission{"Cloudflare Tunnel Read", "", accountScope}
	permTunnelWrite    = permission{"Cloudflare Tunnel Write", "", accountScope}
	permZeroTrustRead  = permission{"Zero Trust Read", "", accountScope}
	permAppsRead       = permission{"Access: Apps and Policies Read", "", accountScope}
	permAppsWrite      = permission{"Access: Apps and Policies Write", "", accountScope}
	permSvcTokensRead  = permission{"Access: Service Tokens Read", "", accountScope}
	permSvcTokensWrite = permission{"Access: Service Tokens Write", "", accountScope}
)

// need is one permission a command requires. target names the Workers script of a workerScriptScope
// permission; the zone is always the one in cloudflare.yaml, the account the one in its account_id.
type need struct {
	perm   permission
	target string
}

func needs(perms ...permission) []need {
	out := make([]need, len(perms))
	for i, p := range perms {
		out[i] = need{perm: p}
	}
	return out
}

func (n need) describe(zone string) string {
	switch n.perm.scope {
	case zoneScope:
		return n.perm.name + " (zone " + zone + ")"
	case workerScriptScope:
		return n.perm.name + " (script " + or(n.target, "?") + ")"
	}
	return n.perm.name + " (account)"
}

// withImplied adds what askToken itself needs: the token's own policy, and the zone lookup when a zone permission is wanted.
func withImplied(in []need) []need {
	out := []need{{perm: permTokensRead}}
	if slices.ContainsFunc(in, func(n need) bool { return n.perm.scope == zoneScope }) {
		out = append(out, need{perm: permZoneRead})
	}
	for _, n := range in {
		if !slices.ContainsFunc(out, func(o need) bool { return o.perm.name == n.perm.name && o.target == n.target }) {
			out = append(out, n)
		}
	}
	return out
}

// The token's own policy, as GET /accounts/{id}/tokens/{id} reports it.

type tokenInfo struct {
	ID        string  `json:"id"`
	Status    string  `json:"status"`
	ExpiresOn *string `json:"expires_on"`
	Condition struct {
		RequestIP struct {
			In    []string `json:"in"`
			NotIn []string `json:"not_in"`
		} `json:"request_ip"`
	} `json:"condition"`
	Policies []tokenPolicy `json:"policies"`
}

type tokenPolicy struct {
	Effect string `json:"effect"`
	// Resources maps a resource to "*" or, for a narrower grant, to a nested map of the same shape.
	Resources        map[string]any `json:"resources"`
	PermissionGroups []permGroup    `json:"permission_groups"`
}

type permGroup struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (g tokenPolicy) grants(p permission) bool {
	return g.Effect == "allow" && slices.ContainsFunc(g.PermissionGroups, func(x permGroup) bool {
		return strings.EqualFold(x.Name, p.name) || (p.id != "" && x.ID == p.id)
	})
}

// resourcePaths lists the chain of resource keys down to each granted leaf.
func resourcePaths(m map[string]any, prefix []string) [][]string {
	var out [][]string
	for k, v := range m {
		path := append(slices.Clone(prefix), k)
		if sub, ok := v.(map[string]any); ok {
			out = append(out, resourcePaths(sub, path)...)
		} else {
			out = append(out, path)
		}
	}
	return out
}

// ids are the resolved scope targets of one audit. An empty zone skips the zone-scope check.
type scopeIDs struct{ account, zone string }

// covers reports whether the policy's resources include the need's scope. A grant on the whole account covers everything under it.
func (g tokenPolicy) covers(n need, ids scopeIDs) bool {
	for _, path := range resourcePaths(g.Resources, nil) {
		if len(path) == 1 && (strings.HasSuffix(path[0], "."+ids.account) || strings.HasSuffix(path[0], ".account.*")) {
			return true // the whole account
		}
		if n.perm.scope == accountScope {
			continue
		}
		for _, key := range path {
			switch n.perm.scope {
			case zoneScope:
				if ids.zone == "" || strings.HasSuffix(key, ".zone.*") || strings.HasSuffix(key, ".zone."+ids.zone) {
					return true
				}
			case workerScriptScope:
				if strings.Contains(key, "worker.script") && (strings.HasSuffix(key, ".*") || n.target == "" || strings.Contains(key, n.target)) {
					return true
				}
			}
		}
	}
	return false
}

// tokenAudit is the outcome of comparing a token's policy with what a command needs.
type tokenAudit struct {
	missing  []need
	warnings []string
}

// auditToken compares the token with the needs. Names come first so a missing group fails before
// any scope target (the zone ID) has to be looked up; pass ids.zone empty for that first pass.
func auditToken(t tokenInfo, needed []need, ids scopeIDs) tokenAudit {
	var a tokenAudit
	for _, n := range needed {
		if !slices.ContainsFunc(t.Policies, func(g tokenPolicy) bool { return g.grants(n.perm) && g.covers(n, ids) }) {
			a.missing = append(a.missing, n)
		}
	}
	return a
}

// tokenWarnings are the things worth saying about a token that has everything it needs.
func tokenWarnings(t tokenInfo, needed []need, command string) []string {
	var w []string
	var extra []string
	for _, g := range t.Policies {
		if g.Effect != "allow" {
			continue
		}
		for _, x := range g.PermissionGroups {
			wanted := slices.ContainsFunc(needed, func(n need) bool {
				return strings.EqualFold(x.Name, n.perm.name) || (n.perm.id != "" && x.ID == n.perm.id)
			})
			if !wanted && !slices.Contains(extra, x.Name) {
				extra = append(extra, x.Name)
			}
		}
	}
	if len(extra) > 0 {
		slices.Sort(extra)
		w = append(w, fmt.Sprintf("the token has permissions %s does not need: %s. Scope the next token down.", command, strings.Join(extra, ", ")))
	}
	if t.ExpiresOn == nil || *t.ExpiresOn == "" {
		w = append(w, "the token has no expiry. Set one (today) so a leaked token dies on its own.")
	}
	if len(t.Condition.RequestIP.In) == 0 {
		w = append(w, "the token has no client IP filter. Restrict it to your current IP so a leaked token is useless elsewhere.")
	}
	return w
}

// Reading the token.

// tokenInput is where the token is read from when stdin is not a terminal.
var tokenInput io.Reader = os.Stdin

// readAPIToken reads the token without echo from a terminal, or from stdin when there is none.
func readAPIToken() (string, error) {
	var raw []byte
	var err error
	if stdinIsTerminal() {
		fmt.Fprint(os.Stderr, "Paste the token here (input is hidden): ")
		raw, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		raw, err = io.ReadAll(io.LimitReader(tokenInput, 1<<16))
	}
	if err != nil {
		return "", fmt.Errorf("read the token: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("no token given")
	}
	return tok, nil
}

const tokenAdvice = "Create it in the dashboard under Manage Account > Account API Tokens (not My Profile): expiry today, client IP filter set to your current IP."

// verify confirms the token is an active account-owned token for this account and returns its ID.
func (c *cfClient) verify() (string, error) {
	var v struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	err := c.get(c.account("/tokens/verify"), nil, &v)
	var f *apiFailure
	if errors.As(err, &f) && f.has(1000) {
		if c.get("/user/tokens/verify", nil, &struct{}{}) == nil {
			return "", errors.New("this is a user-owned token, which this tool does not accept. " + tokenAdvice)
		}
		return "", fmt.Errorf("Cloudflare does not accept the token for account %s (mistyped, expired, or for another account): %w", c.accountID, err)
	}
	if err != nil {
		return "", fmt.Errorf("verify the token: %w", err)
	}
	if v.Status != "active" {
		return "", fmt.Errorf("the token is not active (status %q)", v.Status)
	}
	return v.ID, nil
}

// askToken is the entry for every command that calls Cloudflare: it reads a token for this run,
// checks its own policy against needs before anything else is called, and returns the client.
func askToken(command string, needed []need) (*cfClient, error) {
	if err := laptopOnly(); err != nil {
		return nil, err
	}
	cfg, err := loadCloudflareConfig()
	if err != nil {
		return nil, err
	}
	needed = withImplied(needed)

	fmt.Fprintf(os.Stderr, "infra %s needs an account-owned Cloudflare API token with these permissions:\n", command)
	for _, n := range needed {
		fmt.Fprintf(os.Stderr, "  - %s\n", n.describe(cfg.Zone))
	}
	fmt.Fprintln(os.Stderr, tokenAdvice)
	token, err := readAPIToken()
	if err != nil {
		return nil, err
	}
	c := newCFClient(token, cfg)
	id, err := c.verify()
	if err != nil {
		return nil, err
	}
	var info tokenInfo
	if err := c.get(c.account("/tokens/"+id), nil, &info); err != nil {
		if isForbidden(err) {
			return nil, errors.New("the token cannot read its own policy. Add Account API Tokens Read to it")
		}
		return nil, fmt.Errorf("read the token's own policy: %w", err)
	}

	ids := scopeIDs{account: cfg.AccountID}
	if a := auditToken(info, needed, ids); len(a.missing) > 0 {
		return nil, missingError(command, a.missing, cfg.Zone)
	}
	if slices.ContainsFunc(needed, func(n need) bool { return n.perm.scope == zoneScope }) {
		z, err := c.zone(cfg.Zone)
		if err != nil {
			return nil, err
		}
		ids.zone = z.ID
		if a := auditToken(info, needed, ids); len(a.missing) > 0 {
			return nil, missingError(command, a.missing, cfg.Zone)
		}
	}
	for _, w := range tokenWarnings(info, needed, command) {
		warnf("%s", w)
	}
	okf("The token is active and holds every permission %s needs.", command)
	return c, nil
}

func missingError(command string, missing []need, zone string) error {
	lines := []string{fmt.Sprintf("the token lacks %d permission(s) infra %s needs. Add these (on the right scope), or create a new token:", len(missing), command)}
	for _, n := range missing {
		lines = append(lines, "  - "+n.describe(zone))
	}
	return errors.New(strings.Join(lines, "\n"))
}

// laptopOnly refuses to run in CI: Cloudflare is managed from the laptop with a token pasted per run.
func laptopOnly() error {
	if inCI() {
		return errors.New("refusing to run in CI: Cloudflare is managed from the laptop with a per-run API token")
	}
	return nil
}
