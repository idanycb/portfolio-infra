package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// smoke: the milestone 1 checks from docs/ARCHITECTURE.md (04_Milestones), PASS or FAIL each.

const (
	echoMarker = "Name: echo-smoke"
	probeImage = "docker.io/curlimages/curl:8.24.0"

	// The temporary Access app and service token share this name, so a leftover is found by name.
	smokeName = "smoke-echo-temporary"
)

// result is a check's outcome: evidence lines on PASS, detail lines on FAIL.
type result struct {
	ok    bool
	lines []string
}

func pass(lines ...string) result { return result{true, lines} }
func fail(lines ...string) result { return result{false, lines} }

type smoke struct {
	o              opts
	passed, failed int

	mu       sync.Mutex
	cleanups []func() error
	once     sync.Once

	// public path state: the IDs of what this run created, cleared once deleted
	cf                     *cfClient
	host                   string
	zoneID                 string
	accessID, accessSecret string // the service token's client ID and secret; the secret is never printed
	tokenID, appID, dnsID  string
}

func cmdSmoke(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	if err := requireCmd("kubectl", "ssh", "ssh-keygen", "oci"); err != nil {
		return err
	}
	c, err := askToken("smoke", smokeCloudflareNeeds)
	if err != nil {
		return err
	}
	wait := 600 * time.Second
	if v := os.Getenv("SMOKE_WAIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("SMOKE_WAIT: %w", err)
		}
		wait = time.Duration(n) * time.Second
	}
	s := &smoke{o: o, cf: c}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		s.runCleanups()
		os.Exit(130)
	}()
	defer s.runCleanups()

	quiet = true
	defer func() { quiet = false }()
	fmt.Fprintf(os.Stderr, "%s==>%s Milestone 1 smoke checks\n", cBold+cCyan, cReset)
	deadline := time.Now().Add(wait)

	admin := s.check("admin path: the laptop reaches the Kubernetes API through a Bastion session", s.adminPath)
	cluster := func(label string, fn func() result) {
		if admin {
			s.check(label, fn)
		} else {
			s.report(label, fail("needs the admin path"))
		}
	}
	cluster("gitops: every Argo CD Application is Synced and Healthy", func() result { return s.gitopsApplications(deadline) })
	cluster("gitops: ClusterSecretStore infisical is Ready", func() result { return s.gitopsStore(deadline) })
	cluster("secrets: Infisical trusts the cluster's current signing keys", func() result {
		setup, err := openInfisicalSetup(s.o, false)
		if err != nil {
			return errLines("could not compare the keys:", err)
		}
		return setup.keysRegistered()
	})
	cluster("secrets: the tunnel token gateway trusts the cluster's current signing keys", func() result {
		keys, err := clusterSigningKeys()
		if err != nil {
			return errLines("could not read the cluster's keys:", err)
		}
		return gatewayKeysTrusted(s.o, keys)
	})
	cluster("private path: the laptop reaches the echo pod through the tunnel (kubectl port-forward)", s.privatePodIP)
	cluster("private path: a pod in a namespace without an allow rule is blocked", s.privateBlocked)

	if admin {
		if setup := s.publicSetup(); setup.ok {
			s.check("public path: the echo app answers through the tunnel with the service token", s.publicWithToken)
			s.check("public path: the same hostname without the token does not reach the echo app", s.publicWithoutToken)
		} else {
			s.report("public path: temporary DNS record and Access app", setup)
		}
		s.deletePublicResources()
	} else {
		s.report("public path: the echo app answers through the tunnel with the service token", fail("needs the admin path"))
	}

	s.check("tunnel: every connector connects from the cluster's NAT gateway IP", s.tunnelConnectors)
	s.check("exposure: verify-network-exposure passes", exposure)

	fmt.Printf("\n%d passed, %d failed\n", s.passed, s.failed)
	if s.failed > 0 {
		return exitCode(1)
	}
	return nil
}

func (s *smoke) check(label string, fn func() result) bool {
	r := fn()
	s.report(label, r)
	return r.ok
}

func (s *smoke) report(label string, r result) {
	if r.ok {
		s.passed++
	} else {
		s.failed++
	}
	printCheck(label, r)
}

// printCheck prints PASS with its evidence dimmed, or FAIL with its details.
func printCheck(label string, r result) {
	if r.ok {
		fmt.Printf("%sPASS%s  %s\n", cGreen, cReset, label)
		for _, l := range r.lines {
			fmt.Printf("      %s%s%s\n", cDim, l, cReset)
		}
		return
	}
	fmt.Printf("%sFAIL%s  %s\n", cRed, cReset, label)
	for _, l := range r.lines {
		fmt.Printf("      %s\n", l)
	}
}

func (s *smoke) addCleanup(fn func() error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanups = append(s.cleanups, fn)
}

func (s *smoke) runCleanups() {
	s.once.Do(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for i := len(s.cleanups) - 1; i >= 0; i-- {
			if err := s.cleanups[i](); err != nil {
				warnf("cleanup failed: %v", err)
			}
		}
	})
}

func lines(s string, n int) []string {
	return strings.Split(lastLines(strings.TrimSpace(s), n), "\n")
}

func errLines(prefix string, err error) result {
	return fail(append([]string{prefix}, lines(err.Error(), 5)...)...)
}

// 1. admin path

func (s *smoke) adminPath() result {
	_, closeCluster, err := openCluster(s.o)
	if err != nil {
		return errLines("could not open a Bastion session and write a kubeconfig for the OKE private endpoint:", err)
	}
	s.addCleanup(func() error { closeCluster(); return nil })
	ready, err := kube("--request-timeout=20s", "get", "--raw", "/readyz")
	if err != nil {
		return fail("kubectl get --raw /readyz: "+err.Error(), "The Bastion session is up, but the Kubernetes API did not answer through it.")
	}
	if strings.TrimSpace(ready) != "ok" {
		return fail("/readyz answered: " + ready)
	}
	server, _ := kube("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}")
	return pass("GET /readyz = ok via " + server)
}

// 2. GitOps

func expectedApplications() ([]string, error) {
	files, _ := filepath.Glob(filepath.Join(k8sDir, "apps", "*.yaml"))
	srcs, err := appSources(files...)
	if err != nil {
		return nil, err
	}
	names := []string{"root"}
	for _, src := range srcs {
		names = append(names, src.App)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func applicationsReady(expected []string) result {
	out, err := kube("-n", argocdNamespace, "get", "applications.argoproj.io", "-o", "json")
	if err != nil {
		return fail(err.Error())
	}
	var apps struct {
		Items []struct {
			Metadata struct{ Name string }
			Status   struct {
				Sync   struct{ Status string }
				Health struct{ Status string }
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &apps); err != nil {
		return fail(err.Error())
	}
	var have, bad []string
	for _, a := range apps.Items {
		have = append(have, a.Metadata.Name)
		if a.Status.Sync.Status != "Synced" || a.Status.Health.Status != "Healthy" {
			bad = append(bad, fmt.Sprintf("%s: sync=%s health=%s", a.Metadata.Name, or(a.Status.Sync.Status, "?"), or(a.Status.Health.Status, "?")))
		}
	}
	var missing []string
	for _, e := range expected {
		if !slices.Contains(have, e) {
			missing = append(missing, e)
		}
	}
	if len(missing) == 0 && len(bad) == 0 {
		return pass(fmt.Sprintf("%d Applications Synced and Healthy", len(expected)))
	}
	var detail []string
	if len(missing) > 0 {
		detail = append(detail, "missing Applications: "+strings.Join(missing, ", "))
	}
	return fail(append(detail, bad...)...)
}

// poll reruns fn every interval until it passes or the deadline is reached.
func poll(deadline time.Time, interval time.Duration, fn func() result) result {
	for {
		r := fn()
		if r.ok || time.Now().After(deadline) {
			return r
		}
		time.Sleep(interval)
	}
}

func (s *smoke) gitopsApplications(deadline time.Time) result {
	expected, err := expectedApplications()
	if err != nil {
		return fail(err.Error())
	}
	return poll(deadline, 10*time.Second, func() result { return applicationsReady(expected) })
}

func (s *smoke) gitopsStore(deadline time.Time) result {
	return poll(deadline, 10*time.Second, func() result {
		out, err := kube("get", "clustersecretstore", "infisical", "-o", "json")
		if err != nil {
			return fail(err.Error())
		}
		var store struct {
			Status struct {
				Conditions []struct{ Type, Status, Message string }
			}
		}
		json.Unmarshal([]byte(out), &store)
		var detail []string
		for _, c := range store.Status.Conditions {
			if c.Type == "Ready" && c.Status == "True" {
				return pass("ClusterSecretStore infisical is Ready")
			}
			detail = append(detail, fmt.Sprintf("%s=%s: %s", c.Type, c.Status, c.Message))
		}
		return fail(detail...)
	})
}

// 3. private path

func echoPod() (name, ip string, ok bool) {
	out, _ := kube("-n", "echo", "get", "pods", "-l", "app.kubernetes.io/name=echo", "--field-selector=status.phase=Running",
		"-o", "jsonpath={.items[0].metadata.name} {.items[0].status.podIP}")
	name, ip, _ = strings.Cut(strings.TrimSpace(out), " ")
	parsed := net.ParseIP(ip)
	return name, ip, name != "" && parsed != nil && parsed.To4() != nil
}

func hasLine(body, line string) bool {
	return slices.Contains(strings.Split(strings.ReplaceAll(body, "\r", ""), "\n"), line)
}

// portForward starts kubectl port-forward to target:remote on a free local port and waits until that port accepts connections.
func portForward(namespace, target string, remote int) (port int, stop func(), err error) {
	port, err = freePort()
	if err != nil {
		return 0, nil, err
	}
	var stderr bytes.Buffer
	cmd := kubectl("-n", namespace, "port-forward", target, fmt.Sprintf("%d:%d", port, remote))
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return 0, nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop = func() {
		cmd.Process.Kill()
		<-done
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-done:
			return 0, nil, fmt.Errorf("kubectl port-forward exited: %s", strings.TrimSpace(stderr.String()))
		default:
		}
		if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second); err == nil {
			c.Close()
			return port, stop, nil
		}
		if time.Now().After(deadline) {
			stop()
			return 0, nil, fmt.Errorf("kubectl port-forward did not listen within 30 s: %s", strings.TrimSpace(stderr.String()))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (s *smoke) privatePodIP() result {
	pod, ip, ok := echoPod()
	if !ok {
		return fail("no running echo pod in namespace echo")
	}
	port, stop, err := portForward("echo", "pod/"+pod, 8080)
	if err != nil {
		return errLines(fmt.Sprintf("kubectl -n echo port-forward pod/%s failed:", pod), err)
	}
	defer stop()
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		return errLines(fmt.Sprintf("GET http://127.0.0.1:%d/ through the port-forward failed:", port), err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if !hasLine(string(body), echoMarker) {
		return fail(append([]string{"the port-forward answered, but not with the echo app:"}, lines(string(body), 5)...)...)
	}
	return pass(fmt.Sprintf("kubectl port-forward reached %s (%s) on 8080 through the Bastion tunnel", pod, ip))
}

var probeResult = regexp.MustCompile(`control=[0-9]* probe=[0-9]*`)

func (s *smoke) privateBlocked() result {
	_, ip, ok := echoPod()
	if !ok {
		return fail("no running echo pod in namespace echo")
	}
	ns := fmt.Sprintf("smoke-probe-%d", rand.IntN(32768))
	s.addCleanup(func() error {
		_, err := kube("delete", "namespace", ns, "--wait=false")
		return err
	})
	// No NetworkPolicy here, so only the echo namespace's own policy can stop this pod.
	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: Pod
metadata:
  name: probe
  namespace: %[1]s
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 100
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: %[2]s
      command:
        - sh
        - -c
        - |
          c=0; curl -sk --connect-timeout 8 --max-time 10 -o /dev/null https://kubernetes.default.svc/healthz || c=$?
          p=0; curl -s --connect-timeout 8 --max-time 10 -o /dev/null http://%[3]s:8080/ || p=$?
          echo "control=$c probe=$p"
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop:
            - ALL
`, ns, probeImage, ip)
	if err := kubeApply(manifest); err != nil {
		return errLines("could not create the probe pod:", err)
	}

	deadline := time.Now().Add(180 * time.Second)
	var code string
	for {
		code, _ = kube("-n", ns, "get", "pod", "probe", "-o", "jsonpath={.status.containerStatuses[0].state.terminated.exitCode}")
		if code = strings.TrimSpace(code); code != "" {
			break
		}
		if time.Now().After(deadline) {
			desc, _ := kube("-n", ns, "describe", "pod", "probe")
			return fail(append([]string{"probe pod did not finish in 180 s:"}, lines(desc, 8)...)...)
		}
		time.Sleep(3 * time.Second)
	}
	logs, _ := kube("-n", ns, "logs", "probe")
	found := probeResult.FindAllString(logs, -1)
	got := ""
	if len(found) > 0 {
		got = found[len(found)-1]
	}
	switch got {
	case "control=0 probe=28":
		return pass(fmt.Sprintf("pod in %s reached the API server but timed out on %s:8080 (dropped, curl exit 28)", ns, ip))
	case "control=0 probe=0":
		return fail("a pod in an unrelated namespace reached the echo pod: the default-deny is not enforced")
	case "":
		return fail(fmt.Sprintf("probe pod printed no result (exit %s): %s", code, strings.TrimSpace(logs)))
	}
	return fail(fmt.Sprintf("inconclusive: %s (control must be 0 and probe 28): %s", got, strings.TrimSpace(logs)))
}

// 4. public path

// smokeCloudflareNeeds are the Cloudflare permissions of the public path (DNS record, Access app,
// service token) and of the connector check (tunnel connections).
var smokeCloudflareNeeds = needs(permDNSRead, permDNSWrite, permTunnelRead,
	permAppsRead, permAppsWrite, permSvcTokensRead, permSvcTokensWrite)

// smokeHostLabel is the first label of the temporary hostname; cloudflare-check flags a record that keeps it.
const smokeHostLabel = "echo-smoke"

// cfRow is the part of a list entry that stale cleanup needs.
type cfRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Domain string `json:"domain"`
}

// deletePublicResources removes DNS first, so the hostname stops resolving, then the Access app and its token.
// It stops at a failed DNS delete: the tunnel's wildcard ingress makes the record public, so the Access
// app stays in front of it until the record is gone.
func (s *smoke) deletePublicResources() error {
	if s.dnsID != "" {
		if err := s.cf.delete("/zones/" + s.zoneID + "/dns_records/" + s.dnsID); err != nil {
			warnf("Could not delete the temporary DNS record for %s. It is still there, but the Access app and service token are kept, so Access still guards it. Delete the record in the Cloudflare dashboard (DNS > Records), then rerun infra smoke to remove the rest.", s.host)
			return err
		}
		s.dnsID = ""
	}
	var errs []error
	for _, d := range []struct {
		id   *string
		path string
	}{
		{&s.appID, s.cf.account("/access/apps/" + s.appID)},
		{&s.tokenID, s.cf.account("/access/service_tokens/" + s.tokenID)},
	} {
		if *d.id == "" {
			continue
		}
		if err := s.cf.delete(d.path); err != nil {
			errs = append(errs, err)
		} else {
			*d.id = ""
		}
	}
	if err := errors.Join(errs...); err != nil {
		warnf("Could not delete the temporary Access app or service token for %s; remove them in the Cloudflare dashboard.", s.host)
		return err
	}
	return nil
}

// removeStalePublicResources deletes leftovers of an interrupted run, which would keep the hostname public.
func (s *smoke) removeStalePublicResources() error {
	records, err := listAll[cfRow](s.cf, "/zones/"+s.zoneID+"/dns_records", url.Values{"name": {s.host}})
	if err != nil {
		return err
	}
	apps, err := listAll[cfRow](s.cf, s.cf.account("/access/apps"), nil)
	if err != nil {
		return err
	}
	tokens, err := listAll[cfRow](s.cf, s.cf.account("/access/service_tokens"), nil)
	if err != nil {
		return err
	}
	for _, r := range records {
		if err := s.cf.delete("/zones/" + s.zoneID + "/dns_records/" + r.ID); err != nil {
			return err
		}
	}
	for _, a := range apps {
		if a.Domain == s.host {
			if err := s.cf.delete(s.cf.account("/access/apps/" + a.ID)); err != nil {
				return err
			}
		}
	}
	for _, t := range tokens {
		if t.Name == smokeName {
			if err := s.cf.delete(s.cf.account("/access/service_tokens/" + t.ID)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *smoke) publicSetup() result {
	f, err := cloudflareFoundation(s.cf, s.cf.cfg)
	if err != nil {
		return errLines("could not look up the zone and tunnel from cloudflare/cloudflare.yaml (infra cloudflare-apply?):", err)
	}
	s.zoneID = f.ZoneID
	s.host = smokeHostLabel + "." + f.ZoneName
	route, _ := os.ReadFile(filepath.Join(k8sDir, "workloads", "echo", "httproute.yaml"))
	if !hasLine(string(route), "    - "+s.host) {
		return fail(s.host + " is not the HTTPRoute host in kubernetes/workloads/echo/httproute.yaml")
	}
	s.addCleanup(s.deletePublicResources)
	if err := s.removeStalePublicResources(); err != nil {
		return errLines("could not clean up leftovers:", err)
	}

	// The token expires on its own if cleanup ever fails.
	var token struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := s.cf.do(http.MethodPost, s.cf.account("/access/service_tokens"), nil, map[string]string{"name": smokeName, "duration": "2h"}, &token); err != nil {
		return errLines("creating the service token failed:", err)
	}
	s.tokenID, s.accessID, s.accessSecret = token.ID, token.ClientID, token.ClientSecret
	if s.tokenID == "" || s.accessID == "" || s.accessSecret == "" {
		return fail("Cloudflare returned a service token without id, client_id or client_secret")
	}

	// Access first, so the hostname is never reachable without it.
	var app struct{ ID string }
	if err := s.cf.do(http.MethodPost, s.cf.account("/access/apps"), nil, map[string]any{
		"name": smokeName, "type": "self_hosted", "domain": s.host, "session_duration": "30m",
		"policies": []any{map[string]any{
			"name": "smoke service token", "decision": "non_identity",
			"include": []any{map[string]any{"service_token": map[string]string{"token_id": s.tokenID}}},
		}},
	}, &app); err != nil {
		return errLines("creating the Access app failed:", err)
	}
	s.appID = app.ID

	var record struct{ ID string }
	if err := s.cf.do(http.MethodPost, "/zones/"+s.zoneID+"/dns_records", nil, map[string]any{
		"type": "CNAME", "name": s.host, "content": f.tunnelCNAME(), "proxied": true, "ttl": 1, "comment": "temporary: infra smoke",
	}, &record); err != nil {
		return errLines("creating the DNS record failed:", err)
	}
	s.dnsID = record.ID
	return pass()
}

// cloudflareResolver resolves through 1.1.1.1, which sees a new record in a Cloudflare zone within
// seconds. The laptop's resolver may hold an NXDOMAIN for the temporary hostname for the zone's
// negative TTL (30 minutes), which is longer than the public path checks wait.
var cloudflareResolver = &net.Resolver{
	PreferGo: true,
	Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, "1.1.1.1:53")
	},
}

// noRedirects matches curl without -L: an Access login redirect must not count as the app answering.
var noRedirects = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		DialContext: (&net.Dialer{Timeout: 10 * time.Second, Resolver: cloudflareResolver}).DialContext,
		// A fresh connection per request, so a retry never reuses one opened before the record existed.
		DisableKeepAlives: true,
	},
}

func (s *smoke) get(withToken bool) (int, string, error) {
	req, err := http.NewRequest(http.MethodGet, "https://"+s.host+"/", nil)
	if err != nil {
		return 0, "", err
	}
	if withToken {
		req.Header.Set("CF-Access-Client-Id", s.accessID)
		req.Header.Set("CF-Access-Client-Secret", s.accessSecret)
	}
	resp, err := noRedirects.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(body), nil
}

func (s *smoke) publicWithToken() result {
	var status int
	var body string
	var err error
	deadline := time.Now().Add(180 * time.Second)
	for {
		status, body, err = s.get(true)
		if err == nil && status == http.StatusOK && hasLine(body, echoMarker) {
			return pass(fmt.Sprintf("https://%s/ answered with the echo app through the tunnel", s.host))
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Second)
	}
	last := "no response"
	if err == nil {
		last = fmt.Sprintf("%d %.200s", status, body)
	}
	return fail(fmt.Sprintf("https://%s/ with the smoke service token never returned the echo app", s.host), "last response: "+last)
}

func (s *smoke) publicWithoutToken() result {
	status, body, err := s.get(false)
	if err != nil {
		return fail("request failed: " + err.Error())
	}
	if status == http.StatusOK || strings.Contains(body, echoMarker) {
		return fail(fmt.Sprintf("https://%s/ served the echo app without a service token (HTTP %d)", s.host, status))
	}
	return pass(fmt.Sprintf("without the token Cloudflare Access answered HTTP %d and no echo content", status))
}

// 5. tunnel connectors

// tunnelConnectors fails when a connector connects from anywhere but the NAT gateway. A stolen
// tunnel token lets its holder run a connector and receive traffic, and this is where it shows.
func (s *smoke) tunnelConnectors() result {
	outs, err := stackOutputs(s.o, "network")
	if err != nil {
		return errLines("could not read the network stack outputs:", err)
	}
	natIP, err := outputString(outs, "nat_gateway_public_ip")
	if err != nil {
		return errLines("the network stack has no NAT gateway IP to compare with:", err)
	}
	t, err := findTunnel(s.cf, s.cf.cfg.Tunnel.Name)
	if err != nil {
		return errLines("could not look up the tunnel from cloudflare/cloudflare.yaml:", err)
	}
	return connectorsFromNAT(s.cf, t.ID, natIP)
}

// cfConnector is the part of an entry of GET cfd_tunnel/{id}/connections this check reads: the
// API's connector with its connections, each carrying the connector's client id and public IP.
type cfConnector struct {
	Conns []struct {
		ClientID string `json:"client_id"`
		OriginIP string `json:"origin_ip"`
	} `json:"conns"`
}

func connectorsFromNAT(c *cfClient, tunnelID, natIP string) result {
	var connectors []cfConnector
	if err := c.get(c.account("/cfd_tunnel/"+tunnelID+"/connections"), nil, &connectors); err != nil {
		return errLines("could not list the tunnel's connections:", err)
	}
	want, err := netip.ParseAddr(natIP)
	if err != nil {
		return fail("the network stack's NAT gateway IP is not an IP address: " + natIP)
	}
	var foreign []string
	clients := map[string]bool{}
	for _, c := range connectors {
		for _, x := range c.Conns {
			clients[x.ClientID] = true
			if got, err := netip.ParseAddr(x.OriginIP); err != nil || got.Unmap() != want.Unmap() {
				foreign = append(foreign, fmt.Sprintf("connector %s connects from %s", x.ClientID, or(x.OriginIP, "an unknown IP")))
			}
		}
	}
	if len(foreign) > 0 {
		return fail(append(foreign, "Only "+natIP+" should connect. A foreign connector means the tunnel token leaked: run infra tunnel-rotate, which also evicts it.")...)
	}
	return pass(fmt.Sprintf("%d connector(s), all from %s", len(clients), natIP))
}

// 6. exposure

func exposure() result {
	out, err := exec.Command("bash", ".claude/skills/verify-network-exposure/run.sh").CombinedOutput()
	if err != nil {
		return fail(lines(string(out), 15)...)
	}
	return pass(lines(string(out), 3)...)
}
