package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The admin path to the private OKE API: an OCI Bastion port-forwarding session
// and an ssh -L from a free local port. The Bastion client allowlist holds only
// this laptop's public IPv4, and this CLI owns it (Terraform ignores it).

const (
	sessionTTL    = 3 * time.Hour // the bastion's max_session_ttl_in_seconds
	renewBefore   = 10 * time.Minute
	tunnelTimeout = 60 * time.Second
)

// Package vars so tests can shorten the waits and point the trace at a local server.
var (
	traceURL      = "https://1.1.1.1/cdn-cgi/trace"
	bastionPoll   = 3 * time.Second
	bastionWait   = 5 * time.Minute
	renewRetryGap = 10 * time.Second
	sshRetryDelay = 3 * time.Second
)

// bastionTunnel is one live port forward from 127.0.0.1:localPort to the OKE private endpoint through an OCI Bastion session.
type bastionTunnel struct {
	oci       *OCI
	bastionID string
	target    netip.AddrPort // OKE private endpoint, from the oke stack's private_endpoint output
	localPort int
	keyDir    string // 0700 temp dir holding a throwaway ed25519 key made with ssh-keygen for this tunnel
	sessionID string
	ssh       *exec.Cmd // ssh -N -L 127.0.0.1:localPort:target ... to the session

	sshHost string        // the Bastion host sessionID connects to
	expires time.Time     // when sessionID runs out
	sshLog  *bytes.Buffer // ssh's stderr, read only once done is closed
	done    chan struct{} // closed when ssh has exited
}

// laptopIPv4 asks Cloudflare for the laptop's public address over IPv4 only:
// the Bastion allowlist cannot hold an IPv6 range.
func laptopIPv4() (netip.Addr, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
	}}
	resp, err := client.Get(traceURL)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("could not look up this laptop's public IPv4: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return netip.Addr{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("could not look up this laptop's public IPv4: %s answered HTTP %d", traceURL, resp.StatusCode)
	}
	for _, line := range strings.Split(string(body), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip=")
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(v)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return netip.Addr{}, fmt.Errorf("the trace reported %q, which is not a public IPv4 address. The Bastion allowlist takes IPv4 only", v)
		}
		return ip, nil
	}
	return netip.Addr{}, errors.New("the trace answered without an ip= line")
}

type bastionState struct {
	Data struct {
		State     string   `json:"lifecycle-state"`
		Allowlist []string `json:"client-cidr-block-allow-list"`
	}
}

// ensureBastionAllowlist makes [ip/32] the bastion's whole client allowlist.
// It replaces, never appends, and does nothing when the list already matches.
func ensureBastionAllowlist(oci *OCI, bastionID string, ip netip.Addr) error {
	want := ip.String() + "/32"
	var b bastionState
	if err := oci.json(&b, "bastion", "bastion", "get", "--bastion-id", bastionID); err != nil {
		return err
	}
	if b.Data.State == "ACTIVE" && slices.Equal(b.Data.Allowlist, []string{want}) {
		return nil
	}
	if !slices.Equal(b.Data.Allowlist, []string{want}) {
		logf("Allowing %s on the Bastion (replacing %v)", want, b.Data.Allowlist)
		if _, err := oci.out("bastion", "bastion", "update", "--bastion-id", bastionID,
			"--client-cidr-list", `["`+want+`"]`, "--force"); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(bastionWait)
	for {
		time.Sleep(bastionPoll)
		if err := oci.json(&b, "bastion", "bastion", "get", "--bastion-id", bastionID); err != nil {
			return err
		}
		if b.Data.State == "ACTIVE" && slices.Equal(b.Data.Allowlist, []string{want}) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Bastion is %s with allowlist %v, not ACTIVE with [%s] after %s", b.Data.State, b.Data.Allowlist, want, bastionWait)
		}
	}
}

// freePort returns a TCP port nobody listens on at 127.0.0.1.
func freePort() (int, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// openTunnel creates a Bastion session to target and an ssh forward to it on a free local port.
func openTunnel(oci *OCI, bastionID string, target netip.AddrPort) (*bastionTunnel, error) {
	if err := requireCmd("oci", "ssh", "ssh-keygen"); err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	t := &bastionTunnel{oci: oci, bastionID: bastionID, target: target, localPort: port}
	if t.keyDir, err = os.MkdirTemp("", "infra-bastion-"); err != nil {
		return nil, err
	}
	if _, err := output(exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "infra-bastion",
		"-f", filepath.Join(t.keyDir, "key"))); err != nil {
		t.close()
		return nil, err
	}
	logf("Opening a Bastion session to %s", t.target)
	if err := t.createSession(); err != nil {
		t.close()
		return nil, err
	}
	if err := t.startSSH(); err != nil {
		t.close()
		return nil, err
	}
	return t, nil
}

func (t *bastionTunnel) createSession() error {
	name := "infra"
	if u, err := user.Current(); err == nil {
		name += "-" + regexp.MustCompile(`[^A-Za-z0-9_-]`).ReplaceAllString(u.Username, "")
	}
	name += "-" + strconv.FormatInt(time.Now().Unix(), 10)
	var created struct{ Data struct{ ID string } }
	if err := t.oci.json(&created, "bastion", "session", "create-port-forwarding",
		"--bastion-id", t.bastionID,
		"--target-private-ip", t.target.Addr().String(), "--target-port", strconv.Itoa(int(t.target.Port())),
		"--ssh-public-key-file", filepath.Join(t.keyDir, "key.pub"),
		"--session-ttl", strconv.Itoa(int(sessionTTL.Seconds())),
		"--display-name", name); err != nil {
		return err
	}
	if created.Data.ID == "" {
		return errors.New("oci created a Bastion session but returned no id")
	}
	t.sessionID = created.Data.ID
	start := time.Now()

	// Poll the session itself: the work request that --wait-for-state follows says nothing about the session being ACTIVE.
	deadline := start.Add(bastionWait)
	for {
		var s struct {
			Data struct {
				State string                   `json:"lifecycle-state"`
				SSH   struct{ Command string } `json:"ssh-metadata"`
			}
		}
		if err := t.oci.json(&s, "bastion", "session", "get", "--session-id", t.sessionID); err != nil {
			return err
		}
		switch s.Data.State {
		case "ACTIVE":
			t.expires = start.Add(sessionTTL)
			t.sshHost = sessionHost(s.Data.SSH.Command, t.sessionID, t.oci.Region)
			return nil
		case "FAILED", "DELETING", "DELETED":
			return fmt.Errorf("Bastion session %s is %s", t.sessionID, s.Data.State)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("Bastion session %s is still %s after %s", t.sessionID, s.Data.State, bastionWait)
		}
		time.Sleep(bastionPoll)
	}
}

// sessionHost reads the Bastion host from the ssh command the session returns,
// falling back to the regional name.
func sessionHost(command, sessionID, region string) string {
	for _, f := range strings.Fields(command) {
		if host, ok := strings.CutPrefix(f, sessionID+"@"); ok && host != "" {
			return host
		}
	}
	return "host.bastion." + region + ".oci.oraclecloud.com"
}

// startSSH forwards 127.0.0.1:localPort to the target through the session and waits until the port accepts connections.
// OCI reports a session ACTIVE before the Bastion host accepts its key (about 20 s later), so a publickey refusal is retried.
func (t *bastionTunnel) startSSH() error {
	known, err := filepath.Abs(filepath.Join(".cache", "bastion_known_hosts"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(known), 0o700); err != nil {
		return err
	}
	deadline := time.Now().Add(tunnelTimeout)
	for {
		err := t.launchSSH(known, deadline)
		if err == nil || !errors.Is(err, errKeyNotYetAccepted) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(sshRetryDelay)
	}
}

var errKeyNotYetAccepted = errors.New("the Bastion does not accept the session key yet")

func (t *bastionTunnel) launchSSH(known string, deadline time.Time) error {
	cmd := exec.Command("ssh", "-i", filepath.Join(t.keyDir, "key"), "-N",
		"-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30",
		"-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+known,
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-L", fmt.Sprintf("127.0.0.1:%d:%s", t.localPort, t.target),
		"-p", "22", t.sessionID+"@"+t.sshHost)
	// Its own process group, so a Ctrl-C in the terminal reaches only this CLI, which then closes ssh.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	log := &bytes.Buffer{}
	cmd.Stderr = log
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	t.ssh, t.sshLog, t.done = cmd, log, done

	for {
		select {
		case <-done:
			t.ssh = nil
			msg := strings.TrimSpace(log.String())
			if strings.Contains(msg, "Permission denied (publickey)") {
				return fmt.Errorf("%w: %s", errKeyNotYetAccepted, msg)
			}
			return fmt.Errorf("ssh to the Bastion exited before the tunnel came up: %s", msg)
		default:
		}
		if c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", t.localPort), time.Second); err == nil {
			c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			t.stopSSH()
			return fmt.Errorf("127.0.0.1:%d did not accept connections within %s: %s", t.localPort, tunnelTimeout, strings.TrimSpace(log.String()))
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (t *bastionTunnel) stopSSH() {
	if t.ssh != nil {
		t.ssh.Process.Kill()
		<-t.done
		t.ssh = nil
	}
}

func (t *bastionTunnel) deleteSession(id string) {
	if id == "" {
		return
	}
	if _, err := t.oci.out("bastion", "session", "delete", "--session-id", id, "--force"); err != nil {
		warnf("Could not delete Bastion session %s (it expires on its own): %v", id, err)
	}
}

// close stops ssh, deletes the session (best effort: it expires by TTL anyway) and removes the key.
func (t *bastionTunnel) close() {
	t.stopSSH()
	t.deleteSession(t.sessionID)
	t.sessionID = ""
	if t.keyDir != "" {
		os.RemoveAll(t.keyDir)
		t.keyDir = ""
	}
}

// renew re-allows the laptop's current IPv4 (ssh often dies because the laptop changed networks),
// creates the next session while the old forward still runs, then moves ssh to it on the same local port.
func (t *bastionTunnel) renew() error {
	ip, err := laptopIPv4()
	if err != nil {
		return err
	}
	if err := ensureBastionAllowlist(t.oci, t.bastionID, ip); err != nil {
		return err
	}
	old := t.sessionID
	if err := t.createSession(); err != nil {
		if t.sessionID != old {
			t.deleteSession(t.sessionID)
		}
		t.sessionID = old
		return err
	}
	t.stopSSH()
	t.deleteSession(old)
	return t.startSSH()
}

// keepUp renews the session shortly before its TTL ends or when ssh dies, until ctx is done.
func (t *bastionTunnel) keepUp(ctx context.Context) error {
	for {
		timer := time.NewTimer(time.Until(t.expires.Add(-renewBefore)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-t.done:
			timer.Stop()
			warnf("ssh to the Bastion exited: %s", strings.TrimSpace(t.sshLog.String()))
		case <-timer.C:
			logf("The Bastion session is about to expire")
		}
		if ctx.Err() != nil {
			return nil
		}
		for attempt := 1; ; attempt++ {
			err := t.renew()
			if err == nil {
				break
			}
			if attempt == 3 {
				return fmt.Errorf("could not renew the Bastion session: %w", err)
			}
			warnf("Renewing the Bastion session failed (%v); retrying", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(renewRetryGap):
			}
		}
		okf("Tunnel renewed: 127.0.0.1:%d, session %s", t.localPort, t.sessionID)
	}
}
