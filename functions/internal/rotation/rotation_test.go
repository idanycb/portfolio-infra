package rotation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/idanycb/portfolio-infra/functions/internal/cloudflare"
	"github.com/idanycb/portfolio-infra/functions/internal/secret"
	"github.com/idanycb/portfolio-infra/functions/internal/tunneltoken"
)

const (
	tunnelSecretID = "ocid1.vaultsecret.oc1..tunnel"
	apiTokenValue  = "cf-api-token-DO-NOT-LOG"
	accountID      = "acct123"
	tunnelID       = "6ff42ae2-765d-4adf-8112-31c55c1551ef"
	egressIP       = "203.0.113.10"
)

// fakeVault keeps versions of the two secrets with Vault's CURRENT/PENDING stages.
type fakeVault struct {
	versions map[string][]secret.Version // by name, index+1 is the version number... except gaps never occur
	current  map[string]int64
	pending  map[string]int64
	secretID string
	adds     int
	promotes int
	failOn   map[string]error // "Version", "SecretID", "AddPending", "Promote" -> one-shot error
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	apiJSON, _ := json.Marshal(cloudflare.Credentials{AccountID: accountID, TunnelID: tunnelID, APIToken: apiTokenValue})
	return &fakeVault{
		versions: map[string][]secret.Version{
			secret.APITokenName:    {{Number: 1, Content: string(apiJSON)}},
			secret.TunnelTokenName: {{Number: 1, Content: "placeholder"}},
		},
		current:  map[string]int64{secret.APITokenName: 1, secret.TunnelTokenName: 1},
		pending:  map[string]int64{},
		secretID: tunnelSecretID,
		failOn:   map[string]error{},
	}
}

func (f *fakeVault) once(op string) error {
	err := f.failOn[op]
	delete(f.failOn, op)
	return err
}

func (f *fakeVault) Version(_ context.Context, name string, stage secret.Stage) (secret.Version, error) {
	if err := f.once("Version"); err != nil {
		return secret.Version{}, err
	}
	n := f.current[name]
	if stage == secret.Pending {
		n = f.pending[name]
	}
	if n == 0 {
		return secret.Version{}, secret.ErrNoVersion
	}
	return f.versions[name][n-1], nil
}

func (f *fakeVault) SecretID(context.Context, string) (string, error) {
	if err := f.once("SecretID"); err != nil {
		return "", err
	}
	return f.secretID, nil
}

func (f *fakeVault) AddPending(_ context.Context, name, content string) error {
	if err := f.once("AddPending"); err != nil {
		return err
	}
	f.adds++
	n := int64(len(f.versions[name]) + 1)
	f.versions[name] = append(f.versions[name], secret.Version{Number: n, Content: content})
	f.pending[name] = n
	return nil
}

func (f *fakeVault) Promote(_ context.Context, name string, n int64) error {
	if err := f.once("Promote"); err != nil {
		return err
	}
	f.promotes++
	f.current[name] = n
	if f.pending[name] == n {
		delete(f.pending, name)
	}
	return nil
}

// fakeCF models a tunnel whose token follows its secret.
type fakeCF struct {
	secret      []byte
	patches     int
	ignorePatch bool // PATCH succeeds but changes nothing
	failOn      map[string]error
	conns       []cloudflare.Connection
	deleted     []string // client ids passed to DeleteConnector
}

func newFakeCF() *fakeCF {
	return &fakeCF{secret: bytes.Repeat([]byte{1}, 32), failOn: map[string]error{}}
}

func (c *fakeCF) once(op string) error {
	err := c.failOn[op]
	delete(c.failOn, op)
	return err
}

func (c *fakeCF) GetTunnel(context.Context) error { return c.once("GetTunnel") }

func (c *fakeCF) SetTunnelSecret(_ context.Context, s []byte) error {
	if err := c.once("SetTunnelSecret"); err != nil {
		return err
	}
	c.patches++
	if !c.ignorePatch {
		c.secret = append([]byte(nil), s...)
	}
	return nil
}

func (c *fakeCF) Connections(context.Context) ([]cloudflare.Connection, error) {
	if err := c.once("Connections"); err != nil {
		return nil, err
	}
	return c.conns, nil
}

func (c *fakeCF) DeleteConnector(_ context.Context, id string) error {
	if err := c.once("DeleteConnector"); err != nil {
		return err
	}
	c.deleted = append(c.deleted, id)
	return nil
}

func (c *fakeCF) Token(context.Context) (string, error) {
	if err := c.once("Token"); err != nil {
		return "", err
	}
	// Cloudflare's own token: different key order and an endpoint field, as a real one might have.
	raw := fmt.Sprintf(`{"a":%q,"s":%q,"t":%q,"e":"us"}`, accountID, base64.StdEncoding.EncodeToString(c.secret), tunnelID)
	return base64.StdEncoding.EncodeToString([]byte(raw)), nil
}

type rig struct {
	v    *fakeVault
	cf   *fakeCF
	svc  *Service
	logs *bytes.Buffer
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{v: newFakeVault(t), cf: newFakeCF(), logs: &bytes.Buffer{}}
	r.svc = New(r.v, func(cloudflare.Credentials) Cloudflare { return r.cf }, rand.Reader,
		slog.New(slog.NewJSONHandler(r.logs, nil)), egressIP)
	return r
}

func (r *rig) call(t *testing.T, step Step, versionNo *int64) Response {
	t.Helper()
	body, _ := json.Marshal(Request{Step: step, SecretID: tunnelSecretID, VersionNo: versionNo})
	return r.svc.Invoke(context.Background(), body)
}

func wantOK(t *testing.T, got Response, version int64) {
	t.Helper()
	if got.ResponseCode != 200 || got.VersionNo == nil || *got.VersionNo != version {
		t.Fatalf("want 200 with versionNo %d, got %+v", version, got)
	}
}

func wantCode(t *testing.T, got Response, code int) {
	t.Helper()
	if got.ResponseCode != code {
		t.Fatalf("want responseCode %d, got %+v", code, got)
	}
}

var vaultSteps = []Step{StepVerifyConnection, StepCreatePendingVersion, StepUpdateTargetSystem, StepPromotePendingVersion}

func TestFullRotation(t *testing.T) {
	r := newRig(t)
	before, _ := r.cf.Token(context.Background())

	wantOK(t, r.call(t, StepVerifyConnection, nil), 1)
	wantOK(t, r.call(t, StepCreatePendingVersion, nil), 1)
	wantOK(t, r.call(t, StepUpdateTargetSystem, nil), 2)
	wantOK(t, r.call(t, StepVerifyPendingVersion, nil), 2)
	two := int64(2)
	wantOK(t, r.call(t, StepPromotePendingVersion, &two), 2)

	if r.v.current[secret.TunnelTokenName] != 2 || len(r.v.pending) != 0 {
		t.Fatalf("want version 2 current and nothing pending, got current=%v pending=%v", r.v.current, r.v.pending)
	}
	after, _ := r.cf.Token(context.Background())
	if after == before {
		t.Fatal("tunnel token did not change")
	}
	got, _ := tunneltoken.Decode(r.v.versions[secret.TunnelTokenName][1].Content)
	theirs, _ := tunneltoken.Decode(after)
	if !tunneltoken.Equal(got, theirs) {
		t.Fatal("Vault's current token is not the one Cloudflare serves")
	}
	if len(got.Secret) != 32 || got.Account != accountID || got.Tunnel != tunnelID {
		t.Fatalf("unexpected token contents: account %q tunnel %q secret %d bytes", got.Account, got.Tunnel, len(got.Secret))
	}
}

func TestEveryStepIsIdempotentOnRetry(t *testing.T) {
	r := newRig(t)
	for _, step := range []Step{StepVerifyConnection, StepCreatePendingVersion, StepUpdateTargetSystem, StepVerifyPendingVersion, StepPromotePendingVersion} {
		first := r.call(t, step, nil)
		wantCode(t, first, 200)
		second := r.call(t, step, nil)
		wantCode(t, second, 200)
		if step != StepPromotePendingVersion && *first.VersionNo != *second.VersionNo {
			t.Fatalf("%s: retry changed versionNo %d -> %d", step, *first.VersionNo, *second.VersionNo)
		}
	}
	if r.v.adds != 1 || r.cf.patches != 1 || r.v.promotes != 1 {
		t.Fatalf("retries repeated work: adds=%d patches=%d promotes=%d", r.v.adds, r.cf.patches, r.v.promotes)
	}
	wantOK(t, r.call(t, StepPromotePendingVersion, nil), 2) // retry after promotion reports the new current
	if len(r.v.versions[secret.TunnelTokenName]) != 2 {
		t.Fatalf("want 2 versions, got %d", len(r.v.versions[secret.TunnelTokenName]))
	}
}

func TestRetryAfterEachFailure(t *testing.T) {
	tests := []struct {
		name  string
		step  Step
		setup func(*rig)
		code  int
	}{
		{"verify connection, cloudflare rejects the API token", StepVerifyConnection,
			func(r *rig) { r.cf.failOn["GetTunnel"] = &cloudflare.Error{Op: "get tunnel", Status: 403} }, 400},
		{"verify connection, cloudflare is down", StepVerifyConnection,
			func(r *rig) { r.cf.failOn["GetTunnel"] = &cloudflare.Error{Op: "get tunnel", Status: 502} }, 500},
		{"create, vault write fails", StepCreatePendingVersion,
			func(r *rig) { r.v.failOn["AddPending"] = errors.New("boom") }, 500},
		{"update, the PATCH fails", StepUpdateTargetSystem,
			func(r *rig) {
				r.cf.failOn["SetTunnelSecret"] = &cloudflare.Error{Op: "update tunnel secret", Status: 500}
			}, 500},
		{"update, the idempotency probe read fails", StepUpdateTargetSystem,
			func(r *rig) {
				r.cf.failOn["Token"] = &cloudflare.Error{Op: "get tunnel token", Status: 500} // first Token call, the idempotency probe
			}, 200},
		{"promote, the vault update fails", StepPromotePendingVersion,
			func(r *rig) { r.v.failOn["Promote"] = errors.New("boom") }, 500},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t)
			// Bring the rotation to just before tt.step.
			for _, s := range vaultSteps {
				if s == tt.step {
					break
				}
				wantCode(t, r.call(t, s, nil), 200)
			}
			tt.setup(r)
			wantCode(t, r.call(t, tt.step, nil), tt.code)
			// A retry succeeds, and the rest of the rotation finishes.
			for _, s := range vaultSteps[indexOf(vaultSteps, tt.step):] {
				wantCode(t, r.call(t, s, nil), 200)
			}
			if r.v.current[secret.TunnelTokenName] != 2 || len(r.v.versions[secret.TunnelTokenName]) != 2 {
				t.Fatalf("rotation did not converge on one new version: %+v", r.v.current)
			}
			if r.cf.patches != 1 {
				t.Fatalf("want exactly one PATCH, got %d", r.cf.patches)
			}
		})
	}
}

func indexOf(steps []Step, s Step) int {
	for i, x := range steps {
		if x == s {
			return i
		}
	}
	return -1
}

func TestRetryWhenPatchLandedButReadBackFailed(t *testing.T) {
	r := newRig(t)
	r.call(t, StepCreatePendingVersion, nil)
	// Token calls in UPDATE: probe (ok, differs), PATCH, read-back (fails).
	r.cf.failOn = map[string]error{}
	calls := 0
	r.svc.NewCloudflare = func(cloudflare.Credentials) Cloudflare {
		return &countingCF{fakeCF: r.cf, onToken: func() error {
			calls++
			if calls == 2 {
				return &cloudflare.Error{Op: "get tunnel token", Status: 500}
			}
			return nil
		}}
	}
	wantCode(t, r.call(t, StepUpdateTargetSystem, nil), 500)
	wantOK(t, r.call(t, StepUpdateTargetSystem, nil), 2)
	if r.cf.patches != 1 {
		t.Fatalf("retry PATCHed again: %d", r.cf.patches)
	}
}

type countingCF struct {
	*fakeCF
	onToken func() error
}

func (c *countingCF) Token(ctx context.Context) (string, error) {
	if err := c.onToken(); err != nil {
		return "", err
	}
	return c.fakeCF.Token(ctx)
}

func TestUnknownStep(t *testing.T) {
	r := newRig(t)
	for _, step := range []Step{"ROTATE_EVERYTHING", "", "verify_connection"} {
		got := r.call(t, step, nil)
		wantCode(t, got, 400)
		if got.ReturnMessage != "INVALID STEP" || got.VersionNo != nil {
			t.Fatalf("step %q: %+v", step, got)
		}
	}
	if r.v.adds != 0 || r.cf.patches != 0 {
		t.Fatal("an unknown step changed something")
	}
}

func TestBadRequests(t *testing.T) {
	r := newRig(t)
	wantCode(t, r.svc.Invoke(context.Background(), []byte("not json")), 400)
	wantCode(t, r.svc.Invoke(context.Background(), nil), 400)

	other, _ := json.Marshal(Request{Step: StepCreatePendingVersion, SecretID: "ocid1.vaultsecret.oc1..other"})
	wantCode(t, r.svc.Invoke(context.Background(), other), 400)
	if r.v.adds != 0 {
		t.Fatal("rotated a secret that is not the target")
	}

	r.v.failOn["SecretID"] = errors.New("boom")
	wantCode(t, r.call(t, StepVerifyConnection, nil), 500)
}

func TestStepsWithNothingPending(t *testing.T) {
	r := newRig(t)
	wantCode(t, r.call(t, StepUpdateTargetSystem, nil), 404)
	wantCode(t, r.call(t, StepVerifyPendingVersion, nil), 404)
	wantOK(t, r.call(t, StepPromotePendingVersion, nil), 1)
	if r.v.promotes != 0 || r.cf.patches != 0 {
		t.Fatal("changed state with nothing pending")
	}
}

func TestPromoteRefusesWhenCloudflareDoesNotServeThePendingToken(t *testing.T) {
	r := newRig(t)
	r.cf.ignorePatch = true
	r.call(t, StepCreatePendingVersion, nil)
	wantCode(t, r.call(t, StepUpdateTargetSystem, nil), 500)
	wantCode(t, r.call(t, StepVerifyPendingVersion, nil), 500)
	wantCode(t, r.call(t, StepPromotePendingVersion, nil), 500)
	if r.v.current[secret.TunnelTokenName] != 1 {
		t.Fatal("promoted a token Cloudflare does not serve")
	}
}

func TestPendingForAnotherTunnelIsRefused(t *testing.T) {
	r := newRig(t)
	other, _ := tunneltoken.Token{Account: accountID, Tunnel: "another-tunnel", Secret: bytes.Repeat([]byte{9}, 32)}.Encode()
	r.v.versions[secret.TunnelTokenName] = append(r.v.versions[secret.TunnelTokenName], secret.Version{Number: 2, Content: other})
	r.v.pending[secret.TunnelTokenName] = 2
	wantCode(t, r.call(t, StepUpdateTargetSystem, nil), 500)
	if r.cf.patches != 0 {
		t.Fatal("patched the tunnel with another tunnel's secret")
	}
}

func TestBadAPITokenSecret(t *testing.T) {
	r := newRig(t)
	r.v.versions[secret.APITokenName][0].Content = `{"account_id":"a"}`
	wantCode(t, r.call(t, StepVerifyConnection, nil), 500)
}

func TestWireFormat(t *testing.T) {
	var req Request
	for _, body := range []string{
		`{"step":"PROMOTE_PENDING_VERSION","secretId":"s","versionNo":3}`,
		`{"step":"PROMOTE_PENDING_VERSION","secretId":"s","currentVersionNo":3}`,
	} {
		req = Request{}
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			t.Fatal(err)
		}
	}
	// The alias is honoured by Invoke.
	r := newRig(t)
	body := fmt.Sprintf(`{"step":"CREATE_PENDING_VERSION","secretId":%q,"currentVersionNo":1}`, tunnelSecretID)
	wantOK(t, r.svc.Invoke(context.Background(), []byte(body)), 1)

	one := int64(1)
	out, _ := json.Marshal(Response{ResponseCode: 200, VersionNo: &one, ReturnMessage: "m"})
	if string(out) != `{"responseCode":200,"versionNo":1,"returnMessage":"m"}` {
		t.Fatalf("response wire format: %s", out)
	}
	out, _ = json.Marshal(fail(400, "INVALID STEP"))
	if string(out) != `{"responseCode":400,"returnMessage":"INVALID STEP"}` {
		t.Fatalf("error wire format: %s", out)
	}
}

func TestNothingSecretIsLogged(t *testing.T) {
	r := newRig(t)
	var responses []Response
	run := func(s Step) { responses = append(responses, r.call(t, s, nil)) }
	run(StepVerifyConnection)
	run(StepCreatePendingVersion)
	r.cf.failOn["SetTunnelSecret"] = &cloudflare.Error{Op: "update tunnel secret", Status: 500, Codes: []int{1000}}
	run(StepUpdateTargetSystem)
	run(StepUpdateTargetSystem)
	run(StepVerifyPendingVersion)
	run(StepPromotePendingVersion)
	r.v.versions[secret.APITokenName][0].Content = "{" + apiTokenValue // malformed, error path must not echo it
	run(StepVerifyConnection)

	pending := r.v.versions[secret.TunnelTokenName][1].Content
	tok, _ := tunneltoken.Decode(pending)
	secrets := []string{apiTokenValue, pending, base64.StdEncoding.EncodeToString(tok.Secret), string(tok.Secret)}
	var all strings.Builder
	all.Write(r.logs.Bytes())
	for _, resp := range responses {
		b, _ := json.Marshal(resp)
		all.Write(b)
	}
	for _, s := range secrets {
		if strings.Contains(all.String(), s) {
			t.Fatalf("output contains a secret value (%d bytes)", len(s))
		}
	}
	if r.logs.Len() == 0 {
		t.Fatal("expected some logging")
	}
}

func TestRandFailureIsReported(t *testing.T) {
	r := newRig(t)
	r.svc.Rand = io.LimitReader(strings.NewReader("short"), 5)
	wantCode(t, r.call(t, StepCreatePendingVersion, nil), 500)
	if r.v.adds != 0 {
		t.Fatal("stored a pending version without a full secret")
	}
}

// rotateThrough runs the whole rotation, returning the response of the PROMOTE step.
func (r *rig) rotateThrough(t *testing.T) Response {
	t.Helper()
	for _, s := range []Step{StepVerifyConnection, StepCreatePendingVersion, StepUpdateTargetSystem} {
		wantCode(t, r.call(t, s, nil), 200)
	}
	return r.call(t, StepPromotePendingVersion, nil)
}

func TestPromoteWithOnlyClusterConnectorsEvictsNothing(t *testing.T) {
	r := newRig(t)
	r.cf.conns = []cloudflare.Connection{{ClientID: "a", OriginIP: egressIP}, {ClientID: "a", OriginIP: egressIP}}
	wantOK(t, r.rotateThrough(t), 2)
	if len(r.cf.deleted) != 0 || strings.Contains(r.logs.String(), "foreign tunnel connector") {
		t.Fatalf("evicted or reported a cluster connector: deleted=%v logs=%s", r.cf.deleted, r.logs)
	}
}

func TestPromoteEvictsAForeignConnectorOnce(t *testing.T) {
	r := newRig(t)
	r.cf.conns = []cloudflare.Connection{
		{ClientID: "cluster", OriginIP: egressIP},
		{ClientID: "thief", OriginIP: "203.0.113.9"},
		{ClientID: "thief", OriginIP: "203.0.113.9"}, // a connector holds several connections
	}
	wantOK(t, r.rotateThrough(t), 2)
	if len(r.cf.deleted) != 1 || r.cf.deleted[0] != "thief" {
		t.Fatalf("want only the foreign connector deleted, once; got %v", r.cf.deleted)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, `"clientId":"thief"`) || !strings.Contains(logs, "203.0.113.9") {
		t.Fatalf("want a WARN with the client id and IP, got %s", logs)
	}
}

func TestConnectorAPIErrorsDoNotFailThePromote(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*fakeCF)
	}{
		{"list fails", func(c *fakeCF) {
			c.failOn["Connections"] = &cloudflare.Error{Op: "list tunnel connections", Status: 500}
		}},
		{"delete fails", func(c *fakeCF) {
			c.conns = []cloudflare.Connection{{ClientID: "thief", OriginIP: "203.0.113.9"}}
			c.failOn["DeleteConnector"] = &cloudflare.Error{Op: "delete connector", Status: 500}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newRig(t)
			for _, s := range []Step{StepVerifyConnection, StepCreatePendingVersion, StepUpdateTargetSystem} {
				wantCode(t, r.call(t, s, nil), 200)
			}
			tt.setup(r.cf) // after VERIFY_CONNECTION, so the one-shot error lands in PROMOTE
			wantOK(t, r.call(t, StepPromotePendingVersion, nil), 2)
			if r.v.current[secret.TunnelTokenName] != 2 {
				t.Fatal("the promote did not happen")
			}
			if !strings.Contains(r.logs.String(), `"level":"ERROR"`) {
				t.Fatalf("the failure was not logged: %s", r.logs)
			}
		})
	}
}

func TestVerifyConnectionReportsForeignConnectorsWithoutEvicting(t *testing.T) {
	r := newRig(t)
	r.cf.conns = []cloudflare.Connection{{ClientID: "thief", OriginIP: "203.0.113.9"}}
	wantOK(t, r.call(t, StepVerifyConnection, nil), 1)
	if len(r.cf.deleted) != 0 {
		t.Fatalf("VERIFY_CONNECTION evicted %v", r.cf.deleted)
	}
	if !strings.Contains(r.logs.String(), `"msg":"foreign tunnel connector","clientId":"thief"`) {
		t.Fatalf("foreign connector not logged: %s", r.logs)
	}
	r.cf.failOn["Connections"] = &cloudflare.Error{Op: "list tunnel connections", Status: 500}
	wantOK(t, r.call(t, StepVerifyConnection, nil), 1) // a failed listing does not fail the step
}

func TestNoValidEgressIPMeansNoEviction(t *testing.T) {
	for _, ip := range []string{"", "not-an-ip"} {
		r := newRig(t)
		r.svc.ClusterEgressIP = ip
		r.cf.conns = []cloudflare.Connection{{ClientID: "cluster", OriginIP: egressIP}}
		wantOK(t, r.rotateThrough(t), 2)
		if len(r.cf.deleted) != 0 {
			t.Fatalf("egress %q: evicted %v with nothing to compare against", ip, r.cf.deleted)
		}
	}
}

// The tunnel-token stack's alert matches this message in the invoke log.
func TestOnlyFailedStepsLogTheAlertedMessage(t *testing.T) {
	const alerted = "tunnel rotation step unsuccessful"
	logs := &bytes.Buffer{}
	s := &Service{Log: slog.New(slog.NewJSONHandler(logs, nil))}
	s.finish(Request{Step: StepVerifyConnection}, ok(1, "fine"))
	if strings.Contains(logs.String(), alerted) {
		t.Fatalf("a successful step logged the alert: %s", logs)
	}
	for _, code := range []int{400, 404, 500} {
		logs.Reset()
		s.finish(Request{Step: StepPromotePendingVersion}, fail(code, "nope"))
		if !strings.Contains(logs.String(), alerted) {
			t.Fatalf("code %d did not log the alert: %s", code, logs)
		}
	}
}
