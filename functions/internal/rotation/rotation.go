// Package rotation implements the Vault secret-rotation protocol for the tunnel token.
//
// Vault calls the function once per step, in order, and retries a step that fails:
//
//	VERIFY_CONNECTION -> CREATE_PENDING_VERSION -> UPDATE_TARGET_SYSTEM -> PROMOTE_PENDING_VERSION
//
// The request and response shapes follow Oracle's "Managing Secrets" page (Rotation Functions)
// and the wire names the reference function uses (versionNo). VERIFY_PENDING_VERSION is not a
// Vault step. It is here as the check UPDATE_TARGET_SYSTEM and PROMOTE_PENDING_VERSION share,
// and it is callable on its own.
package rotation

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	"github.com/idanycb/portfolio-infra/functions/internal/cloudflare"
	"github.com/idanycb/portfolio-infra/functions/internal/secret"
	"github.com/idanycb/portfolio-infra/functions/internal/tunneltoken"
)

// Step is a rotation step name as Vault sends it.
type Step string

// The steps. The first, second, third and fifth are Vault's; the fourth is described above.
const (
	StepVerifyConnection      Step = "VERIFY_CONNECTION"
	StepCreatePendingVersion  Step = "CREATE_PENDING_VERSION"
	StepUpdateTargetSystem    Step = "UPDATE_TARGET_SYSTEM"
	StepVerifyPendingVersion  Step = "VERIFY_PENDING_VERSION"
	StepPromotePendingVersion Step = "PROMOTE_PENDING_VERSION"
)

// Request is the JSON body Vault posts to the function.
type Request struct {
	Step     Step   `json:"step"`
	SecretID string `json:"secretId"`
	// VersionNo is the version number Vault carries from the previous step's response.
	VersionNo *int64 `json:"versionNo,omitempty"`
	// CurrentVersionNo is the name Oracle's prose uses for the same field. Accepted, never emitted.
	CurrentVersionNo *int64 `json:"currentVersionNo,omitempty"`
}

// Response is the JSON body Vault reads back. ResponseCode is the outcome (200 is success);
// the HTTP status of the function call stays 200 for every well-formed answer, as in Oracle's sample.
type Response struct {
	ResponseCode  int    `json:"responseCode"`
	VersionNo     *int64 `json:"versionNo,omitempty"`
	ReturnMessage string `json:"returnMessage"`
}

// Vault is the secret store, as the rotation needs it.
type Vault interface {
	// Version returns a version of the named secret in a stage, or secret.ErrNoVersion.
	Version(ctx context.Context, name string, stage secret.Stage) (secret.Version, error)
	// SecretID resolves the OCID of the named secret.
	SecretID(ctx context.Context, name string) (string, error)
	// AddPending stores content as a new PENDING version.
	AddPending(ctx context.Context, name, content string) error
	// Promote makes the numbered version CURRENT.
	Promote(ctx context.Context, name string, number int64) error
}

// Cloudflare is one tunnel's API.
type Cloudflare interface {
	GetTunnel(ctx context.Context) error
	SetTunnelSecret(ctx context.Context, secret []byte) error
	Token(ctx context.Context) (string, error)
	// Connections lists the tunnel's live connections.
	Connections(ctx context.Context) ([]cloudflare.Connection, error)
	// DeleteConnector removes one connector, by client id, from the tunnel.
	DeleteConnector(ctx context.Context, clientID string) error
}

// Service runs rotation steps.
type Service struct {
	Vault Vault
	// NewCloudflare builds the API client from the credentials in cloudflare-api-token.
	NewCloudflare func(cloudflare.Credentials) Cloudflare
	// Rand is the source of tunnel secrets. Use crypto/rand.Reader.
	Rand io.Reader
	Log  *slog.Logger
	// ClusterEgressIP is the one public IP every legitimate connector connects from (the cluster's
	// NAT gateway). A connector from anywhere else is foreign. Empty or invalid turns the check off.
	ClusterEgressIP string

	steps map[Step]stepFunc
}

type stepFunc func(ctx context.Context, req Request) Response

// New returns a Service with the step table filled in.
func New(v Vault, newCF func(cloudflare.Credentials) Cloudflare, rnd io.Reader, log *slog.Logger, clusterEgressIP string) *Service {
	s := &Service{Vault: v, NewCloudflare: newCF, Rand: rnd, Log: log, ClusterEgressIP: clusterEgressIP}
	s.steps = map[Step]stepFunc{
		StepVerifyConnection:      s.verifyConnection,
		StepCreatePendingVersion:  s.createPendingVersion,
		StepUpdateTargetSystem:    s.updateTargetSystem,
		StepVerifyPendingVersion:  s.verifyPendingVersion,
		StepPromotePendingVersion: s.promotePendingVersion,
	}
	return s
}

// Invoke parses a request body and runs its step. It never returns an error: every failure is
// a Response with the matching code. Logs hold the step, code and message, never a secret.
func (s *Service) Invoke(ctx context.Context, body []byte) Response {
	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		return s.finish(req, fail(400, "request body is not the expected JSON"))
	}
	if req.VersionNo == nil {
		req.VersionNo = req.CurrentVersionNo
	}
	h, ok := s.steps[req.Step]
	if !ok {
		return s.finish(req, fail(400, "INVALID STEP"))
	}
	// Only the configured target may be rotated, whatever the caller sends.
	id, err := s.Vault.SecretID(ctx, secret.TunnelTokenName)
	if err != nil {
		return s.finish(req, s.internal("find the tunnel token secret", err))
	}
	if subtle.ConstantTimeCompare([]byte(id), []byte(req.SecretID)) != 1 {
		return s.finish(req, fail(400, "secret is not the rotation target"))
	}
	return s.finish(req, h(ctx, req))
}

// FailedMessage is logged for every step that does not answer 200. The tunnel-token stack's alert
// matches this exact text (alerts.tf), so change both together.
const FailedMessage = "tunnel rotation step unsuccessful"

const ForeignMessage = "foreign tunnel connector"

func (s *Service) finish(req Request, r Response) Response {
	if r.ResponseCode != 200 {
		s.Log.Error(FailedMessage, "step", string(req.Step), "responseCode", r.ResponseCode, "message", r.ReturnMessage)
		return r
	}
	s.Log.Info("rotation step", "step", string(req.Step), "responseCode", r.ResponseCode, "message", r.ReturnMessage)
	return r
}

func ok(version int64, msg string) Response {
	return Response{ResponseCode: 200, VersionNo: &version, ReturnMessage: msg}
}

func fail(code int, msg string) Response { return Response{ResponseCode: code, ReturnMessage: msg} }

// internal logs err (which holds no secret) and answers 500 without it.
func (s *Service) internal(what string, err error) Response {
	s.Log.Error("rotation step failed", "what", what, "error", err.Error())
	return fail(500, what+" failed")
}

// target is what a step needs to act on the tunnel.
type target struct {
	creds cloudflare.Credentials
	cf    Cloudflare
}

func (s *Service) target(ctx context.Context) (target, error) {
	v, err := s.Vault.Version(ctx, secret.APITokenName, secret.Current)
	if err != nil {
		return target{}, fmt.Errorf("read %s: %w", secret.APITokenName, err)
	}
	creds, err := cloudflare.ParseCredentials([]byte(v.Content))
	if err != nil {
		return target{}, err
	}
	return target{creds: creds, cf: s.NewCloudflare(creds)}, nil
}

func (s *Service) verifyConnection(ctx context.Context, _ Request) Response {
	t, err := s.target(ctx)
	if err != nil {
		return s.internal("read the Cloudflare API token", err)
	}
	if err := t.cf.GetTunnel(ctx); err != nil {
		s.Log.Error("verify connection failed", "error", err.Error())
		if cloudflare.IsClientError(err) {
			return fail(400, "Connection to the tunnel with the API token was unsuccessful")
		}
		return fail(500, "verify connection failed")
	}
	s.checkConnectors(ctx, t, false)
	cur, err := s.Vault.Version(ctx, secret.TunnelTokenName, secret.Current)
	if err != nil {
		return s.internal("read the current tunnel token version", err)
	}
	return ok(cur.Number, "Connection using the API token was successful")
}

func (s *Service) createPendingVersion(ctx context.Context, _ Request) Response {
	cur, err := s.Vault.Version(ctx, secret.TunnelTokenName, secret.Current)
	if err != nil {
		return s.internal("read the current tunnel token version", err)
	}
	switch _, err := s.Vault.Version(ctx, secret.TunnelTokenName, secret.Pending); {
	case err == nil:
		return ok(cur.Number, "Pending version already exists")
	case !errors.Is(err, secret.ErrNoVersion):
		return s.internal("look for a pending version", err)
	}
	t, err := s.target(ctx)
	if err != nil {
		return s.internal("read the Cloudflare API token", err)
	}
	raw := make([]byte, tunneltoken.MinSecretBytes)
	if _, err := io.ReadFull(s.Rand, raw); err != nil {
		return s.internal("generate the tunnel secret", err)
	}
	tok, err := tunneltoken.Token{Account: t.creds.AccountID, Tunnel: t.creds.TunnelID, Secret: raw}.Encode()
	if err != nil {
		return s.internal("encode the tunnel token", err)
	}
	if err := s.Vault.AddPending(ctx, secret.TunnelTokenName, tok); err != nil {
		return s.internal("store the pending version", err)
	}
	return ok(cur.Number, "Pending version created successfully")
}

// pending returns the pending version, decoded, or a ready 404 response.
func (s *Service) pending(ctx context.Context, t target) (secret.Version, tunneltoken.Token, *Response) {
	v, err := s.Vault.Version(ctx, secret.TunnelTokenName, secret.Pending)
	if errors.Is(err, secret.ErrNoVersion) {
		r := fail(404, "No pending version exists")
		return secret.Version{}, tunneltoken.Token{}, &r
	}
	if err != nil {
		r := s.internal("read the pending version", err)
		return secret.Version{}, tunneltoken.Token{}, &r
	}
	tok, err := tunneltoken.Decode(v.Content)
	if err != nil {
		r := s.internal("decode the pending version", err)
		return secret.Version{}, tunneltoken.Token{}, &r
	}
	if tok.Account != t.creds.AccountID || tok.Tunnel != t.creds.TunnelID {
		r := fail(500, "pending version is for another account or tunnel")
		return secret.Version{}, tunneltoken.Token{}, &r
	}
	return v, tok, nil
}

// cloudflareHas reports whether Cloudflare hands out exactly tok for the tunnel.
func (s *Service) cloudflareHas(ctx context.Context, t target, tok tunneltoken.Token) (bool, error) {
	got, err := t.cf.Token(ctx)
	if err != nil {
		return false, err
	}
	theirs, err := tunneltoken.Decode(got)
	if err != nil {
		return false, err
	}
	return tunneltoken.Equal(theirs, tok), nil
}

func (s *Service) updateTargetSystem(ctx context.Context, _ Request) Response {
	t, err := s.target(ctx)
	if err != nil {
		return s.internal("read the Cloudflare API token", err)
	}
	v, tok, early := s.pending(ctx, t)
	if early != nil {
		return *early
	}
	// A retry after the PATCH landed finds Cloudflare already on the pending secret.
	if same, err := s.cloudflareHas(ctx, t, tok); err == nil && same {
		return ok(v.Number, "Target system already updated")
	}
	if err := t.cf.SetTunnelSecret(ctx, tok.Secret); err != nil {
		return s.internal("update the tunnel secret", err)
	}
	same, err := s.cloudflareHas(ctx, t, tok)
	if err != nil {
		return s.internal("read back the tunnel token", err)
	}
	if !same {
		s.Log.Error("tunnel token read back does not match the pending version")
		return fail(500, "Target system update failed")
	}
	return ok(v.Number, "Target system updated successfully")
}

func (s *Service) verifyPendingVersion(ctx context.Context, _ Request) Response {
	t, err := s.target(ctx)
	if err != nil {
		return s.internal("read the Cloudflare API token", err)
	}
	v, tok, early := s.pending(ctx, t)
	if early != nil {
		return *early
	}
	same, err := s.cloudflareHas(ctx, t, tok)
	if err != nil {
		return s.internal("read the tunnel token", err)
	}
	if !same {
		return fail(500, "Pending version does not match the tunnel token")
	}
	return ok(v.Number, "Pending version matches the tunnel token")
}

// promotePendingVersion promotes the pending version after Cloudflare is seen to serve it.
// Vault passes the version UPDATE_TARGET_SYSTEM returned, but the pending version is the one
// to promote whatever the request says, so a retry after a lost response finds nothing pending
// and succeeds with the current version.
func (s *Service) promotePendingVersion(ctx context.Context, _ Request) Response {
	t, err := s.target(ctx)
	if err != nil {
		return s.internal("read the Cloudflare API token", err)
	}
	v, tok, early := s.pending(ctx, t)
	if early != nil {
		if early.ResponseCode != 404 {
			return *early
		}
		cur, err := s.Vault.Version(ctx, secret.TunnelTokenName, secret.Current)
		if err != nil {
			return s.internal("read the current tunnel token version", err)
		}
		// A retry after a lost response: the eviction may not have run the first time, and it is idempotent.
		s.checkConnectors(ctx, t, true)
		return ok(cur.Number, "Nothing pending; the current version is already in place")
	}
	same, err := s.cloudflareHas(ctx, t, tok)
	if err != nil {
		return s.internal("read the tunnel token", err)
	}
	if !same {
		return fail(500, "Pending version does not match the tunnel token; not promoted")
	}
	if err := s.Vault.Promote(ctx, secret.TunnelTokenName, v.Number); err != nil {
		return s.internal("promote the pending version", err)
	}
	s.checkConnectors(ctx, t, true)
	return ok(v.Number, "Successfully promoted the pending version")
}

// checkConnectors logs every connector that connects from outside the cluster's egress IP, and
// with evict removes it from the tunnel. A stolen tunnel token lets anyone run a connector and
// receive traffic; this is how that shows up. It never fails the step: every problem is logged.
// Logs hold the connector's client id and IP, never a token.
func (s *Service) checkConnectors(ctx context.Context, t target, evict bool) {
	egress, err := netip.ParseAddr(s.ClusterEgressIP)
	if err != nil {
		// Without a valid IP every connector would look foreign, so do nothing rather than evict them all.
		s.Log.Warn("foreign connector check skipped: CLUSTER_EGRESS_IP is not set to an IP address")
		return
	}
	conns, err := t.cf.Connections(ctx)
	if err != nil {
		s.Log.Error("list tunnel connections failed", "error", err.Error())
		return
	}
	seen := map[string]bool{}
	for _, c := range conns {
		if from, err := netip.ParseAddr(c.OriginIP); err == nil && from.Unmap() == egress.Unmap() {
			continue
		}
		if seen[c.ClientID] {
			continue
		}
		seen[c.ClientID] = true
		s.Log.Warn(ForeignMessage, "clientId", c.ClientID, "originIp", c.OriginIP, "evicting", evict)
		if !evict {
			continue
		}
		if err := t.cf.DeleteConnector(ctx, c.ClientID); err != nil {
			s.Log.Error("evict foreign connector failed", "clientId", c.ClientID, "error", err.Error())
		}
	}
}
