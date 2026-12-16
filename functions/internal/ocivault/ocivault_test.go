package ocivault

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/secrets"
	"github.com/oracle/oci-go-sdk/v65/vault"

	"github.com/idanycb/portfolio-infra/functions/internal/secret"
)

type svcErr struct {
	status int
	code   string
}

func (e svcErr) Error() string          { return "service error with a message that could say anything" }
func (e svcErr) GetHTTPStatusCode() int { return e.status }
func (e svcErr) GetMessage() string     { return "message" }
func (e svcErr) GetCode() string        { return e.code }
func (e svcErr) GetOpcRequestID() string {
	return "req-1"
}

var _ common.ServiceError = svcErr{}

type fakeSecrets struct {
	req  secrets.GetSecretBundleByNameRequest
	resp secrets.GetSecretBundleByNameResponse
	err  error
}

func (f *fakeSecrets) GetSecretBundleByName(_ context.Context, r secrets.GetSecretBundleByNameRequest) (secrets.GetSecretBundleByNameResponse, error) {
	f.req = r
	return f.resp, f.err
}

type fakeVaults struct {
	list    vault.ListSecretsRequest
	items   []vault.SecretSummary
	updates []vault.UpdateSecretRequest
	err     error
}

func (f *fakeVaults) ListSecrets(_ context.Context, r vault.ListSecretsRequest) (vault.ListSecretsResponse, error) {
	f.list = r
	return vault.ListSecretsResponse{Items: f.items}, f.err
}

func (f *fakeVaults) UpdateSecret(_ context.Context, r vault.UpdateSecretRequest) (vault.UpdateSecretResponse, error) {
	f.updates = append(f.updates, r)
	return vault.UpdateSecretResponse{}, f.err
}

func bundle(n int64, content string) secrets.GetSecretBundleByNameResponse {
	var r secrets.GetSecretBundleByNameResponse
	r.VersionNumber = common.Int64(n)
	r.SecretBundleContent = secrets.Base64SecretBundleContentDetails{
		Content: common.String(base64.StdEncoding.EncodeToString([]byte(content))),
	}
	return r
}

func TestVersionReadsByNameAndStage(t *testing.T) {
	fs := &fakeSecrets{resp: bundle(4, "the token")}
	s := New(fs, &fakeVaults{}, "vault-1", "comp-1")
	v, err := s.Version(context.Background(), secret.TunnelTokenName, secret.Pending)
	if err != nil || v.Number != 4 || v.Content != "the token" {
		t.Fatalf("%+v %v", v, err)
	}
	if *fs.req.SecretName != secret.TunnelTokenName || *fs.req.VaultId != "vault-1" || fs.req.Stage != secrets.GetSecretBundleByNameStagePending {
		t.Fatalf("request %+v", fs.req)
	}
}

func TestVersionErrors(t *testing.T) {
	ctx := context.Background()
	s := New(&fakeSecrets{err: svcErr{status: 404, code: "NotAuthorizedOrNotFound"}}, &fakeVaults{}, "v", "c")
	if _, err := s.Version(ctx, "x", secret.Pending); !errors.Is(err, secret.ErrNoVersion) {
		t.Fatalf("404 should be ErrNoVersion, got %v", err)
	}
	s = New(&fakeSecrets{err: svcErr{status: 500, code: "InternalError"}}, &fakeVaults{}, "v", "c")
	_, err := s.Version(ctx, "x", secret.Current)
	if err == nil || errors.Is(err, secret.ErrNoVersion) || strings.Contains(err.Error(), "could say anything") || !strings.Contains(err.Error(), "InternalError") {
		t.Fatalf("500: %v", err)
	}
	bad := bundle(1, "x")
	bad.SecretBundleContent = secrets.Base64SecretBundleContentDetails{Content: common.String("%%%")}
	if _, err := New(&fakeSecrets{resp: bad}, &fakeVaults{}, "v", "c").Version(ctx, "x", secret.Current); err == nil {
		t.Fatal("accepted non-base64 content")
	}
	if _, err := New(&fakeSecrets{resp: secrets.GetSecretBundleByNameResponse{}}, &fakeVaults{}, "v", "c").Version(ctx, "x", secret.Current); err == nil {
		t.Fatal("accepted an empty bundle")
	}
}

func TestSecretID(t *testing.T) {
	ctx := context.Background()
	summary := func(id string, state vault.SecretSummaryLifecycleStateEnum) vault.SecretSummary {
		return vault.SecretSummary{Id: common.String(id), LifecycleState: state}
	}
	fv := &fakeVaults{}
	s := New(&fakeSecrets{}, fv, "vault-1", "comp-1")
	// Adding a version leaves the secret UPDATING while the next rotation step looks it up.
	for _, state := range []vault.SecretSummaryLifecycleStateEnum{vault.SecretSummaryLifecycleStateActive, vault.SecretSummaryLifecycleStateUpdating} {
		fv.items = []vault.SecretSummary{summary("ocid1.old", vault.SecretSummaryLifecycleStatePendingDeletion), summary("ocid1.s", state)}
		id, err := s.SecretID(ctx, "name")
		if err != nil || id != "ocid1.s" {
			t.Fatalf("%s: %q %v", state, id, err)
		}
	}
	if *fv.list.CompartmentId != "comp-1" || *fv.list.VaultId != "vault-1" || *fv.list.Name != "name" {
		t.Fatalf("list request %+v", fv.list)
	}
	active := vault.SecretSummaryLifecycleStateActive
	for _, items := range [][]vault.SecretSummary{nil, {summary("a", active), summary("b", active)}, {summary("d", vault.SecretSummaryLifecycleStateDeleted)}} {
		fv.items = items
		if _, err := s.SecretID(ctx, "name"); err == nil {
			t.Fatalf("%d items accepted", len(items))
		}
	}
	if _, err := New(&fakeSecrets{}, fv, "v", "").SecretID(ctx, "n"); err == nil {
		t.Fatal("no compartment accepted")
	}
}

func TestAddPendingAndPromote(t *testing.T) {
	ctx := context.Background()
	fv := &fakeVaults{items: []vault.SecretSummary{{Id: common.String("ocid1.s"), LifecycleState: vault.SecretSummaryLifecycleStateActive}}}
	s := New(&fakeSecrets{}, fv, "v", "c")
	if err := s.AddPending(ctx, "n", "TOKEN"); err != nil {
		t.Fatal(err)
	}
	if err := s.Promote(ctx, "n", 9); err != nil {
		t.Fatal(err)
	}
	add, promote := fv.updates[0], fv.updates[1]
	c, ok := add.SecretContent.(vault.Base64SecretContentDetails)
	if !ok || c.Stage != vault.SecretContentDetailsStagePending || *c.Content != base64.StdEncoding.EncodeToString([]byte("TOKEN")) || *add.SecretId != "ocid1.s" {
		t.Fatalf("add: %+v", add)
	}
	if add.CurrentVersionNumber != nil {
		t.Fatal("adding a pending version must not also promote")
	}
	if promote.SecretContent != nil || *promote.CurrentVersionNumber != 9 {
		t.Fatalf("promote: %+v", promote)
	}

	fv.err = svcErr{status: 400, code: "InvalidParameter"}
	if err := s.Promote(ctx, "n", 9); err == nil || !strings.Contains(err.Error(), "InvalidParameter") {
		t.Fatalf("promote error: %v", err)
	}
}
