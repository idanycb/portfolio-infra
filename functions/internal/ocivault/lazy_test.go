package ocivault_test

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/secrets"
	"github.com/oracle/oci-go-sdk/v65/vault"

	"github.com/idanycb/portfolio-infra/functions/internal/cloudflare"
	"github.com/idanycb/portfolio-infra/functions/internal/delivery"
	"github.com/idanycb/portfolio-infra/functions/internal/ocivault"
	"github.com/idanycb/portfolio-infra/functions/internal/rotation"
)

type notFoundSecrets struct{}

func (notFoundSecrets) GetSecretBundleByName(context.Context, secrets.GetSecretBundleByNameRequest) (secrets.GetSecretBundleByNameResponse, error) {
	return secrets.GetSecretBundleByNameResponse{}, errors.New("no bundle")
}

type noVaults struct{}

func (noVaults) ListSecrets(context.Context, vault.ListSecretsRequest) (vault.ListSecretsResponse, error) {
	return vault.ListSecretsResponse{}, nil
}

func (noVaults) UpdateSecret(context.Context, vault.UpdateSecretRequest) (vault.UpdateSecretResponse, error) {
	return vault.UpdateSecretResponse{}, nil
}

// A credential error at connect time is the request's error response, and the next request connects again.
func TestConnectErrorIsTheRequestsErrorAndIsRetried(t *testing.T) {
	connects := 0
	store := ocivault.NewLazy(func() (ocivault.SecretsAPI, ocivault.VaultsAPI, error) {
		connects++
		if connects <= 2 {
			return nil, nil, errors.New("can not read private privateKey pem from file")
		}
		return notFoundSecrets{}, noVaults{}, nil
	}, "vault-1", "comp-1")
	var logs strings.Builder
	log := slog.New(slog.NewJSONHandler(&logs, nil))

	svc := rotation.New(store, func(cloudflare.Credentials) rotation.Cloudflare { return nil }, strings.NewReader(""), log, "")
	resp := svc.Invoke(context.Background(), []byte(`{"step":"VERIFY_CONNECTION","secretId":"s","versionNo":1}`))
	if resp.ResponseCode != 500 || strings.Contains(resp.ReturnMessage, "pem") {
		t.Fatalf("rotation response = %+v, want 500 with a short message", resp)
	}

	h := delivery.New(store, nil, log)
	req := httptest.NewRequest(http.MethodGet, "/version", nil)
	req.Header.Set("Authorization", "Bearer "+jwt(delivery.SubjectWatcher))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("delivery status = %d, want 502", rec.Code)
	}
	if !strings.Contains(logs.String(), "can not read private privateKey pem from file") {
		t.Fatalf("logs do not name the connect error: %s", logs.String())
	}

	if _, err := store.SecretID(context.Background(), "n"); err == nil || connects != 3 {
		t.Fatalf("third use: err = %v, connects = %d; want a fresh connect and the lookup's own error", err, connects)
	}
}

func jwt(sub string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"none"}`) + "." + enc(`{"sub":"`+sub+`"}`) + ".sig"
}
