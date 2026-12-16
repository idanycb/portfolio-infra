// Package ocivault reads and writes the tunnel's secrets in OCI Vault.
//
// It is the only package that imports the OCI SDK. Secrets are found by name, so no OCID is
// configured: the vault ID is enough to read a bundle by name, and the compartment ID is
// enough to resolve a secret's OCID when a version has to be written.
package ocivault

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/common/auth"
	"github.com/oracle/oci-go-sdk/v65/secrets"
	"github.com/oracle/oci-go-sdk/v65/vault"

	"github.com/idanycb/portfolio-infra/functions/internal/secret"
)

// SecretsAPI is the part of secrets.SecretsClient used here.
type SecretsAPI interface {
	GetSecretBundleByName(context.Context, secrets.GetSecretBundleByNameRequest) (secrets.GetSecretBundleByNameResponse, error)
}

// VaultsAPI is the part of vault.VaultsClient used here.
type VaultsAPI interface {
	ListSecrets(context.Context, vault.ListSecretsRequest) (vault.ListSecretsResponse, error)
	UpdateSecret(context.Context, vault.UpdateSecretRequest) (vault.UpdateSecretResponse, error)
}

// Store is a view of one vault in one compartment. It connects on first use, so a function
// whose credentials are not usable yet still starts, and the failure is the request's error.
type Store struct {
	connect       func() (SecretsAPI, VaultsAPI, error)
	vaultID       string
	compartmentID string

	mu      sync.Mutex
	secrets SecretsAPI
	vaults  VaultsAPI
}

// New wires a Store to the SDK clients. compartmentID may be empty for read-only use.
func New(s SecretsAPI, v VaultsAPI, vaultID, compartmentID string) *Store {
	return NewLazy(func() (SecretsAPI, VaultsAPI, error) { return s, v, nil }, vaultID, compartmentID)
}

// NewLazy returns a Store that calls connect on first use, and again on the next use after a failure.
func NewLazy(connect func() (SecretsAPI, VaultsAPI, error), vaultID, compartmentID string) *Store {
	return &Store{connect: connect, vaultID: vaultID, compartmentID: compartmentID}
}

// NewResourcePrincipal returns a Store that authenticates as the running function.
func NewResourcePrincipal(vaultID, compartmentID string) *Store {
	return NewLazy(func() (SecretsAPI, VaultsAPI, error) {
		if vaultID == "" {
			return nil, nil, errors.New("VAULT_ID is not set")
		}
		return connectResourcePrincipal()
	}, vaultID, compartmentID)
}

func connectResourcePrincipal() (SecretsAPI, VaultsAPI, error) {
	provider, err := auth.ResourcePrincipalConfigurationProvider()
	if err != nil {
		return nil, nil, fmt.Errorf("resource principal: %w", err)
	}
	sc, err := secrets.NewSecretsClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("secrets client: %w", err)
	}
	vc, err := vault.NewVaultsClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, nil, fmt.Errorf("vaults client: %w", err)
	}
	return sc, vc, nil
}

func (s *Store) clients() (SecretsAPI, VaultsAPI, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.secrets == nil {
		sc, vc, err := s.connect()
		if err != nil {
			return nil, nil, fmt.Errorf("connect to OCI Vault: %w", err)
		}
		s.secrets, s.vaults = sc, vc
	}
	return s.secrets, s.vaults, nil
}

// Version returns the version of the named secret in the given stage, or secret.ErrNoVersion.
func (s *Store) Version(ctx context.Context, name string, stage secret.Stage) (secret.Version, error) {
	sc, _, err := s.clients()
	if err != nil {
		return secret.Version{}, err
	}
	resp, err := sc.GetSecretBundleByName(ctx, secrets.GetSecretBundleByNameRequest{
		SecretName: common.String(name),
		VaultId:    common.String(s.vaultID),
		Stage:      secrets.GetSecretBundleByNameStageEnum(stage),
	})
	if err != nil {
		if statusOf(err) == http.StatusNotFound {
			return secret.Version{}, secret.ErrNoVersion
		}
		return secret.Version{}, fmt.Errorf("read %s %s: %w", name, stage, scrub(err))
	}
	b64, ok := resp.SecretBundleContent.(secrets.Base64SecretBundleContentDetails)
	if !ok || b64.Content == nil || resp.VersionNumber == nil {
		return secret.Version{}, fmt.Errorf("read %s %s: unexpected bundle shape", name, stage)
	}
	raw, err := base64.StdEncoding.DecodeString(*b64.Content)
	if err != nil {
		return secret.Version{}, fmt.Errorf("read %s %s: content is not base64", name, stage)
	}
	return secret.Version{Number: *resp.VersionNumber, Content: string(raw)}, nil
}

// SecretID resolves the OCID of the named secret in the configured vault and compartment. A secret
// that is UPDATING counts: adding a version puts it there for a few seconds, and the next rotation
// step runs right after.
func (s *Store) SecretID(ctx context.Context, name string) (string, error) {
	if s.compartmentID == "" {
		return "", errors.New("SECRET_COMPARTMENT_ID is not set")
	}
	_, vc, err := s.clients()
	if err != nil {
		return "", err
	}
	resp, err := vc.ListSecrets(ctx, vault.ListSecretsRequest{
		CompartmentId: common.String(s.compartmentID),
		VaultId:       common.String(s.vaultID),
		Name:          common.String(name),
	})
	if err != nil {
		return "", fmt.Errorf("find secret %s: %w", name, scrub(err))
	}
	var ids []string
	for _, it := range resp.Items {
		if it.Id != nil && (it.LifecycleState == vault.SecretSummaryLifecycleStateActive || it.LifecycleState == vault.SecretSummaryLifecycleStateUpdating) {
			ids = append(ids, *it.Id)
		}
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("find secret %s: want exactly one active or updating secret, found %d", name, len(ids))
	}
	return ids[0], nil
}

// AddPending stores content as a new PENDING version of the named secret.
func (s *Store) AddPending(ctx context.Context, name, content string) error {
	id, err := s.SecretID(ctx, name)
	if err != nil {
		return err
	}
	_, vc, _ := s.clients()
	_, err = vc.UpdateSecret(ctx, vault.UpdateSecretRequest{
		SecretId: common.String(id),
		UpdateSecretDetails: vault.UpdateSecretDetails{
			SecretContent: vault.Base64SecretContentDetails{
				Content: common.String(base64.StdEncoding.EncodeToString([]byte(content))),
				Stage:   vault.SecretContentDetailsStagePending,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("add pending version of %s: %w", name, scrub(err))
	}
	return nil
}

// Promote makes version number the CURRENT version of the named secret.
func (s *Store) Promote(ctx context.Context, name string, number int64) error {
	id, err := s.SecretID(ctx, name)
	if err != nil {
		return err
	}
	_, vc, _ := s.clients()
	_, err = vc.UpdateSecret(ctx, vault.UpdateSecretRequest{
		SecretId:            common.String(id),
		UpdateSecretDetails: vault.UpdateSecretDetails{CurrentVersionNumber: common.Int64(number)},
	})
	if err != nil {
		return fmt.Errorf("promote version %d of %s: %w", number, name, scrub(err))
	}
	return nil
}

func statusOf(err error) int {
	var se common.ServiceError
	if errors.As(err, &se) {
		return se.GetHTTPStatusCode()
	}
	return 0
}

// scrub reduces an SDK error to its status, code and request ID. SDK errors carry the
// service message, which never holds secret content, but a short form keeps logs small.
func scrub(err error) error {
	var se common.ServiceError
	if errors.As(err, &se) {
		return fmt.Errorf("HTTP %d %s (opc-request-id %s)", se.GetHTTPStatusCode(), se.GetCode(), se.GetOpcRequestID())
	}
	return errors.New("request failed")
}
