package main

import (
	"os"
	"strings"
	"testing"
)

// bootstrapOutput reads the bootstrap stack's outputs with the given DEFAULT profile and returns the oci calls.
func bootstrapOutput(t *testing.T, profile, passphraseEnv string) (string, error) {
	t.Helper()
	ciRepo(t)
	os.WriteFile("oci-config", []byte("[DEFAULT]\ntenancy = ocid1.tenancy.x\nregion = eu-frankfurt-1\n"+profile), 0o600)
	os.WriteFile("plain.pem", []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600)
	os.WriteFile("locked.pem", []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"), 0o600)
	t.Setenv("OCI_CLI_PASSPHRASE", passphraseEnv)
	err := dispatch([]string{"output", "bootstrap"})
	return readFile(t, os.Getenv("CALLS")), err
}

func TestSessionIsTheDefaultEvenForResourceManager(t *testing.T) {
	for name, profile := range map[string]string{
		"session profile":             "security_token_file = token\nkey_file = plain.pem\n",
		"profile without credentials": "",
	} {
		t.Run(name, func(t *testing.T) {
			calls, err := bootstrapOutput(t, profile, "")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(calls, "session validate") || strings.Contains(calls, "--auth api_key") {
				t.Errorf("want session auth, got:\n%s", calls)
			}
		})
	}
}

func TestKeyOnlyProfileUsesItsAPIKey(t *testing.T) {
	calls, err := bootstrapOutput(t, "key_file = plain.pem\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(calls, "--auth security_token") || !strings.Contains(calls, "--auth api_key") {
		t.Errorf("want API key auth, got:\n%s", calls)
	}
}

func TestEncryptedKeyWithoutTerminalPointsToSessions(t *testing.T) {
	calls, err := bootstrapOutput(t, "key_file = locked.pem\n", "")
	if err == nil || !strings.Contains(err.Error(), "oci session authenticate") {
		t.Fatalf("got %v, want an error pointing to session sign-in", err)
	}
	if strings.Contains(calls, "resource-manager") {
		t.Errorf("an oci call ran without its passphrase:\n%s", calls)
	}
}

func TestSuppliedPassphraseIsNotAskedFor(t *testing.T) {
	if _, err := bootstrapOutput(t, "key_file = locked.pem\npass_phrase = p\n", ""); err != nil {
		t.Errorf("pass_phrase in the profile: %v", err)
	}
	if _, err := bootstrapOutput(t, "key_file = locked.pem\n", "p"); err != nil {
		t.Errorf("OCI_CLI_PASSPHRASE in the environment: %v", err)
	}
}

func TestTerraformRefusesAnAPIKeyProfile(t *testing.T) {
	calls := repo(t)
	os.WriteFile("oci-config", []byte("[TERRAFORM]\ntenancy = ocid1.tenancy.x\nregion = eu-frankfurt-1\nkey_file = plain.pem\n"), 0o600)
	os.WriteFile("plain.pem", []byte("-----BEGIN PRIVATE KEY-----\n"), 0o600)
	err := dispatch([]string{"plan", "network"})
	if err == nil || !strings.Contains(err.Error(), "oci session authenticate --profile-name TERRAFORM") {
		t.Fatalf("plan with an API-key TERRAFORM profile: %v", err)
	}
	if log := readFile(t, calls); log != "" {
		t.Errorf("ran tools before refusing:\n%s", log)
	}
}
