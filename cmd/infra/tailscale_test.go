//go:build linux

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
)

func fill(t *testing.T, v string) *secret {
	t.Helper()
	s, err := newSecret(4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.destroy)
	if err := s.writeString(v); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVaultRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "tailscale-oauth.age")
	plain := "kClient123\ntskey-client-kClient123-s3cr3t"
	if err := seal(path, fill(t, "correct horse battery"), []byte(plain)); err != nil {
		t.Fatal(err)
	}

	out := fill(t, "")
	if err := decrypt(path, fill(t, "correct horse battery"), out); err != nil {
		t.Fatal(err)
	}
	if string(out.bytes()) != plain {
		t.Errorf("decrypted %q, want %q", out.bytes(), plain)
	}
	if err := decrypt(path, fill(t, "wrong passphrase!"), fill(t, "")); err == nil {
		t.Error("decrypt with the wrong passphrase succeeded")
	}
}

func TestExchangeSendsClientAndNarrowsScope(t *testing.T) {
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/oauth/token" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(body))
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tskey-api-access", "expires_in": 3600})
	}))
	defer srv.Close()

	token, err := exchange(srv.URL, []byte("kClient123\ntskey-client-k+/=&x"), scopes, "tag:portfolio-router")
	if err != nil {
		t.Fatal(err)
	}
	if token != "tskey-api-access" {
		t.Errorf("token = %q", token)
	}
	want := map[string]string{
		"grant_type":    "client_credentials",
		"client_id":     "kClient123",
		"client_secret": "tskey-client-k+/=&x",
		"scope":         "auth_keys policy_file",
		"tags":          "tag:portfolio-router",
	}
	for k, v := range want {
		if form.Get(k) != v {
			t.Errorf("form %s = %q, want %q", k, form.Get(k), v)
		}
	}
}

func TestCreateAuthKeyIsSingleUseTaggedAndPreauthorized(t *testing.T) {
	var auth string
	var req map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/tailnet/-/keys" {
			http.NotFound(w, r)
			return
		}
		auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&req)
		json.NewEncoder(w).Encode(map[string]any{"id": "k1", "key": "tskey-auth-k1-xyz", "expires": "2030-01-01T00:00:00Z"})
	}))
	defer srv.Close()

	key, err := createAuthKey(srv.URL, "tskey-api-access", router{Hostname: "portfolio-router", Tag: "tag:portfolio-router"})
	if err != nil {
		t.Fatal(err)
	}
	if key != "tskey-auth-k1-xyz" || auth != "Bearer tskey-api-access" {
		t.Errorf("key = %q, auth = %q", key, auth)
	}
	create := req["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if create["reusable"] != false || create["ephemeral"] != false || create["preauthorized"] != true {
		t.Errorf("capabilities = %v", create)
	}
	if tags := create["tags"].([]any); len(tags) != 1 || tags[0] != "tag:portfolio-router" {
		t.Errorf("tags = %v", tags)
	}
	if req["expirySeconds"] != float64(3600) {
		t.Errorf("expirySeconds = %v", req["expirySeconds"])
	}
}

func TestStripsLongLivedCredentials(t *testing.T) {
	env := withoutTailscaleCreds([]string{"PATH=/bin", "TAILSCALE_OAUTH_CLIENT_SECRET=x", "TAILSCALE_API_KEY=y", "TAILSCALE_OAUTH_CLIENT_ID=z", "TF_VAR_tailscale_auth_key=old"})
	if len(env) != 1 || env[0] != "PATH=/bin" {
		t.Errorf("env = %v", env)
	}
}

func TestStoringTheClientIsOptIn(t *testing.T) {
	for answer, want := range map[string]bool{
		"": false, "n": false, "no": false, "yep": false, " ": false,
		"y": true, "Y": true, "yes": true, " YES ": true,
	} {
		if got := isYes([]byte(answer)); got != want {
			t.Errorf("isYes(%q) = %v, want %v", answer, got, want)
		}
	}
}
