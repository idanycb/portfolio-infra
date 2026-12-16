package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestClusterKeysBecomeThePEMsTheyCameFrom(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "RSA", "kid": "r1", "alg": "RS256", "n": b64(rk.N.Bytes()), "e": b64(big.NewInt(int64(rk.E)).Bytes())},
		{"kty": "EC", "kid": "e1", "crv": "P-256", "x": b64(ek.X.Bytes()), "y": b64(ek.Y.Bytes())},
	}})
	keys, err := parseSigningKeys([]byte(`{"issuer":"https://kubernetes.default.svc.cluster.local"}`), jwks)
	if err != nil {
		t.Fatal(err)
	}
	if keys.Issuer != "https://kubernetes.default.svc.cluster.local" || strings.Join(keys.Kids, ",") != "r1,e1" {
		t.Fatalf("keys = %+v", keys)
	}
	for i, want := range []any{&rk.PublicKey, &ek.PublicKey} {
		block, _ := pem.Decode([]byte(keys.PEMs[i]))
		if block == nil || block.Type != "PUBLIC KEY" {
			t.Fatalf("PEM %d: %q", i, keys.PEMs[i])
		}
		got, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !got.(interface{ Equal(crypto.PublicKey) bool }).Equal(want) {
			t.Errorf("PEM %d is not the published key", i)
		}
	}
	if _, err := parseSigningKeys([]byte(`{"issuer":"x"}`), []byte(`{"keys":[{"kty":"oct","kid":"s"}]}`)); err == nil {
		t.Error("a symmetric key was accepted")
	}
}

func TestDecodeJWTReadsKidAndClaims(t *testing.T) {
	token := b64([]byte(`{"alg":"RS256","kid":"r1"}`)) + "." +
		b64([]byte(`{"iss":"i","sub":"system:serviceaccount:a:b","aud":["infisical"],"exp":700,"iat":100}`)) + ".sig"
	kid, c, err := decodeJWT(token)
	if err != nil || kid != "r1" || c.Sub != "system:serviceaccount:a:b" || c.audiences()[0] != "infisical" || c.Exp-c.Iat != 600 {
		t.Fatalf("kid %q claims %+v err %v", kid, c, err)
	}
	_, c, _ = decodeJWT(b64([]byte(`{}`)) + "." + b64([]byte(`{"aud":"one"}`)) + ".s")
	if c.audiences()[0] != "one" {
		t.Errorf("string aud = %v", c.audiences())
	}
}

// fakeInfisical records JWT Auth calls; configured says whether the identity already has JWT Auth.
func fakeInfisical(t *testing.T, configured bool) (*infisical, *[]string, *map[string]any) {
	t.Helper()
	return fakeInfisicalWith(t, configured, map[string]any{
		"publicKeys": []string{"OLD"}, "boundIssuer": "i", "boundAudiences": "", "boundSubject": refresherSubject,
		"accessTokenTTL": 120, "accessTokenMaxTTL": 120, "accessTokenNumUsesLimit": 0,
	})
}

// fakeInfisicalWith is fakeInfisical with the JWT Auth config the identity already has.
func fakeInfisicalWith(t *testing.T, configured bool, registered map[string]any) (*infisical, *[]string, *map[string]any) {
	t.Helper()
	var calls []string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer user-token" && r.URL.Path != "/api/v1/auth/jwt-auth/login" {
			http.Error(w, "no auth", 401)
			return
		}
		switch {
		case r.Method == http.MethodGet && !configured:
			http.Error(w, `{"message":"not found"}`, 404)
		case r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(map[string]any{"identityJwtAuth": registered})
		case r.URL.Path == "/api/v1/auth/jwt-auth/login":
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
			if body["jwt"] != "good" {
				http.Error(w, `{"message":"invalid jwt"}`, 401)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"accessToken": "at", "expiresIn": 120, "accessTokenMaxTTL": 120, "tokenType": "Bearer"})
		default:
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
			json.NewEncoder(w).Encode(map[string]any{"identityJwtAuth": map[string]any{}})
		}
	}))
	t.Cleanup(srv.Close)
	return &infisical{api: srv.URL, token: "user-token", client: srv.Client()}, &calls, &body
}

func TestJWTAuthIsBoundToTheRefresherWithShortTokensAndNoAudience(t *testing.T) {
	inf, calls, body := fakeInfisical(t, false)
	keys := signingKeys{Issuer: "https://issuer", Kids: []string{"r1"}, PEMs: []string{"PEM1"}}
	if err := inf.configureJWTAuth("id-1", desiredJWTAuth(keys)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, ", "); got != "GET /api/v1/auth/jwt-auth/identities/id-1, POST /api/v1/auth/jwt-auth/identities/id-1" {
		t.Errorf("calls = %s", got)
	}
	b := *body
	want := map[string]any{
		"configurationType": "static", "boundIssuer": "https://issuer", "boundAudiences": "",
		"boundSubject":   "system:serviceaccount:external-secrets:infisical-jwt-refresher",
		"accessTokenTTL": float64(120), "accessTokenMaxTTL": float64(120), "accessTokenNumUsesLimit": float64(0),
	}
	for k, v := range want {
		if b[k] != v {
			t.Errorf("%s = %v, want %v", k, b[k], v)
		}
	}
	if _, ok := b["accessTokenTrustedIps"]; ok {
		t.Errorf("accessTokenTrustedIps was sent: the free plan rejects IP pinning, got %v", b["accessTokenTrustedIps"])
	}
	if pk, _ := json.Marshal(b["publicKeys"]); string(pk) != `["PEM1"]` {
		t.Errorf("publicKeys = %s", pk)
	}
}

func TestReconfiguringUpdatesInPlace(t *testing.T) {
	inf, calls, _ := fakeInfisical(t, true)
	if err := inf.configureJWTAuth("id-1", desiredJWTAuth(signingKeys{Issuer: "i", PEMs: []string{"NEW"}})); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[len(*calls)-1]; got != "PATCH /api/v1/auth/jwt-auth/identities/id-1" {
		t.Errorf("last call = %s", got)
	}
}

func TestDriftCheckFlagsRotatedKeys(t *testing.T) {
	inf, _, _ := fakeInfisical(t, true)
	s := &infisicalSetup{inf: inf, identity: "id-1", keys: signingKeys{Issuer: "i", Kids: []string{"new"}, PEMs: []string{"NEW"}}}
	if r := s.keysRegistered(); r.ok {
		t.Error("rotated key not flagged")
	}
	s.keys.PEMs = []string{"OLD\n"}
	if r := s.keysRegistered(); !r.ok {
		t.Errorf("matching keys flagged: %v", r.lines)
	}
}

func TestDriftCheckFlagsAccessTokenSettings(t *testing.T) {
	for name, reg := range map[string]map[string]any{
		"old 30-minute TTL":   {"publicKeys": []string{"OLD"}, "boundIssuer": "i", "boundSubject": refresherSubject, "accessTokenTTL": 1800, "accessTokenMaxTTL": 1800},
		"long max TTL":        {"publicKeys": []string{"OLD"}, "boundIssuer": "i", "boundSubject": refresherSubject, "accessTokenTTL": 120, "accessTokenMaxTTL": 1800},
		"a limited use count": {"publicKeys": []string{"OLD"}, "boundIssuer": "i", "boundSubject": refresherSubject, "accessTokenTTL": 120, "accessTokenMaxTTL": 120, "accessTokenNumUsesLimit": 5},
	} {
		t.Run(name, func(t *testing.T) {
			inf, _, _ := fakeInfisicalWith(t, true, reg)
			s := &infisicalSetup{inf: inf, identity: "id-1", keys: signingKeys{Issuer: "i", Kids: []string{"k"}, PEMs: []string{"OLD"}}}
			if r := s.keysRegistered(); r.ok || !strings.Contains(strings.Join(r.lines, "\n"), "infra cluster-keys") {
				t.Errorf("drift not flagged: %+v", r)
			}
		})
	}
}

func TestLoginReportsLifetimeButNotTheToken(t *testing.T) {
	inf, _, _ := fakeInfisical(t, true)
	ttl, err := inf.jwtLogin("id-1", "good")
	if err != nil || ttl.Seconds() != 120 {
		t.Fatalf("ttl %v err %v", ttl, err)
	}
	if _, err := inf.jwtLogin("id-1", "bad"); err == nil || !strings.Contains(err.Error(), "invalid jwt") {
		t.Errorf("bad token: %v", err)
	}
}

func TestOnlyA401Or403CountsAsARefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		err error
		ok  bool
	}{
		"accepted":      {nil, false},
		"401":           {&loginError{status: 401, msg: "invalid signature"}, true},
		"403":           {&loginError{status: 403, msg: "audience not allowed"}, true},
		"500":           {&loginError{status: 500, msg: "Something went wrong"}, false},
		"400":           {&loginError{status: 400, msg: "bad request"}, false},
		"network error": {errors.New("could not reach"), false},
		"wrapped 403":   {fmt.Errorf("login: %w", &loginError{status: 403}), true},
	} {
		t.Run(name, func(t *testing.T) {
			if r := refusal(tc.err); r.ok != tc.ok {
				t.Errorf("refusal(%v).ok = %v, want %v", tc.err, r.ok, tc.ok)
			}
		})
	}
}

// Infisical#7462: a bound audience makes every Kubernetes token login answer HTTP 500, so a
// config that binds one again (or binds another subject) must show up as drift.
func TestDriftCheckFlagsABoundAudienceOrAnotherSubject(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"publicKeys": []string{"OLD"}, "boundIssuer": "i", "boundAudiences": "", "boundSubject": refresherSubject,
			"accessTokenTTL": 120, "accessTokenMaxTTL": 120}
	}
	keys := signingKeys{Issuer: "i", Kids: []string{"k"}, PEMs: []string{"OLD"}}
	inf, _, _ := fakeInfisicalWith(t, true, base())
	if r := (&infisicalSetup{inf: inf, identity: "id-1", keys: keys}).keysRegistered(); !r.ok {
		t.Fatalf("the intended config was flagged: %v", r.lines)
	}
	for name, change := range map[string][2]string{
		"audience bound again": {"boundAudiences", "infisical"},
		"another subject":      {"boundSubject", "system:serviceaccount:external-secrets:default"},
	} {
		t.Run(name, func(t *testing.T) {
			reg := base()
			reg[change[0]] = change[1]
			inf, _, _ := fakeInfisicalWith(t, true, reg)
			r := (&infisicalSetup{inf: inf, identity: "id-1", keys: keys}).keysRegistered()
			if r.ok || !strings.Contains(strings.Join(r.lines, "\n"), "infra cluster-keys") {
				t.Errorf("not flagged: %+v", r)
			}
		})
	}
}
