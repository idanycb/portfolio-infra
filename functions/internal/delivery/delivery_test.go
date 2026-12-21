package delivery

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/idanycb/portfolio-infra/functions/internal/secret"
)

const tokenValue = "TUNNEL-TOKEN-VALUE"

type fakeVault struct {
	v    secret.Version
	err  error
	name string
	stg  secret.Stage
}

func (f *fakeVault) Version(_ context.Context, name string, stage secret.Stage) (secret.Version, error) {
	f.name, f.stg = name, stage
	return f.v, f.err
}

type fakeMetrics struct {
	ages []time.Duration
	err  error
}

func (f *fakeMetrics) TokenAge(_ context.Context, age time.Duration, _ time.Time) error {
	f.ages = append(f.ages, age)
	return f.err
}

// jwt builds an unsigned JWT with the given subject. The handler does not verify signatures.
func jwt(sub string) string {
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return enc(`{"alg":"RS256"}`) + "." + enc(fmt.Sprintf(`{"sub":%q,"aud":"tunnel-token"}`, sub)) + "." + enc("sig")
}

func do(t *testing.T, h http.Handler, method, target, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func newHandler(f *fakeVault) (*Handler, *bytes.Buffer) {
	logs := &bytes.Buffer{}
	return New(f, &fakeMetrics{}, slog.New(slog.NewJSONHandler(logs, nil))), logs
}

func TestRoutes(t *testing.T) {
	tests := []struct {
		path, sub, body string
	}{
		{"/token", SubjectCloudflared, tokenValue},
		{"/version", SubjectWatcher, "7"},
		{"/tunnel/v1/token", SubjectCloudflared, tokenValue}, // a gateway path prefix
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			f := &fakeVault{v: secret.Version{Number: 7, Content: tokenValue}}
			h, _ := newHandler(f)
			rec := do(t, h, http.MethodGet, tt.path, "Bearer "+jwt(tt.sub))
			if rec.Code != 200 || rec.Body.String() != tt.body {
				t.Fatalf("got %d %q", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Fatalf("content type %q", ct)
			}
			if f.name != secret.TunnelTokenName || f.stg != secret.Current {
				t.Fatalf("read %s %s", f.name, f.stg)
			}
		})
	}
}

func TestOnlyVersionReportsTheTokenAge(t *testing.T) {
	v := secret.Version{Number: 7, Content: tokenValue, Created: time.Now().Add(-48 * time.Hour)}
	for _, tt := range []struct {
		name, path, sub string
		v               secret.Version
		err             error
		reports         int
	}{
		{"version", "/version", SubjectWatcher, v, nil, 1},
		{"version when publishing fails", "/version", SubjectWatcher, v, errors.New("HTTP 500"), 1},
		{"version without a creation time", "/version", SubjectWatcher, secret.Version{Number: 7}, nil, 0},
		{"token", "/token", SubjectCloudflared, v, nil, 0},
		{"refused", "/version", SubjectCloudflared, v, nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := &fakeMetrics{err: tt.err}
			h := New(&fakeVault{v: tt.v}, m, slog.New(slog.DiscardHandler))
			rec := do(t, h, http.MethodGet, tt.path, "Bearer "+jwt(tt.sub))
			if len(m.ages) != tt.reports {
				t.Fatalf("reported %v", m.ages)
			}
			if tt.reports > 0 && (m.ages[0] < 48*time.Hour || m.ages[0] > 49*time.Hour) {
				t.Fatalf("age %v", m.ages[0])
			}
			if tt.name != "refused" && rec.Code != http.StatusOK {
				t.Fatalf("got %d: the metric must never fail the request", rec.Code)
			}
		})
	}
}

func TestWrongSubjectIsForbidden(t *testing.T) {
	for _, tt := range []struct{ path, sub string }{
		{"/token", SubjectWatcher}, // the watcher may not read the token
		{"/version", SubjectCloudflared},
		{"/token", "system:serviceaccount:default:default"},
		{"/version", "system:serviceaccount:cloudflared:cloudflared-evil"},
		{"/token", ""},
	} {
		t.Run(tt.path+" as "+tt.sub, func(t *testing.T) {
			f := &fakeVault{v: secret.Version{Number: 7, Content: tokenValue}}
			h, _ := newHandler(f)
			rec := do(t, h, http.MethodGet, tt.path, "Bearer "+jwt(tt.sub))
			want := http.StatusForbidden
			if tt.sub == "" {
				want = http.StatusUnauthorized // a token with no subject is unusable, not merely wrong
			}
			if rec.Code != want {
				t.Fatalf("got %d, want %d", rec.Code, want)
			}
			if strings.Contains(rec.Body.String(), tokenValue) || f.name != "" {
				t.Fatal("a refused call read or leaked the secret")
			}
		})
	}
}

func TestUnusableCredentials(t *testing.T) {
	for name, auth := range map[string]string{
		"none":          "",
		"basic":         "Basic abc",
		"not a jwt":     "Bearer abc",
		"bad base64":    "Bearer a.!!!.c",
		"payload array": "Bearer a." + base64.RawURLEncoding.EncodeToString([]byte(`[]`)) + ".c",
		"huge":          "Bearer " + strings.Repeat("a", 20<<10),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeVault{v: secret.Version{Number: 1, Content: tokenValue}}
			h, _ := newHandler(f)
			if rec := do(t, h, http.MethodGet, "/token", auth); rec.Code != http.StatusUnauthorized {
				t.Fatalf("got %d", rec.Code)
			}
			if f.name != "" {
				t.Fatal("read the secret without a subject")
			}
		})
	}
}

func TestOtherRequests(t *testing.T) {
	f := &fakeVault{v: secret.Version{Number: 1, Content: tokenValue}}
	h, _ := newHandler(f)
	auth := "Bearer " + jwt(SubjectCloudflared)
	if rec := do(t, h, http.MethodPost, "/token", auth); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/other", auth); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown route got %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/", auth); rec.Code != http.StatusNotFound {
		t.Fatalf("root got %d", rec.Code)
	}
}

func TestVaultFailureIsNotLeaked(t *testing.T) {
	f := &fakeVault{err: errors.New("HTTP 500 InternalError")}
	h, logs := newHandler(f)
	rec := do(t, h, http.MethodGet, "/token", "Bearer "+jwt(SubjectCloudflared))
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "InternalError") {
		t.Fatalf("got %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "InternalError") {
		t.Fatal("failure not logged")
	}
}

func TestNoTokenInLogs(t *testing.T) {
	f := &fakeVault{v: secret.Version{Number: 1, Content: tokenValue}}
	h, logs := newHandler(f)
	do(t, h, http.MethodGet, "/token", "Bearer "+jwt(SubjectCloudflared))
	do(t, h, http.MethodGet, "/token", "Bearer "+jwt(SubjectWatcher))
	if strings.Contains(logs.String(), tokenValue) || strings.Contains(logs.String(), jwt(SubjectWatcher)) {
		t.Fatalf("logs hold a secret: %s", logs)
	}
}
