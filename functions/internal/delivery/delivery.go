// Package delivery serves the current tunnel token to cloudflared, behind an API Gateway.
//
// The gateway has already verified the caller's Kubernetes service-account JWT. This is the
// second guard: it decodes the forwarded bearer token without re-verifying it and requires the
// subject the route is meant for, so a gateway deployment that is wired to the wrong route
// still cannot hand the token to the wrong service account.
package delivery

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/idanycb/portfolio-infra/functions/internal/secret"
)

// Subjects allowed per route, fixed by the tunnel-token contract.
const (
	SubjectCloudflared = "system:serviceaccount:cloudflared:cloudflared"
	SubjectWatcher     = "system:serviceaccount:cloudflared:tunnel-token-watcher"
)

// Vault reads the current version of the tunnel token secret.
type Vault interface {
	Version(ctx context.Context, name string, stage secret.Stage) (secret.Version, error)
}

type route struct {
	subject string
	body    func(secret.Version) string
}

// Handler is the delivery function's HTTP handler.
type Handler struct {
	vault  Vault
	log    *slog.Logger
	routes map[string]route
}

// New returns the handler for GET /token and GET /version.
func New(v Vault, log *slog.Logger) *Handler {
	return &Handler{vault: v, log: log, routes: map[string]route{
		"token":   {subject: SubjectCloudflared, body: func(v secret.Version) string { return v.Content }},
		"version": {subject: SubjectWatcher, body: func(v secret.Version) string { return strconv.FormatInt(v.Number, 10) }},
	}}
}

// ServeHTTP implements http.Handler. The route is the last path segment, so the gateway
// deployment's path prefix does not matter.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt, found := h.routes[path.Base(r.URL.Path)]
	if !found {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sub, err := subject(r.Header.Get("Authorization"))
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if sub != rt.subject {
		h.log.Warn("delivery refused", "route", path.Base(r.URL.Path), "sub", sub)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	v, err := h.vault.Version(r.Context(), secret.TunnelTokenName, secret.Current)
	if err != nil {
		h.log.Error("delivery failed", "route", path.Base(r.URL.Path), "error", err.Error())
		http.Error(w, "unavailable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(rt.body(v)))
}

// errNoSubject is returned for a missing or malformed bearer token.
type errNoSubject struct{}

func (errNoSubject) Error() string { return "no usable bearer token" }

// subject returns the "sub" claim of the bearer JWT in an Authorization header value.
// It does not verify the signature: the gateway did.
func subject(authorization string) (string, error) {
	scheme, tok, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || len(tok) > 16<<10 {
		return "", errNoSubject{}
	}
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return "", errNoSubject{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", errNoSubject{}
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Sub == "" {
		return "", errNoSubject{}
	}
	return claims.Sub, nil
}
