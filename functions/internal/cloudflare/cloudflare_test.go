package cloudflare

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const apiToken = "super-secret-api-token"

func newServer(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return New(Credentials{AccountID: "acct", TunnelID: "tun", APIToken: apiToken}, WithBaseURL(srv.URL))
}

func reply(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func TestRequests(t *testing.T) {
	var seen []string
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+apiToken {
			t.Errorf("missing bearer token on %s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(body))
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/token"):
			reply(w, 200, `{"success":true,"errors":[],"result":"TOKEN"}`)
		default:
			reply(w, 200, `{"success":true,"errors":[],"result":{"id":"tun"}}`)
		}
	})
	ctx := context.Background()
	if err := c.GetTunnel(ctx); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if err := c.SetTunnelSecret(ctx, secret); err != nil {
		t.Fatal(err)
	}
	tok, err := c.Token(ctx)
	if err != nil || tok != "TOKEN" {
		t.Fatalf("token %q, %v", tok, err)
	}
	patch, _ := json.Marshal(map[string]string{"tunnel_secret": base64.StdEncoding.EncodeToString(secret)})
	want := []string{
		"GET /accounts/acct/cfd_tunnel/tun ",
		"PATCH /accounts/acct/cfd_tunnel/tun " + string(patch),
		"GET /accounts/acct/cfd_tunnel/tun/token ",
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("request %d: got %q want %q", i, seen[i], want[i])
		}
	}
}

func TestErrors(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		client bool
	}{
		{"forbidden", 403, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}`, true},
		{"server error", 502, `<html>bad gateway</html>`, false},
		{"200 but not success", 200, `{"success":false,"errors":[{"code":1}],"result":null}`, false},
		{"200 but not JSON", 200, `nope`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newServer(t, func(w http.ResponseWriter, r *http.Request) { reply(w, tt.status, tt.body) })
			err := c.GetTunnel(context.Background())
			if err == nil {
				t.Fatal("want an error")
			}
			if IsClientError(err) != tt.client {
				t.Fatalf("IsClientError = %v for %v", IsClientError(err), err)
			}
			if strings.Contains(err.Error(), apiToken) || strings.Contains(err.Error(), "Authentication error") || strings.Contains(err.Error(), "bad gateway") {
				t.Fatalf("error carries response or credential text: %v", err)
			}
			if _, err := c.Token(context.Background()); err == nil {
				t.Fatal("Token: want an error")
			}
		})
	}
}

func TestEmptyTokenResultIsAnError(t *testing.T) {
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) { reply(w, 200, `{"success":true,"result":""}`) })
	if _, err := c.Token(context.Background()); err == nil {
		t.Fatal("want an error")
	}
}

func TestTransportErrorHidesCredentials(t *testing.T) {
	c := New(Credentials{AccountID: "acct", TunnelID: "tun", APIToken: apiToken}, WithBaseURL("http://127.0.0.1:1"))
	err := c.GetTunnel(context.Background())
	if err == nil || strings.Contains(err.Error(), apiToken) {
		t.Fatalf("unexpected error %v", err)
	}
}

func TestParseCredentials(t *testing.T) {
	c, err := ParseCredentials([]byte(`{"account_id":"a","tunnel_id":"t","api_token":"x"}`))
	if err != nil || c.AccountID != "a" || c.TunnelID != "t" || c.APIToken != "x" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, in := range []string{``, `{`, `{"account_id":"a","tunnel_id":"t"}`, `{"api_token":"` + apiToken + `"`} {
		_, err := ParseCredentials([]byte(in))
		if err == nil || strings.Contains(err.Error(), apiToken) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestConnectionsFlattensConnectors(t *testing.T) {
	var seen string
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Method + " " + r.URL.RequestURI()
		reply(w, 200, `{"success":true,"errors":[],"result":[
			{"id":"c1","conns":[{"client_id":"c1","origin_ip":"1.2.3.4","colo_name":"DFW"},{"client_id":"c1","origin_ip":"1.2.3.4"}]},
			{"id":"c2","conns":[{"client_id":"c2","origin_ip":"5.6.7.8"}]},
			{"id":"c3","conns":[]}]}`)
	})
	got, err := c.Connections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Connection{{"c1", "1.2.3.4"}, {"c1", "1.2.3.4"}, {"c2", "5.6.7.8"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("connection %d: got %+v want %+v", i, got[i], want[i])
		}
	}
	if seen != "GET /accounts/acct/cfd_tunnel/tun/connections" {
		t.Errorf("request %q", seen)
	}
}

func TestConnectionsErrors(t *testing.T) {
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, `{"success":true,"result":{"not":"a list"}}`)
	})
	if _, err := c.Connections(context.Background()); err == nil {
		t.Fatal("want an error for an unexpected result shape")
	}
	c = newServer(t, func(w http.ResponseWriter, r *http.Request) {
		reply(w, 403, `{"success":false,"errors":[{"code":10000}]}`)
	})
	if _, err := c.Connections(context.Background()); !IsClientError(err) {
		t.Fatalf("want a client error, got %v", err)
	}
}

func TestDeleteConnectorSendsClientID(t *testing.T) {
	var seen string
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Method + " " + r.URL.RequestURI()
		reply(w, 200, `{"success":true,"errors":[],"result":null}`)
	})
	if err := c.DeleteConnector(context.Background(), "a b&c"); err != nil {
		t.Fatal(err)
	}
	if seen != "DELETE /accounts/acct/cfd_tunnel/tun/connections?client_id=a+b%26c" {
		t.Errorf("request %q", seen)
	}
}

func TestDeleteConnectorRefusesEmptyClientID(t *testing.T) {
	called := false
	c := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		reply(w, 200, `{"success":true,"result":null}`)
	})
	if err := c.DeleteConnector(context.Background(), ""); err == nil || called {
		t.Fatalf("an empty client id would remove every connector: err=%v called=%v", err, called)
	}
}
