// Package cloudflare is the small slice of the Cloudflare API the rotation needs.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultBaseURL = "https://api.cloudflare.com/client/v4"

// Credentials is the content of the cloudflare-api-token secret.
type Credentials struct {
	AccountID string `json:"account_id"`
	TunnelID  string `json:"tunnel_id"`
	APIToken  string `json:"api_token"`
}

// ParseCredentials decodes and validates the secret content. Errors never echo the input.
func ParseCredentials(content []byte) (Credentials, error) {
	var c Credentials
	if err := json.Unmarshal(content, &c); err != nil {
		return Credentials{}, fmt.Errorf("cloudflare-api-token is not the expected JSON")
	}
	if c.AccountID == "" || c.TunnelID == "" || c.APIToken == "" {
		return Credentials{}, fmt.Errorf("cloudflare-api-token needs account_id, tunnel_id and api_token")
	}
	return c, nil
}

// Client talks to one tunnel with one API token. The API token is never logged or put in an error.
type Client struct {
	account, tunnel, apiToken string
	baseURL                   string
	http                      *http.Client
}

// Option configures a Client.
type Option func(*Client)

// WithBaseURL points the client at another API root (tests).
func WithBaseURL(u string) Option { return func(c *Client) { c.baseURL = strings.TrimRight(u, "/") } }

// WithHTTPClient replaces the HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.http = h } }

// New returns a Client for the account and tunnel in creds.
func New(creds Credentials, opts ...Option) *Client {
	c := &Client{
		account: creds.AccountID, tunnel: creds.TunnelID, apiToken: creds.APIToken,
		baseURL: defaultBaseURL,
		http:    &http.Client{Timeout: 20 * time.Second},
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Error is a failed API call. It holds the status and Cloudflare's error codes, never a body.
type Error struct {
	Op     string
	Status int
	Codes  []int
}

func (e *Error) Error() string {
	if len(e.Codes) == 0 {
		return fmt.Sprintf("cloudflare %s: HTTP %d", e.Op, e.Status)
	}
	return fmt.Sprintf("cloudflare %s: HTTP %d, error codes %v", e.Op, e.Status, e.Codes)
}

type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

func (c *Client) tunnelURL(suffix string) string {
	return c.baseURL + "/accounts/" + url.PathEscape(c.account) + "/cfd_tunnel/" + url.PathEscape(c.tunnel) + suffix
}

func (c *Client) do(ctx context.Context, op, method, u string, body any) (json.RawMessage, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cloudflare %s: encode request", op)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s: build request", op)
	}
	req.Header.Set("Authorization", "Bearer "+c.apiToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// net/http errors embed the URL, which holds no secret, but keep the message short anyway.
		return nil, fmt.Errorf("cloudflare %s: request failed", op)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("cloudflare %s: read response", op)
	}
	var env envelope
	jsonErr := json.Unmarshal(raw, &env)
	if resp.StatusCode/100 != 2 || (jsonErr == nil && !env.Success) {
		e := &Error{Op: op, Status: resp.StatusCode}
		for _, x := range env.Errors {
			e.Codes = append(e.Codes, x.Code)
		}
		return nil, e
	}
	if jsonErr != nil {
		return nil, &Error{Op: op, Status: resp.StatusCode}
	}
	return env.Result, nil
}

// GetTunnel checks the API token can read the tunnel.
func (c *Client) GetTunnel(ctx context.Context) error {
	_, err := c.do(ctx, "get tunnel", http.MethodGet, c.tunnelURL(""), nil)
	return err
}

// SetTunnelSecret PATCHes the tunnel's tunnel_secret. Setting the same secret again is a no-op.
func (c *Client) SetTunnelSecret(ctx context.Context, secret []byte) error {
	body := map[string]string{"tunnel_secret": base64.StdEncoding.EncodeToString(secret)}
	_, err := c.do(ctx, "update tunnel secret", http.MethodPatch, c.tunnelURL(""), body)
	return err
}

// Token returns the tunnel token Cloudflare hands out for the tunnel.
func (c *Client) Token(ctx context.Context) (string, error) {
	res, err := c.do(ctx, "get tunnel token", http.MethodGet, c.tunnelURL("/token"), nil)
	if err != nil {
		return "", err
	}
	var tok string
	if err := json.Unmarshal(res, &tok); err != nil || tok == "" {
		return "", &Error{Op: "get tunnel token", Status: http.StatusOK}
	}
	return tok, nil
}

// Connection is one live connection from a cloudflared connector to the tunnel.
// ClientID names the connector (a connector holds several connections); OriginIP is the public
// IP of the host running it.
type Connection struct {
	ClientID string
	OriginIP string
}

// Connections lists the tunnel's connections, one entry per connection, flattened from the
// connectors the API returns (GET .../connections: result[].conns[].client_id and .origin_ip).
// Only the first page is read, which is far more connectors than this tunnel has.
func (c *Client) Connections(ctx context.Context) ([]Connection, error) {
	res, err := c.do(ctx, "list tunnel connections", http.MethodGet, c.tunnelURL("/connections"), nil)
	if err != nil {
		return nil, err
	}
	var connectors []struct {
		Conns []struct {
			ClientID string `json:"client_id"`
			OriginIP string `json:"origin_ip"`
		} `json:"conns"`
	}
	if err := json.Unmarshal(res, &connectors); err != nil {
		return nil, &Error{Op: "list tunnel connections", Status: http.StatusOK}
	}
	var out []Connection
	for _, cn := range connectors {
		for _, x := range cn.Conns {
			out = append(out, Connection{ClientID: x.ClientID, OriginIP: x.OriginIP})
		}
	}
	return out, nil
}

// DeleteConnector removes one connector and its connections from the tunnel. An empty clientID is
// refused, because the API would then remove every connector on the tunnel.
func (c *Client) DeleteConnector(ctx context.Context, clientID string) error {
	if clientID == "" {
		return fmt.Errorf("cloudflare delete connector: client id is empty")
	}
	u := c.tunnelURL("/connections") + "?client_id=" + url.QueryEscape(clientID)
	_, err := c.do(ctx, "delete connector", http.MethodDelete, u, nil)
	return err
}

// IsClientError reports whether err is a Cloudflare 4xx, meaning the credentials or tunnel are wrong.
func IsClientError(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status >= 400 && e.Status < 500
}
