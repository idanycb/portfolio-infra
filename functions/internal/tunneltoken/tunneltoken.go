// Package tunneltoken encodes and compares Cloudflare tunnel tokens.
//
// A tunnel token is the standard base64 of a JSON object with the account tag
// ("a"), the tunnel ID ("t") and the tunnel secret ("s", itself standard base64
// of the raw bytes). This is the shape cloudflared parses (connection.TunnelToken
// and tunnel.ParseToken in github.com/cloudflare/cloudflared).
package tunneltoken

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// MinSecretBytes is the smallest tunnel secret Cloudflare accepts.
const MinSecretBytes = 32

// Token is a decoded tunnel token.
type Token struct {
	Account string `json:"a"`
	Tunnel  string `json:"t"`
	Secret  []byte `json:"s"` // encoding/json writes []byte as standard base64
}

// ErrInvalid is returned for a token that does not decode. It never carries the input.
var ErrInvalid = errors.New("invalid tunnel token")

// Encode returns the wire form of t.
func (t Token) Encode() (string, error) {
	if t.Account == "" || t.Tunnel == "" {
		return "", fmt.Errorf("%w: account and tunnel are required", ErrInvalid)
	}
	if len(t.Secret) < MinSecretBytes {
		return "", fmt.Errorf("%w: secret shorter than %d bytes", ErrInvalid, MinSecretBytes)
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", fmt.Errorf("%w: marshal", ErrInvalid)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Decode parses the wire form. Extra fields such as the optional endpoint "e" are ignored.
func Decode(s string) (Token, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return Token{}, fmt.Errorf("%w: not base64", ErrInvalid)
	}
	var t Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return Token{}, fmt.Errorf("%w: not the expected JSON", ErrInvalid)
	}
	if t.Account == "" || t.Tunnel == "" || len(t.Secret) < MinSecretBytes {
		return Token{}, fmt.Errorf("%w: missing fields", ErrInvalid)
	}
	return t, nil
}

// Equal reports whether two tokens name the same account and tunnel with the same secret.
// It compares the decoded fields, so JSON key order or an extra endpoint field in
// Cloudflare's token does not matter. Every field is compared in constant time.
func Equal(a, b Token) bool {
	acct := subtle.ConstantTimeCompare([]byte(a.Account), []byte(b.Account))
	tun := subtle.ConstantTimeCompare([]byte(a.Tunnel), []byte(b.Tunnel))
	sec := subtle.ConstantTimeCompare(a.Secret, b.Secret)
	return acct&tun&sec == 1
}
