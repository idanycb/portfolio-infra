package tunneltoken

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodeMatchesCloudflaredsShape(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	enc, err := Token{Account: "acct", Tunnel: "tun", Secret: secret}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}
	// What cloudflared's TunnelToken unmarshals: a, t and s (base64 of the bytes).
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["a"] != "acct" || m["t"] != "tun" || m["s"] != base64.StdEncoding.EncodeToString(secret) || len(m) != 3 {
		t.Fatalf("unexpected JSON %s", raw)
	}
	if !strings.HasPrefix(enc, "eyJhIjoi") { // base64 of {"a":" , the prefix Cloudflare's docs show
		t.Fatalf("token does not start with the documented prefix: %.8s", enc)
	}
}

func TestRoundTripAndEqual(t *testing.T) {
	a := Token{Account: "acct", Tunnel: "tun", Secret: bytes.Repeat([]byte{1}, 32)}
	enc, _ := a.Encode()
	b, err := Decode(enc)
	if err != nil || !Equal(a, b) {
		t.Fatalf("round trip failed: %v", err)
	}
	// Different key order and an endpoint field decode to an equal token.
	alt := base64.StdEncoding.EncodeToString([]byte(`{"e":"US","t":"tun","s":"` + base64.StdEncoding.EncodeToString(a.Secret) + `","a":"acct"}`))
	c, err := Decode(alt)
	if err != nil || !Equal(a, c) {
		t.Fatalf("reordered token not equal: %v", err)
	}
	for _, other := range []Token{
		{Account: "x", Tunnel: "tun", Secret: a.Secret},
		{Account: "acct", Tunnel: "x", Secret: a.Secret},
		{Account: "acct", Tunnel: "tun", Secret: bytes.Repeat([]byte{2}, 32)},
	} {
		if Equal(a, other) {
			t.Fatalf("unequal tokens compared equal: %+v", other)
		}
	}
}

func TestInvalid(t *testing.T) {
	short, _ := json.Marshal(Token{Account: "a", Tunnel: "t", Secret: []byte("short")})
	for name, in := range map[string]string{
		"empty":     "",
		"not b64":   "%%%",
		"not json":  base64.StdEncoding.EncodeToString([]byte("hello")),
		"no fields": base64.StdEncoding.EncodeToString([]byte("{}")),
		"short":     base64.StdEncoding.EncodeToString(short),
	} {
		if _, err := Decode(in); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := (Token{Account: "a", Tunnel: "t", Secret: []byte("short")}).Encode(); err == nil {
		t.Error("encoded a short secret")
	}
	if _, err := (Token{Tunnel: "t", Secret: make([]byte, 32)}).Encode(); err == nil {
		t.Error("encoded without an account")
	}
}
