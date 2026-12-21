// Package secret holds the vocabulary the functions share about Vault secret versions.
package secret

import (
	"errors"
	"strconv"
	"time"
)

// Names of the two secrets, fixed by the tunnel-token contract.
const (
	APITokenName    = "cloudflare-api-token"
	TunnelTokenName = "cloudflare-tunnel-token"
)

// Stage is a rotation state of a secret version.
type Stage string

const (
	Current Stage = "CURRENT"
	Pending Stage = "PENDING"
)

// Version is one version of a secret. Content is the decoded secret text.
type Version struct {
	Number  int64
	Content string
	// Created is when the version was created, zero if Vault did not say.
	Created time.Time
}

// String redacts the content so a stray log line cannot leak it.
func (v Version) String() string { return "version " + strconv.FormatInt(v.Number, 10) }

// ErrNoVersion means the secret has no version in the requested stage.
var ErrNoVersion = errors.New("no secret version in that stage")
