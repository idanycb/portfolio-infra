package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ESO signs in to Infisical with a Kubernetes service-account token, which
// Infisical's JWT Auth checks offline against the cluster's public signing
// keys. No Infisical credential is stored anywhere: the refresher copies the
// kubelet-issued 10-minute token into the infisical-auth Secret, and Infisical
// only trusts tokens for that service account.
//
// The token carries audience infisical, but Infisical does not check it: its JWT Auth
// answers HTTP 500 to any token whose aud is a list when an audience is bound, and
// Kubernetes always writes aud as a list (https://github.com/Infisical/infisical/issues/7462).
// Until that is fixed, bindAudience stays false. Every other token for this service
// account lives 10 minutes in the same pod, so the gap gives nothing a thief of that
// pod did not already have.

const (
	infisicalAuthSecret = "infisical-auth"
	esoNamespace        = "external-secrets"
	refresherSA         = "infisical-jwt-refresher"
	jwtAudience         = "infisical"
	bindAudience        = false    // true once Infisical#7462 is fixed; see the comment above
	accessTokenTTL      = 120      // seconds. ESO logs in on every sync and revokes the token when done, so nothing needs longer.
	maxTokenSeconds     = 600 + 60 // the projected token's expirationSeconds, plus clock slack
)

var refresherSubject = "system:serviceaccount:" + esoNamespace + ":" + refresherSA

// signingKeys is the cluster's service-account issuer and its public keys.
type signingKeys struct {
	Issuer string
	Kids   []string
	PEMs   []string
	JWKs   []jwk
}

type jwk struct {
	Kty, Kid, Alg, N, E, Crv, X, Y string
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func (k jwk) pem() (string, error) {
	var pub any
	switch k.Kty {
	case "RSA":
		n, err := b64url(k.N)
		if err != nil {
			return "", err
		}
		e, err := b64url(k.E)
		if err != nil {
			return "", err
		}
		pub = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	case "EC":
		curves := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}
		curve, ok := curves[k.Crv]
		if !ok {
			return "", fmt.Errorf("key %s: unsupported curve %q", k.Kid, k.Crv)
		}
		x, err := b64url(k.X)
		if err != nil {
			return "", err
		}
		y, err := b64url(k.Y)
		if err != nil {
			return "", err
		}
		pub = &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	default:
		return "", fmt.Errorf("key %s: unsupported key type %q (Infisical takes RSA or ECDSA)", k.Kid, k.Kty)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// parseSigningKeys reads the OIDC discovery document and JWKS the API server publishes.
func parseSigningKeys(discovery, jwks []byte) (signingKeys, error) {
	var d struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(discovery, &d); err != nil || d.Issuer == "" {
		return signingKeys{}, fmt.Errorf("no issuer in /.well-known/openid-configuration: %v", err)
	}
	var set struct{ Keys []jwk }
	if err := json.Unmarshal(jwks, &set); err != nil {
		return signingKeys{}, fmt.Errorf("/openid/v1/jwks: %w", err)
	}
	if len(set.Keys) == 0 {
		return signingKeys{}, errors.New("/openid/v1/jwks lists no keys")
	}
	out := signingKeys{Issuer: d.Issuer}
	for _, k := range set.Keys {
		p, err := k.pem()
		if err != nil {
			return signingKeys{}, err
		}
		out.Kids = append(out.Kids, k.Kid)
		out.PEMs = append(out.PEMs, p)
		out.JWKs = append(out.JWKs, k)
	}
	return out, nil
}

// clusterSigningKeys fetches the keys over the private API endpoint (kubeconfig already written).
func clusterSigningKeys() (signingKeys, error) {
	discovery, err := kube("get", "--raw", "/.well-known/openid-configuration")
	if err != nil {
		return signingKeys{}, fmt.Errorf("the cluster does not publish its service-account issuer: %w", err)
	}
	jwks, err := kube("get", "--raw", "/openid/v1/jwks")
	if err != nil {
		return signingKeys{}, fmt.Errorf("the cluster does not publish its signing keys: %w", err)
	}
	return parseSigningKeys([]byte(discovery), []byte(jwks))
}

type jwtAuthConfig struct {
	ConfigurationType string            `json:"configurationType"`
	PublicKeys        []string          `json:"publicKeys"`
	BoundIssuer       string            `json:"boundIssuer"`
	BoundAudiences    string            `json:"boundAudiences"`
	BoundSubject      string            `json:"boundSubject"`
	BoundClaims       map[string]string `json:"boundClaims"`
	AccessTokenTTL    int               `json:"accessTokenTTL"`
	AccessTokenMaxTTL int               `json:"accessTokenMaxTTL"`
	// AccessTokenNumUsesLimit 0 means unlimited uses within the TTL. A token is used on every call of a sync.
	AccessTokenNumUsesLimit int `json:"accessTokenNumUsesLimit"`
}

// desiredJWTAuth sets no accessTokenTrustedIps: IP pinning is a paid Infisical feature and the free plan
// rejects the request ("Failed to add IP access range to access token due to plan restriction").
func desiredJWTAuth(keys signingKeys) jwtAuthConfig {
	return jwtAuthConfig{
		ConfigurationType: "static",
		PublicKeys:        keys.PEMs,
		BoundIssuer:       keys.Issuer,
		BoundAudiences:    boundAudiences(),
		BoundSubject:      refresherSubject,
		BoundClaims:       map[string]string{},
		AccessTokenTTL:    accessTokenTTL,
		AccessTokenMaxTTL: accessTokenTTL,
	}
}

// boundAudiences is the audience Infisical binds: jwtAudience, or none while bindAudience is off.
func boundAudiences() string {
	if bindAudience {
		return jwtAudience
	}
	return ""
}

func jwtAuthPath(identity string) string {
	return "/api/v1/auth/jwt-auth/identities/" + url.PathEscape(identity)
}

// registeredJWTAuth returns the identity's JWT Auth config, or nil if it has none.
func (i *infisical) registeredJWTAuth(identity string) (*jwtAuthConfig, error) {
	status, body, err := i.call(http.MethodGet, jwtAuthPath(identity), nil)
	if err != nil {
		return nil, err
	}
	if status/100 != 2 {
		return nil, nil
	}
	var res struct {
		Auth jwtAuthConfig `json:"identityJwtAuth"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	return &res.Auth, nil
}

// configureJWTAuth makes the identity trust exactly the cluster's current signing keys.
func (i *infisical) configureJWTAuth(identity string, want jwtAuthConfig) error {
	current, err := i.registeredJWTAuth(identity)
	if err != nil {
		return err
	}
	if current == nil {
		return i.do("attaching JWT Auth to identity "+identity+"", http.MethodPost, jwtAuthPath(identity), want, nil)
	}
	return i.do("updating JWT Auth on identity "+identity, http.MethodPatch, jwtAuthPath(identity), want, nil)
}

func samePEMs(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, p := range in {
			out[i] = strings.TrimSpace(p)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}

// jwtClaims is what the checks read from a service-account token. aud may be a string or a list.
type jwtClaims struct {
	Iss string          `json:"iss"`
	Sub string          `json:"sub"`
	Aud json.RawMessage `json:"aud"`
	Exp int64           `json:"exp"`
	Iat int64           `json:"iat"`
}

func (c jwtClaims) audiences() []string {
	var list []string
	if json.Unmarshal(c.Aud, &list) == nil {
		return list
	}
	var one string
	json.Unmarshal(c.Aud, &one)
	return []string{one}
}

func decodeJWT(token string) (kid string, claims jwtClaims, err error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", claims, errors.New("not a JWT")
	}
	h, err := b64url(parts[0])
	if err != nil {
		return "", claims, err
	}
	var header struct{ Kid string }
	json.Unmarshal(h, &header)
	p, err := b64url(parts[1])
	if err != nil {
		return "", claims, err
	}
	return header.Kid, claims, json.Unmarshal(p, &claims)
}

// loginError is a login Infisical answered with a non-2xx status.
type loginError struct {
	status int
	msg    string
}

func (e *loginError) Error() string { return fmt.Sprintf("HTTP %d: %.200s", e.status, e.msg) }

// refusal judges a login that must be refused. Only 401 or 403 counts: a 5xx or a network error
// says nothing about whether Infisical checked the token.
func refusal(err error) result {
	var le *loginError
	switch {
	case err == nil:
		return fail("Infisical accepted it")
	case errors.As(err, &le) && (le.status == http.StatusUnauthorized || le.status == http.StatusForbidden):
		return pass("refused: " + le.Error())
	default:
		return fail("not a refusal (want 401 or 403): " + err.Error())
	}
}

// jwtLogin tries a login and returns the access token's lifetime. The token itself is dropped.
func (i *infisical) jwtLogin(identity, jwt string) (time.Duration, error) {
	status, body, err := i.call(http.MethodPost, "/api/v1/auth/jwt-auth/login", map[string]string{"identityId": identity, "jwt": jwt})
	if err != nil {
		return 0, err
	}
	if status/100 != 2 {
		var e struct{ Message string }
		json.Unmarshal(body, &e)
		return 0, &loginError{status: status, msg: or(e.Message, string(body))}
	}
	var res struct {
		AccessToken string  `json:"accessToken"`
		ExpiresIn   float64 `json:"expiresIn"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.AccessToken == "" {
		return 0, errors.New("login answered without an access token")
	}
	return time.Duration(res.ExpiresIn) * time.Second, nil
}

// infisicalSetup is what cluster-keys, the check and cluster-bootstrap share.
type infisicalSetup struct {
	inf      *infisical
	identity string
	keys     signingKeys
}

// openInfisicalSetup reads the cluster's keys through the kubeconfig KUBECONFIG already names, so a tunnel must be open.
// choose lets it pick ESO's identity from the project when the cluster has none bound yet.
func openInfisicalSetup(o opts, choose bool) (*infisicalSetup, error) {
	if err := requireCmd("kubectl", "infisical"); err != nil {
		return nil, err
	}
	project, api, err := infisicalProject()
	if err != nil {
		return nil, err
	}
	keys, err := clusterSigningKeys()
	if err != nil {
		return nil, err
	}
	inf, err := infisicalLogin(api)
	if err != nil {
		return nil, err
	}
	identity, _, err := resolveIdentity(inf, project, o, choose)
	if err != nil {
		return nil, err
	}
	return &infisicalSetup{inf: inf, identity: identity, keys: keys}, nil
}

// openInfisicalSetupOnTunnel is openInfisicalSetup for a command that has no tunnel yet. The caller defers the close.
func openInfisicalSetupOnTunnel(o opts, choose bool) (*infisicalSetup, func(), error) {
	_, closeCluster, err := openCluster(o)
	if err != nil {
		return nil, nil, err
	}
	s, err := openInfisicalSetup(o, choose)
	if err != nil {
		closeCluster()
		return nil, nil, err
	}
	return s, closeCluster, nil
}

// registerKeys points the identity's JWT Auth at the cluster's current keys,
// bound to the refresher's service account, with 2-minute access tokens.
func (s *infisicalSetup) registerKeys(o opts) error {
	logf("Registering %d cluster signing key(s) on identity %s (issuer %s)", len(s.keys.PEMs), s.identity, s.keys.Issuer)
	if err := s.inf.configureJWTAuth(s.identity, desiredJWTAuth(s.keys)); err != nil {
		return err
	}
	okf("Infisical trusts %s tokens for %s with audience %q (keys %s).", s.keys.Issuer, refresherSubject, boundAudiences(), strings.Join(s.keys.Kids, ", "))
	return nil
}

// cmdClusterKeys makes everything that verifies the cluster's service-account tokens trust its
// current signing keys: ESO's Infisical identity and both tunnel token gateway deployments.
func cmdClusterKeys(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	s, closeCluster, err := openInfisicalSetupOnTunnel(o, true)
	if err != nil {
		return err
	}
	defer closeCluster()
	if err := s.registerKeys(o); err != nil {
		return err
	}
	return syncGatewayKeys(o, s.keys)
}

// keysRegistered is the drift check: Infisical must trust exactly what the cluster publishes.
func (s *infisicalSetup) keysRegistered() result {
	reg, err := s.inf.registeredJWTAuth(s.identity)
	switch {
	case err != nil:
		return fail(err.Error())
	case reg == nil:
		return fail("identity " + s.identity + " has no JWT Auth. Run: infra cluster-keys")
	case !samePEMs(reg.PublicKeys, s.keys.PEMs) || reg.BoundIssuer != s.keys.Issuer:
		return fail("Infisical's keys or issuer differ from the cluster's (OKE rotated its signing key?). Run: infra cluster-keys")
	case reg.BoundAudiences != boundAudiences() || reg.BoundSubject != refresherSubject:
		return fail(fmt.Sprintf("Infisical binds audience %q and subject %q, not %q and %q. Run: infra cluster-keys",
			reg.BoundAudiences, reg.BoundSubject, boundAudiences(), refresherSubject))
	case reg.AccessTokenTTL != accessTokenTTL || reg.AccessTokenMaxTTL != accessTokenTTL || reg.AccessTokenNumUsesLimit != 0:
		return fail(fmt.Sprintf("Infisical's access token settings (TTL %ds, max TTL %ds, use limit %d) differ from %ds, %ds, no limit. Run: infra cluster-keys",
			reg.AccessTokenTTL, reg.AccessTokenMaxTTL, reg.AccessTokenNumUsesLimit, accessTokenTTL, accessTokenTTL))
	}
	return pass(fmt.Sprintf("Infisical trusts the cluster's %d key(s): %s", len(s.keys.Kids), strings.Join(s.keys.Kids, ", ")))
}

func mintToken(sa, audience string) (string, error) {
	out, err := kube("-n", esoNamespace, "create", "token", sa, "--audience", audience, "--duration", "10m")
	return strings.TrimSpace(out), err
}

// cmdInfisicalJWTCheck proves the design end to end against the live cluster and Infisical.
func cmdInfisicalJWTCheck(o opts) error {
	if err := noArgs(o); err != nil {
		return err
	}
	s, closeCluster, err := openInfisicalSetupOnTunnel(o, false)
	if err != nil {
		return err
	}
	defer closeCluster()
	if err := createNamespaces(esoNamespace); err != nil {
		return err
	}
	if _, err := kube("-n", esoNamespace, "get", "serviceaccount", refresherSA); err != nil {
		logf("Creating service account %s/%s for the check (Argo CD adopts it later)", esoNamespace, refresherSA)
		if _, err := kube("-n", esoNamespace, "create", "serviceaccount", refresherSA); err != nil {
			return err
		}
	}

	c := &smoke{o: o}
	c.check("keys: the cluster publishes its service-account signing keys", func() result {
		return pass("issuer "+s.keys.Issuer, "keys "+strings.Join(s.keys.Kids, ", "))
	})
	c.check("keys: Infisical trusts exactly those keys", s.keysRegistered)

	token, err := mintToken(refresherSA, jwtAudience)
	c.check("token: a 10-minute token for the refresher carries the claims Infisical binds", func() result {
		if err != nil {
			return errLines("kubectl create token failed:", err)
		}
		kid, claims, err := decodeJWT(token)
		if err != nil {
			return fail(err.Error())
		}
		var bad []string
		if claims.Iss != s.keys.Issuer {
			bad = append(bad, fmt.Sprintf("iss %q is not the published issuer %q", claims.Iss, s.keys.Issuer))
		}
		if claims.Sub != refresherSubject {
			bad = append(bad, "sub is "+claims.Sub)
		}
		if !slices.Contains(claims.audiences(), jwtAudience) {
			bad = append(bad, fmt.Sprintf("aud is %v", claims.audiences()))
		}
		if life := claims.Exp - claims.Iat; life > maxTokenSeconds {
			bad = append(bad, fmt.Sprintf("the token lives %ds; OKE extended it past the requested 600s", life))
		}
		if !slices.Contains(s.keys.Kids, kid) {
			bad = append(bad, "signed with key "+kid+", which the cluster does not publish")
		}
		if len(bad) > 0 {
			return fail(bad...)
		}
		return pass(fmt.Sprintf("iss %s, sub %s, aud %v, lifetime %ds, key %s", claims.Iss, claims.Sub, claims.audiences(), claims.Exp-claims.Iat, kid))
	})
	c.check("login: Infisical accepts the token and issues a short access token", func() result {
		if token == "" {
			return fail("no token")
		}
		ttl, err := s.inf.jwtLogin(s.identity, token)
		if err != nil {
			return fail("login refused: " + err.Error())
		}
		if ttl > accessTokenTTL*time.Second {
			return fail(fmt.Sprintf("access token lives %s, longer than %ds", ttl, accessTokenTTL))
		}
		return pass("access token issued for " + ttl.String() + " (not printed)")
	})
	refused := func(sa, audience string) func() result {
		return func() result {
			t, err := mintToken(sa, audience)
			if err != nil {
				return errLines("kubectl create token failed:", err)
			}
			_, err = s.inf.jwtLogin(s.identity, t)
			return refusal(err)
		}
	}
	if bindAudience {
		c.check("login: a token with another audience is refused", refused(refresherSA, "kubernetes-not-infisical"))
	} else {
		infof("Not checked: a token with another audience is refused. Infisical binds no audience until https://github.com/Infisical/infisical/issues/7462 is fixed.")
	}
	c.check("login: a token for another service account is refused", refused("default", jwtAudience))

	fmt.Printf("\n%d passed, %d failed\n", c.passed, c.failed)
	if c.failed > 0 {
		return exitCode(1)
	}
	return nil
}

// seedIdentity stores the identity ID next to the refresher's token. Server-side
// apply with its own field manager owns only identityId; the refresher owns jwt.
func seedIdentity(identity string) error {
	secret, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]string{"name": infisicalAuthSecret, "namespace": esoNamespace},
		"data":     map[string][]byte{"identityId": []byte(identity)},
	})
	if err := kubeApply(string(secret), "--server-side", "--field-manager=infra-cli", "--force-conflicts"); err != nil {
		return err
	}
	okf("Stored the identity ID in %s/%s; the refresher adds the token.", esoNamespace, infisicalAuthSecret)
	return nil
}
