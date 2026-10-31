//go:build conformance

// Package conformance is a black-box suite for Shyntr's delegated token-exchange
// profile (design study slice S8, requirement R9). It talks to a running deployment
// over HTTP only (quickstart/conformance) and imports nothing from internal/.
//
//	SHYNTR_URL=http://localhost:7496 \
//	SHYNTR_CLIENT_JWK=quickstart/conformance/keys/client.jwk.json \
//	go test -tags conformance ./test/conformance/...
//
// Tests are independent of order: every assertion carries a fresh jti.
package conformance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
	tokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	clientAssertionJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	tenantID         = "conformance"
	targetAudience   = "agent://conformance-b"
	upstreamActor    = "agent://conformance-a"
	delegationRefVal = "d-1"
	maxExchangeTTL   = 300
)

type fixture struct {
	base     string // e.g. http://localhost:7496
	clientID string
	key      jose.JSONWebKey // the client's private ES256 key
	http     *http.Client
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func setup(t *testing.T) *fixture {
	t.Helper()
	path := os.Getenv("SHYNTR_CLIENT_JWK")
	if path == "" {
		t.Fatal("SHYNTR_CLIENT_JWK must point at the client's private JWK (quickstart/conformance/keys/client.jwk.json)")
	}
	raw, err := os.ReadFile(resolve(path))
	if err != nil {
		t.Fatalf("read client JWK: %v", err)
	}
	var key jose.JSONWebKey
	if err := json.Unmarshal(raw, &key); err != nil {
		t.Fatalf("parse client JWK: %v", err)
	}
	if key.IsPublic() || key.KeyID == "" {
		t.Fatal("client JWK must be a private key with a kid")
	}
	return &fixture{
		base:     strings.TrimSuffix(env("SHYNTR_URL", "http://localhost:7496"), "/"),
		clientID: env("SHYNTR_CLIENT_ID", "sts-conformance-agent"),
		key:      key,
		http:     &http.Client{Timeout: 15 * time.Second},
	}
}

// resolve reads a relative path as relative to the module root when it does not
// exist from the working directory: `go test` runs inside the package directory,
// while the README and CI name the key relative to the repository root.
func resolve(path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	if _, err := os.Stat(path); err == nil {
		return path
	}
	dir, err := os.Getwd()
	if err != nil {
		return path
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, path)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return path
		}
		dir = parent
	}
}

func (f *fixture) tenantURL(path string) string { return f.base + "/t/" + tenantID + path }
func (f *fixture) tokenURL() string             { return f.tenantURL("/oauth2/token") }

func jti(prefix string) string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "-" + hex.EncodeToString(b)
}

func sign(t *testing.T, alg jose.SignatureAlgorithm, key interface{}, kid string, claims map[string]interface{}) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid).WithType("JWT"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return raw
}

// clientAssertion is the private_key_jwt client authentication (RFC 7523 §2.2).
func (f *fixture) clientAssertion(t *testing.T) string {
	t.Helper()
	now := time.Now()
	return sign(t, jose.ES256, f.key.Key, f.key.KeyID, map[string]interface{}{
		"iss": f.clientID, "sub": f.clientID, "aud": f.tokenURL(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti("auth"),
	})
}

// subjectAssertion is the trusted-asserting-party subject token the client signs:
// a user on whose behalf it acts, the actor that delegated to it, and a
// consumer-defined reference Shyntr passes through verbatim.
func (f *fixture) subjectAssertion(t *testing.T, mutate func(map[string]interface{})) string {
	t.Helper()
	now := time.Now()
	claims := map[string]interface{}{
		"iss": f.clientID, "sub": "user:alice", "aud": f.tokenURL(),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": jti("tap"),
		"scope":          "openid profile",
		"act":            map[string]interface{}{"sub": upstreamActor},
		"delegation_ref": delegationRefVal,
	}
	if mutate != nil {
		mutate(claims)
	}
	return sign(t, jose.ES256, f.key.Key, f.key.KeyID, claims)
}

type response struct {
	status int
	body   map[string]interface{}
}

func (f *fixture) post(t *testing.T, target string, form url.Values) response {
	t.Helper()
	resp, err := f.http.PostForm(target, form)
	if err != nil {
		t.Fatalf("POST %s: %v", target, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := response{status: resp.StatusCode, body: map[string]interface{}{}}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			t.Fatalf("POST %s: response is not JSON (%d): %s", target, resp.StatusCode, raw)
		}
	}
	return out
}

func (f *fixture) get(t *testing.T, target string, into interface{}) {
	t.Helper()
	resp, err := f.http.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d", target, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
}

// exchangeForm is an RFC 8693 request authenticated with private_key_jwt.
func (f *fixture) exchangeForm(t *testing.T, subjectToken, audience string) url.Values {
	form := url.Values{}
	form.Set("grant_type", grantTokenExchange)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", tokenTypeJWT)
	form.Set("audience", audience)
	form.Set("client_id", f.clientID)
	form.Set("client_assertion_type", clientAssertionJWT)
	form.Set("client_assertion", f.clientAssertion(t))
	return form
}

func (f *fixture) exchange(t *testing.T, subjectToken, audience string) response {
	t.Helper()
	return f.post(t, f.tokenURL(), f.exchangeForm(t, subjectToken, audience))
}

// tokenFields are response members that carry bearer material. They are never
// printed, above all when a negative case unexpectedly succeeds and the response
// holds a live token.
var tokenFields = []string{"access_token", "refresh_token", "id_token", "issued_token", "token"}

// redacted returns a copy of a response body that is safe to print.
func redacted(body map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(body))
	for k, v := range body {
		out[k] = v
	}
	for _, k := range tokenFields {
		if _, ok := out[k]; ok {
			out[k] = "[redacted]"
		}
	}
	return out
}

func requireError(t *testing.T, r response, status int, code string) {
	t.Helper()
	if r.status != status || r.body["error"] != code {
		t.Fatalf("want %d %s, got %d %v", status, code, r.status, redacted(r.body))
	}
}

func (f *fixture) jwks(t *testing.T) jose.JSONWebKeySet {
	t.Helper()
	var set jose.JSONWebKeySet
	f.get(t, f.tenantURL("/.well-known/jwks.json"), &set)
	return set
}

// issue performs the happy-path exchange and returns the issued access token.
func (f *fixture) issue(t *testing.T) (string, response) {
	t.Helper()
	r := f.exchange(t, f.subjectAssertion(t, nil), targetAudience)
	if r.status != http.StatusOK {
		t.Fatalf("exchange: want 200, got %d %v", r.status, redacted(r.body))
	}
	token, _ := r.body["access_token"].(string)
	if token == "" {
		t.Fatalf("exchange: no access_token in %v", redacted(r.body))
	}
	return token, r
}

func audienceList(v interface{}) []string {
	switch a := v.(type) {
	case string:
		return []string{a}
	case []interface{}:
		out := make([]string, 0, len(a))
		for _, s := range a {
			out = append(out, fmt.Sprint(s))
		}
		return out
	}
	return nil
}

func TestConformance_DiscoveryAdvertisesExchangeAndES256(t *testing.T) {
	f := setup(t)
	var doc map[string]interface{}
	f.get(t, f.tenantURL("/.well-known/openid-configuration"), &doc)

	contains := func(field, want string) bool {
		for _, v := range audienceList(doc[field]) {
			if v == want {
				return true
			}
		}
		return false
	}
	if !contains("grant_types_supported", grantTokenExchange) {
		t.Errorf("grant_types_supported lacks %s: %v", grantTokenExchange, doc["grant_types_supported"])
	}
	if !contains("token_endpoint_auth_signing_alg_values_supported", "ES256") {
		t.Errorf("token_endpoint_auth_signing_alg_values_supported lacks ES256: %v", doc["token_endpoint_auth_signing_alg_values_supported"])
	}
}

func TestConformance_JWKSPublishesOneRSAAndOneECSigningKey(t *testing.T) {
	f := setup(t)
	// Since S7b the EC key is created at startup (the CI workflow asserts that on a
	// fresh deployment before any exchange). Issuing a token here keeps this check
	// valid against deployments that predate it.
	f.issue(t)

	var rsaKeys, ecKeys int
	for _, k := range f.jwks(t).Keys {
		if k.Use != "sig" {
			continue
		}
		if k.KeyID == "" {
			t.Errorf("signing key without kid: %+v", k)
		}
		switch pub := k.Key.(type) {
		case *rsa.PublicKey:
			rsaKeys++
		case *ecdsa.PublicKey:
			if pub.Curve != elliptic.P256() {
				t.Errorf("EC signing key %s is not P-256", k.KeyID)
			}
			ecKeys++
		default:
			t.Errorf("unexpected signing key type %T (kid %s)", k.Key, k.KeyID)
		}
	}
	if rsaKeys != 1 || ecKeys != 1 {
		t.Fatalf("want exactly one RSA and one EC P-256 signing key, got rsa=%d ec=%d", rsaKeys, ecKeys)
	}
}

func TestConformance_DelegatedExchange(t *testing.T) {
	f := setup(t)
	token, r := f.issue(t)

	if r.body["issued_token_type"] != tokenTypeAccess {
		t.Errorf("issued_token_type: want %s, got %v", tokenTypeAccess, r.body["issued_token_type"])
	}

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatalf("issued token is not an ES256 JWT: %v", err)
	}
	header := parsed.Headers[0]
	if header.Algorithm != string(jose.ES256) {
		t.Errorf("alg: want ES256, got %s", header.Algorithm)
	}
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		t.Errorf("typ: want at+jwt, got %q", typ)
	}
	set := f.jwks(t)
	matches := set.Key(header.KeyID)
	if len(matches) != 1 {
		t.Fatalf("kid %q must name exactly one JWKS entry, got %d", header.KeyID, len(matches))
	}

	claims := map[string]interface{}{}
	if err := parsed.Claims(matches[0].Key, &claims); err != nil {
		t.Fatalf("issued token does not verify against its JWKS key: %v", err)
	}

	if claims["sub"] != "user:alice" {
		t.Errorf("sub: want user:alice, got %v", claims["sub"])
	}
	if aud := audienceList(claims["aud"]); len(aud) != 1 || aud[0] != targetAudience {
		t.Errorf("aud: want [%s], got %v", targetAudience, claims["aud"])
	}
	act, _ := claims["act"].(map[string]interface{})
	if act == nil || act["sub"] != f.clientID {
		t.Fatalf("act.sub: want %s, got %v", f.clientID, claims["act"])
	}
	nested, _ := act["act"].(map[string]interface{})
	if nested == nil || nested["sub"] != upstreamActor {
		t.Errorf("act.act.sub: want %s, got %v", upstreamActor, act["act"])
	}
	if claims["delegation_ref"] != delegationRefVal {
		t.Errorf("delegation_ref: want %s passed through verbatim, got %v", delegationRefVal, claims["delegation_ref"])
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	if iat == 0 || exp == 0 || exp-iat > maxExchangeTTL || exp <= iat {
		t.Errorf("lifetime: want 0 < exp-iat <= %d, got iat=%v exp=%v", maxExchangeTTL, iat, exp)
	}
}

func TestConformance_ReplayedSubjectAssertionRefused(t *testing.T) {
	f := setup(t)
	assertion := f.subjectAssertion(t, nil)
	if r := f.exchange(t, assertion, targetAudience); r.status != http.StatusOK {
		t.Fatalf("first use: want 200, got %d %v", r.status, redacted(r.body))
	}
	requireError(t, f.exchange(t, assertion, targetAudience), http.StatusBadRequest, "invalid_request")
}

func TestConformance_AudienceOutsideAllowListRefused(t *testing.T) {
	f := setup(t)
	requireError(t, f.exchange(t, f.subjectAssertion(t, nil), "agent://other"), http.StatusBadRequest, "invalid_target")
}

func TestConformance_SubjectOutsidePolicyRefused(t *testing.T) {
	f := setup(t)
	assertion := f.subjectAssertion(t, func(c map[string]interface{}) { c["sub"] = "service:mallory" })
	requireError(t, f.exchange(t, assertion, targetAudience), http.StatusBadRequest, "invalid_request")
}

func TestConformance_GlobalRouteRefusesExchange(t *testing.T) {
	f := setup(t)
	form := f.exchangeForm(t, f.subjectAssertion(t, nil), targetAudience)
	requireError(t, f.post(t, f.base+"/oauth2/token", form), http.StatusBadRequest, "unsupported_grant_type")
}

func TestConformance_RS256ClientAssertionRefused(t *testing.T) {
	f := setup(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	form := f.exchangeForm(t, f.subjectAssertion(t, nil), targetAudience)
	now := time.Now()
	form.Set("client_assertion", sign(t, jose.RS256, rsaKey, f.key.KeyID, map[string]interface{}{
		"iss": f.clientID, "sub": f.clientID, "aud": f.tokenURL(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti("auth-rs"),
	}))
	requireError(t, f.post(t, f.tokenURL(), form), http.StatusUnauthorized, "invalid_client")
}

// TestConformance_IssuedTokenIntrospectsActive: the same client introspects the
// token it received. fosite's RFC 7662 endpoint authenticates the caller by HTTP
// Basic (client secret) or by a Bearer access token, not by private_key_jwt; a
// WORKLOAD client has no secret, so it presents an access token from its own
// client_credentials grant (RFC 7662 §2.1 allows either).
func TestConformance_IssuedTokenIntrospectsActive(t *testing.T) {
	f := setup(t)
	token, _ := f.issue(t)

	cc := url.Values{}
	cc.Set("grant_type", "client_credentials")
	cc.Set("client_id", f.clientID)
	cc.Set("client_assertion_type", clientAssertionJWT)
	cc.Set("client_assertion", f.clientAssertion(t))
	ccResp := f.post(t, f.tokenURL(), cc)
	callerToken, _ := ccResp.body["access_token"].(string)
	if ccResp.status != http.StatusOK || callerToken == "" {
		t.Fatalf("client_credentials for the introspecting client: want 200, got %d %v", ccResp.status, redacted(ccResp.body))
	}

	form := url.Values{}
	form.Set("token", token)
	req, err := http.NewRequest(http.MethodPost, f.tenantURL("/oauth2/introspect"), strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+callerToken)
	resp, err := f.http.Do(req)
	if err != nil {
		t.Fatalf("introspect: %v", err)
	}
	defer resp.Body.Close()
	body := map[string]interface{}{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("introspect: response is not JSON: %v", err)
	}
	if resp.StatusCode != http.StatusOK || body["active"] != true {
		t.Fatalf("introspection: want 200 active=true, got %d %v", resp.StatusCode, redacted(body))
	}
	if body["sub"] != "user:alice" {
		t.Errorf("introspection sub: want user:alice, got %v", body["sub"])
	}
}

// TestConformance_ClientCredentialsTokenShape: the WORKLOAD client's own
// client_credentials token has the RFC 9068 §2.2 shape (slice S7c).
func TestConformance_ClientCredentialsTokenShape(t *testing.T) {
	f := setup(t)

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "openid profile")
	form.Set("client_id", f.clientID)
	form.Set("client_assertion_type", clientAssertionJWT)
	form.Set("client_assertion", f.clientAssertion(t))
	r := f.post(t, f.tokenURL(), form)
	token, _ := r.body["access_token"].(string)
	if r.status != http.StatusOK || token == "" {
		t.Fatalf("client_credentials: want 200, got %d %v", r.status, redacted(r.body))
	}

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatalf("access token is not a signed JWT: %v", err)
	}
	header := parsed.Headers[0]
	if typ, _ := header.ExtraHeaders[jose.HeaderType].(string); typ != "at+jwt" {
		t.Errorf("typ: want at+jwt, got %q", typ)
	}
	set := f.jwks(t)
	matches := set.Key(header.KeyID)
	if len(matches) != 1 {
		t.Fatalf("kid %q must name exactly one JWKS entry, got %d", header.KeyID, len(matches))
	}
	claims := map[string]interface{}{}
	if err := parsed.Claims(matches[0].Key, &claims); err != nil {
		t.Fatalf("access token does not verify against its JWKS key: %v", err)
	}

	var discovery map[string]interface{}
	f.get(t, f.tenantURL("/.well-known/openid-configuration"), &discovery)
	if claims["iss"] == nil || claims["iss"] != discovery["issuer"] {
		t.Errorf("iss: want the tenant issuer %v, got %v", discovery["issuer"], claims["iss"])
	}
	if claims["client_id"] != f.clientID {
		t.Errorf("client_id: want %s, got %v", f.clientID, claims["client_id"])
	}
	if claims["sub"] != f.clientID {
		t.Errorf("sub: want the client id %s, got %v", f.clientID, claims["sub"])
	}
	scp := audienceList(claims["scp"])
	if len(scp) != 2 || !((scp[0] == "openid" && scp[1] == "profile") || (scp[0] == "profile" && scp[1] == "openid")) {
		t.Errorf("scp: want [openid profile], got %v", claims["scp"])
	}
	if s, _ := claims["jti"].(string); s == "" {
		t.Errorf("jti: want a value, got %v", claims["jti"])
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	if iat == 0 || exp <= iat {
		t.Errorf("lifetime: want 0 < iat < exp, got iat=%v exp=%v", iat, exp)
	}
}

// TestRedacted keeps bearer material out of failure output (it needs no server).
func TestRedacted(t *testing.T) {
	body := map[string]interface{}{"access_token": "eyJ.live.token", "refresh_token": "rt", "error": "invalid_request", "issued_token_type": tokenTypeAccess}
	out := fmt.Sprint(redacted(body))
	for _, secret := range []string{"eyJ.live.token", "rt]", "rt "} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted output leaks %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "invalid_request") || !strings.Contains(out, tokenTypeAccess) {
		t.Fatalf("redaction must keep non-token fields: %s", out)
	}
	if body["access_token"] != "eyJ.live.token" {
		t.Fatal("redacted must not modify the original body")
	}
}
