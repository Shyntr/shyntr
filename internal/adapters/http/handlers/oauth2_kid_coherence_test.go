package handlers_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fetchTenantJWKS returns the tenant JWKS as served by the public endpoint.
func fetchTenantJWKS(t *testing.T, env *oidcE2EEnv, tenantID string) *jose.JSONWebKeySet {
	t.Helper()

	resp := serveRequest(t, env.router, http.MethodGet, "/t/"+tenantID+"/.well-known/jwks.json", nil, nil)
	require.Equal(t, http.StatusOK, resp.Code)

	var jwks jose.JSONWebKeySet
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&jwks))
	require.NotEmpty(t, jwks.Keys, "JWKS must publish at least one key")
	return &jwks
}

// requireKidResolvesAndVerifies asserts that the token's JOSE "kid" header names
// exactly one JWKS entry and that this entry's public key verifies the token.
// It returns the parsed token so callers can assert further header fields.
func requireKidResolvesAndVerifies(t *testing.T, jwks *jose.JSONWebKeySet, rawToken string) *jwt.JSONWebToken {
	t.Helper()

	// Shyntr issues RS256 (ID tokens, default access tokens) and ES256 (exchanged
	// tokens, S-ALG); the JWKS entry selected by kid must carry the token's alg.
	token, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	require.NoError(t, err)
	require.Len(t, token.Headers, 1)

	kid := token.Headers[0].KeyID
	require.NotEmpty(t, kid, "token header must carry a kid")

	matches := jwks.Key(kid)
	require.Len(t, matches, 1, "kid %q must resolve to exactly one JWKS entry", kid)
	assert.Equal(t, "sig", matches[0].Use)
	assert.Equal(t, string(token.Headers[0].Algorithm), matches[0].Algorithm, "JWKS alg must match the token alg")

	claims := map[string]interface{}{}
	require.NoError(t, token.Claims(matches[0].Key, &claims), "JWKS key selected by kid must verify the token")
	return token
}

// TestOIDCE2E_CoreFlow_TokenKidMatchesJWKS covers R1 of
// docs/design/delegated-token-exchange-study.md (slice S0): the ID token and the
// JWT access token issued by the authorization-code flow carry a "kid" present in
// the tenant JWKS, and the access token is typed per RFC 9068 §2.1.
func TestOIDCE2E_CoreFlow_TokenKidMatchesJWKS(t *testing.T) {
	env := setupOIDCE2EEnv(t)

	_, accessToken, idToken := mintTenantAToken(t, env)
	jwks := fetchTenantJWKS(t, env, "tenant-a")

	idTok := requireKidResolvesAndVerifies(t, jwks, idToken)
	accessTok := requireKidResolvesAndVerifies(t, jwks, accessToken)

	assert.Equal(t, idTok.Headers[0].KeyID, accessTok.Headers[0].KeyID,
		"ID token and access token issued together must be signed by the same active key")

	accessTyp, ok := accessTok.Headers[0].ExtraHeaders[jose.HeaderType]
	require.True(t, ok, "access token must carry a typ header")
	assert.Equal(t, "at+jwt", accessTyp)
}

// rotateSigningKey promotes a freshly generated RSA key to the active "sig" key
// through KeyManager.ImportKey, demoting the current one to PASSIVE, and returns
// the new key's kid as published in the JWKS.
func rotateSigningKey(t *testing.T, env *oidcE2EEnv) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "rotation-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	imported, err := env.keyMgr.ImportKey(context.Background(), "sig", key, certPEM)
	require.NoError(t, err)
	require.NotEmpty(t, imported.ID)
	return imported.ID
}

// TestOIDCE2E_CoreFlow_TokenKidFollowsRotationBetweenAuthorizeAndToken guards the
// issuance-time binding of kid and key: a key promoted after the authorization code
// was issued but before it is exchanged must be the key named by, and verifying, both
// tokens. The stored authorization-time session must not win over the signing key.
func TestOIDCE2E_CoreFlow_TokenKidFollowsRotationBetweenAuthorizeAndToken(t *testing.T) {
	env := setupOIDCE2EEnv(t)

	_, oldKid, err := env.keyMgr.GetActivePrivateKey(context.Background(), "sig")
	require.NoError(t, err)

	var newKid string
	_, accessToken, idToken := mintTenantATokenWithHook(t, env,
		[]byte(`{"subject":"alice","remember":true,"remember_for":3600,"context":{"email":"alice@example.com","tenant_id":"tenant-a"}}`),
		"openid%20profile",
		func() { newKid = rotateSigningKey(t, env) })
	require.NotEmpty(t, newKid)
	require.NotEqual(t, oldKid, newKid)

	jwks := fetchTenantJWKS(t, env, "tenant-a")
	require.Len(t, jwks.Key(oldKid), 1, "demoted key must stay published while tokens signed by it are alive")

	idTok := requireKidResolvesAndVerifies(t, jwks, idToken)
	accessTok := requireKidResolvesAndVerifies(t, jwks, accessToken)

	assert.Equal(t, newKid, idTok.Headers[0].KeyID, "ID token must name the key active at issuance")
	assert.Equal(t, newKid, accessTok.Headers[0].KeyID, "access token must name the key active at issuance")
}
