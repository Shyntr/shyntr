package handlers_test

import (
	"encoding/json"
	"net/http"
	"testing"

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

	token, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{jose.RS256})
	require.NoError(t, err)
	require.Len(t, token.Headers, 1)

	kid := token.Headers[0].KeyID
	require.NotEmpty(t, kid, "token header must carry a kid")

	matches := jwks.Key(kid)
	require.Len(t, matches, 1, "kid %q must resolve to exactly one JWKS entry", kid)
	assert.Equal(t, "sig", matches[0].Use)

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
