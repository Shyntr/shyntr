package handlers_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	utils2 "github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Slice S-ALG (design study R5, R1 residual from #64): tokens issued by the RFC 8693
// exchange are signed with ES256 by a dedicated EC P-256 key published in the tenant
// JWKS; every Shyntr-issued JWT is verified by kid across the whole key ring.

func setupExchangeClients(t *testing.T, env *oidcE2EEnv) {
	t.Helper()
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "exchange-b",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceB}, "")
}

// parseAnyAlg parses a Shyntr-issued JWT without pinning the algorithm.
func parseAnyAlg(t *testing.T, raw string) *jwt.JSONWebToken {
	t.Helper()
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	require.NoError(t, err)
	require.Len(t, tok.Headers, 1)
	return tok
}

func introspect(t *testing.T, env *oidcE2EEnv, clientID, token string) (int, map[string]interface{}) {
	t.Helper()
	form := url.Values{}
	form.Set("token", token)
	req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, exchangeClientSecret)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	body := map[string]interface{}{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "response must be JSON: %s", rec.Body.String())
	}
	return rec.Code, body
}

// ageKey moves a stored key's created_at into the past so the rotation state machine
// considers it due. Rotation is deterministic given the TTL constants.
func ageKey(t *testing.T, env *oidcE2EEnv, kid string, by time.Duration) {
	t.Helper()
	require.NoError(t, env.db.Model(&models.CryptoKeyGORM{}).Where("id = ?", kid).
		Update("created_at", time.Now().Add(-by)).Error)
}

// rotateECSigningKey drives the EC key through PENDING -> ACTIVE via RotateKeys and
// returns (old kid, new kid). The demoted key is PASSIVE afterwards.
func rotateECSigningKey(t *testing.T, env *oidcE2EEnv) (string, string) {
	t.Helper()
	ctx := context.Background()
	_, oldKid, err := env.keyMgr.GetActiveSigner(ctx, utils2.AlgES256)
	require.NoError(t, err)

	env.cfg.AutoKeyRotationEnabled = true
	defer func() { env.cfg.AutoKeyRotationEnabled = false }()

	ageKey(t, env, oldKid, utils2.RotationActiveTTL+time.Minute)
	require.NoError(t, env.keyMgr.RotateKeys(ctx))
	var pending models.CryptoKeyGORM
	require.NoError(t, env.db.Where("use = ? AND algorithm = ? AND state = ?", "sig", utils2.AlgES256, model.KeyStatePending).First(&pending).Error)
	ageKey(t, env, pending.ID, utils2.RotationPendingTTL+time.Minute)
	require.NoError(t, env.keyMgr.RotateKeys(ctx))

	_, newKid, err := env.keyMgr.GetActiveSigner(ctx, utils2.AlgES256)
	require.NoError(t, err)
	require.Equal(t, pending.ID, newKid)
	require.NotEqual(t, oldKid, newKid)
	return oldKid, newKid
}

func TestOIDCE2E_CoreFlow_Exchange_ES256_IssuedTokenSignedByECKey(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	setupExchangeClients(t, env)

	_, subjectToken, idToken := mintTenantAToken(t, env)

	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	issued, _ := body["access_token"].(string)
	require.NotEmpty(t, issued)

	jwks := fetchTenantJWKS(t, env, "tenant-a")

	// The exchanged token is ES256, its kid names the EC entry, and that entry verifies it.
	tok := requireKidResolvesAndVerifies(t, jwks, issued)
	assert.Equal(t, string(jose.ES256), tok.Headers[0].Algorithm)
	assert.Equal(t, "at+jwt", tok.Headers[0].ExtraHeaders[jose.HeaderType])
	entry := jwks.Key(tok.Headers[0].KeyID)[0]
	assert.Equal(t, "ES256", entry.Algorithm)
	pub, ok := entry.Key.(*ecdsa.PublicKey)
	require.True(t, ok, "JWKS entry selected by the exchanged token's kid must be an EC key")
	assert.Equal(t, elliptic.P256(), pub.Curve)

	_, ecKid, err := env.keyMgr.GetActiveSigner(context.Background(), utils2.AlgES256)
	require.NoError(t, err)
	assert.Equal(t, ecKid, tok.Headers[0].KeyID)

	// The subject token and the ID token stay RS256 on the RSA key.
	subj := requireKidResolvesAndVerifies(t, jwks, subjectToken)
	assert.Equal(t, string(jose.RS256), subj.Headers[0].Algorithm)
	idTok := requireKidResolvesAndVerifies(t, jwks, idToken)
	assert.Equal(t, string(jose.RS256), idTok.Headers[0].Algorithm)
	assert.NotEqual(t, tok.Headers[0].KeyID, idTok.Headers[0].KeyID)

	// Claims are the delegation shape of #65, unchanged by the algorithm.
	claims := decodeIssued(t, env, issued)
	assert.Equal(t, "alice", claims["sub"])
	assert.Equal(t, []interface{}{exchangeAudienceA}, claims["aud"])
	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, "exchange-a", act["sub"])

	// Discovery: ID-token algs unchanged; JWKS carries both key types.
	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/openid-configuration", nil, nil)
	require.Equal(t, http.StatusOK, resp.Code)
	var doc map[string]interface{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	assert.Equal(t, []interface{}{"RS256"}, doc["id_token_signing_alg_values_supported"])
	kinds := map[string]bool{}
	for _, k := range jwks.Keys {
		if k.Use == "sig" {
			kinds[k.Algorithm] = true
		}
	}
	assert.True(t, kinds["RS256"] && kinds["ES256"], "JWKS must publish RS256 and ES256 signing keys: %v", kinds)
}

func TestOIDCE2E_CoreFlow_Exchange_ES256_ReExchangesAndIntrospects(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	setupExchangeClients(t, env)

	_, subjectToken, _ := mintTenantAToken(t, env)
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	firstHop := body["access_token"].(string)
	require.Equal(t, string(jose.ES256), parseAnyAlg(t, firstHop).Headers[0].Algorithm)

	// The ES256 token introspects as active (RS256 verifier path, ring lookup by kid).
	code, intro := introspect(t, env, "exchange-a", firstHop)
	require.Equal(t, http.StatusOK, code, "body: %v", intro)
	assert.Equal(t, true, intro["active"], "body: %v", intro)
	assert.Equal(t, "alice", intro["sub"])

	// The ES256 token is accepted as subject_token: the second hop nests the actor chain.
	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-b", exchangeForm(firstHop, exchangeAudienceB))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	secondHop := body["access_token"].(string)
	tok := requireKidResolvesAndVerifies(t, fetchTenantJWKS(t, env, "tenant-a"), secondHop)
	assert.Equal(t, string(jose.ES256), tok.Headers[0].Algorithm)

	claims := decodeIssued(t, env, secondHop)
	assert.Equal(t, "alice", claims["sub"])
	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, "exchange-b", act["sub"])
	nested, _ := act["act"].(map[string]interface{})
	require.NotNil(t, nested, "previous actor must be nested: %v", act)
	assert.Equal(t, "exchange-a", nested["sub"])
}

// After an RSA rotation between authorize and token (#64 pattern), the token signed by
// the demoted key still introspects and still exchanges: verification is a ring lookup.
func TestOIDCE2E_CoreFlow_Exchange_ES256_RSATokenSurvivesRSARotation(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	setupExchangeClients(t, env)

	_, oldKid, err := env.keyMgr.GetActivePrivateKey(context.Background(), "sig")
	require.NoError(t, err)
	_, accessToken, _ := mintTenantAToken(t, env)
	require.Equal(t, oldKid, parseAnyAlg(t, accessToken).Headers[0].KeyID)

	newKid := rotateSigningKey(t, env)
	require.NotEqual(t, oldKid, newKid)
	var demoted models.CryptoKeyGORM
	require.NoError(t, env.db.Where("id = ?", oldKid).First(&demoted).Error)
	require.Equal(t, model.KeyStatePassive, demoted.State)

	code, intro := introspect(t, env, "exchange-a", accessToken)
	require.Equal(t, http.StatusOK, code, "body: %v", intro)
	assert.Equal(t, true, intro["active"], "token signed by the PASSIVE key must stay active: %v", intro)

	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(accessToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)

	// New issuance names the new key.
	_, fresh, _ := mintTenantAToken(t, env)
	assert.Equal(t, newKid, parseAnyAlg(t, fresh).Headers[0].KeyID)
}

// After an EC rotation, an exchanged token signed by the demoted EC key still
// re-exchanges and introspects, and new exchanges name the new EC key.
func TestOIDCE2E_CoreFlow_Exchange_ES256_ExchangedTokenSurvivesECRotation(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	setupExchangeClients(t, env)

	_, subjectToken, _ := mintTenantAToken(t, env)
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	firstHop := body["access_token"].(string)

	oldKid, newKid := rotateECSigningKey(t, env)
	require.Equal(t, oldKid, parseAnyAlg(t, firstHop).Headers[0].KeyID)

	jwks := fetchTenantJWKS(t, env, "tenant-a")
	require.Len(t, jwks.Key(oldKid), 1, "demoted EC key must stay published while tokens signed by it are alive")
	require.Len(t, jwks.Key(newKid), 1)

	code, intro := introspect(t, env, "exchange-a", firstHop)
	require.Equal(t, http.StatusOK, code, "body: %v", intro)
	assert.Equal(t, true, intro["active"], "body: %v", intro)

	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-b", exchangeForm(firstHop, exchangeAudienceB))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	secondHop := requireKidResolvesAndVerifies(t, jwks, body["access_token"].(string))
	assert.Equal(t, newKid, secondHop.Headers[0].KeyID, "new exchanges are signed by the promoted EC key")
	assert.Equal(t, string(jose.ES256), secondHop.Headers[0].Algorithm)
}

func TestOIDCE2E_CoreFlow_Exchange_ES256_RefusesUnknownKidAndAlgKeyMismatch(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	setupExchangeClients(t, env)

	tenantIssuer := env.baseURL + "/t/tenant-a"
	now := time.Now()
	claims := map[string]interface{}{
		"iss": tenantIssuer, "sub": "alice", "aud": []string{"oidc-client-a"}, "client_id": "oidc-client-a",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "forged-" + time.Now().Format(time.RFC3339Nano),
		"scope": "openid profile",
	}
	_, ecKid, err := env.keyMgr.GetActiveSigner(context.Background(), utils2.AlgES256)
	require.NoError(t, err)
	_, rsaKid, err := env.keyMgr.GetActivePrivateKey(context.Background(), "sig")
	require.NoError(t, err)

	// ES256 token with a kid that is not in the ring.
	strangerEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	unknown := signWith(t, jose.ES256, strangerEC, "sig-deadbeef", map[jose.HeaderKey]interface{}{jose.HeaderType: "at+jwt"}, claims)
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(unknown, exchangeAudienceA))
	requireOAuth2Error(t, rec, body, "invalid_request")

	// ES256 token naming the RSA kid: the alg does not match the key type behind the kid.
	impostor := signWith(t, jose.ES256, strangerEC, rsaKid, map[jose.HeaderKey]interface{}{jose.HeaderType: "at+jwt"}, claims)
	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(impostor, exchangeAudienceA))
	requireOAuth2Error(t, rec, body, "invalid_request")

	// RS256 token naming the EC kid.
	strangerRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wrongType := signTestJWT(t, strangerRSA, ecKid, claims)
	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(wrongType, exchangeAudienceA))
	requireOAuth2Error(t, rec, body, "invalid_request")

	// Introspection refuses them as inactive rather than erroring.
	for _, forged := range []string{unknown, impostor, wrongType} {
		code, intro := introspect(t, env, "exchange-a", forged)
		require.Equal(t, http.StatusOK, code, "body: %v", intro)
		assert.Equal(t, false, intro["active"], "body: %v", intro)
	}
}
