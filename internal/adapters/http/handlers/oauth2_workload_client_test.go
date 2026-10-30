package handlers_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	workloadClientID = "svc-payments"
	workloadKid      = "wl-ec-1"
)

type workloadE2E struct {
	env *oidcE2EEnv
	key *ecdsa.PrivateKey
	seq int
}

// registerWorkloadClient writes a WORKLOAD client: no secret, no redirect URI,
// private_key_jwt with one ES256 key, client_credentials + token exchange, TAP enabled.
func registerWorkloadClient(t *testing.T, env *oidcE2EEnv) *workloadE2E {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &key.PublicKey, KeyID: workloadKid, Algorithm: string(jose.ES256), Use: "sig"},
	}})
	require.NoError(t, err)
	policy, err := json.Marshal(model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"alice"}, MaxAssertionAge: "300s"})
	require.NoError(t, err)

	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID:                       workloadClientID,
		TenantID:                 "tenant-a",
		Name:                     "Payments workload",
		ClientKind:               string(model.ClientKindWorkload),
		Public:                   false,
		TokenEndpointAuthMethod:  "private_key_jwt",
		GrantTypes:               pq.StringArray{"client_credentials", tokenexchange.GrantType},
		Scopes:                   pq.StringArray{"openid", "profile", "payments:write"},
		ExchangeAllowedAudiences: pq.StringArray{exchangeAudienceA},
		AllowedSubjectTokenTypes: pq.StringArray{tokenexchange.TokenTypeJWT},
		JSONWebKeys:              models.JSONB(jwks),
		TAPPolicy:                models.JSONB(policy),
	}).Error)

	return &workloadE2E{env: env, key: key}
}

func (w *workloadE2E) tokenEndpoint() string { return w.env.baseURL + "/t/tenant-a/oauth2/token" }

func (w *workloadE2E) jti(prefix string) string {
	w.seq++
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), w.seq)
}

func (w *workloadE2E) clientAssertion(t *testing.T, alg jose.SignatureAlgorithm, key interface{}) string {
	t.Helper()
	now := time.Now()
	return signWith(t, alg, key, workloadKid, nil, map[string]interface{}{
		"iss": workloadClientID, "sub": workloadClientID, "aud": w.tokenEndpoint(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": w.jti("auth"),
	})
}

func (w *workloadE2E) post(t *testing.T, form url.Values) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	w.env.router.ServeHTTP(rec, req)
	body := map[string]interface{}{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "response must be JSON: %s", rec.Body.String())
	}
	return rec, body
}

func (w *workloadE2E) authForm(assertion string) url.Values {
	form := url.Values{}
	form.Set("client_id", workloadClientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", assertion)
	return form
}

func TestOIDCE2E_CoreFlow_WorkloadClient_ClientCredentialsWithES256Assertion(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	w := registerWorkloadClient(t, env)

	form := w.authForm(w.clientAssertion(t, jose.ES256, w.key))
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "payments:write")

	rec, body := w.post(t, form)
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	issued, _ := body["access_token"].(string)
	require.NotEmpty(t, issued)
	assert.Equal(t, "bearer", strings.ToLower(body["token_type"].(string)))

	// The point of this test is authentication: an ES256 client_assertion against an
	// ES256-registered key is accepted and a token signed by the tenant key comes back.
	// The claim shape of client_credentials tokens is pre-existing behaviour and not
	// part of S3 (the authorization-code and exchange paths set client_id/scope; the
	// client_credentials path relies on fosite defaults).
	claims := decodeIssued(t, env, issued)
	assert.NotEmpty(t, claims["jti"])
	assert.NotEmpty(t, claims["exp"])
}

func TestOIDCE2E_CoreFlow_WorkloadClient_TAPExchangeWithSameKey(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	w := registerWorkloadClient(t, env)

	now := time.Now()
	assertion := signWith(t, jose.ES256, w.key, workloadKid, nil, map[string]interface{}{
		"iss": workloadClientID, "sub": "alice", "aud": w.tokenEndpoint(),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": w.jti("tap"),
		"scope": "openid profile",
	})

	form := w.authForm(w.clientAssertion(t, jose.ES256, w.key))
	form.Set("grant_type", tokenexchange.GrantType)
	form.Set("subject_token", assertion)
	form.Set("subject_token_type", tokenexchange.TokenTypeJWT)
	form.Set("audience", exchangeAudienceA)

	rec, body := w.post(t, form)
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	assert.Equal(t, tokenexchange.TokenTypeAccessToken, body["issued_token_type"])

	claims := decodeIssued(t, env, body["access_token"].(string))
	assert.Equal(t, "alice", claims["sub"])
	assert.Equal(t, []interface{}{exchangeAudienceA}, claims["aud"])
	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, workloadClientID, act["sub"])
}

func TestOIDCE2E_CoreFlow_WorkloadClient_RS256AssertionAgainstES256KeyRefused(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	w := registerWorkloadClient(t, env)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	form := w.authForm(w.clientAssertion(t, jose.RS256, rsaKey))
	form.Set("grant_type", "client_credentials")

	rec, body := w.post(t, form)
	require.Equal(t, http.StatusUnauthorized, rec.Code, "body: %v", body)
	assert.Equal(t, "invalid_client", body["error"])
}

func TestOIDCE2E_CoreFlow_WorkloadClient_DiscoveryAdvertisesAssertionAlgs(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/openid-configuration", nil, nil)
	require.Equal(t, http.StatusOK, resp.Code)
	var doc map[string]interface{}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	assert.ElementsMatch(t, []interface{}{"RS256", "PS256", "ES256"}, doc["token_endpoint_auth_signing_alg_values_supported"])
}
