package handlers_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// postClientCredentials asks for a client_credentials token with HTTP Basic.
func postClientCredentials(t *testing.T, env *oidcE2EEnv, clientID, scope string) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if scope != "" {
		form.Set("scope", scope)
	}
	req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, exchangeClientSecret)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	body := map[string]interface{}{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return rec, body
}

func scopeList(t *testing.T, v interface{}) []string {
	t.Helper()
	if v == nil {
		return nil
	}
	list, ok := v.([]interface{})
	require.True(t, ok, "scp must be a list, got %T", v)
	out := make([]string, 0, len(list))
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

// requireClientCredentialsShape asserts RFC 9068 §2.2 on a client_credentials JWT
// access token (slice S7c): alg RS256 with a kid that resolves in the tenant JWKS
// and verifies (#64), typ at+jwt, the tenant iss, sub and client_id equal to the
// client, the granted scopes in scp, and jti, iat, exp.
func requireClientCredentialsShape(t *testing.T, env *oidcE2EEnv, raw, clientID string, scopes []string) map[string]interface{} {
	t.Helper()
	tok := requireKidResolvesAndVerifies(t, fetchTenantJWKS(t, env, "tenant-a"), raw)
	header := tok.Headers[0]
	assert.Equal(t, string(jose.RS256), header.Algorithm)
	assert.Equal(t, "at+jwt", header.ExtraHeaders[jose.HeaderType])

	claims := map[string]interface{}{}
	require.NoError(t, tok.UnsafeClaimsWithoutVerification(&claims))
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	sort.Strings(names)
	t.Logf("client_credentials token: header alg=%s typ=%v; claims %v", header.Algorithm, header.ExtraHeaders[jose.HeaderType], names)

	assert.Equal(t, strings.TrimRight(env.cfg.BaseIssuerURL, "/")+"/t/tenant-a", claims["iss"], "tenant issuer")
	assert.Equal(t, clientID, claims["sub"], "the client acts on its own behalf")
	assert.Equal(t, clientID, claims["client_id"])
	assert.ElementsMatch(t, scopes, scopeList(t, claims["scp"]))
	assert.NotEmpty(t, claims["jti"])
	iat, ok := claims["iat"].(float64)
	require.True(t, ok, "iat")
	exp, ok := claims["exp"].(float64)
	require.True(t, ok, "exp")
	assert.Greater(t, exp, iat)
	return claims
}

func TestOIDCE2E_CoreFlow_ClientCredentials_TokenShape(t *testing.T) {
	t.Run("confidential client, client_secret_basic", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		createExchangeClient(t, env, "tenant-a", "cc-backend",
			[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

		rec, body := postClientCredentials(t, env, "cc-backend", "openid profile")
		require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
		issued, _ := body["access_token"].(string)
		require.NotEmpty(t, issued)
		assert.Equal(t, "openid profile", body["scope"], "the response names the granted scopes")
		requireClientCredentialsShape(t, env, issued, "cc-backend", []string{"openid", "profile"})
	})

	t.Run("workload client, private_key_jwt", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		w := registerWorkloadClient(t, env)

		form := w.authForm(w.clientAssertion(t, jose.ES256, w.key))
		form.Set("grant_type", "client_credentials")
		form.Set("scope", "payments:write")
		rec, body := w.post(t, form)
		require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
		issued, _ := body["access_token"].(string)
		require.NotEmpty(t, issued)
		requireClientCredentialsShape(t, env, issued, workloadClientID, []string{"payments:write"})
	})

	t.Run("a subset of the client's scopes is granted as requested", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		createExchangeClient(t, env, "tenant-a", "cc-backend",
			[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

		rec, body := postClientCredentials(t, env, "cc-backend", "profile")
		require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
		requireClientCredentialsShape(t, env, body["access_token"].(string), "cc-backend", []string{"profile"})
	})

	t.Run("no requested scope grants no scope", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		createExchangeClient(t, env, "tenant-a", "cc-backend",
			[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

		rec, body := postClientCredentials(t, env, "cc-backend", "")
		require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
		claims := requireClientCredentialsShape(t, env, body["access_token"].(string), "cc-backend", nil)
		assert.Empty(t, scopeList(t, claims["scp"]), "not defaulted to the client's scopes")
	})
}

// A scope outside the client's registered scopes is refused (fosite's existing
// scope check, unchanged by S7c).
func TestOIDCE2E_CoreFlow_ClientCredentials_ScopeOutsideClientIsRefused(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "cc-backend",
		[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

	rec, body := postClientCredentials(t, env, "cc-backend", "openid admin")
	assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %v", body)
	assert.Equal(t, "invalid_scope", body["error"])
	assert.Nil(t, body["access_token"])
}

// Introspection of a client_credentials token reports its subject, client and the
// granted scopes (S7c: scope is now present because the scopes are granted).
func TestOIDCE2E_CoreFlow_ClientCredentials_IntrospectionReportsGrantedScope(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "cc-backend",
		[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

	rec, body := postClientCredentials(t, env, "cc-backend", "openid profile")
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)

	status, info := introspect(t, env, "cc-backend", body["access_token"].(string))
	require.Equal(t, http.StatusOK, status, "body: %v", info)
	assert.Equal(t, true, info["active"])
	assert.Equal(t, "cc-backend", info["client_id"])
	assert.Equal(t, "cc-backend", info["sub"])
	granted, _ := info["scope"].(string)
	assert.ElementsMatch(t, []string{"openid", "profile"}, strings.Fields(granted))
}

// Codex P1 on #76: a client_credentials token represents no end-user, so UserInfo
// refuses it. Its JWT sub is the client id; without the refusal, a client whose id
// equals an authenticated user's subject in the tenant would read that user's
// claims through the (tenant, subject) login lookup.
func TestOIDCE2E_CoreFlow_ClientCredentials_UserInfoRefusesMachineToken(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "cc-backend",
		[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

	// An authenticated end-user login in the same tenant whose subject collides with
	// the client id.
	victim, err := json.Marshal(map[string]interface{}{"sub": "cc-backend", "name": "Victim User", "email": "victim@example.test"})
	require.NoError(t, err)
	require.NoError(t, env.db.Create(&models.LoginRequestGORM{
		ID: "login-collision", TenantID: "tenant-a", ClientID: "oidc-client-a", Subject: "cc-backend",
		Authenticated: true, Active: true, Context: victim,
	}).Error)

	rec, body := postClientCredentials(t, env, "cc-backend", "openid profile")
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)

	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/userinfo", nil, map[string]string{
		"Authorization": "Bearer " + body["access_token"].(string),
	})
	assert.Equal(t, http.StatusUnauthorized, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "invalid_token")
	assert.NotContains(t, resp.Body.String(), "Victim User")
	assert.NotContains(t, resp.Body.String(), "victim@example.test")
}
