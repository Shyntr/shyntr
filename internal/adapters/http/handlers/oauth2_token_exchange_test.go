package handlers_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/lib/pq"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	exchangeClientSecret = "exchange-client-secret-0123456789"
	exchangeAudienceA    = "https://api-a.example.test"
	exchangeAudienceB    = "https://api-b.example.test"
)

// createExchangeClient registers a confidential client in tenantID with the given
// grant types, scopes and token-exchange policy. Rows are written directly, as the
// rest of the E2E harness does.
func createExchangeClient(t *testing.T, env *oidcE2EEnv, tenantID, clientID string, grantTypes, scopes, allowedAudiences []string, maxTTL string) {
	t.Helper()

	hasher := iam.NewFositeSecretHasher(&fosite.Config{GlobalSecret: []byte(env.cfg.AppSecret)})
	hashed, err := hasher.Hash(context.Background(), exchangeClientSecret)
	require.NoError(t, err)

	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID:                       clientID,
		TenantID:                 tenantID,
		Name:                     "Exchange " + clientID,
		Secret:                   hashed,
		Public:                   false,
		TokenEndpointAuthMethod:  "client_secret_basic",
		RedirectURIs:             []string{"http://client.localhost/callback"},
		GrantTypes:               grantTypes,
		ResponseTypes:            []string{"code"},
		ResponseModes:            []string{"query"},
		Scopes:                   scopes,
		ExchangeMaxTTL:           maxTTL,
		ExchangeAllowedAudiences: allowedAudiences,
	}).Error)
}

func exchangeForm(subjectToken, audience string) url.Values {
	form := url.Values{}
	form.Set("grant_type", tokenexchange.GrantType)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", tokenexchange.TokenTypeAccessToken)
	if audience != "" {
		form.Set("audience", audience)
	}
	return form
}

func postTokenExchange(t *testing.T, env *oidcE2EEnv, path, clientID string, form url.Values) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, exchangeClientSecret)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)

	body := map[string]interface{}{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "response must be JSON: %s", rec.Body.String())
	}
	return rec, body
}

func requireOAuth2Error(t *testing.T, rec *httptest.ResponseRecorder, body map[string]interface{}, wantError string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %v", body)
	assert.Equal(t, wantError, body["error"], "body: %v", body)
}

// signTestJWT mints a JWT with the given key, kid and claims, typed at+jwt.
func signTestJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]interface{}) string {
	t.Helper()

	opts := (&jose.SignerOptions{}).WithType(jose.ContentType("at+jwt"))
	if kid != "" {
		opts = opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

func TestOIDCE2E_CoreFlow_TokenExchange_IssuesDelegatedToken(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile", "email"}, []string{exchangeAudienceA}, "")

	_, subjectToken, _ := mintTenantAToken(t, env) // scope: openid profile

	before := time.Now().Unix()
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)

	assert.Equal(t, tokenexchange.TokenTypeAccessToken, body["issued_token_type"])
	assert.Equal(t, "Bearer", body["token_type"])
	assert.Nil(t, body["refresh_token"], "exchanged tokens must not come with a refresh token")
	expiresIn, _ := body["expires_in"].(float64)
	assert.Greater(t, expiresIn, float64(0))
	assert.LessOrEqual(t, expiresIn, float64(300))

	issued, _ := body["access_token"].(string)
	require.NotEmpty(t, issued)

	jwks := fetchTenantJWKS(t, env, "tenant-a")
	tok := requireKidResolvesAndVerifies(t, jwks, issued)
	assert.Equal(t, "at+jwt", tok.Headers[0].ExtraHeaders[jose.HeaderType])

	claims := map[string]interface{}{}
	require.NoError(t, tok.UnsafeClaimsWithoutVerification(&claims))

	assert.Equal(t, env.baseURL+"/t/tenant-a", claims["iss"])
	assert.Equal(t, "alice", claims["sub"])
	assert.Equal(t, []interface{}{exchangeAudienceA}, claims["aud"])
	assert.Equal(t, "exchange-a", claims["client_id"])
	assert.Equal(t, "tenant-a", claims["tenant_id"])
	assert.NotEmpty(t, claims["jti"])

	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act, "act claim missing: %v", claims)
	assert.Equal(t, "exchange-a", act["sub"])
	assert.Nil(t, act["act"], "first hop must not carry a nested act")

	iat, _ := claims["iat"].(float64)
	nbf, _ := claims["nbf"].(float64)
	exp, _ := claims["exp"].(float64)
	assert.GreaterOrEqual(t, int64(iat), before-1)
	assert.Equal(t, iat, nbf)
	assert.LessOrEqual(t, exp-iat, float64(300))

	scp, _ := claims["scp"].([]interface{})
	for _, s := range scp {
		assert.Contains(t, []interface{}{"openid", "profile"}, s, "scope must never widen beyond the subject token")
	}
}

func TestOIDCE2E_CoreFlow_TokenExchange_NestsActorChain(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "exchange-b",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceB}, "120s")

	_, subjectToken, _ := mintTenantAToken(t, env)

	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	firstHop, _ := body["access_token"].(string)

	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-b", exchangeForm(firstHop, exchangeAudienceB))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	expiresIn, _ := body["expires_in"].(float64)
	assert.LessOrEqual(t, expiresIn, float64(120), "client exchange_max_ttl must cap the lifetime")

	secondHop, _ := body["access_token"].(string)
	tok := requireKidResolvesAndVerifies(t, fetchTenantJWKS(t, env, "tenant-a"), secondHop)
	claims := map[string]interface{}{}
	require.NoError(t, tok.UnsafeClaimsWithoutVerification(&claims))

	assert.Equal(t, "alice", claims["sub"], "sub stays the root subject across hops")
	assert.Equal(t, []interface{}{exchangeAudienceB}, claims["aud"])

	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, "exchange-b", act["sub"])
	nested, _ := act["act"].(map[string]interface{})
	require.NotNil(t, nested, "previous actor must be nested, not dropped: %v", act)
	assert.Equal(t, "exchange-a", nested["sub"])
	assert.Nil(t, nested["act"])
}

func TestOIDCE2E_CoreFlow_TokenExchange_Refusals(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "no-exchange-grant",
		[]string{"client_credentials"}, []string{"openid"}, []string{exchangeAudienceA}, "")

	_, subjectToken, _ := mintTenantAToken(t, env)
	activeKey, activeKid, err := env.keyMgr.GetActivePrivateKey(context.Background(), "sig")
	require.NoError(t, err)

	t.Run("audience not allowed -> invalid_target", func(t *testing.T) {
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceB))
		requireOAuth2Error(t, rec, body, "invalid_target")
	})

	t.Run("two audiences -> invalid_request", func(t *testing.T) {
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Add("audience", exchangeAudienceB)
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", form)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("missing audience -> invalid_request", func(t *testing.T) {
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, ""))
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("subject token from another tenant issuer -> invalid_request", func(t *testing.T) {
		now := time.Now()
		foreign := signTestJWT(t, activeKey, activeKid, map[string]interface{}{
			"iss": env.baseURL + "/t/tenant-b", "sub": "mallory", "aud": []string{"x"},
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scp": []string{"openid"},
		})
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(foreign, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("subject token signed by an unknown key -> invalid_request", func(t *testing.T) {
		rogue, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		now := time.Now()
		forged := signTestJWT(t, rogue, activeKid, map[string]interface{}{
			"iss": env.baseURL + "/t/tenant-a", "sub": "alice", "aud": []string{"x"},
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "scp": []string{"openid"},
		})
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(forged, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("expired subject token -> invalid_request", func(t *testing.T) {
		past := time.Now().Add(-10 * time.Minute)
		expired := signTestJWT(t, activeKey, activeKid, map[string]interface{}{
			"iss": env.baseURL + "/t/tenant-a", "sub": "alice", "aud": []string{"x"},
			"iat": past.Unix(), "exp": past.Add(time.Minute).Unix(), "scp": []string{"openid"},
		})
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(expired, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("revoked subject token -> invalid_request", func(t *testing.T) {
		_, revokable, _ := mintTenantAToken(t, env)

		// The owning (public) client revokes its own token through the RFC 7009 endpoint.
		revokeForm := url.Values{}
		revokeForm.Set("token", revokable)
		revokeForm.Set("token_type_hint", "access_token")
		revokeForm.Set("client_id", "oidc-client-a")
		revokeResp := serveRequest(t, env.router, http.MethodPost, "/t/tenant-a/oauth2/revoke", strings.NewReader(revokeForm.Encode()), map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
		})
		require.Equal(t, http.StatusOK, revokeResp.Code, revokeResp.Body.String())

		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(revokable, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("unsupported subject_token_type -> invalid_request", func(t *testing.T) {
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:saml2")
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", form)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("unsupported requested_token_type -> invalid_request", func(t *testing.T) {
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id_token")
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", form)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("actor_token present -> invalid_request", func(t *testing.T) {
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Set("actor_token", subjectToken)
		form.Set("actor_token_type", tokenexchange.TokenTypeJWT)
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", form)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("scope wider than subject token -> invalid_scope", func(t *testing.T) {
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Set("scope", "openid email")
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", form)
		requireOAuth2Error(t, rec, body, "invalid_scope")
	})

	t.Run("client without the grant -> unauthorized_client", func(t *testing.T) {
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "no-exchange-grant", exchangeForm(subjectToken, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "unauthorized_client")
	})

	t.Run("global route -> unsupported_grant_type", func(t *testing.T) {
		rec, body := postTokenExchange(t, env, "/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
		requireOAuth2Error(t, rec, body, "unsupported_grant_type")
	})

	t.Run("public client -> unauthorized_client", func(t *testing.T) {
		require.NoError(t, env.db.Model(&models.OAuth2ClientGORM{}).
			Where("tenant_id = ? AND id = ?", "tenant-a", "oidc-client-a").
			Updates(map[string]interface{}{
				"grant_types":                pq.StringArray{"authorization_code", tokenexchange.GrantType},
				"exchange_allowed_audiences": pq.StringArray{exchangeAudienceA},
			}).Error)
		form := exchangeForm(subjectToken, exchangeAudienceA)
		form.Set("client_id", "oidc-client-a")
		req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		body := map[string]interface{}{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		requireOAuth2Error(t, rec, body, "unauthorized_client")
	})
}

func TestOIDCE2E_CoreFlow_TokenExchange_DiscoveryAdvertisesGrantOnTenantRouteOnly(t *testing.T) {
	env := setupOIDCE2EEnv(t)

	read := func(path string) []interface{} {
		resp := serveRequest(t, env.router, http.MethodGet, path, nil, nil)
		require.Equal(t, http.StatusOK, resp.Code)
		var doc map[string]interface{}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
		grants, _ := doc["grant_types_supported"].([]interface{})
		return grants
	}

	assert.Contains(t, read("/t/tenant-a/.well-known/openid-configuration"), tokenexchange.GrantType)
	assert.NotContains(t, read("/.well-known/openid-configuration"), tokenexchange.GrantType)
}
