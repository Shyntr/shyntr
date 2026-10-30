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
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	tapE2EClientID = "tap-agent"
	tapE2EKidAuth  = "rsa-auth" // RS256: fosite private_key_jwt client authentication
	tapE2EKidTAP   = "ec-tap"   // ES256: the client's own subject-token assertions
)

// tapE2E holds the keys of a trusted asserting party registered in tenant-a.
type tapE2E struct {
	env     *oidcE2EEnv
	authKey *rsa.PrivateKey
	tapKey  *ecdsa.PrivateKey
	seq     int
}

// registerTAPClient writes a confidential private_key_jwt client with both keys in its
// JWKS and TAP enabled under the given policy.
func registerTAPClient(t *testing.T, env *oidcE2EEnv, clientID string, policy *model.TAPPolicy, subjectTypes []string) *tapE2E {
	t.Helper()

	authKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tapKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &authKey.PublicKey, KeyID: tapE2EKidAuth, Algorithm: string(jose.RS256), Use: "sig"},
		{Key: &tapKey.PublicKey, KeyID: tapE2EKidTAP, Algorithm: string(jose.ES256), Use: "sig"},
	}}
	jwksJSON, err := json.Marshal(jwks)
	require.NoError(t, err)

	var policyJSON []byte
	if policy != nil {
		policyJSON, err = json.Marshal(policy)
		require.NoError(t, err)
	}
	if subjectTypes == nil {
		subjectTypes = []string{tokenexchange.TokenTypeJWT, tokenexchange.TokenTypeAccessToken}
	}

	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID:                       clientID,
		TenantID:                 "tenant-a",
		Name:                     "TAP " + clientID,
		Secret:                   "unused-for-private-key-jwt",
		Public:                   false,
		TokenEndpointAuthMethod:  "private_key_jwt",
		RedirectURIs:             pq.StringArray{"http://client.localhost/callback"},
		GrantTypes:               pq.StringArray{tokenexchange.GrantType},
		ResponseTypes:            pq.StringArray{"code"},
		ResponseModes:            pq.StringArray{"query"},
		Scopes:                   pq.StringArray{"openid", "profile", "email"},
		ExchangeAllowedAudiences: pq.StringArray{exchangeAudienceA, exchangeAudienceB},
		AllowedSubjectTokenTypes: pq.StringArray(subjectTypes),
		JSONWebKeys:              models.JSONB(jwksJSON),
		TAPPolicy:                models.JSONB(policyJSON),
	}).Error)

	return &tapE2E{env: env, authKey: authKey, tapKey: tapKey}
}

func defaultTAPPolicy() *model.TAPPolicy {
	return &model.TAPPolicy{
		Enabled:                  true,
		AllowedSubjectPatterns:   []string{"alice", "svc-*"},
		AllowedPassthroughClaims: []string{"dept"},
		MaxAssertionAge:          "300s",
	}
}

func (f *tapE2E) tokenEndpoint() string { return f.env.baseURL + "/t/tenant-a/oauth2/token" }

func (f *tapE2E) nextJTI(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UnixNano(), f.seq)
}

// clientAssertion mints the RS256 client_assertion fosite requires for private_key_jwt.
func (f *tapE2E) clientAssertion(t *testing.T) string {
	t.Helper()
	now := time.Now()
	return signWith(t, jose.RS256, f.authKey, tapE2EKidAuth, nil, map[string]interface{}{
		"iss": tapE2EClientID, "sub": tapE2EClientID, "aud": f.tokenEndpoint(),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": f.nextJTI("auth"),
	})
}

// subjectAssertion mints the ES256 assertion the client presents as subject_token.
// mutate may edit the claims before signing.
func (f *tapE2E) subjectAssertion(t *testing.T, mutate func(c map[string]interface{})) string {
	t.Helper()
	now := time.Now()
	claims := map[string]interface{}{
		"iss": tapE2EClientID, "sub": "alice", "aud": f.tokenEndpoint(),
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": f.nextJTI("tap"),
		"scope": "openid profile",
	}
	if mutate != nil {
		mutate(claims)
	}
	return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims)
}

func signWith(t *testing.T, alg jose.SignatureAlgorithm, key interface{}, kid string, extra map[jose.HeaderKey]interface{}, claims map[string]interface{}) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithHeader("kid", kid)
	for k, v := range extra {
		opts = opts.WithHeader(k, v)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

// exchangeTAP posts a token-exchange request authenticated with private_key_jwt.
func (f *tapE2E) exchangeTAP(t *testing.T, subjectToken, subjectType, audience string, extra url.Values) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	form := url.Values{}
	form.Set("grant_type", tokenexchange.GrantType)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", subjectType)
	form.Set("audience", audience)
	form.Set("client_id", tapE2EClientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", f.clientAssertion(t))
	for k, vs := range extra {
		for _, v := range vs {
			form.Add(k, v)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.env.router.ServeHTTP(rec, req)

	body := map[string]interface{}{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "response must be JSON: %s", rec.Body.String())
	}
	return rec, body
}

func decodeIssued(t *testing.T, env *oidcE2EEnv, raw string) map[string]interface{} {
	t.Helper()
	tok := requireKidResolvesAndVerifies(t, fetchTenantJWKS(t, env, "tenant-a"), raw)
	claims := map[string]interface{}{}
	require.NoError(t, tok.UnsafeClaimsWithoutVerification(&claims))
	return claims
}

func TestOIDCE2E_CoreFlow_TokenExchangeTAP_IssuesDelegatedTokenFromAssertion(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	f := registerTAPClient(t, env, tapE2EClientID, defaultTAPPolicy(), nil)

	assertion := f.subjectAssertion(t, func(c map[string]interface{}) {
		c["dept"] = "finance"
		c["secret"] = "never-copied"
		c["act"] = map[string]interface{}{"sub": "upstream-orchestrator"}
	})

	rec, body := f.exchangeTAP(t, assertion, tokenexchange.TokenTypeJWT, exchangeAudienceA, nil)
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	assert.Equal(t, tokenexchange.TokenTypeAccessToken, body["issued_token_type"])
	assert.Equal(t, "Bearer", body["token_type"])
	assert.Nil(t, body["refresh_token"])

	issued, _ := body["access_token"].(string)
	require.NotEmpty(t, issued)
	claims := decodeIssued(t, env, issued)

	assert.Equal(t, env.baseURL+"/t/tenant-a", claims["iss"])
	assert.Equal(t, "alice", claims["sub"])
	assert.Equal(t, []interface{}{exchangeAudienceA}, claims["aud"])
	assert.Equal(t, tapE2EClientID, claims["client_id"])
	assert.Equal(t, "tenant-a", claims["tenant_id"])
	assert.Equal(t, "finance", claims["dept"], "allow-listed claim copied verbatim")
	_, leaked := claims["secret"]
	assert.False(t, leaked, "non-allow-listed assertion claims are not copied")
	assert.NotEmpty(t, claims["jti"])

	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, tapE2EClientID, act["sub"])
	nested, _ := act["act"].(map[string]interface{})
	require.NotNil(t, nested, "the assertion's act must be nested")
	assert.Equal(t, "upstream-orchestrator", nested["sub"])

	scp, _ := claims["scp"].([]interface{})
	assert.ElementsMatch(t, []interface{}{"openid", "profile"}, scp, "assertion scope ∩ client scope")

	exp, _ := claims["exp"].(float64)
	iat, _ := claims["iat"].(float64)
	assert.LessOrEqual(t, exp-iat, float64(300))
}

func TestOIDCE2E_CoreFlow_TokenExchangeTAP_Refusals(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	f := registerTAPClient(t, env, tapE2EClientID, defaultTAPPolicy(), nil)
	ep := f.tokenEndpoint()

	refuse := func(t *testing.T, raw string) {
		t.Helper()
		rec, body := f.exchangeTAP(t, raw, tokenexchange.TokenTypeJWT, exchangeAudienceA, nil)
		requireOAuth2Error(t, rec, body, "invalid_request")
	}

	t.Run("alg none", func(t *testing.T) {
		// header {"alg":"none","kid":"ec-tap"} . payload . (empty signature)
		refuse(t, "eyJhbGciOiJub25lIiwia2lkIjoiZWMtdGFwIn0.eyJpc3MiOiJ0YXAtYWdlbnQifQ.")
	})
	t.Run("HS256", func(t *testing.T) {
		refuse(t, signWith(t, jose.HS256, []byte("0123456789abcdef0123456789abcdef"), tapE2EKidTAP, nil,
			map[string]interface{}{"iss": tapE2EClientID, "sub": "alice", "aud": ep, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "jti": f.nextJTI("hs")}))
	})
	t.Run("wrong kid", func(t *testing.T) {
		now := time.Now()
		refuse(t, signWith(t, jose.ES256, f.tapKey, "unknown-kid", nil,
			map[string]interface{}{"iss": tapE2EClientID, "sub": "alice", "aud": ep, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": f.nextJTI("kid")}))
	})
	t.Run("signature by a key that is not registered", func(t *testing.T) {
		rogue, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		now := time.Now()
		refuse(t, signWith(t, jose.ES256, rogue, tapE2EKidTAP, nil,
			map[string]interface{}{"iss": tapE2EClientID, "sub": "alice", "aud": ep, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": f.nextJTI("rogue")}))
	})
	t.Run("typ not JWT", func(t *testing.T) {
		now := time.Now()
		refuse(t, signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, map[jose.HeaderKey]interface{}{jose.HeaderType: "at+jwt"},
			map[string]interface{}{"iss": tapE2EClientID, "sub": "alice", "aud": ep, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": f.nextJTI("typ")}))
	})
	t.Run("iss mismatch", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) { c["iss"] = "someone-else" }))
	})
	t.Run("aud with an extra value", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) { c["aud"] = []string{ep, "https://other.example"} }))
	})
	t.Run("expired", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) {
			c["iat"] = time.Now().Add(-4 * time.Minute).Unix()
			c["exp"] = time.Now().Add(-3 * time.Minute).Unix()
		}))
	})
	t.Run("iat older than max_assertion_age", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) {
			c["iat"] = time.Now().Add(-20 * time.Minute).Unix()
			c["exp"] = time.Now().Add(2 * time.Minute).Unix()
		}))
	})
	t.Run("nbf in the future", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) { c["nbf"] = time.Now().Add(10 * time.Minute).Unix() }))
	})
	t.Run("jti missing", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) { delete(c, "jti") }))
	})
	t.Run("jti replayed", func(t *testing.T) {
		assertion := f.subjectAssertion(t, nil)
		rec, body := f.exchangeTAP(t, assertion, tokenexchange.TokenTypeJWT, exchangeAudienceA, nil)
		require.Equal(t, http.StatusOK, rec.Code, "first use must succeed: %v", body)
		refuse(t, assertion)
	})
	t.Run("sub outside the allowed patterns", func(t *testing.T) {
		refuse(t, f.subjectAssertion(t, func(c map[string]interface{}) { c["sub"] = "mallory" }))
	})
	t.Run("audience not allowed for the client -> invalid_target", func(t *testing.T) {
		rec, body := f.exchangeTAP(t, f.subjectAssertion(t, nil), tokenexchange.TokenTypeJWT, "https://not-allowed.example", nil)
		requireOAuth2Error(t, rec, body, "invalid_target")
	})
	t.Run("actor_token still refused", func(t *testing.T) {
		extra := url.Values{}
		extra.Set("actor_token", f.subjectAssertion(t, nil))
		extra.Set("actor_token_type", tokenexchange.TokenTypeJWT)
		rec, body := f.exchangeTAP(t, f.subjectAssertion(t, nil), tokenexchange.TokenTypeJWT, exchangeAudienceA, extra)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})
}

func TestOIDCE2E_CoreFlow_TokenExchangeTAP_PolicyGates(t *testing.T) {
	t.Run("TAP disabled: a JWT subject token is treated as a Shyntr token and refused", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		disabled := defaultTAPPolicy()
		disabled.Enabled = false
		f := registerTAPClient(t, env, tapE2EClientID, disabled, nil)

		rec, body := f.exchangeTAP(t, f.subjectAssertion(t, nil), tokenexchange.TokenTypeJWT, exchangeAudienceA, nil)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("subject_token_type not in the client's allow-list", func(t *testing.T) {
		env := setupOIDCE2EEnv(t)
		f := registerTAPClient(t, env, tapE2EClientID, defaultTAPPolicy(), []string{tokenexchange.TokenTypeAccessToken})

		rec, body := f.exchangeTAP(t, f.subjectAssertion(t, nil), tokenexchange.TokenTypeJWT, exchangeAudienceA, nil)
		requireOAuth2Error(t, rec, body, "invalid_request")
	})

	t.Run("default allow-list keeps the S1 behaviour (access_token only)", func(t *testing.T) {
		c := model.OAuth2Client{TenantID: "tenant-a", Public: true, TokenEndpointAuthMethod: "none",
			RedirectURIs: []string{"http://client.localhost/callback"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}}
		require.NoError(t, c.Validate())
		assert.Equal(t, []string{tokenexchange.TokenTypeAccessToken}, c.AllowedSubjectTokenTypes)
	})

	t.Run("reserved claim in the allow-list is refused at validation, not dropped", func(t *testing.T) {
		c := model.OAuth2Client{TenantID: "tenant-a", TokenEndpointAuthMethod: "private_key_jwt", Secret: "x",
			RedirectURIs: []string{"http://client.localhost/callback"}, GrantTypes: []string{tokenexchange.GrantType}, ResponseTypes: []string{"code"},
			JwksURI:                  "https://client.example/jwks.json",
			AllowedSubjectTokenTypes: []string{tokenexchange.TokenTypeJWT},
			TAPPolicy:                &model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"*"}, AllowedPassthroughClaims: []string{"dept", "tenant_id"}},
		}
		err := c.Validate()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reserved")
	})

	t.Run("TAP enabled requires private_key_jwt and registered keys", func(t *testing.T) {
		c := model.OAuth2Client{TenantID: "tenant-a", TokenEndpointAuthMethod: "client_secret_basic", Secret: "x",
			RedirectURIs: []string{"http://client.localhost/callback"}, GrantTypes: []string{tokenexchange.GrantType}, ResponseTypes: []string{"code"},
			AllowedSubjectTokenTypes: []string{tokenexchange.TokenTypeJWT},
			TAPPolicy:                &model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"*"}},
		}
		require.Error(t, c.Validate())
		c.TokenEndpointAuthMethod = "private_key_jwt"
		require.Error(t, c.Validate(), "no jwks/jwks_uri")
		c.JwksURI = "https://client.example/jwks.json"
		require.NoError(t, c.Validate())
	})
}
