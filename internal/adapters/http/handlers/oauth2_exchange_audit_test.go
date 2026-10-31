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

// Slice S7a (design study R6, Q5, Q7): every RFC 8693 attempt that reaches the token
// endpoint leaves exactly one row in token_exchange_audit, with a reason from the
// closed vocabulary and no token material.

func exchangeAuditIDs(t *testing.T, env *oidcE2EEnv) map[string]bool {
	t.Helper()
	var ids []string
	require.NoError(t, env.db.Model(&models.TokenExchangeAuditGORM{}).Pluck("id", &ids).Error)
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// requireOneNewExchangeAuditRow asserts the attempt since before left exactly one row
// and returns it.
func requireOneNewExchangeAuditRow(t *testing.T, env *oidcE2EEnv, before map[string]bool) models.TokenExchangeAuditGORM {
	t.Helper()
	var rows []models.TokenExchangeAuditGORM
	require.NoError(t, env.db.Find(&rows).Error)
	var fresh []models.TokenExchangeAuditGORM
	for _, r := range rows {
		if !before[r.ID] {
			fresh = append(fresh, r)
		}
	}
	require.Len(t, fresh, 1, "exactly one audit row per exchange attempt, got %+v", fresh)
	return fresh[0]
}

// requireNoTokenMaterial scans every column of every audit row for the raw values
// (tokens, assertions, secrets) and for each JWT's signature segment.
func requireNoTokenMaterial(t *testing.T, env *oidcE2EEnv, raws ...string) {
	t.Helper()
	var needles []string
	for _, raw := range raws {
		if raw == "" {
			continue
		}
		needles = append(needles, raw)
		if parts := strings.Split(raw, "."); len(parts) == 3 && parts[2] != "" {
			needles = append(needles, parts[2])
		}
	}
	var rows []map[string]interface{}
	require.NoError(t, env.db.Table("token_exchange_audit").Find(&rows).Error)
	require.NotEmpty(t, rows)
	for _, row := range rows {
		for column, value := range row {
			text := fmt.Sprint(value)
			for _, needle := range needles {
				assert.NotContains(t, text, needle, "audit column %q holds token material", column)
			}
		}
	}
}

func postExchangeWithBasic(t *testing.T, env *oidcE2EEnv, path, clientID, secret string, form url.Values) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	body := map[string]interface{}{}
	if rec.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), "response must be JSON: %s", rec.Body.String())
	}
	return rec, body
}

type auditCase struct {
	name      string
	reason    model.ExchangeReason
	clientID  string
	subject   string
	tokenType string
	tenantID  string
	// run performs the attempt and returns the raw material that must never appear
	// in the audit table.
	run func(t *testing.T) []string
}

func runAuditCases(t *testing.T, env *oidcE2EEnv, cases []auditCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(string(tc.reason)+"/"+tc.name, func(t *testing.T) {
			before := exchangeAuditIDs(t, env)
			material := tc.run(t)
			row := requireOneNewExchangeAuditRow(t, env, before)

			wantTenant := tc.tenantID
			if wantTenant == "" {
				wantTenant = "tenant-a"
			}
			assert.Equal(t, wantTenant, row.TenantID)
			assert.Equal(t, string(model.ExchangeRefused), row.Outcome)
			assert.Equal(t, string(tc.reason), row.Reason)
			assert.Equal(t, tc.clientID, row.ClientID)
			assert.Equal(t, tc.subject, row.Subject)
			assert.Equal(t, tc.tokenType, row.SubjectTokenType)
			assert.Empty(t, row.IssuedJTI, "a refusal names no issued token")
			assert.Nil(t, row.IssuedExp)
			requireNoTokenMaterial(t, env, material...)
		})
	}
}

func TestOIDCE2E_CoreFlow_ExchangeAudit_OneRowPerRefusalReason(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "no-exchange-grant",
		[]string{"client_credentials"}, []string{"openid"}, []string{exchangeAudienceA}, "")
	require.NoError(t, env.db.Model(&models.OAuth2ClientGORM{}).
		Where("tenant_id = ? AND id = ?", "tenant-a", "oidc-client-a").
		Updates(map[string]interface{}{
			"grant_types":                pq.StringArray{"authorization_code", tokenexchange.GrantType},
			"exchange_allowed_audiences": pq.StringArray{exchangeAudienceA},
		}).Error)

	_, subjectToken, _ := mintTenantAToken(t, env)
	at := tokenexchange.TokenTypeAccessToken
	post := func(t *testing.T, path, clientID string, form url.Values, wantStatus int) {
		t.Helper()
		rec, body := postTokenExchange(t, env, path, clientID, form)
		require.Equal(t, wantStatus, rec.Code, "body: %v", body)
	}

	runAuditCases(t, env, []auditCase{
		{name: "global token endpoint", reason: model.ExchangeReasonGlobalRoute, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				post(t, "/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA), http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "wrong client secret", reason: model.ExchangeReasonClientAuthFailed, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				rec, body := postExchangeWithBasic(t, env, "/t/tenant-a/oauth2/token", "exchange-a", "wrong-secret-0123456789", exchangeForm(subjectToken, exchangeAudienceA))
				require.Equal(t, http.StatusUnauthorized, rec.Code, "body: %v", body)
				return []string{subjectToken, "wrong-secret-0123456789"}
			}},
		{name: "client without the grant", reason: model.ExchangeReasonGrantNotAllowed, clientID: "no-exchange-grant", tokenType: at,
			run: func(t *testing.T) []string {
				post(t, "/t/tenant-a/oauth2/token", "no-exchange-grant", exchangeForm(subjectToken, exchangeAudienceA), http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "public client", reason: model.ExchangeReasonPublicClient, clientID: "oidc-client-a", tokenType: at,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("client_id", "oidc-client-a")
				req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				env.router.ServeHTTP(rec, req)
				require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				return []string{subjectToken}
			}},
		{name: "actor_token present", reason: model.ExchangeReasonActorTokenUnsupported, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("actor_token", subjectToken)
				form.Set("actor_token_type", tokenexchange.TokenTypeJWT)
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "requested_token_type id_token", reason: model.ExchangeReasonRequestedTokenTypeUnsupported, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:id_token")
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "no subject_token", reason: model.ExchangeReasonSubjectTokenMissing, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Del("subject_token")
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{exchangeClientSecret}
			}},
		{name: "saml2 subject_token_type", reason: model.ExchangeReasonSubjectTokenTypeUnsupported, clientID: "exchange-a", tokenType: "",
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:saml2")
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "jwt type not allowed for client", reason: model.ExchangeReasonSubjectTokenTypeNotAllowed, clientID: "exchange-a", tokenType: tokenexchange.TokenTypeJWT,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("subject_token_type", tokenexchange.TokenTypeJWT)
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "no audience", reason: model.ExchangeReasonAudienceInvalid, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, ""), http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "audience outside allow-list", reason: model.ExchangeReasonAudienceNotAllowed, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceB), http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
		{name: "forged subject token", reason: model.ExchangeReasonSubjectTokenInvalid, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				rogue, err := rsa.GenerateKey(rand.Reader, 2048)
				require.NoError(t, err)
				forged := signTestJWT(t, rogue, "sig-forged", map[string]interface{}{
					"iss": env.baseURL + "/t/tenant-a", "sub": "alice", "exp": time.Now().Add(time.Minute).Unix(), "scope": "openid profile",
				})
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(forged, exchangeAudienceA), http.StatusBadRequest)
				return []string{forged, exchangeClientSecret}
			}},
		{name: "revoked subject token", reason: model.ExchangeReasonSubjectTokenInactive, clientID: "exchange-a", tokenType: at,
			run: func(t *testing.T) []string {
				_, revokable, _ := mintTenantAToken(t, env)
				revokeForm := url.Values{}
				revokeForm.Set("token", revokable)
				revokeForm.Set("token_type_hint", "access_token")
				revokeForm.Set("client_id", "oidc-client-a")
				resp := serveRequest(t, env.router, http.MethodPost, "/t/tenant-a/oauth2/revoke", strings.NewReader(revokeForm.Encode()), map[string]string{
					"Content-Type": "application/x-www-form-urlencoded",
				})
				require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(revokable, exchangeAudienceA), http.StatusBadRequest)
				return []string{revokable, exchangeClientSecret}
			}},
		{name: "scope wider than subject token", reason: model.ExchangeReasonScopeInvalid, clientID: "exchange-a", subject: "alice", tokenType: at,
			run: func(t *testing.T) []string {
				form := exchangeForm(subjectToken, exchangeAudienceA)
				form.Set("scope", "openid email")
				post(t, "/t/tenant-a/oauth2/token", "exchange-a", form, http.StatusBadRequest)
				return []string{subjectToken, exchangeClientSecret}
			}},
	})
}

func TestOIDCE2E_CoreFlow_ExchangeAudit_OneRowPerTAPReason(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	f := registerTAPClient(t, env, tapE2EClientID, defaultTAPPolicy(), nil)
	jwtType := tokenexchange.TokenTypeJWT

	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	claims := func(mutate func(c map[string]interface{})) map[string]interface{} {
		now := time.Now()
		c := map[string]interface{}{
			"iss": tapE2EClientID, "sub": "alice", "aud": f.tokenEndpoint(),
			"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": f.nextJTI("tap"),
			"scope": "openid profile",
		}
		if mutate != nil {
			mutate(c)
		}
		return c
	}
	attempt := func(t *testing.T, assertion string) []string {
		t.Helper()
		clientAssertion := f.clientAssertion(t)
		form := url.Values{}
		form.Set("grant_type", tokenexchange.GrantType)
		form.Set("subject_token", assertion)
		form.Set("subject_token_type", jwtType)
		form.Set("audience", exchangeAudienceA)
		form.Set("client_id", tapE2EClientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", clientAssertion)
		req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		return []string{assertion, clientAssertion}
	}
	tap := func(name string, reason model.ExchangeReason, assertion func(t *testing.T) string) auditCase {
		return auditCase{name: name, reason: reason, clientID: tapE2EClientID, tokenType: jwtType,
			run: func(t *testing.T) []string { return attempt(t, assertion(t)) }}
	}

	replayed := f.subjectAssertion(t, nil)
	rec, body := f.exchangeTAP(t, replayed, jwtType, exchangeAudienceA, nil)
	require.Equal(t, http.StatusOK, rec.Code, "first use must succeed: %v", body)

	runAuditCases(t, env, []auditCase{
		tap("unknown kid", model.ExchangeReasonTAPKeyNotFound, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, "no-such-kid", nil, claims(nil))
		}),
		tap("RS256 against the ES256 key", model.ExchangeReasonTAPAlgRefused, func(t *testing.T) string {
			return signWith(t, jose.RS256, otherRSA, tapE2EKidTAP, nil, claims(nil))
		}),
		tap("signed by another key under the registered kid", model.ExchangeReasonTAPSignatureInvalid, func(t *testing.T) string {
			return signWith(t, jose.ES256, otherEC, tapE2EKidTAP, nil, claims(nil))
		}),
		tap("iss is not the client", model.ExchangeReasonTAPIssuerMismatch, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) { c["iss"] = "someone-else" }))
		}),
		tap("aud is not the token endpoint", model.ExchangeReasonTAPAudienceMismatch, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) { c["aud"] = "https://elsewhere.example.test/token" }))
		}),
		tap("expired", model.ExchangeReasonTAPExpired, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) {
				c["iat"] = time.Now().Add(-4 * time.Minute).Unix()
				c["exp"] = time.Now().Add(-3 * time.Minute).Unix()
			}))
		}),
		tap("older than the policy age", model.ExchangeReasonTAPTooOld, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) {
				c["iat"] = time.Now().Add(-20 * time.Minute).Unix()
			}))
		}),
		tap("iat in the future", model.ExchangeReasonTAPNotYetValid, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) {
				c["iat"] = time.Now().Add(10 * time.Minute).Unix()
				c["exp"] = time.Now().Add(12 * time.Minute).Unix()
			}))
		}),
		tap("no jti", model.ExchangeReasonTAPJTIMissing, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) { delete(c, "jti") }))
		}),
		tap("same assertion twice", model.ExchangeReasonTAPJTIReplayed, func(t *testing.T) string { return replayed }),
		tap("subject outside the policy", model.ExchangeReasonTAPSubjectRefused, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, nil, claims(func(c map[string]interface{}) { c["sub"] = "mallory" }))
		}),
		tap("typ at+jwt", model.ExchangeReasonTAPTypRefused, func(t *testing.T) string {
			return signWith(t, jose.ES256, f.tapKey, tapE2EKidTAP, map[jose.HeaderKey]interface{}{jose.HeaderType: "at+jwt"}, claims(nil))
		}),
	})
}

func TestOIDCE2E_CoreFlow_ExchangeAudit_IssuedRowNamesTheIssuedToken(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	_, subjectToken, _ := mintTenantAToken(t, env)

	before := exchangeAuditIDs(t, env)
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusOK, rec.Code, "body: %v", body)
	issued := body["access_token"].(string)

	row := requireOneNewExchangeAuditRow(t, env, before)
	claims := decodeIssued(t, env, issued)

	assert.Equal(t, "tenant-a", row.TenantID)
	assert.Equal(t, string(model.ExchangeIssued), row.Outcome)
	assert.Empty(t, row.Reason)
	assert.Equal(t, "exchange-a", row.ClientID)
	assert.Equal(t, "alice", row.Subject)
	assert.Equal(t, exchangeAudienceA, row.Audience)
	assert.Equal(t, tokenexchange.TokenTypeAccessToken, row.SubjectTokenType)
	assert.NotEmpty(t, row.RequestID)

	jti, _ := claims["jti"].(string)
	require.NotEmpty(t, jti)
	assert.Equal(t, jti, row.IssuedJTI, "the audit row must name the jti of the token actually issued")
	exp, _ := claims["exp"].(float64)
	require.NotNil(t, row.IssuedExp)
	assert.Equal(t, int64(exp), row.IssuedExp.Unix(), "the audit row must carry the issued token's exp")

	requireNoTokenMaterial(t, env, subjectToken, issued, exchangeClientSecret)
}

// TestOIDCE2E_CoreFlow_ExchangeAudit_TAPReplayKeyIsPerClient: the replay key is
// (tenant, client, jti). The same jti from two trusted asserting parties is two
// different assertions; the same jti twice from one is a replay.
func TestOIDCE2E_CoreFlow_ExchangeAudit_TAPReplayKeyIsPerClient(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	first := registerTAPClient(t, env, tapE2EClientID, defaultTAPPolicy(), nil)
	const secondID = "tap-agent-2"
	second := registerTAPClient(t, env, secondID, defaultTAPPolicy(), nil)

	const sharedJTI = "shared-jti-0001"
	exchangeAs := func(t *testing.T, clientID string, key *ecdsa.PrivateKey) (*httptest.ResponseRecorder, map[string]interface{}) {
		t.Helper()
		now := time.Now()
		endpoint := env.baseURL + "/t/tenant-a/oauth2/token"
		assertion := signWith(t, jose.ES256, key, tapE2EKidTAP, nil, map[string]interface{}{
			"iss": clientID, "sub": "alice", "aud": endpoint,
			"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": sharedJTI, "scope": "openid profile",
		})
		clientAssertion := signWith(t, jose.ES256, key, tapE2EKidTAP, nil, map[string]interface{}{
			"iss": clientID, "sub": clientID, "aud": endpoint,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": fmt.Sprintf("auth-%s-%d", clientID, now.UnixNano()),
		})
		form := url.Values{}
		form.Set("grant_type", tokenexchange.GrantType)
		form.Set("subject_token", assertion)
		form.Set("subject_token_type", tokenexchange.TokenTypeJWT)
		form.Set("audience", exchangeAudienceA)
		form.Set("client_id", clientID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", clientAssertion)
		req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		env.router.ServeHTTP(rec, req)
		body := map[string]interface{}{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
		return rec, body
	}

	rec, body := exchangeAs(t, tapE2EClientID, first.tapKey)
	require.Equal(t, http.StatusOK, rec.Code, "first client, first use: %v", body)

	rec, body = exchangeAs(t, secondID, second.tapKey)
	require.Equal(t, http.StatusOK, rec.Code, "same jti from a different client is not a replay: %v", body)

	before := exchangeAuditIDs(t, env)
	rec, body = exchangeAs(t, tapE2EClientID, first.tapKey)
	requireOAuth2Error(t, rec, body, "invalid_request")
	row := requireOneNewExchangeAuditRow(t, env, before)
	assert.Equal(t, string(model.ExchangeReasonTAPJTIReplayed), row.Reason)
	assert.Equal(t, tapE2EClientID, row.ClientID)

	var scoped []models.BlacklistedJTIGORM
	require.NoError(t, env.db.Where("jti = ?", sharedJTI).Find(&scoped).Error)
	require.Len(t, scoped, 2, "one replay row per (tenant, client)")
	got := map[string]string{}
	for _, r := range scoped {
		got[r.ClientID] = r.TenantID
	}
	assert.Equal(t, map[string]string{tapE2EClientID: "tenant-a", secondID: "tenant-a"}, got)
}

// TestOIDCE2E_CoreFlow_ExchangeAudit_ExistingAuditCarriesRouteTenant: the generic
// audit events of the authorization-code flow carry the route tenant, not "default".
func TestOIDCE2E_CoreFlow_ExchangeAudit_ExistingAuditCarriesRouteTenant(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	_, _, _ = mintTenantAToken(t, env)

	for _, action := range []string{"auth.authorize.success", "auth.token.issued"} {
		require.Eventually(t, func() bool {
			var count int64
			env.db.Model(&models.AuditLogGORM{}).Where("action = ?", action).Count(&count)
			return count > 0
		}, 5*time.Second, 50*time.Millisecond, "audit event %s must be written", action)

		var rows []models.AuditLogGORM
		require.NoError(t, env.db.Where("action = ?", action).Find(&rows).Error)
		for _, r := range rows {
			assert.Equal(t, "tenant-a", r.TenantID, "%s must carry the route tenant", action)
		}
	}
}
