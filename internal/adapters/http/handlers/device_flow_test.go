package handlers_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/http/handlers"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

const deviceClientID = "tv-app"

// seedDeviceClient registers a public client for the device grant in tenantID. It
// has no redirect URI: the device grant needs none.
func seedDeviceClient(t *testing.T, env *oidcE2EEnv, tenantID, clientID string, grants ...string) {
	t.Helper()
	if len(grants) == 0 {
		grants = []string{model.GrantTypeDeviceCode, "refresh_token"}
	}
	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID:                      clientID,
		TenantID:                tenantID,
		Name:                    "TV app",
		Public:                  true,
		ClientKind:              string(model.ClientKindPublic),
		TokenEndpointAuthMethod: "none",
		GrantTypes:              pq.StringArray(grants),
		Scopes:                  pq.StringArray{"openid", "profile", "offline_access"},
	}).Error)
}

type deviceStart struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func postDeviceForm(t *testing.T, env *oidcE2EEnv, path string, form url.Values) (int, map[string]interface{}) {
	t.Helper()
	resp := serveRequest(t, env.router, http.MethodPost, path, strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	body := map[string]interface{}{}
	_ = json.Unmarshal(resp.Body.Bytes(), &body)
	return resp.Code, body
}

func startDevice(t *testing.T, env *oidcE2EEnv, tenantID, clientID, scope string) deviceStart {
	t.Helper()
	resp := serveRequest(t, env.router, http.MethodPost, "/t/"+tenantID+"/oauth2/device_authorization",
		strings.NewReader(url.Values{"client_id": {clientID}, "scope": {scope}}.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"))
	var out deviceStart
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
	return out
}

func pollDevice(t *testing.T, env *oidcE2EEnv, tenantPath, clientID, deviceCode string) (int, map[string]interface{}) {
	t.Helper()
	return postDeviceForm(t, env, tenantPath+"/oauth2/token", url.Values{
		"grant_type": {model.GrantTypeDeviceCode}, "client_id": {clientID}, "device_code": {deviceCode},
	})
}

// relative turns an absolute redirect into the path and query the test router serves.
func relative(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	require.NoError(t, err)
	return u.RequestURI()
}

func adminPut(t *testing.T, env *oidcE2EEnv, path string, body interface{}) string {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	resp := serveRequest(t, env.router, http.MethodPut, path, bytes.NewReader(raw), map[string]string{"Content-Type": "application/json"})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var out map[string]string
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
	require.NotEmpty(t, out["redirect_to"])
	return out["redirect_to"]
}

// submitUserCode posts the verification form.
func submitUserCode(t *testing.T, router http.Handler, tenantID, userCode, target string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"user_code": {userCode}}
	if target != "" {
		form.Set("target", target)
	}
	return serveRequest(t, router, http.MethodPost, "/t/"+tenantID+"/device", strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
}

// verifyAndLogin submits the user code and returns the login challenge.
func verifyAndLogin(t *testing.T, env *oidcE2EEnv, tenantID, userCode string) string {
	t.Helper()
	resp := submitUserCode(t, env.router, tenantID, userCode, "")
	require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
	challenge := parseLocationQuery(t, resp.Header().Get("Location")).Get("login_challenge")
	require.NotEmpty(t, challenge)
	return challenge
}

// acceptLoginToConsent accepts the login and follows the redirect to the consent
// challenge.
func acceptLoginToConsent(t *testing.T, env *oidcE2EEnv, loginChallenge, subject string) string {
	t.Helper()
	back := adminPut(t, env, "/admin/login/accept?login_challenge="+url.QueryEscape(loginChallenge), map[string]interface{}{"subject": subject})
	resp := serveRequest(t, env.router, http.MethodGet, relative(t, back), nil, nil)
	require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
	challenge := parseLocationQuery(t, resp.Header().Get("Location")).Get("consent_challenge")
	require.NotEmpty(t, challenge)
	return challenge
}

func acceptConsent(t *testing.T, env *oidcE2EEnv, consentChallenge string, scopes []string) *httptest.ResponseRecorder {
	t.Helper()
	back := adminPut(t, env, "/admin/consent/accept?consent_challenge="+url.QueryEscape(consentChallenge), map[string]interface{}{
		"grant_scope": scopes, "grant_audience": []string{},
	})
	return serveRequest(t, env.router, http.MethodGet, relative(t, back), nil, nil)
}

func approveDevice(t *testing.T, env *oidcE2EEnv, tenantID string, start deviceStart, subject string, scopes []string) {
	t.Helper()
	login := verifyAndLogin(t, env, tenantID, start.UserCode)
	consent := acceptLoginToConsent(t, env, login, subject)
	resp := acceptConsent(t, env, consent, scopes)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "Device connected")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_DiscoveryAndAuthorizationResponse(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)

	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/openid-configuration", nil, nil)
	require.Equal(t, http.StatusOK, resp.Code)
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
	assert.Equal(t, env.baseURL+"/t/tenant-a/oauth2/device_authorization", doc["device_authorization_endpoint"])
	assert.Contains(t, doc["grant_types_supported"], model.GrantTypeDeviceCode)

	global := serveRequest(t, env.router, http.MethodGet, "/.well-known/openid-configuration", nil, nil)
	var globalDoc map[string]interface{}
	require.NoError(t, json.Unmarshal(global.Body.Bytes(), &globalDoc))
	assert.NotContains(t, globalDoc, "device_authorization_endpoint", "tenant routes only")
	assert.NotContains(t, globalDoc["grant_types_supported"], model.GrantTypeDeviceCode)

	start := startDevice(t, env, "tenant-a", deviceClientID, "openid offline_access")
	assert.Len(t, start.UserCode, 9, "XXXX-XXXX")
	code, ok := model.NormalizeUserCode(start.UserCode)
	require.True(t, ok)
	for _, r := range code {
		assert.Contains(t, model.UserCodeAlphabet, string(r))
	}
	assert.GreaterOrEqual(t, len(start.DeviceCode), 40, "high-entropy device_code")
	assert.Equal(t, env.baseURL+"/t/tenant-a/device", start.VerificationURI)
	complete, err := url.Parse(start.VerificationURIComplete)
	require.NoError(t, err)
	assert.Equal(t, start.VerificationURI, complete.Scheme+"://"+complete.Host+complete.Path)
	assert.Equal(t, start.UserCode, complete.Query().Get("user_code"))
	assert.NotEmpty(t, complete.Query().Get("target"))

	// verification_uri_complete pre-fills the form; nothing starts until it is submitted.
	page := serveRequest(t, env.router, http.MethodGet, relative(t, start.VerificationURIComplete), nil, nil)
	require.Equal(t, http.StatusOK, page.Code)
	assert.Contains(t, page.Body.String(), `value="`+start.UserCode+`"`)
	assert.Contains(t, page.Body.String(), `name="target"`)
	assert.Equal(t, "DENY", page.Header().Get("X-Frame-Options"))
	assert.Contains(t, page.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")
	assert.InDelta(t, 600, start.ExpiresIn, 2)
	assert.Equal(t, 5, start.Interval)

	var stored models.DeviceAuthorizationGORM
	require.NoError(t, env.db.First(&stored).Error)
	assert.NotContains(t, stored.DeviceCodeHash, start.DeviceCode, "the device_code is stored hashed")
	assert.NotEqual(t, code, stored.UserCodeHash, "the user_code is stored hashed")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_AuthorizationRefusals(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)

	status, body := postDeviceForm(t, env, "/t/tenant-a/oauth2/device_authorization", url.Values{"client_id": {"oidc-client-a"}, "scope": {"openid"}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "unauthorized_client", body["error"], "a client without the grant")

	status, body = postDeviceForm(t, env, "/t/tenant-a/oauth2/device_authorization", url.Values{"client_id": {deviceClientID}, "scope": {"openid email"}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_scope", body["error"], "a scope outside the client's")

	status, body = postDeviceForm(t, env, "/t/tenant-b/oauth2/device_authorization", url.Values{"client_id": {deviceClientID}, "scope": {"openid"}})
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_client", body["error"], "the client of another tenant")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_ApproveThenTokensWithTheAuthorizationCodeShape(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid profile offline_access")

	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "authorization_pending", body["error"])

	// Polling again within the interval is slow_down, and the interval grows by 5 s.
	status, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "slow_down", body["error"])
	env.deviceClock.Advance(6 * time.Second)
	_, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, "slow_down", body["error"], "6 s is below the grown 10 s interval; it grows to 15 s")
	env.deviceClock.Advance(14 * time.Second)
	_, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, "slow_down", body["error"], "14 s is below 15 s")
	env.deviceClock.Advance(21 * time.Second)
	_, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, "authorization_pending", body["error"], "after the grown 20 s interval")

	approveDevice(t, env, "tenant-a", start, "alice", []string{"openid", "profile", "offline_access", "email"})

	env.deviceClock.Advance(20 * time.Second)
	status, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "bearer", strings.ToLower(body["token_type"].(string)))
	assert.ElementsMatch(t, []string{"openid", "profile", "offline_access"}, strings.Fields(body["scope"].(string)),
		"granted scopes are restricted to the requested ones")
	require.NotEmpty(t, body["refresh_token"], "offline_access and the refresh grant")
	refreshToken := body["refresh_token"].(string)

	at := decodeSignedJWTClaims(t, env, body["access_token"].(string))
	assert.Equal(t, "alice", at["sub"])
	assert.Equal(t, env.baseURL+"/t/tenant-a", at["iss"])
	assert.Equal(t, "tenant-a", at["tenant_id"])
	assert.Equal(t, deviceClientID, at["client_id"])

	id := decodeIDTokenClaims(t, env, body["id_token"].(string))
	assert.Equal(t, "alice", id["sub"])
	assert.Equal(t, env.baseURL+"/t/tenant-a", id["iss"])
	assert.Contains(t, id["aud"], deviceClientID)
	assert.NotEmpty(t, id["at_hash"])
	assert.Equal(t, "tenant-a", id["tenant_id"])

	// Single use: the same device_code is refused afterwards.
	env.deviceClock.Advance(20 * time.Second)
	status, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body["error"])

	// The refresh token works like one from the authorization-code path.
	status, body = postDeviceForm(t, env, "/t/tenant-a/oauth2/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {deviceClientID}, "refresh_token": {refreshToken},
	})
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "alice", decodeSignedJWTClaims(t, env, body["access_token"].(string))["sub"])
}

func TestOIDCE2E_CoreFlow_DeviceGrant_NoRefreshWithoutTheGrantOrScope(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID, model.GrantTypeDeviceCode)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid offline_access")
	approveDevice(t, env, "tenant-a", start, "bob", []string{"openid", "offline_access"})
	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	require.Equal(t, http.StatusOK, status, body)
	assert.Nil(t, body["refresh_token"], "the client lacks the refresh_token grant")
	assert.NotEmpty(t, body["id_token"])

	seedDeviceClient(t, env, "tenant-a", "tv-app-2")
	start = startDevice(t, env, "tenant-a", "tv-app-2", "profile")
	approveDevice(t, env, "tenant-a", start, "bob", []string{"profile"})
	status, body = pollDevice(t, env, "/t/tenant-a", "tv-app-2", start.DeviceCode)
	require.Equal(t, http.StatusOK, status, body)
	assert.Nil(t, body["refresh_token"], "no refresh scope granted")
	assert.Nil(t, body["id_token"], "no openid scope granted")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_Denied(t *testing.T) {
	for _, step := range []string{"login", "consent"} {
		t.Run("rejected at "+step, func(t *testing.T) {
			env := setupOIDCE2EEnv(t)
			seedDeviceClient(t, env, "tenant-a", deviceClientID)
			start := startDevice(t, env, "tenant-a", deviceClientID, "openid")
			login := verifyAndLogin(t, env, "tenant-a", start.UserCode)

			var back string
			if step == "login" {
				back = adminPut(t, env, "/admin/login/reject?login_challenge="+url.QueryEscape(login), map[string]string{"error": "access_denied"})
			} else {
				consent := acceptLoginToConsent(t, env, login, "alice")
				back = adminPut(t, env, "/admin/consent/reject?consent_challenge="+url.QueryEscape(consent), map[string]string{"error": "access_denied"})
			}
			resp := serveRequest(t, env.router, http.MethodGet, relative(t, back), nil, nil)
			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			assert.Contains(t, resp.Body.String(), "Request denied")

			status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
			assert.Equal(t, http.StatusForbidden, status)
			assert.Equal(t, "access_denied", body["error"])

			// Denial is terminal: the user_code cannot start a new verification.
			resp = submitUserCode(t, env.router, "tenant-a", start.UserCode, "")
			assert.Equal(t, http.StatusBadRequest, resp.Code)
		})
	}
}

// The error parameter alone does not deny: anyone holding the URL could add it.
func TestOIDCE2E_CoreFlow_DeviceGrant_ForgedErrorDoesNotDeny(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")
	verifyAndLogin(t, env, "tenant-a", start.UserCode)

	var stored models.DeviceAuthorizationGORM
	require.NoError(t, env.db.First(&stored).Error)
	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/device/complete?device_id="+url.QueryEscape(stored.ID)+"&error=access_denied", nil, nil)
	assert.Equal(t, http.StatusBadRequest, resp.Code)

	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "authorization_pending", body["error"], "still pending")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_Expired(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")
	env.deviceClock.Advance(model.DeviceCodeDefaultTTL + time.Second)

	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "expired_token", body["error"])

	resp := submitUserCode(t, env.router, "tenant-a", start.UserCode, "")
	assert.Equal(t, http.StatusBadRequest, resp.Code, "an expired user_code cannot be verified")
}

func TestOIDCE2E_CoreFlow_DeviceGrant_CrossTenantAndCrossClientRefused(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	seedDeviceClient(t, env, "tenant-a", "other-tv")
	seedDeviceClient(t, env, "tenant-b", "tv-app-b")
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")

	// The user_code is unknown in another tenant.
	resp := submitUserCode(t, env.router, "tenant-b", start.UserCode, "")
	assert.Equal(t, http.StatusBadRequest, resp.Code)

	approveDevice(t, env, "tenant-a", start, "alice", []string{"openid"})

	// Another tenant's client presenting the device_code on its own tenant route.
	status, body := pollDevice(t, env, "/t/tenant-b", "tv-app-b", start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body["error"])
	// Another client of the same tenant.
	status, body = pollDevice(t, env, "/t/tenant-a", "other-tv", start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", body["error"])
	// The global token route.
	status, body = pollDevice(t, env, "", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "unsupported_grant_type", body["error"])

	// The rightful client still redeems it once.
	status, body = pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusOK, status, body)
}

func TestOIDCE2E_CoreFlow_DeviceGrant_VerificationRateLimitedPerTenant(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")

	limited := handlers.NewDeviceHandler(env.oauth, env.devices, 0.001, 3)
	r := gin.New()
	r.GET("/t/:tenant_id/device", limited.DeviceVerify)
	r.POST("/t/:tenant_id/device", limited.DeviceVerifySubmit)

	post := func(tenantID, code string) *httptest.ResponseRecorder {
		return submitUserCode(t, r, tenantID, code, "")
	}
	for i := 0; i < 3; i++ {
		assert.Equal(t, http.StatusBadRequest, post("tenant-a", "BCDF-GHJK").Code, "wrong codes within the burst")
	}
	limitedResp := post("tenant-a", "BCDF-GHJK")
	assert.Equal(t, http.StatusTooManyRequests, limitedResp.Code, "beyond the burst")
	assert.NotEmpty(t, limitedResp.Header().Get("Retry-After"))
	assert.Equal(t, http.StatusTooManyRequests, post("tenant-a", start.UserCode).Code, "even the right code waits")
	assert.Equal(t, http.StatusBadRequest, post("tenant-b", "BCDF-GHJK").Code, "another tenant has its own budget")

	// Showing the form is not an attempt.
	assert.Equal(t, http.StatusOK, serveRequest(t, r, http.MethodGet, "/t/tenant-a/device", nil, nil).Code)
}

// Wrong entries made through verification_uri_complete count against that request;
// after DeviceDefaultMaxWrongCodes it is locked to expired.
func TestOIDCE2E_CoreFlow_DeviceGrant_CodeLockout(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")
	complete, err := url.Parse(start.VerificationURIComplete)
	require.NoError(t, err)
	target := complete.Query().Get("target")

	for i := 0; i < model.DeviceDefaultMaxWrongCodes; i++ {
		resp := submitUserCode(t, env.router, "tenant-a", "BCDF-GHJK", target)
		assert.Equal(t, http.StatusBadRequest, resp.Code)
	}
	resp := submitUserCode(t, env.router, "tenant-a", start.UserCode, target)
	assert.Equal(t, http.StatusBadRequest, resp.Code, "locked: the right code no longer works")
	resp = submitUserCode(t, env.router, "tenant-a", start.UserCode, "")
	assert.Equal(t, http.StatusBadRequest, resp.Code, "locked without the target as well")

	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "expired_token", body["error"])

	var stored models.DeviceAuthorizationGORM
	require.NoError(t, env.db.First(&stored, "id = ?", target).Error)
	assert.Equal(t, string(model.DeviceStatusExpired), stored.Status)
	assert.Equal(t, int64(model.DeviceDefaultMaxWrongCodes), stored.WrongCodes)
}

// A confidential client authenticates with its secret at both endpoints.
func TestOIDCE2E_CoreFlow_DeviceGrant_ConfidentialClient(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "tv-backend", []string{model.GrantTypeDeviceCode}, []string{"openid", "profile"}, nil, "")

	withSecret := func(path string, form url.Values, secret string) (int, map[string]interface{}) {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("tv-backend", secret)
		w := httptest.NewRecorder()
		env.router.ServeHTTP(w, req)
		body := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}

	status, body := withSecret("/t/tenant-a/oauth2/device_authorization", url.Values{"scope": {"openid"}}, "wrong-secret")
	assert.Equal(t, http.StatusUnauthorized, status)
	assert.Equal(t, "invalid_client", body["error"])

	status, body = withSecret("/t/tenant-a/oauth2/device_authorization", url.Values{"scope": {"openid"}}, exchangeClientSecret)
	require.Equal(t, http.StatusOK, status, body)
	start := deviceStart{DeviceCode: body["device_code"].(string), UserCode: body["user_code"].(string)}
	approveDevice(t, env, "tenant-a", start, "carol", []string{"openid"})

	poll := url.Values{"grant_type": {model.GrantTypeDeviceCode}, "device_code": {start.DeviceCode}}
	status, body = withSecret("/t/tenant-a/oauth2/token", poll, "wrong-secret")
	assert.Equal(t, http.StatusUnauthorized, status, "the poll authenticates the client too")
	status, body = withSecret("/t/tenant-a/oauth2/token", poll, exchangeClientSecret)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "carol", decodeSignedJWTClaims(t, env, body["access_token"].(string))["sub"])
}

// Neither code appears in any log line or audit entry of a full flow.
func TestOIDCE2E_CoreFlow_DeviceGrant_CodesNeverLogged(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	core, logs := observer.New(zap.DebugLevel)
	previous := logger.Log
	logger.Log = zap.New(core)
	t.Cleanup(func() { logger.Log = previous })

	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid")
	_ = submitUserCode(t, env.router, "tenant-a", "WRNG-CODE", "")
	pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	approveDevice(t, env, "tenant-a", start, "alice", []string{"openid"})
	status, _ := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	require.Equal(t, http.StatusOK, status)
	pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)

	plain, _ := model.NormalizeUserCode(start.UserCode)
	secrets := []string{start.DeviceCode, start.UserCode, plain}
	require.NotZero(t, logs.Len(), "the flow logged something")
	for _, entry := range logs.All() {
		line := entry.Message
		for _, f := range entry.Context {
			line += " " + f.String + " " + fmt.Sprint(f.Interface)
		}
		for _, secret := range secrets {
			assert.NotContains(t, line, secret, "log line %q", entry.Message)
		}
	}

	var actions []string
	require.Eventually(t, func() bool {
		var rows []models.AuditLogGORM
		if env.db.Where("action LIKE ?", "oauth2.device.%").Find(&rows).Error != nil {
			return false
		}
		actions = actions[:0]
		for _, r := range rows {
			actions = append(actions, r.Action)
			assert.Equal(t, "tenant-a", r.TenantID, "the real tenant")
			for _, secret := range secrets {
				assert.NotContains(t, string(r.Details), secret)
			}
		}
		return len(rows) >= 3
	}, 5*time.Second, 50*time.Millisecond)
	assert.Contains(t, actions, "oauth2.device.authorization.issued")
	assert.Contains(t, actions, "oauth2.device.authorization.approved")
	assert.Contains(t, actions, "oauth2.device.authorization.consumed")
}

func claimNames(claims map[string]interface{}) []string {
	names := make([]string, 0, len(claims))
	for k := range claims {
		names = append(names, k)
	}
	return names
}

// The device grant's tokens carry exactly the claims the authorization-code path
// issues for the same login, consent and scopes.
func TestOIDCE2E_CoreFlow_DeviceGrant_TokenShapeEqualsAuthorizationCode(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	_, codeAccess, codeID := mintTenantAToken(t, env)

	seedDeviceClient(t, env, "tenant-a", deviceClientID)
	start := startDevice(t, env, "tenant-a", deviceClientID, "openid profile")
	login := verifyAndLogin(t, env, "tenant-a", start.UserCode)
	back := adminPut(t, env, "/admin/login/accept?login_challenge="+url.QueryEscape(login), map[string]interface{}{
		"subject": "alice", "remember": true, "remember_for": 3600,
		"context": map[string]interface{}{"email": "alice@example.com", "tenant_id": "tenant-a"},
	})
	resp := serveRequest(t, env.router, http.MethodGet, relative(t, back), nil, nil)
	require.Equal(t, http.StatusFound, resp.Code, resp.Body.String())
	consent := parseLocationQuery(t, resp.Header().Get("Location")).Get("consent_challenge")
	back = adminPut(t, env, "/admin/consent/accept?consent_challenge="+url.QueryEscape(consent), map[string]interface{}{
		"grant_scope": []string{"openid", "profile"}, "grant_audience": []string{}, "remember": true, "remember_for": 3600,
		"session": map[string]interface{}{"tenant_id": "tenant-a"},
	})
	resp = serveRequest(t, env.router, http.MethodGet, relative(t, back), nil, nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	status, body := pollDevice(t, env, "/t/tenant-a", deviceClientID, start.DeviceCode)
	require.Equal(t, http.StatusOK, status, body)

	codeAT := decodeSignedJWTClaims(t, env, codeAccess)
	deviceAT := decodeSignedJWTClaims(t, env, body["access_token"].(string))
	assert.ElementsMatch(t, claimNames(codeAT), claimNames(deviceAT), "access token claims")
	assert.Equal(t, codeAT["sub"], deviceAT["sub"])
	assert.Equal(t, codeAT["iss"], deviceAT["iss"])
	assert.Equal(t, codeAT["amr"], deviceAT["amr"])

	codeIDT := decodeIDTokenClaims(t, env, codeID)
	deviceIDT := decodeIDTokenClaims(t, env, body["id_token"].(string))
	assert.ElementsMatch(t, claimNames(codeIDT), claimNames(deviceIDT), "ID token claims")
	assert.Equal(t, codeIDT["sub"], deviceIDT["sub"])
	assert.Equal(t, codeIDT["iss"], deviceIDT["iss"])
}
