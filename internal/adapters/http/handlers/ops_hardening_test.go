package handlers_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/http/handlers"
	"github.com/Shyntr/shyntr/internal/adapters/http/ratelimit"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/application/usecase"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Slice S7b-1: runtime hardening.

type fakeReadiness struct {
	usecase.HealthUseCase
	r usecase.Readiness
}

func (f fakeReadiness) CheckReadiness(context.Context) usecase.Readiness { return f.r }

func TestReady_ReportsReadinessWithoutDetails(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, tc := range map[string]struct {
		r          usecase.Readiness
		wantStatus int
		wantBody   string
	}{
		"ready":     {usecase.Readiness{Ready: true, Database: "ok", RS256Key: "ok", ES256Key: "ok"}, http.StatusOK, "ready"},
		"db down":   {usecase.Readiness{Database: "error", RS256Key: "ok", ES256Key: "ok"}, http.StatusServiceUnavailable, "not_ready"},
		"no ec key": {usecase.Readiness{Database: "ok", RS256Key: "ok", ES256Key: "error"}, http.StatusServiceUnavailable, "not_ready"},
	} {
		r := gin.New()
		r.GET("/ready", handlers.NewHealthHandler(fakeReadiness{r: tc.r}).Ready)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))

		assert.Equal(t, tc.wantStatus, rec.Code, name)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"), name)
		var body struct {
			Status string            `json:"status"`
			Checks map[string]string `json:"checks"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), name)
		assert.Equal(t, tc.wantBody, body.Status, name)
		assert.Equal(t, map[string]string{
			"database": tc.r.Database, "rs256_signing_key": tc.r.RS256Key, "es256_signing_key": tc.r.ES256Key,
		}, body.Checks, name)
	}
}

func TestOIDCE2E_CoreFlow_JWKSIsCacheableAndRevalidates(t *testing.T) {
	env := setupOIDCE2EEnv(t)

	first := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, nil)
	require.Equal(t, http.StatusOK, first.Code)
	etag := first.Header().Get("ETag")
	require.NotEmpty(t, etag)
	assert.Equal(t, "public, max-age=300", first.Header().Get("Cache-Control"), "default max-age is 5 minutes")

	again := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, nil)
	assert.Equal(t, etag, again.Header().Get("ETag"), "same key set, same ETag")

	notModified := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, map[string]string{"If-None-Match": etag})
	assert.Equal(t, http.StatusNotModified, notModified.Code)
	assert.Empty(t, notModified.Body.Bytes())
	assert.Equal(t, etag, notModified.Header().Get("ETag"))

	rotateSigningKey(t, env)
	rotated := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, map[string]string{"If-None-Match": etag})
	require.Equal(t, http.StatusOK, rotated.Code, "a new key changes the document, so the old ETag no longer matches")
	assert.NotEqual(t, etag, rotated.Header().Get("ETag"))

	env.cfg.JWKSCacheMaxAge = 90_000_000_000 // 90s
	custom := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, nil)
	assert.Equal(t, "public, max-age=90", custom.Header().Get("Cache-Control"))

	env.cfg.JWKSCacheMaxAge = 0 // explicitly configured: revalidate on every use
	zero := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/jwks.json", nil, nil)
	assert.Equal(t, "public, max-age=0", zero.Header().Get("Cache-Control"), "a configured zero must not fall back to the default")
}

func TestOIDCE2E_CoreFlow_TokenEndpointLimitsPerAuthenticatedClient(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "exchange-b",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	env.oauth.TokenLimiter = ratelimit.New(0.001, 2) // two requests, then effectively none

	_, subjectToken, _ := mintTenantAToken(t, env)

	// Failed authentications name exchange-a but are not exchange-a: they must not
	// spend its budget.
	for i := 0; i < 5; i++ {
		rec, _ := postExchangeWithBasic(t, env, "/t/tenant-a/oauth2/token", "exchange-a", "wrong-secret-0123456789", exchangeForm(subjectToken, exchangeAudienceA))
		require.Equal(t, http.StatusUnauthorized, rec.Code)
	}

	for i := 0; i < 2; i++ {
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
		require.Equal(t, http.StatusOK, rec.Code, "within the burst (%d): %v", i, body)
	}

	before := exchangeAuditIDs(t, env)
	rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "body: %v", body)
	assert.Equal(t, "slow_down", body["error"])
	retryAfter, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, retryAfter, 1)
	assert.Nil(t, body["access_token"])

	row := requireOneNewExchangeAuditRow(t, env, before)
	assert.Equal(t, string(model.ExchangeReasonRateLimited), row.Reason)
	assert.Equal(t, "exchange-a", row.ClientID)

	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-b", exchangeForm(subjectToken, exchangeAudienceA))
	assert.Equal(t, http.StatusOK, rec.Code, "another client keeps its own budget: %v", body)

	var count int64
	require.NoError(t, env.db.Model(&models.TokenExchangeAuditGORM{}).Where("reason = ?", string(model.ExchangeReasonRateLimited)).Count(&count).Error)
	assert.Equal(t, int64(1), count)
}

// S7b-2: failed client authentication is bounded per (tenant, claimed client id),
// before fosite authenticates again. A successful authentication neither spends nor
// resets the budget, and another client id is unaffected.
func TestOIDCE2E_CoreFlow_TokenEndpointLimitsFailedClientAuthentication(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	createExchangeClient(t, env, "tenant-a", "exchange-b",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	env.oauth.TokenAuthFailureLimiter = ratelimit.NewBounded(0.001, 3, 100) // three failures, then effectively none

	_, subjectToken, _ := mintTenantAToken(t, env)

	// Successful authentications do not spend the failure budget.
	for i := 0; i < 5; i++ {
		rec, body := postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
		require.Equal(t, http.StatusOK, rec.Code, "success %d: %v", i, body)
	}

	for i := 0; i < 3; i++ {
		rec, body := postExchangeWithBasic(t, env, "/t/tenant-a/oauth2/token", "exchange-a", "wrong-secret-0123456789", exchangeForm(subjectToken, exchangeAudienceA))
		require.Equal(t, http.StatusUnauthorized, rec.Code, "failure %d within the burst: %v", i, body)
		assert.Equal(t, "invalid_client", body["error"])
	}

	before := exchangeAuditIDs(t, env)
	rec, body := postExchangeWithBasic(t, env, "/t/tenant-a/oauth2/token", "exchange-a", "wrong-secret-0123456789", exchangeForm(subjectToken, exchangeAudienceA))
	require.Equal(t, http.StatusTooManyRequests, rec.Code, "body: %v", body)
	assert.Equal(t, "slow_down", body["error"])
	retryAfter, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, retryAfter, 1)
	row := requireOneNewExchangeAuditRow(t, env, before)
	assert.Equal(t, string(model.ExchangeReasonRateLimited), row.Reason)
	assert.Equal(t, "exchange-a", row.ClientID, "the claimed id, recorded for the operator")

	// The claimed id is exhausted, so even the right secret waits: the check runs
	// before authentication.
	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-a", exchangeForm(subjectToken, exchangeAudienceA))
	assert.Equal(t, http.StatusTooManyRequests, rec.Code, "body: %v", body)
	assert.Nil(t, body["access_token"])

	// Another client id keeps its own budget.
	rec, body = postTokenExchange(t, env, "/t/tenant-a/oauth2/token", "exchange-b", exchangeForm(subjectToken, exchangeAudienceA))
	assert.Equal(t, http.StatusOK, rec.Code, "another client is unaffected: %v", body)
}

// Concurrent guesses for one client id cannot all pass the failure limit before any
// failure is counted: the budget is reserved before authentication (Codex P1 on #75).
func TestOIDCE2E_CoreFlow_TokenEndpointFailureLimitHoldsUnderConcurrency(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	createExchangeClient(t, env, "tenant-a", "exchange-a",
		[]string{tokenexchange.GrantType}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")
	env.oauth.TokenAuthFailureLimiter = ratelimit.NewBounded(0.001, 3, 100)

	_, subjectToken, _ := mintTenantAToken(t, env)

	const guesses = 20
	codes := make(chan int, guesses)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < guesses; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(exchangeForm(subjectToken, exchangeAudienceA).Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("exchange-a", "wrong-secret-0123456789")
			rec := httptest.NewRecorder()
			env.router.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	counts := map[int]int{}
	for code := range codes {
		counts[code]++
	}
	assert.Equal(t, 3, counts[http.StatusUnauthorized], "only the burst reaches authentication: %v", counts)
	assert.Equal(t, guesses-3, counts[http.StatusTooManyRequests], "the rest are refused before authentication: %v", counts)
}

// Planner finding on #75: a client that authenticates with private_key_jwt has no
// secret to guess, so the failure limit must not apply to it. Otherwise anyone who
// names a WORKLOAD client could keep it in 429.
func TestOIDCE2E_CoreFlow_FailureLimitNeverLocksOutAssertionClients(t *testing.T) {
	env := setupOIDCE2EEnv(t)
	w := registerWorkloadClient(t, env)
	env.oauth.TokenAuthFailureLimiter = ratelimit.NewBounded(0.001, 3, 100)

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		form := w.authForm(w.clientAssertion(t, jose.ES256, stranger))
		form.Set("grant_type", "client_credentials")
		rec, body := w.post(t, form)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "invalid assertion %d is refused, never limited: %v", i, body)
		assert.Equal(t, "invalid_client", body["error"])
	}

	form := w.authForm(w.clientAssertion(t, jose.ES256, w.key))
	form.Set("grant_type", "client_credentials")
	form.Set("scope", "payments:write")
	rec, body := w.post(t, form)
	require.Equal(t, http.StatusOK, rec.Code, "the valid assertion right after them succeeds: %v", body)
	assert.NotEmpty(t, body["access_token"])
}
