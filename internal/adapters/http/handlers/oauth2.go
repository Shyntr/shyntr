package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Shyntr/shyntr/internal/adapters/http/ratelimit"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/internal/adapters/http/payload"
	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/application/usecase"
	utils2 "github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/Shyntr/shyntr/pkg/utils"
	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/lib/pq"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/openid"
	fositejwt "github.com/ory/fosite/token/jwt"
	"go.uber.org/zap"
)

type OAuth2Handler struct {
	Provider         *utils2.Provider
	KeyMgr           utils2.KeyManager
	Config           *config.Config
	OAuth2ClientUse  usecase.OAuth2ClientUseCase
	OAuth2SessionUse usecase.OAuth2SessionUseCase
	AuthReq          usecase.AuthUseCase
	OIDCConnUse      usecase.OIDCConnectionUseCase
	TenantUse        usecase.TenantUseCase
	ScopeUse         usecase.ScopeUseCase
	JWKSCache        *utils2.JWKSCache
	// TokenLimiter bounds /oauth2/token per (tenant, authenticated client) (S7b).
	// Disabled when TOKEN_RATE_LIMIT_RPS is 0.
	TokenLimiter *ratelimit.Limiter
	// TokenAuthFailureLimiter bounds failed shared-secret client authentication on
	// /oauth2/token per (tenant, claimed client id) (S7b-2). A token is reserved
	// before fosite authenticates and refunded unless fosite returns invalid_client,
	// so only failures spend it. Client assertions are exempt. Disabled when
	// TOKEN_AUTH_FAILURE_RPS is 0.
	TokenAuthFailureLimiter *ratelimit.Limiter

	// DeviceGrantEnabled advertises the RFC 8628 device authorization endpoint on
	// tenant routes (slice S6a).
	DeviceGrantEnabled bool
}

// authFailureLimiterMaxKeys bounds the failure limiter's table: its keys are client
// ids an unauthenticated caller chooses.
const authFailureLimiterMaxKeys = 100_000

func NewOAuth2Handler(p *utils2.Provider, km utils2.KeyManager, cfg *config.Config, OAuth2ClientUse usecase.OAuth2ClientUseCase,
	AuthReq usecase.AuthUseCase, OAuth2SessionUse usecase.OAuth2SessionUseCase, OIDCConnUse usecase.OIDCConnectionUseCase,
	TenantUse usecase.TenantUseCase, ScopeUse usecase.ScopeUseCase, jwksCache *utils2.JWKSCache) *OAuth2Handler {
	h := &OAuth2Handler{Provider: p, KeyMgr: km, Config: cfg, OAuth2ClientUse: OAuth2ClientUse, AuthReq: AuthReq,
		OAuth2SessionUse: OAuth2SessionUse, TenantUse: TenantUse, OIDCConnUse: OIDCConnUse, ScopeUse: ScopeUse, JWKSCache: jwksCache}
	if cfg != nil {
		h.TokenLimiter = ratelimit.New(cfg.TokenRateLimitRPS, cfg.TokenRateLimitBurst)
		h.TokenAuthFailureLimiter = ratelimit.NewBounded(cfg.TokenAuthFailureRPS, cfg.TokenAuthFailureBurst, authFailureLimiterMaxKeys)
	}
	return h
}

func getEffectiveLifespan(clientVal, globalVal string, fallback time.Duration) time.Duration {
	if clientVal != "" {
		if d, err := time.ParseDuration(clientVal); err == nil {
			return d
		}
	}
	if globalVal != "" {
		if d, err := time.ParseDuration(globalVal); err == nil {
			return d
		}
	}
	return fallback
}

func (h *OAuth2Handler) resolveTenantID(c *gin.Context) string {
	tenantID := c.Param(consts.ContextKeyTenantID)
	if tenantID == "" {
		return h.Config.DefaultTenantID
	}
	return tenantID
}

// issuerFor is the issuer of a tenant route.
func (h *OAuth2Handler) issuerFor(tenantID string) string {
	return fmt.Sprintf("%s/t/%s", strings.TrimRight(h.Config.BaseIssuerURL, "/"), tenantID)
}

func (h *OAuth2Handler) getIssuer(c *gin.Context) string {
	tenantID := h.resolveTenantID(c)
	base := strings.TrimRight(h.Config.BaseIssuerURL, "/")
	if c.Param(consts.ContextKeyTenantID) == "" {
		return base
	}
	return fmt.Sprintf("%s/t/%s", base, tenantID)
}

func (h *OAuth2Handler) resolveSessionSubject(c *gin.Context, ctx context.Context) *model.LoginRequest {
	sessionToken, err := c.Cookie(consts.SessionCookieName)
	if err != nil || sessionToken == "" {
		return nil
	}

	tenantID, _ := ctx.Value(consts.ContextKeyTenantID).(string)
	if tenantID == "" {
		logger.FromGin(c).Warn("Session token lookup skipped because tenant context is empty")
		return nil
	}

	loginReq, err := h.AuthReq.GetLoginRequestBySessionToken(ctx, tenantID, sessionToken)
	if err != nil {
		logger.FromGin(c).Debug("Session token lookup failed, treating as unauthenticated")
		return nil
	}
	return loginReq
}

// Authorize godoc
// @Summary OAuth2 Authorization Endpoint
// @Description Handles the initial step of the OAuth 2.1 authorization code flow. Enforces PKCE, tenant boundaries, and redirects the user agent to the login or consent UI.
// @Tags OAuth2/OIDC Core
// @Produce html
// @Param client_id query string true "OAuth2 Client ID"
// @Param response_type query string true "Must be 'code'"
// @Param redirect_uri query string true "Registered redirect URI"
// @Param scope query string false "Requested space-separated scopes"
// @Param state query string false "Opaque value used to maintain state between the request and the callback"
// @Param code_challenge query string false "PKCE code challenge (Required if client enforces PKCE)"
// @Param code_challenge_method query string false "PKCE method, e.g., 'S256'"
// @Param prompt query string false "Forces login or consent (e.g., 'login', 'consent', 'none')"
// @Success 302 {string} string "Redirects to login UI, consent UI, or the client's redirect URI with an authorization code"
// @Failure 400 {object} map[string]string "Bad Request (e.g., missing PKCE, invalid redirect URI)"
// @Failure 403 {object} map[string]string "Forbidden (e.g., client not found in tenant)"
// @Router /oauth2/auth [get]
// @Router /t/{tenant_id}/oauth2/auth [get]
func (h *OAuth2Handler) Authorize(c *gin.Context) {
	tenantID := h.resolveTenantID(c)

	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)

	ar, err := h.Provider.GetFosite(tenantID).NewAuthorizeRequest(ctx, c.Request)
	if err != nil {
		h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, err)
		return
	}

	clientID := ar.GetClient().GetID()

	client, err := h.OAuth2ClientUse.GetClient(ctx, tenantID, clientID)
	if err != nil {
		logger.FromGin(c).Warn("Client/Tenant mismatch or not found", zap.String("client_id", clientID), zap.String(consts.ContextKeyTenantID, tenantID))
		h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrUnauthorizedClient.WithHint("The authenticated client is not registered for this tenant."))
		return
	}

	if client.EnforcePKCE {
		if ar.GetRequestForm().Get("code_challenge") == "" {
			h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrInvalidRequest.WithHint("OAuth 2.1 policy requires PKCE for all clients. Please include code_challenge."))
			return
		}
	}

	requestedAudience := ar.GetRequestedAudience()
	if len(requestedAudience) > 0 && len(client.Audience) > 0 {
		allowedAudience := make(map[string]bool)
		for _, a := range client.Audience {
			allowedAudience[a] = true
		}
		for _, reqAud := range requestedAudience {
			if !allowedAudience[reqAud] {
				h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrInvalidRequest.WithHintf("The requested audience '%s' is not whitelisted for this client.", reqAud))
				return
			}
		}
	}

	requestedScopes := ar.GetRequestedScopes()
	allowedScopes := make(map[string]bool)
	for _, s := range client.Scopes {
		allowedScopes[s] = true
	}

	for _, reqScope := range requestedScopes {
		if !allowedScopes[reqScope] {
			h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrInvalidScope.WithHintf("The requested scope '%s' is not authorized for this client.", reqScope))
			return
		}
	}

	prompt := ar.GetRequestForm().Get("prompt")
	forceLogin := prompt == "login"
	verifier := c.Query("login_verifier")

	var userID string
	var authTime time.Time = time.Now()
	var userContext map[string]interface{}
	var consentContext map[string]interface{}
	var loginReq *model.LoginRequest
	isRemembered := false
	rememberForDuration := 0

	if verifier != "" {
		var loginErr error
		loginReq, loginErr = h.AuthReq.GetAuthenticatedLoginRequest(ctx, tenantID, verifier)
		if loginErr == nil {
			userID = loginReq.Subject
			authTime = loginReq.UpdatedAt
			isRemembered = loginReq.Remember
			rememberForDuration = loginReq.RememberFor

			if len(loginReq.Context) > 0 {
				if err := json.Unmarshal(loginReq.Context, &userContext); err != nil {
					logger.FromGin(c).Error("Failed to unmarshal user context", zap.Error(err))
				}
			}
		} else {
			logger.FromGin(c).Warn("Invalid or expired login verifier")
			h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrAccessDenied.WithHint("The login_verifier is invalid or has expired. Restart the authorization flow."))
			return
		}

	} else if !forceLogin {
		if sessionLoginReq := h.resolveSessionSubject(c, ctx); sessionLoginReq != nil {
			loginReq = sessionLoginReq
			userID = sessionLoginReq.Subject
			authTime = sessionLoginReq.UpdatedAt
			isRemembered = sessionLoginReq.Remember
			rememberForDuration = sessionLoginReq.RememberFor
			if len(sessionLoginReq.Context) > 0 {
				if err := json.Unmarshal(sessionLoginReq.Context, &userContext); err != nil {
					logger.FromGin(c).Error("Failed to unmarshal SSO user context", zap.Error(err))
				}
			}
		}
	}
	normalizedClaims, hasNormalizedClaims := utils2.ProjectNormalizedIdentityClaims(loginReq)
	if hasNormalizedClaims {
		if subject, ok := normalizedClaims["sub"].(string); ok && subject != "" {
			userID = subject
		}
	}

	if prompt == "none" && userID == "" {
		h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrLoginRequired)
		return
	}

	if userID == "" || forceLogin {
		challengeID, err := utils.GenerateRandomHex(16)
		if err != nil {
			logger.FromGin(c).Error("Failed to generate challenge", zap.Error(err))
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "internal_server_error"})
			return
		}

		request := model.LoginRequest{
			ID:                challengeID,
			TenantID:          tenantID,
			ClientID:          clientID,
			RequestedScope:    pq.StringArray(ar.GetRequestedScopes()),
			RequestedAudience: pq.StringArray(ar.GetRequestedAudience()),
			RequestURL:        c.Request.RequestURI,
			Protocol:          "oidc",
			ClientIP:          c.ClientIP(),
			Active:            true,
			Authenticated:     false,
			CreatedAt:         time.Now(),
			UpdatedAt:         time.Now(),
		}

		_, savedErr := h.AuthReq.CreateLoginRequest(ctx, &request)
		if savedErr != nil {
			logger.FromGin(c).Error("Failed to save login request", zap.Error(savedErr))
			h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrServerError.WithHint("Failed to persist the authorization request. Please try again."))
			return
		}

		redirectURL := fmt.Sprintf("%s?login_challenge=%s&tenant_id=%s", h.Config.ExternalLoginURL, challengeID, tenantID)
		c.Redirect(http.StatusFound, redirectURL)
		return
	}

	var grantedScopes []string
	var grantedAudience []string
	forceConsent := prompt == "consent"

	if !client.SkipConsent || forceConsent {
		consentVerifier := c.Query("consent_verifier")
		if consentVerifier != "" {
			consentReq, consentReqErr := h.AuthReq.GetAuthenticatedConsentRequest(ctx, consentVerifier)
			if consentReqErr != nil {
				h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrAccessDenied.WithHint("The consent_verifier is invalid or has expired. Restart the authorization flow."))
				return
			}
			if len(consentReq.Context) > 0 {
				if err := json.Unmarshal(consentReq.Context, &consentContext); err != nil {
					logger.FromGin(c).Error("Failed to unmarshal SSO consent context", zap.Error(err))
				}
			}
			grantedScopes = consentReq.GrantedScope
			grantedAudience = consentReq.GrantedAudience
		} else {
			challengeID, _ := utils.GenerateRandomHex(16)
			request := model.ConsentRequest{
				ID:                challengeID,
				LoginChallenge:    loginReq.ID,
				ClientID:          clientID,
				Subject:           userID,
				RequestedScope:    pq.StringArray(ar.GetRequestedScopes()),
				RequestedAudience: pq.StringArray(ar.GetRequestedAudience()),
				RequestURL:        c.Request.RequestURI,
				Active:            true,
				Authenticated:     false,
				CreatedAt:         time.Now(),
				UpdatedAt:         time.Now(),
			}
			_, consentReqErr := h.AuthReq.CreateConsentRequest(ctx, &request)
			if consentReqErr != nil {
				h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrServerError.WithHint("Failed to persist the consent request. Please try again."))
				return
			}
			redirectURL := fmt.Sprintf("%s?consent_challenge=%s", h.Config.ExternalConsentURL, challengeID)
			c.Redirect(http.StatusFound, redirectURL)
			return
		}
	} else {
		grantedScopes = ar.GetRequestedScopes()
		grantedAudience = ar.GetRequestedAudience()
	}

	session := h.buildUserSession(ctx, c, userSessionInput{
		TenantID:            tenantID,
		ClientID:            clientID,
		Client:              client,
		Subject:             userID,
		AuthTime:            authTime,
		Remembered:          isRemembered,
		RememberFor:         rememberForDuration,
		UserContext:         userContext,
		ConsentContext:      consentContext,
		NormalizedClaims:    normalizedClaims,
		HasNormalizedClaims: hasNormalizedClaims,
		GrantedScopes:       grantedScopes,
		GrantedAudience:     grantedAudience,
	})

	for _, scope := range grantedScopes {
		ar.GrantScope(scope)
	}
	for _, aud := range grantedAudience {
		ar.GrantAudience(aud)
	}

	response, err := h.Provider.GetFosite(tenantID).NewAuthorizeResponse(ctx, ar, session)
	if err != nil {
		h.Provider.GetFosite(tenantID).WriteAuthorizeError(ctx, c.Writer, ar, err)
		return
	}

	h.OAuth2SessionUse.RecordAuthorization(ctx, ar.GetID(), tenantID, clientID, c.ClientIP(), c.Request.UserAgent(), grantedScopes)
	h.Provider.GetFosite(tenantID).WriteAuthorizeResponse(ctx, c.Writer, ar, response)
}

// userSessionInput is what an end-user token session is built from: the login, the
// consent and the client.
type userSessionInput struct {
	TenantID            string
	ClientID            string
	Client              *model.OAuth2Client
	Subject             string
	AuthTime            time.Time
	Remembered          bool
	RememberFor         int
	UserContext         map[string]interface{}
	ConsentContext      map[string]interface{}
	NormalizedClaims    map[string]interface{}
	HasNormalizedClaims bool
	GrantedScopes       []string
	GrantedAudience     []string
}

// buildUserSession builds the token session of an end-user grant: the ID-token and
// access-token claims, lifespans, tenant, consent context, mapped scope claims and
// normalized identity claims. The authorization-code path and the RFC 8628 device
// path both use it, so their tokens have the same shape.
func (h *OAuth2Handler) buildUserSession(ctx context.Context, c *gin.Context, in userSessionInput) *model.JWTSession {
	accessTokenLife := getEffectiveLifespan(in.Client.AccessTokenLifespan, h.Config.AccessTokenLifespan, 1*time.Hour)
	idTokenLife := getEffectiveLifespan(in.Client.IDTokenLifespan, h.Config.IDTokenLifespan, 1*time.Hour)
	refreshTokenLife := getEffectiveLifespan(in.Client.RefreshTokenLifespan, h.Config.RefreshTokenLifespan, 720*time.Hour)

	if in.Remembered {
		if in.RememberFor > 0 {
			refreshTokenLife = time.Duration(in.RememberFor) * time.Second
		} else {
			refreshTokenLife = refreshTokenLife * 3
		}
	}

	issuer := h.getIssuer(c)
	now := time.Now()
	session := model.NewJWTSession(in.Subject, "")
	session.DefaultSession = &openid.DefaultSession{
		Claims: &fositejwt.IDTokenClaims{
			Issuer:      issuer,
			Subject:     in.Subject,
			Audience:    in.GrantedAudience,
			IssuedAt:    now,
			RequestedAt: now,
			AuthTime:    in.AuthTime,
			ExpiresAt:   now.Add(idTokenLife),
			Extra:       map[string]interface{}{"client_id": in.ClientID, "auth_time": time.Now().Unix(), "amr": []string{"pwd"}},
		},
		Headers:   &fositejwt.Headers{Extra: make(map[string]interface{})},
		Subject:   in.Subject,
		ExpiresAt: make(map[fosite.TokenType]time.Time),
	}

	session.ExpiresAt[fosite.AccessToken] = now.Add(accessTokenLife)
	session.JWTClaims.Issuer = issuer
	session.JWTClaims.Subject = in.Subject
	session.JWTClaims.Audience = in.GrantedAudience
	session.JWTClaims.Extra["client_id"] = in.ClientID
	session.JWTClaims.Extra["auth_time"] = time.Now().Unix()
	session.JWTClaims.Extra["amr"] = []string{"pwd"}

	hasOfflineAccess := false
	for _, s := range in.GrantedScopes {
		if s == "offline_access" {
			hasOfflineAccess = true
			break
		}
	}

	if hasOfflineAccess {
		session.ExpiresAt[fosite.RefreshToken] = now.Add(refreshTokenLife)
	} else {
		session.ExpiresAt[fosite.RefreshToken] = now.Add(accessTokenLife)
	}

	session.Claims.Add(consts.ContextKeyTenantID, in.TenantID)
	session.JWTClaims.Extra[consts.ContextKeyTenantID] = in.TenantID

	if in.ConsentContext != nil {
		for k, v := range in.ConsentContext {
			session.Claims.Add(k, v)
			session.JWTClaims.Extra[k] = v
		}
	}

	if in.UserContext != nil {
		scopeEntities, err := h.ScopeUse.GetScopesByNames(ctx, in.TenantID, in.GrantedScopes)
		if err != nil {
			logger.FromGin(c).Error("Failed to fetch dynamic scopes", zap.Error(err))
		}

		mappedClaims := utils2.MapClaims(in.Subject, in.UserContext, scopeEntities)
		for k, v := range mappedClaims {
			session.Claims.Add(k, v)
			session.JWTClaims.Extra[k] = v
		}
	}

	if in.HasNormalizedClaims {
		for k, v := range in.NormalizedClaims {
			if k == "sub" {
				continue
			}
			if k == "acr" {
				if acr, ok := v.(string); ok {
					session.Claims.AuthenticationContextClassReference = acr
				}
			}
			if k == "amr" {
				if amr, ok := v.([]string); ok {
					session.Claims.AuthenticationMethodsReferences = amr
				}
			}
			session.Claims.Add(k, v)
			session.JWTClaims.Extra[k] = v
		}
		session.Claims.Subject = in.Subject
		session.JWTClaims.Subject = in.Subject
		session.DefaultSession.Subject = in.Subject
	}

	return session
}

// Token godoc
// @Summary OAuth2 Token Endpoint
// @Description Issues access tokens, ID tokens, and refresh tokens based on the provided grant type (e.g., authorization_code, client_credentials, refresh_token). Enforces tenant isolation.
// @Tags OAuth2/OIDC Core
// @Accept application/x-www-form-urlencoded
// @Produce json
// @Param grant_type formData string true "Grant Type (e.g., 'authorization_code', 'client_credentials')"
// @Param client_id formData string false "OAuth2 Client ID"
// @Param client_secret formData string false "OAuth2 Client Secret (for basic/post auth)"
// @Param code formData string false "Authorization code (if grant_type=authorization_code)"
// @Param redirect_uri formData string false "Registered redirect URI (must match the one in the auth request)"
// @Param code_verifier formData string false "PKCE code verifier (if PKCE was used)"
// @Param refresh_token formData string false "Refresh token (if grant_type=refresh_token)"
// @Success 200 {object} map[string]interface{} "Returns access_token, id_token, refresh_token, and expires_in"
// @Failure 400 {object} map[string]interface{} "Bad Request (e.g., invalid grant, invalid client)"
// @Router /oauth2/token [post]
// @Router /t/{tenant_id}/oauth2/token [post]
func (h *OAuth2Handler) Token(c *gin.Context) {
	tenantID := h.resolveTenantID(c)

	fositeEngine := h.Provider.GetFosite(tenantID)
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)
	ctx = context.WithValue(ctx, consts.ContextKeyTenantRoute, c.Param(consts.ContextKeyTenantID) != "")
	// Failed-authentication limit (S7b-2). It applies only to requests that
	// authenticate with a shared secret (HTTP Basic or client_secret in the body):
	// there is a secret to guess, and the limit trades a bounded delay for the named
	// client against unbounded guessing. A client assertion (private_key_jwt) has
	// nothing to guess, so it is neither checked nor counted and cannot be locked out
	// this way. The key is the claimed client id, never trusted, only counted. A
	// token is reserved atomically before fosite authenticates, so concurrent guesses
	// cannot all pass before any failure is counted, and it is refunded below unless
	// the outcome is invalid_client.
	failureKey := ""
	if claimed, ok := sharedSecretClientID(c.Request); ok && h.TokenAuthFailureLimiter.Enabled() {
		failureKey = tenantID + "\x00" + claimed
		if reserved, wait := h.TokenAuthFailureLimiter.Allow(failureKey); !reserved {
			logger.FromGin(c).Warn("Token endpoint failed-authentication limit exceeded", zap.String(consts.ContextKeyTenantID, tenantID))
			if exchange := newExchangeAttempt(c.Request, tenantID); exchange != nil {
				h.recordExchange(ctx, exchange.refused(nil, &model.ExchangeRefusal{Reason: model.ExchangeReasonRateLimited}, false))
			}
			writeSlowDown(c, wait, "Too many failed client authentications for this client; retry after the indicated delay.")
			return
		}
	}

	emptySession := model.NewJWTSession("", "")
	ar, err := fositeEngine.NewAccessRequest(ctx, c.Request, emptySession)
	// The form is parsed by fosite; only RFC 8693 requests get an exchange-audit row,
	// exactly one per attempt, written once the outcome is known.
	exchange := newExchangeAttempt(c.Request, tenantID)
	if failureKey != "" && (err == nil || !errors.Is(err, fosite.ErrInvalidClient)) {
		h.TokenAuthFailureLimiter.Refund(failureKey)
	}
	if err != nil {
		logger.LogFositeError(c, err, "Failed to create access request in TokenEndpoint")
		if exchange != nil {
			h.recordExchange(ctx, exchange.refused(ar, err, false))
		}
		fositeEngine.WriteAccessError(ctx, c.Writer, ar, err)
		return
	}

	dbClient, dbClientErr := h.OAuth2ClientUse.GetClient(ctx, tenantID, ar.GetClient().GetID())
	if dbClientErr != nil {
		logger.FromGin(c).Warn("Client not found", zap.String("client_id", ar.GetClient().GetID()), zap.String(consts.ContextKeyTenantID, tenantID))
		if exchange != nil {
			h.recordExchange(ctx, exchange.refused(ar, fosite.ErrInvalidClient, true))
		}
		fositeEngine.WriteAccessError(ctx, c.Writer, ar, fosite.ErrInvalidClient)
		return
	}

	if dbClient.TenantID != tenantID {
		logger.FromGin(c).Warn("Tenant mismatch detected", zap.String("client_id", ar.GetClient().GetID()), zap.String(consts.ContextKeyTenantID, tenantID))
		if exchange != nil {
			h.recordExchange(ctx, exchange.refused(ar, fosite.ErrInvalidClient, true))
		}
		fositeEngine.WriteAccessError(ctx, c.Writer, ar, fosite.ErrInvalidClient)
		return
	}

	// Per-client limit, keyed by the authenticated client: an unauthenticated
	// caller cannot spend another client's budget. It sits after authentication and
	// before issuance; the only side effect a limited request leaves is a consumed
	// TAP assertion jti, and no token is issued.
	if allowed, wait := h.TokenLimiter.Allow(tenantID + "\x00" + ar.GetClient().GetID()); !allowed {
		logger.FromGin(c).Warn("Token endpoint rate limit exceeded", zap.String("client_id", ar.GetClient().GetID()), zap.String(consts.ContextKeyTenantID, tenantID))
		if exchange != nil {
			h.recordExchange(ctx, exchange.refused(ar, &model.ExchangeRefusal{Reason: model.ExchangeReasonRateLimited}, false))
		}
		writeSlowDown(c, wait, "Too many token requests for this client; retry after the indicated delay.")
		return
	}

	if ar.GetGrantTypes().ExactOne("client_credentials") {
		applyClientCredentialsClaims(ar, h.getIssuer(c))
	}

	response, err := fositeEngine.NewAccessResponse(ctx, ar)
	if err != nil {
		logger.LogFositeError(c, err, "Failed to create access response in TokenEndpoint")
		if exchange != nil {
			h.recordExchange(ctx, exchange.refused(ar, err, false))
		}
		fositeEngine.WriteAccessError(ctx, c.Writer, ar, err)
		return
	}
	if exchange != nil {
		h.recordExchange(ctx, exchange.issued(ar))
	}
	h.OAuth2SessionUse.RecordTokenIssuance(ctx, ar.GetID(), tenantID, ar.GetClient().GetID(), c.ClientIP(), c.Request.UserAgent(), ar.GetGrantedScopes())
	fositeEngine.WriteAccessResponse(ctx, c.Writer, ar, response)
}

// writeSlowDown answers 429 slow_down with a Retry-After of at least one second.
func writeSlowDown(c *gin.Context, wait time.Duration, description string) {
	retryAfter := int(math.Ceil(wait.Seconds()))
	if retryAfter < 1 {
		retryAfter = 1
	}
	c.Header("Retry-After", strconv.Itoa(retryAfter))
	payload.WriteOAuth2Error(c, http.StatusTooManyRequests, "slow_down", description, nil)
}

// sharedSecretClientID returns the client id a token request claims when it
// authenticates with a shared secret, in the order fosite reads it: the
// URL-decoded HTTP Basic username (RFC 6749 §2.3.1), else client_id when the body
// carries client_secret. A request with client_assertion_type authenticates by
// assertion (fosite does not read a secret then) and is reported as not using a
// shared secret, as is a request with no credential. The id only keys the
// failed-authentication limit and is never trusted. The form is parsed with
// fosite's own limit.
func sharedSecretClientID(r *http.Request) (string, bool) {
	if err := r.ParseMultipartForm(1 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		return "", false
	}
	if r.PostForm.Get("client_assertion_type") != "" {
		return "", false
	}
	id := ""
	if user, _, ok := r.BasicAuth(); ok {
		if decoded, err := url.QueryUnescape(user); err == nil {
			user = decoded
		}
		id = user
	} else if r.PostForm.Get("client_secret") != "" {
		id = r.PostForm.Get("client_id")
	} else {
		return "", false
	}
	if len(id) > maxClaimedClientID {
		id = id[:maxClaimedClientID]
	}
	return id, true
}

// maxClaimedClientID bounds a limiter key built from client input.
const maxClaimedClientID = 255

// applyClientCredentialsClaims gives a client_credentials JWT access token the
// RFC 9068 §2.2 shape the authorization-code and exchange paths already have (S7c).
// fosite v0.47's client_credentials handler checks the requested scopes against the
// client's and sets the expiry on the session the token endpoint created, but it
// grants no scope and sets no identity: without this the token has no iss (no
// AccessTokenIssuer is configured), no sub, no client_id and an empty scp. The
// client acts on its own behalf, so sub is its client id. The requested scopes that
// passed fosite's check are granted as requested: never wider than the client's,
// and none when none is requested. fosite adds jti, iat and exp, writes the granted
// scopes as scp, and the header carries typ at+jwt.
func applyClientCredentialsClaims(ar fosite.AccessRequester, issuer string) {
	for _, scope := range ar.GetRequestedScopes() {
		ar.GrantScope(scope)
	}
	session, ok := ar.GetSession().(*model.JWTSession)
	if !ok {
		return
	}
	claims, ok := session.GetJWTClaims().(*fositejwt.JWTClaims)
	if !ok {
		return
	}
	clientID := ar.GetClient().GetID()
	claims.Issuer = issuer
	claims.Subject = clientID
	if claims.Extra == nil {
		claims.Extra = make(map[string]interface{})
	}
	claims.Extra["client_id"] = clientID
	session.Subject = clientID
	// The subject is a client, not an end-user: mark the session so UserInfo never
	// resolves it to a login (a client id may equal a user's subject in the tenant).
	session.ClientCredentials = true
}

// Logout godoc
// @Summary OpenID Connect RP-Initiated Logout
// @Description Terminates the user's session. Supports id_token_hint for validation and post_logout_redirect_uri for safe redirection. Also propagates logout to federated IdPs if applicable.
// @Tags OAuth2/OIDC Core
// @Produce html
// @Param id_token_hint query string false "Previously issued ID Token to validate the logout request"
// @Param post_logout_redirect_uri query string false "Registered URI to redirect after successful logout"
// @Param state query string false "Opaque value to maintain state"
// @Success 200 {object} map[string]string "Returns a success message if no redirect URI is provided"
// @Success 302 {string} string "Redirects to post_logout_redirect_uri"
// @Router /oauth2/logout [get]
// @Router /t/{tenant_id}/oauth2/logout [get]
func (h *OAuth2Handler) Logout(c *gin.Context) {
	routeTenantID := h.resolveTenantID(c)
	tenantID := routeTenantID
	postLogoutRedirectURI := c.Query("post_logout_redirect_uri")
	idTokenHint := c.Query("id_token_hint")
	state := c.Query("state")

	var subject string
	var idTokenAudience string

	if idTokenHint != "" {
		allowedAlgs := []jose.SignatureAlgorithm{jose.RS256}
		token, err := jwt.ParseSigned(idTokenHint, allowedAlgs)
		if err == nil {
			_, cert, _, err := h.KeyMgr.GetActiveKeys(c.Request.Context(), "sig")
			if err != nil {
				logger.FromGin(c).Error("failed to load active crypto keys")
			}
			if cert != nil {
				type CustomClaims struct {
					jwt.Claims
					TenantID string `json:"tenant_id"`
				}
				var claims CustomClaims
				if err := token.Claims(cert.PublicKey, &claims); err == nil {
					subject = claims.Subject
					if len(claims.Audience) > 0 {
						idTokenAudience = claims.Audience[0]
					}
					if claims.TenantID != "" && claims.TenantID == routeTenantID {
						tenantID = claims.TenantID
					} else if claims.TenantID != "" && claims.TenantID != routeTenantID {
						logger.FromGin(c).Warn("Logout tenant mismatch detected", zap.String("route_tenant_id", routeTenantID), zap.String("token_tenant_id", claims.TenantID))
						postLogoutRedirectURI = ""
						idTokenAudience = ""
					}
				} else {
					logger.FromGin(c).Warn("id_token_hint signature verification failed during logout attempt", zap.Error(err))
				}
			}
		}
	}
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)
	if subject == "" {
		if sessionLoginReq := h.resolveSessionSubject(c, ctx); sessionLoginReq != nil {
			subject = sessionLoginReq.Subject
		}
	}

	isValidRedirect := false
	if postLogoutRedirectURI != "" {
		if idTokenAudience != "" {
			client, err := h.OAuth2ClientUse.GetClient(ctx, tenantID, idTokenAudience)
			if err == nil {
				for _, uri := range client.PostLogoutRedirectURIs {
					if strings.TrimRight(uri, "/") == strings.TrimRight(postLogoutRedirectURI, "/") {
						isValidRedirect = true
						postLogoutRedirectURI = uri
						break
					}
				}
				if !isValidRedirect {
					logger.FromGin(c).Warn("Logout URI mismatch", zap.Strings("registered_uris", client.PostLogoutRedirectURIs), zap.String("requested_uri", postLogoutRedirectURI))
				}
			} else {
				logger.FromGin(c).Error("Logout GetClient failed", zap.Error(err), zap.String("tenant_id", tenantID), zap.String("client_id", idTokenAudience))
			}
		}
	} else {
		isValidRedirect = true
	}

	finalRedirect := postLogoutRedirectURI
	if isValidRedirect && finalRedirect != "" && state != "" {
		sep := "?"
		if strings.Contains(finalRedirect, "?") {
			sep = "&"
		}
		finalRedirect += sep + "state=" + state
	}

	if !isValidRedirect && postLogoutRedirectURI != "" {
		logger.FromGin(c).Warn("Logout redirect blocked", zap.String("requested_uri", postLogoutRedirectURI), zap.String("client_id", idTokenAudience))
		c.JSON(http.StatusOK, gin.H{"message": "Logged out locally (Redirect blocked due to validation failure)"})
		return
	}

	c.SetCookie(consts.SessionCookieName, "", -1, "/", "", h.Config.CookieSecure, true)
	if subject != "" {
		var err error
		if idTokenAudience != "" {
			err = h.OAuth2SessionUse.DeleteByClient(ctx, subject, idTokenAudience)
		} else {
			err = h.OAuth2SessionUse.Delete(ctx, subject)
		}

		if err != nil {
			logger.LogFositeError(c, err, "Failed to delete session in logout")
		}
		h.OAuth2SessionUse.RecordLogout(ctx, subject, tenantID, idTokenAudience, c.ClientIP(), c.Request.UserAgent(), idTokenHint != "")
	}

	var idpSource string
	var lastLogin *model.LoginRequest
	if subject != "" {
		var err error
		lastLogin, err = h.AuthReq.GetAuthenticatedLoginRequestBySubject(ctx, tenantID, subject)
		if err == nil {
			if len(lastLogin.Context) > 0 {
				var ctxData map[string]interface{}
				if err := json.Unmarshal(lastLogin.Context, &ctxData); err == nil {
					if loginClaims, ok := ctxData["login_claims"].(map[string]interface{}); ok {
						if idp, ok := loginClaims["idp"].(string); ok {
							idpSource = idp
						}
					}
				}
			}
		}
		if lastLogin != nil {
			tenantID = lastLogin.TenantID
		}
	}

	if idpSource != "" && idpSource != "local" {
		parts := strings.Split(idpSource, ":")
		if len(parts) == 2 {
			protocol := parts[0]
			connectionID := parts[1]

			if protocol == "oidc" {
				conn, err := h.OIDCConnUse.GetConnection(ctx, tenantID, connectionID)
				if err == nil && conn.EndSessionEndpoint != "" {
					logoutURL := conn.EndSessionEndpoint
					if finalRedirect != "" {
						logoutURL = fmt.Sprintf("%s?post_logout_redirect_uri=%s", conn.EndSessionEndpoint, url.QueryEscape(finalRedirect))
					}
					c.Redirect(http.StatusFound, logoutURL)
					return
				}
			} else if protocol == "saml" {
				relayParam := ""
				if finalRedirect != "" {
					relayParam = "&RelayState=" + url.QueryEscape(finalRedirect)
				}

				tokenParam := ""
				if idTokenHint != "" {
					tokenParam = "&id_token_hint=" + idTokenHint
				}

				tID := c.Param(consts.ContextKeyTenantID)
				if tID == "" {
					tID = h.Config.DefaultTenantID
				}

				redirectURL := fmt.Sprintf("%s/t/%s/saml/sp/slo?connection_id=%s%s%s",
					h.Config.BaseIssuerURL, tID, connectionID, tokenParam, relayParam)
				c.Redirect(http.StatusFound, redirectURL)
				return
			}
		}
	}

	if finalRedirect != "" {
		c.Redirect(http.StatusFound, finalRedirect)
	} else {
		c.JSON(http.StatusOK, gin.H{"message": "Successfully logged out."})
	}
}

// UserInfo godoc
// @Summary OIDC UserInfo Endpoint
// @Description Returns Claims about the authenticated End-User. Requires a valid Access Token.
// @Tags OAuth2/OIDC Core
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{} "User claims (e.g., sub, email, name) scoped by RBAC rules"
// @Failure 401 {object} map[string]string "Unauthorized (missing or invalid token)"
// @Failure 500 {object} map[string]string "Internal Server Error"
// @Router /userinfo [get]
// @Router /t/{tenant_id}/userinfo [get]
func (h *OAuth2Handler) UserInfo(c *gin.Context) {
	tenantID := h.resolveTenantID(c)
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)
	token := fosite.AccessTokenFromRequest(c.Request)
	if token == "" {
		payload.WriteOAuth2Error(c, http.StatusUnauthorized, "invalid_token", "Access token is missing.", nil)
		return
	}

	session := model.NewJWTSession("", "")
	_, accessRequest, err := h.Provider.GetFosite(tenantID).IntrospectToken(ctx, token, fosite.AccessToken, session)
	if err != nil {
		payload.WriteOAuth2Error(c, http.StatusUnauthorized, "invalid_token", "The access token is invalid, expired, or revoked.", err)
		return
	}

	sess, ok := accessRequest.GetSession().(*model.JWTSession)
	if !ok {
		payload.WriteOAuth2Error(c, http.StatusBadRequest, "invalid_request", "The token session could not be processed for the UserInfo response.", nil)
		return
	}
	// A client_credentials token represents no end-user (OIDC Core §5.3): its
	// subject is the client itself and must never be resolved to a user's login.
	if sess.ClientCredentials {
		payload.WriteOAuth2Error(c, http.StatusUnauthorized, "invalid_token", "The access token was issued to a client for itself and represents no end-user.", nil)
		return
	}

	subject := sess.Subject
	if subject == "" && sess.Claims != nil {
		subject = sess.Claims.Subject
	}

	var userCtx map[string]interface{}
	var normalizedClaims map[string]interface{}
	var hasNormalizedClaims bool

	if subject != "" {
		loginReq, err := h.AuthReq.GetAuthenticatedLoginRequestBySubject(ctx, tenantID, subject)
		if err == nil && len(loginReq.Context) > 0 {
			normalizedClaims, hasNormalizedClaims = utils2.ProjectNormalizedIdentityClaims(loginReq)
			if !hasNormalizedClaims {
				json.Unmarshal(loginReq.Context, &userCtx)
			}
		}
	}

	if hasNormalizedClaims {
		userCtx = normalizedClaims
		if normalizedSubject, ok := normalizedClaims["sub"].(string); ok && normalizedSubject != "" {
			subject = normalizedSubject
		}
	} else if userCtx == nil || len(userCtx) == 0 {
		if sess.Claims != nil && sess.Claims.Extra != nil {
			userCtx = sess.Claims.Extra
		} else {
			userCtx = make(map[string]interface{})
		}
	}

	grantedScopes := accessRequest.GetGrantedScopes()

	if len(grantedScopes) == 0 && sess.Claims != nil && sess.Claims.Extra != nil {
		if scopeStr, ok := sess.Claims.Extra["scope"].(string); ok {
			grantedScopes = strings.Split(scopeStr, " ")
		}
	}

	scopeEntities, err := h.ScopeUse.GetScopesByNames(ctx, tenantID, grantedScopes)
	if err != nil {
		logger.FromGin(c).Error("Failed to fetch dynamic scopes", zap.Error(err))
	}

	safeClaims := utils2.MapClaims(subject, userCtx, scopeEntities)

	if _, exists := safeClaims["sub"]; !exists {
		safeClaims["sub"] = subject
	}
	if hasNormalizedClaims {
		for k, v := range normalizedClaims {
			if k == "sub" {
				continue
			}
			safeClaims[k] = v
		}
	}

	client, isExtended := accessRequest.GetClient().(*iam.ExtendedClient)
	if !isExtended {
		c.JSON(http.StatusOK, safeClaims)
		return
	}

	alg := client.IDTokenEncryptedResponseAlg
	enc := client.IDTokenEncryptedResponseEnc

	if alg == "" {
		c.JSON(http.StatusOK, safeClaims)
		return
	}
	if enc == "" {
		enc = "A256GCM"
	}

	privKey, _, _, err := h.KeyMgr.GetActiveKeys(c.Request.Context(), "sig")
	if err != nil {
		logger.FromGin(c).Error("failed to load active crypto keys")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: privKey}, nil)
	if err != nil {
		logger.FromGin(c).Error("Failed to initialize userinfo signer", zap.Error(err))
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The UserInfo response could not be generated due to an internal server error.", err)
		return
	}

	jwsToken, err := jwt.Signed(signer).Claims(safeClaims).Serialize()
	if err != nil {
		logger.FromGin(c).Error("Failed to sign userinfo", zap.Error(err))
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The UserInfo response could not be generated due to an internal server error.", err)
		return
	}

	pubKey, err := h.JWKSCache.GetEncryptionKey(c.Request.Context(), client.JwksURI, alg)
	if err != nil || pubKey == nil {
		logger.FromGin(c).Warn("Cannot retrieve client encryption key for UserInfo", zap.String("client_id", client.GetID()), zap.Error(err))
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The UserInfo response could not be encrypted because the client encryption key is unavailable.", err)
		return
	}

	recipient := jose.Recipient{
		Algorithm: jose.KeyAlgorithm(alg),
		Key:       pubKey,
	}

	encrypter, err := jose.NewEncrypter(jose.ContentEncryption(enc), recipient, nil)
	if err != nil {
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The UserInfo encryption process could not be initialized.", err)
		return
	}

	jweObject, err := encrypter.Encrypt([]byte(jwsToken))
	if err != nil {
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The UserInfo response could not be encrypted.", err)
		return
	}

	jweToken, _ := jweObject.CompactSerialize()

	c.Header("Content-Type", "application/jwt")
	c.String(http.StatusOK, jweToken)
}

// Introspect godoc
// @Summary Token Introspection Endpoint (RFC 7662)
// @Description Allows a protected resource (e.g., an API gateway) to query the active state and metadata of a given token.
// @Tags OAuth2/OIDC Core
// @Accept application/x-www-form-urlencoded
// @Produce json
// @Param token formData string true "The token to introspect"
// @Param client_id formData string false "OAuth2 Client ID"
// @Param client_secret formData string false "OAuth2 Client Secret"
// @Success 200 {object} map[string]interface{} "Introspection response (active boolean and token metadata)"
// @Router /oauth2/introspect [post]
// @Router /t/{tenant_id}/oauth2/introspect [post]
func (h *OAuth2Handler) Introspect(c *gin.Context) {
	tenantID := h.resolveTenantID(c)
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)
	session := model.NewJWTSession("", "")
	ar, err := h.Provider.GetFosite(tenantID).NewIntrospectionRequest(ctx, c.Request, session)
	if err != nil {
		h.Provider.GetFosite(tenantID).WriteIntrospectionError(ctx, c.Writer, err)
		return
	}
	h.Provider.GetFosite(tenantID).WriteIntrospectionResponse(ctx, c.Writer, ar)
}

// Revoke godoc
// @Summary Token Revocation Endpoint (RFC 7009)
// @Description Allows clients to notify the authorization server that a previously obtained refresh or access token is no longer needed.
// @Tags OAuth2/OIDC Core
// @Accept application/x-www-form-urlencoded
// @Produce json
// @Param token formData string true "The token to revoke"
// @Param token_type_hint formData string false "Hint about the token type (e.g., 'refresh_token' or 'access_token')"
// @Success 200 "Empty response on successful revocation (or if token didn't exist)"
// @Router /oauth2/revoke [post]
// @Router /t/{tenant_id}/oauth2/revoke [post]
func (h *OAuth2Handler) Revoke(c *gin.Context) {
	tenantID := h.resolveTenantID(c)
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)

	err := h.Provider.GetFosite(tenantID).NewRevocationRequest(ctx, c.Request)
	h.OAuth2SessionUse.RecordRevocation(ctx, tenantID, c.ClientIP(), c.Request.UserAgent(), err == nil)
	h.Provider.GetFosite(tenantID).WriteRevocationResponse(ctx, c.Writer, err)
}

// Jwks godoc
// @Summary JSON Web Key Set (JWKS) Endpoint
// @Description Returns the public keys used by the Authorization Server to sign JWTs (like ID Tokens). Used by clients to verify signatures.
// @Tags OAuth2/OIDC Core
// @Produce json
// @Success 200 {object} map[string]interface{} "The JWKS document containing an array of keys"
// @Router /.well-known/jwks.json [get]
// @Router /t/{tenant_id}/.well-known/jwks.json [get]
func (h *OAuth2Handler) Jwks(c *gin.Context) {
	jwks, err := h.KeyMgr.GetPublicJWKS(c.Request.Context())
	if err != nil {
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The JWKS document could not be generated.", err)
		return
	}
	body, err := json.Marshal(jwks)
	if err != nil {
		payload.WriteOAuth2Error(c, http.StatusInternalServerError, "server_error", "The JWKS document could not be generated.", err)
		return
	}

	// Cacheable (S7b). The ETag is a digest of the exact document, so any key change
	// (rotation, promotion, a new key kind) changes it. A max-age well under the
	// one-hour PENDING period means a relying party sees a new key before it signs.
	sum := sha256.Sum256(body)
	etag := `"` + base64.RawURLEncoding.EncodeToString(sum[:16]) + `"`
	c.Header("ETag", etag)
	c.Header("Cache-Control", "public, max-age="+strconv.Itoa(h.jwksMaxAgeSeconds()))
	if ifNoneMatchHas(c.GetHeader("If-None-Match"), etag) {
		c.Status(http.StatusNotModified)
		return
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", body)
}

// defaultJWKSMaxAge applies only when the handler has no configuration. LoadConfig
// supplies the same default for an unset JWKS_CACHE_MAX_AGE, so a configured value,
// zero included (consumers revalidate on every use), is always honoured.
const defaultJWKSMaxAge = 5 * time.Minute

func (h *OAuth2Handler) jwksMaxAgeSeconds() int {
	maxAge := defaultJWKSMaxAge
	if h.Config != nil {
		maxAge = h.Config.JWKSCacheMaxAge
	}
	return int(maxAge / time.Second)
}

// ifNoneMatchHas reports whether an If-None-Match header names etag (RFC 9110
// §13.1.2: a list of entity tags, or "*"; weak comparison).
func ifNoneMatchHas(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, candidate := range strings.Split(header, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

// Discover godoc
// @Summary OpenID Connect Discovery Endpoint
// @Description Returns the OIDC Provider Configuration Document. Details the supported scopes, claims, and endpoints for a specific tenant.
// @Tags OAuth2/OIDC Core
// @Produce json
// @Success 200 {object} map[string]interface{} "The OIDC discovery metadata document"
// @Failure 404 {object} map[string]string "Tenant not found"
// @Router /.well-known/openid-configuration [get]
// @Router /t/{tenant_id}/.well-known/openid-configuration [get]
func (h *OAuth2Handler) Discover(c *gin.Context) {
	tenantID := h.resolveTenantID(c)

	_, err := h.TenantUse.GetTenant(c.Request.Context(), tenantID)
	if err != nil {
		payload.AbortWithOAuth2Error(c, http.StatusNotFound, "invalid_tenant", "The requested tenant could not be found.", err)
		return
	}

	issuer := h.getIssuer(c)
	makeURL := func(path string) string { return issuer + path }

	grantTypes := []string{
		"authorization_code",
		"refresh_token",
		"client_credentials",
	}
	tenantRoute := c.Param(consts.ContextKeyTenantID) != ""
	if tenantRoute {
		// RFC 8693 token exchange is served on tenant-scoped token endpoints only.
		grantTypes = append(grantTypes, model.GrantTypeTokenExchange)
	}
	deviceGrant := tenantRoute && h.DeviceGrantEnabled
	if deviceGrant {
		grantTypes = append(grantTypes, model.GrantTypeDeviceCode)
	}

	authMethods := []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "none"}
	mtlsEnabled := h.Config != nil && h.Config.MTLSEnabled()
	if mtlsEnabled {
		authMethods = append(authMethods, model.TokenEndpointAuthTLSClient)
	}

	doc := gin.H{
		"issuer":                 issuer,
		"authorization_endpoint": makeURL("/oauth2/auth"),
		"token_endpoint":         makeURL("/oauth2/token"),
		"jwks_uri":               makeURL("/.well-known/jwks.json"),
		"userinfo_endpoint":      makeURL("/userinfo"),
		"revocation_endpoint":    makeURL("/oauth2/revoke"),
		"introspection_endpoint": makeURL("/oauth2/introspect"),
		"end_session_endpoint":   makeURL("/oauth2/logout"),

		"response_types_supported": []string{
			"code",
		},

		"response_modes_supported": []string{"query", "form_post"},

		"grant_types_supported": grantTypes,

		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},

		"id_token_encryption_alg_values_supported": []string{"RSA-OAEP", "RSA-OAEP-256"},
		"id_token_encryption_enc_values_supported": []string{"A256GCM", "A128GCM"},

		"scopes_supported": []string{"openid", "offline_access", "profile", "email", "address", "phone"},

		"token_endpoint_auth_methods_supported":            authMethods,
		"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "PS256", "ES256"},

		"claims_supported": []string{"sub", "iss", "tenant_id", "name", "email", "email_verified", "phone_number", "address", "auth_time"},

		"display_values_supported": []string{"page", "popup"},
		"ui_locales_supported":     []string{"en-US"},
	}
	if deviceGrant {
		// RFC 8628 §4: the device authorization endpoint, on tenant routes only.
		doc["device_authorization_endpoint"] = makeURL("/oauth2/device_authorization")
	}
	if mtlsEnabled {
		// RFC 8705 §5: the endpoints a client reaches on the mutual-TLS listener. Only
		// the endpoints whose client authentication runs through Shyntr's strategy are
		// aliased (token and revocation); fosite's introspection authenticates by Basic
		// or Bearer only. Access tokens are not certificate-bound (no cnf).
		alias := h.Config.MTLSAliasBase() + strings.TrimPrefix(issuer, strings.TrimRight(h.Config.BaseIssuerURL, "/"))
		doc["mtls_endpoint_aliases"] = gin.H{
			"token_endpoint":      alias + "/oauth2/token",
			"revocation_endpoint": alias + "/oauth2/revoke",
		}
		if deviceGrant {
			// The device authorization endpoint authenticates the client through the
			// same strategy as the token endpoint.
			doc["mtls_endpoint_aliases"].(gin.H)["device_authorization_endpoint"] = alias + "/oauth2/device_authorization"
		}
		doc["tls_client_certificate_bound_access_tokens"] = false
	}
	c.JSON(http.StatusOK, doc)
}
