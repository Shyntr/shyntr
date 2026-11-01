package handlers

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/http/ratelimit"
	"github.com/Shyntr/shyntr/internal/application/usecase"
	utils2 "github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/Shyntr/shyntr/pkg/utils"
	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"github.com/ory/fosite"
	"go.uber.org/zap"
)

// deviceVerificationLimiterMaxKeys bounds the per-tenant verification limiter.
const deviceVerificationLimiterMaxKeys = 100_000

// DeviceHandler serves the RFC 8628 device authorization grant (slice S6a): the
// device authorization endpoint, and the verification URI that leads the user into
// the existing login and consent flow. The token side is the device_code grant
// handler composed into the tenant's fosite provider.
type DeviceHandler struct {
	OAuth2  *OAuth2Handler
	Devices usecase.DeviceAuthorizationUseCase
	// VerifyLimiter bounds user_code verification attempts per tenant.
	VerifyLimiter *ratelimit.Limiter
}

// NewDeviceHandler builds the device handler. rps <= 0 disables the limiter.
func NewDeviceHandler(oauth2 *OAuth2Handler, devices usecase.DeviceAuthorizationUseCase, rps float64, burst int) *DeviceHandler {
	return &DeviceHandler{
		OAuth2:        oauth2,
		Devices:       devices,
		VerifyLimiter: ratelimit.NewBounded(rps, burst, deviceVerificationLimiterMaxKeys),
	}
}

func (h *DeviceHandler) tenantContext(c *gin.Context) (string, context.Context) {
	tenantID := c.Param(consts.ContextKeyTenantID)
	ctx := context.WithValue(c.Request.Context(), consts.ContextKeyTenantID, tenantID)
	ctx = context.WithValue(ctx, consts.ContextKeyTenantRoute, true)
	return tenantID, ctx
}

func (h *DeviceHandler) tenantBase(tenantID string) string {
	return h.OAuth2.issuerFor(tenantID)
}

// DeviceAuthorization godoc
// @Summary RFC 8628 Device Authorization Endpoint
// @Description Starts a device authorization: returns a device_code for the device and a user_code with the verification URI for the user. Tenant routes only; the client authenticates as at the token endpoint and must be allowed the device_code grant.
// @Tags OAuth2/OIDC Core
// @Accept application/x-www-form-urlencoded
// @Produce json
// @Param tenant_id path string true "Tenant ID"
// @Param client_id formData string false "OAuth2 Client ID"
// @Param scope formData string false "Space-separated scopes"
// @Param audience formData string false "Space-separated audiences"
// @Success 200 {object} map[string]interface{} "device_code, user_code, verification_uri, verification_uri_complete, expires_in, interval"
// @Failure 400 {object} map[string]interface{} "invalid_request, invalid_scope, unauthorized_client"
// @Failure 401 {object} map[string]interface{} "invalid_client"
// @Router /t/{tenant_id}/oauth2/device_authorization [post]
func (h *DeviceHandler) DeviceAuthorization(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	tenantID, ctx := h.tenantContext(c)

	if _, err := h.OAuth2.TenantUse.GetTenant(ctx, tenantID); err != nil {
		deviceOAuthError(c, fosite.ErrInvalidRequest.WithHint("The tenant could not be found."))
		return
	}
	if err := c.Request.ParseForm(); err != nil {
		deviceOAuthError(c, fosite.ErrInvalidRequest.WithHint("The request body could not be parsed."))
		return
	}
	provider, ok := h.OAuth2.Provider.GetFosite(tenantID).(*fosite.Fosite)
	if !ok {
		deviceOAuthError(c, fosite.ErrServerError)
		return
	}
	authenticated, err := provider.AuthenticateClient(ctx, c.Request, c.Request.PostForm)
	if err != nil {
		deviceOAuthError(c, err)
		return
	}
	client, err := h.OAuth2.OAuth2ClientUse.GetClient(ctx, tenantID, authenticated.GetID())
	if err != nil {
		deviceOAuthError(c, fosite.ErrInvalidClient.WithHint("The client is not registered for this tenant."))
		return
	}
	if !contains(client.GrantTypes, model.GrantTypeDeviceCode) {
		deviceOAuthError(c, fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the device authorization grant."))
		return
	}

	scopes := fosite.RemoveEmpty(splitSpace(c.Request.PostForm.Get("scope")))
	for _, s := range scopes {
		if !contains(client.Scopes, s) {
			deviceOAuthError(c, fosite.ErrInvalidScope.WithHintf("The requested scope '%s' is not authorized for this client.", s))
			return
		}
	}
	audience := fosite.RemoveEmpty(splitSpace(c.Request.PostForm.Get("audience")))
	for _, a := range audience {
		if len(client.Audience) > 0 && !contains(client.Audience, a) {
			deviceOAuthError(c, fosite.ErrInvalidRequest.WithHintf("The requested audience '%s' is not whitelisted for this client.", a))
			return
		}
	}

	issued, err := h.Devices.Start(ctx, usecase.DeviceAuthorizationRequest{
		TenantID: tenantID, ClientID: client.ID, Scopes: scopes, Audience: audience,
		ClientIP: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
	if err != nil {
		logger.FromGin(c).Error("Failed to start device authorization", zap.String("client_id", client.ID), zap.Error(err))
		deviceOAuthError(c, fosite.ErrServerError.WithHint("The device authorization could not be stored."))
		return
	}

	verificationURI := h.tenantBase(tenantID) + "/device"
	display := model.FormatUserCode(issued.UserCode)
	c.JSON(http.StatusOK, gin.H{
		"device_code":      issued.DeviceCode,
		"user_code":        display,
		"verification_uri": verificationURI,
		// The target names this request, so wrong entries made from this link are
		// counted against it (lockout); the user still confirms the code.
		"verification_uri_complete": verificationURI + "?user_code=" + url.QueryEscape(display) + "&target=" + url.QueryEscape(issued.Authorization.ID),
		"expires_in":                int(time.Until(issued.Authorization.ExpiresAt).Round(time.Second) / time.Second),
		"interval":                  int(issued.Authorization.Interval / time.Second),
	})
}

// DeviceVerify godoc
// @Summary RFC 8628 Verification URI
// @Description Shows the user-code entry form, pre-filled from verification_uri_complete. Nothing starts until the user submits the code.
// @Tags OAuth2/OIDC Core
// @Produce html
// @Param tenant_id path string true "Tenant ID"
// @Param user_code query string false "User code to pre-fill"
// @Param target query string false "Device authorization reached through verification_uri_complete"
// @Router /t/{tenant_id}/device [get]
func (h *DeviceHandler) DeviceVerify(c *gin.Context) {
	tenantID, ctx := h.tenantContext(c)
	if _, err := h.OAuth2.TenantUse.GetTenant(ctx, tenantID); err != nil {
		renderDevicePage(c, http.StatusNotFound, devicePage{Title: "Unknown tenant", Message: "This verification address is not valid."})
		return
	}
	page := devicePage{Title: "Connect a device", Form: true}
	if code, ok := model.NormalizeUserCode(c.Query("user_code")); ok {
		page.UserCode = model.FormatUserCode(code)
	}
	if target := c.Query("target"); target != "" {
		if d, err := h.Devices.Target(ctx, tenantID, target); err == nil {
			page.Target = d.ID
			page.Message = "Check that this code is the one shown on your device, then continue."
		}
	}
	renderDevicePage(c, http.StatusOK, page)
}

// DeviceVerifySubmit godoc
// @Summary RFC 8628 user-code submission
// @Description Checks the submitted user_code (limited per tenant) and starts the tenant's login flow for the device's client and scopes.
// @Tags OAuth2/OIDC Core
// @Accept application/x-www-form-urlencoded
// @Produce html
// @Param tenant_id path string true "Tenant ID"
// @Param user_code formData string true "User code"
// @Param target formData string false "Device authorization reached through verification_uri_complete"
// @Router /t/{tenant_id}/device [post]
func (h *DeviceHandler) DeviceVerifySubmit(c *gin.Context) {
	tenantID, ctx := h.tenantContext(c)
	if _, err := h.OAuth2.TenantUse.GetTenant(ctx, tenantID); err != nil {
		renderDevicePage(c, http.StatusNotFound, devicePage{Title: "Unknown tenant", Message: "This verification address is not valid."})
		return
	}
	if ok, wait := h.VerifyLimiter.Allow(tenantID); !ok {
		c.Header("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		renderDevicePage(c, http.StatusTooManyRequests, devicePage{Title: "Too many attempts", Message: "Too many codes were tried. Wait a moment and try again.", Form: true})
		return
	}
	target := c.PostForm("target")
	d, err := h.Devices.Verify(ctx, tenantID, c.PostForm("user_code"), target, c.ClientIP(), c.Request.UserAgent())
	if err != nil {
		if !errors.Is(err, model.ErrDeviceCodeUnknown) {
			logger.FromGin(c).Error("Failed to verify a device user code", zap.Error(err))
		}
		page := devicePage{Title: "Connect a device", Message: "The code is not valid or has expired.", Form: true}
		// Keep the target while it is still pending, so further wrong entries from
		// this page keep counting against it.
		if target != "" {
			if t, terr := h.Devices.Target(ctx, tenantID, target); terr == nil {
				page.Target = t.ID
			}
		}
		renderDevicePage(c, http.StatusBadRequest, page)
		return
	}

	challengeID, err := utils.GenerateRandomHex(16)
	if err != nil {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be started."})
		return
	}
	now := time.Now()
	login := model.LoginRequest{
		ID:                challengeID,
		TenantID:          tenantID,
		ClientID:          d.ClientID,
		RequestedScope:    pq.StringArray(d.RequestedScopes),
		RequestedAudience: pq.StringArray(d.RequestedAudience),
		// The login and consent accept endpoints return to this URL.
		RequestURL:    deviceCompletePath(tenantID, d.ID),
		Protocol:      "oidc",
		ClientIP:      c.ClientIP(),
		Active:        true,
		Authenticated: false,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if _, err := h.OAuth2.AuthReq.CreateLoginRequest(ctx, &login); err != nil {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be started."})
		return
	}
	if err := h.Devices.BindLogin(ctx, tenantID, d.ID, challengeID); err != nil {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Connect a device", Message: "The code is not valid or has expired.", Form: true})
		return
	}
	c.Redirect(http.StatusFound, h.OAuth2.Config.ExternalLoginURL+"?login_challenge="+url.QueryEscape(challengeID)+"&tenant_id="+url.QueryEscape(tenantID))
}

func deviceCompletePath(tenantID, id string) string {
	return "/t/" + url.PathEscape(tenantID) + "/device/complete?device_id=" + url.QueryEscape(id)
}

// DeviceComplete godoc
// @Summary RFC 8628 verification continuation
// @Description The login and consent accept/reject endpoints return here. It binds the consent, approves the device authorization on an accepted consent, and denies it on a rejected login or consent.
// @Tags OAuth2/OIDC Core
// @Produce html
// @Param tenant_id path string true "Tenant ID"
// @Param device_id query string true "Device authorization id"
// @Router /t/{tenant_id}/device/complete [get]
func (h *DeviceHandler) DeviceComplete(c *gin.Context) {
	tenantID, ctx := h.tenantContext(c)
	d, err := h.Devices.Get(ctx, tenantID, c.Query("device_id"))
	if err != nil || d.Status != model.DeviceStatusPending || d.Expired(time.Now()) {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "This device request is no longer pending. Start again on the device."})
		return
	}

	switch {
	case c.Query("error") != "":
		h.completeRejected(c, ctx, tenantID, d)
	case c.Query("consent_verifier") != "":
		h.completeConsent(c, ctx, tenantID, d, c.Query("consent_verifier"))
	case c.Query("login_verifier") != "":
		h.completeLogin(c, ctx, tenantID, d, c.Query("login_verifier"))
	default:
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The request is incomplete. Start again on the device."})
	}
}

func sameChallenge(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// completeLogin turns an accepted login into a consent challenge. The login must be
// the one bound to this device request, in this tenant.
func (h *DeviceHandler) completeLogin(c *gin.Context, ctx context.Context, tenantID string, d *model.DeviceAuthorization, verifier string) {
	if !sameChallenge(verifier, d.LoginChallenge) {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The login does not belong to this device request."})
		return
	}
	loginReq, err := h.OAuth2.AuthReq.GetAuthenticatedLoginRequest(ctx, tenantID, verifier)
	if err != nil || loginReq.ClientID != d.ClientID {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The login is not valid. Start again on the device."})
		return
	}
	subject := loginReq.Subject
	if claims, ok := utils2.ProjectNormalizedIdentityClaims(loginReq); ok {
		if sub, ok := claims["sub"].(string); ok && sub != "" {
			subject = sub
		}
	}

	consentID, err := utils.GenerateRandomHex(16)
	if err != nil {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be continued."})
		return
	}
	now := time.Now()
	// The device flow always asks for consent, whatever the client's skip_consent:
	// the user must confirm which device is being connected (RFC 8628 §5.4).
	consent := model.ConsentRequest{
		ID:                consentID,
		LoginChallenge:    loginReq.ID,
		ClientID:          d.ClientID,
		Subject:           subject,
		RequestedScope:    pq.StringArray(d.RequestedScopes),
		RequestedAudience: pq.StringArray(d.RequestedAudience),
		RequestURL:        deviceCompletePath(tenantID, d.ID),
		Active:            true,
		Authenticated:     false,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if _, err := h.OAuth2.AuthReq.CreateConsentRequest(ctx, &consent); err != nil {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be continued."})
		return
	}
	if err := h.Devices.BindConsent(ctx, tenantID, d.ID, loginReq.ID, consentID); err != nil {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "This device request is no longer pending. Start again on the device."})
		return
	}
	c.Redirect(http.StatusFound, h.OAuth2.Config.ExternalConsentURL+"?consent_challenge="+url.QueryEscape(consentID))
}

// completeConsent approves the device request with the accepted consent. The
// granted scopes and audience are restricted to what the device requested.
func (h *DeviceHandler) completeConsent(c *gin.Context, ctx context.Context, tenantID string, d *model.DeviceAuthorization, verifier string) {
	if !sameChallenge(verifier, d.ConsentChallenge) {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The consent does not belong to this device request."})
		return
	}
	consentReq, err := h.OAuth2.AuthReq.GetAuthenticatedConsentRequest(ctx, verifier)
	if err != nil || !sameChallenge(consentReq.LoginChallenge, d.LoginChallenge) || consentReq.ClientID != d.ClientID {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The consent is not valid. Start again on the device."})
		return
	}
	loginReq, err := h.OAuth2.AuthReq.GetAuthenticatedLoginRequest(ctx, tenantID, d.LoginChallenge)
	if err != nil {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The login is not valid. Start again on the device."})
		return
	}
	client, err := h.OAuth2.OAuth2ClientUse.GetClient(ctx, tenantID, d.ClientID)
	if err != nil {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The client is no longer registered."})
		return
	}

	grantedScopes := intersect(consentReq.GrantedScope, d.RequestedScopes)
	grantedAudience := intersect(consentReq.GrantedAudience, d.RequestedAudience)

	var userContext, consentContext map[string]interface{}
	if len(loginReq.Context) > 0 {
		if err := json.Unmarshal(loginReq.Context, &userContext); err != nil {
			logger.FromGin(c).Error("Failed to unmarshal user context", zap.Error(err))
		}
	}
	if len(consentReq.Context) > 0 {
		if err := json.Unmarshal(consentReq.Context, &consentContext); err != nil {
			logger.FromGin(c).Error("Failed to unmarshal consent context", zap.Error(err))
		}
	}
	subject := loginReq.Subject
	normalizedClaims, hasNormalized := utils2.ProjectNormalizedIdentityClaims(loginReq)
	if hasNormalized {
		if sub, ok := normalizedClaims["sub"].(string); ok && sub != "" {
			subject = sub
		}
	}

	// The issuer of a device token is the tenant issuer: the session is built on a
	// tenant route.
	session := h.OAuth2.buildUserSession(ctx, c, userSessionInput{
		TenantID:            tenantID,
		ClientID:            d.ClientID,
		Client:              client,
		Subject:             subject,
		AuthTime:            loginReq.UpdatedAt,
		Remembered:          loginReq.Remember,
		RememberFor:         loginReq.RememberFor,
		UserContext:         userContext,
		ConsentContext:      consentContext,
		NormalizedClaims:    normalizedClaims,
		HasNormalizedClaims: hasNormalized,
		GrantedScopes:       grantedScopes,
		GrantedAudience:     grantedAudience,
	})
	// OpenID Connect Core §2: the ID token audience contains the client_id.
	if !contains(session.Claims.Audience, d.ClientID) {
		session.Claims.Audience = append(session.Claims.Audience, d.ClientID)
	}
	raw, err := json.Marshal(session)
	if err != nil {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be completed."})
		return
	}
	if err := h.Devices.Approve(ctx, tenantID, d.ID, verifier, subject, grantedScopes, grantedAudience, raw, c.ClientIP(), c.Request.UserAgent()); err != nil {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "This device request is no longer pending. Start again on the device."})
		return
	}
	// The login verifier must not be usable again once the device is approved.
	if err := h.OAuth2.AuthReq.MarkLoginRequestConsumed(ctx, loginReq.ID); err != nil {
		logger.FromGin(c).Warn("Failed to mark the device login request consumed", zap.Error(err))
	}
	renderDevicePage(c, http.StatusOK, devicePage{Title: "Device connected", Message: "You can return to your device."})
}

// completeRejected denies the device request when its bound login or consent was
// rejected. The error parameter alone proves nothing: it can be added by anyone who
// has the URL, so the stored state of the bound challenge decides.
func (h *DeviceHandler) completeRejected(c *gin.Context, ctx context.Context, tenantID string, d *model.DeviceAuthorization) {
	rejected := false
	if login, err := h.OAuth2.AuthReq.LoginRequestState(ctx, tenantID, d.LoginChallenge); err == nil && !login.Active && !login.Authenticated {
		rejected = true
	}
	if !rejected && d.ConsentChallenge != "" {
		if consent, err := h.OAuth2.AuthReq.GetConsentRequest(ctx, d.ConsentChallenge); err == nil &&
			sameChallenge(consent.LoginChallenge, d.LoginChallenge) && !consent.Active && !consent.Authenticated {
			rejected = true
		}
	}
	if !rejected {
		renderDevicePage(c, http.StatusBadRequest, devicePage{Title: "Request ended", Message: "The request could not be completed. Start again on the device."})
		return
	}
	if err := h.Devices.Deny(ctx, tenantID, d.ID, d.LoginChallenge, c.ClientIP(), c.Request.UserAgent()); err != nil && !errors.Is(err, model.ErrDeviceTransitionLost) {
		renderDevicePage(c, http.StatusInternalServerError, devicePage{Title: "Error", Message: "The request could not be completed."})
		return
	}
	renderDevicePage(c, http.StatusOK, devicePage{Title: "Request denied", Message: "The device was not connected."})
}

func deviceOAuthError(c *gin.Context, err error) {
	rfc := fosite.ErrorToRFC6749Error(err)
	c.JSON(rfc.CodeField, gin.H{"error": rfc.ErrorField, "error_description": rfc.GetDescription()})
}

type devicePage struct {
	Title    string
	Message  string
	Form     bool
	UserCode string
	Target   string
}

var devicePageTemplate = template.Must(template.New("device").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title></head>
<body><main><h1>{{.Title}}</h1>{{if .Message}}<p>{{.Message}}</p>{{end}}
{{if .Form}}<form method="post"><label for="user_code">Code shown on your device</label>
<input id="user_code" name="user_code" value="{{.UserCode}}" autocomplete="off" autocapitalize="characters" required>
{{if .Target}}<input type="hidden" name="target" value="{{.Target}}">{{end}}
<button type="submit">Continue</button></form>{{end}}</main></body></html>`))

// renderDevicePage writes a minimal self-contained page: no external resources,
// not cacheable, not framable.
func renderDevicePage(c *gin.Context, status int, page devicePage) {
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
	c.Header("X-Frame-Options", "DENY")
	c.Header("Referrer-Policy", "no-referrer")
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Status(status)
	if err := devicePageTemplate.Execute(c.Writer, page); err != nil {
		logger.FromGin(c).Error("Failed to render device page", zap.Error(err))
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// intersect keeps the values of granted that were requested, in granted's order.
func intersect(granted, requested []string) []string {
	out := []string{}
	for _, g := range granted {
		if contains(requested, g) && !contains(out, g) {
			out = append(out, g)
		}
	}
	return out
}

func splitSpace(s string) []string {
	return strings.Fields(s)
}
