// Package devicegrant implements the token-endpoint side of the RFC 8628 device
// authorization grant as a fosite TokenEndpointHandler. fosite v0.47 has none.
//
// The device polls with its device_code. While the user has not decided, the poll
// is answered authorization_pending or slow_down; a denial is access_denied and an
// expired code expired_token (RFC 8628 §3.5). An approved code is redeemed once:
// the session built at approval (the same shape as the authorization-code path) is
// restored, and an access token, a refresh token when the client may refresh and
// was granted a refresh scope, and an ID token when openid was granted are issued.
package devicegrant

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/tenant"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
)

// RFC 8628 §3.5 token-endpoint errors; fosite v0.47 defines none of them.
var (
	ErrAuthorizationPending = &fosite.RFC6749Error{
		ErrorField:       "authorization_pending",
		DescriptionField: "The authorization request is still pending as the end user hasn't yet completed the user-interaction steps.",
		CodeField:        http.StatusBadRequest,
	}
	ErrSlowDown = &fosite.RFC6749Error{
		ErrorField:       "slow_down",
		DescriptionField: "The authorization request is still pending and polling should continue, but the interval MUST be increased by 5 seconds for this and all subsequent requests.",
		CodeField:        http.StatusBadRequest,
	}
	ErrExpiredToken = &fosite.RFC6749Error{
		ErrorField:       "expired_token",
		DescriptionField: "The device_code has expired, and the device authorization session has concluded.",
		CodeField:        http.StatusBadRequest,
	}
)

// Poller is the device authorization use case, as the handler needs it.
type Poller interface {
	Poll(ctx context.Context, tenantID, clientID, deviceCode string) (model.DevicePollOutcome, *model.DeviceAuthorization, error)
	Lookup(ctx context.Context, tenantID, clientID, deviceCode string) (*model.DeviceAuthorization, error)
	Redeem(ctx context.Context, tenantID, id string) (bool, error)
	RecordConsumed(ctx context.Context, d *model.DeviceAuthorization)
}

// TxRunner runs fn in one database transaction carried by its context; the token
// sessions and the device_code consumption commit together.
type TxRunner func(ctx context.Context, fn func(ctx context.Context) error) error

// TenantRouteChecker reports whether the request arrived on a tenant-scoped route.
type TenantRouteChecker func(ctx context.Context) bool

// Storage is what the handler writes tokens to.
type Storage interface {
	oauth2.AccessTokenStorage
	oauth2.RefreshTokenStorage
}

// Handler is the device_code grant handler for one tenant.
type Handler struct {
	Devices       Poller
	IsTenantRoute TenantRouteChecker
	Tx            TxRunner

	AccessTokens  oauth2.AccessTokenStrategy
	RefreshTokens oauth2.RefreshTokenStrategy
	IDTokens      *openid.IDTokenHandleHelper
	Storage       Storage
	Config        interface {
		fosite.AccessTokenLifespanProvider
		fosite.IDTokenLifespanProvider
		fosite.RefreshTokenScopesProvider
	}
	Now func() time.Time
}

var _ fosite.TokenEndpointHandler = (*Handler)(nil)

func (h *Handler) CanHandleTokenEndpointRequest(_ context.Context, requester fosite.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(model.GrantTypeDeviceCode)
}

// CanSkipClientAuth implements fosite.TokenEndpointHandler. Public clients
// authenticate with client_id only ("none"), as on the authorization-code path.
func (h *Handler) CanSkipClientAuth(_ context.Context, _ fosite.AccessRequester) bool {
	return false
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// HandleTokenEndpointRequest answers a poll, or prepares the redemption of an
// approved device_code.
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return fosite.ErrUnknownRequest
	}
	if h.IsTenantRoute != nil && !h.IsTenantRoute(ctx) {
		return fosite.ErrUnsupportedGrantType.WithHint("The device authorization grant is only available on tenant-scoped token endpoints (/t/{tenant_id}/oauth2/token).")
	}
	client := requester.GetClient()
	if !client.GetGrantTypes().Has(model.GrantTypeDeviceCode) {
		return fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the device authorization grant.")
	}
	tenantID, err := tenant.FromContext(ctx)
	if err != nil {
		return fosite.ErrServerError.WithHint("The tenant could not be resolved.")
	}

	outcome, d, err := h.Devices.Poll(ctx, tenantID, client.GetID(), requester.GetRequestForm().Get("device_code"))
	if errors.Is(err, model.ErrDeviceCodeUnknown) {
		return fosite.ErrInvalidGrant.WithHint("The device_code is unknown for this client and tenant.")
	}
	if err != nil {
		return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
	}

	switch outcome {
	case model.DevicePollPending:
		return ErrAuthorizationPending
	case model.DevicePollSlowDown:
		return ErrSlowDown
	case model.DevicePollDenied:
		return fosite.ErrAccessDenied.WithHint("The end user denied the authorization request.")
	case model.DevicePollExpired:
		return ErrExpiredToken
	case model.DevicePollConsumed:
		return fosite.ErrInvalidGrant.WithHint("The device_code has already been used.")
	case model.DevicePollApproved:
	default:
		return fosite.ErrServerError.WithHintf("Unexpected device authorization state %q.", outcome)
	}

	session, ok := requester.GetSession().(*model.JWTSession)
	if !ok {
		return fosite.ErrServerError.WithHint("The token session has an unexpected type.")
	}
	if err := json.Unmarshal(d.Session, session); err != nil {
		return fosite.ErrServerError.WithHint("The approved session could not be restored.").WithDebug(err.Error())
	}
	if d.ApprovedAt != nil {
		rebaseSession(session, h.now().Sub(*d.ApprovedAt))
	}
	for _, s := range d.GrantedScopes {
		requester.GrantScope(s)
	}
	for _, a := range d.GrantedAudience {
		requester.GrantAudience(a)
	}
	if ar, ok := requester.(*fosite.AccessRequest); ok {
		ar.RequestedScope = d.RequestedScopes
		ar.RequestedAudience = d.RequestedAudience
	}
	return nil
}

// rebaseSession moves the session's times from approval to redemption, so the
// tokens live their full lifespan from issuance.
func rebaseSession(s *model.JWTSession, by time.Duration) {
	if by <= 0 {
		return
	}
	for k, t := range s.ExpiresAt {
		s.ExpiresAt[k] = t.Add(by)
	}
	if s.Claims != nil {
		s.Claims.IssuedAt = s.Claims.IssuedAt.Add(by)
		if !s.Claims.ExpiresAt.IsZero() {
			s.Claims.ExpiresAt = s.Claims.ExpiresAt.Add(by)
		}
	}
}

// PopulateTokenEndpointResponse issues the tokens of a redeemed device_code with the
// shape of the authorization-code path.
func (h *Handler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return fosite.ErrUnknownRequest
	}

	access, accessSignature, err := h.AccessTokens.GenerateAccessToken(ctx, requester)
	if err != nil {
		return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
	}
	var refresh, refreshSignature string
	if h.canIssueRefreshToken(ctx, requester) {
		refresh, refreshSignature, err = h.RefreshTokens.GenerateRefreshToken(ctx, requester)
		if err != nil {
			return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
		}
	}

	tenantID, err := tenant.FromContext(ctx)
	if err != nil {
		return fosite.ErrServerError.WithHint("The tenant could not be resolved.")
	}
	d, err := h.Devices.Lookup(ctx, tenantID, requester.GetClient().GetID(), requester.GetRequestForm().Get("device_code"))
	if err != nil {
		return fosite.ErrInvalidGrant.WithHint("The device_code is unknown for this client and tenant.")
	}

	// The device_code is consumed in the same transaction that stores the tokens:
	// either both happen or neither, and of two concurrent polls only the one whose
	// conditional update wins issues tokens.
	err = h.Tx(ctx, func(ctx context.Context) error {
		redeemed, err := h.Devices.Redeem(ctx, tenantID, d.ID)
		if err != nil {
			return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
		}
		if !redeemed {
			return fosite.ErrInvalidGrant.WithHint("The device_code has already been used.")
		}
		if err := h.Storage.CreateAccessTokenSession(ctx, accessSignature, requester.Sanitize([]string{})); err != nil {
			return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
		}
		if refreshSignature != "" {
			if err := h.Storage.CreateRefreshTokenSession(ctx, refreshSignature, requester.Sanitize([]string{})); err != nil {
				return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.Devices.RecordConsumed(ctx, d)

	responder.SetAccessToken(access)
	responder.SetTokenType("bearer")
	atLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	if exp := requester.GetSession().GetExpiresAt(fosite.AccessToken); !exp.IsZero() {
		responder.SetExpiresIn(time.Duration(exp.UnixNano() - h.now().UnixNano()))
	} else {
		responder.SetExpiresIn(atLifespan)
	}
	responder.SetScopes(requester.GetGrantedScopes())
	if refresh != "" {
		responder.SetExtra("refresh_token", refresh)
	}

	if requester.GetGrantedScopes().Has("openid") {
		sess, ok := requester.GetSession().(openid.Session)
		if !ok {
			return fosite.ErrServerError.WithHint("The session cannot carry an ID token.")
		}
		claims := sess.IDTokenClaims()
		claims.AccessTokenHash = h.IDTokens.GetAccessTokenHash(ctx, requester, responder)
		idLifespan := fosite.GetEffectiveLifespan(requester.GetClient(), fosite.GrantTypeAuthorizationCode, fosite.IDToken, h.Config.GetIDTokenLifespan(ctx))
		if err := h.IDTokens.IssueExplicitIDToken(ctx, idLifespan, requester, responder); err != nil {
			return err
		}
	}

	return nil
}

// canIssueRefreshToken follows fosite's authorization-code rule: one of the refresh
// scopes (offline, offline_access by default) must be granted, and the client must
// be allowed the refresh_token grant.
func (h *Handler) canIssueRefreshToken(ctx context.Context, requester fosite.AccessRequester) bool {
	scopes := h.Config.GetRefreshTokenScopes(ctx)
	if len(scopes) > 0 && !requester.GetGrantedScopes().HasOneOf(scopes...) {
		return false
	}
	return requester.GetClient().GetGrantTypes().Has("refresh_token")
}
