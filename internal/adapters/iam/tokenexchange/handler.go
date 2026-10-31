// Package tokenexchange implements the RFC 8693 OAuth 2.0 Token Exchange grant as a
// fosite TokenEndpointHandler, with delegation semantics only (RFC 8693 §4.1).
//
// Subject tokens (design study S1/S2): a JWT access token issued by the same tenant,
// or, for a client with TAP enabled, a JWT the client signed itself under a
// restrict-only policy. The issued token is a short-lived, single-audience JWT access
// token whose "act" claim names the authenticated client and nests any "act" the
// subject token already carried. Shyntr never interprets the chain or the claims.
package tokenexchange

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"net/http"
	"strings"
	"time"

	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/tenant"
	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
	fositejwt "github.com/ory/fosite/token/jwt"
)

const (
	// GrantType is the RFC 8693 grant type URN.
	GrantType = model.GrantTypeTokenExchange

	// TokenTypeAccessToken and TokenTypeJWT are the token type URNs accepted as
	// subject_token_type and requested_token_type.
	TokenTypeAccessToken = model.TokenTypeAccessToken
	TokenTypeJWT         = model.TokenTypeJWT

	paramSubjectToken       = "subject_token"
	paramSubjectTokenType   = "subject_token_type"
	paramActorToken         = "actor_token"
	paramActorTokenType     = "actor_token_type"
	paramRequestedTokenType = "requested_token_type"
	paramAudience           = "audience"

	claimAct = "act"
)

// ErrInvalidTarget is RFC 8693 §2.2.2 "invalid_target": the requested audience is
// not one the authenticated client may obtain tokens for.
var ErrInvalidTarget = &fosite.RFC6749Error{
	ErrorField:       "invalid_target",
	DescriptionField: "The requested audience or target is invalid, unknown, or not allowed for this client.",
	CodeField:        http.StatusBadRequest,
}

// ExchangePolicyClient is the restrict-only per-client policy the handler consults.
// *iam.ExtendedClient implements it.
type ExchangePolicyClient interface {
	fosite.Client
	GetExchangeMaxTTL() time.Duration
	GetExchangeAllowedAudiences() []string
	AllowsSubjectTokenType(tokenType string) bool
	GetTAPPolicy() *model.TAPPolicy
	GetSigningJSONWebKeys() *jose.JSONWebKeySet
	GetJSONWebKeysURI() string
}

// RemoteKeySetFetcher fetches a JWKS document by URI (the outbound JWKS cache).
type RemoteKeySetFetcher interface {
	GetKeySet(ctx context.Context, jwksURI string) (*jose.JSONWebKeySet, error)
}

// TenantRouteChecker reports whether the current request arrived on a tenant-scoped
// route (/t/:tenant_id/...). The grant is refused on the global route.
type TenantRouteChecker func(ctx context.Context) bool

// Handler is the token-exchange grant handler for one tenant.
type Handler struct {
	// Issuer is the tenant issuer; it is both the required "iss" of the subject
	// token and the "iss" of the issued token.
	Issuer string

	// Signer verifies the subject token. It is the same signer that issues the
	// tenant's JWT access tokens (iam.KidSigner), so only tokens signed by the
	// active key are accepted; see the design study, R1 carried residual.
	Signer fositejwt.Signer

	// Helper issues the access token through the tenant's JWT strategy and storage.
	Helper *oauth2.HandleHelper

	// IsTenantRoute tells global-route requests apart; nil means "always tenant route".
	IsTenantRoute TenantRouteChecker

	// TAP verifies self-signed subject tokens of trusted asserting parties (S2).
	TAP *security.TAPVerifier

	// RemoteKeys resolves a client's jwks_uri when it registered no inline JWKS.
	RemoteKeys RemoteKeySetFetcher
}

var _ fosite.TokenEndpointHandler = (*Handler)(nil)

// CanHandleTokenEndpointRequest implements fosite.TokenEndpointHandler.
func (h *Handler) CanHandleTokenEndpointRequest(_ context.Context, requester fosite.AccessRequester) bool {
	return requester.GetGrantTypes().ExactOne(GrantType)
}

// CanSkipClientAuth implements fosite.TokenEndpointHandler: the requesting client
// always authenticates.
func (h *Handler) CanSkipClientAuth(_ context.Context, _ fosite.AccessRequester) bool {
	return false
}

// HandleTokenEndpointRequest validates the exchange request and prepares the session
// of the token to issue. Every refusal is a distinct RFC 6749 error with a hint.
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return fosite.ErrUnknownRequest
	}

	if h.IsTenantRoute != nil && !h.IsTenantRoute(ctx) {
		return refusal(fosite.ErrUnsupportedGrantType.WithHint("The token-exchange grant is only available on tenant-scoped token endpoints (/t/{tenant_id}/oauth2/token)."), model.ExchangeReasonGlobalRoute)
	}

	client, ok := requester.GetClient().(ExchangePolicyClient)
	if !ok {
		return refusal(fosite.ErrServerError.WithHint("The client does not carry a token-exchange policy."), model.ExchangeReasonInternalError)
	}
	if !client.GetGrantTypes().Has(GrantType) {
		return refusal(fosite.ErrUnauthorizedClient.WithHint("The OAuth 2.0 Client is not allowed to use the token-exchange grant."), model.ExchangeReasonGrantNotAllowed)
	}
	if client.IsPublic() {
		// The issued token names the requester in "act"; an unauthenticated (public)
		// client cannot be a trustworthy actor.
		return refusal(fosite.ErrUnauthorizedClient.WithHint("Public clients cannot use the token-exchange grant; the actor must authenticate."), model.ExchangeReasonPublicClient)
	}

	form := requester.GetRequestForm()

	if form.Get(paramActorToken) != "" || form.Get(paramActorTokenType) != "" {
		return refusal(fosite.ErrInvalidRequest.WithHint("Parameter 'actor_token' is not supported by this token-exchange profile."), model.ExchangeReasonActorTokenUnsupported)
	}

	if rtt := form.Get(paramRequestedTokenType); rtt != "" && rtt != TokenTypeAccessToken && rtt != TokenTypeJWT {
		return refusal(fosite.ErrInvalidRequest.WithHintf("Parameter 'requested_token_type' must be '%s' or '%s'.", TokenTypeAccessToken, TokenTypeJWT), model.ExchangeReasonRequestedTokenTypeUnsupported)
	}

	subjectToken := form.Get(paramSubjectToken)
	subjectTokenType := form.Get(paramSubjectTokenType)
	if subjectToken == "" || subjectTokenType == "" {
		return refusal(fosite.ErrInvalidRequest.WithHint("Parameters 'subject_token' and 'subject_token_type' are required."), model.ExchangeReasonSubjectTokenMissing)
	}
	if subjectTokenType != TokenTypeAccessToken && subjectTokenType != TokenTypeJWT {
		return refusal(fosite.ErrInvalidRequest.WithHintf("Parameter 'subject_token_type' must be '%s' or '%s'.", TokenTypeAccessToken, TokenTypeJWT), model.ExchangeReasonSubjectTokenTypeUnsupported)
	}
	if !client.AllowsSubjectTokenType(subjectTokenType) {
		return refusal(fosite.ErrInvalidRequest.WithHint("The 'subject_token_type' is not allowed for this client."), model.ExchangeReasonSubjectTokenTypeNotAllowed)
	}

	audiences := requester.GetRequestedAudience()
	if len(audiences) != 1 || strings.TrimSpace(audiences[0]) == "" {
		return refusal(fosite.ErrInvalidRequest.WithHint("Parameter 'audience' is required and must carry exactly one value."), model.ExchangeReasonAudienceInvalid)
	}
	audience := audiences[0]
	if !contains(client.GetExchangeAllowedAudiences(), audience) {
		return refusal(ErrInvalidTarget.WithHint("The requested audience is not allowed for this client."), model.ExchangeReasonAudienceNotAllowed)
	}

	var subject *subjectClaims
	if subjectTokenType == TokenTypeJWT && client.GetTAPPolicy() != nil && client.GetTAPPolicy().Enabled {
		// Trusted asserting party: a JWT the client signed itself. It has no session row.
		var err error
		if subject, err = h.verifyTAPAssertion(ctx, client, subjectToken); err != nil {
			return err
		}
	} else {
		var err error
		if subject, err = h.verifySubjectToken(ctx, subjectToken); err != nil {
			return err
		}
		if err := h.requireActiveSubjectSession(ctx, subjectToken); err != nil {
			return err
		}
	}

	// Scope: never wider than both the subject token and the client allow-list.
	// A requested scope must be inside that intersection.
	allowed := intersect(subject.scopes, client.GetScopes())
	granted := allowed
	if requested := requester.GetRequestedScopes(); len(requested) > 0 {
		for _, s := range requested {
			if !contains(allowed, s) {
				return refusalFor(fosite.ErrInvalidScope.WithHintf("The requested scope '%s' is not within the subject token's scope and the client's allowed scopes.", s), model.ExchangeReasonScopeInvalid, subject.sub)
			}
		}
		granted = requested
	}

	session, ok := requester.GetSession().(*model.JWTSession)
	if !ok {
		return refusalFor(fosite.ErrServerError.WithHint("The token endpoint session is not a JWT session."), model.ExchangeReasonInternalError, subject.sub)
	}
	if session.DefaultSession == nil {
		session.DefaultSession = &openid.DefaultSession{}
	}
	if session.JWTClaims == nil || session.JWTClaims.Extra == nil {
		session.JWTClaims = &fositejwt.JWTClaims{Extra: make(map[string]interface{})}
	}

	// The route tenant is authoritative (security model §2.1); the subject token's
	// own tenant_id is never copied.
	tenantID, err := tenant.FromContext(ctx)
	if err != nil {
		return refusalFor(fosite.ErrServerError.WithHint("The tenant context is missing."), model.ExchangeReasonInternalError, subject.sub)
	}

	now := time.Now().UTC()
	ttl := client.GetExchangeMaxTTL()
	if ttl <= 0 || ttl > model.ExchangeHardMaxTTL {
		ttl = model.ExchangeDefaultMaxTTL
	}

	act := map[string]interface{}{"sub": client.GetID()}
	if subject.act != nil {
		// Delegation chain: the previous actor is nested, never flattened or dropped.
		act[claimAct] = subject.act
	}

	session.Subject = subject.sub
	session.JWTClaims.Issuer = h.Issuer
	session.JWTClaims.Subject = subject.sub
	// Pin the jti here: left empty, fosite mints one inside ToMapClaims and never
	// writes it back, so the exchange audit could not name the issued token.
	session.JWTClaims.JTI = uuid.New().String()
	session.JWTClaims.IssuedAt = now
	session.JWTClaims.NotBefore = now
	// Passthrough claims first, fixed claims after: an assertion can never overwrite
	// iss/sub/aud/act/client_id/tenant_id/scp. Reserved names are already refused by
	// TAPPolicy, this ordering is the second line.
	for name, value := range subject.passthrough {
		if !model.IsTAPReservedClaim(name) {
			session.JWTClaims.Extra[name] = value
		}
	}
	session.JWTClaims.Extra["client_id"] = client.GetID()
	session.JWTClaims.Extra[claimAct] = act
	session.JWTClaims.Extra["tenant_id"] = tenantID
	session.SetExpiresAt(fosite.AccessToken, now.Add(ttl))

	for _, s := range granted {
		requester.GrantScope(s)
	}
	requester.GrantAudience(audience)

	return nil
}

// PopulateTokenEndpointResponse issues the exchanged token (RFC 8693 §2.2.1).
func (h *Handler) PopulateTokenEndpointResponse(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, requester) {
		return fosite.ErrUnknownRequest
	}

	ttl := model.ExchangeDefaultMaxTTL
	if client, ok := requester.GetClient().(ExchangePolicyClient); ok {
		ttl = client.GetExchangeMaxTTL()
	}

	if err := h.Helper.IssueAccessToken(ctx, ttl, requester, responder); err != nil {
		return fosite.ErrServerError.WithWrap(&model.ExchangeRefusal{Reason: model.ExchangeReasonInternalError, Subject: requester.GetSession().GetSubject(), Cause: err})
	}

	responder.SetTokenType("Bearer")
	responder.SetExtra("issued_token_type", TokenTypeAccessToken)
	return nil
}

// subjectClaims is what the handler keeps from a verified subject token. Nothing
// else is copied into the issued token in this slice.
type subjectClaims struct {
	sub         string
	scopes      []string
	act         map[string]interface{}
	passthrough map[string]interface{}
}

// clientKeySource adapts a client's registered JWKS / jwks_uri to the verifier.
type clientKeySource struct {
	client ExchangePolicyClient
	remote RemoteKeySetFetcher
}

func (k clientKeySource) SigningKeySet(ctx context.Context) (*jose.JSONWebKeySet, error) {
	if set := k.client.GetSigningJSONWebKeys(); set != nil && len(set.Keys) > 0 {
		return set, nil
	}
	if uri := k.client.GetJSONWebKeysURI(); uri != "" && k.remote != nil {
		return k.remote.GetKeySet(ctx, uri)
	}
	return nil, nil
}

// verifyTAPAssertion runs the trusted-asserting-party verifier and maps its refusal
// to invalid_request with the verifier's hint. The reason token stays on the error
// chain for S7's audit; no token material is logged.
func (h *Handler) verifyTAPAssertion(ctx context.Context, client ExchangePolicyClient, raw string) (*subjectClaims, error) {
	if h.TAP == nil {
		return nil, refusal(fosite.ErrServerError.WithHint("Trusted asserting party verification is not configured."), model.ExchangeReasonInternalError)
	}
	assertion, err := h.TAP.Verify(ctx, raw, security.TAPVerifierInput{
		ClientID:         client.GetID(),
		TokenEndpointURL: h.Issuer + "/oauth2/token",
		Policy:           client.GetTAPPolicy(),
		Keys:             clientKeySource{client: client, remote: h.RemoteKeys},
	})
	if err != nil {
		var tapErr *security.TAPError
		if errors.As(err, &tapErr) {
			return nil, fosite.ErrInvalidRequest.WithHint(tapErr.Hint).WithWrap(&model.ExchangeRefusal{Reason: model.ExchangeReason(tapErr.Reason), Cause: tapErr})
		}
		return nil, refusal(fosite.ErrInvalidRequest.WithHint("The 'subject_token' assertion was refused."), model.ExchangeReasonSubjectTokenInvalid)
	}
	return &subjectClaims{
		sub:         assertion.Subject,
		scopes:      assertion.Scopes,
		act:         assertion.Act,
		passthrough: assertion.Passthrough,
	}, nil
}

func (h *Handler) verifySubjectToken(ctx context.Context, raw string) (*subjectClaims, error) {
	refuse := func(hint string) error {
		return refusal(fosite.ErrInvalidRequest.WithHint(hint), model.ExchangeReasonSubjectTokenInvalid)
	}

	token, err := h.Signer.Decode(ctx, raw)
	if err != nil {
		return nil, refuse("The 'subject_token' is not a valid JWT access token issued by this tenant (signature, expiry or structure check failed).")
	}

	if typ, _ := token.Header["typ"].(string); typ != model.AccessTokenJWTType {
		return nil, refuse("The 'subject_token' must be a JWT access token (typ at+jwt) issued by this tenant.")
	}

	claims := token.Claims
	if iss, _ := claims["iss"].(string); iss != h.Issuer {
		return nil, refuse("The 'subject_token' was not issued by this tenant's issuer.")
	}

	out := &subjectClaims{}
	if out.sub, _ = claims["sub"].(string); strings.TrimSpace(out.sub) == "" {
		return nil, refuse("The 'subject_token' carries no subject.")
	}
	out.scopes = security.ScopesFromClaims(claims)
	if act, ok := claims[claimAct].(map[string]interface{}); ok && len(act) > 0 {
		out.act = act
	}
	return out, nil
}

// requireActiveSubjectSession refuses a subject token whose stored session is gone or
// inactive. The JWT signature says nothing about revocation; the tenant-scoped session
// row does (FositeStore.RevokeAccessToken marks it inactive), and introspection already
// enforces it. The exchange must not become a way around /oauth2/revoke.
func (h *Handler) requireActiveSubjectSession(ctx context.Context, raw string) error {
	signature := h.Helper.AccessTokenStrategy.AccessTokenSignature(ctx, raw)
	if signature == "" {
		return refusal(fosite.ErrInvalidRequest.WithHint("The 'subject_token' has no verifiable signature."), model.ExchangeReasonSubjectTokenInvalid)
	}
	if _, err := h.Helper.AccessTokenStorage.GetAccessTokenSession(ctx, signature, model.NewJWTSession("", "")); err != nil {
		return refusal(fosite.ErrInvalidRequest.WithHint("The 'subject_token' is not an active token of this tenant (unknown, expired or revoked)."), model.ExchangeReasonSubjectTokenInactive)
	}
	return nil
}

// refusal tags a refusal with its audit reason (model.ExchangeReason); the reason
// rides the error chain to the token endpoint, which records the attempt.
func refusal(err *fosite.RFC6749Error, reason model.ExchangeReason) *fosite.RFC6749Error {
	return err.WithWrap(&model.ExchangeRefusal{Reason: reason})
}

// refusalFor is refusal for paths after the subject token was verified, so the audit
// row names the verified subject.
func refusalFor(err *fosite.RFC6749Error, reason model.ExchangeReason, subject string) *fosite.RFC6749Error {
	return err.WithWrap(&model.ExchangeRefusal{Reason: reason, Subject: subject})
}

func intersect(a, b []string) []string {
	set := make(map[string]struct{}, len(b))
	for _, s := range b {
		set[s] = struct{}{}
	}
	var out []string
	for _, s := range a {
		if _, ok := set[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
