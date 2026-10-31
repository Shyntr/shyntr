package handlers

import (
	"context"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/ory/fosite"
)

// maxAuditField bounds every client-supplied value copied into an audit row.
const maxAuditField = 255

// exchangeAttempt collects what the token endpoint knows about one RFC 8693 attempt
// and turns it into exactly one audit row. It reads identifiers only: never the
// subject token, an assertion, a client secret, an error hint or a signature.
type exchangeAttempt struct {
	tenantID string
	form     map[string][]string
	r        *http.Request
}

// newExchangeAttempt returns nil unless the request is a token-exchange request. The
// form is read after fosite parsed it, so an unparseable or non-POST request (which
// carries no grant_type) is never recorded.
func newExchangeAttempt(r *http.Request, tenantID string) *exchangeAttempt {
	if r == nil || r.PostForm == nil {
		return nil
	}
	if strings.TrimSpace(r.PostForm.Get("grant_type")) != tokenexchange.GrantType {
		return nil
	}
	return &exchangeAttempt{tenantID: tenantID, form: r.PostForm, r: r}
}

func (a *exchangeAttempt) base(ar fosite.AccessRequester) *model.TokenExchangeAudit {
	entry := &model.TokenExchangeAudit{
		TenantID:         a.tenantID,
		SubjectTokenType: knownSubjectTokenType(a.formValue("subject_token_type")),
	}
	if ar != nil {
		entry.RequestID = bounded(ar.GetID())
		entry.ClientID = bounded(authenticatedClientID(ar))
		entry.Audience = bounded(strings.Join(ar.GetRequestedAudience(), " "))
	}
	if entry.ClientID == "" {
		entry.ClientID = bounded(a.claimedClientID())
	}
	return entry
}

// refused builds the row for a failed attempt. The reason comes from the error chain
// (every refusal path of the exchange handler tags one). An untagged error with no
// authenticated client is a client-authentication failure: fosite authenticates the
// client before it runs the grant handler and returns that error unchanged, leaving
// the request's placeholder client in place.
func (a *exchangeAttempt) refused(ar fosite.AccessRequester, err error, clientAuthFailed bool) *model.TokenExchangeAudit {
	entry := a.base(ar)
	entry.Outcome = model.ExchangeRefused

	if refusal, ok := model.RefusalOf(err); ok && refusal.Reason.IsValid() {
		entry.Reason = refusal.Reason
		entry.Subject = bounded(refusal.Subject)
		return entry
	}
	if clientAuthFailed || authenticatedClientID(ar) == "" {
		entry.Reason = model.ExchangeReasonClientAuthFailed
		return entry
	}
	entry.Reason = model.ExchangeReasonInternalError
	return entry
}

// issued builds the row for a successful attempt from the session the exchange
// handler populated: verified subject, pinned jti and expiry.
func (a *exchangeAttempt) issued(ar fosite.AccessRequester) *model.TokenExchangeAudit {
	entry := a.base(ar)
	entry.Outcome = model.ExchangeIssued
	entry.Audience = bounded(strings.Join(ar.GetGrantedAudience(), " "))
	if session, ok := ar.GetSession().(*model.JWTSession); ok && session != nil {
		entry.Subject = bounded(session.GetSubject())
		if session.JWTClaims != nil {
			entry.IssuedJTI = bounded(session.JWTClaims.JTI)
		}
		if exp := session.GetExpiresAt(fosite.AccessToken); !exp.IsZero() {
			exp = exp.UTC()
			entry.IssuedExp = &exp
		}
	}
	return entry
}

// authenticatedClientID is the id of the client fosite authenticated, or "". fosite
// seeds every request with an empty &DefaultClient{} and only replaces it when
// authentication succeeds, so a non-nil client with an empty id is unauthenticated.
func authenticatedClientID(ar fosite.AccessRequester) string {
	if ar == nil {
		return ""
	}
	client := ar.GetClient()
	if client == nil {
		return ""
	}
	return client.GetID()
}

func (a *exchangeAttempt) formValue(key string) string {
	if v := a.form[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// claimedClientID names the client an unauthenticated attempt claimed to be, from
// the client_id parameter or the Basic username. It is an identifier, recorded only
// so a failed authentication can be attributed; it is never trusted.
func (a *exchangeAttempt) claimedClientID() string {
	if id := a.formValue("client_id"); id != "" {
		return id
	}
	if user, _, ok := a.r.BasicAuth(); ok {
		return user
	}
	return ""
}

// knownSubjectTokenType keeps only the two accepted URNs: any other value is client
// input of unknown content and is not recorded.
func knownSubjectTokenType(v string) string {
	switch v {
	case tokenexchange.TokenTypeAccessToken, tokenexchange.TokenTypeJWT:
		return v
	default:
		return ""
	}
}

// bounded makes a value safe to store: invalid UTF-8 is replaced, NUL bytes are
// dropped (PostgreSQL text rejects both, which would lose the whole audit row), and
// the result is cut to at most maxAuditField bytes on a rune boundary.
func bounded(v string) string {
	v = strings.ToValidUTF8(v, "\uFFFD")
	v = strings.ReplaceAll(v, "\x00", "")
	if len(v) <= maxAuditField {
		return v
	}
	cut := maxAuditField
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut]
}

// recordExchange is a nil-safe helper for the Token handler.
func (h *OAuth2Handler) recordExchange(ctx context.Context, entry *model.TokenExchangeAudit) {
	if entry != nil && h.OAuth2SessionUse != nil {
		h.OAuth2SessionUse.RecordTokenExchange(ctx, entry)
	}
}
