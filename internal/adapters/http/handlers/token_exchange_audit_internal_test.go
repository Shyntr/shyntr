package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func exchangeRequest(t *testing.T, form url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, r.ParseForm())
	return r
}

func TestExchangeAttempt_OnlyTokenExchangeRequests(t *testing.T) {
	assert.Nil(t, newExchangeAttempt(exchangeRequest(t, url.Values{"grant_type": {"client_credentials"}}), "tenant-a"))
	assert.Nil(t, newExchangeAttempt(httptest.NewRequest(http.MethodGet, "/", nil), "tenant-a"), "an unparsed request is never recorded")
	assert.NotNil(t, newExchangeAttempt(exchangeRequest(t, url.Values{"grant_type": {tokenexchange.GrantType}}), "tenant-a"))
}

// TestExchangeAttempt_Classification pins how an error becomes a reason, including
// INTERNAL_ERROR, which no HTTP-level test can trigger deterministically.
func TestExchangeAttempt_Classification(t *testing.T) {
	form := url.Values{
		"grant_type":         {tokenexchange.GrantType},
		"subject_token":      {"header.payload.signature-material"},
		"subject_token_type": {tokenexchange.TokenTypeAccessToken},
		"client_id":          {"claimed-client"},
	}
	a := newExchangeAttempt(exchangeRequest(t, form), "tenant-a")
	require.NotNil(t, a)

	authenticated := fosite.NewAccessRequest(model.NewJWTSession("", ""))
	authenticated.Client = &fosite.DefaultClient{ID: "real-client"}
	authenticated.SetRequestedAudience([]string{"https://api.example.test"})
	// fosite seeds every request with an empty &DefaultClient{} and keeps it when
	// authentication fails: the shape a real client-auth failure has.
	unauthenticated := fosite.NewAccessRequest(model.NewJWTSession("", ""))
	require.NotNil(t, unauthenticated.GetClient())
	require.Empty(t, unauthenticated.GetClient().GetID())

	tagged := fosite.ErrInvalidScope.WithWrap(&model.ExchangeRefusal{Reason: model.ExchangeReasonScopeInvalid, Subject: "alice"})
	row := a.refused(authenticated, tagged, false)
	assert.Equal(t, model.ExchangeRefused, row.Outcome)
	assert.Equal(t, model.ExchangeReasonScopeInvalid, row.Reason)
	assert.Equal(t, "alice", row.Subject)
	assert.Equal(t, "real-client", row.ClientID)
	assert.Equal(t, "tenant-a", row.TenantID)
	assert.Equal(t, "https://api.example.test", row.Audience)
	assert.Equal(t, tokenexchange.TokenTypeAccessToken, row.SubjectTokenType)

	row = a.refused(unauthenticated, fosite.ErrInvalidClient, false)
	assert.Equal(t, model.ExchangeReasonClientAuthFailed, row.Reason, "untagged error without an authenticated client")
	assert.Equal(t, "claimed-client", row.ClientID, "the claimed client is attributed")
	assert.Empty(t, row.Subject)

	row = a.refused(nil, fosite.ErrInvalidRequest, false)
	assert.Equal(t, model.ExchangeReasonClientAuthFailed, row.Reason, "no request object at all")

	row = a.refused(authenticated, fosite.ErrInvalidClient, true)
	assert.Equal(t, model.ExchangeReasonClientAuthFailed, row.Reason, "client not found in the route tenant")

	row = a.refused(authenticated, fosite.ErrServerError, false)
	assert.Equal(t, model.ExchangeReasonInternalError, row.Reason, "untagged error after authentication")

	bogus := fosite.ErrInvalidRequest.WithWrap(&model.ExchangeRefusal{Reason: "NOT_IN_VOCABULARY"})
	row = a.refused(authenticated, bogus, false)
	assert.Equal(t, model.ExchangeReasonInternalError, row.Reason, "a reason outside the vocabulary is never written")

	for _, r := range []*model.TokenExchangeAudit{a.refused(authenticated, tagged, false), a.refused(unauthenticated, fosite.ErrInvalidClient, false)} {
		for _, v := range []string{r.ClientID, r.Subject, r.Audience, r.SubjectTokenType, r.RequestID, string(r.Reason)} {
			assert.NotContains(t, v, "signature-material")
		}
	}
}

func TestExchangeAttempt_IssuedAndInputHygiene(t *testing.T) {
	form := url.Values{
		"grant_type":         {tokenexchange.GrantType},
		"subject_token_type": {"urn:attacker:" + strings.Repeat("x", 400)},
		"client_id":          {strings.Repeat("c", 400)},
	}
	a := newExchangeAttempt(exchangeRequest(t, form), "tenant-a")
	require.NotNil(t, a)

	refused := a.refused(nil, fosite.ErrInvalidClient, false)
	assert.Empty(t, refused.SubjectTokenType, "an unknown subject_token_type is not recorded")
	assert.Len(t, refused.ClientID, maxAuditField, "client-supplied values are bounded")

	session := model.NewJWTSession("alice", "")
	session.JWTClaims.JTI = "jti-123"
	exp := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	session.SetExpiresAt(fosite.AccessToken, exp)
	ar := fosite.NewAccessRequest(session)
	ar.Client = &fosite.DefaultClient{ID: "real-client"}
	ar.GrantAudience("https://api.example.test")

	row := a.issued(ar)
	assert.Equal(t, model.ExchangeIssued, row.Outcome)
	assert.Empty(t, row.Reason)
	assert.Equal(t, "alice", row.Subject)
	assert.Equal(t, "jti-123", row.IssuedJTI)
	require.NotNil(t, row.IssuedExp)
	assert.True(t, exp.Equal(*row.IssuedExp))
	assert.Equal(t, "https://api.example.test", row.Audience)
}

// TestBounded_KeepsAuditValuesStorable is the regression test for byte-slicing a
// multibyte rune at the limit: PostgreSQL rejects invalid UTF-8 (and NUL) in text
// columns, so one such value would silently drop the whole audit row.
func TestBounded_KeepsAuditValuesStorable(t *testing.T) {
	split := strings.Repeat("a", maxAuditField-1) + "é" // é straddles the limit
	for name, in := range map[string]string{
		"rune across the limit": split,
		"invalid byte":          "client\xff",
		"nul byte":              "client\x00id",
		"long multibyte":        strings.Repeat("ş", 300),
	} {
		out := bounded(in)
		assert.True(t, utf8.ValidString(out), "%s: result must be valid UTF-8", name)
		assert.NotContains(t, out, "\x00", "%s: no NUL", name)
		assert.LessOrEqual(t, len(out), maxAuditField, "%s: bounded in bytes", name)
	}
	assert.Equal(t, strings.Repeat("a", maxAuditField-1), bounded(split), "cut before the rune, not inside it")
	assert.Equal(t, "clientid", bounded("client\x00id"))
	assert.Equal(t, "alice", bounded("alice"), "ordinary values are unchanged")
}
