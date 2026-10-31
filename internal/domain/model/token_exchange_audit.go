package model

import (
	"errors"
	"time"
)

// ExchangeOutcome is the result of one RFC 8693 token-exchange attempt.
type ExchangeOutcome string

const (
	ExchangeIssued  ExchangeOutcome = "ISSUED"
	ExchangeRefused ExchangeOutcome = "REFUSED"
)

// ExchangeReason is the closed vocabulary of token-exchange refusal reasons recorded
// by the exchange audit (design study R6). One value per distinct refusal path. A
// reason never carries token material.
type ExchangeReason string

const (
	ExchangeReasonGlobalRoute                   ExchangeReason = "GLOBAL_ROUTE"
	ExchangeReasonClientAuthFailed              ExchangeReason = "CLIENT_AUTH_FAILED"
	ExchangeReasonGrantNotAllowed               ExchangeReason = "GRANT_NOT_ALLOWED"
	ExchangeReasonPublicClient                  ExchangeReason = "PUBLIC_CLIENT"
	ExchangeReasonActorTokenUnsupported         ExchangeReason = "ACTOR_TOKEN_UNSUPPORTED"
	ExchangeReasonRequestedTokenTypeUnsupported ExchangeReason = "REQUESTED_TOKEN_TYPE_UNSUPPORTED"
	ExchangeReasonSubjectTokenMissing           ExchangeReason = "SUBJECT_TOKEN_MISSING"
	ExchangeReasonSubjectTokenTypeUnsupported   ExchangeReason = "SUBJECT_TOKEN_TYPE_UNSUPPORTED"
	ExchangeReasonSubjectTokenTypeNotAllowed    ExchangeReason = "SUBJECT_TOKEN_TYPE_NOT_ALLOWED"
	ExchangeReasonAudienceInvalid               ExchangeReason = "AUDIENCE_INVALID"
	ExchangeReasonAudienceNotAllowed            ExchangeReason = "AUDIENCE_NOT_ALLOWED"
	ExchangeReasonSubjectTokenInvalid           ExchangeReason = "SUBJECT_TOKEN_INVALID"
	ExchangeReasonSubjectTokenInactive          ExchangeReason = "SUBJECT_TOKEN_INACTIVE"
	ExchangeReasonScopeInvalid                  ExchangeReason = "SCOPE_INVALID"
	ExchangeReasonInternalError                 ExchangeReason = "INTERNAL_ERROR"

	// Trusted-asserting-party refusals (#67), carried over one-to-one from TAPReason.
	ExchangeReasonTAPKeyNotFound      = ExchangeReason(TAPKeyNotFound)
	ExchangeReasonTAPAlgRefused       = ExchangeReason(TAPAlgRefused)
	ExchangeReasonTAPSignatureInvalid = ExchangeReason(TAPSignatureInvalid)
	ExchangeReasonTAPIssuerMismatch   = ExchangeReason(TAPIssuerMismatch)
	ExchangeReasonTAPAudienceMismatch = ExchangeReason(TAPAudienceMismatch)
	ExchangeReasonTAPExpired          = ExchangeReason(TAPExpired)
	ExchangeReasonTAPTooOld           = ExchangeReason(TAPTooOld)
	ExchangeReasonTAPNotYetValid      = ExchangeReason(TAPNotYetValid)
	ExchangeReasonTAPJTIMissing       = ExchangeReason(TAPJTIMissing)
	ExchangeReasonTAPJTIReplayed      = ExchangeReason(TAPJTIReplayed)
	ExchangeReasonTAPSubjectRefused   = ExchangeReason(TAPSubjectRefused)
	ExchangeReasonTAPTypRefused       = ExchangeReason(TAPTypRefused)

	ExchangeReasonTAPReplayStoreUnavailable = ExchangeReason(TAPReplayStoreUnavailable)

	// ExchangeReasonRateLimited: the authenticated client exceeded the token-endpoint
	// limit (S7b); the request was not evaluated further.
	ExchangeReasonRateLimited ExchangeReason = "RATE_LIMITED"
)

var exchangeReasons = map[ExchangeReason]struct{}{
	ExchangeReasonGlobalRoute: {}, ExchangeReasonClientAuthFailed: {}, ExchangeReasonGrantNotAllowed: {},
	ExchangeReasonPublicClient: {}, ExchangeReasonActorTokenUnsupported: {},
	ExchangeReasonRequestedTokenTypeUnsupported: {}, ExchangeReasonSubjectTokenMissing: {},
	ExchangeReasonSubjectTokenTypeUnsupported: {}, ExchangeReasonSubjectTokenTypeNotAllowed: {},
	ExchangeReasonAudienceInvalid: {}, ExchangeReasonAudienceNotAllowed: {},
	ExchangeReasonSubjectTokenInvalid: {}, ExchangeReasonSubjectTokenInactive: {},
	ExchangeReasonScopeInvalid: {}, ExchangeReasonInternalError: {},
	ExchangeReasonTAPKeyNotFound: {}, ExchangeReasonTAPAlgRefused: {}, ExchangeReasonTAPSignatureInvalid: {},
	ExchangeReasonTAPIssuerMismatch: {}, ExchangeReasonTAPAudienceMismatch: {}, ExchangeReasonTAPExpired: {},
	ExchangeReasonTAPTooOld: {}, ExchangeReasonTAPNotYetValid: {}, ExchangeReasonTAPJTIMissing: {},
	ExchangeReasonTAPJTIReplayed: {}, ExchangeReasonTAPSubjectRefused: {}, ExchangeReasonTAPTypRefused: {},
	ExchangeReasonTAPReplayStoreUnavailable: {}, ExchangeReasonRateLimited: {},
}

// IsValid reports whether r belongs to the closed vocabulary.
func (r ExchangeReason) IsValid() bool {
	_, ok := exchangeReasons[r]
	return ok
}

// ExchangeReasons returns the whole vocabulary, for tests and documentation.
func ExchangeReasons() []ExchangeReason {
	out := make([]ExchangeReason, 0, len(exchangeReasons))
	for r := range exchangeReasons {
		out = append(out, r)
	}
	return out
}

// ExchangeRefusal is the error-chain marker every token-exchange refusal path carries.
// It holds the audit reason and, for refusals after the subject token was verified,
// the verified subject. Cause keeps an underlying error (e.g. the TAP verifier's)
// reachable through errors.As.
type ExchangeRefusal struct {
	Reason  ExchangeReason
	Subject string
	Cause   error
}

func (e *ExchangeRefusal) Error() string { return "token exchange refused: " + string(e.Reason) }

func (e *ExchangeRefusal) Unwrap() error { return e.Cause }

// RefusalOf extracts the refusal marker from an error chain.
func RefusalOf(err error) (*ExchangeRefusal, bool) {
	var refusal *ExchangeRefusal
	if errors.As(err, &refusal) {
		return refusal, true
	}
	return nil, false
}

// TokenExchangeAudit is one row of the token-exchange audit: exactly one per
// attempt that reaches the token endpoint. It never holds token material — no
// tokens, assertions, signatures, hints or client secrets.
type TokenExchangeAudit struct {
	ID               string
	TenantID         string
	RequestID        string
	ClientID         string
	Subject          string // verified "sub"; empty on refusal before verification
	Audience         string
	SubjectTokenType string // one of the two accepted URNs, otherwise empty
	Outcome          ExchangeOutcome
	Reason           ExchangeReason // empty on ISSUED
	IssuedJTI        string         // ISSUED only
	IssuedExp        *time.Time     // ISSUED only
	CreatedAt        time.Time
}
