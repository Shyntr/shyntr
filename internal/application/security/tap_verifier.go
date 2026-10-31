package security

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TAPClockSkew is the default tolerance applied to exp, nbf and iat when
// TAPVerifier.ClockSkew is not set (CLOCK_SKEW, S7b).
const TAPClockSkew = 60 * time.Second

// tapAllowedAlgorithms is the closed set of signature algorithms a trusted asserting
// party may use. Symmetric algorithms and "none" are never accepted.
var tapAllowedAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256}

// TAPKeySource yields the asserting party's registered public keys.
type TAPKeySource interface {
	// SigningKeySet returns the client's JWKS: the registered document when present,
	// otherwise the one fetched from jwks_uri.
	SigningKeySet(ctx context.Context) (*jose.JSONWebKeySet, error)
}

// TAPJTIStore is the replay store, keyed by (tenant, client, jti): the tenant comes
// from the request context, the client is the authenticated client. Exists reports
// whether jti was seen for that client; Save records it until exp.
type TAPJTIStore interface {
	Exists(ctx context.Context, clientID, jti string) (bool, error)
	Save(ctx context.Context, clientID, jti string, exp time.Time) error
}

// TAPError is a refusal with a closed-vocabulary reason for the audit and a hint safe
// to return to the client. It never carries token material.
type TAPError struct {
	Reason model.TAPReason
	Hint   string
}

func (e *TAPError) Error() string { return string(e.Reason) + ": " + e.Hint }

// TAPAssertion is what the verifier keeps from an accepted assertion. Nothing else
// leaves the verifier.
type TAPAssertion struct {
	Subject     string
	Act         map[string]interface{}
	Scopes      []string
	Passthrough map[string]interface{}
	ExpiresAt   time.Time
}

// TAPVerifierInput binds one verification to one client and one token endpoint.
type TAPVerifierInput struct {
	ClientID         string
	TokenEndpointURL string
	Policy           *model.TAPPolicy
	Keys             TAPKeySource
}

// TAPVerifier verifies self-signed subject tokens presented by trusted asserting
// parties under a restrict-only policy (design study R4).
type TAPVerifier struct {
	JTIs TAPJTIStore
	Now  func() time.Time
	// ClockSkew is the tolerance applied to exp, nbf and iat; zero means TAPClockSkew.
	ClockSkew time.Duration
}

func (v *TAPVerifier) skew() time.Duration {
	if v.ClockSkew > 0 {
		return v.ClockSkew
	}
	return TAPClockSkew
}

func (v *TAPVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks raw against in and returns the accepted assertion or a *TAPError.
func (v *TAPVerifier) Verify(ctx context.Context, raw string, in TAPVerifierInput) (*TAPAssertion, error) {
	if in.Policy == nil || !in.Policy.Enabled {
		return nil, &TAPError{Reason: model.TAPSubjectRefused, Hint: "The client is not a trusted asserting party."}
	}

	parsed, err := jwt.ParseSigned(raw, tapAllowedAlgorithms)
	if err != nil {
		// go-jose refuses algorithms outside the allow-list at parse time ("none", HS*, ...).
		var algErr *jose.ErrUnexpectedSignatureAlgorithm
		if errors.As(err, &algErr) {
			return nil, &TAPError{Reason: model.TAPAlgRefused, Hint: "The assertion uses a signature algorithm that is not accepted (RS256, PS256 or ES256 required)."}
		}
		return nil, &TAPError{Reason: model.TAPSignatureInvalid, Hint: "The assertion is not a well-formed signed JWT."}
	}
	if len(parsed.Headers) != 1 {
		return nil, &TAPError{Reason: model.TAPSignatureInvalid, Hint: "The assertion must carry exactly one signature."}
	}
	header := parsed.Headers[0]

	if typ, ok := header.ExtraHeaders[jose.HeaderType].(string); ok && typ != "" && !strings.EqualFold(typ, "JWT") {
		return nil, &TAPError{Reason: model.TAPTypRefused, Hint: "The assertion 'typ' header must be 'JWT' when present."}
	}

	key, err := v.selectKey(ctx, in.Keys, header)
	if err != nil {
		return nil, err
	}

	claims := map[string]interface{}{}
	if err := parsed.Claims(key, &claims); err != nil {
		return nil, &TAPError{Reason: model.TAPSignatureInvalid, Hint: "The assertion signature does not verify against the client's registered key."}
	}

	now := v.now()

	if iss, _ := claims["iss"].(string); iss != in.ClientID {
		return nil, &TAPError{Reason: model.TAPIssuerMismatch, Hint: "The assertion 'iss' must equal the authenticated client_id."}
	}

	if !audienceIsExactly(claims["aud"], in.TokenEndpointURL) {
		return nil, &TAPError{Reason: model.TAPAudienceMismatch, Hint: "The assertion 'aud' must be exactly this tenant's token endpoint URL."}
	}

	exp, ok := numericDate(claims["exp"])
	if !ok {
		return nil, &TAPError{Reason: model.TAPExpired, Hint: "The assertion must carry an 'exp' claim."}
	}
	if !now.Before(exp.Add(v.skew())) {
		return nil, &TAPError{Reason: model.TAPExpired, Hint: "The assertion has expired."}
	}

	iat, ok := numericDate(claims["iat"])
	if !ok {
		return nil, &TAPError{Reason: model.TAPTooOld, Hint: "The assertion must carry an 'iat' claim."}
	}
	maxAge, err := in.Policy.MaxAssertionAgeDuration()
	if err != nil {
		maxAge = model.TAPDefaultMaxAssertionAge
	}
	if iat.After(now.Add(v.skew())) {
		return nil, &TAPError{Reason: model.TAPNotYetValid, Hint: "The assertion 'iat' is in the future."}
	}
	if now.Sub(iat) > maxAge+v.skew() {
		return nil, &TAPError{Reason: model.TAPTooOld, Hint: "The assertion is older than the client's maximum assertion age."}
	}

	if nbf, present := numericDate(claims["nbf"]); present && nbf.After(now.Add(v.skew())) {
		return nil, &TAPError{Reason: model.TAPNotYetValid, Hint: "The assertion is not yet valid ('nbf')."}
	}

	jti, _ := claims["jti"].(string)
	if strings.TrimSpace(jti) == "" {
		return nil, &TAPError{Reason: model.TAPJTIMissing, Hint: "The assertion must carry a 'jti' claim."}
	}

	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" || !in.Policy.SubjectAllowed(sub) {
		return nil, &TAPError{Reason: model.TAPSubjectRefused, Hint: "The assertion 'sub' is missing or not allowed by the client's policy."}
	}

	// Replay check last, so a refused assertion never consumes its jti.
	// Fail-closed either way; the reason tells a store outage from a replay so the
	// exchange audit does not record an outage as an attack.
	seen, err := v.JTIs.Exists(ctx, in.ClientID, jti)
	if err != nil {
		return nil, &TAPError{Reason: model.TAPReplayStoreUnavailable, Hint: "The assertion could not be checked for replay; try again later."}
	}
	if seen {
		return nil, &TAPError{Reason: model.TAPJTIReplayed, Hint: "The assertion 'jti' has already been used."}
	}
	if err := v.JTIs.Save(ctx, in.ClientID, jti, exp); err != nil {
		// The store refuses a second save of the same scoped jti, so a failed save
		// after a negative Exists is either a concurrent replay or an outage. Ask
		// again: a jti that is now present was used by the other request.
		if seenNow, existsErr := v.JTIs.Exists(ctx, in.ClientID, jti); existsErr == nil && seenNow {
			return nil, &TAPError{Reason: model.TAPJTIReplayed, Hint: "The assertion 'jti' has already been used."}
		}
		return nil, &TAPError{Reason: model.TAPReplayStoreUnavailable, Hint: "The assertion could not be checked for replay; try again later."}
	}

	out := &TAPAssertion{Subject: sub, ExpiresAt: exp, Scopes: ScopesFromClaims(claims), Passthrough: map[string]interface{}{}}
	if act, ok := claims["act"].(map[string]interface{}); ok && len(act) > 0 {
		out.Act = act
	}
	for name, value := range claims {
		if in.Policy.PassthroughAllowed(name) {
			out.Passthrough[name] = value
		}
	}
	return out, nil
}

// selectKey picks the registered key by "kid" and checks its algorithm against the
// header. A key without "alg" inherits the header's (already allow-listed) algorithm.
func (v *TAPVerifier) selectKey(ctx context.Context, keys TAPKeySource, header jose.Header) (interface{}, error) {
	if keys == nil {
		return nil, &TAPError{Reason: model.TAPKeyNotFound, Hint: "The client has no registered signing keys."}
	}
	set, err := keys.SigningKeySet(ctx)
	if err != nil || set == nil || len(set.Keys) == 0 {
		return nil, &TAPError{Reason: model.TAPKeyNotFound, Hint: "The client's registered signing keys could not be loaded."}
	}
	if header.KeyID == "" {
		return nil, &TAPError{Reason: model.TAPKeyNotFound, Hint: "The assertion header must carry a 'kid' naming one registered key."}
	}
	matches := set.Key(header.KeyID)
	if len(matches) != 1 {
		return nil, &TAPError{Reason: model.TAPKeyNotFound, Hint: "The assertion 'kid' does not name exactly one registered key."}
	}
	k := matches[0]
	if k.Use != "" && k.Use != "sig" {
		return nil, &TAPError{Reason: model.TAPKeyNotFound, Hint: "The registered key named by 'kid' is not a signing key."}
	}
	alg := k.Algorithm
	if alg == "" {
		alg = header.Algorithm
	}
	if alg != header.Algorithm || !algorithmAllowed(alg) {
		return nil, &TAPError{Reason: model.TAPAlgRefused, Hint: "The assertion algorithm does not match the registered key's algorithm or is not accepted."}
	}
	return k.Key, nil
}

func algorithmAllowed(alg string) bool {
	for _, a := range tapAllowedAlgorithms {
		if string(a) == alg {
			return true
		}
	}
	return false
}

// audienceIsExactly reports whether aud is the single value want, as a string or a
// one-element array.
func audienceIsExactly(aud interface{}, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []interface{}:
		if len(v) != 1 {
			return false
		}
		s, ok := v[0].(string)
		return ok && s == want
	case []string:
		return len(v) == 1 && v[0] == want
	default:
		return false
	}
}

// numericDate reads a JWT NumericDate claim.
func numericDate(v interface{}) (time.Time, bool) {
	switch n := v.(type) {
	case float64:
		return time.Unix(int64(n), 0), true
	case int64:
		return time.Unix(n, 0), true
	case int:
		return time.Unix(int64(n), 0), true
	case jwt.NumericDate:
		return n.Time(), true
	default:
		return time.Time{}, false
	}
}

// ScopesFromClaims reads the scope from the "scp" list or the space-separated
// "scope" string. Shared with the token-exchange handler.
func ScopesFromClaims(claims map[string]interface{}) []string {
	var out []string
	switch v := claims["scp"].(type) {
	case []interface{}:
		for _, s := range v {
			if str, ok := s.(string); ok && str != "" {
				out = append(out, str)
			}
		}
	case []string:
		out = append(out, v...)
	}
	if len(out) == 0 {
		if s, ok := claims["scope"].(string); ok && s != "" {
			out = append(out, strings.Fields(s)...)
		}
	}
	return out
}
