package model

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// Subject token types accepted by the RFC 8693 grant (RFC 8693 §3).
const (
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"
)

// TAP assertion age bounds.
const (
	TAPDefaultMaxAssertionAge = 300 * time.Second
	TAPHardMaxAssertionAge    = 600 * time.Second
)

// TAPReason is a closed vocabulary of refusal reasons produced by the trusted
// asserting party verifier. It exists for the exchange audit (S7) and never
// travels with token material.
type TAPReason string

const (
	TAPKeyNotFound      TAPReason = "TAP_KEY_NOT_FOUND"
	TAPAlgRefused       TAPReason = "TAP_ALG_REFUSED"
	TAPSignatureInvalid TAPReason = "TAP_SIGNATURE_INVALID"
	TAPIssuerMismatch   TAPReason = "TAP_ISSUER_MISMATCH"
	TAPAudienceMismatch TAPReason = "TAP_AUDIENCE_MISMATCH"
	TAPExpired          TAPReason = "TAP_EXPIRED"
	TAPTooOld           TAPReason = "TAP_TOO_OLD"
	TAPNotYetValid      TAPReason = "TAP_NOT_YET_VALID"
	TAPJTIMissing       TAPReason = "TAP_JTI_MISSING"
	TAPJTIReplayed      TAPReason = "TAP_JTI_REPLAYED"
	TAPSubjectRefused   TAPReason = "TAP_SUBJECT_REFUSED"
	TAPTypRefused       TAPReason = "TAP_TYP_REFUSED"
	// TAPReplayStoreUnavailable: the replay store could not be read or written. The
	// assertion is refused (fail-closed), but it is not recorded as a replay.
	TAPReplayStoreUnavailable TAPReason = "TAP_REPLAY_STORE_UNAVAILABLE"
)

// tapReservedClaims can never be passthrough claims: they are either set by
// Shyntr on the issued token or carry protocol meaning.
var tapReservedClaims = map[string]struct{}{
	"iss": {}, "sub": {}, "aud": {}, "exp": {}, "nbf": {}, "iat": {}, "jti": {},
	"act": {}, "scope": {}, "scp": {}, "client_id": {}, "tenant_id": {}, "typ": {}, "cnf": {},
}

// IsTAPReservedClaim reports whether name may never be copied from an assertion.
func IsTAPReservedClaim(name string) bool {
	_, reserved := tapReservedClaims[name]
	return reserved
}

// TAPPolicy is the restrict-only policy under which a client may present a JWT it
// signed itself as subject_token (design study R4). Every field narrows; nothing
// here can widen what the assertion asserts.
type TAPPolicy struct {
	// Enabled lets the client act as a trusted asserting party.
	Enabled bool `json:"enabled"`
	// AllowedSubjectPatterns are glob patterns (`*` only) the assertion "sub" must
	// match. Empty refuses every subject.
	AllowedSubjectPatterns []string `json:"allowed_subject_patterns,omitempty"`
	// AllowedPassthroughClaims are the exact claim names copied verbatim from the
	// assertion to the issued token. Empty copies nothing.
	AllowedPassthroughClaims []string `json:"allowed_passthrough_claims,omitempty"`
	// MaxAssertionAge bounds now - iat; duration string, default 300s, max 600s.
	MaxAssertionAge string `json:"max_assertion_age,omitempty"`
}

// MaxAssertionAgeDuration returns the effective assertion age bound.
func (p *TAPPolicy) MaxAssertionAgeDuration() (time.Duration, error) {
	if p == nil || strings.TrimSpace(p.MaxAssertionAge) == "" {
		return TAPDefaultMaxAssertionAge, nil
	}
	d, err := time.ParseDuration(p.MaxAssertionAge)
	if err != nil {
		return 0, fmt.Errorf("tap_policy.max_assertion_age is not a valid duration: %w", err)
	}
	if d <= 0 || d > TAPHardMaxAssertionAge {
		return 0, fmt.Errorf("tap_policy.max_assertion_age must be within (0, %s]", TAPHardMaxAssertionAge)
	}
	return d, nil
}

// SubjectAllowed reports whether sub matches at least one allowed pattern.
// Patterns use `*` as the only wildcard; `path.Match` is used with `/` having no
// special meaning for identifiers, so the match is done on a `/`-free copy.
func (p *TAPPolicy) SubjectAllowed(sub string) bool {
	if p == nil || sub == "" {
		return false
	}
	flat := strings.ReplaceAll(sub, "/", "\x00")
	for _, pattern := range p.AllowedSubjectPatterns {
		pat := strings.ReplaceAll(pattern, "/", "\x00")
		if ok, err := path.Match(pat, flat); err == nil && ok {
			return true
		}
	}
	return false
}

// PassthroughAllowed reports whether claim name may be copied from the assertion.
func (p *TAPPolicy) PassthroughAllowed(name string) bool {
	if p == nil || IsTAPReservedClaim(name) {
		return false
	}
	for _, allowed := range p.AllowedPassthroughClaims {
		if allowed == name {
			return true
		}
	}
	return false
}

// Validate checks the policy in isolation and normalises MaxAssertionAge to the
// effective value so a reset survives zero-value-skipping updates.
func (p *TAPPolicy) Validate() error {
	if p == nil {
		return nil
	}
	age, err := p.MaxAssertionAgeDuration()
	if err != nil {
		return err
	}
	p.MaxAssertionAge = age.String()

	for _, pattern := range p.AllowedSubjectPatterns {
		if strings.TrimSpace(pattern) == "" {
			return errors.New("tap_policy.allowed_subject_patterns must not contain empty values")
		}
		if strings.ContainsAny(pattern, "?[]\\") {
			return fmt.Errorf("tap_policy.allowed_subject_patterns: %q may only use '*' as a wildcard", pattern)
		}
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("tap_policy.allowed_subject_patterns: invalid pattern %q", pattern)
		}
	}
	for _, name := range p.AllowedPassthroughClaims {
		if strings.TrimSpace(name) == "" {
			return errors.New("tap_policy.allowed_passthrough_claims must not contain empty values")
		}
		if IsTAPReservedClaim(name) {
			return fmt.Errorf("tap_policy.allowed_passthrough_claims: %q is a reserved claim and cannot be passed through", name)
		}
	}
	return nil
}
