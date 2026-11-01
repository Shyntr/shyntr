package model

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// ClientKind is the closed set of client shapes. It decides which validation rules
// apply; the legacy "public" boolean is kept for compatibility and must agree with it.
type ClientKind string

const (
	// ClientKindConfidential is a browser/server application with a client secret.
	ClientKindConfidential ClientKind = "CONFIDENTIAL"
	// ClientKindPublic is a secret-less user-agent client (PKCE, token_endpoint_auth_method none).
	ClientKindPublic ClientKind = "PUBLIC"
	// ClientKindWorkload is a machine client: no secret, no redirect URI, private_key_jwt only,
	// grant types restricted to client_credentials and token exchange (design study R3, S3).
	ClientKindWorkload ClientKind = "WORKLOAD"
)

// IsValid reports whether k is one of the known kinds.
func (k ClientKind) IsValid() bool {
	switch k {
	case ClientKindConfidential, ClientKindPublic, ClientKindWorkload:
		return true
	}
	return false
}

// Grant types a WORKLOAD client may use.
var workloadAllowedGrantTypes = map[string]struct{}{
	"client_credentials":   {},
	GrantTypeTokenExchange: {},
}

const (
	// GrantTypeTokenExchange is the RFC 8693 grant type URN.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// ExchangeDefaultMaxTTL is the lifetime of an exchanged token when the client sets none.
	ExchangeDefaultMaxTTL = 300 * time.Second
	// ExchangeHardMaxTTL is the upper bound a client may configure for exchanged tokens.
	ExchangeHardMaxTTL = 3600 * time.Second
)

type OAuth2Client struct {
	ID                      string              `json:"client_id"`
	TenantID                string              `json:"tenant_id"`
	Name                    string              `json:"name"`
	AppID                   string              `json:"app_id"`
	Secret                  string              `json:"client_secret"`
	RedirectURIs            []string            `json:"redirect_uris"`
	GrantTypes              []string            `json:"grant_types"`
	ResponseTypes           []string            `json:"response_types"`
	ResponseModes           []string            `json:"response_modes"`
	Scopes                  []string            `json:"scopes"`
	Audience                []string            `json:"audience"`
	Public                  bool                `json:"public"`
	ClientKind              ClientKind          `json:"client_kind"`
	TokenEndpointAuthMethod string              `json:"token_endpoint_auth_method"`
	EnforcePKCE             bool                `json:"enforce_pkce"`
	AllowedCORSOrigins      []string            `json:"allowed_cors_origins"`
	PostLogoutRedirectURIs  []string            `json:"post_logout_redirect_uris"`
	JSONWebKeys             *jose.JSONWebKeySet `json:"-"`
	JwksURI                 string              `json:"jwks_uri,omitempty"`
	// TLSClientAuthSANURI is the exact URI SAN a tls_client_auth client presents
	// (RFC 8705 §2.1.2); TLSClientTrustAnchor is the PEM of the CA certificate(s) its
	// certificate must chain to. Both are restrict-only and used by tls_client_auth
	// only (slice S4).
	TLSClientAuthSANURI  string `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientTrustAnchor string `json:"tls_client_trust_anchor,omitempty"`
	// TLSClientTrustBundleURI is the https URL of a SPIFFE trust bundle endpoint
	// (https_web profile), the refreshable alternative to TLSClientTrustAnchor;
	// TLSClientTrustDomain is the SPIFFE trust domain the bundle and the registered
	// SAN belong to (slice S5). Exactly one of the anchor and the bundle URI is set.
	TLSClientTrustBundleURI     string     `json:"tls_client_trust_bundle_uri,omitempty"`
	TLSClientTrustDomain        string     `json:"tls_client_trust_domain,omitempty"`
	IDTokenEncryptedResponseAlg string     `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncryptedResponseEnc string     `json:"id_token_encrypted_response_enc,omitempty"`
	SkipConsent                 bool       `json:"skip_consent"`
	SubjectType                 string     `json:"subject_type"`
	BackchannelLogoutURI        string     `json:"backchannel_logout_uri"`
	AccessTokenLifespan         string     `json:"access_token_lifespan,omitempty"`
	IDTokenLifespan             string     `json:"id_token_lifespan,omitempty"`
	RefreshTokenLifespan        string     `json:"refresh_token_lifespan,omitempty"`
	ExchangeMaxTTL              string     `json:"exchange_max_ttl,omitempty"`
	ExchangeAllowedAudiences    []string   `json:"exchange_allowed_audiences"`
	AllowedSubjectTokenTypes    []string   `json:"allowed_subject_token_types"`
	TAPPolicy                   *TAPPolicy `json:"tap_policy,omitempty"`
	CreatedAt                   time.Time  `json:"created_at"`
	UpdatedAt                   time.Time  `json:"updated_at,omitempty"`
}

// normaliseKind derives client_kind for rows and requests that predate the field and
// refuses a kind that contradicts the legacy "public" boolean.
func (c *OAuth2Client) normaliseKind() error {
	if c.ClientKind == "" {
		if c.Public {
			c.ClientKind = ClientKindPublic
		} else {
			c.ClientKind = ClientKindConfidential
		}
	}
	if !c.ClientKind.IsValid() {
		return fmt.Errorf("client_kind %q is not one of CONFIDENTIAL, PUBLIC, WORKLOAD", c.ClientKind)
	}
	switch c.ClientKind {
	case ClientKindPublic:
		if !c.Public {
			return errors.New("client_kind PUBLIC requires public=true")
		}
	case ClientKindConfidential, ClientKindWorkload:
		if c.Public {
			return fmt.Errorf("client_kind %s requires public=false", c.ClientKind)
		}
	}
	return nil
}

// usesRedirectFlow reports whether the client uses the authorization-code flow:
// it lists authorization_code, or lists no grant at all (the use case defaults an
// empty list to authorization_code and refresh_token).
func (c *OAuth2Client) usesRedirectFlow() bool {
	if len(c.GrantTypes) == 0 {
		return true
	}
	for _, gt := range c.GrantTypes {
		if gt == "authorization_code" {
			return true
		}
	}
	return false
}

// IsWorkload reports whether the client is a machine (WORKLOAD) client.
func (c *OAuth2Client) IsWorkload() bool { return c.ClientKind == ClientKindWorkload }

func (c *OAuth2Client) Validate() error {
	if c.TenantID == "" {
		return errors.New("tenant_id is required")
	}

	if err := c.normaliseKind(); err != nil {
		return err
	}

	for _, gt := range c.GrantTypes {
		if gt == "implicit" || gt == "password" {
			return errors.New("grant_type '" + gt + "' is prohibited in OAuth 2.1 standards")
		}
	}

	for _, rt := range c.ResponseTypes {
		if rt != "code" {
			return errors.New("response_type '" + rt + "' is prohibited in OAuth 2.1 standards. Only 'code' is permitted")
		}
	}

	if c.TokenEndpointAuthMethod == TokenEndpointAuthSelfSignedTLSClient {
		return errors.New("self_signed_tls_client_auth is not supported; use tls_client_auth with a trust anchor")
	}
	if c.UsesTLSClientAuth() {
		if err := c.validateTLSClientAuth(); err != nil {
			return err
		}
	} else {
		// The method decides: a client that does not use tls_client_auth keeps no
		// TLS metadata, so a method change clears it.
		c.clearTLSClientAuth()
	}

	if c.ClientKind == ClientKindWorkload {
		if err := c.validateWorkload(); err != nil {
			return err
		}
	} else {
		c.EnforcePKCE = true
		if c.Public {
			if c.Secret != "" {
				return errors.New("public clients cannot have a client_secret")
			}
			if c.TokenEndpointAuthMethod != "none" {
				return errors.New("public clients must use 'none' as token_endpoint_auth_method")
			}
		} else if !c.UsesTLSClientAuth() {
			if c.Secret == "" {
				return errors.New("confidential clients must have a hashed secret")
			}
		}

		// A redirect URI is a property of the authorization-code flow. A client that
		// lists only grants without a redirect (the RFC 8628 device grant, refresh)
		// needs none.
		if c.usesRedirectFlow() && len(c.RedirectURIs) == 0 {
			return errors.New("at least one redirect_uri is required")
		}
	}

	ttl, err := c.ExchangeMaxTTLDuration()
	if err != nil {
		return err
	}
	// Store the effective value, never the empty string: the repository updates with
	// GORM's zero-value-skipping Updates, so an explicit reset to the default would
	// otherwise leave the previous value in place.
	c.ExchangeMaxTTL = ttl.String()
	for _, aud := range c.ExchangeAllowedAudiences {
		if strings.TrimSpace(aud) == "" {
			return errors.New("exchange_allowed_audiences must not contain empty values")
		}
	}

	if len(c.AllowedSubjectTokenTypes) == 0 {
		// Default keeps the pre-TAP behaviour: only Shyntr-issued access tokens.
		c.AllowedSubjectTokenTypes = []string{TokenTypeAccessToken}
	}
	for _, tt := range c.AllowedSubjectTokenTypes {
		if tt != TokenTypeAccessToken && tt != TokenTypeJWT {
			return fmt.Errorf("allowed_subject_token_types: %q is not supported", tt)
		}
	}

	if c.TAPPolicy != nil {
		if err := c.TAPPolicy.Validate(); err != nil {
			return err
		}
		if c.TAPPolicy.Enabled {
			if c.TokenEndpointAuthMethod != "private_key_jwt" && !c.UsesTLSClientAuth() {
				return errors.New("tap_policy.enabled requires token_endpoint_auth_method 'private_key_jwt' or 'tls_client_auth'")
			}
			if c.JSONWebKeys == nil && strings.TrimSpace(c.JwksURI) == "" {
				return errors.New("tap_policy.enabled requires a registered jwks or jwks_uri")
			}
			if !c.AllowsSubjectTokenType(TokenTypeJWT) {
				return errors.New("tap_policy.enabled requires allowed_subject_token_types to include " + TokenTypeJWT)
			}
		}
	}

	return nil
}

// validateWorkload applies the WORKLOAD rules: an explicit kind, never optional fields
// on the other kinds (design study R3).
func (c *OAuth2Client) validateWorkload() error {
	if c.Secret != "" {
		return errors.New("workload clients cannot have a client_secret")
	}
	if len(c.RedirectURIs) != 0 {
		return errors.New("workload clients cannot have redirect_uris")
	}
	if len(c.ResponseTypes) != 0 {
		return errors.New("workload clients cannot have response_types")
	}
	if len(c.GrantTypes) == 0 {
		return errors.New("workload clients must list at least one grant_type")
	}
	for _, gt := range c.GrantTypes {
		if _, ok := workloadAllowedGrantTypes[gt]; !ok {
			return fmt.Errorf("workload clients may only use grant types client_credentials and %s", GrantTypeTokenExchange)
		}
	}
	switch c.TokenEndpointAuthMethod {
	case "private_key_jwt":
		if c.JSONWebKeys == nil && strings.TrimSpace(c.JwksURI) == "" {
			return errors.New("workload clients require a registered jwks or jwks_uri")
		}
	case TokenEndpointAuthTLSClient:
		// validated above: SAN URI and trust anchor; a jwks is needed only for TAP.
	default:
		return errors.New("workload clients must use token_endpoint_auth_method 'private_key_jwt' or 'tls_client_auth'")
	}
	// PKCE is a user-agent concern; it is not applicable to a workload.
	c.EnforcePKCE = false
	return nil
}

// AllowsSubjectTokenType reports whether tokenType may be presented as subject_token.
func (c *OAuth2Client) AllowsSubjectTokenType(tokenType string) bool {
	types := c.AllowedSubjectTokenTypes
	if len(types) == 0 {
		types = []string{TokenTypeAccessToken}
	}
	for _, tt := range types {
		if tt == tokenType {
			return true
		}
	}
	return false
}

// TAPEnabled reports whether the client may present its own JWT as subject_token.
func (c *OAuth2Client) TAPEnabled() bool {
	return c.TAPPolicy != nil && c.TAPPolicy.Enabled
}

// ExchangeMaxTTLDuration returns the configured lifetime for exchanged tokens, or
// ExchangeDefaultMaxTTL when unset. It is bounded by ExchangeHardMaxTTL.
func (c *OAuth2Client) ExchangeMaxTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(c.ExchangeMaxTTL) == "" {
		return ExchangeDefaultMaxTTL, nil
	}
	d, err := time.ParseDuration(c.ExchangeMaxTTL)
	if err != nil {
		return 0, fmt.Errorf("exchange_max_ttl is not a valid duration: %w", err)
	}
	if d <= 0 || d > ExchangeHardMaxTTL {
		return 0, fmt.Errorf("exchange_max_ttl must be within (0, %s]", ExchangeHardMaxTTL)
	}
	return d, nil
}
