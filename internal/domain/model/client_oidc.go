package model

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// GrantTypeTokenExchange is the RFC 8693 grant type URN.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// ExchangeDefaultMaxTTL is the lifetime of an exchanged token when the client sets none.
	ExchangeDefaultMaxTTL = 300 * time.Second
	// ExchangeHardMaxTTL is the upper bound a client may configure for exchanged tokens.
	ExchangeHardMaxTTL = 3600 * time.Second
)

type OAuth2Client struct {
	ID                          string              `json:"client_id"`
	TenantID                    string              `json:"tenant_id"`
	Name                        string              `json:"name"`
	AppID                       string              `json:"app_id"`
	Secret                      string              `json:"client_secret"`
	RedirectURIs                []string            `json:"redirect_uris"`
	GrantTypes                  []string            `json:"grant_types"`
	ResponseTypes               []string            `json:"response_types"`
	ResponseModes               []string            `json:"response_modes"`
	Scopes                      []string            `json:"scopes"`
	Audience                    []string            `json:"audience"`
	Public                      bool                `json:"public"`
	TokenEndpointAuthMethod     string              `json:"token_endpoint_auth_method"`
	EnforcePKCE                 bool                `json:"enforce_pkce"`
	AllowedCORSOrigins          []string            `json:"allowed_cors_origins"`
	PostLogoutRedirectURIs      []string            `json:"post_logout_redirect_uris"`
	JSONWebKeys                 *jose.JSONWebKeySet `json:"-"`
	JwksURI                     string              `json:"jwks_uri,omitempty"`
	IDTokenEncryptedResponseAlg string              `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncryptedResponseEnc string              `json:"id_token_encrypted_response_enc,omitempty"`
	SkipConsent                 bool                `json:"skip_consent"`
	SubjectType                 string              `json:"subject_type"`
	BackchannelLogoutURI        string              `json:"backchannel_logout_uri"`
	AccessTokenLifespan         string              `json:"access_token_lifespan,omitempty"`
	IDTokenLifespan             string              `json:"id_token_lifespan,omitempty"`
	RefreshTokenLifespan        string              `json:"refresh_token_lifespan,omitempty"`
	ExchangeMaxTTL              string              `json:"exchange_max_ttl,omitempty"`
	ExchangeAllowedAudiences    []string            `json:"exchange_allowed_audiences"`
	AllowedSubjectTokenTypes    []string            `json:"allowed_subject_token_types"`
	TAPPolicy                   *TAPPolicy          `json:"tap_policy,omitempty"`
	CreatedAt                   time.Time           `json:"created_at"`
	UpdatedAt                   time.Time           `json:"updated_at,omitempty"`
}

func (c *OAuth2Client) Validate() error {
	if c.TenantID == "" {
		return errors.New("tenant_id is required")
	}

	c.EnforcePKCE = true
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

	if c.Public {
		if c.Secret != "" {
			return errors.New("public clients cannot have a client_secret")
		}
		if c.TokenEndpointAuthMethod != "none" {
			return errors.New("public clients must use 'none' as token_endpoint_auth_method")
		}
	} else {
		if c.Secret == "" {
			return errors.New("confidential clients must have a hashed secret")
		}
	}

	if len(c.RedirectURIs) == 0 {
		return errors.New("at least one redirect_uri is required")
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
			if c.TokenEndpointAuthMethod != "private_key_jwt" {
				return errors.New("tap_policy.enabled requires token_endpoint_auth_method 'private_key_jwt'")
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
