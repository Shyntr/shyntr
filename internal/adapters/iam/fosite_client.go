package iam

import (
	"encoding/json"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	josev3 "github.com/go-jose/go-jose/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/ory/fosite"
)

type ExtendedClient struct {
	*fosite.DefaultClient

	JSONWebKeys *jose.JSONWebKeySet `json:"jwks,omitempty"`

	JwksURI string `json:"jwks_uri,omitempty"`

	IDTokenEncryptedResponseAlg string `json:"id_token_encrypted_response_alg,omitempty"`

	IDTokenEncryptedResponseEnc string `json:"id_token_encrypted_response_enc,omitempty"`

	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`

	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`

	ResponseModes []fosite.ResponseModeType

	// ExchangeMaxTTL bounds the lifetime of tokens issued through the RFC 8693
	// token-exchange grant; zero means model.ExchangeDefaultMaxTTL.
	ExchangeMaxTTL time.Duration `json:"exchange_max_ttl,omitempty"`

	// ExchangeAllowedAudiences is the restrict-only audience allow-list for the
	// token-exchange grant; empty means the grant is refused for this client.
	ExchangeAllowedAudiences []string `json:"exchange_allowed_audiences,omitempty"`

	// AllowedSubjectTokenTypes is the per-client allow-list of subject_token_type
	// values; empty means model.TokenTypeAccessToken only.
	AllowedSubjectTokenTypes []string `json:"allowed_subject_token_types,omitempty"`

	// TAPPolicy is the trusted-asserting-party policy; nil or disabled means the
	// client may not present its own JWT as subject_token.
	TAPPolicy *model.TAPPolicy `json:"tap_policy,omitempty"`

	// ClientKind is CONFIDENTIAL, PUBLIC or WORKLOAD.
	ClientKind model.ClientKind `json:"client_kind,omitempty"`

	// TLSClientAuthSANURI and TLSClientTrustAnchor are the tls_client_auth metadata
	// (RFC 8705 §2.1, slice S4): the exact URI SAN and the PEM CA anchor.
	TLSClientAuthSANURI  string `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientTrustAnchor string `json:"tls_client_trust_anchor,omitempty"`
	// TLSClientTrustBundleURI and TLSClientTrustDomain select a SPIFFE trust bundle
	// as the anchor source instead of TLSClientTrustAnchor (slice S5).
	TLSClientTrustBundleURI string `json:"tls_client_trust_bundle_uri,omitempty"`
	TLSClientTrustDomain    string `json:"tls_client_trust_domain,omitempty"`
}

var _ fosite.Client = (*ExtendedClient)(nil)
var _ fosite.OpenIDConnectClient = (*ExtendedClient)(nil)

func (c *ExtendedClient) GetJSONWebKeys() *josev3.JSONWebKeySet {
	if c.JSONWebKeys == nil {
		return nil
	}

	b, err := json.Marshal(c.JSONWebKeys)
	if err != nil {
		return nil
	}

	var v3jwks josev3.JSONWebKeySet
	if err := json.Unmarshal(b, &v3jwks); err != nil {
		return nil
	}

	return &v3jwks
}

func (c *ExtendedClient) GetJSONWebKeysURI() string {
	return c.JwksURI
}

// clientAssertionAlgorithms is the closed set a client_assertion may be signed with.
var clientAssertionAlgorithms = map[string]struct{}{
	string(jose.RS256): {}, string(jose.PS256): {}, string(jose.ES256): {},
}

// GetTokenEndpointAuthSigningAlgorithm returns the algorithm fosite enforces on the
// private_key_jwt client_assertion. It is resolved from the client's *registered*
// signing keys, never from the assertion header: when every registered sig key
// carries the same allowed "alg" that value is used; otherwise (keys disagree, carry
// no alg, an alg outside RS256/PS256/ES256, or only jwks_uri is registered) the
// historical RS256 applies. Fosite then selects the verification key by kid.
func (c *ExtendedClient) GetTokenEndpointAuthSigningAlgorithm() string {
	if alg, ok := c.registeredSigningAlgorithm(); ok {
		return alg
	}
	return string(jose.RS256)
}

func (c *ExtendedClient) registeredSigningAlgorithm() (string, bool) {
	if c.JSONWebKeys == nil {
		return "", false
	}
	resolved := ""
	for _, k := range c.JSONWebKeys.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if _, allowed := clientAssertionAlgorithms[k.Algorithm]; !allowed {
			return "", false
		}
		if resolved != "" && resolved != k.Algorithm {
			return "", false
		}
		resolved = k.Algorithm
	}
	return resolved, resolved != ""
}

func (c *ExtendedClient) GetPostLogoutRedirectURIs() []string {
	return c.PostLogoutRedirectURIs
}

func (c *ExtendedClient) GetTokenEndpointAuthMethod() string {
	if c.TokenEndpointAuthMethod == "" {
		return "client_secret_basic"
	}
	return c.TokenEndpointAuthMethod
}

// GetExchangeMaxTTL returns the effective lifetime bound for exchanged tokens.
func (c *ExtendedClient) GetExchangeMaxTTL() time.Duration {
	if c.ExchangeMaxTTL <= 0 {
		return model.ExchangeDefaultMaxTTL
	}
	return c.ExchangeMaxTTL
}

// GetExchangeAllowedAudiences returns the audience allow-list for exchanged tokens.
func (c *ExtendedClient) GetExchangeAllowedAudiences() []string {
	return c.ExchangeAllowedAudiences
}

// AllowsSubjectTokenType reports whether tokenType may be presented as subject_token.
func (c *ExtendedClient) AllowsSubjectTokenType(tokenType string) bool {
	types := c.AllowedSubjectTokenTypes
	if len(types) == 0 {
		types = []string{model.TokenTypeAccessToken}
	}
	for _, tt := range types {
		if tt == tokenType {
			return true
		}
	}
	return false
}

// GetTAPPolicy returns the trusted-asserting-party policy, nil when none is set.
func (c *ExtendedClient) GetTAPPolicy() *model.TAPPolicy {
	return c.TAPPolicy
}

// GetSigningJSONWebKeys returns the client's registered JWKS (go-jose v4), if any.
func (c *ExtendedClient) GetSigningJSONWebKeys() *jose.JSONWebKeySet {
	return c.JSONWebKeys
}

func (c *ExtendedClient) GetResponseModes() []fosite.ResponseModeType {
	if len(c.ResponseModes) == 0 {
		return []fosite.ResponseModeType{
			fosite.ResponseModeQuery,
			fosite.ResponseModeFragment,
			fosite.ResponseModeFormPost,
		}
	}
	return c.ResponseModes
}

func (c *ExtendedClient) GetRequestURIs() []string {
	return nil
}

func (c *ExtendedClient) GetRequestObjectSigningAlgorithm() string {
	return "RS256"
}

func toResponseModeTypes(modes []string) []fosite.ResponseModeType {
	result := make([]fosite.ResponseModeType, len(modes))
	for i, m := range modes {
		result[i] = fosite.ResponseModeType(m)
	}
	return result
}

func ToFositeClient(c *model.OAuth2Client) fosite.Client {
	exchangeTTL, err := c.ExchangeMaxTTLDuration()
	if err != nil {
		// Validate() rejects invalid values at write time; fall back to the default
		// rather than widening the bound for a row that predates validation.
		exchangeTTL = model.ExchangeDefaultMaxTTL
	}
	return &ExtendedClient{
		DefaultClient: &fosite.DefaultClient{
			ID:            c.ID,
			Secret:        []byte(c.Secret),
			RedirectURIs:  c.RedirectURIs,
			GrantTypes:    c.GrantTypes,
			ResponseTypes: c.ResponseTypes,
			Scopes:        c.Scopes,
			Audience:      c.Audience,
			Public:        c.Public,
		},
		JSONWebKeys:                 c.JSONWebKeys,
		JwksURI:                     c.JwksURI,
		TLSClientAuthSANURI:         c.TLSClientAuthSANURI,
		TLSClientTrustAnchor:        c.TLSClientTrustAnchor,
		TLSClientTrustBundleURI:     c.TLSClientTrustBundleURI,
		TLSClientTrustDomain:        c.TLSClientTrustDomain,
		IDTokenEncryptedResponseAlg: c.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc: c.IDTokenEncryptedResponseEnc,
		PostLogoutRedirectURIs:      c.PostLogoutRedirectURIs,
		TokenEndpointAuthMethod:     c.TokenEndpointAuthMethod,
		ResponseModes:               toResponseModeTypes(c.ResponseModes),
		ExchangeMaxTTL:              exchangeTTL,
		ExchangeAllowedAudiences:    c.ExchangeAllowedAudiences,
		AllowedSubjectTokenTypes:    c.AllowedSubjectTokenTypes,
		TAPPolicy:                   c.TAPPolicy,
		ClientKind:                  c.ClientKind,
	}
}
