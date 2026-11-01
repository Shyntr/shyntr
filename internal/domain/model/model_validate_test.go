package model_test

import (
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// LDAPConnection.Validate()
// ---------------------------------------------------------------------------

func TestLDAPConnection_Validate(t *testing.T) {
	cases := []struct {
		name    string
		conn    model.LDAPConnection
		wantErr string
	}{
		{
			name: "happy path",
			conn: model.LDAPConnection{
				TenantID:  "tnt",
				ServerURL: "ldap://ldap.example.com:389",
				BaseDN:    "dc=example,dc=com",
			},
			wantErr: "",
		},
		{
			name:    "missing tenant_id",
			conn:    model.LDAPConnection{ServerURL: "ldap://ldap.example.com", BaseDN: "dc=example,dc=com"},
			wantErr: "tenant_id is required",
		},
		{
			name:    "missing server_url",
			conn:    model.LDAPConnection{TenantID: "tnt", BaseDN: "dc=example,dc=com"},
			wantErr: "server_url is required",
		},
		{
			name:    "missing base_dn",
			conn:    model.LDAPConnection{TenantID: "tnt", ServerURL: "ldap://ldap.example.com"},
			wantErr: "base_dn is required",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.conn.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// OIDCConnection.Validate()
// ---------------------------------------------------------------------------

func TestOIDCConnection_Validate(t *testing.T) {
	cases := []struct {
		name    string
		conn    model.OIDCConnection
		wantErr string
	}{
		{
			name: "happy path",
			conn: model.OIDCConnection{
				TenantID:  "tnt",
				IssuerURL: "https://idp.example.com",
				ClientID:  "client-1",
			},
			wantErr: "",
		},
		{
			name:    "missing tenant_id",
			conn:    model.OIDCConnection{IssuerURL: "https://idp.example.com", ClientID: "client-1"},
			wantErr: "tenant_id is required",
		},
		{
			name:    "missing issuer_url",
			conn:    model.OIDCConnection{TenantID: "tnt", ClientID: "client-1"},
			wantErr: "issuer_url is required",
		},
		{
			name:    "missing client_id",
			conn:    model.OIDCConnection{TenantID: "tnt", IssuerURL: "https://idp.example.com"},
			wantErr: "client_id is required for OIDC connections",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.conn.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// SAMLConnection.Validate()
// ---------------------------------------------------------------------------

func TestSAMLConnection_Validate(t *testing.T) {
	cases := []struct {
		name    string
		conn    model.SAMLConnection
		wantErr string
	}{
		{
			name: "happy path",
			conn: model.SAMLConnection{
				TenantID:        "tnt",
				IdpEntityID:     "https://idp.example.com",
				IdpSingleSignOn: "https://idp.example.com/sso",
				IdpCertificate:  "-----BEGIN CERTIFICATE-----",
			},
			wantErr: "",
		},
		{
			name: "missing tenant_id",
			conn: model.SAMLConnection{
				IdpEntityID:     "https://idp.example.com",
				IdpSingleSignOn: "https://idp.example.com/sso",
				IdpCertificate:  "cert",
			},
			wantErr: "tenant_id is required",
		},
		{
			name: "missing idp_entity_id",
			conn: model.SAMLConnection{
				TenantID:        "tnt",
				IdpSingleSignOn: "https://idp.example.com/sso",
				IdpCertificate:  "cert",
			},
			wantErr: "idp_entity_id is required",
		},
		{
			name: "missing idp_sso_url",
			conn: model.SAMLConnection{
				TenantID:       "tnt",
				IdpEntityID:    "https://idp.example.com",
				IdpCertificate: "cert",
			},
			wantErr: "idp_sso_url is required",
		},
		{
			name: "missing idp_certificate",
			conn: model.SAMLConnection{
				TenantID:        "tnt",
				IdpEntityID:     "https://idp.example.com",
				IdpSingleSignOn: "https://idp.example.com/sso",
			},
			wantErr: "idp_certificate is required",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.conn.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// OAuth2Client.Validate()
// ---------------------------------------------------------------------------

func TestOAuth2Client_Validate(t *testing.T) {
	cases := []struct {
		name    string
		client  model.OAuth2Client
		wantErr string
	}{
		{
			name: "happy path public client",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				Secret:                  "",
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "",
		},
		{
			name: "happy path confidential client",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  false,
				Secret:                  "hashed-secret",
				TokenEndpointAuthMethod: "client_secret_basic",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "",
		},
		{
			name: "missing tenant_id",
			client: model.OAuth2Client{
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "tenant_id is required",
		},
		{
			name: "prohibited grant type implicit",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"implicit"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "grant_type 'implicit' is prohibited in OAuth 2.1 standards",
		},
		{
			name: "prohibited response type token",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"token"},
			},
			wantErr: "response_type 'token' is prohibited in OAuth 2.1 standards. Only 'code' is permitted",
		},
		{
			name: "public client with secret",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				Secret:                  "should-not-be-set",
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "public clients cannot have a client_secret",
		},
		{
			name: "confidential client without secret",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  false,
				Secret:                  "",
				TokenEndpointAuthMethod: "client_secret_basic",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "confidential clients must have a hashed secret",
		},
		{
			name: "missing redirect_uris",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
			},
			wantErr: "at least one redirect_uri is required",
		},
		{
			name: "exchange_max_ttl above the hard bound",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
				ExchangeMaxTTL:          "2h",
			},
			wantErr: "exchange_max_ttl must be within (0, 1h0m0s]",
		},
		{
			name: "exchange_max_ttl not a duration",
			client: model.OAuth2Client{
				TenantID:                "tnt",
				Public:                  true,
				TokenEndpointAuthMethod: "none",
				RedirectURIs:            []string{"http://localhost/cb"},
				GrantTypes:              []string{"authorization_code"},
				ResponseTypes:           []string{"code"},
				ExchangeMaxTTL:          "five minutes",
			},
			wantErr: "exchange_max_ttl is not a valid duration: time: invalid duration \"five minutes\"",
		},
		{
			name: "exchange_allowed_audiences with an empty entry",
			client: model.OAuth2Client{
				TenantID:                 "tnt",
				Public:                   true,
				TokenEndpointAuthMethod:  "none",
				RedirectURIs:             []string{"http://localhost/cb"},
				GrantTypes:               []string{"authorization_code"},
				ResponseTypes:            []string{"code"},
				ExchangeAllowedAudiences: []string{"https://api.example.test", " "},
			},
			wantErr: "exchange_allowed_audiences must not contain empty values",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.client.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Tenant.Validate()
// ---------------------------------------------------------------------------

func TestTenant_Validate(t *testing.T) {
	cases := []struct {
		name    string
		tenant  model.Tenant
		wantErr string
	}{
		{
			name:    "happy path",
			tenant:  model.Tenant{Name: "my-tenant"},
			wantErr: "",
		},
		{
			name:    "missing name",
			tenant:  model.Tenant{},
			wantErr: "tenant name cannot be empty",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.tenant.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Scope.Validate()
// ---------------------------------------------------------------------------

func TestScope_Validate(t *testing.T) {
	cases := []struct {
		name    string
		scope   model.Scope
		wantErr string
	}{
		{
			name:    "happy path",
			scope:   model.Scope{TenantID: "tnt", Name: "openid"},
			wantErr: "",
		},
		{
			name:    "missing tenant_id",
			scope:   model.Scope{Name: "openid"},
			wantErr: "tenant_id is required",
		},
		{
			name:    "missing name",
			scope:   model.Scope{TenantID: "tnt"},
			wantErr: "scope name is required",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.scope.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Webhook.Validate()
// ---------------------------------------------------------------------------

func TestWebhook_Validate(t *testing.T) {
	cases := []struct {
		name    string
		wh      model.Webhook
		wantErr string
	}{
		{
			name: "happy path",
			wh: model.Webhook{
				Name:   "My Webhook",
				URL:    "https://hooks.example.com/event",
				Events: []string{"user.login"},
			},
			wantErr: "",
		},
		{
			name:    "missing name",
			wh:      model.Webhook{URL: "https://hooks.example.com/event", Events: []string{"user.login"}},
			wantErr: "webhook name is required",
		},
		{
			name:    "missing url",
			wh:      model.Webhook{Name: "hook", Events: []string{"user.login"}},
			wantErr: "webhook url is required",
		},
		{
			name:    "invalid url format",
			wh:      model.Webhook{Name: "hook", URL: "not-a-url", Events: []string{"user.login"}},
			wantErr: "invalid webhook url format",
		},
		{
			name:    "missing events",
			wh:      model.Webhook{Name: "hook", URL: "https://hooks.example.com/event"},
			wantErr: "at least one event must be subscribed to",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.wh.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// ---------------------------------------------------------------------------
// AuditLog.Validate()
// ---------------------------------------------------------------------------

func TestAuditLog_Validate(t *testing.T) {
	cases := []struct {
		name    string
		log     model.AuditLog
		wantErr string
	}{
		{
			name:    "happy path",
			log:     model.AuditLog{TenantID: "tnt", Action: "user.login"},
			wantErr: "",
		},
		{
			name:    "missing tenant_id",
			log:     model.AuditLog{Action: "user.login"},
			wantErr: "tenant_id is required for audit logs",
		},
		{
			name:    "missing action",
			log:     model.AuditLog{TenantID: "tnt"},
			wantErr: "action is required for audit logs",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.log.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

// TestOAuth2Client_Validate_NormalisesExchangeMaxTTL guards the reset path: an empty
// exchange_max_ttl must be persisted as the effective default, never as "", because
// the repository update skips zero-valued fields.
func TestOAuth2Client_Validate_NormalisesExchangeMaxTTL(t *testing.T) {
	base := func(ttl string) model.OAuth2Client {
		return model.OAuth2Client{
			TenantID:                "tnt",
			Public:                  true,
			TokenEndpointAuthMethod: "none",
			RedirectURIs:            []string{"http://localhost/cb"},
			GrantTypes:              []string{"authorization_code"},
			ResponseTypes:           []string{"code"},
			ExchangeMaxTTL:          ttl,
		}
	}

	c := base("")
	require.NoError(t, c.Validate())
	assert.Equal(t, model.ExchangeDefaultMaxTTL.String(), c.ExchangeMaxTTL)

	c = base("120s")
	require.NoError(t, c.Validate())
	assert.Equal(t, "2m0s", c.ExchangeMaxTTL)
	d, err := c.ExchangeMaxTTLDuration()
	require.NoError(t, err)
	assert.Equal(t, 120*time.Second, d)
}

// ---------------------------------------------------------------------------
// OAuth2Client.Validate(): client_kind (design study S3)
// ---------------------------------------------------------------------------

func workloadClient(mutate func(c *model.OAuth2Client)) model.OAuth2Client {
	c := model.OAuth2Client{
		TenantID:                "tnt",
		ClientKind:              model.ClientKindWorkload,
		TokenEndpointAuthMethod: "private_key_jwt",
		GrantTypes:              []string{"client_credentials", model.GrantTypeTokenExchange},
		JwksURI:                 "https://workload.example/jwks.json",
	}
	if mutate != nil {
		mutate(&c)
	}
	return c
}

func TestOAuth2Client_Validate_Workload(t *testing.T) {
	cases := []struct {
		name    string
		client  model.OAuth2Client
		wantErr string
	}{
		{name: "accepted without secret and redirect", client: workloadClient(nil)},
		{name: "accepted with inline jwks", client: workloadClient(func(c *model.OAuth2Client) {
			c.JwksURI = ""
			c.JSONWebKeys = &jose.JSONWebKeySet{}
		})},
		{name: "refused with a secret", client: workloadClient(func(c *model.OAuth2Client) { c.Secret = "hashed" }),
			wantErr: "workload clients cannot have a client_secret"},
		{name: "refused with a redirect uri", client: workloadClient(func(c *model.OAuth2Client) { c.RedirectURIs = []string{"http://x/cb"} }),
			wantErr: "workload clients cannot have redirect_uris"},
		{name: "refused with response_types", client: workloadClient(func(c *model.OAuth2Client) { c.ResponseTypes = []string{"code"} }),
			wantErr: "workload clients cannot have response_types"},
		{name: "refused with authorization_code", client: workloadClient(func(c *model.OAuth2Client) { c.GrantTypes = []string{"authorization_code"} }),
			wantErr: "workload clients may only use grant types client_credentials and " + model.GrantTypeTokenExchange},
		{name: "refused without grant types", client: workloadClient(func(c *model.OAuth2Client) { c.GrantTypes = nil }),
			wantErr: "workload clients must list at least one grant_type"},
		{name: "tls_client_auth refused without its metadata (S4)", client: workloadClient(func(c *model.OAuth2Client) { c.TokenEndpointAuthMethod = "tls_client_auth" }),
			wantErr: "tls_client_auth requires tls_client_auth_san_uri"},
		{name: "self_signed_tls_client_auth refused", client: workloadClient(func(c *model.OAuth2Client) { c.TokenEndpointAuthMethod = "self_signed_tls_client_auth" }),
			wantErr: "self_signed_tls_client_auth is not supported; use tls_client_auth with a trust anchor"},
		{name: "refused with client_secret_basic", client: workloadClient(func(c *model.OAuth2Client) { c.TokenEndpointAuthMethod = "client_secret_basic" }),
			wantErr: "workload clients must use token_endpoint_auth_method 'private_key_jwt' or 'tls_client_auth'"},
		{name: "refused without keys", client: workloadClient(func(c *model.OAuth2Client) { c.JwksURI = "" }),
			wantErr: "workload clients require a registered jwks or jwks_uri"},
		{name: "refused when public=true", client: workloadClient(func(c *model.OAuth2Client) { c.Public = true }),
			wantErr: "client_kind WORKLOAD requires public=false"},
		{name: "unknown kind refused", client: workloadClient(func(c *model.OAuth2Client) { c.ClientKind = "ROBOT" }),
			wantErr: `client_kind "ROBOT" is not one of CONFIDENTIAL, PUBLIC, WORKLOAD`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			err := tc.client.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.False(t, tc.client.EnforcePKCE, "PKCE is not applicable to a workload")
				assert.Equal(t, model.ClientKindWorkload, tc.client.ClientKind)
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.wantErr, err.Error())
			}
		})
	}
}

func TestOAuth2Client_Validate_KindNormalisation(t *testing.T) {
	pub := model.OAuth2Client{TenantID: "tnt", Public: true, TokenEndpointAuthMethod: "none",
		RedirectURIs: []string{"http://x/cb"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}}
	require.NoError(t, pub.Validate())
	assert.Equal(t, model.ClientKindPublic, pub.ClientKind, "legacy public=true derives PUBLIC")

	conf := model.OAuth2Client{TenantID: "tnt", Secret: "hashed", TokenEndpointAuthMethod: "client_secret_basic",
		RedirectURIs: []string{"http://x/cb"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}}
	require.NoError(t, conf.Validate())
	assert.Equal(t, model.ClientKindConfidential, conf.ClientKind, "legacy public=false derives CONFIDENTIAL")
	assert.True(t, conf.EnforcePKCE, "existing forcing untouched for non-workload kinds")

	contradiction := pub
	contradiction.ClientKind = model.ClientKindConfidential
	err := contradiction.Validate()
	require.Error(t, err)
	assert.Equal(t, "client_kind CONFIDENTIAL requires public=false", err.Error())

	contradiction2 := conf
	contradiction2.ClientKind = model.ClientKindPublic
	err = contradiction2.Validate()
	require.Error(t, err)
	assert.Equal(t, "client_kind PUBLIC requires public=true", err.Error())
}
