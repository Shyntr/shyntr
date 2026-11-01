package model_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pemCert returns a self-signed certificate as PEM; isCA sets the CA basic constraint.
func pemCert(t *testing.T, isCA bool) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), key
}

func tlsWorkload(mutate func(c *model.OAuth2Client), anchor string) model.OAuth2Client {
	return workloadClient(func(c *model.OAuth2Client) {
		c.TokenEndpointAuthMethod = model.TokenEndpointAuthTLSClient
		c.JwksURI = ""
		c.TLSClientAuthSANURI = "spiffe://tnt/agent"
		c.TLSClientTrustAnchor = anchor
		if mutate != nil {
			mutate(c)
		}
	})
}

func TestOAuth2Client_Validate_TLSClientAuth(t *testing.T) {
	ca, _ := pemCert(t, true)
	ca2, _ := pemCert(t, true)
	leaf, leafKey := pemCert(t, false)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	privatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	accepted := map[string]model.OAuth2Client{
		"workload, no jwks":        tlsWorkload(nil, ca),
		"workload, two CA anchors": tlsWorkload(nil, ca+ca2),
		"confidential, no secret": {
			TenantID: "tnt", ClientKind: model.ClientKindConfidential, TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient,
			GrantTypes: []string{"client_credentials"}, RedirectURIs: []string{"https://app.example/cb"},
			TLSClientAuthSANURI: "spiffe://tnt/backend", TLSClientTrustAnchor: ca,
		},
		"workload with TAP and jwks": tlsWorkload(func(c *model.OAuth2Client) {
			c.JwksURI = "https://workload.example/jwks.json"
			c.AllowedSubjectTokenTypes = []string{model.TokenTypeJWT}
			c.TAPPolicy = &model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"user:*"}}
		}, ca),
	}
	for name, c := range accepted {
		t.Run("accepted: "+name, func(t *testing.T) {
			c := c
			require.NoError(t, c.Validate())
		})
	}

	refused := map[string]struct {
		client  model.OAuth2Client
		wantErr string
	}{
		"no SAN":                {tlsWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "" }, ca), "tls_client_auth requires tls_client_auth_san_uri"},
		"relative SAN":          {tlsWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "agent" }, ca), "tls_client_auth_san_uri must be an absolute URI"},
		"no anchor":             {tlsWorkload(nil, ""), "tls_client_auth requires tls_client_trust_anchor or tls_client_trust_bundle_uri"},
		"private key in anchor": {tlsWorkload(nil, ca+privatePEM), `tls_client_trust_anchor must contain CERTIFICATE blocks only, got "EC PRIVATE KEY"`},
		"leaf as anchor":        {tlsWorkload(nil, leaf), "tls_client_trust_anchor must contain CA certificates"},
		"not PEM":               {tlsWorkload(nil, "not a certificate"), "tls_client_trust_anchor must contain PEM certificates only"},
		"with a secret":         {tlsWorkload(func(c *model.OAuth2Client) { c.Secret = "hashed" }, ca), "tls_client_auth clients cannot have a client_secret: one authentication method per client"},
		"TAP without jwks": {tlsWorkload(func(c *model.OAuth2Client) {
			c.AllowedSubjectTokenTypes = []string{model.TokenTypeJWT}
			c.TAPPolicy = &model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"user:*"}}
		}, ca), "tap_policy.enabled requires a registered jwks or jwks_uri"},
	}
	for name, tc := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			c := tc.client
			err := c.Validate()
			require.Error(t, err)
			assert.Equal(t, tc.wantErr, err.Error())
			assert.False(t, strings.Contains(err.Error(), "BEGIN"), "no PEM material in errors")
		})
	}
}

// bundleWorkload is a tls_client_auth workload whose anchors come from a SPIFFE
// trust bundle (slice S5).
func bundleWorkload(mutate func(c *model.OAuth2Client)) model.OAuth2Client {
	return tlsWorkload(func(c *model.OAuth2Client) {
		c.TLSClientAuthSANURI = "spiffe://prod.example.org/ns/agents/sa/agent-1"
		c.TLSClientTrustBundleURI = "https://bundle.example.org/prod.json"
		c.TLSClientTrustDomain = "prod.example.org"
		if mutate != nil {
			mutate(c)
		}
	}, "")
}

func TestOAuth2Client_Validate_TLSClientTrustBundle(t *testing.T) {
	ca, _ := pemCert(t, true)

	t.Run("accepted", func(t *testing.T) {
		c := bundleWorkload(nil)
		require.NoError(t, c.Validate())
		assert.True(t, c.UsesTLSClientTrustBundle())
	})
	t.Run("accepted: confidential", func(t *testing.T) {
		c := model.OAuth2Client{
			TenantID: "tnt", ClientKind: model.ClientKindConfidential, TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient,
			GrantTypes: []string{"client_credentials"}, RedirectURIs: []string{"https://app.example/cb"},
			TLSClientAuthSANURI: "spiffe://td/backend", TLSClientTrustBundleURI: "https://b.example/td.json", TLSClientTrustDomain: "td",
		}
		require.NoError(t, c.Validate())
	})

	refused := map[string]struct {
		client  model.OAuth2Client
		wantErr string
	}{
		"anchor and bundle": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustAnchor = ca }),
			"tls_client_auth takes exactly one of tls_client_trust_anchor and tls_client_trust_bundle_uri"},
		"http bundle URI": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustBundleURI = "http://bundle.example.org/prod.json" }),
			"tls_client_trust_bundle_uri must be an absolute https URL without credentials or fragment"},
		"https_spiffe-style URI": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustBundleURI = "spiffe://prod.example.org/bundle" }),
			"tls_client_trust_bundle_uri must be an absolute https URL without credentials or fragment"},
		"bundle URI with credentials": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustBundleURI = "https://u:p@bundle.example.org/prod.json" }),
			"tls_client_trust_bundle_uri must be an absolute https URL without credentials or fragment"},
		"no trust domain": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustDomain = "" }),
			"tls_client_trust_bundle_uri requires tls_client_trust_domain"},
		"uppercase trust domain": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustDomain = "Prod.example.org" }),
			"the SPIFFE trust domain may contain only lowercase letters, digits, '.', '-' and '_'"},
		"trust domain with a port": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustDomain = "prod.example.org:443" }),
			"the SPIFFE trust domain may contain only lowercase letters, digits, '.', '-' and '_'"},
		"trust domain too long": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustDomain = strings.Repeat("a", 256) }),
			"the SPIFFE trust domain is longer than 255 characters"},
		"SAN not a SPIFFE ID": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "https://prod.example.org/agent" }),
			"tls_client_auth_san_uri: a SPIFFE ID starts with spiffe://"},
		"SAN of another trust domain": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "spiffe://other.example.org/agent" }),
			"tls_client_auth_san_uri must be a SPIFFE ID in tls_client_trust_domain"},
		"SAN without a path": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "spiffe://prod.example.org" }),
			"tls_client_auth_san_uri: a workload SPIFFE ID has a path"},
		"SAN with a trailing slash": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "spiffe://prod.example.org/agent/" }),
			"tls_client_auth_san_uri: a SPIFFE ID path has no empty, '.' or '..' segments and no trailing '/'"},
		"SAN with a dot-dot segment": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "spiffe://prod.example.org/a/../b" }),
			"tls_client_auth_san_uri: a SPIFFE ID path has no empty, '.' or '..' segments and no trailing '/'"},
		"SAN with a query": {bundleWorkload(func(c *model.OAuth2Client) { c.TLSClientAuthSANURI = "spiffe://prod.example.org/agent?x=1" }),
			"tls_client_auth_san_uri: a SPIFFE ID path may contain only letters, digits, '.', '-' and '_'"},
		"trust domain with a static anchor": {tlsWorkload(func(c *model.OAuth2Client) { c.TLSClientTrustDomain = "prod.example.org" }, ca),
			"tls_client_trust_domain is used with tls_client_trust_bundle_uri only"},
	}
	for name, tc := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			c := tc.client
			err := c.Validate()
			require.Error(t, err)
			assert.Equal(t, tc.wantErr, err.Error())
		})
	}
}

// A client that leaves tls_client_auth loses its TLS metadata (the #77 skip-zero
// leftover): the method decides, and nothing stale remains to be re-enabled later.
func TestOAuth2Client_Validate_ClearsTLSMetadataOffTLSClientAuth(t *testing.T) {
	ca, _ := pemCert(t, true)
	for name, c := range map[string]model.OAuth2Client{
		"static anchor": tlsWorkload(nil, ca),
		"bundle":        bundleWorkload(nil),
	} {
		t.Run(name, func(t *testing.T) {
			c := c
			c.TokenEndpointAuthMethod = "private_key_jwt"
			c.JwksURI = "https://workload.example/jwks.json"
			require.NoError(t, c.Validate())
			assert.Empty(t, c.TLSClientAuthSANURI)
			assert.Empty(t, c.TLSClientTrustAnchor)
			assert.Empty(t, c.TLSClientTrustBundleURI)
			assert.Empty(t, c.TLSClientTrustDomain)
		})
	}
}
