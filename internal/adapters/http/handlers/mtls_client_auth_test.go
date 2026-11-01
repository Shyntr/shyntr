package handlers_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	router "github.com/Shyntr/shyntr/internal/adapters/http"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/internal/testsupport/pki"
	"github.com/go-jose/go-jose/v4"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mtlsClientID = "mtls-agent"
	mtlsSAN      = "spiffe://tenant-a/mtls-agent"
	mtlsTAPKid   = "mtls-tap"
)

// mtlsE2E is a tenant-a WORKLOAD client registered with tls_client_auth (slice S4),
// the in-process mutual-TLS listener serving the same router, and the PKI behind it.
type mtlsE2E struct {
	env      *oidcE2EEnv
	srv      *httptest.Server
	ca       *pki.CA
	leaf     *pki.Leaf
	serverCA *x509.CertPool
	tapKey   *ecdsa.PrivateKey
	seq      int
}

func setupMTLSE2E(t *testing.T) *mtlsE2E {
	t.Helper()
	env := setupOIDCE2EEnv(t)

	ca := pki.NewCA(t, "tenant-a agents")
	tapKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwksJSON, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &tapKey.PublicKey, KeyID: mtlsTAPKid, Algorithm: string(jose.ES256), Use: "sig"},
	}})
	require.NoError(t, err)
	policyJSON, err := json.Marshal(defaultTAPPolicy())
	require.NoError(t, err)

	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID:                       mtlsClientID,
		TenantID:                 "tenant-a",
		Name:                     "mTLS agent",
		ClientKind:               string(model.ClientKindWorkload),
		TokenEndpointAuthMethod:  model.TokenEndpointAuthTLSClient,
		TLSClientAuthSANURI:      mtlsSAN,
		TLSClientTrustAnchor:     ca.PEM,
		GrantTypes:               pq.StringArray{"client_credentials", tokenexchange.GrantType},
		Scopes:                   pq.StringArray{"openid", "profile"},
		ExchangeAllowedAudiences: pq.StringArray{exchangeAudienceA},
		AllowedSubjectTokenTypes: pq.StringArray{tokenexchange.TokenTypeJWT, tokenexchange.TokenTypeAccessToken},
		JSONWebKeys:              models.JSONB(jwksJSON),
		TAPPolicy:                models.JSONB(policyJSON),
	}).Error)

	serverPKI := pki.NewCA(t, "listener")
	srv := httptest.NewUnstartedServer(env.router)
	srv.TLS = router.MTLSConfig(serverPKI.IssueServer(t).TLS())
	srv.Config.BaseContext = router.MTLSBaseContext
	srv.StartTLS()
	t.Cleanup(srv.Close)

	roots := x509.NewCertPool()
	roots.AddCert(serverPKI.Cert)
	return &mtlsE2E{env: env, srv: srv, ca: ca, leaf: ca.IssueClient(t, pki.LeafOptions{URIs: []string{mtlsSAN}}), serverCA: roots, tapKey: tapKey}
}

// client returns an HTTP client that trusts the listener and presents certs.
func (m *mtlsE2E) client(certs ...tls.Certificate) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: m.serverCA, Certificates: certs, MinVersion: tls.VersionTLS12},
	}}
}

func (m *mtlsE2E) post(t *testing.T, c *http.Client, path string, form url.Values, basicUser, basicPass string) (int, map[string]interface{}) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, m.srv.URL+path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body := map[string]interface{}{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func ccForm(clientID, scope string) url.Values {
	f := url.Values{"grant_type": {"client_credentials"}}
	if clientID != "" {
		f.Set("client_id", clientID)
	}
	if scope != "" {
		f.Set("scope", scope)
	}
	return f
}

func TestOIDCE2E_MTLS_WorkloadClientCredentialsAndTAPExchange(t *testing.T) {
	m := setupMTLSE2E(t)
	withCert := m.client(m.leaf.TLS())

	status, body := m.post(t, withCert, "/t/tenant-a/oauth2/token", ccForm(mtlsClientID, "openid"), "", "")
	require.Equal(t, http.StatusOK, status, "body: %v", body)
	issued, _ := body["access_token"].(string)
	require.NotEmpty(t, issued)
	requireClientCredentialsShape(t, m.env, issued, mtlsClientID, []string{"openid"})

	// TAP: the client authenticates with its certificate and presents its own
	// ES256-signed assertion about a user (the assertion is still signed by a key).
	now := time.Now()
	m.seq++
	assertion := signWith(t, jose.ES256, m.tapKey, mtlsTAPKid, nil, map[string]interface{}{
		"iss": mtlsClientID, "sub": "alice", "aud": m.env.baseURL + "/t/tenant-a/oauth2/token",
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": fmt.Sprintf("mtls-tap-%d-%d", now.UnixNano(), m.seq),
	})
	exchange := url.Values{
		"grant_type":         {tokenexchange.GrantType},
		"client_id":          {mtlsClientID},
		"subject_token":      {assertion},
		"subject_token_type": {tokenexchange.TokenTypeJWT},
		"audience":           {exchangeAudienceA},
	}
	status, body = m.post(t, withCert, "/t/tenant-a/oauth2/token", exchange, "", "")
	require.Equal(t, http.StatusOK, status, "body: %v", body)
	delegated, _ := body["access_token"].(string)
	require.NotEmpty(t, delegated)
	claims := decodeIssued(t, m.env, delegated)
	assert.Equal(t, "alice", claims["sub"])
	act, _ := claims["act"].(map[string]interface{})
	require.NotNil(t, act)
	assert.Equal(t, mtlsClientID, act["sub"], "the certificate-authenticated client is the actor")

	// Revocation authenticates through the same strategy (RFC 8705 alias).
	status, body = m.post(t, withCert, "/t/tenant-a/oauth2/revoke", url.Values{"token": {issued}, "client_id": {mtlsClientID}}, "", "")
	assert.Equal(t, http.StatusOK, status, "revocation with the certificate: %v", body)
}

func TestOIDCE2E_MTLS_Refusals(t *testing.T) {
	m := setupMTLSE2E(t)

	t.Run("no certificate on the mTLS listener", func(t *testing.T) {
		status, body := m.post(t, m.client(), "/t/tenant-a/oauth2/token", ccForm(mtlsClientID, ""), "", "")
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "invalid_client", body["error"])
		assert.Nil(t, body["access_token"])
	})

	t.Run("a certificate from another CA", func(t *testing.T) {
		stranger := pki.NewCA(t, "stranger").IssueClient(t, pki.LeafOptions{URIs: []string{mtlsSAN}})
		status, body := m.post(t, m.client(stranger.TLS()), "/t/tenant-a/oauth2/token", ccForm(mtlsClientID, ""), "", "")
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "invalid_client", body["error"])
	})

	t.Run("another SAN from the right CA", func(t *testing.T) {
		impostor := m.ca.IssueClient(t, pki.LeafOptions{URIs: []string{"spiffe://tenant-a/impostor"}})
		status, body := m.post(t, m.client(impostor.TLS()), "/t/tenant-a/oauth2/token", ccForm(mtlsClientID, ""), "", "")
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "invalid_client", body["error"])
	})

	t.Run("the plain listener", func(t *testing.T) {
		rec, body := postForm(t, m.env, "/t/tenant-a/oauth2/token", ccForm(mtlsClientID, ""))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Equal(t, "invalid_client", body["error"])
	})

	t.Run("introspection is not covered (fosite authenticates it by Basic or Bearer only)", func(t *testing.T) {
		status, _ := m.post(t, m.client(m.leaf.TLS()), "/t/tenant-a/oauth2/introspect", url.Values{"token": {"x"}, "client_id": {mtlsClientID}}, "", "")
		assert.Equal(t, http.StatusUnauthorized, status)
	})
}

// A client_secret client is unaffected by the mTLS listener, with or without a
// certificate.
func TestOIDCE2E_MTLS_SecretClientUnaffected(t *testing.T) {
	m := setupMTLSE2E(t)
	createExchangeClient(t, m.env, "tenant-a", "cc-backend",
		[]string{"client_credentials"}, []string{"openid", "profile"}, []string{exchangeAudienceA}, "")

	for name, c := range map[string]*http.Client{"without a certificate": m.client(), "with a certificate": m.client(m.leaf.TLS())} {
		t.Run(name, func(t *testing.T) {
			status, body := m.post(t, c, "/t/tenant-a/oauth2/token", ccForm("", "openid"), "cc-backend", exchangeClientSecret)
			assert.Equal(t, http.StatusOK, status, "body: %v", body)
			assert.NotEmpty(t, body["access_token"])
		})
	}
}

func TestOIDCE2E_MTLS_DiscoveryAdvertisesAliasesOnlyWhenEnabled(t *testing.T) {
	env := setupOIDCE2EEnv(t)

	doc := map[string]interface{}{}
	resp := serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/openid-configuration", nil, nil)
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
	assert.NotContains(t, doc, "mtls_endpoint_aliases", "disabled by default")
	assert.NotContains(t, doc, "tls_client_certificate_bound_access_tokens")
	assert.NotContains(t, doc["token_endpoint_auth_methods_supported"], model.TokenEndpointAuthTLSClient)

	env.cfg.MTLSPort = 8443
	doc = map[string]interface{}{}
	resp = serveRequest(t, env.router, http.MethodGet, "/t/tenant-a/.well-known/openid-configuration", nil, nil)
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &doc))
	aliases, ok := doc["mtls_endpoint_aliases"].(map[string]interface{})
	require.True(t, ok, "aliases: %v", doc["mtls_endpoint_aliases"])
	assert.Equal(t, "https://example.test:8443/t/tenant-a/oauth2/token", aliases["token_endpoint"])
	assert.Equal(t, "https://example.test:8443/t/tenant-a/oauth2/revoke", aliases["revocation_endpoint"])
	assert.NotContains(t, aliases, "introspection_endpoint")
	assert.Equal(t, false, doc["tls_client_certificate_bound_access_tokens"])
	assert.Contains(t, doc["token_endpoint_auth_methods_supported"], model.TokenEndpointAuthTLSClient)
}

// postForm posts a form to the plain listener (no TLS).
func postForm(t *testing.T, env *oidcE2EEnv, path string, form url.Values) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	rec := serveRequest(t, env.router, http.MethodPost, path, strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	body := map[string]interface{}{}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}
