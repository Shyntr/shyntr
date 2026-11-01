package handlers_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	router "github.com/Shyntr/shyntr/internal/adapters/http"
	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/repository"
	bundlefetch "github.com/Shyntr/shyntr/internal/adapters/trustbundle"
	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/application/trustbundle"
	utils2 "github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/internal/testsupport/pki"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	bundleClientID = "bundle-agent"
	bundleSAN      = "spiffe://tenant-a/bundle-agent"
)

// lateBundles lets the provider be built before the bundle cache, which needs the
// environment's database for the outbound policy.
type lateBundles struct{ inner iam.TrustBundleSource }

func (l *lateBundles) Authorities(ctx context.Context, tenantID, uri string) ([]*x509.Certificate, error) {
	return l.inner.Authorities(ctx, tenantID, uri)
}

// bundleEndpoint is an in-process https_web SPIFFE bundle endpoint whose content
// can be rotated or broken.
type bundleEndpoint struct {
	mu     sync.Mutex
	doc    []byte
	broken bool
	srv    *httptest.Server
}

func (b *bundleEndpoint) serve(authorities ...*x509.Certificate) {
	keys := make([]map[string]any, 0, len(authorities)+1)
	// A jwt-svid key that must be ignored.
	keys = append(keys, map[string]any{"kty": "EC", "use": "jwt-svid", "kid": "jwt", "crv": "P-256", "x": "AA", "y": "AA"})
	for _, a := range authorities {
		keys = append(keys, map[string]any{"kty": "EC", "use": "x509-svid", "x5c": []string{base64.StdEncoding.EncodeToString(a.Raw)}})
	}
	doc, _ := json.Marshal(map[string]any{"keys": keys, "spiffe_sequence": time.Now().UnixNano(), "spiffe_refresh_hint": 60})
	b.mu.Lock()
	defer b.mu.Unlock()
	b.doc, b.broken = doc, false
}

func (b *bundleEndpoint) breakIt() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.broken = true
}

func (b *bundleEndpoint) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.broken {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b.doc)
}

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// TestOIDCE2E_MTLS_TrustBundleRotation registers a tls_client_auth client whose
// anchors come from a SPIFFE bundle endpoint (slice S5), then rotates the bundle
// from authority A to authority B. After the refresh interval, A's certificate is
// refused and B's accepted, without a restart. The fetch goes through the outbound
// guard under a tenant-a policy; the test only adds the bundle endpoint's test
// certificate to the guard client's roots.
func TestOIDCE2E_MTLS_TrustBundleRotation(t *testing.T) {
	late := &lateBundles{}
	env := setupOIDCE2EEnvWith(t, utils2.WithTrustBundles(late))

	endpoint := &bundleEndpoint{}
	endpoint.srv = httptest.NewTLSServer(endpoint)
	t.Cleanup(endpoint.srv.Close)

	// tenant-a's own spiffe_bundle_fetch policy: the endpoint is on loopback, which
	// the seeded global policy refuses. The false flags are written by a second
	// statement: the GORM model's default:true would turn them into true on Create
	// (the same work-around database.go uses for the LDAP policy).
	require.NoError(t, env.db.Create(&models.OutboundPolicyGORM{
		ID: "tenant-a-spiffe-bundle", TenantID: "tenant-a", Name: "tenant-a bundles",
		Target: string(model.OutboundTargetSPIFFEBundle), Enabled: true,
		AllowedSchemesJSON: `["https"]`, AllowedHostPatternsJSON: `["127.0.0.1"]`, AllowedPathPatternsJSON: `["/*"]`,
		AllowedPortsJSON: `[]`, RequestTimeoutSeconds: 5, MaxResponseBytes: 64 << 10,
	}).Error)
	require.NoError(t, env.db.Model(&models.OutboundPolicyGORM{}).Where("id = ?", "tenant-a-spiffe-bundle").
		Updates(map[string]interface{}{"block_loopback_ips": false, "require_dns_resolve": false}).Error)

	guard := security.NewOutboundGuard(repository.NewOutboundPolicyRepository(env.db), false)
	fetcher := &bundlefetch.Fetcher{Guard: guard, Client: func(ctx context.Context, tenantID string, policy *model.OutboundPolicy) *http.Client {
		c := guard.NewHTTPClient(ctx, tenantID, model.OutboundTargetSPIFFEBundle, policy)
		roots := x509.NewCertPool()
		roots.AddCert(endpoint.srv.Certificate())
		c.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		return c
	}}
	clk := &manualClock{now: time.Now()}
	late.inner = trustbundle.NewCache(fetcher, trustbundle.Options{
		MinRefresh: time.Minute, MaxRefresh: time.Hour, MaxStaleness: 24 * time.Hour, Now: clk.Now,
	})

	authorityA := pki.NewCA(t, "tenant-a authority A")
	authorityB := pki.NewCA(t, "tenant-a authority B")
	certA := authorityA.IssueClient(t, pki.LeafOptions{URIs: []string{bundleSAN}})
	certB := authorityB.IssueClient(t, pki.LeafOptions{URIs: []string{bundleSAN}})
	endpoint.serve(authorityA.Cert)

	require.NoError(t, env.db.Create(&models.OAuth2ClientGORM{
		ID: bundleClientID, TenantID: "tenant-a", Name: "bundle agent",
		ClientKind:              string(model.ClientKindWorkload),
		TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient,
		TLSClientAuthSANURI:     bundleSAN,
		TLSClientTrustBundleURI: endpoint.srv.URL + "/bundle.json",
		TLSClientTrustDomain:    "tenant-a",
		GrantTypes:              pq.StringArray{"client_credentials"},
		Scopes:                  pq.StringArray{"openid"},
	}).Error)

	serverPKI := pki.NewCA(t, "listener")
	srv := httptest.NewUnstartedServer(env.router)
	srv.TLS = router.MTLSConfig(serverPKI.IssueServer(t).TLS())
	srv.Config.BaseContext = router.MTLSBaseContext
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(serverPKI.Cert)
	m := &mtlsE2E{env: env, srv: srv, serverCA: roots}

	token := func(leaf *pki.Leaf) (int, map[string]interface{}) {
		return m.post(t, m.client(leaf.TLS()), "/t/tenant-a/oauth2/token", ccForm(bundleClientID, "openid"), "", "")
	}
	requireRefused := func(status int, body map[string]interface{}, hint string) {
		t.Helper()
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "invalid_client", body["error"])
		assert.Contains(t, body["error_description"], hint)
	}

	status, body := token(certA)
	require.Equal(t, http.StatusOK, status, "authority A is in the bundle: %v", body)
	status, body = token(certB)
	requireRefused(status, body, "does not chain to the client's trust anchor")

	// Rotate at the endpoint. Within the refresh interval the cached bundle stands.
	endpoint.serve(authorityB.Cert)
	clk.Advance(30 * time.Second)
	status, _ = token(certA)
	assert.Equal(t, http.StatusOK, status, "cached bundle until the refresh interval")

	// After the interval the rotation takes effect, with no restart.
	clk.Advance(31 * time.Second)
	status, body = token(certA)
	requireRefused(status, body, "does not chain to the client's trust anchor")
	status, body = token(certB)
	require.Equal(t, http.StatusOK, status, "authority B after rotation: %v", body)

	// The endpoint goes down: the last good bundle is used within the staleness
	// limit, and beyond it client authentication fails closed.
	endpoint.breakIt()
	clk.Advance(2 * time.Hour)
	status, _ = token(certB)
	assert.Equal(t, http.StatusOK, status, "stale but within the limit")
	clk.Advance(23 * time.Hour)
	status, body = token(certB)
	requireRefused(status, body, "could not be refreshed within the allowed staleness")
	assert.NotContains(t, body["error_description"], endpoint.srv.URL, "no registration content in the description")
}
