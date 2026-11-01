//go:build conformance

package conformance

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// RFC 8705 tls_client_auth (slice S4). keys.sh writes a test CA, a client
// certificate with this URI SAN and the listener's certificate; the fixture seeds
// mtlsClientID with the CA as its trust anchor and enables the mTLS listener.
const (
	mtlsClientID = "sts-conformance-mtls"
	mtlsSAN      = "spiffe://conformance/agent-mtls"
)

type mtlsFixture struct {
	*fixture
	withCert    *http.Client
	withoutCert *http.Client
}

func setupMTLS(t *testing.T) *mtlsFixture {
	t.Helper()
	f := setup(t)
	dir := resolve(env("SHYNTR_MTLS_KEYS", "quickstart/conformance/keys"))
	caPEM, err := os.ReadFile(filepath.Join(dir, "mtls-ca.pem"))
	if err != nil {
		t.Fatalf("read the test CA (run keys.sh): %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("mtls-ca.pem holds no certificate")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "mtls-client.pem"), filepath.Join(dir, "mtls-client.key"))
	if err != nil {
		t.Fatalf("load the client certificate: %v", err)
	}
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs, MinVersion: tls.VersionTLS12},
		}}
	}
	return &mtlsFixture{fixture: f, withCert: client(cert), withoutCert: client()}
}

// aliasedTokenEndpoint reads the mTLS token endpoint from the tenant's discovery.
func (m *mtlsFixture) aliasedTokenEndpoint(t *testing.T) (string, map[string]interface{}) {
	t.Helper()
	var doc map[string]interface{}
	m.get(t, m.tenantURL("/.well-known/openid-configuration"), &doc)
	aliases, _ := doc["mtls_endpoint_aliases"].(map[string]interface{})
	endpoint, _ := aliases["token_endpoint"].(string)
	if endpoint == "" {
		t.Fatalf("discovery has no mtls_endpoint_aliases.token_endpoint: %v", doc["mtls_endpoint_aliases"])
	}
	return endpoint, doc
}

func (m *mtlsFixture) clientCredentials(t *testing.T, c *http.Client, endpoint string) response {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {mtlsClientID}, "scope": {"openid"}}
	resp, err := c.PostForm(endpoint, form)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := response{status: resp.StatusCode, body: map[string]interface{}{}}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out.body); err != nil {
			t.Fatalf("POST %s: response is not JSON (%d)", endpoint, resp.StatusCode)
		}
	}
	return out
}

func TestConformance_MTLS_DiscoveryShowsAliases(t *testing.T) {
	m := setupMTLS(t)
	endpoint, doc := m.aliasedTokenEndpoint(t)
	if !strings.HasPrefix(endpoint, "https://") || !strings.HasSuffix(endpoint, "/t/"+tenantID+"/oauth2/token") {
		t.Errorf("mtls_endpoint_aliases.token_endpoint: want https://…/t/%s/oauth2/token, got %s", tenantID, endpoint)
	}
	found := false
	for _, method := range audienceList(doc["token_endpoint_auth_methods_supported"]) {
		if method == "tls_client_auth" {
			found = true
		}
	}
	if !found {
		t.Errorf("token_endpoint_auth_methods_supported lacks tls_client_auth: %v", doc["token_endpoint_auth_methods_supported"])
	}
	if doc["tls_client_certificate_bound_access_tokens"] != false {
		t.Errorf("tls_client_certificate_bound_access_tokens: want false, got %v", doc["tls_client_certificate_bound_access_tokens"])
	}
}

func TestConformance_MTLS_ClientGetsToken(t *testing.T) {
	m := setupMTLS(t)
	endpoint, doc := m.aliasedTokenEndpoint(t)

	r := m.clientCredentials(t, m.withCert, endpoint)
	token, _ := r.body["access_token"].(string)
	if r.status != http.StatusOK || token == "" {
		t.Fatalf("client_credentials with the certificate: want 200, got %d %v", r.status, redacted(r.body))
	}

	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatalf("access token is not a signed JWT: %v", err)
	}
	set := m.jwks(t)
	matches := set.Key(parsed.Headers[0].KeyID)
	if len(matches) != 1 {
		t.Fatalf("kid %q must name exactly one JWKS entry, got %d", parsed.Headers[0].KeyID, len(matches))
	}
	claims := map[string]interface{}{}
	if err := parsed.Claims(matches[0].Key, &claims); err != nil {
		t.Fatalf("access token does not verify against its JWKS key: %v", err)
	}
	if claims["iss"] != doc["issuer"] {
		t.Errorf("iss: want %v, got %v", doc["issuer"], claims["iss"])
	}
	if claims["sub"] != mtlsClientID || claims["client_id"] != mtlsClientID {
		t.Errorf("sub and client_id: want %s, got %v and %v", mtlsClientID, claims["sub"], claims["client_id"])
	}
}

func TestConformance_MTLS_WithoutCertificateRefused(t *testing.T) {
	m := setupMTLS(t)
	endpoint, _ := m.aliasedTokenEndpoint(t)

	r := m.clientCredentials(t, m.withoutCert, endpoint)
	if r.status != http.StatusUnauthorized || r.body["error"] != "invalid_client" {
		t.Fatalf("without a certificate: want 401 invalid_client, got %d %v", r.status, redacted(r.body))
	}
	if r.body["access_token"] != nil {
		t.Fatal("no token may be issued without a certificate")
	}
}
