package iam_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/application/trustbundle"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/internal/testsupport/pki"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const agentSAN = "spiffe://tenant-a/agent"

func requireInvalidClient(t *testing.T, err error, hint string) {
	t.Helper()
	require.Error(t, err)
	var rfc *fosite.RFC6749Error
	require.True(t, errors.As(err, &rfc), "want an RFC 6749 error, got %T", err)
	assert.Equal(t, fosite.ErrInvalidClient.ErrorField, rfc.ErrorField)
	assert.Contains(t, rfc.HintField, hint)
	assert.NotContains(t, rfc.HintField, "BEGIN", "no certificate material in hints")
	assert.NotContains(t, rfc.HintField, agentSAN, "no registration content in hints")
}

func TestVerifyClientCertificate(t *testing.T) {
	ca := pki.NewCA(t, "tenant-a agents")
	other := pki.NewCA(t, "someone else")
	now := time.Now()
	valid := ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}})

	t.Run("accepted", func(t *testing.T) {
		require.NoError(t, iam.VerifyClientCertificate([]*x509.Certificate{valid.Cert}, ca.PEM, agentSAN, now))
	})
	t.Run("accepted with the anchor among several", func(t *testing.T) {
		require.NoError(t, iam.VerifyClientCertificate([]*x509.Certificate{valid.Cert}, other.PEM+ca.PEM, agentSAN, now))
	})

	cases := map[string]struct {
		chain  []*x509.Certificate
		anchor string
		hint   string
		at     time.Time
	}{
		"chain to another CA": {
			chain: []*x509.Certificate{other.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}}).Cert}, anchor: ca.PEM,
			hint: "does not chain to the client's trust anchor",
		},
		"a root the client presents itself is not trusted": {
			// Only the registered anchor is a root; neither system roots nor a CA the
			// peer sends along can stand in for it.
			chain:  []*x509.Certificate{other.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}}).Cert, other.Cert},
			anchor: ca.PEM, hint: "does not chain to the client's trust anchor",
		},
		"expired leaf": {
			chain: []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN},
				NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}).Cert},
			anchor: ca.PEM, hint: "expired or not yet valid",
		},
		"verified at a time after expiry": {
			chain: []*x509.Certificate{valid.Cert}, anchor: ca.PEM, hint: "expired or not yet valid", at: now.Add(72 * time.Hour),
		},
		"serverAuth only": {
			chain:  []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}, ExtUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}).Cert},
			anchor: ca.PEM, hint: "lacks the clientAuth extended key usage",
		},
		"no extended key usage at all": {
			chain:  []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}, ExtUsage: pki.NoExtUsage}).Cert},
			anchor: ca.PEM, hint: "lacks the clientAuth extended key usage",
		},
		"zero URI SANs": {
			chain: []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{}).Cert}, anchor: ca.PEM, hint: "exactly one URI SAN",
		},
		"two URI SANs": {
			chain:  []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN, "spiffe://tenant-a/other"}}).Cert},
			anchor: ca.PEM, hint: "exactly one URI SAN",
		},
		"SAN mismatch": {
			chain:  []*x509.Certificate{ca.IssueClient(t, pki.LeafOptions{URIs: []string{"spiffe://tenant-a/impostor"}}).Cert},
			anchor: ca.PEM, hint: "does not match the registered tls_client_auth_san_uri",
		},
		"no certificate": {chain: nil, anchor: ca.PEM, hint: "No client certificate was presented"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			at := tc.at
			if at.IsZero() {
				at = now
			}
			requireInvalidClient(t, iam.VerifyClientCertificate(tc.chain, tc.anchor, agentSAN, at), tc.hint)
		})
	}
}

type stubClients map[string]fosite.Client

func (s stubClients) GetClient(_ context.Context, id string) (fosite.Client, error) {
	if c, ok := s[id]; ok {
		return c, nil
	}
	return nil, fosite.ErrNotFound
}

func tlsClient(anchor string) *iam.ExtendedClient {
	return iam.ToFositeClient(&model.OAuth2Client{
		ID: "agent", TenantID: "tenant-a", ClientKind: model.ClientKindWorkload,
		TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient, GrantTypes: []string{"client_credentials"},
		TLSClientAuthSANURI: agentSAN, TLSClientTrustAnchor: anchor,
	}).(*iam.ExtendedClient)
}

// tokenRequest builds a token request; tlsState nil means the plain listener.
func tokenRequest(form url.Values, tlsState *tls.ConnectionState, onMTLS bool) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/t/tenant-a/oauth2/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.TLS = tlsState
	if onMTLS {
		r = r.WithContext(iam.WithMTLSListener(r.Context()))
	}
	return r
}

func TestTLSClientAuthStrategy(t *testing.T) {
	ca := pki.NewCA(t, "tenant-a agents")
	leaf := ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}})
	peer := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf.Cert}}

	defaultCalls := 0
	other := &fosite.DefaultClient{ID: "backend"}
	strategy := &iam.TLSClientAuthStrategy{
		Clients: stubClients{"agent": tlsClient(ca.PEM), "backend": other},
		Default: func(context.Context, *http.Request, url.Values) (fosite.Client, error) {
			defaultCalls++
			return other, nil
		},
	}
	form := func(extra map[string]string) url.Values {
		f := url.Values{"grant_type": {"client_credentials"}, "client_id": {"agent"}}
		for k, v := range extra {
			f.Set(k, v)
		}
		return f
	}
	authenticate := func(r *http.Request) (fosite.Client, error) {
		require.NoError(t, r.ParseForm())
		return strategy.Authenticate(r.Context(), r, r.PostForm)
	}

	t.Run("accepted on the mTLS listener", func(t *testing.T) {
		client, err := authenticate(tokenRequest(form(nil), peer, true))
		require.NoError(t, err)
		assert.Equal(t, "agent", client.GetID())
	})

	refusals := map[string]struct {
		req  *http.Request
		hint string
	}{
		"plain listener":                  {tokenRequest(form(nil), nil, false), "requires the mutual-TLS endpoint"},
		"TLS state without the mTLS mark": {tokenRequest(form(nil), peer, false), "requires the mutual-TLS endpoint"},
		"no certificate on the listener":  {tokenRequest(form(nil), &tls.ConnectionState{}, true), "No client certificate was presented"},
		"also a client_secret":            {tokenRequest(form(map[string]string{"client_secret": "x"}), peer, true), "also carries another client credential"},
		"also a client_assertion": {tokenRequest(form(map[string]string{
			"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": "a.b.c",
		}), peer, true), "also carries another client credential"},
		"certificate of another tenant's CA": {tokenRequest(form(nil), &tls.ConnectionState{PeerCertificates: []*x509.Certificate{
			pki.NewCA(t, "other").IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}}).Cert}}, true), "does not chain to the client's trust anchor"},
	}
	for name, tc := range refusals {
		t.Run("refused: "+name, func(t *testing.T) {
			client, err := authenticate(tc.req)
			assert.Nil(t, client, "a refused request yields no client")
			requireInvalidClient(t, err, tc.hint)
		})
	}

	t.Run("refused: HTTP Basic naming a tls_client_auth client", func(t *testing.T) {
		r := tokenRequest(url.Values{"grant_type": {"client_credentials"}}, peer, true)
		r.SetBasicAuth("agent", "guess")
		client, err := authenticate(r)
		assert.Nil(t, client)
		requireInvalidClient(t, err, "also carries another client credential")
	})

	t.Run("other clients go to fosite's default unchanged", func(t *testing.T) {
		before := defaultCalls
		r := tokenRequest(url.Values{"grant_type": {"client_credentials"}}, nil, false)
		r.SetBasicAuth("backend", "secret")
		client, err := authenticate(r)
		require.NoError(t, err)
		assert.Equal(t, other, client)
		assert.Equal(t, before+1, defaultCalls)

		_, err = authenticate(tokenRequest(url.Values{"grant_type": {"client_credentials"}, "client_id": {"unknown"}}, nil, false))
		require.NoError(t, err, "an unknown id is the default strategy's to refuse")
		assert.Equal(t, before+2, defaultCalls)
	})
}

// stubBundles is a TrustBundleSource with a fixed answer that records its lookups.
type stubBundles struct {
	anchors []*x509.Certificate
	err     error
	tenants []string
}

func (s *stubBundles) Authorities(_ context.Context, tenantID, _ string) ([]*x509.Certificate, error) {
	s.tenants = append(s.tenants, tenantID)
	return s.anchors, s.err
}

func bundleClient() *iam.ExtendedClient {
	return iam.ToFositeClient(&model.OAuth2Client{
		ID: "agent", TenantID: "tenant-a", ClientKind: model.ClientKindWorkload,
		TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient, GrantTypes: []string{"client_credentials"},
		TLSClientAuthSANURI: agentSAN, TLSClientTrustBundleURI: "https://bundle.example.org/tenant-a.json", TLSClientTrustDomain: "tenant-a",
	}).(*iam.ExtendedClient)
}

func withTenant(r *http.Request, tenantID string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), consts.ContextKeyTenantID, tenantID))
}

func TestTLSClientAuthStrategy_TrustBundle(t *testing.T) {
	ca := pki.NewCA(t, "tenant-a agents")
	other := pki.NewCA(t, "someone else")
	leaf := ca.IssueClient(t, pki.LeafOptions{URIs: []string{agentSAN}})
	peer := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf.Cert}}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"agent"}}

	authenticate := func(t *testing.T, bundles iam.TrustBundleSource, r *http.Request) (fosite.Client, error) {
		t.Helper()
		strategy := &iam.TLSClientAuthStrategy{Clients: stubClients{"agent": bundleClient()}, Bundles: bundles}
		require.NoError(t, r.ParseForm())
		return strategy.Authenticate(r.Context(), r, r.PostForm)
	}

	t.Run("accepted with the bundle's authority, looked up under the route tenant", func(t *testing.T) {
		bundles := &stubBundles{anchors: []*x509.Certificate{other.Cert, ca.Cert}}
		client, err := authenticate(t, bundles, withTenant(tokenRequest(form, peer, true), "tenant-a"))
		require.NoError(t, err)
		assert.Equal(t, "agent", client.GetID())
		assert.Equal(t, []string{"tenant-a"}, bundles.tenants)
	})

	refusals := map[string]struct {
		bundles iam.TrustBundleSource
		req     *http.Request
		hint    string
	}{
		"certificate from an authority not in the bundle": {&stubBundles{anchors: []*x509.Certificate{other.Cert}},
			withTenant(tokenRequest(form, peer, true), "tenant-a"), "does not chain to the client's trust anchor"},
		"bundle never fetched": {&stubBundles{err: fmt.Errorf("%w: connection refused", trustbundle.ErrUnavailable)},
			withTenant(tokenRequest(form, peer, true), "tenant-a"), "The client's trust bundle is not available."},
		"bundle stale beyond the limit": {&stubBundles{err: trustbundle.ErrStale},
			withTenant(tokenRequest(form, peer, true), "tenant-a"), "could not be refreshed within the allowed staleness"},
		"no bundle source configured": {nil,
			withTenant(tokenRequest(form, peer, true), "tenant-a"), "The client's trust bundle is not available."},
		"no route tenant": {&stubBundles{anchors: []*x509.Certificate{ca.Cert}},
			tokenRequest(form, peer, true), "The client's trust bundle is not available."},
		"listener rules still apply": {&stubBundles{anchors: []*x509.Certificate{ca.Cert}},
			withTenant(tokenRequest(form, nil, false), "tenant-a"), "requires the mutual-TLS endpoint"},
	}
	for name, tc := range refusals {
		t.Run("refused: "+name, func(t *testing.T) {
			client, err := authenticate(t, tc.bundles, tc.req)
			assert.Nil(t, client)
			requireInvalidClient(t, err, tc.hint)
			assert.NotContains(t, err.(*fosite.RFC6749Error).HintField, "bundle.example.org", "no registration content in hints")
		})
	}
}
