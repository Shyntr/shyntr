package trustbundle_test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/trustbundle"
	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// policyRepo serves one policy per (tenant, target); everything else is not found.
type policyRepo struct {
	policies map[string]*model.OutboundPolicy
}

func (r policyRepo) GetEffectivePolicy(_ context.Context, tenantID string, target model.OutboundTargetType) (*model.OutboundPolicy, error) {
	if p, ok := r.policies[tenantID+"/"+string(target)]; ok {
		return p, nil
	}
	return nil, errors.New("record not found")
}
func (policyRepo) GetByID(context.Context, string) (*model.OutboundPolicy, error) { return nil, nil }
func (policyRepo) List(context.Context, string) ([]*model.OutboundPolicy, error)  { return nil, nil }
func (policyRepo) Create(context.Context, *model.OutboundPolicy) error            { return nil }
func (policyRepo) Update(context.Context, *model.OutboundPolicy) error            { return nil }
func (policyRepo) Delete(context.Context, string) error                           { return nil }

// seededPolicy is the global spiffe_bundle_fetch policy as database.go seeds it.
func seededPolicy() *model.OutboundPolicy {
	return &model.OutboundPolicy{
		Target: model.OutboundTargetSPIFFEBundle, Enabled: true,
		AllowedSchemes: []string{"https"}, AllowedHostPatterns: []string{"*"}, AllowedPathPatterns: []string{"/*"},
		AllowedPorts: []int{443}, BlockPrivateIPs: true, BlockLoopbackIPs: true, BlockLinkLocalIPs: true,
		BlockMulticastIPs: true, BlockLocalhostNames: true, DisableRedirects: true, RequireDNSResolve: true,
		RequestTimeoutSeconds: 10, MaxResponseBytes: 2 << 20,
	}
}

// loopbackPolicy is what an operator would set for one tenant whose bundle endpoint
// is local: loopback allowed, any port, and the given schemes.
func loopbackPolicy(schemes ...string) *model.OutboundPolicy {
	p := seededPolicy()
	p.AllowedSchemes = schemes
	p.AllowedPorts = nil
	p.BlockLoopbackIPs = false
	p.BlockPrivateIPs = false
	p.RequireDNSResolve = false
	return p
}

// trusting returns a ClientFunc that takes the guard's client and only adds the
// test server's certificate to its roots, keeping the guard's dial checks.
func trusting(guard interface {
	NewHTTPClient(context.Context, string, model.OutboundTargetType, *model.OutboundPolicy) *http.Client
}, srv *httptest.Server) trustbundle.ClientFunc {
	return func(ctx context.Context, tenantID string, policy *model.OutboundPolicy) *http.Client {
		c := guard.NewHTTPClient(ctx, tenantID, model.OutboundTargetSPIFFEBundle, policy)
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		c.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		return c
	}
}

const bundleDoc = `{"keys":[]}`

func TestFetcher(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bundle.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(bundleDoc))
		case "/big.json":
			_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
		case "/to-http":
			http.Redirect(w, r, "http://"+r.Host+"/bundle.json", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	small := loopbackPolicy("https")
	small.MaxResponseBytes = 1024
	redirecting := loopbackPolicy("https", "http")
	redirecting.DisableRedirects = false
	repo := policyRepo{policies: map[string]*model.OutboundPolicy{
		"local/" + string(model.OutboundTargetSPIFFEBundle):       loopbackPolicy("https"),
		"local-http/" + string(model.OutboundTargetSPIFFEBundle):  loopbackPolicy("https", "http"),
		"small/" + string(model.OutboundTargetSPIFFEBundle):       small,
		"redirecting/" + string(model.OutboundTargetSPIFFEBundle): redirecting,
		"/" + string(model.OutboundTargetSPIFFEBundle):            seededPolicy(),
	}}
	guard := security.NewOutboundGuard(repo, false)
	fetcher := &trustbundle.Fetcher{Guard: guard, Client: trusting(guard, srv)}
	ctx := context.Background()

	t.Run("fetched under the tenant's policy", func(t *testing.T) {
		body, err := fetcher.Fetch(ctx, "local", srv.URL+"/bundle.json")
		require.NoError(t, err)
		assert.Equal(t, bundleDoc, string(body))
	})
	t.Run("refused: the seeded global policy blocks loopback", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "", srv.URL+"/bundle.json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "outbound policy")
	})
	t.Run("refused: no policy for the tenant's target", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "unknown", srv.URL+"/bundle.json")
		require.Error(t, err)
	})
	t.Run("refused: http even when the policy allows it", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "local-http", strings.Replace(srv.URL, "https://", "http://", 1)+"/bundle.json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https_web")
	})
	t.Run("refused: a redirect to http", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "redirecting", srv.URL+"/to-http")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "redirected away from https")
	})
	t.Run("refused: a redirect when the policy disables redirects", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "local", srv.URL+"/to-http")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 302")
	})
	t.Run("refused: larger than the policy's max_response_bytes", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "small", srv.URL+"/big.json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "too large")
	})
	t.Run("refused: a non-200 status", func(t *testing.T) {
		_, err := fetcher.Fetch(ctx, "local", srv.URL+"/missing")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 404")
	})
	t.Run("refused: an endpoint not trusted by Web PKI", func(t *testing.T) {
		plain := &trustbundle.Fetcher{Guard: guard}
		_, err := plain.Fetch(ctx, "local", srv.URL+"/bundle.json")
		require.Error(t, err)
		var unknown x509.UnknownAuthorityError
		assert.True(t, errors.As(err, &unknown), "want an unknown-authority error, got %v", err)
	})
	t.Run("refused: SKIP_TLS_VERIFY does not apply to bundle endpoints", func(t *testing.T) {
		skipping := security.NewOutboundGuard(repo, true)
		_, err := (&trustbundle.Fetcher{Guard: skipping}).Fetch(ctx, "local", srv.URL+"/bundle.json")
		require.Error(t, err)
		var unknown x509.UnknownAuthorityError
		assert.True(t, errors.As(err, &unknown), "want an unknown-authority error, got %v", err)
	})
}

// Each fetch builds its own client, so it must not leave a kept-alive connection
// behind: repeated refreshes would otherwise accumulate sockets and transport
// goroutines until the endpoint closes them (Codex review on #78).
func TestFetcher_ClosesItsConnection(t *testing.T) {
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(bundleDoc))
	}))
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch s {
		case http.StateNew:
			open[c] = true
		case http.StateClosed, http.StateHijacked:
			delete(open, c)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	repo := policyRepo{policies: map[string]*model.OutboundPolicy{"local/" + string(model.OutboundTargetSPIFFEBundle): loopbackPolicy("https")}}
	guard := security.NewOutboundGuard(repo, false)
	fetcher := &trustbundle.Fetcher{Guard: guard, Client: trusting(guard, srv)}
	for i := 0; i < 3; i++ {
		_, err := fetcher.Fetch(context.Background(), "local", srv.URL+"/bundle.json")
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(open) == 0
	}, 2*time.Second, 10*time.Millisecond, "no connection is left open after the fetches")
}
