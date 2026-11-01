// Package trustbundle fetches SPIFFE trust bundles (https_web profile) for the
// application-layer bundle cache, through the outbound guard (slice S5).
package trustbundle

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/Shyntr/shyntr/internal/application/port"
	apptrustbundle "github.com/Shyntr/shyntr/internal/application/trustbundle"
	"github.com/Shyntr/shyntr/internal/domain/model"
)

// MaxBundleBytes is the hard bound on a bundle response, applied below the outbound
// policy's max_response_bytes. A SPIFFE bundle is a few kilobytes.
const MaxBundleBytes = 1 << 20

// ClientFunc returns the HTTP client for one fetch under policy.
type ClientFunc func(ctx context.Context, tenantID string, policy *model.OutboundPolicy) *http.Client

// Fetcher implements the bundle cache's fetch port. Every fetch is validated by the
// outbound guard under the tenant's spiffe_bundle_fetch policy and made with the
// guard's HTTP client (address checks at dial time, timeout, redirect policy). The
// bundle endpoint is authenticated by Web PKI (https_web), so the scheme is https
// whatever the policy allows, every redirect must stay on https, and certificate
// verification is never skipped for this target, even when the deployment skips it
// for other outbound traffic.
type Fetcher struct {
	Guard port.OutboundGuard
	// Client overrides the guard's HTTP client. Tests use it to trust a test Web PKI
	// on top of the guard's client; production leaves it nil.
	Client ClientFunc
}

var _ apptrustbundle.Fetcher = (*Fetcher)(nil)

// Fetch implements trustbundle.Fetcher.
func (f *Fetcher) Fetch(ctx context.Context, tenantID, uri string) ([]byte, error) {
	target, policy, err := f.Guard.ValidateURL(ctx, tenantID, model.OutboundTargetSPIFFEBundle, uri)
	if err != nil {
		return nil, fmt.Errorf("bundle endpoint violates outbound policy: %w", err)
	}
	if target.Scheme != "https" {
		return nil, errors.New("bundle endpoint must use https (https_web profile)")
	}

	var client *http.Client
	if f.Client != nil {
		client = f.Client(ctx, tenantID, policy)
	} else {
		client = f.Guard.NewHTTPClient(ctx, tenantID, model.OutboundTargetSPIFFEBundle, policy)
	}
	client = enforceWebPKI(client)
	// The client and its transport are built for this one fetch: close the
	// kept-alive connection afterwards, or every refresh would leave a socket and
	// its transport goroutines behind.
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build bundle request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch bundle: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bundle endpoint returned status %d", resp.StatusCode)
	}

	limit := int64(MaxBundleBytes)
	if policy != nil && policy.MaxResponseBytes > 0 && policy.MaxResponseBytes < limit {
		limit = policy.MaxResponseBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read bundle: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, errors.New("bundle response is too large")
	}
	return body, nil
}

// enforceWebPKI returns a copy of client whose TLS certificate verification is on
// and whose redirects never leave https; the guard's own redirect check, if any,
// still runs.
func enforceWebPKI(client *http.Client) *http.Client {
	out := *client
	if transport, ok := client.Transport.(*http.Transport); ok {
		t := transport.Clone()
		if t.TLSClientConfig != nil {
			t.TLSClientConfig.InsecureSkipVerify = false
		}
		out.Transport = t
	}
	next := client.CheckRedirect
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		// The guard decides first: with redirects disabled it stops at the redirect
		// response, which is then refused for its status.
		if next != nil {
			if err := next(req, via); err != nil {
				return err
			}
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("bundle endpoint redirected away from https")
		}
		return nil
	}
	return &out
}
