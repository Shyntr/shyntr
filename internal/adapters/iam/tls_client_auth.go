package iam

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Shyntr/shyntr/internal/application/trustbundle"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/tenant"
	"github.com/ory/fosite"
)

// mtlsListenerKey marks a request that arrived on the mutual-TLS listener (slice S4).
type mtlsListenerKey struct{}

// WithMTLSListener marks ctx as belonging to the mutual-TLS listener. The mTLS
// http.Server sets it as its BaseContext; nothing else does.
func WithMTLSListener(ctx context.Context) context.Context {
	return context.WithValue(ctx, mtlsListenerKey{}, true)
}

// OnMTLSListener reports whether ctx belongs to the mutual-TLS listener.
func OnMTLSListener(ctx context.Context) bool {
	on, _ := ctx.Value(mtlsListenerKey{}).(bool)
	return on
}

// ClientLookup is the tenant-scoped client lookup (FositeStore.GetClient).
type ClientLookup interface {
	GetClient(ctx context.Context, id string) (fosite.Client, error)
}

// TrustBundleSource returns the current X.509 authorities of a SPIFFE trust bundle
// for a tenant (trustbundle.Cache). Its errors wrap trustbundle.ErrUnavailable or
// trustbundle.ErrStale.
type TrustBundleSource interface {
	Authorities(ctx context.Context, tenantID, uri string) ([]*x509.Certificate, error)
}

// TLSClientAuthStrategy is fosite's client-authentication strategy with RFC 8705
// §2.1 PKI mutual-TLS client authentication (tls_client_auth) added. A request whose
// claimed client is registered with tls_client_auth is authenticated by its TLS
// client certificate; every other request is handed to fosite's default strategy
// unchanged. The certificate establishes only the client's identity.
type TLSClientAuthStrategy struct {
	Clients ClientLookup
	// Default is fosite's DefaultClientAuthenticationStrategy; it is set once the
	// provider is composed.
	Default fosite.ClientAuthenticationStrategy
	// Now is the clock for certificate validity (time.Now when nil).
	Now func() time.Time
	// Bundles supplies the anchors of clients registered with a SPIFFE trust bundle
	// (slice S5). When nil, such clients are refused.
	Bundles TrustBundleSource
}

// Authenticate implements fosite.ClientAuthenticationStrategy.
func (s *TLSClientAuthStrategy) Authenticate(ctx context.Context, r *http.Request, form url.Values) (fosite.Client, error) {
	basicUser, _, hasBasic := r.BasicAuth()
	claimed := form.Get("client_id")
	if claimed == "" && hasBasic {
		if decoded, err := url.QueryUnescape(basicUser); err == nil {
			claimed = decoded
		}
	}
	if claimed != "" {
		if c, err := s.Clients.GetClient(ctx, claimed); err == nil {
			if client, ok := c.(*ExtendedClient); ok && client.TokenEndpointAuthMethod == model.TokenEndpointAuthTLSClient {
				return s.authenticateCertificate(ctx, r, form, client, hasBasic)
			}
		}
	}
	if s.Default == nil {
		return nil, fosite.ErrServerError.WithHint("The client authentication strategy is not initialised.")
	}
	return s.Default(ctx, r, form)
}

func (s *TLSClientAuthStrategy) authenticateCertificate(ctx context.Context, r *http.Request, form url.Values, client *ExtendedClient, hasBasic bool) (fosite.Client, error) {
	if hasBasic || form.Get("client_secret") != "" || form.Get("client_assertion") != "" || form.Get("client_assertion_type") != "" {
		return nil, fosite.ErrInvalidClient.WithHint("A tls_client_auth client authenticates with its certificate only; the request also carries another client credential.")
	}
	if form.Get("client_id") == "" {
		return nil, fosite.ErrInvalidClient.WithHint("tls_client_auth requires client_id in the request body (RFC 8705 §2.1).")
	}
	if r.TLS == nil || !OnMTLSListener(r.Context()) {
		return nil, fosite.ErrInvalidClient.WithHint("tls_client_auth requires the mutual-TLS endpoint; see mtls_endpoint_aliases in the discovery document.")
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return nil, fosite.ErrInvalidClient.WithHint("No client certificate was presented.")
	}
	anchors, err := s.anchors(ctx, client)
	if err != nil {
		return nil, err
	}
	if err := VerifyClientCertificateWithAnchors(r.TLS.PeerCertificates, anchors, client.TLSClientAuthSANURI, s.now()); err != nil {
		return nil, err
	}
	return client, nil
}

// anchors returns the client's trust anchors: the current X.509 authorities of its
// SPIFFE trust bundle when it registered one, else its static PEM anchor. The
// bundle is looked up under the route tenant, whose outbound policy governs the
// fetch.
func (s *TLSClientAuthStrategy) anchors(ctx context.Context, client *ExtendedClient) ([]*x509.Certificate, error) {
	if client.TLSClientTrustBundleURI == "" {
		anchors, err := model.ParseTrustAnchor(client.TLSClientTrustAnchor)
		if err != nil {
			return nil, fosite.ErrInvalidClient.WithHint("The client's registered trust anchor is not usable.")
		}
		return anchors, nil
	}
	tenantID, err := tenant.FromContext(ctx)
	if err != nil || s.Bundles == nil {
		return nil, fosite.ErrInvalidClient.WithHint("The client's trust bundle is not available.")
	}
	anchors, err := s.Bundles.Authorities(ctx, tenantID, client.TLSClientTrustBundleURI)
	switch {
	case err == nil:
		return anchors, nil
	case errors.Is(err, trustbundle.ErrStale):
		return nil, fosite.ErrInvalidClient.WithHint("The client's trust bundle could not be refreshed within the allowed staleness.").WithDebug(err.Error())
	default:
		return nil, fosite.ErrInvalidClient.WithHint("The client's trust bundle is not available.").WithDebug(err.Error())
	}
}

func (s *TLSClientAuthStrategy) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// VerifyClientCertificate checks a presented chain against one client's
// registration: the leaf has the clientAuth extended key usage, chains to the
// client's own trust anchor only (no system roots) at now, and carries exactly one
// URI SAN equal to sanURI. Each refusal is invalid_client with a distinct hint; no
// hint repeats certificate or registration content.
func VerifyClientCertificate(chain []*x509.Certificate, trustAnchor, sanURI string, now time.Time) error {
	if len(chain) == 0 {
		return fosite.ErrInvalidClient.WithHint("No client certificate was presented.")
	}
	anchors, err := model.ParseTrustAnchor(trustAnchor)
	if err != nil {
		return fosite.ErrInvalidClient.WithHint("The client's registered trust anchor is not usable.")
	}
	return VerifyClientCertificateWithAnchors(chain, anchors, sanURI, now)
}

// VerifyClientCertificateWithAnchors is VerifyClientCertificate with the anchors
// already resolved, from a static PEM or from a SPIFFE trust bundle (slice S5). The
// chain, EKU and SAN rules are the same for both sources.
func VerifyClientCertificateWithAnchors(chain []*x509.Certificate, anchors []*x509.Certificate, sanURI string, now time.Time) error {
	if len(chain) == 0 {
		return fosite.ErrInvalidClient.WithHint("No client certificate was presented.")
	}
	if len(anchors) == 0 {
		return fosite.ErrInvalidClient.WithHint("The client's registered trust anchor is not usable.")
	}
	leaf := chain[0]

	// Go treats a certificate without extended key usages as valid for any usage;
	// tls_client_auth requires clientAuth explicitly.
	hasClientAuth := false
	for _, eku := range leaf.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
			break
		}
	}
	if !hasClientAuth {
		return fosite.ErrInvalidClient.WithHint("The client certificate lacks the clientAuth extended key usage.")
	}

	roots := x509.NewCertPool()
	for _, anchor := range anchors {
		roots.AddCert(anchor)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		var invalid x509.CertificateInvalidError
		var unknown x509.UnknownAuthorityError
		switch {
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			return fosite.ErrInvalidClient.WithHint("The client certificate is expired or not yet valid.")
		case errors.As(err, &unknown):
			return fosite.ErrInvalidClient.WithHint("The client certificate does not chain to the client's trust anchor.")
		default:
			return fosite.ErrInvalidClient.WithHint("The client certificate chain is not valid for client authentication.")
		}
	}

	if len(leaf.URIs) != 1 {
		return fosite.ErrInvalidClient.WithHint("The client certificate must carry exactly one URI SAN.")
	}
	if leaf.URIs[0].String() != sanURI {
		return fosite.ErrInvalidClient.WithHint("The client certificate URI SAN does not match the registered tls_client_auth_san_uri.")
	}
	return nil
}
