package iam

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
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
				return s.authenticateCertificate(r, form, client, hasBasic)
			}
		}
	}
	if s.Default == nil {
		return nil, fosite.ErrServerError.WithHint("The client authentication strategy is not initialised.")
	}
	return s.Default(ctx, r, form)
}

func (s *TLSClientAuthStrategy) authenticateCertificate(r *http.Request, form url.Values, client *ExtendedClient, hasBasic bool) (fosite.Client, error) {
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
	if err := VerifyClientCertificate(r.TLS.PeerCertificates, client.TLSClientTrustAnchor, client.TLSClientAuthSANURI, s.now()); err != nil {
		return nil, err
	}
	return client, nil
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
