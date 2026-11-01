package model

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// TokenEndpointAuthTLSClient is RFC 8705 §2.1 PKI mutual-TLS client authentication
// (design study slice S4, requirement R3). The client presents a certificate on the
// mTLS listener; it must chain to the client's own trust anchor and carry exactly
// the registered URI SAN. The certificate establishes only the client's identity.
const TokenEndpointAuthTLSClient = "tls_client_auth"

// TokenEndpointAuthSelfSignedTLSClient (RFC 8705 §2.2) is not supported.
const TokenEndpointAuthSelfSignedTLSClient = "self_signed_tls_client_auth"

// UsesTLSClientAuth reports whether the client authenticates with tls_client_auth.
func (c *OAuth2Client) UsesTLSClientAuth() bool {
	return c.TokenEndpointAuthMethod == TokenEndpointAuthTLSClient
}

// validateTLSClientAuth applies the tls_client_auth registration rules: an absolute
// URI SAN and a trust anchor of one or more CA certificates (no other PEM blocks, so
// a private key can never be registered), and no shared secret.
func (c *OAuth2Client) validateTLSClientAuth() error {
	if c.Public {
		return errors.New("public clients cannot use tls_client_auth")
	}
	if c.Secret != "" {
		return errors.New("tls_client_auth clients cannot have a client_secret: one authentication method per client")
	}
	san := strings.TrimSpace(c.TLSClientAuthSANURI)
	if san == "" {
		return errors.New("tls_client_auth requires tls_client_auth_san_uri")
	}
	u, err := url.Parse(san)
	if err != nil || !u.IsAbs() {
		return errors.New("tls_client_auth_san_uri must be an absolute URI")
	}
	c.TLSClientAuthSANURI = san
	if _, err := ParseTrustAnchor(c.TLSClientTrustAnchor); err != nil {
		return err
	}
	return nil
}

// ParseTrustAnchor parses a tls_client_trust_anchor: PEM with one or more CERTIFICATE
// blocks, each a CA certificate. Any other block type is refused, so a private key
// is never accepted. A non-CA certificate is refused as well: anchoring on a leaf
// would be self-signed client authentication, which is not supported.
func ParseTrustAnchor(anchor string) ([]*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(anchor))
	if len(rest) == 0 {
		return nil, errors.New("tls_client_auth requires tls_client_trust_anchor")
	}
	var certs []*x509.Certificate
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if strings.TrimSpace(string(rest)) != "" {
				return nil, errors.New("tls_client_trust_anchor must contain PEM certificates only")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("tls_client_trust_anchor must contain CERTIFICATE blocks only, got %q", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("tls_client_trust_anchor contains a certificate that does not parse")
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, errors.New("tls_client_trust_anchor must contain CA certificates")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("tls_client_trust_anchor contains no certificate")
	}
	return certs, nil
}
