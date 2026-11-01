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

// UsesTLSClientTrustBundle reports whether a tls_client_auth client takes its trust
// anchors from a SPIFFE trust bundle endpoint rather than a static PEM (slice S5).
func (c *OAuth2Client) UsesTLSClientTrustBundle() bool {
	return c.UsesTLSClientAuth() && c.TLSClientTrustBundleURI != ""
}

// clearTLSClientAuth removes the tls_client_auth metadata. A client that does not
// use tls_client_auth keeps none, so changing the method clears it.
func (c *OAuth2Client) clearTLSClientAuth() {
	c.TLSClientAuthSANURI = ""
	c.TLSClientTrustAnchor = ""
	c.TLSClientTrustBundleURI = ""
	c.TLSClientTrustDomain = ""
}

// validateTLSClientAuth applies the tls_client_auth registration rules: an absolute
// URI SAN, no shared secret, and exactly one source of trust anchors. That source is
// either a static anchor of one or more CA certificates (no other PEM blocks, so a
// private key can never be registered), or a SPIFFE trust bundle endpoint with its
// trust domain, in which case the SAN must be a SPIFFE ID in that trust domain.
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
	c.TLSClientTrustBundleURI = strings.TrimSpace(c.TLSClientTrustBundleURI)
	c.TLSClientTrustDomain = strings.TrimSpace(c.TLSClientTrustDomain)

	hasAnchor := strings.TrimSpace(c.TLSClientTrustAnchor) != ""
	hasBundle := c.TLSClientTrustBundleURI != ""
	switch {
	case hasAnchor && hasBundle:
		return errors.New("tls_client_auth takes exactly one of tls_client_trust_anchor and tls_client_trust_bundle_uri")
	case hasBundle:
		return c.validateTLSClientTrustBundle()
	case c.TLSClientTrustDomain != "":
		return errors.New("tls_client_trust_domain is used with tls_client_trust_bundle_uri only")
	case !hasAnchor:
		return errors.New("tls_client_auth requires tls_client_trust_anchor or tls_client_trust_bundle_uri")
	}
	if _, err := ParseTrustAnchor(c.TLSClientTrustAnchor); err != nil {
		return err
	}
	return nil
}

// validateTLSClientTrustBundle checks the SPIFFE bundle registration: an https URL
// (https_web profile: the endpoint is authenticated by Web PKI), a valid trust
// domain, and a registered SAN that is a workload SPIFFE ID in that trust domain.
func (c *OAuth2Client) validateTLSClientTrustBundle() error {
	u, err := url.Parse(c.TLSClientTrustBundleURI)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("tls_client_trust_bundle_uri must be an absolute https URL without credentials or fragment")
	}
	if c.TLSClientTrustDomain == "" {
		return errors.New("tls_client_trust_bundle_uri requires tls_client_trust_domain")
	}
	if err := ValidateSPIFFETrustDomain(c.TLSClientTrustDomain); err != nil {
		return err
	}
	td, err := SPIFFEIDTrustDomain(c.TLSClientAuthSANURI)
	if err != nil {
		return fmt.Errorf("tls_client_auth_san_uri: %w", err)
	}
	if td != c.TLSClientTrustDomain {
		return errors.New("tls_client_auth_san_uri must be a SPIFFE ID in tls_client_trust_domain")
	}
	return nil
}

// maxSPIFFETrustDomainLength is the SPIFFE ID specification's bound on the trust
// domain name.
const maxSPIFFETrustDomainLength = 255

// ValidateSPIFFETrustDomain checks a trust domain name against the SPIFFE ID
// specification: lowercase letters, digits, dots, dashes and underscores, at most
// 255 characters.
func ValidateSPIFFETrustDomain(td string) error {
	if td == "" {
		return errors.New("the SPIFFE trust domain is empty")
	}
	if len(td) > maxSPIFFETrustDomainLength {
		return errors.New("the SPIFFE trust domain is longer than 255 characters")
	}
	for _, r := range td {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return errors.New("the SPIFFE trust domain may contain only lowercase letters, digits, '.', '-' and '_'")
		}
	}
	return nil
}

// SPIFFEIDTrustDomain parses a workload SPIFFE ID (spiffe://<trust domain>/<path>)
// strictly per the SPIFFE ID specification and returns its trust domain. The path
// is required: an X509-SVID identifies a workload, not the trust domain itself.
func SPIFFEIDTrustDomain(id string) (string, error) {
	const scheme = "spiffe://"
	if !strings.HasPrefix(id, scheme) {
		return "", errors.New("a SPIFFE ID starts with spiffe://")
	}
	rest := id[len(scheme):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return "", errors.New("a workload SPIFFE ID has a path")
	}
	td, path := rest[:slash], rest[slash:]
	if err := ValidateSPIFFETrustDomain(td); err != nil {
		return "", err
	}
	for _, segment := range strings.Split(path[1:], "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", errors.New("a SPIFFE ID path has no empty, '.' or '..' segments and no trailing '/'")
		}
		for _, r := range segment {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
				return "", errors.New("a SPIFFE ID path may contain only letters, digits, '.', '-' and '_'")
			}
		}
	}
	return td, nil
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
