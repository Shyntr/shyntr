// Package trustbundle keeps SPIFFE trust bundles (SPIFFE Trust Domain and Bundle
// specification, https_web profile) as refreshable trust anchors for RFC 8705
// tls_client_auth clients (design study slice S5, requirement R3). It parses the
// bundle and caches it; fetching is a port implemented by an adapter that goes
// through the outbound guard.
package trustbundle

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// useX509SVID is the JWK "use" of an X.509 authority in a SPIFFE bundle. Keys with
// any other use (jwt-svid, or none) are ignored.
const useX509SVID = "x509-svid"

// maxBundleKeys bounds the number of keys a bundle may carry before it is refused.
const maxBundleKeys = 256

// Bundle is the X.509 part of a SPIFFE trust bundle.
type Bundle struct {
	// Authorities are the trust domain's X.509 authorities (CA certificates).
	Authorities []*x509.Certificate
	// RefreshHint is spiffe_refresh_hint; zero when the bundle carries none.
	RefreshHint time.Duration
	// Sequence is spiffe_sequence; zero when the bundle carries none.
	Sequence uint64
}

type bundleDocument struct {
	Keys        []bundleKey `json:"keys"`
	RefreshHint *int64      `json:"spiffe_refresh_hint,omitempty"`
	Sequence    *uint64     `json:"spiffe_sequence,omitempty"`
}

type bundleKey struct {
	Use string   `json:"use"`
	X5C []string `json:"x5c"`
}

// ParseBundle parses a JWKS-format SPIFFE bundle. Only keys with use "x509-svid"
// are read; each must carry an x5c of exactly one certificate, and that certificate
// must be a CA. A bundle with no usable X.509 authority is an error, as is any
// malformed X.509 key: a partially valid bundle is never used.
func ParseBundle(raw []byte) (*Bundle, error) {
	var doc bundleDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("the trust bundle is not a JSON document")
	}
	if len(doc.Keys) > maxBundleKeys {
		return nil, fmt.Errorf("the trust bundle has more than %d keys", maxBundleKeys)
	}
	bundle := &Bundle{}
	if doc.RefreshHint != nil {
		if *doc.RefreshHint < 0 {
			return nil, errors.New("the trust bundle has a negative spiffe_refresh_hint")
		}
		bundle.RefreshHint = time.Duration(*doc.RefreshHint) * time.Second
	}
	if doc.Sequence != nil {
		bundle.Sequence = *doc.Sequence
	}
	for i, key := range doc.Keys {
		if key.Use != useX509SVID {
			continue
		}
		if len(key.X5C) != 1 {
			return nil, fmt.Errorf("x509-svid key %d must carry exactly one certificate in x5c", i)
		}
		der, err := base64.StdEncoding.DecodeString(key.X5C[0])
		if err != nil {
			return nil, fmt.Errorf("x509-svid key %d has an x5c that is not base64", i)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x509-svid key %d has a certificate that does not parse", i)
		}
		if !cert.BasicConstraintsValid || !cert.IsCA {
			return nil, fmt.Errorf("x509-svid key %d is not a CA certificate", i)
		}
		bundle.Authorities = append(bundle.Authorities, cert)
	}
	if len(bundle.Authorities) == 0 {
		return nil, errors.New("the trust bundle has no X.509 authority")
	}
	return bundle, nil
}
