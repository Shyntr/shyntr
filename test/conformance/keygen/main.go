// Command keygen prepares the STS conformance fixture (quickstart/conformance):
// fresh Shyntr signing seeds, a fresh app secret and database password, one EC
// P-256 key for the test client, and a test PKI for RFC 8705 tls_client_auth
// (slice S4): a CA, a client certificate with the URI SAN MTLSClientSAN, and a
// server certificate for the mTLS listener (localhost, 127.0.0.1). Every secret goes
// into the gitignored keys directory; seed templates receive only public material
// (the client's public JWKS and the CA certificate as trust anchor).
//
//	go run ./test/conformance/keygen -dir quickstart/conformance
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// ClientKeyID is the kid of the test client's key, shared with the suite.
const ClientKeyID = "conformance-client-es256"

// MTLSClientSAN is the URI SAN of the test client certificate, shared with the
// suite and the seed template.
const MTLSClientSAN = "spiffe://conformance/agent-mtls"

const (
	jwksPlaceholder   = `"__CLIENT_JWKS__"`
	anchorPlaceholder = `"__MTLS_TRUST_ANCHOR__"`
)

func main() {
	dir := flag.String("dir", "quickstart/conformance", "fixture directory (holds seed/ and receives keys/)")
	flag.Parse()

	keysDir := filepath.Join(*dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		log.Fatalf("keys dir: %v", err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	must(err, "rsa key")
	ecSeed, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "ec seed")
	ecSeedDER, err := x509.MarshalPKCS8PrivateKey(ecSeed)
	must(err, "ec seed der")
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "client key")

	appSecret := randomHex(16) // 32 characters: APP_SECRET must be exactly 32 bytes
	dbPassword := randomHex(16)

	env := strings.Join([]string{
		"APP_SECRET=" + appSecret,
		"APP_PRIVATE_KEY_BASE64=" + b64PEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey)),
		"APP_EC_PRIVATE_KEY_BASE64=" + b64PEM("PRIVATE KEY", ecSeedDER),
		"POSTGRES_USER=shyntr",
		"POSTGRES_PASSWORD=" + dbPassword,
		"POSTGRES_DB=shyntr",
		"DSN=postgres://shyntr:" + dbPassword + "@postgres:5432/shyntr?sslmode=disable",
		"",
	}, "\n")
	write(filepath.Join(keysDir, "shyntr.env"), []byte(env), 0o600)

	private := jose.JSONWebKey{Key: clientKey, KeyID: ClientKeyID, Algorithm: string(jose.ES256), Use: "sig"}
	privateJSON, err := json.MarshalIndent(private, "", "  ")
	must(err, "client private jwk")
	write(filepath.Join(keysDir, "client.jwk.json"), privateJSON, 0o600)

	public := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{private.Public()}}
	publicJSON, err := json.Marshal(public)
	must(err, "client public jwks")

	caPEM := writeMTLSPKI(keysDir)
	anchorJSON, err := json.Marshal(caPEM)
	must(err, "trust anchor json")

	templates, err := filepath.Glob(filepath.Join(*dir, "seed", "*.json.tmpl"))
	must(err, "seed templates")
	if len(templates) == 0 {
		log.Fatalf("no seed templates in %s", filepath.Join(*dir, "seed"))
	}
	for _, tmpl := range templates {
		raw, err := os.ReadFile(tmpl)
		must(err, "read "+tmpl)
		if !strings.Contains(string(raw), jwksPlaceholder) && !strings.Contains(string(raw), anchorPlaceholder) {
			log.Fatalf("%s has neither %s nor %s", tmpl, jwksPlaceholder, anchorPlaceholder)
		}
		rendered := strings.ReplaceAll(string(raw), jwksPlaceholder, string(publicJSON))
		rendered = strings.ReplaceAll(rendered, anchorPlaceholder, string(anchorJSON))
		write(strings.TrimSuffix(tmpl, ".tmpl"), []byte(rendered), 0o644)
	}

	fmt.Printf("keygen: wrote %s/{shyntr.env,client.jwk.json,mtls-*} and %d seed file(s); client kid %s\n", keysDir, len(templates), ClientKeyID)
}

// writeMTLSPKI writes the test PKI for tls_client_auth and returns the CA PEM:
//   - mtls-ca.pem: the CA (the client's trust anchor; the suite trusts it for the
//     listener too);
//   - mtls-client.pem / mtls-client.key: the client certificate (clientAuth, URI SAN
//     MTLSClientSAN), read by the suite only (0600);
//   - mtls-server.pem / mtls-server.key: the listener certificate (serverAuth,
//     localhost and 127.0.0.1). They are mounted read-only into the container, which
//     runs as another user, so they are 0644. They are throwaway, per-run test keys.
func writeMTLSPKI(keysDir string) string {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "mtls ca key")
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Shyntr conformance test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(7 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	must(err, "mtls ca")
	ca, err := x509.ParseCertificate(caDER)
	must(err, "mtls ca parse")
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	write(filepath.Join(keysDir, "mtls-ca.pem"), []byte(caPEM), 0o644)

	san, err := url.Parse(MTLSClientSAN)
	must(err, "client san")
	issue := func(name string, tmpl *x509.Certificate, keyMode os.FileMode) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(err, name+" key")
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		must(err, name+" certificate")
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		must(err, name+" key der")
		write(filepath.Join(keysDir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		write(filepath.Join(keysDir, name+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), keyMode)
	}
	issue("mtls-client", &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "conformance mTLS agent"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{san},
	}, 0o600)
	issue("mtls-server", &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}, 0o644)
	return caPEM
}

func b64PEM(blockType string, der []byte) string {
	return base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, err := rand.Read(b)
	must(err, "random")
	return hex.EncodeToString(b)
}

func write(path string, data []byte, mode os.FileMode) {
	must(os.WriteFile(path, data, mode), "write "+path)
	must(os.Chmod(path, mode), "chmod "+path)
}

func must(err error, what string) {
	if err != nil {
		log.Fatalf("keygen: %s: %v", what, err)
	}
}
