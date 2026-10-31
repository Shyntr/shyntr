// Command keygen prepares the STS conformance fixture (quickstart/conformance):
// fresh Shyntr signing seeds, a fresh app secret and database password, and one EC
// P-256 key for the test client. Every secret goes into the gitignored keys
// directory; the seed template only receives the client's public JWKS.
//
//	go run ./test/conformance/keygen -dir quickstart/conformance
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// ClientKeyID is the kid of the test client's key, shared with the suite.
const ClientKeyID = "conformance-client-es256"

const jwksPlaceholder = `"__CLIENT_JWKS__"`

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

	templates, err := filepath.Glob(filepath.Join(*dir, "seed", "*.json.tmpl"))
	must(err, "seed templates")
	if len(templates) == 0 {
		log.Fatalf("no seed templates in %s", filepath.Join(*dir, "seed"))
	}
	for _, tmpl := range templates {
		raw, err := os.ReadFile(tmpl)
		must(err, "read "+tmpl)
		if !strings.Contains(string(raw), jwksPlaceholder) {
			log.Fatalf("%s has no %s placeholder", tmpl, jwksPlaceholder)
		}
		rendered := strings.ReplaceAll(string(raw), jwksPlaceholder, string(publicJSON))
		write(strings.TrimSuffix(tmpl, ".tmpl"), []byte(rendered), 0o644)
	}

	fmt.Printf("keygen: wrote %s/{shyntr.env,client.jwk.json} and %d seed file(s); client kid %s\n", keysDir, len(templates), ClientKeyID)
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
