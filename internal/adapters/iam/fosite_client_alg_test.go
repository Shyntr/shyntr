package iam_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExtendedClient_TokenEndpointAuthSigningAlgorithm pins the resolution rule: the
// algorithm fosite enforces on the client_assertion comes from the registered signing
// keys when they agree on one allowed alg; otherwise RS256 (the historical value).
func TestExtendedClient_TokenEndpointAuthSigningAlgorithm(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	mk := func(keys ...jose.JSONWebKey) *model.OAuth2Client {
		return &model.OAuth2Client{ID: "c", TenantID: "t", JSONWebKeys: &jose.JSONWebKeySet{Keys: keys}}
	}
	alg := func(c *model.OAuth2Client) string {
		return iam.ToFositeClient(c).(*iam.ExtendedClient).GetTokenEndpointAuthSigningAlgorithm()
	}

	assert.Equal(t, "ES256", alg(mk(jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "a", Algorithm: "ES256", Use: "sig"})))
	assert.Equal(t, "PS256", alg(mk(jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "a", Algorithm: "PS256", Use: "sig"})))
	assert.Equal(t, "ES256", alg(mk(
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "a", Algorithm: "ES256", Use: "sig"},
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "b", Algorithm: "ES256", Use: "sig"},
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "enc", Algorithm: "RSA-OAEP-256", Use: "enc"}, // enc keys are ignored
	)), "all sig keys agree; encryption keys do not take part")

	assert.Equal(t, "RS256", alg(mk(
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "a", Algorithm: "ES256", Use: "sig"},
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "b", Algorithm: "RS256", Use: "sig"},
	)), "keys disagree -> RS256")
	assert.Equal(t, "RS256", alg(mk(jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "a", Use: "sig"})), "no alg -> RS256")
	assert.Equal(t, "RS256", alg(mk(jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "a", Algorithm: "ES384", Use: "sig"})), "alg outside the allow-list -> RS256")
	assert.Equal(t, "RS256", alg(mk()), "no keys -> RS256")
	assert.Equal(t, "RS256", alg(&model.OAuth2Client{ID: "c", TenantID: "t", JwksURI: "https://x/jwks.json"}), "jwks_uri only -> RS256 (the remote document is not consulted here)")
}
