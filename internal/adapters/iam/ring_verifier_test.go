package iam_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	fositejwt "github.com/ory/fosite/token/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fixedHeader map[string]interface{}

func (h fixedHeader) ToMap() map[string]interface{} { return h }
func (h fixedHeader) Add(k string, v interface{})   { h[k] = v }
func (h fixedHeader) Get(k string) interface{}      { return h[k] }
func (h fixedHeader) ValidateClaims() error         { return nil }
func static(k interface{}, kid string) iam.ActiveSigningKeyFunc {
	return func(context.Context) (interface{}, string, error) { return k, kid, nil }
}

// TestRingVerifier_SelectsKeyByKidAcrossAlgorithms pins the ring rule: the kid picks
// the key, the alg must match the key type, and anything else is refused.
func TestRingVerifier_SelectsKeyByKidAcrossAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecOther, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ring := map[string]crypto.PublicKey{"sig-rsa": &rsaKey.PublicKey, "sig-ec": &ecKey.PublicKey}
	keys := func(context.Context) (map[string]crypto.PublicKey, error) { return ring, nil }

	rs := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: static(rsaKey, "sig-rsa")}, Keys: keys}
	es := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: static(ecKey, "sig-ec")}, Keys: keys}
	claims := fositejwt.MapClaims{"sub": "alice", "exp": time.Now().Add(time.Minute).Unix()}
	ctx := context.Background()

	rsTok, _, err := rs.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)
	esTok, _, err := es.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)

	// Either verifier decodes either token: verification is a ring property.
	for _, v := range []*iam.RingVerifier{rs, es} {
		got, err := v.Decode(ctx, rsTok)
		require.NoError(t, err)
		assert.Equal(t, "RS256", got.Header["alg"])
		assert.Equal(t, "sig-rsa", got.Header["kid"])
		got, err = v.Decode(ctx, esTok)
		require.NoError(t, err)
		assert.Equal(t, "ES256", got.Header["alg"])
		assert.Equal(t, "sig-ec", got.Header["kid"])
		_, err = v.Validate(ctx, esTok)
		require.NoError(t, err)
	}

	// Unknown kid.
	stranger := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: static(ecOther, "sig-unknown")}, Keys: keys}
	tok, _, err := stranger.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)
	_, err = rs.Decode(ctx, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a published signing key")

	// Known kid, wrong key type behind it: ES256 token naming the RSA kid.
	impostor := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: static(ecOther, "sig-rsa")}, Keys: keys}
	tok, _, err = impostor.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)
	_, err = rs.Decode(ctx, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match the key type")

	// RS256 token naming the EC kid.
	impostor = &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: static(rsaKey, "sig-ec")}, Keys: keys}
	tok, _, err = impostor.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)
	_, err = es.Decode(ctx, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not match the key type")

	// No kid at all.
	plain := &fositejwt.DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return rsaKey, nil }}
	tok, _, err = plain.Generate(ctx, claims, fixedHeader{})
	require.NoError(t, err)
	_, err = rs.Decode(ctx, tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no kid")

	// A refusal maps to fosite's signature-mismatch class.
	var ve *fositejwt.ValidationError
	require.ErrorAs(t, err, &ve)
	assert.True(t, ve.Has(fositejwt.ValidationErrorSignatureInvalid))
}
