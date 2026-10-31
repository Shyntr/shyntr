package iam

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"

	fositejwt "github.com/ory/fosite/token/jwt"
)

// VerificationKeysFunc returns every public key a Shyntr-issued JWT may have been
// signed with (PENDING, ACTIVE and PASSIVE signing keys of every algorithm), by kid.
type VerificationKeysFunc func(ctx context.Context) (map[string]crypto.PublicKey, error)

// RingVerifier is a fosite jwt.Signer whose Generate side is one KidSigner (one
// algorithm, the active key of that algorithm) and whose Validate/Decode side selects
// the verification key by the token's "kid" across the whole key ring. A token signed
// by a key that has since been demoted to PASSIVE therefore keeps verifying until it
// expires, and a token signed by the ES256 exchange key verifies on the RS256 paths
// (introspection, userinfo) and vice versa.
//
// Refusals: no kid, unknown kid, an "alg" outside {RS256, ES256}, or an alg that does
// not match the selected key's type. The key type is never inferred from the header.
type RingVerifier struct {
	Generator *KidSigner
	Keys      VerificationKeysFunc
}

var _ fositejwt.Signer = (*RingVerifier)(nil)

func (r *RingVerifier) Generate(ctx context.Context, claims fositejwt.MapClaims, header fositejwt.Mapper) (string, string, error) {
	if r.Generator == nil {
		return "", "", errors.New("ring verifier has no generator")
	}
	return r.Generator.Generate(ctx, claims, header)
}

func (r *RingVerifier) Decode(ctx context.Context, token string) (*fositejwt.Token, error) {
	ring, err := r.Keys(ctx)
	if err != nil {
		return nil, err
	}
	return fositejwt.ParseWithClaims(token, fositejwt.MapClaims{}, func(t *fositejwt.Token) (interface{}, error) {
		return selectRingKey(ring, t)
	})
}

func (r *RingVerifier) Validate(ctx context.Context, token string) (string, error) {
	if _, err := r.Decode(ctx, token); err != nil {
		return "", err
	}
	return r.GetSignature(ctx, token)
}

func (r *RingVerifier) GetSignature(ctx context.Context, token string) (string, error) {
	return (&fositejwt.DefaultSigner{}).GetSignature(ctx, token)
}

func (r *RingVerifier) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return (&fositejwt.DefaultSigner{}).Hash(ctx, in)
}

func (r *RingVerifier) GetSigningMethodLength(ctx context.Context) int {
	return fositejwt.SHA256HashSize
}

// selectRingKey picks the verification key for an unverified token header.
func selectRingKey(ring map[string]crypto.PublicKey, t *fositejwt.Token) (interface{}, error) {
	refuse := func(text string) error {
		return &fositejwt.ValidationError{Errors: fositejwt.ValidationErrorSignatureInvalid, Inner: errors.New(text)}
	}

	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, refuse("token header carries no kid")
	}
	key, ok := ring[kid]
	if !ok {
		return nil, refuse("token kid is not a published signing key")
	}

	alg, _ := t.Header["alg"].(string)
	switch alg {
	case "RS256":
		if _, ok := key.(*rsa.PublicKey); !ok {
			return nil, refuse(fmt.Sprintf("alg RS256 does not match the key type of kid %q", kid))
		}
	case "ES256":
		ec, ok := key.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, refuse(fmt.Sprintf("alg ES256 does not match the key type of kid %q", kid))
		}
	default:
		return nil, refuse("token alg is not one Shyntr issues")
	}
	return key, nil
}
