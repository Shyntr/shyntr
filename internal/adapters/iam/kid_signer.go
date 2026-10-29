package iam

import (
	"context"
	"errors"

	fositejwt "github.com/ory/fosite/token/jwt"
)

// ActiveSigningKeyFunc returns the private key that signs tokens right now together
// with the "kid" under which its public half is published in the JWKS. Both values
// must come from the same lookup so a key promotion between two calls can never pair
// one key with the other key's kid.
type ActiveSigningKeyFunc func(ctx context.Context) (key interface{}, kid string, err error)

// KidSigner is a fosite jwt.Signer that stamps the "kid" JOSE header at signing time
// from the very key it signs with. Session-carried headers cannot be trusted for this:
// fosite restores the stored authorization-time session into the token request before
// it signs, so a kid written there is stale after a key rotation.
type KidSigner struct {
	GetActiveKey ActiveSigningKeyFunc
}

var _ fositejwt.Signer = (*KidSigner)(nil)

func (s *KidSigner) keyOnly(ctx context.Context) (interface{}, error) {
	key, _, err := s.GetActiveKey(ctx)
	return key, err
}

func (s *KidSigner) delegate() *fositejwt.DefaultSigner {
	return &fositejwt.DefaultSigner{GetPrivateKey: s.keyOnly}
}

// Generate signs claims with the active key and forces the header "kid" to that key's id.
func (s *KidSigner) Generate(ctx context.Context, claims fositejwt.MapClaims, header fositejwt.Mapper) (string, string, error) {
	key, kid, err := s.GetActiveKey(ctx)
	if err != nil {
		return "", "", err
	}
	if kid == "" {
		return "", "", errors.New("active signing key has an empty kid")
	}

	pinned := &fositejwt.DefaultSigner{GetPrivateKey: func(context.Context) (interface{}, error) { return key, nil }}
	return pinned.Generate(ctx, claims, &kidHeader{inner: header, kid: kid})
}

func (s *KidSigner) Validate(ctx context.Context, token string) (string, error) {
	return s.delegate().Validate(ctx, token)
}

func (s *KidSigner) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return s.delegate().Hash(ctx, in)
}

func (s *KidSigner) Decode(ctx context.Context, token string) (*fositejwt.Token, error) {
	return s.delegate().Decode(ctx, token)
}

func (s *KidSigner) GetSignature(ctx context.Context, token string) (string, error) {
	return s.delegate().GetSignature(ctx, token)
}

func (s *KidSigner) GetSigningMethodLength(ctx context.Context) int {
	return s.delegate().GetSigningMethodLength(ctx)
}

// kidHeader overlays a fixed "kid" on top of a session-provided header map.
type kidHeader struct {
	inner fositejwt.Mapper
	kid   string
}

var _ fositejwt.Mapper = (*kidHeader)(nil)

func (h *kidHeader) ToMap() map[string]interface{} {
	out := make(map[string]interface{})
	if h.inner != nil {
		for k, v := range h.inner.ToMap() {
			out[k] = v
		}
	}
	out["kid"] = h.kid
	return out
}

func (h *kidHeader) Add(key string, value interface{}) {
	if h.inner != nil {
		h.inner.Add(key, value)
	}
}

func (h *kidHeader) Get(key string) interface{} {
	if key == "kid" {
		return h.kid
	}
	if h.inner == nil {
		return nil
	}
	return h.inner.Get(key)
}
