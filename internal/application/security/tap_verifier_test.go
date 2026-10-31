package security_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	tapClientID = "tap-client"
	tapTokenURL = "http://issuer.test/t/tenant-a/oauth2/token"
)

type fakeKeys struct {
	set *jose.JSONWebKeySet
	err error
}

func (f fakeKeys) SigningKeySet(context.Context) (*jose.JSONWebKeySet, error) { return f.set, f.err }

type fakeJTIs struct {
	seen map[string]time.Time
	fail bool
	// saveFails makes Save fail; raceOnSave also records the jti first, as a
	// concurrent request that won the race would have.
	saveFails  bool
	raceOnSave bool
}

func newFakeJTIs() *fakeJTIs { return &fakeJTIs{seen: map[string]time.Time{}} }

func (f *fakeJTIs) Exists(_ context.Context, _ string, jti string) (bool, error) {
	if f.fail {
		return false, errors.New("store down")
	}
	_, ok := f.seen[jti]
	return ok, nil
}

func (f *fakeJTIs) Save(_ context.Context, _ string, jti string, exp time.Time) error {
	if f.fail {
		return errors.New("store down")
	}
	if f.saveFails {
		if f.raceOnSave {
			f.seen[jti] = exp
			return errors.New("duplicate key")
		}
		return errors.New("store down")
	}
	f.seen[jti] = exp
	return nil
}

type tapFixture struct {
	ecKey   *ecdsa.PrivateKey
	rsaKey  *rsa.PrivateKey
	keys    *jose.JSONWebKeySet
	now     time.Time
	jtis    *fakeJTIs
	policy  *model.TAPPolicy
	verify  *security.TAPVerifier
	counter int
}

func newTAPFixture(t *testing.T) *tapFixture {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	f := &tapFixture{
		ecKey:  ec,
		rsaKey: rsaKey,
		keys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &ec.PublicKey, KeyID: "ec-1", Algorithm: string(jose.ES256), Use: "sig"},
			{Key: &rsaKey.PublicKey, KeyID: "rsa-1", Algorithm: string(jose.RS256), Use: "sig"},
			{Key: &rsaKey.PublicKey, KeyID: "rsa-noalg"},
		}},
		now:  time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC),
		jtis: newFakeJTIs(),
		policy: &model.TAPPolicy{
			Enabled:                  true,
			AllowedSubjectPatterns:   []string{"alice", "svc-*"},
			AllowedPassthroughClaims: []string{"dept", "ticket"},
			MaxAssertionAge:          "300s",
		},
	}
	f.verify = &security.TAPVerifier{JTIs: f.jtis, Now: func() time.Time { return f.now }}
	return f
}

func (f *tapFixture) input() security.TAPVerifierInput {
	return security.TAPVerifierInput{ClientID: tapClientID, TokenEndpointURL: tapTokenURL, Policy: f.policy, Keys: fakeKeys{set: f.keys}}
}

func (f *tapFixture) baseClaims() map[string]interface{} {
	f.counter++
	return map[string]interface{}{
		"iss": tapClientID,
		"sub": "alice",
		"aud": tapTokenURL,
		"iat": f.now.Unix(),
		"exp": f.now.Add(2 * time.Minute).Unix(),
		"jti": "jti-" + string(rune('a'+f.counter)),
	}
}

func (f *tapFixture) sign(t *testing.T, alg jose.SignatureAlgorithm, key interface{}, kid string, claims map[string]interface{}, headers map[jose.HeaderKey]interface{}) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	for k, v := range headers {
		opts = opts.WithHeader(k, v)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)
	return raw
}

func requireReason(t *testing.T, err error, want model.TAPReason) {
	t.Helper()
	require.Error(t, err)
	var tapErr *security.TAPError
	require.True(t, errors.As(err, &tapErr), "expected *TAPError, got %T: %v", err, err)
	assert.Equal(t, want, tapErr.Reason)
	assert.NotEmpty(t, tapErr.Hint)
}

func TestTAPVerifier_AcceptsValidAssertionAndFiltersClaims(t *testing.T) {
	f := newTAPFixture(t)
	claims := f.baseClaims()
	claims["sub"] = "svc-payments"
	claims["scope"] = "openid profile"
	claims["dept"] = "finance"
	claims["ticket"] = map[string]interface{}{"id": 42}
	claims["secret"] = "must-not-pass"
	claims["act"] = map[string]interface{}{"sub": "upstream-agent"}
	claims["tenant_id"] = "injected" // reserved: never a passthrough even if listed
	raw := f.sign(t, jose.ES256, f.ecKey, "ec-1", claims, nil)

	out, err := f.verify.Verify(context.Background(), raw, f.input())
	require.NoError(t, err)
	assert.Equal(t, "svc-payments", out.Subject)
	assert.Equal(t, []string{"openid", "profile"}, out.Scopes)
	assert.Equal(t, map[string]interface{}{"sub": "upstream-agent"}, out.Act)
	assert.Equal(t, "finance", out.Passthrough["dept"])
	assert.Equal(t, map[string]interface{}{"id": float64(42)}, out.Passthrough["ticket"], "copied as-is, no coercion beyond JSON decoding")
	_, leaked := out.Passthrough["secret"]
	assert.False(t, leaked, "claims outside the allow-list are dropped")
	_, reserved := out.Passthrough["tenant_id"]
	assert.False(t, reserved, "reserved claims are never passed through")
	assert.Len(t, f.jtis.seen, 1, "jti recorded on acceptance")
}

func TestTAPVerifier_AcceptsRS256AndKeyWithoutAlg(t *testing.T) {
	f := newTAPFixture(t)
	raw := f.sign(t, jose.RS256, f.rsaKey, "rsa-1", f.baseClaims(), nil)
	_, err := f.verify.Verify(context.Background(), raw, f.input())
	require.NoError(t, err)

	raw = f.sign(t, jose.PS256, f.rsaKey, "rsa-noalg", f.baseClaims(), nil)
	_, err = f.verify.Verify(context.Background(), raw, f.input())
	require.NoError(t, err, "a key without alg inherits the (allow-listed) header alg")
}

func TestTAPVerifier_Refusals(t *testing.T) {
	cases := []struct {
		name   string
		build  func(f *tapFixture) (raw string, in security.TAPVerifierInput)
		reason model.TAPReason
	}{
		{"alg none", func(f *tapFixture) (string, security.TAPVerifierInput) {
			// A JWS with alg=none: header.payload. with an empty signature.
			return "eyJhbGciOiJub25lIiwia2lkIjoiZWMtMSJ9.eyJpc3MiOiJ0YXAtY2xpZW50In0.", f.input()
		}, model.TAPAlgRefused},
		{"HS256", func(f *tapFixture) (string, security.TAPVerifierInput) {
			return f.sign(t, jose.HS256, []byte("0123456789abcdef0123456789abcdef"), "ec-1", f.baseClaims(), nil), f.input()
		}, model.TAPAlgRefused},
		{"kid unknown", func(f *tapFixture) (string, security.TAPVerifierInput) {
			return f.sign(t, jose.ES256, f.ecKey, "nope", f.baseClaims(), nil), f.input()
		}, model.TAPKeyNotFound},
		{"kid missing", func(f *tapFixture) (string, security.TAPVerifierInput) {
			return f.sign(t, jose.ES256, f.ecKey, "", f.baseClaims(), nil), f.input()
		}, model.TAPKeyNotFound},
		{"no registered keys", func(f *tapFixture) (string, security.TAPVerifierInput) {
			in := f.input()
			in.Keys = fakeKeys{set: nil}
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil), in
		}, model.TAPKeyNotFound},
		{"alg mismatch with registered key", func(f *tapFixture) (string, security.TAPVerifierInput) {
			// rsa-1 is registered as RS256; signing with PS256 under that kid is refused.
			return f.sign(t, jose.PS256, f.rsaKey, "rsa-1", f.baseClaims(), nil), f.input()
		}, model.TAPAlgRefused},
		{"signature by another key", func(f *tapFixture) (string, security.TAPVerifierInput) {
			other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			return f.sign(t, jose.ES256, other, "ec-1", f.baseClaims(), nil), f.input()
		}, model.TAPSignatureInvalid},
		{"typ not JWT", func(f *tapFixture) (string, security.TAPVerifierInput) {
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), map[jose.HeaderKey]interface{}{jose.HeaderType: "at+jwt"}), f.input()
		}, model.TAPTypRefused},
		{"iss mismatch", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["iss"] = "someone-else"
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPIssuerMismatch},
		{"aud with extra value", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["aud"] = []string{tapTokenURL, "https://other"}
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPAudienceMismatch},
		{"aud wrong", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["aud"] = "http://issuer.test/t/tenant-b/oauth2/token"
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPAudienceMismatch},
		{"expired", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["iat"] = f.now.Add(-3 * time.Minute).Unix()
			c["exp"] = f.now.Add(-2 * time.Minute).Unix() // beyond the 60 s skew
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPExpired},
		{"exp missing", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			delete(c, "exp")
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPExpired},
		{"iat older than max_assertion_age", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["iat"] = f.now.Add(-10 * time.Minute).Unix()
			c["exp"] = f.now.Add(2 * time.Minute).Unix()
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPTooOld},
		{"iat missing", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			delete(c, "iat")
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPTooOld},
		{"nbf in the future", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["nbf"] = f.now.Add(5 * time.Minute).Unix()
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPNotYetValid},
		{"iat in the future", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["iat"] = f.now.Add(5 * time.Minute).Unix()
			c["exp"] = f.now.Add(7 * time.Minute).Unix()
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPNotYetValid},
		{"jti missing", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			delete(c, "jti")
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPJTIMissing},
		{"sub outside pattern", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			c["sub"] = "mallory"
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPSubjectRefused},
		{"sub missing", func(f *tapFixture) (string, security.TAPVerifierInput) {
			c := f.baseClaims()
			delete(c, "sub")
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input()
		}, model.TAPSubjectRefused},
		{"policy disabled", func(f *tapFixture) (string, security.TAPVerifierInput) {
			in := f.input()
			in.Policy = &model.TAPPolicy{Enabled: false}
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil), in
		}, model.TAPSubjectRefused},
		{"replay store unavailable", func(f *tapFixture) (string, security.TAPVerifierInput) {
			f.jtis.fail = true
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil), f.input()
		}, model.TAPReplayStoreUnavailable},
		{"replay store refuses the write", func(f *tapFixture) (string, security.TAPVerifierInput) {
			f.jtis.saveFails = true
			return f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil), f.input()
		}, model.TAPReplayStoreUnavailable},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			f := newTAPFixture(t)
			raw, in := tc.build(f)
			_, err := f.verify.Verify(context.Background(), raw, in)
			requireReason(t, err, tc.reason)
			if tc.reason != model.TAPJTIReplayed {
				assert.Empty(t, f.jtis.seen, "a refused assertion must not consume its jti")
			}
		})
	}
}

func TestTAPVerifier_RefusesReplayedJTI(t *testing.T) {
	f := newTAPFixture(t)
	raw := f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil)

	_, err := f.verify.Verify(context.Background(), raw, f.input())
	require.NoError(t, err)

	_, err = f.verify.Verify(context.Background(), raw, f.input())
	requireReason(t, err, model.TAPJTIReplayed)
}

func TestTAPVerifier_ClockSkewTolerated(t *testing.T) {
	f := newTAPFixture(t)
	c := f.baseClaims()
	c["exp"] = f.now.Add(-30 * time.Second).Unix() // expired, but within the 60 s skew
	c["nbf"] = f.now.Add(30 * time.Second).Unix()  // not yet valid, but within skew
	raw := f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil)
	_, err := f.verify.Verify(context.Background(), raw, f.input())
	require.NoError(t, err)
}

func TestTAPPolicy_Validate(t *testing.T) {
	ok := &model.TAPPolicy{Enabled: true, AllowedSubjectPatterns: []string{"svc-*"}, AllowedPassthroughClaims: []string{"dept"}}
	require.NoError(t, ok.Validate())
	assert.Equal(t, "5m0s", ok.MaxAssertionAge, "empty max_assertion_age normalised to the default")

	tooLong := &model.TAPPolicy{MaxAssertionAge: "20m"}
	require.Error(t, tooLong.Validate())

	reserved := &model.TAPPolicy{AllowedPassthroughClaims: []string{"dept", "sub"}}
	err := reserved.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reserved")

	badGlob := &model.TAPPolicy{AllowedSubjectPatterns: []string{"svc-?"}}
	require.Error(t, badGlob.Validate())

	assert.True(t, ok.SubjectAllowed("svc-payments"))
	assert.False(t, ok.SubjectAllowed("alice"))
	assert.True(t, (&model.TAPPolicy{AllowedSubjectPatterns: []string{"spiffe://td/ns/*"}}).SubjectAllowed("spiffe://td/ns/payments/sa"), "'*' spans '/' in identifiers")
}

// TestTAPVerifier_ConcurrentReplayIsAReplayNotAnOutage: the store refuses a second
// save of the same scoped jti. When that happens after a negative Exists, another
// request used the jti in between: TAP_JTI_REPLAYED, not an outage.
func TestTAPVerifier_ConcurrentReplayIsAReplayNotAnOutage(t *testing.T) {
	f := newTAPFixture(t)
	f.jtis.saveFails = true
	f.jtis.raceOnSave = true
	_, err := f.verify.Verify(context.Background(), f.sign(t, jose.ES256, f.ecKey, "ec-1", f.baseClaims(), nil), f.input())
	requireReason(t, err, model.TAPJTIReplayed)
}

// TestTAPVerifier_ClockSkewIsConfigurable: CLOCK_SKEW (S7b) replaces the constant.
// An assertion that expired 30 s ago is inside the default 60 s tolerance and
// outside a configured 10 s one.
func TestTAPVerifier_ClockSkewIsConfigurable(t *testing.T) {
	claims := func(f *tapFixture) map[string]interface{} {
		c := f.baseClaims()
		c["iat"] = f.now.Add(-2 * time.Minute).Unix()
		c["exp"] = f.now.Add(-30 * time.Second).Unix()
		return c
	}

	f := newTAPFixture(t)
	_, err := f.verify.Verify(context.Background(), f.sign(t, jose.ES256, f.ecKey, "ec-1", claims(f), nil), f.input())
	require.NoError(t, err, "within the default 60 s skew")

	f = newTAPFixture(t)
	f.verify.ClockSkew = 10 * time.Second
	_, err = f.verify.Verify(context.Background(), f.sign(t, jose.ES256, f.ecKey, "ec-1", claims(f), nil), f.input())
	requireReason(t, err, model.TAPExpired)

	f = newTAPFixture(t)
	f.verify.ClockSkew = 10 * time.Second
	c := f.baseClaims()
	c["iat"] = f.now.Add(30 * time.Second).Unix()
	_, err = f.verify.Verify(context.Background(), f.sign(t, jose.ES256, f.ecKey, "ec-1", c, nil), f.input())
	requireReason(t, err, model.TAPNotYetValid)
}
