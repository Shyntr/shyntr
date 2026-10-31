package utils_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memKeyRepo is an in-memory port.CryptoKeyRepository with the same query semantics
// as the GORM repository (exact match on use / algorithm / state).
type memKeyRepo struct {
	mu   sync.Mutex
	keys map[string]*model.CryptoKey
}

func newMemKeyRepo() *memKeyRepo { return &memKeyRepo{keys: map[string]*model.CryptoKey{}} }

func (r *memKeyRepo) Save(_ context.Context, key *model.CryptoKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *key
	if existing, ok := r.keys[key.ID]; ok {
		cp.CreatedAt = existing.CreatedAt
	} else if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	r.keys[key.ID] = &cp
	return nil
}

func (r *memKeyRepo) GetActiveKey(ctx context.Context, use string) (*model.CryptoKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.keys {
		if k.Use == use && k.State == model.KeyStateActive {
			cp := *k
			return &cp, nil
		}
	}
	return nil, port.ErrKeyNotFound
}

func (r *memKeyRepo) GetActiveKeyByAlgorithm(_ context.Context, use, alg string) (*model.CryptoKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, k := range r.keys {
		if k.Use == use && k.Algorithm == alg && k.State == model.KeyStateActive {
			cp := *k
			return &cp, nil
		}
	}
	return nil, port.ErrKeyNotFound
}

func (r *memKeyRepo) GetKeysByStates(_ context.Context, use string, states []model.KeyState) ([]*model.CryptoKey, error) {
	return r.filter(use, "", states), nil
}

func (r *memKeyRepo) GetKeysByStatesAndAlgorithm(_ context.Context, use, alg string, states []model.KeyState) ([]*model.CryptoKey, error) {
	return r.filter(use, alg, states), nil
}

func (r *memKeyRepo) filter(use, alg string, states []model.KeyState) []*model.CryptoKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []*model.CryptoKey
	for _, k := range r.keys {
		if k.Use != use || (alg != "" && k.Algorithm != alg) {
			continue
		}
		for _, s := range states {
			if k.State == s {
				cp := *k
				out = append(out, &cp)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *memKeyRepo) DeleteKey(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.keys, id)
	return nil
}

func (r *memKeyRepo) age(id string, by time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[id].CreatedAt = r.keys[id].CreatedAt.Add(-by)
}

func (r *memKeyRepo) get(id string) *model.CryptoKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys[id]
}

func newTestKeyManager(t *testing.T, repo port.CryptoKeyRepository, mutate func(*config.Config)) utils.KeyManager {
	t.Helper()
	logger.InitLogger("error")
	cfg := &config.Config{AppSecret: "12345678901234567890123456789012", AutoKeyRotationEnabled: true}
	if mutate != nil {
		mutate(cfg)
	}
	return utils.NewKeyManager(repo, cfg)
}

func seedRSA(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return key, base64.StdEncoding.EncodeToString(pemBytes)
}

func seedEC(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return key, base64.StdEncoding.EncodeToString(pemBytes)
}

func kidsOf(keys []*model.CryptoKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.ID)
	}
	return out
}

// TestKeyManager_RingHoldsRSAAndECSideBySide: the two signing kinds coexist under
// use "sig"; the RSA-typed methods see only RSA, GetActiveSigner picks by algorithm,
// GetVerificationKeys and the JWKS carry both.
func TestKeyManager_RingHoldsRSAAndECSideBySide(t *testing.T) {
	repo := newMemKeyRepo()
	rsaSeed, rsaB64 := seedRSA(t)
	ecSeed, ecB64 := seedEC(t)
	km := newTestKeyManager(t, repo, func(c *config.Config) {
		c.RSAPrivateKeyBase64 = rsaB64
		c.ECPrivateKeyBase64 = ecB64
	})
	ctx := context.Background()

	rsaKey, rsaKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	assert.True(t, rsaSeed.Equal(rsaKey), "RSA seed must be used")

	ecSigner, ecKid, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	ecKey, ok := ecSigner.(*ecdsa.PrivateKey)
	require.True(t, ok)
	assert.True(t, ecSeed.Equal(ecKey), "EC seed must be used")
	assert.NotEqual(t, rsaKid, ecKid)
	assert.Regexp(t, `^sig-[0-9a-f]{8}$`, ecKid, "EC kid has the same shape as the RSA kid")

	rsSigner, rsKid, err := km.GetActiveSigner(ctx, utils.AlgRS256)
	require.NoError(t, err)
	assert.Equal(t, rsaKid, rsKid)
	assert.Same(t, rsaKey, rsSigner.(*rsa.PrivateKey))

	// The RSA-typed method still returns the RSA key with an EC key ACTIVE alongside.
	again, againKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	assert.Equal(t, rsaKid, againKid)
	assert.True(t, rsaSeed.Equal(again))

	// Stored shapes.
	assert.Equal(t, utils.AlgES256, repo.get(ecKid).Algorithm)
	assert.Equal(t, "sig", repo.get(ecKid).Use)
	assert.Equal(t, model.KeyStateActive, repo.get(ecKid).State)
	assert.NotEmpty(t, repo.get(ecKid).CertData)
	assert.Equal(t, utils.AlgRS256, repo.get(rsaKid).Algorithm)

	ring, err := km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.Len(t, ring, 2)
	assert.IsType(t, &rsa.PublicKey{}, ring[rsaKid])
	assert.IsType(t, &ecdsa.PublicKey{}, ring[ecKid])

	jwks, err := km.GetPublicJWKS(ctx)
	require.NoError(t, err)
	require.Len(t, jwks.Key(ecKid), 1)
	entry := jwks.Key(ecKid)[0]
	assert.Equal(t, "ES256", entry.Algorithm)
	assert.Equal(t, "sig", entry.Use)
	pub, ok := entry.Key.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.Equal(t, elliptic.P256(), pub.Curve)
	require.Len(t, jwks.Key(rsaKid), 1)
	assert.Equal(t, "RS256", jwks.Key(rsaKid)[0].Algorithm)

	_, _, err = km.GetActiveSigner(ctx, "EdDSA")
	require.Error(t, err)
}

// TestKeyManager_ECSeedMustBeP256: a non-P-256 seed is refused and a key is generated.
func TestKeyManager_ECSeedMustBeP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	b64 := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	km := newTestKeyManager(t, newMemKeyRepo(), func(c *config.Config) { c.ECPrivateKeyBase64 = b64 })
	signer, _, err := km.GetActiveSigner(context.Background(), utils.AlgES256)
	require.NoError(t, err)
	got := signer.(*ecdsa.PrivateKey)
	assert.Equal(t, elliptic.P256(), got.Curve)
	assert.False(t, key.Equal(got))
}

// TestKeyManager_RotationRunsPerAlgorithm: RSA and EC rotate independently through
// PENDING -> ACTIVE -> PASSIVE -> deleted, the demoted key stays in the verification
// ring while PASSIVE, and the enc kind is untouched by the sig rotations.
func TestKeyManager_RotationRunsPerAlgorithm(t *testing.T) {
	repo := newMemKeyRepo()
	_, rsaB64 := seedRSA(t)
	km := newTestKeyManager(t, repo, func(c *config.Config) { c.RSAPrivateKeyBase64 = rsaB64 })
	ctx := context.Background()

	_, rsaKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	_, ecKid, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	_, encKid, err := km.GetActivePrivateKey(ctx, "enc")
	require.NoError(t, err)

	// Nothing is due: no change.
	require.NoError(t, km.RotateKeys(ctx))
	all := []model.KeyState{model.KeyStatePending, model.KeyStateActive, model.KeyStatePassive}
	sig, _ := repo.GetKeysByStates(ctx, "sig", all)
	assert.ElementsMatch(t, []string{rsaKid, ecKid}, kidsOf(sig))

	// Only the EC key ages past the ACTIVE TTL: an EC PENDING key appears, RSA untouched.
	repo.age(ecKid, utils.RotationActiveTTL+time.Minute)
	require.NoError(t, km.RotateKeys(ctx))
	ecPending, _ := repo.GetKeysByStatesAndAlgorithm(ctx, "sig", utils.AlgES256, []model.KeyState{model.KeyStatePending})
	require.Len(t, ecPending, 1)
	rsaPending, _ := repo.GetKeysByStatesAndAlgorithm(ctx, "sig", utils.AlgRS256, []model.KeyState{model.KeyStatePending})
	assert.Empty(t, rsaPending)
	pendingKid := ecPending[0].ID

	// The PENDING key is already verifiable (published) but does not sign yet.
	ring, err := km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.Contains(t, ring, pendingKid)
	_, stillKid, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	assert.Equal(t, ecKid, stillKid)

	// Past the PENDING TTL it is promoted; the old key is PASSIVE and still verifiable.
	repo.age(pendingKid, utils.RotationPendingTTL+time.Minute)
	require.NoError(t, km.RotateKeys(ctx))
	assert.Equal(t, model.KeyStateActive, repo.get(pendingKid).State)
	assert.Equal(t, model.KeyStatePassive, repo.get(ecKid).State)
	signer, newKid, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	assert.Equal(t, pendingKid, newKid, "cache must be evicted on promotion")
	assert.IsType(t, &ecdsa.PrivateKey{}, signer)
	ring, err = km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.Contains(t, ring, ecKid, "PASSIVE key stays in the verification ring")
	assert.Contains(t, ring, pendingKid)
	assert.Contains(t, ring, rsaKid)
	assert.NotContains(t, ring, encKid, "encryption keys never verify signatures")

	// RSA is still where it was.
	_, rsaKidNow, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	assert.Equal(t, rsaKid, rsaKidNow)
	assert.Equal(t, model.KeyStateActive, repo.get(rsaKid).State)
	assert.Equal(t, model.KeyStateActive, repo.get(encKid).State)

	// Past ACTIVE+PASSIVE TTL the demoted EC key is destroyed and leaves the ring.
	repo.age(ecKid, utils.RotationPassiveTTL+time.Minute)
	require.NoError(t, km.RotateKeys(ctx))
	assert.Nil(t, repo.get(ecKid))
	ring, err = km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.NotContains(t, ring, ecKid)

	// The RSA lifecycle is the same machine: age -> PENDING -> promote.
	repo.age(rsaKid, utils.RotationActiveTTL+time.Minute)
	require.NoError(t, km.RotateKeys(ctx))
	rsaPending, _ = repo.GetKeysByStatesAndAlgorithm(ctx, "sig", utils.AlgRS256, []model.KeyState{model.KeyStatePending})
	require.Len(t, rsaPending, 1)
	assert.Equal(t, utils.AlgRS256, rsaPending[0].Algorithm)
	repo.age(rsaPending[0].ID, utils.RotationPendingTTL+time.Minute)
	require.NoError(t, km.RotateKeys(ctx))
	_, rsaKidNow, err = km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	assert.Equal(t, rsaPending[0].ID, rsaKidNow)
	assert.Equal(t, model.KeyStatePassive, repo.get(rsaKid).State)
	// EC active key is unaffected by the RSA promotion.
	_, ecNow, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	assert.Equal(t, pendingKid, ecNow)
}

// TestKeyManager_ImportKeyDemotesOnlyRSA: a manual RSA import demotes the RSA key,
// leaves the EC key ACTIVE, and the imported key verifies at once.
func TestKeyManager_ImportKeyDemotesOnlyRSA(t *testing.T) {
	repo := newMemKeyRepo()
	_, rsaB64 := seedRSA(t)
	km := newTestKeyManager(t, repo, func(c *config.Config) { c.RSAPrivateKeyBase64 = rsaB64 })
	ctx := context.Background()

	_, oldKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	_, ecKid, err := km.GetActiveSigner(ctx, utils.AlgES256)
	require.NoError(t, err)
	_, err = km.GetVerificationKeys(ctx)
	require.NoError(t, err)

	imported, _ := seedRSA(t)
	rec, err := km.ImportKey(ctx, "sig", imported, nil)
	require.NoError(t, err)

	assert.Equal(t, model.KeyStatePassive, repo.get(oldKid).State)
	assert.Equal(t, model.KeyStateActive, repo.get(ecKid).State)
	_, nowKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)
	assert.Equal(t, rec.ID, nowKid)

	ring, err := km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.Contains(t, ring, rec.ID, "imported key must verify without waiting for the cache TTL")
	assert.Contains(t, ring, oldKid)
	assert.Contains(t, ring, ecKid)
}

// racingKeyRepo runs afterSnapshot once, between reading the signing keys and
// returning them, to interleave a key write with a verification-ring refresh.
type racingKeyRepo struct {
	*memKeyRepo
	once          sync.Once
	afterSnapshot func()
}

func (r *racingKeyRepo) GetKeysByStates(ctx context.Context, use string, states []model.KeyState) ([]*model.CryptoKey, error) {
	snapshot, err := r.memKeyRepo.GetKeysByStates(ctx, use, states)
	if use == "sig" && r.afterSnapshot != nil {
		r.once.Do(r.afterSnapshot)
	}
	return snapshot, err
}

// TestKeyManager_RingRefreshDoesNotCacheSnapshotOlderThanAWrite is the regression test
// for a refresh racing a local key write: the first exchange creates the EC key while a
// refresh is reading the RSA-only ring. The refresh must not cache that stale snapshot,
// or tokens signed by the new EC key are refused for up to the cache TTL.
func TestKeyManager_RingRefreshDoesNotCacheSnapshotOlderThanAWrite(t *testing.T) {
	repo := &racingKeyRepo{memKeyRepo: newMemKeyRepo()}
	_, rsaB64 := seedRSA(t)
	km := newTestKeyManager(t, repo, func(c *config.Config) { c.RSAPrivateKeyBase64 = rsaB64 })
	ctx := context.Background()

	_, rsaKid, err := km.GetActivePrivateKey(ctx, "sig")
	require.NoError(t, err)

	var ecKid string
	repo.afterSnapshot = func() {
		_, kid, err := km.GetActiveSigner(ctx, utils.AlgES256)
		require.NoError(t, err)
		ecKid = kid
	}

	ring, err := km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, ecKid, "the interleaved write must have happened")
	assert.Contains(t, ring, rsaKid)
	assert.Contains(t, ring, ecKid, "the refresh must re-read after a write that raced it")

	cached, err := km.GetVerificationKeys(ctx)
	require.NoError(t, err)
	assert.Contains(t, cached, ecKid, "the cached ring must not be the pre-write snapshot")
}
