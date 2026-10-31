package usecase_test

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/Shyntr/shyntr/internal/application/usecase"
	"github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/stretchr/testify/assert"
)

type fakeHealthRepo struct{ pingErr error }

func (f fakeHealthRepo) Ping(context.Context) error             { return f.pingErr }
func (f fakeHealthRepo) VerifyMigrations(context.Context) error { return nil }

// fakeKeys implements only what readiness uses; the embedded nil interface panics
// on any other call, which would show up as a test failure.
type fakeKeys struct {
	utils.KeyManager
	failAlg map[string]bool
}

func (f fakeKeys) GetActiveSigner(_ context.Context, alg string) (stdcrypto.Signer, string, error) {
	if f.failAlg[alg] {
		return nil, "", errors.New("key unavailable")
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k, "sig-test", nil
}

func TestHealthUseCase_CheckReadiness(t *testing.T) {
	ctx := context.Background()
	ok := usecase.NewHealthUseCase(fakeHealthRepo{}, fakeKeys{}).CheckReadiness(ctx)
	assert.True(t, ok.Ready)
	assert.Equal(t, usecase.Readiness{Ready: true, Database: "ok", RS256Key: "ok", ES256Key: "ok"}, ok)

	for name, tc := range map[string]struct {
		repo fakeHealthRepo
		keys fakeKeys
		want usecase.Readiness
	}{
		"database down": {fakeHealthRepo{pingErr: errors.New("down")}, fakeKeys{},
			usecase.Readiness{Database: "error", RS256Key: "ok", ES256Key: "ok"}},
		"rs256 key missing": {fakeHealthRepo{}, fakeKeys{failAlg: map[string]bool{utils.AlgRS256: true}},
			usecase.Readiness{Database: "ok", RS256Key: "error", ES256Key: "ok"}},
		"es256 key missing": {fakeHealthRepo{}, fakeKeys{failAlg: map[string]bool{utils.AlgES256: true}},
			usecase.Readiness{Database: "ok", RS256Key: "ok", ES256Key: "error"}},
	} {
		got := usecase.NewHealthUseCase(tc.repo, tc.keys).CheckReadiness(ctx)
		assert.False(t, got.Ready, name)
		assert.Equal(t, tc.want, got, name)
	}
}
