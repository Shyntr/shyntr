package port

import (
	"context"
	"errors"

	"github.com/Shyntr/shyntr/internal/domain/model"
)

var ErrKeyNotFound = errors.New("critical: no active key found for use type ")

type CryptoKeyRepository interface {
	Save(ctx context.Context, key *model.CryptoKey) error
	GetActiveKey(ctx context.Context, use string) (*model.CryptoKey, error)
	GetKeysByStates(ctx context.Context, use string, states []model.KeyState) ([]*model.CryptoKey, error)
	// GetActiveKeyByAlgorithm returns the ACTIVE key of one (use, algorithm) pair. The
	// key ring holds several ACTIVE signing keys of different algorithms side by side
	// (RS256 and ES256), so use alone no longer identifies a key.
	GetActiveKeyByAlgorithm(ctx context.Context, use, algorithm string) (*model.CryptoKey, error)
	// GetKeysByStatesAndAlgorithm is GetKeysByStates narrowed to one algorithm.
	GetKeysByStatesAndAlgorithm(ctx context.Context, use, algorithm string, states []model.KeyState) ([]*model.CryptoKey, error)
	DeleteKey(ctx context.Context, id string) error
}

type BlacklistedJTIRepository interface {
	// Save records a jti in its (tenant, client) scope. A second Save of the same
	// scoped jti fails (unique key), so a concurrent replay cannot both succeed.
	Save(ctx context.Context, jti *model.BlacklistedJTI) error
	// Exists reports whether jti was seen in the (tenantID, clientID) scope, or as a
	// legacy unscoped row (fail-closed).
	Exists(ctx context.Context, tenantID, clientID, jti string) (bool, error)
}
