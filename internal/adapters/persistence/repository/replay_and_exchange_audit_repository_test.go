package repository_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/repository"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupReplayAuditDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:replay_audit_%d?mode=memory&cache=shared", time.Now().UnixNano())), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.BlacklistedJTIGORM{}, &models.TokenExchangeAuditGORM{}))
	return db
}

// TestBlacklistedJTIRepository_ScopedKey pins Q5: (tenant, client, jti) is the key,
// a duplicate in one scope is refused by the store itself, and an unscoped legacy
// row still blocks every scope (fail-closed).
func TestBlacklistedJTIRepository_ScopedKey(t *testing.T) {
	t.Parallel()
	db := setupReplayAuditDB(t)
	repo := repository.NewBlacklistedJTIRepository(db)
	ctx := context.Background()
	exp := time.Now().Add(time.Minute)

	require.NoError(t, repo.Save(ctx, &model.BlacklistedJTI{TenantID: "tenant-a", ClientID: "client-1", JTI: "j1", ExpiresAt: exp}))

	seen, err := repo.Exists(ctx, "tenant-a", "client-1", "j1")
	require.NoError(t, err)
	assert.True(t, seen)

	for _, scope := range [][2]string{{"tenant-a", "client-2"}, {"tenant-b", "client-1"}, {"tenant-a", ""}} {
		seen, err = repo.Exists(ctx, scope[0], scope[1], "j1")
		require.NoError(t, err)
		assert.False(t, seen, "jti in another scope %v must not collide", scope)
	}

	require.NoError(t, repo.Save(ctx, &model.BlacklistedJTI{TenantID: "tenant-a", ClientID: "client-2", JTI: "j1", ExpiresAt: exp}),
		"the same jti in another client's scope is a different entry")
	assert.Error(t, repo.Save(ctx, &model.BlacklistedJTI{TenantID: "tenant-a", ClientID: "client-1", JTI: "j1", ExpiresAt: exp}),
		"a second save in the same scope must fail, so a concurrent replay cannot pass")

	// A row from before the key was scoped: empty tenant and client.
	require.NoError(t, db.Create(&models.BlacklistedJTIGORM{JTI: "legacy", ExpiresAt: exp}).Error)
	for _, scope := range [][2]string{{"tenant-a", "client-1"}, {"tenant-b", "client-9"}, {"tenant-a", ""}} {
		seen, err = repo.Exists(ctx, scope[0], scope[1], "legacy")
		require.NoError(t, err)
		assert.True(t, seen, "a legacy unscoped jti blocks scope %v until it expires", scope)
	}
}

func TestTokenExchangeAuditRepository_ClosedVocabulary(t *testing.T) {
	t.Parallel()
	db := setupReplayAuditDB(t)
	repo := repository.NewTokenExchangeAuditRepository(db)
	ctx := context.Background()
	exp := time.Now().Add(time.Minute).UTC().Truncate(time.Second)

	require.NoError(t, repo.Record(ctx, &model.TokenExchangeAudit{
		TenantID: "tenant-a", ClientID: "c", Subject: "alice", Outcome: model.ExchangeIssued, IssuedJTI: "j", IssuedExp: &exp,
	}))
	require.NoError(t, repo.Record(ctx, &model.TokenExchangeAudit{
		TenantID: "tenant-a", ClientID: "c", Outcome: model.ExchangeRefused, Reason: model.ExchangeReasonTAPJTIReplayed,
	}))

	assert.Error(t, repo.Record(ctx, &model.TokenExchangeAudit{TenantID: "tenant-a", Outcome: model.ExchangeRefused, Reason: "MADE_UP"}))
	assert.Error(t, repo.Record(ctx, &model.TokenExchangeAudit{TenantID: "tenant-a", Outcome: model.ExchangeRefused}))
	assert.Error(t, repo.Record(ctx, &model.TokenExchangeAudit{TenantID: "tenant-a", Outcome: model.ExchangeIssued, Reason: model.ExchangeReasonScopeInvalid}))
	assert.Error(t, repo.Record(ctx, &model.TokenExchangeAudit{TenantID: "tenant-a", Outcome: "MAYBE"}))

	var rows []models.TokenExchangeAuditGORM
	require.NoError(t, db.Order("created_at").Find(&rows).Error)
	require.Len(t, rows, 2, "rejected entries are not written")
	for _, r := range rows {
		assert.NotEmpty(t, r.ID)
		assert.False(t, r.CreatedAt.IsZero())
	}
	issued := rows[0]
	if issued.Outcome != string(model.ExchangeIssued) {
		issued = rows[1]
	}
	require.NotNil(t, issued.IssuedExp)
	assert.True(t, exp.Equal(issued.IssuedExp.UTC()))
}
