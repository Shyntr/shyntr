package persistence

import (
	"path/filepath"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func openMigrationTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	logger.InitLogger("error")
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "migration.db")), &gorm.Config{})
	require.NoError(t, err)
	return db
}

// preS3Schema builds the schema as it was before client_kind existed: the current
// schema with the column dropped.
func preS3Schema(t *testing.T, db *gorm.DB) {
	t.Helper()
	require.NoError(t, MigrateDB(db))
	require.NoError(t, db.Migrator().DropColumn(&models.OAuth2ClientGORM{}, "ClientKind"))
	require.False(t, db.Migrator().HasColumn(&models.OAuth2ClientGORM{}, "ClientKind"))
}

func insertLegacyClient(t *testing.T, db *gorm.DB, id string, public bool) {
	t.Helper()
	require.NoError(t, db.Table("o_auth2_clients").Create(map[string]interface{}{
		"id": id, "tenant_id": "default", "name": id, "public": public,
	}).Error)
}

func clientKinds(t *testing.T, db *gorm.DB) map[string]string {
	t.Helper()
	var rows []struct {
		ID         string
		ClientKind string
	}
	require.NoError(t, db.Table("o_auth2_clients").Select("id, client_kind").Scan(&rows).Error)
	out := map[string]string{}
	for _, r := range rows {
		out[r.ID] = r.ClientKind
	}
	return out
}

// TestMigrateDB_ClientKindFromPreS3Schema is the regression test for the S3
// migration: AutoMigrate adds client_kind with DEFAULT 'CONFIDENTIAL', so a backfill
// that runs after it finds no empty kind and every public client reads CONFIDENTIAL.
func TestMigrateDB_ClientKindFromPreS3Schema(t *testing.T) {
	t.Parallel()
	db := openMigrationTestDB(t)
	preS3Schema(t, db)
	insertLegacyClient(t, db, "spa", true)
	insertLegacyClient(t, db, "backend", false)

	require.NoError(t, MigrateDB(db))

	assert.Equal(t, map[string]string{
		"spa":     string(model.ClientKindPublic),
		"backend": string(model.ClientKindConfidential),
	}, clientKinds(t, db))
}

// TestMigrateDB_RepairsFaultyClientKind: a database already migrated by the faulty
// code holds public clients as CONFIDENTIAL. That pair is a contradiction Validate()
// refuses, so no correct row matches the repair; it runs on every migration.
func TestMigrateDB_RepairsFaultyClientKind(t *testing.T) {
	t.Parallel()
	db := openMigrationTestDB(t)
	require.NoError(t, MigrateDB(db))

	require.NoError(t, db.Table("o_auth2_clients").Create([]map[string]interface{}{
		{"id": "spa", "tenant_id": "default", "name": "spa", "public": true, "client_kind": string(model.ClientKindConfidential)},
		{"id": "backend", "tenant_id": "default", "name": "backend", "public": false, "client_kind": string(model.ClientKindConfidential)},
		{"id": "agent", "tenant_id": "default", "name": "agent", "public": false, "client_kind": string(model.ClientKindWorkload)},
		{"id": "mobile", "tenant_id": "default", "name": "mobile", "public": true, "client_kind": string(model.ClientKindPublic)},
	}).Error)

	require.NoError(t, MigrateDB(db))
	want := map[string]string{
		"spa":     string(model.ClientKindPublic),
		"backend": string(model.ClientKindConfidential),
		"agent":   string(model.ClientKindWorkload),
		"mobile":  string(model.ClientKindPublic),
	}
	assert.Equal(t, want, clientKinds(t, db))

	// Idempotent: a second migration changes nothing.
	require.NoError(t, MigrateDB(db))
	assert.Equal(t, want, clientKinds(t, db))
}

// TestEnforcePKCEOnInteractiveClients: the migrate command's OAuth 2.1 enforcement
// must not touch WORKLOAD clients, which have no authorization-code flow and are
// stored with enforce_pkce = false.
func TestEnforcePKCEOnInteractiveClients(t *testing.T) {
	t.Parallel()
	db := openMigrationTestDB(t)
	require.NoError(t, MigrateDB(db))
	require.NoError(t, db.Table("o_auth2_clients").Create([]map[string]interface{}{
		{"id": "agent", "tenant_id": "default", "name": "agent", "public": false, "client_kind": string(model.ClientKindWorkload), "enforce_pkce": false},
		{"id": "backend", "tenant_id": "default", "name": "backend", "public": false, "client_kind": string(model.ClientKindConfidential), "enforce_pkce": false},
		{"id": "spa", "tenant_id": "default", "name": "spa", "public": true, "client_kind": string(model.ClientKindPublic), "enforce_pkce": false},
	}).Error)

	require.NoError(t, EnforcePKCEOnInteractiveClients(db))
	require.NoError(t, EnforcePKCEOnInteractiveClients(db))

	var rows []struct {
		ID          string
		EnforcePKCE bool
	}
	require.NoError(t, db.Table("o_auth2_clients").Select("id, enforce_pkce").Scan(&rows).Error)
	got := map[string]bool{}
	for _, r := range rows {
		got[r.ID] = r.EnforcePKCE
	}
	assert.Equal(t, map[string]bool{"agent": false, "backend": true, "spa": true}, got)
}
