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

func setupOutboundPolicyRepoTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:outbound_repo_%d?mode=memory&cache=shared", time.Now().UnixNano())), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.OutboundPolicyGORM{}))
	return db
}

// flags reads the eight boolean fields of a policy in a fixed order.
func flags(p *model.OutboundPolicy) map[string]bool {
	return map[string]bool{
		"Enabled": p.Enabled, "BlockPrivateIPs": p.BlockPrivateIPs, "BlockLoopbackIPs": p.BlockLoopbackIPs,
		"BlockLinkLocalIPs": p.BlockLinkLocalIPs, "BlockMulticastIPs": p.BlockMulticastIPs,
		"BlockLocalhostNames": p.BlockLocalhostNames, "DisableRedirects": p.DisableRedirects,
		"RequireDNSResolve": p.RequireDNSResolve,
	}
}

func setFlag(p *model.OutboundPolicy, name string, v bool) {
	switch name {
	case "Enabled":
		p.Enabled = v
	case "BlockPrivateIPs":
		p.BlockPrivateIPs = v
	case "BlockLoopbackIPs":
		p.BlockLoopbackIPs = v
	case "BlockLinkLocalIPs":
		p.BlockLinkLocalIPs = v
	case "BlockMulticastIPs":
		p.BlockMulticastIPs = v
	case "BlockLocalhostNames":
		p.BlockLocalhostNames = v
	case "DisableRedirects":
		p.DisableRedirects = v
	case "RequireDNSResolve":
		p.RequireDNSResolve = v
	default:
		panic(name)
	}
}

func policyWith(tenantID string, value bool) *model.OutboundPolicy {
	p := &model.OutboundPolicy{
		ID: "p-" + tenantID, TenantID: tenantID, Name: tenantID, Target: model.OutboundTargetSPIFFEBundle,
		AllowedSchemes: []string{"https"}, AllowedHostPatterns: []string{"*"}, AllowedPathPatterns: []string{"/*"},
		AllowedPorts: []int{443}, RequestTimeoutSeconds: 5, MaxResponseBytes: 65536,
	}
	for name := range flags(p) {
		setFlag(p, name, value)
	}
	return p
}

// Create stores exactly the boolean values it is given, including false: the
// model's column defaults (default:true) must not replace a false from the caller.
func TestOutboundPolicyRepository_CreateStoresFalse(t *testing.T) {
	t.Parallel()
	db := setupOutboundPolicyRepoTestDB(t)
	repo := repository.NewOutboundPolicyRepository(db)
	ctx := context.Background()

	for name := range flags(&model.OutboundPolicy{}) {
		p := policyWith("t-"+name, true)
		setFlag(p, name, false)
		require.NoError(t, repo.Create(ctx, p))
		got, err := repo.GetByID(ctx, p.ID)
		require.NoError(t, err)
		assert.Equal(t, flags(p), flags(got), "%s false, the others true", name)
	}

	all := policyWith("t-all-false", false)
	require.NoError(t, repo.Create(ctx, all))
	got, err := repo.GetByID(ctx, all.ID)
	require.NoError(t, err)
	assert.Equal(t, flags(all), flags(got), "all false")
}

func TestOutboundPolicyRepository_CreateThenUpdateRoundTrips(t *testing.T) {
	t.Parallel()
	db := setupOutboundPolicyRepoTestDB(t)
	repo := repository.NewOutboundPolicyRepository(db)
	ctx := context.Background()

	p := policyWith("t-round-trip", false)
	require.NoError(t, repo.Create(ctx, p))
	for _, v := range []bool{true, false} {
		next := policyWith("t-round-trip", v)
		require.NoError(t, repo.Update(ctx, next))
		got, err := repo.GetByID(ctx, p.ID)
		require.NoError(t, err)
		assert.Equal(t, flags(next), flags(got), "after an update to %v", v)
	}
}

// The column defaults themselves are unchanged: a row written without the flags
// (as an old row or a raw insert would be) still gets true.
func TestOutboundPolicyModel_ColumnDefaultsUnchanged(t *testing.T) {
	t.Parallel()
	db := setupOutboundPolicyRepoTestDB(t)
	require.NoError(t, db.Exec(`INSERT INTO outbound_policy_gorms (id, tenant_id, target, name) VALUES ('raw', 't-raw', 'webhook_delivery', 'raw')`).Error)
	var row models.OutboundPolicyGORM
	require.NoError(t, db.First(&row, "id = ?", "raw").Error)
	assert.True(t, row.Enabled && row.BlockPrivateIPs && row.BlockLoopbackIPs && row.BlockLinkLocalIPs &&
		row.BlockMulticastIPs && row.BlockLocalhostNames && row.DisableRedirects && row.RequireDNSResolve)
	assert.Equal(t, int64(10), row.RequestTimeoutSeconds)
	assert.Equal(t, int64(2097152), row.MaxResponseBytes)
}
