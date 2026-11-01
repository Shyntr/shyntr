package persistence

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestMigrateDB_SeedsLDAPOutboundPolicyDefaults(t *testing.T) {
	t.Parallel()

	logger.InitLogger("info")

	dbPath := filepath.Join(t.TempDir(), "persistence.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)

	require.NoError(t, MigrateDB(db))

	var row models.OutboundPolicyGORM
	require.NoError(t, db.Where("id = ?", "global-outbound-policy-ldap-auth").First(&row).Error)

	require.False(t, row.BlockPrivateIPs)
	require.True(t, row.BlockLoopbackIPs)
	require.True(t, row.BlockLinkLocalIPs)
	require.True(t, row.BlockLocalhostNames)
	require.True(t, row.RequireDNSResolve)
	require.Equal(t, "[]", row.AllowedPathPatternsJSON)
}

func TestMigrateDB_NormalizesExistingLDAPOutboundPolicy(t *testing.T) {
	t.Parallel()

	logger.InitLogger("info")

	dbPath := filepath.Join(t.TempDir(), "persistence.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	require.NoError(t, err)

	require.NoError(t, db.AutoMigrate(
		&models.TenantGORM{},
		&models.OAuth2ClientGORM{},
		&models.SAMLConnectionGORM{},
		&models.SAMLClientGORM{},
		&models.SAMLReplayCache{},
		&models.OIDCConnectionGORM{},
		&models.LDAPConnectionGORM{},
		&models.OAuth2SessionGORM{},
		&models.CryptoKeyGORM{},
		&models.LoginRequestGORM{},
		&models.ConsentRequestGORM{},
		&models.BlacklistedJTIGORM{},
		&models.WebhookGORM{},
		&models.WebhookEventGORM{},
		&models.ScopeGORM{},
		&models.AuditLogGORM{},
		&models.OutboundPolicyGORM{},
	))

	require.NoError(t, db.Create(&models.OutboundPolicyGORM{
		ID:                      "global-outbound-policy-ldap-auth",
		TenantID:                "",
		Name:                    "Global Outbound Policy - LDAP Auth",
		Target:                  "ldap_auth",
		Enabled:                 true,
		AllowedSchemesJSON:      `["ldap","ldaps"]`,
		AllowedHostPatternsJSON: `["*"]`,
		AllowedPathPatternsJSON: `["/*"]`,
		AllowedPortsJSON:        `[]`,
		BlockPrivateIPs:         true,
		BlockLoopbackIPs:        false,
		BlockLinkLocalIPs:       false,
		BlockMulticastIPs:       true,
		BlockLocalhostNames:     false,
		DisableRedirects:        true,
		RequireDNSResolve:       false,
		RequestTimeoutSeconds:   10,
		MaxResponseBytes:        2 << 20,
	}).Error)

	require.NoError(t, seedGlobalOutboundPolicies(db))

	var row models.OutboundPolicyGORM
	require.NoError(t, db.Where("id = ?", "global-outbound-policy-ldap-auth").First(&row).Error)

	require.False(t, row.BlockPrivateIPs)
	require.True(t, row.BlockLoopbackIPs)
	require.True(t, row.BlockLinkLocalIPs)
	require.True(t, row.BlockLocalhostNames)
	require.True(t, row.RequireDNSResolve)
	require.Equal(t, "[]", row.AllowedPathPatternsJSON)
}

// seededPolicySnapshot is every seeded global outbound policy as stored by a fresh
// MigrateDB: the flags, lists and limits. It pins the seed so a change to how the
// rows are written cannot change what is stored.
var seededPolicySnapshot = map[string]string{
	"global-outbound-policy-webhook":          `webhook_delivery enabled=true private=true loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["https"] hosts=["*"] paths=["/*"] ports=[443] timeout=10 max=2097152`,
	"global-outbound-policy-saml-metadata":    `saml_metadata_fetch enabled=true private=true loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["https"] hosts=["*"] paths=["/*"] ports=[443] timeout=10 max=2097152`,
	"global-outbound-policy-oidc-discovery":   `oidc_discovery enabled=true private=true loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["https"] hosts=["*"] paths=["/*"] ports=[443] timeout=10 max=2097152`,
	"global-outbound-policy-oidc-backchannel": `oidc_backchannel_logout enabled=true private=true loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["https"] hosts=["*"] paths=["/*"] ports=[443] timeout=10 max=2097152`,
	"global-outbound-policy-ldap-auth":        `ldap_auth enabled=true private=false loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["ldap","ldaps"] hosts=["*"] paths=[] ports=[] timeout=10 max=2097152`,
	"global-outbound-policy-spiffe-bundle":    `spiffe_bundle_fetch enabled=true private=true loopback=true linklocal=true multicast=true localhost=true noredirect=true dns=true schemes=["https"] hosts=["*"] paths=["/*"] ports=[443] timeout=10 max=2097152`,
}

func describePolicy(r models.OutboundPolicyGORM) string {
	return fmt.Sprintf("%s enabled=%v private=%v loopback=%v linklocal=%v multicast=%v localhost=%v noredirect=%v dns=%v schemes=%s hosts=%s paths=%s ports=%s timeout=%d max=%d",
		r.Target, r.Enabled, r.BlockPrivateIPs, r.BlockLoopbackIPs, r.BlockLinkLocalIPs, r.BlockMulticastIPs,
		r.BlockLocalhostNames, r.DisableRedirects, r.RequireDNSResolve, r.AllowedSchemesJSON, r.AllowedHostPatternsJSON,
		r.AllowedPathPatternsJSON, r.AllowedPortsJSON, r.RequestTimeoutSeconds, r.MaxResponseBytes)
}

func TestMigrateDB_SeededOutboundPoliciesSnapshot(t *testing.T) {
	t.Parallel()
	logger.InitLogger("info")
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "persistence.db")), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, MigrateDB(db))
	// A second run (an existing deployment restarting) changes nothing.
	require.NoError(t, seedGlobalOutboundPolicies(db))

	var rows []models.OutboundPolicyGORM
	require.NoError(t, db.Order("id").Find(&rows).Error)
	got := map[string]string{}
	for _, r := range rows {
		got[r.ID] = describePolicy(r)
	}
	require.Equal(t, seededPolicySnapshot, got)
}
