package persistence

import (
	"encoding/json"
	"log"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/logger"
	"go.uber.org/zap"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func ConnectDB(cfg *config.Config) (*gorm.DB, error) {
	if cfg.DSN == "" {
		log.Fatal("DSN (Database Source Name) is empty.")
	}

	db, err := gorm.Open(postgres.Open(cfg.DSN), &gorm.Config{})
	if err != nil {
		return nil, err
	}

	db.Exec("CREATE EXTENSION IF NOT EXISTS pgcrypto")

	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}

	sqlDB.SetMaxIdleConns(cfg.DBMaxIdleConns)
	sqlDB.SetMaxOpenConns(cfg.DBMaxOpenConns)
	sqlDB.SetConnMaxLifetime(time.Hour)

	return db, nil
}

// MigrateDB runs the schema migration.
func MigrateDB(db *gorm.DB) error {
	if err := migrateBlacklistedJTIScope(db); err != nil {
		return err
	}

	// Decided before AutoMigrate: AutoMigrate adds client_kind with DEFAULT
	// 'CONFIDENTIAL', after which a pre-S3 row is indistinguishable from a
	// confidential one.
	clientKindIsNew := db.Migrator().HasTable(&models.OAuth2ClientGORM{}) &&
		!db.Migrator().HasColumn(&models.OAuth2ClientGORM{}, "ClientKind")

	if err := db.AutoMigrate(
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
		&models.TokenExchangeAuditGORM{},
		&models.WebhookGORM{},
		&models.WebhookEventGORM{},
		&models.ScopeGORM{},
		&models.AuditLogGORM{},
		&models.OutboundPolicyGORM{},
		&models.TenantBrandingGORM{},
		&models.PasswordLoginEndpointGORM{},
		&models.PasswordLoginAssignmentGORM{},
	); err != nil {
		return err
	}

	// client_kind for rows that predate the column (design study S3). On the first
	// migration that adds the column, public rows become PUBLIC; the column default
	// covers the rest.
	if db.Migrator().HasTable(&models.OAuth2ClientGORM{}) {
		if clientKindIsNew {
			if err := db.Model(&models.OAuth2ClientGORM{}).
				Where("public = ?", true).
				Update("client_kind", string(model.ClientKindPublic)).Error; err != nil {
				return err
			}
		}
		// Repair, idempotent, every run: deployments migrated by the first S3 code
		// (backfill after AutoMigrate) hold public clients as CONFIDENTIAL. public=true
		// with CONFIDENTIAL is a contradiction Validate() refuses, so no correct row
		// matches.
		if err := db.Model(&models.OAuth2ClientGORM{}).
			Where("public = ? AND client_kind = ?", true, string(model.ClientKindConfidential)).
			Update("client_kind", string(model.ClientKindPublic)).Error; err != nil {
			return err
		}
		// Rows written without a kind (empty or NULL): PUBLIC where public=true,
		// CONFIDENTIAL otherwise. Rows that already carry a kind are untouched.
		if err := db.Model(&models.OAuth2ClientGORM{}).
			Where("client_kind IS NULL OR client_kind = ''").
			Where("public = ?", true).
			Update("client_kind", string(model.ClientKindPublic)).Error; err != nil {
			return err
		}
		if err := db.Model(&models.OAuth2ClientGORM{}).
			Where("client_kind IS NULL OR client_kind = ''").
			Update("client_kind", string(model.ClientKindConfidential)).Error; err != nil {
			return err
		}
	}

	// Signing keys are selected by (use, algorithm) since the key ring holds RS256 and
	// ES256 keys side by side. Every key written before the EC kind existed is RSA
	// (PKCS#1); pin an empty algorithm to RS256 once so the exact-match lookups see it.
	if db.Migrator().HasTable(&models.CryptoKeyGORM{}) {
		if err := db.Model(&models.CryptoKeyGORM{}).
			Where("algorithm IS NULL OR algorithm = ''").
			Update("algorithm", "RS256").Error; err != nil {
			return err
		}
	}

	if db.Migrator().HasTable("o_auth2_sessions") {
		if db.Dialector.Name() == "postgres" {
			fixPrimaryKeySQL := `
          DO $$
          DECLARE
             pk_columns integer;
          BEGIN
             -- Safely count the number of columns in the current primary key
             SELECT count(a.attname) INTO pk_columns
             FROM pg_index i
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
             WHERE i.indrelid = 'o_auth2_sessions'::regclass AND i.indisprimary;

             -- If the primary key has only 1 column (the old schema), migrate to composite key
             IF pk_columns = 1 THEN
                ALTER TABLE o_auth2_sessions DROP CONSTRAINT o_auth2_sessions_pkey;
                ALTER TABLE o_auth2_sessions ADD PRIMARY KEY (signature, token_type);
             END IF;
          END $$;
          `
			if err := db.Exec(fixPrimaryKeySQL).Error; err != nil {
				return err
			}
		}

		if db.Migrator().HasTable("o_auth2_sessions") && db.Dialector.Name() == "postgres" {
			renameTypeColumnSQL := `
			DO $$
			BEGIN
				-- If old column "type" exists and new column "token_type" does not, rename it.
				IF EXISTS (
					SELECT 1
					FROM information_schema.columns
					WHERE table_name = 'o_auth2_sessions' AND column_name = 'type'
				) AND NOT EXISTS (
					SELECT 1
					FROM information_schema.columns
					WHERE table_name = 'o_auth2_sessions' AND column_name = 'token_type'
				) THEN
					ALTER TABLE o_auth2_sessions RENAME COLUMN "type" TO token_type;
				END IF;
			END $$;
			`
			if err := db.Exec(renameTypeColumnSQL).Error; err != nil {
				return err
			}
		}

		if err := db.Exec(`
          DROP INDEX IF EXISTS oauth2_sessions_one_active_refresh_per_request;
       `).Error; err != nil {
		}

		if err := db.Exec(`
          CREATE INDEX IF NOT EXISTS oauth2_sessions_family_lookup 
          ON o_auth2_sessions (token_family_id, token_type);
       `).Error; err != nil {
			return err
		}

		if err := db.Exec(`
          CREATE INDEX IF NOT EXISTS oauth2_sessions_refresh_grace_lookup 
          ON o_auth2_sessions (request_id, signature, grace_expires_at, grace_used_at) 
          WHERE token_type = 'refresh_token';
       `).Error; err != nil {
			return err
		}

	}

	if err := seedGlobalOutboundPolicies(db); err != nil {
		return err
	}

	return nil
}

func SeedDefaultTenant(db *gorm.DB, cfg *config.Config) {
	var count int64
	if err := db.Model(&models.TenantGORM{}).Where("id = ?", "default").Count(&count).Error; err != nil {
		logger.Log.Error("Failed to check default tenant", zap.Error(err))
		return
	}

	if count == 0 {
		defaultTenant := models.TenantGORM{
			ID:          cfg.DefaultTenantID,
			Name:        "default",
			DisplayName: "Default Tenant",
			Description: "This is the default (root) isolation area of the system. All applications (clients) and identity providers (connections) operate in this space unless a specific tenant (customer/domain) is designated. This tenant cannot be deleted to ensure system integrity.",
		}

		if err := db.Create(&defaultTenant).Error; err != nil {
			logger.Log.Fatal("Failed to create default tenant on startup", zap.Error(err))
			return
		}
		logger.Log.Info("Default tenant successfully seeded.")
	} else {
		logger.Log.Info("Default tenant already exists.")
	}
}

func seedGlobalOutboundPolicies(db *gorm.DB) error {
	type seedItem struct {
		ID     string
		Name   string
		Target model.OutboundTargetType
	}

	items := []seedItem{
		{
			ID:     "global-outbound-policy-webhook",
			Name:   "Global Outbound Policy - Webhook",
			Target: model.OutboundTargetWebhookDelivery,
		},
		{
			ID:     "global-outbound-policy-saml-metadata",
			Name:   "Global Outbound Policy - SAML Metadata",
			Target: model.OutboundTargetSAMLMetadataFetch,
		},
		{
			ID:     "global-outbound-policy-oidc-discovery",
			Name:   "Global Outbound Policy - OIDC Discovery",
			Target: model.OutboundTargetOIDCDiscovery,
		},
		{
			ID:     "global-outbound-policy-oidc-backchannel",
			Name:   "Global Outbound Policy - OIDC Backchannel",
			Target: model.OutboundTargetOIDCBackchannel,
		},
		{
			ID:     "global-outbound-policy-ldap-auth",
			Name:   "Global Outbound Policy - LDAP Auth",
			Target: model.OutboundTargetLDAPAuth,
		},
		{
			ID:     "global-outbound-policy-spiffe-bundle",
			Name:   "Global Outbound Policy - SPIFFE Trust Bundle",
			Target: model.OutboundTargetSPIFFEBundle,
		},
	}

	allowedSchemesHTTPS, err := json.Marshal([]string{"https"})
	if err != nil {
		return err
	}

	allowedSchemesLDAP, err := json.Marshal([]string{"ldap", "ldaps"})
	if err != nil {
		return err
	}

	allowedHostPatternsJSON, err := json.Marshal([]string{"*"})
	if err != nil {
		return err
	}

	allowedPathPatternsJSON, err := json.Marshal([]string{"/*"})
	if err != nil {
		return err
	}

	allowedPortsHTTPS, err := json.Marshal([]int{443})
	if err != nil {
		return err
	}

	// LDAP uses no path concept; an empty ports list means no port restriction.
	allowedPortsLDAP, err := json.Marshal([]int{})
	if err != nil {
		return err
	}

	for _, item := range items {
		isLDAPAuthTarget := item.Target == model.OutboundTargetLDAPAuth
		var count int64
		if err := db.Model(&models.OutboundPolicyGORM{}).
			Where("id = ?", item.ID).
			Count(&count).Error; err != nil {
			return err
		}

		if count > 0 {
			if isLDAPAuthTarget {
				if err := db.Model(&models.OutboundPolicyGORM{}).
					Where("id = ?", item.ID).
					Updates(map[string]interface{}{
						"allowed_path_patterns_json": `[]`,
						"block_private_ips":          false,
						"block_loopback_ips":         true,
						"block_link_local_ips":       true,
						"block_localhost_names":      true,
						"require_dns_resolve":        true,
					}).Error; err != nil {
					return err
				}
			}
			continue
		}

		// LDAP connections use ldap/ldaps schemes and have no HTTP redirects.
		schemesJSON := string(allowedSchemesHTTPS)
		portsJSON := string(allowedPortsHTTPS)
		pathsJSON := string(allowedPathPatternsJSON)
		if item.Target == model.OutboundTargetLDAPAuth {
			schemesJSON = string(allowedSchemesLDAP)
			portsJSON = string(allowedPortsLDAP)
			pathsJSON = `[]`
		}

		row := &models.OutboundPolicyGORM{
			ID:                      item.ID,
			TenantID:                "",
			Name:                    item.Name,
			Target:                  string(item.Target),
			Enabled:                 true,
			AllowedSchemesJSON:      schemesJSON,
			AllowedHostPatternsJSON: string(allowedHostPatternsJSON),
			AllowedPathPatternsJSON: pathsJSON,
			AllowedPortsJSON:        portsJSON,
			BlockPrivateIPs:         !isLDAPAuthTarget,
			BlockLoopbackIPs:        true,
			BlockLinkLocalIPs:       true,
			BlockMulticastIPs:       true,
			BlockLocalhostNames:     true,
			DisableRedirects:        true,
			RequireDNSResolve:       true,
			RequestTimeoutSeconds:   10,
			MaxResponseBytes:        2 << 20,
		}

		if err := db.Create(row).Error; err != nil {
			return err
		}
		if isLDAPAuthTarget {
			if err := db.Model(&models.OutboundPolicyGORM{}).
				Where("id = ?", row.ID).
				Updates(map[string]interface{}{
					"block_private_ips":     false,
					"block_loopback_ips":    true,
					"block_link_local_ips":  true,
					"block_localhost_names": true,
					"require_dns_resolve":   true,
				}).Error; err != nil {
				return err
			}
		}

		logger.Log.Info("Seeded global outbound policy",
			zap.String("policy_id", item.ID),
			zap.String("target", string(item.Target)),
		)
	}

	return nil
}

// migrateBlacklistedJTIScope moves blacklisted_jtis from a single-column key (jti) to
// (tenant_id, client_id, jti) (design study Q5). Existing rows are kept with empty
// tenant_id/client_id; the repository treats them as blocking in every scope until
// they expire (fail-closed). Runs before AutoMigrate, which cannot change a primary
// key. Idempotent. Production is postgres; a fresh sqlite schema is created by
// AutoMigrate with the composite key directly.
func migrateBlacklistedJTIScope(db *gorm.DB) error {
	if db.Dialector.Name() != "postgres" || !db.Migrator().HasTable("blacklisted_jtis") {
		return nil
	}
	return db.Exec(`
          DO $$
          DECLARE
             pk_name text;
             pk_columns integer;
          BEGIN
             ALTER TABLE blacklisted_jtis ADD COLUMN IF NOT EXISTS tenant_id varchar(255) NOT NULL DEFAULT '';
             ALTER TABLE blacklisted_jtis ADD COLUMN IF NOT EXISTS client_id varchar(255) NOT NULL DEFAULT '';

             SELECT c.conname, array_length(c.conkey, 1) INTO pk_name, pk_columns
             FROM pg_constraint c
             WHERE c.conrelid = 'blacklisted_jtis'::regclass AND c.contype = 'p';

             IF pk_name IS NULL THEN
                ALTER TABLE blacklisted_jtis ADD PRIMARY KEY (tenant_id, client_id, jti);
             ELSIF pk_columns = 1 THEN
                EXECUTE format('ALTER TABLE blacklisted_jtis DROP CONSTRAINT %I', pk_name);
                ALTER TABLE blacklisted_jtis ADD PRIMARY KEY (tenant_id, client_id, jti);
             END IF;
          END $$;
          `).Error
}

// EnforcePKCEOnInteractiveClients is the `migrate` command's OAuth 2.1 enforcement:
// PKCE on for every client that can run the authorization-code flow. WORKLOAD
// clients have no authorization-code grant and are stored with enforce_pkce=false
// (Validate() sets it); they are excluded.
func EnforcePKCEOnInteractiveClients(db *gorm.DB) error {
	return db.Model(&models.OAuth2ClientGORM{}).
		Where("enforce_pkce = ?", false).
		Where("client_kind IS NULL OR client_kind <> ?", string(model.ClientKindWorkload)).
		Update("enforce_pkce", true).Error
}
