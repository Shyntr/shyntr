package models

import (
	"time"

	"gorm.io/gorm"
)

type OutboundPolicyGORM struct {
	ID       string `gorm:"primaryKey;size:64"`
	TenantID string `gorm:"size:64;uniqueIndex:idx_outbound_policy_tenant_target"`
	Target   string `gorm:"size:64;uniqueIndex:idx_outbound_policy_tenant_target"`
	Name     string `gorm:"size:255;not null"`
	Enabled  bool   `gorm:"not null;default:true"`

	AllowedSchemesJSON      string `gorm:"type:text"`
	AllowedHostPatternsJSON string `gorm:"type:text"`
	AllowedPathPatternsJSON string `gorm:"type:text"`
	AllowedPortsJSON        string `gorm:"type:text"`

	BlockPrivateIPs     bool `gorm:"not null;default:true"`
	BlockLoopbackIPs    bool `gorm:"not null;default:true"`
	BlockLinkLocalIPs   bool `gorm:"not null;default:true"`
	BlockMulticastIPs   bool `gorm:"not null;default:true"`
	BlockLocalhostNames bool `gorm:"not null;default:true"`
	DisableRedirects    bool `gorm:"not null;default:true"`
	RequireDNSResolve   bool `gorm:"not null;default:true"`

	RequestTimeoutSeconds int64 `gorm:"not null;default:10"`
	MaxResponseBytes      int64 `gorm:"not null;default:2097152"`

	CreatedAt time.Time
	UpdatedAt time.Time
}

// ColumnValues returns every column of the row by column name, zero values
// included. Inserting through it stores a false flag as false: a create from the
// struct cannot, because GORM replaces a zero value with the column's parsed
// default (default:true) even when the column is selected
// (gorm v1.31 callbacks/create.go, ConvertToCreateValues).
func (m *OutboundPolicyGORM) ColumnValues() map[string]interface{} {
	return map[string]interface{}{
		"id":                         m.ID,
		"tenant_id":                  m.TenantID,
		"target":                     m.Target,
		"name":                       m.Name,
		"enabled":                    m.Enabled,
		"allowed_schemes_json":       m.AllowedSchemesJSON,
		"allowed_host_patterns_json": m.AllowedHostPatternsJSON,
		"allowed_path_patterns_json": m.AllowedPathPatternsJSON,
		"allowed_ports_json":         m.AllowedPortsJSON,
		"block_private_ips":          m.BlockPrivateIPs,
		"block_loopback_ips":         m.BlockLoopbackIPs,
		"block_link_local_ips":       m.BlockLinkLocalIPs,
		"block_multicast_ips":        m.BlockMulticastIPs,
		"block_localhost_names":      m.BlockLocalhostNames,
		"disable_redirects":          m.DisableRedirects,
		"require_dns_resolve":        m.RequireDNSResolve,
		"request_timeout_seconds":    m.RequestTimeoutSeconds,
		"max_response_bytes":         m.MaxResponseBytes,
		"created_at":                 m.CreatedAt,
		"updated_at":                 m.UpdatedAt,
	}
}

// InsertOutboundPolicy inserts row with every column written as given. A zero
// CreatedAt or UpdatedAt is set to now, as an ordinary create would.
func InsertOutboundPolicy(db *gorm.DB, row *OutboundPolicyGORM) error {
	now := time.Now()
	if row.CreatedAt.IsZero() {
		row.CreatedAt = now
	}
	if row.UpdatedAt.IsZero() {
		row.UpdatedAt = now
	}
	return db.Model(&OutboundPolicyGORM{}).Create(row.ColumnValues()).Error
}
