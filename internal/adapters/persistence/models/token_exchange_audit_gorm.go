package models

import (
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
)

// TokenExchangeAuditGORM is the dedicated token-exchange audit table (design study
// Q7). It has no column able to hold token material: no token, assertion,
// signature, hint or secret is ever written.
type TokenExchangeAuditGORM struct {
	ID               string     `gorm:"primaryKey;type:varchar(64)"`
	TenantID         string     `gorm:"type:varchar(255);not null;index:idx_tea_tenant_created,priority:1;index:idx_tea_tenant_subject,priority:1;index:idx_tea_tenant_jti,priority:1"`
	RequestID        string     `gorm:"type:varchar(255)"`
	ClientID         string     `gorm:"type:varchar(255)"`
	Subject          string     `gorm:"type:varchar(255);index:idx_tea_tenant_subject,priority:2"`
	Audience         string     `gorm:"type:text"`
	SubjectTokenType string     `gorm:"type:varchar(100)"`
	Outcome          string     `gorm:"type:varchar(20);not null"`
	Reason           string     `gorm:"type:varchar(64)"`
	IssuedJTI        string     `gorm:"type:varchar(255);index:idx_tea_tenant_jti,priority:2"`
	IssuedExp        *time.Time `gorm:""`
	CreatedAt        time.Time  `gorm:"not null;index:idx_tea_tenant_created,priority:2"`
}

func (TokenExchangeAuditGORM) TableName() string { return "token_exchange_audit" }

func FromDomainTokenExchangeAudit(e *model.TokenExchangeAudit) *TokenExchangeAuditGORM {
	return &TokenExchangeAuditGORM{
		ID:               e.ID,
		TenantID:         e.TenantID,
		RequestID:        e.RequestID,
		ClientID:         e.ClientID,
		Subject:          e.Subject,
		Audience:         e.Audience,
		SubjectTokenType: e.SubjectTokenType,
		Outcome:          string(e.Outcome),
		Reason:           string(e.Reason),
		IssuedJTI:        e.IssuedJTI,
		IssuedExp:        e.IssuedExp,
		CreatedAt:        e.CreatedAt,
	}
}

func (m *TokenExchangeAuditGORM) ToDomain() *model.TokenExchangeAudit {
	return &model.TokenExchangeAudit{
		ID:               m.ID,
		TenantID:         m.TenantID,
		RequestID:        m.RequestID,
		ClientID:         m.ClientID,
		Subject:          m.Subject,
		Audience:         m.Audience,
		SubjectTokenType: m.SubjectTokenType,
		Outcome:          model.ExchangeOutcome(m.Outcome),
		Reason:           model.ExchangeReason(m.Reason),
		IssuedJTI:        m.IssuedJTI,
		IssuedExp:        m.IssuedExp,
		CreatedAt:        m.CreatedAt,
	}
}
