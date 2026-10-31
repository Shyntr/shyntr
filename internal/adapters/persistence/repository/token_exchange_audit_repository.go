package repository

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

type tokenExchangeAuditRepository struct{ db *gorm.DB }

func NewTokenExchangeAuditRepository(db *gorm.DB) port.TokenExchangeAuditRepository {
	return &tokenExchangeAuditRepository{db: db}
}

// Record inserts one audit row. The outcome/reason pair is validated so the table
// only ever holds the closed vocabulary.
func (r *tokenExchangeAuditRepository) Record(ctx context.Context, entry *model.TokenExchangeAudit) error {
	switch entry.Outcome {
	case model.ExchangeIssued:
		if entry.Reason != "" {
			return errors.New("token exchange audit: an ISSUED row carries no reason")
		}
	case model.ExchangeRefused:
		if !entry.Reason.IsValid() {
			return errors.New("token exchange audit: unknown refusal reason")
		}
	default:
		return errors.New("token exchange audit: unknown outcome")
	}

	row := models.FromDomainTokenExchangeAudit(entry)
	if row.ID == "" {
		row.ID = "tea_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	}
	if row.CreatedAt.IsZero() {
		row.CreatedAt = time.Now().UTC()
	}
	return r.db.WithContext(ctx).Create(row).Error
}
