package port

import (
	"context"

	"github.com/Shyntr/shyntr/internal/domain/model"
)

// TokenExchangeAuditRepository persists one row per RFC 8693 exchange attempt.
type TokenExchangeAuditRepository interface {
	Record(ctx context.Context, entry *model.TokenExchangeAudit) error
}
