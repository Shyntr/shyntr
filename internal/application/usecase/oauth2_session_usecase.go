package usecase

import (
	"context"
	"time"

	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/logger"
	"go.uber.org/zap"
)

type OAuth2SessionUseCase interface {
	GetBySubject(ctx context.Context, subject, clientID string) (*model.OAuth2Session, error)
	DeleteByClient(ctx context.Context, subject, clientID string) error
	Delete(ctx context.Context, subject string) error
	RecordAuthorization(ctx context.Context, requestID, tenantID, clientID, actorIP, userAgent string, grantedScopes []string)
	RecordTokenIssuance(ctx context.Context, requestID, tenantID, clientID, actorIP, userAgent string, grantedScopes []string)
	RecordLogout(ctx context.Context, subject, tenantID, clientID, actorIP, userAgent string, hasHint bool)
	RecordRevocation(ctx context.Context, tenantID, actorIP, userAgent string, status bool)
	// RecordTokenExchange writes the exchange-audit row for one RFC 8693 attempt.
	// Best-effort: a failure is logged without token material and never changes the
	// token endpoint response.
	RecordTokenExchange(ctx context.Context, entry *model.TokenExchangeAudit)
}

type oauth2SessionUseCase struct {
	repo          port.OAuth2SessionRepository
	audit         port.AuditLogger
	exchangeAudit port.TokenExchangeAuditRepository
}

func NewOAuth2SessionUseCase(repo port.OAuth2SessionRepository, audit port.AuditLogger, exchangeAudit port.TokenExchangeAuditRepository) OAuth2SessionUseCase {
	return &oauth2SessionUseCase{
		repo:          repo,
		audit:         audit,
		exchangeAudit: exchangeAudit,
	}
}

// exchangeAuditWriteTimeout bounds the synchronous audit insert so a slow database
// cannot hold the token response indefinitely.
const exchangeAuditWriteTimeout = 2 * time.Second

func (o *oauth2SessionUseCase) GetBySubject(ctx context.Context, subject, clientID string) (*model.OAuth2Session, error) {
	return o.repo.GetBySubjectAndClient(ctx, subject, clientID)
}

func (o *oauth2SessionUseCase) DeleteByClient(ctx context.Context, subject, clientID string) error {
	return o.repo.DeleteBySubjectAndClient(ctx, subject, clientID)
}

func (o *oauth2SessionUseCase) Delete(ctx context.Context, subject string) error {
	return o.repo.DeleteBySubject(ctx, subject)
}

func (u *oauth2SessionUseCase) RecordAuthorization(ctx context.Context, requestID, tenantID, clientID, actorIP, userAgent string, grantedScopes []string) {
	u.audit.Log(tenantID, "system", "auth.authorize.success", actorIP, userAgent, map[string]interface{}{
		"client_id":      clientID,
		"tenant_id":      tenantID,
		"granted_scopes": grantedScopes,
		"request_id":     requestID,
	})
}

func (u *oauth2SessionUseCase) RecordTokenIssuance(ctx context.Context, requestID, tenantID, clientID, actorIP, userAgent string, grantedScopes []string) {
	u.audit.Log(tenantID, "system", "auth.token.issued", actorIP, userAgent, map[string]interface{}{
		"client_id":      clientID,
		"tenant_id":      tenantID,
		"granted_scopes": grantedScopes,
		"request_id":     requestID,
	})
}

func (u *oauth2SessionUseCase) RecordLogout(ctx context.Context, subject, tenantID, clientID, actorIP, userAgent string, hasHint bool) {
	u.audit.Log(tenantID, subject, "auth.logout", actorIP, userAgent, map[string]interface{}{
		"id_token_hint_provided": hasHint,
		"client_id":              clientID,
		"tenant_id":              tenantID,
	})
}

func (u *oauth2SessionUseCase) RecordRevocation(ctx context.Context, tenantID, actorIP, userAgent string, status bool) {
	u.audit.Log(tenantID, "unknown", "auth.token.revoke", actorIP, userAgent, map[string]interface{}{
		"status":    status,
		"tenant_id": tenantID,
	})
}

func (u *oauth2SessionUseCase) RecordTokenExchange(ctx context.Context, entry *model.TokenExchangeAudit) {
	if u.exchangeAudit == nil || entry == nil {
		return
	}
	// Detached from the request: a client that disconnects after sending the request
	// must not erase the record of the attempt.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeAuditWriteTimeout)
	defer cancel()
	if err := u.exchangeAudit.Record(writeCtx, entry); err != nil {
		logger.Log.Error("Failed to record token exchange audit",
			zap.String("tenant_id", entry.TenantID),
			zap.String("client_id", entry.ClientID),
			zap.String("outcome", string(entry.Outcome)),
			zap.String("reason", string(entry.Reason)),
			zap.Error(err),
		)
	}
}
