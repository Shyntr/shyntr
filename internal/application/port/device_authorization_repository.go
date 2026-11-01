package port

import (
	"context"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
)

// DeviceAuthorizationRepository stores RFC 8628 device authorizations. Every lookup
// and transition is scoped to a tenant. Transitions are conditional on the current
// status and report whether they applied, so two concurrent requests cannot both
// approve, deny or redeem the same authorization.
type DeviceAuthorizationRepository interface {
	// Create stores d. It fails when the (tenant, user_code) or device_code hash is
	// already taken, so the caller can retry with new codes.
	Create(ctx context.Context, d *model.DeviceAuthorization) error
	GetByID(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error)
	GetByDeviceCodeHash(ctx context.Context, tenantID, hash string) (*model.DeviceAuthorization, error)
	GetByUserCodeHash(ctx context.Context, tenantID, hash string) (*model.DeviceAuthorization, error)

	// RecordPoll stores the poll time and interval of a pending authorization.
	RecordPoll(ctx context.Context, tenantID, id string, polledAt time.Time, interval time.Duration) error
	// SetLoginChallenge and SetConsentChallenge bind the verification in progress to
	// a pending authorization.
	SetLoginChallenge(ctx context.Context, tenantID, id, challenge string) (bool, error)
	SetConsentChallenge(ctx context.Context, tenantID, id, loginChallenge, consentChallenge string) (bool, error)
	// Approve moves pending → approved for the given consent challenge.
	Approve(ctx context.Context, tenantID, id, consentChallenge string, d *model.DeviceAuthorization) (bool, error)
	// Deny moves pending → denied for the given login challenge.
	Deny(ctx context.Context, tenantID, id, loginChallenge string) (bool, error)
	// RecordWrongCode counts a wrong user_code entry against a pending
	// authorization and moves it to expired once maxWrong is reached. It reports
	// whether this entry locked it.
	RecordWrongCode(ctx context.Context, tenantID, id string, maxWrong int) (bool, error)
	// Consume moves approved → consumed. It joins a transaction carried by ctx.
	Consume(ctx context.Context, tenantID, id string) (bool, error)
	// DeleteExpiredBefore removes authorizations that expired before t.
	DeleteExpiredBefore(ctx context.Context, t time.Time) error
}
