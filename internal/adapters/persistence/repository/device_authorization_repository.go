package repository

import (
	"context"
	"errors"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/gormtx"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"gorm.io/gorm"
)

// ErrDeviceAuthorizationNotFound is returned when no authorization matches in the
// tenant.
var ErrDeviceAuthorizationNotFound = errors.New("device authorization not found")

type deviceAuthorizationRepository struct {
	db *gorm.DB
}

func NewDeviceAuthorizationRepository(db *gorm.DB) port.DeviceAuthorizationRepository {
	return &deviceAuthorizationRepository{db: db}
}

func (r *deviceAuthorizationRepository) Create(ctx context.Context, d *model.DeviceAuthorization) error {
	return r.db.WithContext(ctx).Create(models.FromDomainDeviceAuthorization(d)).Error
}

func (r *deviceAuthorizationRepository) get(ctx context.Context, tenantID, column, value string) (*model.DeviceAuthorization, error) {
	var row models.DeviceAuthorizationGORM
	err := r.db.WithContext(ctx).Where("tenant_id = ? AND "+column+" = ?", tenantID, value).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrDeviceAuthorizationNotFound
	}
	if err != nil {
		return nil, err
	}
	return row.ToDomain(), nil
}

func (r *deviceAuthorizationRepository) GetByID(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error) {
	return r.get(ctx, tenantID, "id", id)
}

func (r *deviceAuthorizationRepository) GetByDeviceCodeHash(ctx context.Context, tenantID, hash string) (*model.DeviceAuthorization, error) {
	return r.get(ctx, tenantID, "device_code_hash", hash)
}

func (r *deviceAuthorizationRepository) GetByUserCodeHash(ctx context.Context, tenantID, hash string) (*model.DeviceAuthorization, error) {
	return r.get(ctx, tenantID, "user_code_hash", hash)
}

// transition updates one row of the tenant in the given status and reports whether
// it did.
func (r *deviceAuthorizationRepository) transition(ctx context.Context, tenantID, id string, from model.DeviceAuthorizationStatus, extra map[string]interface{}, values map[string]interface{}) (bool, error) {
	q := gormtx.DB(ctx, r.db).Model(&models.DeviceAuthorizationGORM{}).
		Where("tenant_id = ? AND id = ? AND status = ?", tenantID, id, string(from))
	for k, v := range extra {
		q = q.Where(k+" = ?", v)
	}
	values["updated_at"] = time.Now()
	res := q.Updates(values)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

func (r *deviceAuthorizationRepository) RecordPoll(ctx context.Context, tenantID, id string, polledAt time.Time, interval time.Duration) error {
	_, err := r.transition(ctx, tenantID, id, model.DeviceStatusPending, nil, map[string]interface{}{
		"last_polled_at":   polledAt,
		"interval_seconds": int64(interval / time.Second),
	})
	return err
}

func (r *deviceAuthorizationRepository) SetLoginChallenge(ctx context.Context, tenantID, id, challenge string) (bool, error) {
	return r.transition(ctx, tenantID, id, model.DeviceStatusPending, nil, map[string]interface{}{
		"login_challenge":   challenge,
		"consent_challenge": "",
	})
}

func (r *deviceAuthorizationRepository) SetConsentChallenge(ctx context.Context, tenantID, id, loginChallenge, consentChallenge string) (bool, error) {
	return r.transition(ctx, tenantID, id, model.DeviceStatusPending,
		map[string]interface{}{"login_challenge": loginChallenge},
		map[string]interface{}{"consent_challenge": consentChallenge})
}

func (r *deviceAuthorizationRepository) Approve(ctx context.Context, tenantID, id, consentChallenge string, d *model.DeviceAuthorization) (bool, error) {
	return r.transition(ctx, tenantID, id, model.DeviceStatusPending,
		map[string]interface{}{"consent_challenge": consentChallenge},
		map[string]interface{}{
			"status":           string(model.DeviceStatusApproved),
			"subject":          d.Subject,
			"granted_scopes":   models.FromDomainDeviceAuthorization(d).GrantedScopes,
			"granted_audience": models.FromDomainDeviceAuthorization(d).GrantedAudience,
			"session":          d.Session,
			"approved_at":      d.ApprovedAt,
		})
}

func (r *deviceAuthorizationRepository) Deny(ctx context.Context, tenantID, id, loginChallenge string) (bool, error) {
	return r.transition(ctx, tenantID, id, model.DeviceStatusPending,
		map[string]interface{}{"login_challenge": loginChallenge},
		map[string]interface{}{"status": string(model.DeviceStatusDenied)})
}

func (r *deviceAuthorizationRepository) RecordWrongCode(ctx context.Context, tenantID, id string, maxWrong int) (bool, error) {
	// One statement: the counter and the lock cannot be split by a concurrent entry.
	res := gormtx.DB(ctx, r.db).Model(&models.DeviceAuthorizationGORM{}).
		Where("tenant_id = ? AND id = ? AND status = ?", tenantID, id, string(model.DeviceStatusPending)).
		Updates(map[string]interface{}{
			"wrong_codes": gorm.Expr("wrong_codes + 1"),
			"status": gorm.Expr("CASE WHEN wrong_codes + 1 >= ? THEN ? ELSE status END",
				maxWrong, string(model.DeviceStatusExpired)),
			"updated_at": time.Now(),
		})
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected == 0 {
		return false, nil
	}
	d, err := r.GetByID(ctx, tenantID, id)
	if err != nil {
		return false, err
	}
	return d.Status == model.DeviceStatusExpired, nil
}

func (r *deviceAuthorizationRepository) Consume(ctx context.Context, tenantID, id string) (bool, error) {
	// The session is no longer needed once tokens are issued.
	return r.transition(ctx, tenantID, id, model.DeviceStatusApproved, nil, map[string]interface{}{
		"status":  string(model.DeviceStatusConsumed),
		"session": []byte{},
	})
}

func (r *deviceAuthorizationRepository) DeleteExpiredBefore(ctx context.Context, t time.Time) error {
	return r.db.WithContext(ctx).Where("expires_at < ?", t).Delete(&models.DeviceAuthorizationGORM{}).Error
}
