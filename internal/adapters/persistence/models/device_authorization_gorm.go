package models

import (
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/lib/pq"
)

// DeviceAuthorizationGORM stores an RFC 8628 device authorization. Codes are kept
// only as keyed hashes. No column has a database default, so a create writes every
// value as given.
type DeviceAuthorizationGORM struct {
	ID                string         `gorm:"primaryKey;size:64"`
	TenantID          string         `gorm:"size:64;not null;index;uniqueIndex:idx_device_user_code"`
	ClientID          string         `gorm:"size:255;not null"`
	DeviceCodeHash    string         `gorm:"size:128;not null;uniqueIndex"`
	UserCodeHash      string         `gorm:"size:128;not null;uniqueIndex:idx_device_user_code"`
	RequestedScopes   pq.StringArray `gorm:"type:text[]"`
	RequestedAudience pq.StringArray `gorm:"type:text[]"`
	Status            string         `gorm:"size:16;not null"`
	IntervalSeconds   int64          `gorm:"not null"`
	WrongCodes        int64          `gorm:"not null;default:0"`
	LastPolledAt      *time.Time
	ExpiresAt         time.Time      `gorm:"not null;index"`
	LoginChallenge    string         `gorm:"size:64"`
	ConsentChallenge  string         `gorm:"size:64"`
	Subject           string         `gorm:"size:255"`
	GrantedScopes     pq.StringArray `gorm:"type:text[]"`
	GrantedAudience   pq.StringArray `gorm:"type:text[]"`
	Session           []byte
	ApprovedAt        *time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

func (m *DeviceAuthorizationGORM) ToDomain() *model.DeviceAuthorization {
	return &model.DeviceAuthorization{
		ID:                m.ID,
		TenantID:          m.TenantID,
		ClientID:          m.ClientID,
		DeviceCodeHash:    m.DeviceCodeHash,
		UserCodeHash:      m.UserCodeHash,
		RequestedScopes:   []string(m.RequestedScopes),
		RequestedAudience: []string(m.RequestedAudience),
		Status:            model.DeviceAuthorizationStatus(m.Status),
		Interval:          time.Duration(m.IntervalSeconds) * time.Second,
		WrongCodes:        int(m.WrongCodes),
		LastPolledAt:      m.LastPolledAt,
		ExpiresAt:         m.ExpiresAt,
		LoginChallenge:    m.LoginChallenge,
		ConsentChallenge:  m.ConsentChallenge,
		Subject:           m.Subject,
		GrantedScopes:     []string(m.GrantedScopes),
		GrantedAudience:   []string(m.GrantedAudience),
		Session:           m.Session,
		ApprovedAt:        m.ApprovedAt,
		CreatedAt:         m.CreatedAt,
		UpdatedAt:         m.UpdatedAt,
	}
}

func FromDomainDeviceAuthorization(d *model.DeviceAuthorization) *DeviceAuthorizationGORM {
	return &DeviceAuthorizationGORM{
		ID:                d.ID,
		TenantID:          d.TenantID,
		ClientID:          d.ClientID,
		DeviceCodeHash:    d.DeviceCodeHash,
		UserCodeHash:      d.UserCodeHash,
		RequestedScopes:   pq.StringArray(d.RequestedScopes),
		RequestedAudience: pq.StringArray(d.RequestedAudience),
		Status:            string(d.Status),
		IntervalSeconds:   int64(d.Interval / time.Second),
		WrongCodes:        int64(d.WrongCodes),
		LastPolledAt:      d.LastPolledAt,
		ExpiresAt:         d.ExpiresAt,
		LoginChallenge:    d.LoginChallenge,
		ConsentChallenge:  d.ConsentChallenge,
		Subject:           d.Subject,
		GrantedScopes:     pq.StringArray(d.GrantedScopes),
		GrantedAudience:   pq.StringArray(d.GrantedAudience),
		Session:           d.Session,
		ApprovedAt:        d.ApprovedAt,
		CreatedAt:         d.CreatedAt,
		UpdatedAt:         d.UpdatedAt,
	}
}
