package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
	"github.com/lib/pq"
)

type JSONB []byte

func (j *JSONB) Scan(value interface{}) error {
	if value == nil {
		*j = nil
		return nil
	}
	b, ok := value.([]byte)
	if !ok {
		s, okstr := value.(string)
		if !okstr {
			return errors.New("type assertion to []byte failed in JSONB Scanner")
		}
		b = []byte(s)
	}
	*j = make([]byte, len(b))
	copy(*j, b)
	return nil
}

func (j JSONB) Value() (driver.Value, error) {
	if len(j) == 0 {
		return nil, nil
	}
	return []byte(j), nil
}

type OAuth2ClientGORM struct {
	ID                          string         `gorm:"primaryKey;type:varchar(255)"`
	TenantID                    string         `gorm:"type:varchar(255);not null;index"`
	Name                        string         `gorm:"type:varchar(255);not null;default:'Unnamed Client'"`
	AppID                       string         `gorm:"index;type:varchar(255)"`
	Secret                      string         `gorm:"type:varchar(255)"`
	RedirectURIs                pq.StringArray `gorm:"type:text[]"`
	GrantTypes                  pq.StringArray `gorm:"type:text[]"`
	ResponseTypes               pq.StringArray `gorm:"type:text[]"`
	ResponseModes               pq.StringArray `gorm:"type:text[]"`
	Scopes                      pq.StringArray `gorm:"type:text[]"`
	Audience                    pq.StringArray `gorm:"type:text[]"`
	Public                      bool           `gorm:"default:false"`
	ClientKind                  string         `gorm:"type:varchar(20);default:'CONFIDENTIAL'"`
	TokenEndpointAuthMethod     string         `gorm:"type:varchar(50);default:'client_secret_basic'"`
	EnforcePKCE                 bool           `gorm:"default:false"`
	AllowedCORSOrigins          pq.StringArray `gorm:"type:text[]"`
	PostLogoutRedirectURIs      pq.StringArray `gorm:"type:text[]"`
	JSONWebKeys                 JSONB          `gorm:"column:json_web_keys;type:jsonb"`
	JwksURI                     string         `gorm:"type:text"`
	TLSClientAuthSANURI         string         `gorm:"column:tls_client_auth_san_uri;type:text"`
	TLSClientTrustAnchor        string         `gorm:"column:tls_client_trust_anchor;type:text"`
	TLSClientTrustBundleURI     string         `gorm:"column:tls_client_trust_bundle_uri;type:text"`
	TLSClientTrustDomain        string         `gorm:"column:tls_client_trust_domain;type:text"`
	IDTokenEncryptedResponseAlg string         `gorm:"type:varchar(50)"`
	IDTokenEncryptedResponseEnc string         `gorm:"type:varchar(50)"`
	SkipConsent                 bool           `gorm:"default:false"`
	SubjectType                 string         `gorm:"type:varchar(50);default:'public'"`
	BackchannelLogoutURI        string         `gorm:"type:text"`
	AccessTokenLifespan         string         `gorm:"type:varchar(50);default:''"`
	IDTokenLifespan             string         `gorm:"type:varchar(50);default:''"`
	RefreshTokenLifespan        string         `gorm:"type:varchar(50);default:''"`
	ExchangeMaxTTL              string         `gorm:"type:varchar(50);default:''"`
	ExchangeAllowedAudiences    pq.StringArray `gorm:"type:text[]"`
	AllowedSubjectTokenTypes    pq.StringArray `gorm:"type:text[]"`
	TAPPolicy                   JSONB          `gorm:"column:tap_policy;type:jsonb"`
	CreatedAt                   time.Time      `gorm:"autoCreateTime"`
	UpdatedAt                   time.Time      `gorm:"autoUpdateTime"`
}

func (OAuth2ClientGORM) TableName() string { return "o_auth2_clients" }

func (m *OAuth2ClientGORM) ToDomain() *model.OAuth2Client {
	var jwks *jose.JSONWebKeySet
	if len(m.JSONWebKeys) > 0 {
		var parsed jose.JSONWebKeySet
		if err := json.Unmarshal(m.JSONWebKeys, &parsed); err == nil {
			jwks = &parsed
		}
	}
	var tapPolicy *model.TAPPolicy
	if len(m.TAPPolicy) > 0 {
		var parsed model.TAPPolicy
		if err := json.Unmarshal(m.TAPPolicy, &parsed); err == nil {
			tapPolicy = &parsed
		}
	}
	return &model.OAuth2Client{
		ID:                          m.ID,
		TenantID:                    m.TenantID,
		Name:                        m.Name,
		AppID:                       m.AppID,
		Secret:                      m.Secret,
		RedirectURIs:                m.RedirectURIs,
		GrantTypes:                  m.GrantTypes,
		ResponseTypes:               m.ResponseTypes,
		ResponseModes:               m.ResponseModes,
		Scopes:                      m.Scopes,
		Audience:                    m.Audience,
		Public:                      m.Public,
		ClientKind:                  model.ClientKind(m.ClientKind),
		TokenEndpointAuthMethod:     m.TokenEndpointAuthMethod,
		EnforcePKCE:                 m.EnforcePKCE,
		AllowedCORSOrigins:          m.AllowedCORSOrigins,
		PostLogoutRedirectURIs:      m.PostLogoutRedirectURIs,
		JSONWebKeys:                 jwks,
		JwksURI:                     m.JwksURI,
		TLSClientAuthSANURI:         m.TLSClientAuthSANURI,
		TLSClientTrustAnchor:        m.TLSClientTrustAnchor,
		TLSClientTrustBundleURI:     m.TLSClientTrustBundleURI,
		TLSClientTrustDomain:        m.TLSClientTrustDomain,
		IDTokenEncryptedResponseAlg: m.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc: m.IDTokenEncryptedResponseEnc,
		SkipConsent:                 m.SkipConsent,
		SubjectType:                 m.SubjectType,
		BackchannelLogoutURI:        m.BackchannelLogoutURI,
		AccessTokenLifespan:         m.AccessTokenLifespan,
		IDTokenLifespan:             m.IDTokenLifespan,
		RefreshTokenLifespan:        m.RefreshTokenLifespan,
		ExchangeMaxTTL:              m.ExchangeMaxTTL,
		ExchangeAllowedAudiences:    m.ExchangeAllowedAudiences,
		AllowedSubjectTokenTypes:    m.AllowedSubjectTokenTypes,
		TAPPolicy:                   tapPolicy,
		CreatedAt:                   m.CreatedAt,
		UpdatedAt:                   m.UpdatedAt,
	}
}

func FromDomainOAuth2Client(e *model.OAuth2Client) *OAuth2ClientGORM {
	var jwksBytes JSONB
	if e.JSONWebKeys != nil {
		b, _ := json.Marshal(e.JSONWebKeys)
		jwksBytes = JSONB(b)
	}
	var tapBytes JSONB
	if e.TAPPolicy != nil {
		b, _ := json.Marshal(e.TAPPolicy)
		tapBytes = JSONB(b)
	}
	return &OAuth2ClientGORM{
		ID:                          e.ID,
		TenantID:                    e.TenantID,
		Name:                        e.Name,
		AppID:                       e.AppID,
		Secret:                      e.Secret,
		RedirectURIs:                e.RedirectURIs,
		GrantTypes:                  e.GrantTypes,
		ResponseTypes:               e.ResponseTypes,
		ResponseModes:               e.ResponseModes,
		Scopes:                      e.Scopes,
		Audience:                    e.Audience,
		Public:                      e.Public,
		ClientKind:                  string(e.ClientKind),
		TokenEndpointAuthMethod:     e.TokenEndpointAuthMethod,
		EnforcePKCE:                 e.EnforcePKCE,
		AllowedCORSOrigins:          e.AllowedCORSOrigins,
		PostLogoutRedirectURIs:      e.PostLogoutRedirectURIs,
		JSONWebKeys:                 jwksBytes,
		JwksURI:                     e.JwksURI,
		TLSClientAuthSANURI:         e.TLSClientAuthSANURI,
		TLSClientTrustAnchor:        e.TLSClientTrustAnchor,
		TLSClientTrustBundleURI:     e.TLSClientTrustBundleURI,
		TLSClientTrustDomain:        e.TLSClientTrustDomain,
		IDTokenEncryptedResponseAlg: e.IDTokenEncryptedResponseAlg,
		IDTokenEncryptedResponseEnc: e.IDTokenEncryptedResponseEnc,
		SkipConsent:                 e.SkipConsent,
		SubjectType:                 e.SubjectType,
		BackchannelLogoutURI:        e.BackchannelLogoutURI,
		AccessTokenLifespan:         e.AccessTokenLifespan,
		IDTokenLifespan:             e.IDTokenLifespan,
		RefreshTokenLifespan:        e.RefreshTokenLifespan,
		ExchangeMaxTTL:              e.ExchangeMaxTTL,
		ExchangeAllowedAudiences:    e.ExchangeAllowedAudiences,
		AllowedSubjectTokenTypes:    e.AllowedSubjectTokenTypes,
		TAPPolicy:                   tapBytes,
	}
}
