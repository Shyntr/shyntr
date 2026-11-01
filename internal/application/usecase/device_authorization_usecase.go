package usecase

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"

	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
)

// ErrDeviceCodeUnknown and ErrDeviceTransitionLost are the domain errors.
var (
	ErrDeviceCodeUnknown    = model.ErrDeviceCodeUnknown
	ErrDeviceTransitionLost = model.ErrDeviceTransitionLost
)

// DeviceAuthorizationRequest is a validated RFC 8628 §3.1 request.
type DeviceAuthorizationRequest struct {
	TenantID  string
	ClientID  string
	Scopes    []string
	Audience  []string
	ClientIP  string
	UserAgent string
}

// IssuedDeviceAuthorization carries the two codes in clear, once, for the response.
type IssuedDeviceAuthorization struct {
	Authorization *model.DeviceAuthorization
	DeviceCode    string
	UserCode      string
}

// DeviceOptions configure the use case. Zero values take the defaults.
type DeviceOptions struct {
	// TTL is the lifetime of a device authorization, at most model.DeviceCodeMaxTTL.
	TTL time.Duration
	// MaxWrongCodes is how many wrong user_code entries a targeted pending request
	// tolerates before it is locked to expired.
	MaxWrongCodes int
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// DeviceAuthorizationUseCase runs the RFC 8628 device authorization grant around
// the existing login and consent flow. Audit entries carry the real tenant and never
// a code.
type DeviceAuthorizationUseCase interface {
	Start(ctx context.Context, req DeviceAuthorizationRequest) (*IssuedDeviceAuthorization, error)
	// Verify resolves a user_code entered by the user. With a target (the
	// authorization reached through verification_uri_complete) the code must be
	// the target's, compared in constant time, and a wrong entry counts against
	// the target, which is locked after MaxWrongCodes. It returns
	// ErrDeviceCodeUnknown for a malformed, unknown, expired, locked or no longer
	// pending code: the user is not told which.
	Verify(ctx context.Context, tenantID, userCode, targetID, clientIP, userAgent string) (*model.DeviceAuthorization, error)
	// Target returns a pending authorization to pre-fill the verification form.
	Target(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error)
	Get(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error)
	BindLogin(ctx context.Context, tenantID, id, loginChallenge string) error
	BindConsent(ctx context.Context, tenantID, id, loginChallenge, consentChallenge string) error
	Approve(ctx context.Context, tenantID, id, consentChallenge, subject string, grantedScopes, grantedAudience []string, session []byte, clientIP, userAgent string) error
	Deny(ctx context.Context, tenantID, id, loginChallenge, clientIP, userAgent string) error
	// Poll records a token-endpoint poll by device_code and returns its outcome.
	Poll(ctx context.Context, tenantID, clientID, deviceCode string) (model.DevicePollOutcome, *model.DeviceAuthorization, error)
	// Lookup returns the authorization of a device_code without recording a poll.
	Lookup(ctx context.Context, tenantID, clientID, deviceCode string) (*model.DeviceAuthorization, error)
	// Redeem moves an approved authorization to consumed, joining a transaction in
	// ctx; it reports false when another request redeemed it first.
	Redeem(ctx context.Context, tenantID, id string) (bool, error)
	// RecordConsumed writes the audit entry of a redemption that committed.
	RecordConsumed(ctx context.Context, d *model.DeviceAuthorization)
}

type deviceAuthorizationUseCase struct {
	repo     port.DeviceAuthorizationRepository
	audit    port.AuditLogger
	key      []byte
	ttl      time.Duration
	maxWrong int
	now      func() time.Time
}

// NewDeviceAuthorizationUseCase builds the use case. hashKey keys the hashes of the
// device and user codes (derived from APP_SECRET), so a database dump alone does not
// let anyone test user codes offline.
func NewDeviceAuthorizationUseCase(repo port.DeviceAuthorizationRepository, audit port.AuditLogger, hashKey []byte, opts DeviceOptions) DeviceAuthorizationUseCase {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.TTL <= 0 {
		opts.TTL = model.DeviceCodeDefaultTTL
	}
	if opts.TTL > model.DeviceCodeMaxTTL {
		opts.TTL = model.DeviceCodeMaxTTL
	}
	if opts.MaxWrongCodes <= 0 {
		opts.MaxWrongCodes = model.DeviceDefaultMaxWrongCodes
	}
	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte("shyntr/device-authorization/v1"))
	return &deviceAuthorizationUseCase{repo: repo, audit: audit, key: mac.Sum(nil), ttl: opts.TTL, maxWrong: opts.MaxWrongCodes, now: opts.Now}
}

func (u *deviceAuthorizationUseCase) hash(kind, value string) string {
	mac := hmac.New(sha256.New, u.key)
	mac.Write([]byte(kind))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func (u *deviceAuthorizationUseCase) log(tenantID, actor, action, ip, ua string, d *model.DeviceAuthorization, extra map[string]interface{}) {
	if u.audit == nil {
		return
	}
	details := map[string]interface{}{
		"device_authorization_id": d.ID,
		"client_id":               d.ClientID,
	}
	for k, v := range extra {
		details[k] = v
	}
	u.audit.Log(tenantID, actor, action, ip, ua, details)
}

func randomUserCode() (string, error) {
	alphabet := model.UserCodeAlphabet
	out := make([]byte, model.UserCodeLength)
	max := big.NewInt(int64(len(alphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// createAttempts bounds retries after a user_code collision within the tenant.
const createAttempts = 5

func (u *deviceAuthorizationUseCase) Start(ctx context.Context, req DeviceAuthorizationRequest) (*IssuedDeviceAuthorization, error) {
	now := u.now()
	var lastErr error
	for i := 0; i < createAttempts; i++ {
		deviceCode, err := randomToken(32)
		if err != nil {
			return nil, err
		}
		userCode, err := randomUserCode()
		if err != nil {
			return nil, err
		}
		id, err := randomToken(16)
		if err != nil {
			return nil, err
		}
		d := &model.DeviceAuthorization{
			ID:                id,
			TenantID:          req.TenantID,
			ClientID:          req.ClientID,
			DeviceCodeHash:    u.hash("device_code", deviceCode),
			UserCodeHash:      u.hash("user_code", userCode),
			RequestedScopes:   req.Scopes,
			RequestedAudience: req.Audience,
			Status:            model.DeviceStatusPending,
			Interval:          model.DeviceDefaultInterval,
			ExpiresAt:         now.Add(u.ttl),
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := u.repo.Create(ctx, d); err != nil {
			// A unique-index collision on the user_code (or, practically never, the
			// device_code): try new codes.
			lastErr = err
			continue
		}
		u.log(req.TenantID, req.ClientID, "oauth2.device.authorization.issued", req.ClientIP, req.UserAgent, d,
			map[string]interface{}{"scopes": req.Scopes, "expires_at": d.ExpiresAt})
		return &IssuedDeviceAuthorization{Authorization: d, DeviceCode: deviceCode, UserCode: userCode}, nil
	}
	return nil, fmt.Errorf("failed to store the device authorization: %w", lastErr)
}

func (u *deviceAuthorizationUseCase) pending(d *model.DeviceAuthorization) bool {
	return d.Status == model.DeviceStatusPending && !d.Expired(u.now())
}

func (u *deviceAuthorizationUseCase) Verify(ctx context.Context, tenantID, userCode, targetID, clientIP, userAgent string) (*model.DeviceAuthorization, error) {
	code, wellFormed := model.NormalizeUserCode(userCode)
	if targetID != "" {
		target, err := u.repo.GetByID(ctx, tenantID, targetID)
		if err != nil || !u.pending(target) {
			return nil, ErrDeviceCodeUnknown
		}
		if wellFormed && hmac.Equal([]byte(u.hash("user_code", code)), []byte(target.UserCodeHash)) {
			return target, nil
		}
		locked, err := u.repo.RecordWrongCode(ctx, tenantID, target.ID, u.maxWrong)
		if err != nil {
			return nil, err
		}
		if locked {
			u.log(tenantID, target.ClientID, "oauth2.device.authorization.locked", clientIP, userAgent, target,
				map[string]interface{}{"wrong_codes": u.maxWrong})
		}
		return nil, ErrDeviceCodeUnknown
	}
	if !wellFormed {
		return nil, ErrDeviceCodeUnknown
	}
	d, err := u.repo.GetByUserCodeHash(ctx, tenantID, u.hash("user_code", code))
	if err != nil || !u.pending(d) {
		return nil, ErrDeviceCodeUnknown
	}
	return d, nil
}

func (u *deviceAuthorizationUseCase) Target(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error) {
	d, err := u.repo.GetByID(ctx, tenantID, id)
	if err != nil || !u.pending(d) {
		return nil, ErrDeviceCodeUnknown
	}
	return d, nil
}

func (u *deviceAuthorizationUseCase) Get(ctx context.Context, tenantID, id string) (*model.DeviceAuthorization, error) {
	d, err := u.repo.GetByID(ctx, tenantID, id)
	if err != nil {
		return nil, ErrDeviceCodeUnknown
	}
	return d, nil
}

func applied(ok bool, err error) error {
	if err != nil {
		return err
	}
	if !ok {
		return ErrDeviceTransitionLost
	}
	return nil
}

func (u *deviceAuthorizationUseCase) BindLogin(ctx context.Context, tenantID, id, loginChallenge string) error {
	return applied(u.repo.SetLoginChallenge(ctx, tenantID, id, loginChallenge))
}

func (u *deviceAuthorizationUseCase) BindConsent(ctx context.Context, tenantID, id, loginChallenge, consentChallenge string) error {
	return applied(u.repo.SetConsentChallenge(ctx, tenantID, id, loginChallenge, consentChallenge))
}

func (u *deviceAuthorizationUseCase) Approve(ctx context.Context, tenantID, id, consentChallenge, subject string, grantedScopes, grantedAudience []string, session []byte, clientIP, userAgent string) error {
	now := u.now()
	if err := applied(u.repo.Approve(ctx, tenantID, id, consentChallenge, &model.DeviceAuthorization{
		Subject:         subject,
		GrantedScopes:   grantedScopes,
		GrantedAudience: grantedAudience,
		Session:         session,
		ApprovedAt:      &now,
	})); err != nil {
		return err
	}
	if d, err := u.repo.GetByID(ctx, tenantID, id); err == nil {
		u.log(tenantID, subject, "oauth2.device.authorization.approved", clientIP, userAgent, d,
			map[string]interface{}{"scopes": grantedScopes})
	}
	return nil
}

func (u *deviceAuthorizationUseCase) Deny(ctx context.Context, tenantID, id, loginChallenge, clientIP, userAgent string) error {
	if err := applied(u.repo.Deny(ctx, tenantID, id, loginChallenge)); err != nil {
		return err
	}
	if d, err := u.repo.GetByID(ctx, tenantID, id); err == nil {
		u.log(tenantID, "system", "oauth2.device.authorization.denied", clientIP, userAgent, d, nil)
	}
	return nil
}

func (u *deviceAuthorizationUseCase) find(ctx context.Context, tenantID, clientID, deviceCode string) (*model.DeviceAuthorization, error) {
	if deviceCode == "" {
		return nil, ErrDeviceCodeUnknown
	}
	d, err := u.repo.GetByDeviceCodeHash(ctx, tenantID, u.hash("device_code", deviceCode))
	if err != nil {
		return nil, ErrDeviceCodeUnknown
	}
	// A device_code is bound to the client that requested it.
	if !hmac.Equal([]byte(d.ClientID), []byte(clientID)) {
		return nil, ErrDeviceCodeUnknown
	}
	return d, nil
}

func (u *deviceAuthorizationUseCase) Poll(ctx context.Context, tenantID, clientID, deviceCode string) (model.DevicePollOutcome, *model.DeviceAuthorization, error) {
	d, err := u.find(ctx, tenantID, clientID, deviceCode)
	if err != nil {
		return "", nil, err
	}
	now := u.now()
	outcome, interval := d.Poll(now)
	if outcome == model.DevicePollPending || outcome == model.DevicePollSlowDown {
		if err := u.repo.RecordPoll(ctx, tenantID, d.ID, now, interval); err != nil {
			return "", nil, err
		}
		d.Interval = interval
	}
	return outcome, d, nil
}

func (u *deviceAuthorizationUseCase) Lookup(ctx context.Context, tenantID, clientID, deviceCode string) (*model.DeviceAuthorization, error) {
	return u.find(ctx, tenantID, clientID, deviceCode)
}

func (u *deviceAuthorizationUseCase) Redeem(ctx context.Context, tenantID, id string) (bool, error) {
	return u.repo.Consume(ctx, tenantID, id)
}

func (u *deviceAuthorizationUseCase) RecordConsumed(_ context.Context, d *model.DeviceAuthorization) {
	u.log(d.TenantID, d.Subject, "oauth2.device.authorization.consumed", "", "", d,
		map[string]interface{}{"scopes": d.GrantedScopes})
}
