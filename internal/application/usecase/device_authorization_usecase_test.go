package usecase_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/application/usecase"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memDevices is an in-memory DeviceAuthorizationRepository with the same
// conditional-transition semantics as the GORM repository.
type memDevices struct {
	mu   sync.Mutex
	rows map[string]*model.DeviceAuthorization
}

func newMemDevices() *memDevices { return &memDevices{rows: map[string]*model.DeviceAuthorization{}} }

func (m *memDevices) Create(_ context.Context, d *model.DeviceAuthorization) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		if r.DeviceCodeHash == d.DeviceCodeHash || (r.TenantID == d.TenantID && r.UserCodeHash == d.UserCodeHash) {
			return errors.New("unique violation")
		}
	}
	c := *d
	m.rows[d.ID] = &c
	return nil
}

func (m *memDevices) find(tenantID string, match func(*model.DeviceAuthorization) bool) (*model.DeviceAuthorization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		if r.TenantID == tenantID && match(r) {
			c := *r
			return &c, nil
		}
	}
	return nil, errors.New("not found")
}

func (m *memDevices) GetByID(_ context.Context, tenantID, id string) (*model.DeviceAuthorization, error) {
	return m.find(tenantID, func(r *model.DeviceAuthorization) bool { return r.ID == id })
}
func (m *memDevices) GetByDeviceCodeHash(_ context.Context, tenantID, h string) (*model.DeviceAuthorization, error) {
	return m.find(tenantID, func(r *model.DeviceAuthorization) bool { return r.DeviceCodeHash == h })
}
func (m *memDevices) GetByUserCodeHash(_ context.Context, tenantID, h string) (*model.DeviceAuthorization, error) {
	return m.find(tenantID, func(r *model.DeviceAuthorization) bool { return r.UserCodeHash == h })
}

func (m *memDevices) apply(tenantID, id string, from model.DeviceAuthorizationStatus, cond func(*model.DeviceAuthorization) bool, set func(*model.DeviceAuthorization)) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok || r.TenantID != tenantID || r.Status != from || (cond != nil && !cond(r)) {
		return false, nil
	}
	set(r)
	return true, nil
}

func (m *memDevices) RecordPoll(_ context.Context, tenantID, id string, at time.Time, interval time.Duration) error {
	_, err := m.apply(tenantID, id, model.DeviceStatusPending, nil, func(r *model.DeviceAuthorization) { r.LastPolledAt, r.Interval = &at, interval })
	return err
}
func (m *memDevices) SetLoginChallenge(_ context.Context, tenantID, id, ch string) (bool, error) {
	return m.apply(tenantID, id, model.DeviceStatusPending, nil, func(r *model.DeviceAuthorization) { r.LoginChallenge, r.ConsentChallenge = ch, "" })
}
func (m *memDevices) SetConsentChallenge(_ context.Context, tenantID, id, login, consent string) (bool, error) {
	return m.apply(tenantID, id, model.DeviceStatusPending, func(r *model.DeviceAuthorization) bool { return r.LoginChallenge == login },
		func(r *model.DeviceAuthorization) { r.ConsentChallenge = consent })
}
func (m *memDevices) Approve(_ context.Context, tenantID, id, consent string, d *model.DeviceAuthorization) (bool, error) {
	return m.apply(tenantID, id, model.DeviceStatusPending, func(r *model.DeviceAuthorization) bool { return r.ConsentChallenge == consent },
		func(r *model.DeviceAuthorization) {
			r.Status, r.Subject, r.GrantedScopes, r.Session, r.ApprovedAt = model.DeviceStatusApproved, d.Subject, d.GrantedScopes, d.Session, d.ApprovedAt
		})
}
func (m *memDevices) Deny(_ context.Context, tenantID, id, login string) (bool, error) {
	return m.apply(tenantID, id, model.DeviceStatusPending, func(r *model.DeviceAuthorization) bool { return r.LoginChallenge == login },
		func(r *model.DeviceAuthorization) { r.Status = model.DeviceStatusDenied })
}
func (m *memDevices) RecordWrongCode(_ context.Context, tenantID, id string, maxWrong int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	if !ok || r.TenantID != tenantID || r.Status != model.DeviceStatusPending {
		return false, nil
	}
	r.WrongCodes++
	if r.WrongCodes >= maxWrong {
		r.Status = model.DeviceStatusExpired
		return true, nil
	}
	return false, nil
}
func (m *memDevices) Consume(_ context.Context, tenantID, id string) (bool, error) {
	return m.apply(tenantID, id, model.DeviceStatusApproved, nil, func(r *model.DeviceAuthorization) { r.Status, r.Session = model.DeviceStatusConsumed, nil })
}
func (m *memDevices) DeleteExpiredBefore(context.Context, time.Time) error { return nil }

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func TestDeviceAuthorizationUseCase_Flow(t *testing.T) {
	repo := newMemDevices()
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	uc := usecase.NewDeviceAuthorizationUseCase(repo, nil, []byte("12345678901234567890123456789012"), usecase.DeviceOptions{Now: clk.Now})
	ctx := context.Background()

	issued, err := uc.Start(ctx, usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c", Scopes: []string{"openid"}})
	require.NoError(t, err)
	d := issued.Authorization
	assert.NotEqual(t, issued.DeviceCode, d.DeviceCodeHash)
	assert.NotEqual(t, issued.UserCode, d.UserCodeHash)
	assert.Len(t, issued.UserCode, model.UserCodeLength)

	got, err := uc.Verify(ctx, "t", model.FormatUserCode(issued.UserCode), "", "", "")
	require.NoError(t, err)
	assert.Equal(t, d.ID, got.ID)
	_, err = uc.Verify(ctx, "other", issued.UserCode, "", "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown, "another tenant")

	_, _, err = uc.Poll(ctx, "t", "other-client", issued.DeviceCode)
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown, "another client")
	_, _, err = uc.Poll(ctx, "other", "c", issued.DeviceCode)
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown, "another tenant")

	require.NoError(t, uc.BindLogin(ctx, "t", d.ID, "login-1"))
	assert.ErrorIs(t, uc.BindConsent(ctx, "t", d.ID, "login-x", "consent-1"), usecase.ErrDeviceTransitionLost, "another login")
	require.NoError(t, uc.BindConsent(ctx, "t", d.ID, "login-1", "consent-1"))
	assert.ErrorIs(t, uc.Approve(ctx, "t", d.ID, "consent-x", "alice", nil, nil, nil, "", ""), usecase.ErrDeviceTransitionLost, "another consent")
	require.NoError(t, uc.Approve(ctx, "t", d.ID, "consent-1", "alice", []string{"openid"}, nil, []byte("{}"), "", ""))
	assert.ErrorIs(t, uc.Deny(ctx, "t", d.ID, "login-1", "", ""), usecase.ErrDeviceTransitionLost, "decided")

	outcome, _, err := uc.Poll(ctx, "t", "c", issued.DeviceCode)
	require.NoError(t, err)
	assert.Equal(t, model.DevicePollApproved, outcome)
	ok, err := uc.Redeem(ctx, "t", d.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = uc.Redeem(ctx, "t", d.ID)
	require.NoError(t, err)
	assert.False(t, ok, "redeemed once")

	_, err = uc.Verify(ctx, "t", issued.UserCode, "", "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown, "no longer pending")
}

func TestDeviceAuthorizationUseCase_ConcurrentRedeemOnce(t *testing.T) {
	repo := newMemDevices()
	uc := usecase.NewDeviceAuthorizationUseCase(repo, nil, []byte("k"), usecase.DeviceOptions{})
	ctx := context.Background()
	issued, err := uc.Start(ctx, usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
	require.NoError(t, err)
	id := issued.Authorization.ID
	require.NoError(t, uc.BindLogin(ctx, "t", id, "l"))
	require.NoError(t, uc.BindConsent(ctx, "t", id, "l", "c1"))
	require.NoError(t, uc.Approve(ctx, "t", id, "c1", "alice", nil, nil, []byte("{}"), "", ""))

	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := uc.Redeem(ctx, "t", id); ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, wins)
}

func TestDeviceAuthorizationUseCase_UserCodeCollisionRetries(t *testing.T) {
	repo := newMemDevices()
	uc := usecase.NewDeviceAuthorizationUseCase(repo, nil, []byte("k"), usecase.DeviceOptions{})
	for i := 0; i < 50; i++ {
		_, err := uc.Start(context.Background(), usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
		require.NoError(t, err)
	}
	assert.Len(t, repo.rows, 50)
}

func TestDeviceAuthorizationUseCase_HashesAreKeyed(t *testing.T) {
	a := newMemDevices()
	b := newMemDevices()
	ctx := context.Background()
	ia, err := usecase.NewDeviceAuthorizationUseCase(a, nil, []byte("key-a"), usecase.DeviceOptions{}).Start(ctx, usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
	require.NoError(t, err)
	// The same user_code under another key does not resolve.
	_, err = usecase.NewDeviceAuthorizationUseCase(a, nil, []byte("key-b"), usecase.DeviceOptions{}).Verify(ctx, "t", ia.UserCode, "", "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown)
	_ = b
}

// recordingAudit keeps audit calls for assertions.
type recordingAudit struct {
	mu    sync.Mutex
	calls []map[string]interface{}
}

func (r *recordingAudit) Log(tenantID, actor, action, ip, ua string, details map[string]interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := map[string]interface{}{"tenant": tenantID, "actor": actor, "action": action}
	for k, v := range details {
		entry[k] = v
	}
	r.calls = append(r.calls, entry)
}

func TestDeviceAuthorizationUseCase_TargetLockout(t *testing.T) {
	repo := newMemDevices()
	audit := &recordingAudit{}
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	uc := usecase.NewDeviceAuthorizationUseCase(repo, audit, []byte("k"), usecase.DeviceOptions{MaxWrongCodes: 3, Now: clk.Now})
	ctx := context.Background()
	issued, err := uc.Start(ctx, usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
	require.NoError(t, err)
	id := issued.Authorization.ID

	// The right code with the target passes; a wrong one counts against it.
	got, err := uc.Verify(ctx, "t", issued.UserCode, id, "", "")
	require.NoError(t, err)
	assert.Equal(t, id, got.ID)
	for i := 0; i < 2; i++ {
		_, err = uc.Verify(ctx, "t", "BCDF-GHJK", id, "", "")
		assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown)
	}
	_, err = uc.Verify(ctx, "t", "not a code", id, "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown, "a malformed entry counts as well")

	// Locked: even the right code is refused, and the device reads expired_token.
	_, err = uc.Verify(ctx, "t", issued.UserCode, id, "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown)
	_, err = uc.Verify(ctx, "t", issued.UserCode, "", "", "")
	assert.ErrorIs(t, err, usecase.ErrDeviceCodeUnknown)
	outcome, _, err := uc.Poll(ctx, "t", "c", issued.DeviceCode)
	require.NoError(t, err)
	assert.Equal(t, model.DevicePollExpired, outcome)

	// Wrong entries without a target are not attributed to anything.
	other, err := uc.Start(ctx, usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
	require.NoError(t, err)
	for i := 0; i < 5; i++ {
		_, _ = uc.Verify(ctx, "t", "BCDF-GHJK", "", "", "")
	}
	_, err = uc.Verify(ctx, "t", other.UserCode, "", "", "")
	assert.NoError(t, err)

	var actions []string
	for _, c := range audit.calls {
		actions = append(actions, c["action"].(string))
		assert.Equal(t, "t", c["tenant"], "the real tenant")
		for _, v := range c {
			if s, ok := v.(string); ok {
				assert.NotContains(t, s, issued.UserCode)
				assert.NotContains(t, s, issued.DeviceCode)
			}
		}
	}
	assert.Contains(t, actions, "oauth2.device.authorization.issued")
	assert.Contains(t, actions, "oauth2.device.authorization.locked")
}

func TestDeviceAuthorizationUseCase_TTLBounded(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	uc := usecase.NewDeviceAuthorizationUseCase(newMemDevices(), nil, []byte("k"), usecase.DeviceOptions{TTL: 2 * time.Hour, Now: clk.Now})
	issued, err := uc.Start(context.Background(), usecase.DeviceAuthorizationRequest{TenantID: "t", ClientID: "c"})
	require.NoError(t, err)
	assert.Equal(t, clk.now.Add(model.DeviceCodeMaxTTL), issued.Authorization.ExpiresAt)
}
