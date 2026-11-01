package model_test

import (
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
)

func TestNormalizeUserCode(t *testing.T) {
	for in, want := range map[string]string{
		"BCDF-GHJK": "BCDFGHJK", "bcdf ghjk": "BCDFGHJK", "BCDFGHJK": "BCDFGHJK", " bc-df-gh-jk ": "BCDFGHJK",
	} {
		got, ok := model.NormalizeUserCode(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "BCDF-GHJ", "BCDF-GHJKL", "BCDF-GHJA", "BCDF-GH0K", "BCDF_GHJK", "<script>"} {
		_, ok := model.NormalizeUserCode(in)
		assert.False(t, ok, in)
	}
	assert.Equal(t, "BCDF-GHJK", model.FormatUserCode("BCDFGHJK"))
}

func TestDeviceAuthorization_Poll(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	base := func(status model.DeviceAuthorizationStatus) *model.DeviceAuthorization {
		return &model.DeviceAuthorization{Status: status, Interval: 5 * time.Second, ExpiresAt: now.Add(time.Minute)}
	}

	outcome, interval := base(model.DeviceStatusPending).Poll(now)
	assert.Equal(t, model.DevicePollPending, outcome)
	assert.Equal(t, 5*time.Second, interval)

	polled := base(model.DeviceStatusPending)
	last := now.Add(-3 * time.Second)
	polled.LastPolledAt = &last
	outcome, interval = polled.Poll(now)
	assert.Equal(t, model.DevicePollSlowDown, outcome)
	assert.Equal(t, 10*time.Second, interval, "grows by 5 s")

	last = now.Add(-5 * time.Second)
	outcome, _ = polled.Poll(now)
	assert.Equal(t, model.DevicePollPending, outcome, "exactly the interval is allowed")

	capped := base(model.DeviceStatusPending)
	capped.Interval = model.DeviceMaxInterval
	last = now.Add(-time.Second)
	capped.LastPolledAt = &last
	_, interval = capped.Poll(now)
	assert.Equal(t, model.DeviceMaxInterval, interval, "bounded")

	outcome, _ = base(model.DeviceStatusExpired).Poll(now)
	assert.Equal(t, model.DevicePollExpired, outcome, "locked")
	outcome, _ = base(model.DeviceStatusApproved).Poll(now)
	assert.Equal(t, model.DevicePollApproved, outcome)
	outcome, _ = base(model.DeviceStatusDenied).Poll(now)
	assert.Equal(t, model.DevicePollDenied, outcome)
	outcome, _ = base(model.DeviceStatusConsumed).Poll(now.Add(time.Hour))
	assert.Equal(t, model.DevicePollConsumed, outcome, "consumption wins over expiry")
	for _, s := range []model.DeviceAuthorizationStatus{model.DeviceStatusPending, model.DeviceStatusApproved, model.DeviceStatusDenied} {
		outcome, _ = base(s).Poll(now.Add(time.Minute))
		assert.Equal(t, model.DevicePollExpired, outcome, "expiry wins over %s", s)
	}
}

// A client that uses only the device grant needs no redirect URI; the
// authorization-code flow still does, and a WORKLOAD cannot use the device grant.
func TestOAuth2Client_Validate_DeviceGrantClients(t *testing.T) {
	device := model.OAuth2Client{TenantID: "t", ClientKind: model.ClientKindPublic, Public: true, TokenEndpointAuthMethod: "none",
		GrantTypes: []string{model.GrantTypeDeviceCode, "refresh_token"}}
	assert.NoError(t, device.Validate())

	both := device
	both.GrantTypes = []string{model.GrantTypeDeviceCode, "authorization_code"}
	assert.EqualError(t, both.Validate(), "at least one redirect_uri is required")

	workload := model.OAuth2Client{TenantID: "t", ClientKind: model.ClientKindWorkload, TokenEndpointAuthMethod: "private_key_jwt",
		JwksURI: "https://w.example/jwks.json", GrantTypes: []string{model.GrantTypeDeviceCode}}
	assert.Error(t, workload.Validate())
}
