package model

import (
	"errors"
	"strings"
	"time"
)

// GrantTypeDeviceCode is the RFC 8628 device authorization grant type URN.
const GrantTypeDeviceCode = "urn:ietf:params:oauth:grant-type:device_code"

const (
	// DeviceCodeDefaultTTL is how long a device_code and its user_code are valid;
	// DeviceCodeMaxTTL bounds the configured value.
	DeviceCodeDefaultTTL = 600 * time.Second
	DeviceCodeMaxTTL     = 1800 * time.Second
	// DeviceDefaultMaxWrongCodes is how many wrong user_code entries a pending
	// authorization tolerates, while it is their target, before it is locked.
	DeviceDefaultMaxWrongCodes = 5
	// DeviceDefaultInterval is the minimum polling interval returned to the device.
	DeviceDefaultInterval = 5 * time.Second
	// DeviceSlowDownIncrement is added to the interval on every slow_down
	// (RFC 8628 §3.5).
	DeviceSlowDownIncrement = 5 * time.Second
	// DeviceMaxInterval bounds the interval a device can be pushed to.
	DeviceMaxInterval = 60 * time.Second

	// UserCodeAlphabet is the RFC 8628 §6.1 consonant alphabet: no vowels (no words)
	// and no characters that are easily confused (0/O, 1/I/L, 5/S are absent).
	UserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	// UserCodeLength is the number of characters in a user_code (20^8 ≈ 2^34.6).
	UserCodeLength = 8
)

// ErrDeviceCodeUnknown is returned when a code matches no authorization of the
// tenant (or of the client, for a device_code), or the user_code is malformed,
// expired or no longer pending: the caller is not told which.
var ErrDeviceCodeUnknown = errors.New("device authorization not found")

// ErrDeviceTransitionLost means the authorization was no longer in the state a
// transition required: raced, already decided, or rebound to another challenge.
var ErrDeviceTransitionLost = errors.New("device authorization is no longer pending for this verification")

// DeviceAuthorizationStatus is the state of a device authorization.
type DeviceAuthorizationStatus string

const (
	// DeviceStatusPending waits for the user to approve or deny.
	DeviceStatusPending DeviceAuthorizationStatus = "pending"
	// DeviceStatusApproved holds an approved session until the device redeems it.
	DeviceStatusApproved DeviceAuthorizationStatus = "approved"
	// DeviceStatusDenied is terminal: the user denied the request.
	DeviceStatusDenied DeviceAuthorizationStatus = "denied"
	// DeviceStatusExpired is terminal: the request was locked after too many wrong
	// user_code entries. (A request past ExpiresAt is expired whatever its status.)
	DeviceStatusExpired DeviceAuthorizationStatus = "expired"
	// DeviceStatusConsumed is terminal: the device_code was redeemed for tokens.
	DeviceStatusConsumed DeviceAuthorizationStatus = "consumed"
)

// DeviceAuthorization is one RFC 8628 device authorization request. Neither code is
// stored in clear: DeviceCodeHash and UserCodeHash are keyed hashes.
type DeviceAuthorization struct {
	ID                string
	TenantID          string
	ClientID          string
	DeviceCodeHash    string
	UserCodeHash      string
	RequestedScopes   []string
	RequestedAudience []string
	Status            DeviceAuthorizationStatus
	// Interval is the current minimum polling interval.
	Interval time.Duration
	// WrongCodes counts wrong user_code entries made while this request was their
	// target (reached through verification_uri_complete).
	WrongCodes   int
	LastPolledAt *time.Time
	ExpiresAt    time.Time
	// LoginChallenge and ConsentChallenge are the challenges of the verification in
	// progress; only these may approve or deny the request.
	LoginChallenge   string
	ConsentChallenge string
	// Subject, GrantedScopes, GrantedAudience and Session are set on approval.
	Subject         string
	GrantedScopes   []string
	GrantedAudience []string
	// Session is the serialized token session built at approval.
	Session    []byte
	ApprovedAt *time.Time
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Expired reports whether the request can no longer be verified or redeemed: its
// lifetime has passed, or it was locked.
func (d *DeviceAuthorization) Expired(now time.Time) bool {
	return d.Status == DeviceStatusExpired || !now.Before(d.ExpiresAt)
}

// DevicePollOutcome is the result of one token-endpoint poll.
type DevicePollOutcome string

const (
	DevicePollPending  DevicePollOutcome = "authorization_pending"
	DevicePollSlowDown DevicePollOutcome = "slow_down"
	DevicePollDenied   DevicePollOutcome = "access_denied"
	DevicePollExpired  DevicePollOutcome = "expired_token"
	DevicePollConsumed DevicePollOutcome = "consumed"
	DevicePollApproved DevicePollOutcome = "approved"
)

// Poll decides the outcome of a poll at now and, for a pending request, the
// interval to store: a poll sooner than the current interval after the previous one
// is slow_down and grows the interval by DeviceSlowDownIncrement, up to
// DeviceMaxInterval. Expiry wins over every other state except consumption.
func (d *DeviceAuthorization) Poll(now time.Time) (DevicePollOutcome, time.Duration) {
	switch {
	case d.Status == DeviceStatusConsumed:
		return DevicePollConsumed, d.Interval
	case d.Expired(now):
		return DevicePollExpired, d.Interval
	case d.Status == DeviceStatusDenied:
		return DevicePollDenied, d.Interval
	case d.Status == DeviceStatusApproved:
		return DevicePollApproved, d.Interval
	}
	if d.LastPolledAt != nil && now.Sub(*d.LastPolledAt) < d.Interval {
		next := d.Interval + DeviceSlowDownIncrement
		if next > DeviceMaxInterval {
			next = DeviceMaxInterval
		}
		return DevicePollSlowDown, next
	}
	return DevicePollPending, d.Interval
}

// NormalizeUserCode turns what a user typed into the canonical user_code: upper
// case, with separators and spaces removed. It reports false for any character
// outside UserCodeAlphabet or a wrong length.
func NormalizeUserCode(input string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(input) {
		if r == '-' || r == ' ' || r == '\t' {
			continue
		}
		if !strings.ContainsRune(UserCodeAlphabet, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	if b.Len() != UserCodeLength {
		return "", false
	}
	return b.String(), true
}

// FormatUserCode renders a canonical user_code as XXXX-XXXX for display.
func FormatUserCode(code string) string {
	if len(code) != UserCodeLength {
		return code
	}
	return code[:UserCodeLength/2] + "-" + code[UserCodeLength/2:]
}
