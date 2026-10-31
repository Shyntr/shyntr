package model_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExchangeReason_VocabularyCoversEveryTAPReason(t *testing.T) {
	tap := []model.TAPReason{
		model.TAPKeyNotFound, model.TAPAlgRefused, model.TAPSignatureInvalid, model.TAPIssuerMismatch,
		model.TAPAudienceMismatch, model.TAPExpired, model.TAPTooOld, model.TAPNotYetValid,
		model.TAPJTIMissing, model.TAPJTIReplayed, model.TAPSubjectRefused, model.TAPTypRefused,
		model.TAPReplayStoreUnavailable,
	}
	for _, r := range tap {
		assert.True(t, model.ExchangeReason(r).IsValid(), "TAP reason %s must be part of the exchange vocabulary", r)
	}
	assert.True(t, model.ExchangeReasonRateLimited.IsValid())
	assert.Len(t, model.ExchangeReasons(), 16+len(tap))
	assert.False(t, model.ExchangeReason("SOMETHING_ELSE").IsValid())
	assert.False(t, model.ExchangeReason("").IsValid())
}

func TestExchangeRefusal_SurvivesWrappingAndKeepsCause(t *testing.T) {
	cause := errors.New("tap: replayed")
	wrapped := fmt.Errorf("fosite: %w", &model.ExchangeRefusal{Reason: model.ExchangeReasonTAPJTIReplayed, Subject: "alice", Cause: cause})

	refusal, ok := model.RefusalOf(wrapped)
	require.True(t, ok)
	assert.Equal(t, model.ExchangeReasonTAPJTIReplayed, refusal.Reason)
	assert.Equal(t, "alice", refusal.Subject)
	assert.ErrorIs(t, wrapped, cause, "the underlying cause stays reachable")
	assert.Equal(t, "token exchange refused: TAP_JTI_REPLAYED", refusal.Error(), "the message carries the reason only")

	_, ok = model.RefusalOf(errors.New("untagged"))
	assert.False(t, ok)
}
