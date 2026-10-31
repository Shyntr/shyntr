package config_test

import (
	"testing"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoadConfig_BindsSigningKeySeeds guards the env binding of both signing-key
// seeds: Viper only reads an environment variable that is bound or defaulted, so an
// unbound seed is silently replaced by a generated key.
func TestLoadConfig_BindsSigningKeySeeds(t *testing.T) {
	t.Setenv(consts.EnvAppSecret, "12345678901234567890123456789012")
	t.Setenv(consts.EnvRSAPrivateKey, "rsa-seed-b64")
	t.Setenv(consts.EnvECPrivateKey, "ec-seed-b64")

	cfg := config.LoadConfig()

	assert.Equal(t, "rsa-seed-b64", cfg.RSAPrivateKeyBase64)
	assert.Equal(t, "ec-seed-b64", cfg.ECPrivateKeyBase64)
}

func TestLoadConfig_RuntimeTuningDefaultsAndEnv(t *testing.T) {
	t.Setenv(consts.EnvAppSecret, "12345678901234567890123456789012")
	cfg := config.LoadConfig()
	assert.Equal(t, 60*time.Second, cfg.ClockSkew)
	assert.Equal(t, float64(10), cfg.TokenRateLimitRPS)
	assert.Equal(t, 20, cfg.TokenRateLimitBurst)
	assert.Equal(t, float64(1), cfg.TokenAuthFailureRPS)
	assert.Equal(t, 10, cfg.TokenAuthFailureBurst)
	assert.Equal(t, 5*time.Minute, cfg.JWKSCacheMaxAge)

	t.Setenv("CLOCK_SKEW", "15s")
	t.Setenv("TOKEN_RATE_LIMIT_RPS", "0")
	t.Setenv("JWKS_CACHE_MAX_AGE", "90s")
	t.Setenv("TOKEN_AUTH_FAILURE_RPS", "0")
	cfg = config.LoadConfig()
	assert.Equal(t, 15*time.Second, cfg.ClockSkew)
	assert.Equal(t, float64(0), cfg.TokenRateLimitRPS, "0 disables the limiter")
	assert.Equal(t, 90*time.Second, cfg.JWKSCacheMaxAge)
	assert.Equal(t, float64(0), cfg.TokenAuthFailureRPS, "0 disables the failure limiter")
}

func TestConfig_ValidateRuntimeTuning(t *testing.T) {
	valid := config.Config{ClockSkew: time.Minute, TokenRateLimitRPS: 10, TokenRateLimitBurst: 20,
		TokenAuthFailureRPS: 1, TokenAuthFailureBurst: 10, JWKSCacheMaxAge: 5 * time.Minute}
	require.NoError(t, valid.ValidateRuntimeTuning())

	for name, mutate := range map[string]func(*config.Config){
		"zero clock skew":             func(c *config.Config) { c.ClockSkew = 0 },
		"clock skew above the bound":  func(c *config.Config) { c.ClockSkew = 6 * time.Minute },
		"negative rate":               func(c *config.Config) { c.TokenRateLimitRPS = -1 },
		"enabled without burst":       func(c *config.Config) { c.TokenRateLimitBurst = 0 },
		"jwks max-age over a day":     func(c *config.Config) { c.JWKSCacheMaxAge = 25 * time.Hour },
		"negative failure rate":       func(c *config.Config) { c.TokenAuthFailureRPS = -1 },
		"failure limit without burst": func(c *config.Config) { c.TokenAuthFailureBurst = 0 },
	} {
		c := valid
		mutate(&c)
		assert.Error(t, c.ValidateRuntimeTuning(), name)
	}
	disabled := valid
	disabled.TokenRateLimitRPS, disabled.TokenRateLimitBurst = 0, 0
	disabled.TokenAuthFailureRPS, disabled.TokenAuthFailureBurst = 0, 0
	assert.NoError(t, disabled.ValidateRuntimeTuning(), "burst is irrelevant when the limiter is off")
}
