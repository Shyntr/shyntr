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
	assert.Equal(t, time.Minute, cfg.SPIFFEBundleMinRefresh)
	assert.Equal(t, time.Hour, cfg.SPIFFEBundleMaxRefresh)
	assert.Equal(t, 24*time.Hour, cfg.SPIFFEBundleMaxStaleness)
	assert.Equal(t, 10*time.Minute, cfg.DeviceCodeTTL)
	assert.Equal(t, 5, cfg.DeviceUserCodeMaxAttempts)
	assert.Equal(t, float64(1), cfg.DeviceVerificationRPS)
	assert.Equal(t, 20, cfg.DeviceVerificationBurst)

	t.Setenv("CLOCK_SKEW", "15s")
	t.Setenv("SPIFFE_BUNDLE_MAX_REFRESH", "10m")
	t.Setenv("TOKEN_RATE_LIMIT_RPS", "0")
	t.Setenv("JWKS_CACHE_MAX_AGE", "90s")
	t.Setenv("TOKEN_AUTH_FAILURE_RPS", "0")
	cfg = config.LoadConfig()
	assert.Equal(t, 15*time.Second, cfg.ClockSkew)
	assert.Equal(t, float64(0), cfg.TokenRateLimitRPS, "0 disables the limiter")
	assert.Equal(t, 90*time.Second, cfg.JWKSCacheMaxAge)
	assert.Equal(t, float64(0), cfg.TokenAuthFailureRPS, "0 disables the failure limiter")
	assert.Equal(t, 10*time.Minute, cfg.SPIFFEBundleMaxRefresh)
}

func TestConfig_ValidateRuntimeTuning(t *testing.T) {
	valid := config.Config{ClockSkew: time.Minute, TokenRateLimitRPS: 10, TokenRateLimitBurst: 20,
		TokenAuthFailureRPS: 1, TokenAuthFailureBurst: 10, JWKSCacheMaxAge: 5 * time.Minute,
		SPIFFEBundleMinRefresh: time.Minute, SPIFFEBundleMaxRefresh: time.Hour, SPIFFEBundleMaxStaleness: 24 * time.Hour,
		DeviceCodeTTL: 10 * time.Minute, DeviceUserCodeMaxAttempts: 5}
	require.NoError(t, valid.ValidateRuntimeTuning())

	for name, mutate := range map[string]func(*config.Config){
		"zero clock skew":                    func(c *config.Config) { c.ClockSkew = 0 },
		"clock skew above the bound":         func(c *config.Config) { c.ClockSkew = 6 * time.Minute },
		"negative rate":                      func(c *config.Config) { c.TokenRateLimitRPS = -1 },
		"enabled without burst":              func(c *config.Config) { c.TokenRateLimitBurst = 0 },
		"jwks max-age over a day":            func(c *config.Config) { c.JWKSCacheMaxAge = 25 * time.Hour },
		"negative failure rate":              func(c *config.Config) { c.TokenAuthFailureRPS = -1 },
		"failure limit without burst":        func(c *config.Config) { c.TokenAuthFailureBurst = 0 },
		"bundle min refresh below 1s":        func(c *config.Config) { c.SPIFFEBundleMinRefresh = 500 * time.Millisecond },
		"bundle max refresh below min":       func(c *config.Config) { c.SPIFFEBundleMaxRefresh = 30 * time.Second },
		"bundle staleness below max refresh": func(c *config.Config) { c.SPIFFEBundleMaxStaleness = 30 * time.Minute },
		"device code TTL above 30m":          func(c *config.Config) { c.DeviceCodeTTL = 31 * time.Minute },
		"device code TTL below 1m":           func(c *config.Config) { c.DeviceCodeTTL = 30 * time.Second },
		"no device user code attempts":       func(c *config.Config) { c.DeviceUserCodeMaxAttempts = 0 },
		"negative device verification rate":  func(c *config.Config) { c.DeviceVerificationRPS = -1 },
		"device limiter without burst":       func(c *config.Config) { c.DeviceVerificationRPS, c.DeviceVerificationBurst = 1, 0 },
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

func TestConfig_MTLSSettings(t *testing.T) {
	base := config.Config{ClockSkew: time.Minute, TokenRateLimitRPS: 10, TokenRateLimitBurst: 20,
		TokenAuthFailureRPS: 1, TokenAuthFailureBurst: 10, JWKSCacheMaxAge: 5 * time.Minute,
		SPIFFEBundleMinRefresh: time.Minute, SPIFFEBundleMaxRefresh: time.Hour, SPIFFEBundleMaxStaleness: 24 * time.Hour,
		DeviceCodeTTL: 10 * time.Minute, DeviceUserCodeMaxAttempts: 5,
		BaseIssuerURL: "http://id.example.test:7496"}
	require.NoError(t, base.ValidateRuntimeTuning())
	assert.False(t, base.MTLSEnabled(), "disabled by default")

	enabled := base
	enabled.MTLSPort, enabled.MTLSCertFile, enabled.MTLSKeyFile = 7443, "/tls/server.pem", "/tls/server.key"
	require.NoError(t, enabled.ValidateRuntimeTuning())
	assert.True(t, enabled.MTLSEnabled())
	assert.Equal(t, "https://id.example.test:7443", enabled.MTLSAliasBase(), "derived from the issuer host")

	enabled.MTLSBaseURL = "https://mtls.example.test/"
	require.NoError(t, enabled.ValidateRuntimeTuning())
	assert.Equal(t, "https://mtls.example.test", enabled.MTLSAliasBase())

	for name, mutate := range map[string]func(*config.Config){
		"port without certificate": func(c *config.Config) { c.MTLSCertFile = "" },
		"port without key":         func(c *config.Config) { c.MTLSKeyFile = "" },
		"plain http base URL":      func(c *config.Config) { c.MTLSBaseURL = "http://mtls.example.test" },
		"port out of range":        func(c *config.Config) { c.MTLSPort = 70000 },
	} {
		c := enabled
		c.MTLSBaseURL = ""
		mutate(&c)
		assert.Error(t, c.ValidateRuntimeTuning(), name)
	}
}
