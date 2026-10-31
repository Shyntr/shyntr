package config_test

import (
	"testing"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/stretchr/testify/assert"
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
