package config

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/spf13/viper"
)

type Config struct {
	DEVELOPMENT            string   `mapstructure:"DEVELOPMENT"`
	DSN                    string   `mapstructure:"DSN"`
	DatabaseURL            string   `mapstructure:"DATABASE_URL"`
	Port                   string   `mapstructure:"PORT"`
	AdminPort              string   `mapstructure:"ADMIN_PORT"`
	SwaggerPort            string   `mapstructure:"SWAGGER_PORT"`
	AppSecret              string   `mapstructure:"APP_SECRET"`
	BaseIssuerURL          string   `mapstructure:"ISSUER_URL"`
	CookieSecure           bool     `mapstructure:"COOKIE_SECURE"`
	AllowedOrigins         []string `mapstructure:"CORS_ALLOWED_ORIGINS"`
	AdminAllowedOrigins    []string `mapstructure:"ADMIN_CORS_ALLOWED_ORIGINS"`
	RSAPrivateKeyBase64    string   `mapstructure:"APP_PRIVATE_KEY_BASE64"`
	ECPrivateKeyBase64     string   `mapstructure:"APP_EC_PRIVATE_KEY_BASE64"`
	LogLevel               string   `mapstructure:"LOG_LEVEL"`
	AutoKeyRotationEnabled bool     `mapstructure:"AUTO_KEY_ROTATION_ENABLED"`

	// Security Tuning
	SkipTLSVerify bool `mapstructure:"SKIP_TLS_VERIFY"`
	// ClockSkew is the tolerance applied to exp, nbf and iat of trusted-asserting-party
	// assertions. Bounded to (0, MaxClockSkew].
	ClockSkew time.Duration `mapstructure:"CLOCK_SKEW"`
	// TokenRateLimitRPS and TokenRateLimitBurst bound /oauth2/token per authenticated
	// client (tenant-scoped). RPS 0 disables the limiter.
	TokenRateLimitRPS   float64 `mapstructure:"TOKEN_RATE_LIMIT_RPS"`
	TokenRateLimitBurst int     `mapstructure:"TOKEN_RATE_LIMIT_BURST"`
	// TokenAuthFailureRPS and TokenAuthFailureBurst bound failed shared-secret client
	// authentication (HTTP Basic or client_secret in the body) on /oauth2/token per
	// (tenant, claimed client id); 0 disables. Client assertions (private_key_jwt)
	// are neither checked nor counted. Trade-off for secret clients: the key is the
	// claimed id, checked before authentication, so an attacker who knows a
	// confidential client's id can delay that client by up to burst/rps seconds per
	// window. A per-IP or per-(IP, client) key is the follow-up (out of scope).
	TokenAuthFailureRPS   float64 `mapstructure:"TOKEN_AUTH_FAILURE_RPS"`
	TokenAuthFailureBurst int     `mapstructure:"TOKEN_AUTH_FAILURE_BURST"`
	// JWKSCacheMaxAge is the Cache-Control max-age of the JWKS document.
	JWKSCacheMaxAge time.Duration `mapstructure:"JWKS_CACHE_MAX_AGE"`

	// Database Connection Pool
	DBMaxIdleConns int `mapstructure:"DB_MAX_IDLE_CONNS"`
	DBMaxOpenConns int `mapstructure:"DB_MAX_OPEN_CONNS"`

	// External UI URLs
	ExternalLoginURL   string `mapstructure:"EXTERNAL_LOGIN_URL"`
	ExternalConsentURL string `mapstructure:"EXTERNAL_CONSENT_URL"`

	// Multi-Tenancy
	DefaultTenantID string `mapstructure:"DEFAULT_TENANT_ID"`

	AccessTokenLifespan  string `mapstructure:"ACCESS_TOKEN_LIFESPAN"`
	RefreshTokenLifespan string `mapstructure:"REFRESH_TOKEN_LIFESPAN"`
	IDTokenLifespan      string `mapstructure:"ID_TOKEN_LIFESPAN"`
}

func LoadConfig() *Config {
	viper.SetDefault("DEVELOPMENT", false)
	viper.SetDefault("PORT", "7496")
	viper.SetDefault("ADMIN_PORT", "7497")
	viper.SetDefault("SWAGGER_PORT", "7498")
	viper.SetDefault("DSN", "postgres://shyntr:secretpassword@localhost:5432/shyntr?sslmode=disable")
	viper.SetDefault("APP_SECRET", "12345678901234567890123456789012")

	viper.SetDefault("ISSUER_URL", "http://localhost:7496")

	viper.SetDefault("COOKIE_SECURE", false)
	viper.SetDefault("CORS_ALLOWED_ORIGINS", []string{"*"})
	viper.SetDefault("ADMIN_CORS_ALLOWED_ORIGINS", []string{"http://localhost:3010", "http://localhost:3000", "http://localhost:3274", "http://localhost:7497"})
	viper.SetDefault("AUTO_KEY_ROTATION_ENABLED", false)

	viper.SetDefault("EXTERNAL_LOGIN_URL", "http://localhost:3000/login")
	viper.SetDefault("EXTERNAL_CONSENT_URL", "http://localhost:3000/consent")

	viper.SetDefault("DEFAULT_TENANT_ID", "default")

	viper.SetDefault("ACCESS_TOKEN_LIFESPAN", "1h")
	viper.SetDefault("REFRESH_TOKEN_LIFESPAN", "720h")
	viper.SetDefault("ID_TOKEN_LIFESPAN", "1h")

	viper.SetDefault("LOG_LEVEL", "info")
	viper.SetDefault("SKIP_TLS_VERIFY", false)
	viper.SetDefault("CLOCK_SKEW", "60s")
	viper.SetDefault("TOKEN_RATE_LIMIT_RPS", 10)
	viper.SetDefault("TOKEN_RATE_LIMIT_BURST", 20)
	viper.SetDefault("TOKEN_AUTH_FAILURE_RPS", 1)
	viper.SetDefault("TOKEN_AUTH_FAILURE_BURST", 10)
	viper.SetDefault("JWKS_CACHE_MAX_AGE", "5m")

	viper.SetDefault("DB_MAX_IDLE_CONNS", 20)
	viper.SetDefault("DB_MAX_OPEN_CONNS", 80)

	mustBind("DEVELOPMENT")
	mustBind(consts.EnvDatabaseDSN)
	mustBind("DATABASE_URL")
	mustBind("PORT")
	mustBind("ADMIN_PORT")
	mustBind("SWAGGER_PORT")
	mustBind(consts.EnvAppSecret)
	mustBind("ISSUER_URL")
	mustBind("COOKIE_SECURE")
	mustBind("CORS_ALLOWED_ORIGINS")
	mustBind("ADMIN_CORS_ALLOWED_ORIGINS")
	mustBind(consts.EnvRSAPrivateKey)
	mustBind(consts.EnvECPrivateKey)
	mustBind("AUTO_KEY_ROTATION_ENABLED")
	mustBind("EXTERNAL_LOGIN_URL")
	mustBind("EXTERNAL_CONSENT_URL")
	mustBind("DEFAULT_TENANT_ID")
	mustBind("ACCESS_TOKEN_LIFESPAN")
	mustBind("REFRESH_TOKEN_LIFESPAN")
	mustBind("ID_TOKEN_LIFESPAN")
	mustBind("LOG_LEVEL")
	mustBind("SKIP_TLS_VERIFY")
	mustBind("CLOCK_SKEW")
	mustBind("TOKEN_RATE_LIMIT_RPS")
	mustBind("TOKEN_RATE_LIMIT_BURST")
	mustBind("TOKEN_AUTH_FAILURE_RPS")
	mustBind("TOKEN_AUTH_FAILURE_BURST")
	mustBind("JWKS_CACHE_MAX_AGE")
	mustBind("DB_MAX_IDLE_CONNS")
	mustBind("DB_MAX_OPEN_CONNS")

	var cfg Config
	if err := viper.Unmarshal(&cfg); err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if cfg.DSN == "" && cfg.DatabaseURL != "" {
		cfg.DSN = cfg.DatabaseURL
	}
	if envDSN := os.Getenv(consts.EnvDatabaseDSN); envDSN != "" {
		cfg.DSN = envDSN
	}

	if cfg.AppSecret == "" {
		log.Fatal("APP_SECRET is required and must be exactly 32 bytes.")
	}
	if len(cfg.AppSecret) != 32 {
		log.Fatal("APP_SECRET must be exactly 32 bytes.")
	}
	if err := cfg.ValidateRuntimeTuning(); err != nil {
		log.Fatal(err.Error())
	}

	return &cfg
}

// MaxClockSkew bounds CLOCK_SKEW: a larger tolerance would let an expired assertion
// live noticeably longer than its issuer intended.
const MaxClockSkew = 5 * time.Minute

// ValidateRuntimeTuning checks the operational settings (S7b).
func (c *Config) ValidateRuntimeTuning() error {
	if c.ClockSkew <= 0 || c.ClockSkew > MaxClockSkew {
		return fmt.Errorf("CLOCK_SKEW must be within (0, %s], got %s", MaxClockSkew, c.ClockSkew)
	}
	if c.TokenRateLimitRPS < 0 {
		return fmt.Errorf("TOKEN_RATE_LIMIT_RPS must not be negative, got %v", c.TokenRateLimitRPS)
	}
	if c.TokenRateLimitRPS > 0 && c.TokenRateLimitBurst < 1 {
		return fmt.Errorf("TOKEN_RATE_LIMIT_BURST must be at least 1 when the limiter is enabled, got %d", c.TokenRateLimitBurst)
	}
	if c.TokenAuthFailureRPS < 0 {
		return fmt.Errorf("TOKEN_AUTH_FAILURE_RPS must not be negative, got %v", c.TokenAuthFailureRPS)
	}
	if c.TokenAuthFailureRPS > 0 && c.TokenAuthFailureBurst < 1 {
		return fmt.Errorf("TOKEN_AUTH_FAILURE_BURST must be at least 1 when the limiter is enabled, got %d", c.TokenAuthFailureBurst)
	}
	if c.JWKSCacheMaxAge < 0 || c.JWKSCacheMaxAge > 24*time.Hour {
		return fmt.Errorf("JWKS_CACHE_MAX_AGE must be within [0, 24h], got %s", c.JWKSCacheMaxAge)
	}
	return nil
}

func mustBind(key string) {
	if err := viper.BindEnv(key); err != nil {
		log.Printf("Warning: Failed to bind env var %s: %v", key, err)
	}
}
