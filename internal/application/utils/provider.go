package utils

import (
	"context"
	"crypto"
	"strings"
	"sync"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/iam/devicegrant"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/gormtx"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/consts"
	"github.com/Shyntr/shyntr/pkg/tenant"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
	"gorm.io/gorm"
)

type Provider struct {
	db           *gorm.DB
	baseConfig   *fosite.Config
	keyMgr       KeyManager
	clientRepo   port.OAuth2ClientRepository
	jtiRepo      port.BlacklistedJTIRepository
	jwksCache    *JWKSCache
	clockSkew    time.Duration
	trustBundles iam.TrustBundleSource
	devices      devicegrant.Poller
	tenantFosite sync.Map
}

// ProviderOption customises a Provider.
type ProviderOption func(*Provider)

// WithJWKSCache sets the outbound JWKS cache used to resolve clients' jwks_uri for
// trusted-asserting-party assertions. A default cache is created when unset.
func WithJWKSCache(cache *JWKSCache) ProviderOption {
	return func(p *Provider) { p.jwksCache = cache }
}

// WithTrustBundles sets the SPIFFE trust bundle source for tls_client_auth clients
// registered with tls_client_trust_bundle_uri (slice S5). Without it such clients
// are refused.
func WithTrustBundles(src iam.TrustBundleSource) ProviderOption {
	return func(p *Provider) { p.trustBundles = src }
}

// WithDeviceAuthorizations enables the RFC 8628 device_code grant (slice S6a) on
// tenant routes, backed by devices. Without it the grant is not composed.
func WithDeviceAuthorizations(devices devicegrant.Poller) ProviderOption {
	return func(p *Provider) { p.devices = devices }
}

// WithClockSkew sets the tolerance the trusted-asserting-party verifier applies to
// exp, nbf and iat (CLOCK_SKEW). Zero keeps the verifier's default.
func WithClockSkew(d time.Duration) ProviderOption {
	return func(p *Provider) { p.clockSkew = d }
}

func NewProvider(db *gorm.DB, baseConfig *fosite.Config, km KeyManager, clientRepo port.OAuth2ClientRepository, jtiRepo port.BlacklistedJTIRepository, opts ...ProviderOption) *Provider {
	p := &Provider{
		db:         db,
		baseConfig: baseConfig,
		keyMgr:     km,
		clientRepo: clientRepo,
		jtiRepo:    jtiRepo,
	}
	for _, opt := range opts {
		opt(p)
	}
	if p.jwksCache == nil {
		p.jwksCache = NewJWKSCache()
	}
	return p
}

// tapJTIStore adapts the blacklisted-JTI repository to the TAP verifier, keyed by
// (tenant, client, jti) (design study Q5).
type tapJTIStore struct {
	repo port.BlacklistedJTIRepository
}

// Exists and Save scope the jti by the route tenant from ctx and the authenticated
// client. A missing tenant is an error, which the verifier refuses (fail-closed).
func (s tapJTIStore) Exists(ctx context.Context, clientID, jti string) (bool, error) {
	tenantID, err := tenant.FromContext(ctx)
	if err != nil {
		return false, err
	}
	return s.repo.Exists(ctx, tenantID, clientID, jti)
}

func (s tapJTIStore) Save(ctx context.Context, clientID, jti string, exp time.Time) error {
	tenantID, err := tenant.FromContext(ctx)
	if err != nil {
		return err
	}
	return s.repo.Save(ctx, &model.BlacklistedJTI{TenantID: tenantID, ClientID: clientID, JTI: jti, ExpiresAt: exp})
}

func (p *Provider) GetFosite(tenantID string) fosite.OAuth2Provider {
	if cached, ok := p.tenantFosite.Load(tenantID); ok {
		return cached.(fosite.OAuth2Provider)
	}

	tConfig := *p.baseConfig
	tenantConfig := &tConfig

	baseURL := strings.TrimSuffix(p.baseConfig.IDTokenIssuer, "/")
	tenantConfig.TokenURL = baseURL + "/t/" + tenantID + "/oauth2/token"

	store := iam.NewFositeStore(p.db, p.clientRepo, p.jtiRepo)
	// RFC 8705 tls_client_auth (slice S4): a strategy that authenticates clients
	// registered with tls_client_auth by their certificate and hands every other
	// request to fosite's default, unchanged. The default exists only once the
	// provider is composed, so it is attached right after Compose below.
	clientAuth := &iam.TLSClientAuthStrategy{Clients: store, Bundles: p.trustBundles}
	tenantConfig.ClientAuthenticationStrategy = clientAuth.Authenticate
	// Key ring model (design study S-ALG):
	//   - Generate: one KidSigner per algorithm. One lookup yields both the signing key
	//     and its JWKS kid, so every JWT fosite signs carries the kid of the key that
	//     signed it, whatever the stored session says (iam.KidSigner).
	//   - Validate/Decode: the ring. The key is selected by the token's kid across all
	//     published signing keys (PENDING/ACTIVE/PASSIVE, RSA and EC), so a token signed
	//     by a demoted key verifies until it expires and an ES256 exchanged token
	//     introspects and re-exchanges (iam.RingVerifier).
	// ID tokens and default access tokens are issued with RS256; the RFC 8693 exchange
	// issues with the dedicated ES256 key. SAML, JWE and client authentication do not
	// go through these strategies and are untouched.
	activeKeyFor := func(alg string) iam.ActiveSigningKeyFunc {
		return func(ctx context.Context) (interface{}, string, error) {
			key, kid, err := p.keyMgr.GetActiveSigner(ctx, alg)
			if err != nil {
				return nil, "", err
			}
			return key, kid, nil
		}
	}
	ring := func(ctx context.Context) (map[string]crypto.PublicKey, error) {
		return p.keyMgr.GetVerificationKeys(ctx)
	}
	signer := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: activeKeyFor(AlgRS256)}, Keys: ring}
	exchangeSigner := &iam.RingVerifier{Generator: &iam.KidSigner{GetActiveKey: activeKeyFor(AlgES256)}, Keys: ring}
	hmacStrategy := compose.NewOAuth2HMACStrategy(tenantConfig)
	jwtStrategy := &oauth2.DefaultJWTStrategy{
		Signer:          signer,
		HMACSHAStrategy: hmacStrategy,
		Config:          tenantConfig,
	}
	exchangeStrategy := &oauth2.DefaultJWTStrategy{
		Signer:          exchangeSigner,
		HMACSHAStrategy: hmacStrategy,
		Config:          tenantConfig,
	}
	tenantIssuer := baseURL + "/t/" + tenantID
	factories := []compose.Factory{
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.OAuth2PKCEFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OpenIDConnectRefreshFactory,
		// RFC 8693 token exchange (design study S1); tenant routes only.
		tokenexchange.NewFactory(tokenexchange.Deps{
			Issuer:        tenantIssuer,
			Signer:        signer,
			AccessTokens:  exchangeStrategy,
			IsTenantRoute: tokenexchange.IsTenantRouteFromContext(consts.ContextKeyTenantRoute),
			TAP:           &security.TAPVerifier{JTIs: tapJTIStore{repo: p.jtiRepo}, ClockSkew: p.clockSkew},
			RemoteKeys:    p.jwksCache,
		}),
	}
	if p.devices != nil {
		// RFC 8628 device authorization grant (slice S6a); tenant routes only.
		factories = append(factories, devicegrant.NewFactory(p.devices,
			devicegrant.TenantRouteChecker(tokenexchange.IsTenantRouteFromContext(consts.ContextKeyTenantRoute)),
			devicegrant.TxRunner(gormtx.NewRunner(p.db))))
	}
	oauth2Provider := compose.Compose(
		tenantConfig,
		store,
		&compose.CommonStrategy{
			CoreStrategy:               jwtStrategy,
			OpenIDConnectTokenStrategy: &openid.DefaultStrategy{Signer: signer, Config: tenantConfig},
			Signer:                     signer,
		},
		factories...,
	)

	if f, ok := oauth2Provider.(*fosite.Fosite); ok {
		clientAuth.Default = f.DefaultClientAuthenticationStrategy
	}

	p.tenantFosite.Store(tenantID, oauth2Provider)
	return oauth2Provider
}
