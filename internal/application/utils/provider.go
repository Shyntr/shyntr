package utils

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/pkg/consts"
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
	tenantFosite sync.Map
}

// ProviderOption customises a Provider.
type ProviderOption func(*Provider)

// WithJWKSCache sets the outbound JWKS cache used to resolve clients' jwks_uri for
// trusted-asserting-party assertions. A default cache is created when unset.
func WithJWKSCache(cache *JWKSCache) ProviderOption {
	return func(p *Provider) { p.jwksCache = cache }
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

// tapJTIStore adapts the blacklisted-JTI repository to the TAP verifier. The store
// is global (not tenant/client scoped): a collision refuses, which is fail-closed.
// Keying by (tenant, client, jti) is S7.
type tapJTIStore struct {
	repo port.BlacklistedJTIRepository
}

func (s tapJTIStore) Exists(ctx context.Context, jti string) (bool, error) {
	return s.repo.Exists(ctx, jti)
}

func (s tapJTIStore) Save(ctx context.Context, jti string, exp time.Time) error {
	return s.repo.Save(ctx, &model.BlacklistedJTI{JTI: jti, ExpiresAt: exp})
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
	// One lookup yields both the signing key and its JWKS kid, so every JWT fosite
	// signs (ID token, JWT access token) carries the kid of the key that signed it,
	// whatever the stored session says. See iam.KidSigner.
	activeKey := func(ctx context.Context) (interface{}, string, error) {
		privKey, kid, err := p.keyMgr.GetActivePrivateKey(ctx, "sig")
		if err != nil {
			return nil, "", err
		}
		return privKey, kid, nil
	}
	signer := &iam.KidSigner{GetActiveKey: activeKey}
	hmacStrategy := compose.NewOAuth2HMACStrategy(tenantConfig)
	jwtStrategy := &oauth2.DefaultJWTStrategy{
		Signer:          signer,
		HMACSHAStrategy: hmacStrategy,
		Config:          tenantConfig,
	}
	tenantIssuer := baseURL + "/t/" + tenantID
	oauth2Provider := compose.Compose(
		tenantConfig,
		store,
		&compose.CommonStrategy{
			CoreStrategy:               jwtStrategy,
			OpenIDConnectTokenStrategy: &openid.DefaultStrategy{Signer: signer, Config: tenantConfig},
			Signer:                     signer,
		},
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
			IsTenantRoute: tokenexchange.IsTenantRouteFromContext(consts.ContextKeyTenantRoute),
			TAP:           &security.TAPVerifier{JTIs: tapJTIStore{repo: p.jtiRepo}},
			RemoteKeys:    p.jwksCache,
		}),
	)

	p.tenantFosite.Store(tenantID, oauth2Provider)
	return oauth2Provider
}
