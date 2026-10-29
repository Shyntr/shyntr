package utils

import (
	"context"
	"strings"
	"sync"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/iam/tokenexchange"
	"github.com/Shyntr/shyntr/internal/application/port"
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
	tenantFosite sync.Map
}

func NewProvider(db *gorm.DB, baseConfig *fosite.Config, km KeyManager, clientRepo port.OAuth2ClientRepository, jtiRepo port.BlacklistedJTIRepository) *Provider {
	return &Provider{
		db:         db,
		baseConfig: baseConfig,
		keyMgr:     km,
		clientRepo: clientRepo,
		jtiRepo:    jtiRepo,
	}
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
		tokenexchange.NewFactory(tenantIssuer, signer, tokenexchange.IsTenantRouteFromContext(consts.ContextKeyTenantRoute)),
	)

	p.tenantFosite.Store(tenantID, oauth2Provider)
	return oauth2Provider
}
