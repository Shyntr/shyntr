package tokenexchange

import (
	"context"

	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	fositejwt "github.com/ory/fosite/token/jwt"
)

// Deps are the collaborators the handler needs beyond fosite's storage and strategy.
type Deps struct {
	// Issuer is the tenant issuer URL.
	Issuer string
	// Signer verifies Shyntr-issued subject tokens (the tenant KidSigner).
	Signer fositejwt.Signer
	// IsTenantRoute distinguishes tenant-scoped from global token endpoints.
	IsTenantRoute TenantRouteChecker
	// TAP verifies self-signed subject tokens of trusted asserting parties.
	TAP *security.TAPVerifier
	// RemoteKeys resolves a client's jwks_uri (outbound JWKS cache).
	RemoteKeys RemoteKeySetFetcher
}

// NewFactory returns a compose.Factory that builds the token-exchange handler for one
// tenant.
func NewFactory(deps Deps) compose.Factory {
	return func(config fosite.Configurator, storage interface{}, strategy interface{}) interface{} {
		return &Handler{
			Issuer: deps.Issuer,
			Signer: deps.Signer,
			Helper: &oauth2.HandleHelper{
				AccessTokenStrategy: strategy.(oauth2.AccessTokenStrategy),
				AccessTokenStorage:  storage.(oauth2.AccessTokenStorage),
				Config:              config,
			},
			IsTenantRoute: deps.IsTenantRoute,
			TAP:           deps.TAP,
			RemoteKeys:    deps.RemoteKeys,
		}
	}
}

// IsTenantRouteFromContext reads the boolean the HTTP layer stores under key.
func IsTenantRouteFromContext(key string) TenantRouteChecker {
	return func(ctx context.Context) bool {
		v, _ := ctx.Value(key).(bool)
		return v
	}
}
