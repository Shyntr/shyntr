package tokenexchange

import (
	"context"

	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	fositejwt "github.com/ory/fosite/token/jwt"
)

// NewFactory returns a compose.Factory that builds the token-exchange handler for one
// tenant. issuer is the tenant issuer; signer verifies subject tokens; isTenantRoute
// distinguishes tenant-scoped from global token endpoints.
func NewFactory(issuer string, signer fositejwt.Signer, isTenantRoute TenantRouteChecker) compose.Factory {
	return func(config fosite.Configurator, storage interface{}, strategy interface{}) interface{} {
		return &Handler{
			Issuer: issuer,
			Signer: signer,
			Helper: &oauth2.HandleHelper{
				AccessTokenStrategy: strategy.(oauth2.AccessTokenStrategy),
				AccessTokenStorage:  storage.(oauth2.AccessTokenStorage),
				Config:              config,
			},
			IsTenantRoute: isTenantRoute,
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
