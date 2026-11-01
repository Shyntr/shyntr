package devicegrant

import (
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/openid"
)

// NewFactory returns a compose.Factory that builds the device_code grant handler for
// one tenant. The strategy must be a compose.CommonStrategy (core and OpenID
// Connect token strategies).
func NewFactory(devices Poller, isTenantRoute TenantRouteChecker, tx TxRunner) compose.Factory {
	return func(config fosite.Configurator, store interface{}, strategy interface{}) interface{} {
		return &Handler{
			Devices:       devices,
			IsTenantRoute: isTenantRoute,
			Tx:            tx,
			AccessTokens:  strategy.(oauth2.AccessTokenStrategy),
			RefreshTokens: strategy.(oauth2.RefreshTokenStrategy),
			IDTokens:      &openid.IDTokenHandleHelper{IDTokenStrategy: strategy.(openid.OpenIDConnectTokenStrategy)},
			Storage:       store.(Storage),
			Config:        config,
		}
	}
}
