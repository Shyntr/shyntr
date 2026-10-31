package consts

const (
	// Session Cookie Name
	SessionCookieName = "shyntr_session"

	// Context Keys
	ContextKeyTenantID      = "tenant_id"
	ContextKeyClientIP      = "client_ip"
	ContextKeyUserAgent     = "user_agent"
	ContextKeyTokenFamilyID = "token_family_id"
	// ContextKeyTenantRoute is true when the request arrived on a /t/:tenant_id route.
	ContextKeyTenantRoute = "tenant_route"

	// Headers
	HeaderTraceParent = "traceparent"
	HeaderTraceState  = "tracestate"

	// Environment Variables
	EnvAppSecret     = "APP_SECRET"
	EnvDatabaseDSN   = "DSN"
	EnvRSAPrivateKey = "APP_PRIVATE_KEY_BASE64"
	EnvECPrivateKey  = "APP_EC_PRIVATE_KEY_BASE64"
)
