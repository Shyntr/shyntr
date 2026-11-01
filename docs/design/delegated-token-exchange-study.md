# Delegated Token-Exchange Profile — Measurement Study and Gap Report

**Status:** Proposed (study only — no implementation in this document)
**Date:** 2026-10-29
**Measured at:** `main` @ `46b3a5c` (`go.mod`: `github.com/ory/fosite v0.47.0`, Go `1.25.7`)
**Scope:** OIDC-provider-for-humans + RFC 8693 token-exchange (STS) profile requested by an agent delegation control plane (first consumer: PIRI). Shyntr stays consumer-agnostic: standards plus a restrict-only per-client policy.

Every statement in Part 1 cites a file path (and line numbers at the measured commit). Part 2 gives one verdict per requirement from the closed set `EXISTS | PARTIAL | MISSING | CONFLICTS`. Part 3 is clearly labelled proposal. Nothing in this document changes code.

Fosite facts are cited against the vendored library source at tag `v0.47.0` (`handler/`, `client_authentication.go`, `token/jwt/jwt.go`, `config_default.go`); they were verified by reading that tag, not from memory.

---

## Part 1 — Measured current state

### 1.1 OAuth2/OIDC endpoints, grant types, token formats

**Endpoints** (`internal/adapters/http/router.go`):

| Endpoint | Global route | Tenant route | Handler |
|---|---|---|---|
| Discovery | `GET /.well-known/openid-configuration` (L90) | `GET /t/:tenant_id/.well-known/openid-configuration` (L131) | `OAuth2Handler.Discover` |
| JWKS | `GET /.well-known/jwks.json` (L91) | `GET /t/:tenant_id/.well-known/jwks.json` (L132) | `OAuth2Handler.Jwks` |
| UserInfo | `GET/POST /userinfo` (L92–93) | `GET/POST /t/:tenant_id/userinfo` (L133–134) | `OAuth2Handler.UserInfo` |
| Authorize | `GET /oauth2/auth` (L121) | `GET /t/:tenant_id/oauth2/auth` (L138) | `OAuth2Handler.Authorize` |
| Token | `POST /oauth2/token` (L122) | `POST /t/:tenant_id/oauth2/token` (L139) | `OAuth2Handler.Token` |
| Revocation | `POST /oauth2/revoke` (L123) | `POST /t/:tenant_id/oauth2/revoke` (L140) | `OAuth2Handler.Revoke` |
| Introspection | `POST /oauth2/introspect` (L124) | `POST /t/:tenant_id/oauth2/introspect` (L141) | `OAuth2Handler.Introspect` |
| RP-initiated logout | `GET /oauth2/logout` (L125) | `GET /t/:tenant_id/oauth2/logout` (L142) | `OAuth2Handler.Logout` |
| Device authorization | — | — | not present |

The global routes resolve to `cfg.DefaultTenantID` (`internal/adapters/http/handlers/oauth2.go:65-71`, `resolveTenantID`). The issuer is `ISSUER_URL` for the global route and `ISSUER_URL/t/<tenant>` for tenant routes (`oauth2.go:73-80`, `getIssuer`).

**Grant types** — composed per tenant in `internal/application/utils/provider.go:56-71` (`Provider.GetFosite`): `OAuth2AuthorizeExplicitFactory`, `OAuth2ClientCredentialsGrantFactory`, `OAuth2RefreshTokenGrantFactory`, `OAuth2TokenIntrospectionFactory`, `OAuth2TokenRevocationFactory`, `OAuth2PKCEFactory`, `OpenIDConnectExplicitFactory`, `OpenIDConnectRefreshFactory`. Discovery advertises exactly `authorization_code`, `refresh_token`, `client_credentials` (`oauth2.go:924-928`). No RFC 8693 (token-exchange), RFC 8628 (device), or RFC 7523 (jwt-bearer grant) factory is composed. Fosite `v0.47.0` ships no RFC 8693 or RFC 8628 handler at all (`handler/` contains `oauth2`, `openid`, `par`, `pkce`, `rfc7523`, `verifiable`); a token-exchange grant would be a Shyntr-authored `fosite.TokenEndpointHandler`, not a library switch.

**Token formats:**
- Access tokens are JWTs: `CoreStrategy` is `compose.NewOAuth2JWTStrategy` with an HMAC fallback strategy for refresh tokens / codes (`provider.go:54-62`). ID tokens come from `compose.NewOpenIDConnectStrategy` (`provider.go:61`), wrapped for optional JWE in `internal/adapters/iam/jwe_strategy.go`.
- Signing algorithm is **RS256 only**. The key getter returns `*rsa.PrivateKey` (`provider.go:47-53`); fosite's `DefaultSigner.Generate` maps `*rsa.PrivateKey` to `jose.RS256` (fosite `token/jwt/jwt.go:43-57`). Discovery advertises `id_token_signing_alg_values_supported: ["RS256"]` (`oauth2.go:931`). Every other verifier/signer in the repo hard-codes RS256: `oauth2.go:509` (logout `id_token_hint`), `oauth2.go:782` (signed UserInfo), `internal/application/usecase/client_oidc_usecase.go:310` (backchannel logout token), `internal/adapters/iam/fosite_client.go:55-57, 85-87`.
- **Key management**: `internal/application/utils/keys.go`. `KeyManager` interface is typed to RSA (`keys.go:27-34`: `GetActivePrivateKey(...) (*rsa.PrivateKey, string, error)`). Keys live in table `crypto_keys` (`internal/adapters/persistence/models/crypto_mapping_gorm.go:10-20`), private key AES-encrypted with `APP_SECRET` (`keys.go:120`), states `PENDING | ACTIVE | PASSIVE | REVOKED` (`internal/domain/model/crypto_mapping.go:15-20`). One key set per `use` (`sig`, `enc`), **global across tenants** — there is no tenant column in `crypto_keys` and `GetPublicJWKS` takes no tenant (`keys.go:239`, `oauth2.go:878-885`).
- **Rotation**: `RotateKeys` runs every 15 min from `internal/application/worker/cleanup.go:22-36` but is a no-op unless `AUTO_KEY_ROTATION_ENABLED=true` (`keys.go:343-347`; default `false`, `config/config.go:59`). Lifecycle: active 30 d → generate pending; pending promoted after 1 h; passive destroyed after 31 d (`keys.go:55-59, 404-462`). JWKS publishes PENDING+ACTIVE+PASSIVE keys (`keys.go:241`), which is the right shape for overlap. Manual import demotes the current active key to passive (`keys.go:359-402`). The in-process cache refreshes at most every 5 min (`keys.go:157, 164`); after promotion the cache is evicted only on the replica that performed the promotion (`keys.go:447-452`), other replicas pick the new key up within 5 min.
- **`kid` handling — confirmed mismatch**: JWKS `kid` is `<use>-<sha256(pub)[:8]>` (`keys.go:131`, `keys.go:380`), e.g. `sig-3fa9c2b1`. The ID-token header `kid` is the constant `consts.SigningKeyID = "shyntr-key-1"` (`pkg/consts/consts.go:8`, set at `oauth2.go:341-343`). Fosite adds no `kid` of its own when the key is an `*rsa.PrivateKey` (fosite `token/jwt/jwt.go:143-159`: header comes only from `header.ToMap()`). Result: ID tokens carry a `kid` that is not in the JWKS; JWT access tokens carry **no** `kid` (`model.NewJWTSession` leaves `JWTHeader.Extra` empty, `internal/domain/model/crypto_mapping.go:58-69`). Verifiers that select keys by `kid` cannot do so today. `internal/adapters/http/handlers/jwks_test.go:112` asserts that a `kid` exists in the JWKS but does not cross-check it against issued tokens.

### 1.2 Client model and client authentication

- Domain model: `internal/domain/model/client_oidc.go:11-37` (`OAuth2Client`); persisted as `o_auth2_clients` via `internal/adapters/persistence/models/client_oidc_gorm.go:41-69`; registered through the admin API `POST /admin/management/clients` (`router.go:229`) → `ManagementHandler.CreateClient` → `oauth2ClientUseCase.CreateClient` (`internal/application/usecase/client_oidc_usecase.go:418-476`). The admin API runs on a separate port (`ADMIN_PORT`, default `7497`, `config/config.go:49`) and `router.go:172-183` mounts no authentication middleware on it; network placement is the control.
- Client authentication methods actually enforced come from fosite's `DefaultClientAuthenticationStrategy` (not overridden: `cmd/server/main.go:1182-1193` sets no `ClientAuthenticationStrategy`): `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `none`. Discovery advertises exactly those (`oauth2.go:938`). `client_secret_jwt` is rejected by fosite (`client_authentication.go:113-130`). **`tls_client_auth` / `self_signed_tls_client_auth` do not exist** in fosite `v0.47.0` (`client_authentication.go` has no such branch) nor anywhere in the repo (`grep -rni "tls_client_auth\|ClientCAs\|spiffe" --include=*.go` → no hits).
- `private_key_jwt`: keys come from the client's registered JWKS (`JSONWebKeys`, column `json_web_keys` jsonb) or `jwks_uri` (`fosite_client.go:35-53`, `ToFositeClient`). Signing algorithm is forced to RS256 (`fosite_client.go:55-57`). Replay protection: `jti` is checked and recorded in table `blacklisted_jtis` (`fosite_store.go:50-67`, `crypto_mapping_gorm.go:49-66`; fosite `client_authentication.go:150-182`). `aud` must equal the tenant-specific token URL set in `provider.go:44` (fosite `client_authentication.go:184-187, 227-245`). Fosite applies no `nbf`/`iat` skew tolerance; `exp` must be in the future (`client_authentication.go:163-178`).
- Secrets: confidential clients get a random secret if none is supplied, hashed with `iam.FositeSecretHasher` (`client_oidc_usecase.go:434-446`). **`OAuth2Client.Validate()` requires a secret for every non-public client** (`client_oidc.go:67-69`: "confidential clients must have a hashed secret") and **requires at least one `redirect_uri` for every client** (`client_oidc.go:72-74`), including `client_credentials`-only workloads (the k6 fixture works around this with a dummy URI, `k6/run_test.sh:17`). Column default for `token_endpoint_auth_method` is `client_secret_basic` (`client_oidc_gorm.go:54`, `fosite_client.go:67-72`).
- Per-client policy that exists today: `scopes`, `audience` (allow-list enforced at authorize, `oauth2.go:147-159`), `grant_types`, `response_types`, `redirect_uris` (exact match via fosite), `enforce_pkce` (forced `true` by `Validate()`, `client_oidc.go:46`), `skip_consent`, `allowed_cors_origins`, JWE settings, `backchannel_logout_uri`.
- Per-client TTLs exist: `access_token_lifespan`, `id_token_lifespan`, `refresh_token_lifespan` as duration strings (`client_oidc.go:34-36`; resolved client → global → fallback by `getEffectiveLifespan`, `oauth2.go:51-63, 315-317`). They are applied only on the authorization-code path (`Authorize`); the token endpoint's `client_credentials` path relies on the global `fosite.Config.AccessTokenLifespan` (`main.go:1183`). There is no per-client *maximum* TTL that caps a requested value.
- No field marks a client as a *workload*, carries a trust anchor, a SPIFFE ID / URI SAN, allowed `sub` patterns, or a passthrough-claim allow-list.

### 1.3 Brokered identity: how an upstream identity becomes `sub`

- The OIDC `sub` is `LoginRequest.Subject` (`internal/domain/model/auth_requests.go:11-30`). `ProjectNormalizedIdentityClaims` sets `claims["sub"] = loginReq.Subject` (`internal/application/utils/normalized_identity_claims.go:42-44`); `Authorize` copies it into the session (`oauth2.go:220-225, 332-334, 411-413`).
- How `Subject` is set per upstream protocol:
  - OIDC connection: raw upstream `sub`, falling back to `id`, then `email` (`internal/adapters/http/handlers/oidc.go:204-212`), then `CompleteProviderLogin` (`oidc.go:232`).
  - SAML connection (incl. ADFS over SAML): the assertion `NameID` value, falling back to mapped `sub`, then `email` (`internal/adapters/http/handlers/saml.go:317-325`).
  - External login UI / password verifier: whatever subject the verifier posts to `PUT /admin/login/accept` (`internal/adapters/http/handlers/admin.go:70-90` → `authUseCase.AcceptLoginRequest`, `internal/application/usecase/auth_usecase.go:108-125`).
- There is **no identity-linking or pairwise mapping layer**: no table maps (connection, upstream id) → stable Shyntr subject. `subject_types_supported` is `["public"]` (`oauth2.go:930`); `OAuth2Client.SubjectType` is stored (`client_oidc.go:32`) but never read outside DTO mapping (`grep -rn SubjectType` → `management.go:389, 525` only). Consequence: the same human arriving through two different connections yields two different `sub` values, and a human whose upstream `sub` is an email can collide with a different human whose NameID is the same email. `docs/adr/adr-password-login-identity-normalization.md` (status Proposed) names "`subject` semantics become inconsistent" as an open problem.
- Claims pass-through from upstream is configured per connection and per client via `AttributeMapping` rules, passthrough flag and exclude denylist (`internal/domain/model/crypto_mapping.go:33-40`, `internal/application/mapper/mapper.go`), then scope-gated by `utils.MapClaims` (`internal/application/utils/claims.go`; applied at `oauth2.go:380-391` and `oauth2.go:747`). The normalized envelope (`LoginContext`, `auth_requests.go:32-48`) projects a fixed set: `preferred_username, email, email_verified, name, given_name, family_name, groups, roles, amr, acr` (`normalized_identity_claims.go:9-21`).

### 1.4 Token exchange, impersonation, `act` / `may_act`

None. `grep -rn "token-exchange\|actor_token\|subject_token\|\"act\"\|may_act\|impersonat" --include=*.go --include=*.md .` returns no hits outside this document. The `k6/shyntr_load_test.js` trend named `token_exchange_duration` (L8, L61) measures the `client_credentials` grant, not RFC 8693.

### 1.5 Trust anchors (client certificates), CA refresh, SPIFFE

- Inbound TLS is not terminated by Shyntr: all three listeners use plain `http.Server.ListenAndServe` (`cmd/server/main.go:1262-1311`). There is no `tls.Config`, no `ClientCAs`, no `ClientAuth` setting for the public server. A reverse proxy must terminate TLS; no forwarded-client-certificate header (e.g. `X-Forwarded-Client-Cert`) is read anywhere (`grep -rn "X-Forwarded-Client-Cert\|XFCC"` → none).
- The only CA-related configuration is **outbound**: `SKIP_TLS_VERIFY` (`config/config.go:28`, used by `internal/application/security/outbound_guard.go:156`, `client_oidc_usecase.go:175, 373`) and per-LDAP-connection `tls_insecure_skip_verify` (`internal/domain/model/connection_ldap.go:25`). Outbound uses the system root pool; no custom CA bundle can be configured.
- No SPIFFE/SPIRE awareness (`grep -rni spiffe` → none). No trust-bundle fetch, no periodic refresh.
- The nearest reusable primitive for "refresh without restart" is the `KeyManager` DB-backed cache with a 5-minute refresh window (`keys.go:157-171`) and the outbound JWKS cache with a 10-minute TTL and single-flight fetch (`internal/application/utils/jwks_cache.go:84-96`). Neither is a CA/bundle store.

### 1.6 Audit and logging of token issuance

- Audit sink: `internal/adapters/audit/audit_logger.go:30-85`, `AuditLogger.Log(tenantID, actor, action, ip, ua, details)` — writes a `models.AuditLogGORM` row (`internal/adapters/persistence/models/audit_gorm.go:10-19`: `tenant_id`, `actor`, `action` (indexed, free-form string), `ip_address`, `user_agent`, `details` jsonb, `created_at` indexed) and mirrors the event to zap (`audit_logger.go:33-45`). Persistence is asynchronous (`go func()` at `audit_logger.go:31`); failures are logged, not propagated.
- Token endpoint records: `RecordTokenIssuance` is called **only after success** (`oauth2.go:482`), with details `client_id, tenant_id, granted_scopes, request_id` (`internal/application/usecase/oauth2_session_usecase.go:53-60`). The row's first-class `tenant_id` column is hard-coded to `"default"` (`oauth2_session_usecase.go:54`, same at L45, L63, L71); the real tenant is only inside `details`. No `sub`, no `aud`, no `jti` is recorded. Failed token requests are not audited; they go to the application log via `logger.LogFositeError` (`oauth2.go:458, 478`).
- Closed vocabulary: none. `action` values are ad-hoc strings (`auth.token.issued`, `auth.authorize.success`, `management.client.oidc.create`, ...). No reason-code set exists.
- Leakage check (confirmed): the request logger logs only `path`, not the query string (`internal/adapters/http/middleware/logger.go:28-34`), and `Token` never logs form values. Hypothesis to keep in view: `LogFositeError` logs `rfcErr.DebugField` for 5xx (`pkg/logger/logger.go:127-136`); fosite debug fields can embed the offending assertion or token fragment for some error paths. `SendDebugMessagesToClients` is `false` (`main.go:1189`) so clients never see it, but the application log can.

### 1.7 Operational: health, clock skew, rate limiting, state

- Health: `GET /health` on public and admin servers (`router.go:87, 185`) → `HealthHandler.Check` (`internal/adapters/http/handlers/health.go:25-36`). It **always returns HTTP 200**; a DB failure only changes the body to `"database":"disconnected"`. There is no separate readiness endpoint and no key-availability check in the probe (the richer `GetHealthSummary` is admin-only dashboard data, `internal/application/usecase/health_usecase.go:33-63`).
- Clock skew: no configuration key (`config/config.go:11-44` has none). `fosite.Config` is built without any skew option (`main.go:1182-1193`); fosite `v0.47.0` has no clock-skew setting (`grep -rn Skew` on the tag → none). `exp` checks are therefore exact; `GetJWTMaxDuration` defaults to 24 h for jwt-bearer assertions (fosite `config_default.go:448-457`) but that grant is not composed.
- Rate limiting: none (`grep -rn "rate\|limiter" internal/adapters/http/middleware` → none). `SecurityHeaders` middleware only sets headers (`internal/adapters/http/middleware/security.go`).
- JWKS caching headers: `Jwks` returns `c.JSON` with no `Cache-Control`/`ETag` (`oauth2.go:878-885`).
- State the token endpoint needs today (all in PostgreSQL via GORM, `internal/adapters/persistence/database.go:22`): `o_auth2_sessions` (every token/code keyed by `(signature, token_type)`, tenant-scoped; `internal/adapters/persistence/models/oauth2_session_gorm.go:11-30`), `blacklisted_jtis` (`JTI` primary key, `expires_at`; global, no tenant/client column; `crypto_mapping_gorm.go:49-52`), `crypto_keys`, `o_auth2_clients`, `tenants`. The per-tenant fosite provider is cached in a `sync.Map` per process (`provider.go:36-39`) and is pure configuration, so replicas are interchangeable. The hourly `cleanupExpiredData` prunes expired sessions and JTIs (`cleanup.go:42-56`); note it also deletes `LoginRequest`/`ConsentRequest` rows older than 2 h (`cleanup.go:44, 58-64`), which the UserInfo endpoint still consults for claims (`oauth2.go:711-719`) — out of scope here, flagged in Part 3.
- Latency figure: `k6/shyntr_load_test.js` sets thresholds `http_req_duration p(95) < 500 ms` and `token_exchange_duration p(95) < 600 ms` (L19-22) for the `client_credentials` token path. No benchmark result is committed to the repository, so **no measured figure can be reported**.
- Test/CI gates (`.github/workflows/dev.yml:29`, `e2e-lanes.yml:116, 133`, `release.yml:162, 193`): `go test ./internal/adapters/http/handlers -run 'TestOIDCE2E_...'` lanes and `go test -v ./...` on release. No lint step and no `.golangci.yml` exist. Tests use in-memory SQLite (`internal/adapters/http/handlers/oidc_e2e_test.go:69`) with a generated RSA-2048 key (`oidc_e2e_test.go:421`).

### 1.8 Tenancy (added to the inventory; required by the profile)

- Tenant is selected by the route segment `/t/:tenant_id` or defaults to `DEFAULT_TENANT_ID` (`oauth2.go:65-71`); it is placed in `context` and every store lookup goes through `tenant.FromContext` (`pkg/tenant/context.go:12-25`; `fosite_store.go:37-48`, `fosite_store.go:166, 217`).
- Issuer is tenant-qualified (`oauth2.go:73-80`); `Tenant.IssuerURL` (`internal/domain/model/tenant.go:8-16`) is stored but unused for issuance (`grep -rn IssuerURL` hits only connection discovery).
- Clients are tenant-scoped at the token endpoint twice: `FositeStore.GetClient` (`fosite_store.go:37-48`) and the explicit `dbClient.TenantID != tenantID` check (`oauth2.go:463-474`).
- **Not tenant-scoped**: signing keys and JWKS (1.1), `blacklisted_jtis` (1.7), and the RFC 7523 key lookups `FositeStore.GetPublicKey/GetPublicKeys`, which use `clientRepo.GetByID` without a tenant (`fosite_store.go:73-98`; `internal/adapters/persistence/repository/client_oidc_repository.go:26-35`). The latter is currently unreachable (no jwt-bearer factory composed) but is a latent cross-tenant path if that factory is ever enabled.
- `tenant_id` is emitted as a claim in ID and access tokens (`oauth2.go:370-371`) and is advertised in `claims_supported` (`oauth2.go:940`).

---

## Part 2 — Profile requirements and gap verdicts

### R1 — OIDC provider for humans (OIDC Core, Discovery, RFC 9068) — **PARTIAL**

Discovery and JWKS exist per tenant with `kid` (1.1). ID tokens and JWT access tokens are issued (1.1); per-client audience is enforced at authorize (`oauth2.go:147-159`) and copied into both tokens (`oauth2.go:334, 351`). Authorization Code + PKCE S256 is enforced for every client (`client_oidc.go:46`, `main.go:1191-1193`); public clients are supported with `token_endpoint_auth_method=none` (`client_oidc_usecase.go:447-450`). Gaps: (a) the `kid` on ID tokens does not match any JWKS entry and access tokens carry none (1.1), so key selection by `kid` — the mechanism that makes rotation downtime-free for verifiers — does not work today; (b) rotation is disabled by default and the pending→active→passive machine is per-process-cached (1.1); (c) `sub` is not stable across upstream IdPs (1.3); (d) RFC 8628 device authorization is absent, and fosite `v0.47.0` has no device handler (1.1), so it must be Shyntr-authored; (e) access tokens are not RFC 9068-typed (`typ: at+jwt` is not set; `JWTHeader.Extra` is empty, `crypto_mapping.go:67`).
*Smallest change:* set the ID-token header `kid` from `KeyManager.GetActivePrivateKey`'s returned kid instead of `consts.SigningKeyID`, and set the same `kid` plus `typ: at+jwt` in `JWTSession.JWTHeader.Extra` (`oauth2.go:329-346`); add a `(connection_id, upstream_subject) → subject` link table and consult it where `Subject` is set (1.3); author a device-authorization `TokenEndpointHandler` + `/oauth2/device_authorization` route.

### R2 — Token exchange endpoint (RFC 8693) — **MISSING**

No handler, no grant, no `act`/`may_act` code path (1.4). The composition point exists (`provider.go:56-71`), fosite's `TokenEndpointHandler` interface is the extension seam, and the token endpoint already performs tenant binding before `NewAccessResponse` (`oauth2.go:450-484`). Delegation nesting (`act` carrying the previous `act`) is pure claim construction on `JWTSession.JWTClaims.Extra` and has no conflict with existing code. `may_act`: honouring it is feasible as a restrict-only check (reject if `subject_token.may_act.sub` is present and does not equal the authenticated client identity); nothing today reads or writes it. Audience: the profile's "exactly one" is stricter than RFC 8693 (which allows several) and than the current authorize-time behaviour (`oauth2.go:147-159` accepts a list); it must be stated as a profile restriction on the exchange grant only.
*Smallest change:* one new package implementing `fosite.TokenEndpointHandler` for `urn:ietf:params:oauth:grant-type:token-exchange`, composed via a factory in `provider.go`, plus the discovery entry and the `issued_token_type`/`token_type`/`expires_in` response shaping.

### R3 — Workload client authentication (RFC 8705, RFC 7523, SPIFFE) — **CONFLICTS**

Contradiction 1: the profile requires "no shared secrets for workload clients", but `OAuth2Client.Validate()` rejects any non-public client without a secret (`client_oidc.go:67-69`) and `CreateClient` generates one when none is given (`client_oidc_usecase.go:434-446`). A workload client cannot be registered secret-free today. Contradiction 2: a workload client has no redirect URI, but `Validate()` requires one (`client_oidc.go:72-74`). `tls_client_auth` is MISSING at every layer: no inbound TLS, no forwarded-cert parsing, no fosite support (1.2, 1.5). `private_key_jwt` EXISTS with `jti` replay refusal and tenant-correct `aud` (1.2), but the signing algorithm is pinned to RS256 (`fosite_client.go:55-57`), so an ES256/EdDSA-only workload key is rejected. Trust-anchor refresh without restart: there is no inbound CA handling to refresh (1.5); the pattern that would accommodate it (DB-backed material with a bounded in-process cache, `keys.go:157-171`) exists, so a periodically refreshed SPIFFE bundle store can follow the same shape without restarts.
*Smallest change (not resolved here, per the rules):* a `workload`-style client flag that relaxes `Validate()` (no secret, no redirect URI, `grant_types` restricted to exchange/client_credentials); a `fosite.ClientAuthenticationStrategy` wrapper (`fosite.Config.ClientAuthenticationStrategy`, fosite `config.go:225-229`) that handles `tls_client_auth` from a verified forwarded certificate or a Shyntr-terminated TLS listener, maps the single URI SAN to the client identity, and delegates everything else to the default strategy; a per-client trust-anchor store.

### R4 — Trusted asserting party (TAP) — **MISSING**

No code accepts a self-signed JWT as `subject_token`. Reusable parts: the client JWKS/`jwks_uri` registration (`fosite_client.go:35-53`), the `blacklisted_jtis` replay store with `Exists`/`Save` and hourly pruning (`fosite_store.go:50-67`, `cleanup.go:50`), the tenant-scoped client lookup (`fosite_store.go:37-48`), and the attribute-release pipeline's allow/deny-list concept (`crypto_mapping.go:39-46`). Missing: `iss = client_id`, `aud = token endpoint`, bounded `exp`/`nbf`/`iat` skew, per-client allowed `sub` patterns, allowed audiences for exchange, passthrough claim allow-list/namespace, maximum TTL. Note that `blacklisted_jtis` keys on `JTI` alone (`crypto_mapping_gorm.go:49-52`): two TAPs that independently generate the same `jti` would block each other — acceptable (fail-closed) but the key should become `(client_id, jti)` for the exchange path.
*Smallest change:* a `TAPPolicy` value object on the client (restrict-only fields), a verifier in the application layer that uses the client's JWKS and the JTI store, and wiring from the R2 handler.

### R5 — Issued hop token shape (JWT) — **CONFLICTS**

Claim shape (`iss, sub, aud, act, iat, nbf, exp, jti` + passthrough) is constructible on `JWTSession` today: `JWTClaims` already carries `Issuer, Subject, Audience, JTI, IssuedAt, ExpiresAt, NotBefore, Extra` (`crypto_mapping.go:49-54, 100-110`). TTL capping (`≤ min(client max, requested)`, default 300 s) is MISSING but trivial (1.2). Contradiction: the profile requires **ES256 or EdDSA and forbids symmetric algorithms**; Shyntr's key model is RSA-only end to end — `KeyManager` returns `*rsa.PrivateKey` (`keys.go:27-34`), keys are generated as RSA-4096 (`keys.go:96`), stored as PKCS#1 (`keys.go:120`), JWKS entries are RSA (`keys.go:265-270`), and discovery/logout/userinfo pin RS256 (1.1). Fosite would sign ES256 if handed an `*ecdsa.PrivateKey` (fosite `jwt.go:56-57`), and EdDSA via `jose.OpaqueSigner`, so the conflict is in Shyntr's key management, not the library. `none` is already impossible (fosite never emits it; the JWE path explicitly refuses it, `crypto_mapping.go:163-166`). `cnf` (RFC 8705 §3) feasibility: adding `cnf.x5t#S256` is a claim write once the client certificate thumbprint is known from R3; nothing blocks it except R3 itself. Profile assumption (`sub` = root human, `act` = requesting workload, consumer identifiers only as passthrough) is consistent with the current `sub` semantics (1.3) and is recorded as open question Q1.
*Smallest change (not resolved here):* extend `KeyManager`/`crypto_keys` with an algorithm-aware key type (EC P-256 and/or Ed25519 `use=sig`), keep RSA for existing tenants' ID tokens, and let the exchange handler select the EC/EdDSA signer.

### R6 — Audit of exchanges — **PARTIAL**

An audit sink with tenant, actor, action, IP, UA and jsonb details exists (1.6) and can carry `jti, client_id, sub, aud, outcome, reason`. Gaps: success-only recording on the token path, `tenant_id` column hard-coded to `"default"` (`oauth2_session_usecase.go:54`), no `sub`/`aud`/`jti` in the current record, no closed reason vocabulary, and the `fosite_debug` log field hypothesis (1.6). Token contents are not written to the audit table today.
*Smallest change:* a dedicated `RecordTokenExchange(ctx, tenantID, outcome, reason, ...)` with a closed `reason` enum in the domain layer, invoked on every attempt (success and failure) from the R2 handler; pass the real `tenantID` as the first argument; drop or redact `fosite_debug` in `LogFositeError`.

### R7 — Operational requirements — **PARTIAL**

Statelessness: all per-request state is in PostgreSQL (1.7); the only in-process state is configuration caches (fosite provider per tenant, key cache ≤ 5 min). The exchange path needs (a) the JTI replay cache — shared already via `blacklisted_jtis`, (b) signing key material — shared via `crypto_keys` with a 5-min cache lag, (c) client policy — shared via `o_auth2_clients`. No Redis or other shared cache exists; PostgreSQL is the sharing mechanism. Gaps: `/health` is liveness-only and never returns non-200 (1.7); no readiness; no configurable clock skew (default 60 s absent; fosite is exact); no rate limiting; no JWKS `Cache-Control`/`ETag`; no committed latency figure (k6 thresholds only).
*Smallest change:* `GET /ready` returning 503 when the DB ping or active `sig` key load fails; a `CLOCK_SKEW` config key applied in the R4 verifier; a per-client token-endpoint limiter keyed by authenticated client id; `Cache-Control: public, max-age=<n>` on `Jwks`.

### R8 — SSF/CAEP transmitter (later, design-only) — reported, no verdict required

What R2–R6 should keep in mind: (a) persist the issued hop token's `jti` together with `tenant_id`, `client_id`, `sub`, `aud`, `exp` — today no table stores an issued-token `jti` (`o_auth2_sessions` keys on `signature`, `oauth2_session_gorm.go:12-13`) and a CAEP `token-claims-change`/`session-revoked` event keyed by `sub`+`jti` needs an index on `(tenant_id, sub)` and `(tenant_id, jti)`; (b) emit the audit record through an interface that a transmitter can subscribe to — `webhookUseCase.FireEvent(tenantID, eventType, data)` with a queued dispatcher already exists (`internal/application/usecase/webhook_usecase.go:116-184`) and is the natural hook; (c) keep `sub` stable (R1) or SSF subjects cannot be correlated across IdPs; (d) make the reason vocabulary (R6) a superset of the CAEP `reason_admin`/`reason_user` shape.

### R9 — Conformance fixture — **PARTIAL**

What a reproducible deployment needs: a config file/env set (`ISSUER_URL`, `APP_SECRET`, `DSN`, `DEFAULT_TENANT_ID`, lifespans — `config/config.go:47-74`), a seeded signing key (`APP_PRIVATE_KEY_BASE64`, consumed at `keys.go:83-91`; today RSA only), a seeded tenant (automatic at startup, `main.go:1176-1179` → `SeedDefaultTenant`), a seeded TAP client (none; the k6 scripts create a client at runtime through the unauthenticated admin API, `k6/run_test.sh:11-24`), and a seeded human user (none — Shyntr has no user store; a human is whatever the external login UI/verifier accepts, `admin.go:70-90`). What exists: `quickstart/docker-compose.dev.yml` (PostgreSQL + Shyntr + dashboard + auth portal + password verifier, with a committed dev RSA key at L41), and the Go E2E harness with SQLite (`oidc_e2e_test.go:63-120`). No black-box fixture seeds a client or a user declaratively.
*Smallest change:* a `quickstart/conformance/` compose profile with a seed step (a `cmd/server` CLI subcommand — `cmd/server/main.go` already hosts cobra commands such as `create-ldap-connection`, L965-1016 — that creates the TAP client with its JWKS and an EC seed key), plus a documented password-verifier stub that accepts one fixed human.

---

## Part 3 — Proposal

### 3.1 Gap table

| Req | Topic | Verdict | Blocking conflict |
|---|---|---|---|
| R1 | OIDC provider for humans | PARTIAL | `kid` mismatch (ID token) / no `kid` (access token); unstable `sub`; no device grant |
| R2 | RFC 8693 token exchange | MISSING | — |
| R3 | Workload client auth (mTLS / private_key_jwt / SPIFFE) | CONFLICTS | `Validate()` mandates secret + redirect_uri; no inbound TLS/XFCC; RS256-pinned `private_key_jwt` |
| R4 | Trusted asserting party | MISSING | — (JTI store, client JWKS reusable) |
| R5 | Hop token shape, ES256/EdDSA | CONFLICTS | RSA-only `KeyManager`/`crypto_keys` |
| R6 | Audit of exchanges | PARTIAL | success-only; `tenant_id="default"`; no reason vocabulary |
| R7 | Operational | PARTIAL | liveness-only health; no skew config; no rate limit; no JWKS cache headers |
| R8 | SSF/CAEP readiness | design-only | needs issued-`jti` persistence + event hook |
| R9 | Conformance fixture | PARTIAL | no seeded TAP client / human; admin API unauthenticated |

### 3.2 Risks and conflicts (including backward-incompatible changes)

1. **Key/algorithm model** — supporting ES256/EdDSA requires changing the `KeyManager` interface signature (`*rsa.PrivateKey` → `crypto.Signer` or a key descriptor) and the `crypto_keys` row format. All call sites (`provider.go:47-53`, `oauth2.go:512, 778`, `client_oidc_usecase.go:310`, `saml.go:1086`, `saml_builder_usecase.go`, `health_usecase.go`) are affected. Existing RSA keys must keep working for ID tokens and SAML signing; the change is additive only if the interface is widened rather than replaced.
2. **`kid` correction is a behaviour change for existing relying parties** that currently ignore `kid` (because it is wrong today they must be ignoring it). Fixing it is safe for verifiers that select by `kid` and neutral for others, but it must ship with a JWKS regression test that round-trips `kid` from an issued token to the JWKS.
3. **Client validation relaxation** — any `workload` flag that drops the secret and redirect-URI requirements must not be reachable for non-workload clients; otherwise the OAuth 2.1 guarantees in `client_oidc.go:41-77` erode. Add it as an explicit, mutually exclusive client kind, not as optional fields.
4. **mTLS requires a deployment contract** — Shyntr does not terminate TLS. Either a Shyntr-terminated TLS listener (new `TLS_*` config, `main.go:1262-1311`) or a strictly validated forwarded-certificate header from a trusted proxy. The second is only safe if the header is stripped at the edge; this must be documented as a hard deployment requirement.
5. **Cross-tenant latent path** — `FositeStore.GetPublicKey/GetPublicKeys` resolve clients without a tenant (`fosite_store.go:73-98`). The R4 verifier must not reuse them; the exchange path must resolve the TAP client via `GetByTenantAndID` only.
6. **JTI namespace** — `blacklisted_jtis` is global; keying exchange `jti`s by `(client_id, jti)` is a schema addition. Keeping it global is fail-closed and acceptable for the first slice.
7. **Audit tenant field** — correcting `oauth2_session_usecase.go:45-71` to use the real `tenantID` changes rows for existing queries that filter `tenant_id='default'`; dashboards reading `details.tenant_id` are unaffected.
8. **Cleanup horizon** — `cleanup.go:58-64` deletes login/consent requests after 2 h while `UserInfo` reads `LoginRequest.Context` for claims (`oauth2.go:711-719`). Out of scope here, but the hop-token design must not depend on `LoginRequest` rows (it does not: `sub` and passthrough claims come from the subject token).
9. **Open ADR dependency** — "stable `sub`" (R1) overlaps `docs/adr/adr-password-login-identity-normalization.md` (Proposed). The two should converge on one subject-resolution rule before the identity-link table is added.

### 3.3 Implementation slices (one PR each, smallest first)

The suggested order from the task is validated with one correction: the `kid` fix must precede the R2 skeleton, because a consumer cannot verify hop tokens at all until `kid` is coherent, and it is the cheapest change in the set.

**S0 — `kid` coherence and `typ` (closes part of R1)**
Scope: set the ID-token and access-token header `kid` from the active key's real id; add `typ: at+jwt` to access tokens. Files: `internal/adapters/http/handlers/oauth2.go:329-346`, `pkg/consts/consts.go` (remove `SigningKeyID`), `internal/adapters/http/handlers/jwks_test.go` (+ round-trip test). Out of scope: algorithm changes. Acceptance: `go build ./... && go test ./...` green; new test parses an issued ID token and access token, reads `kid`, finds it in `/t/default/.well-known/jwks.json`.

**S1 — Exchange grant skeleton with a seeded key (R2 + R5 shape, RS256 for now)**
Scope: `fosite.TokenEndpointHandler` for `urn:ietf:params:oauth:grant-type:token-exchange`, delegation-only (`act` always set and nested, impersonation refused), exactly one `audience` required, `requested_token_type` limited to `urn:ietf:params:oauth:token-type:jwt`/`access_token`, TTL ≤ min(client max, requested, 300 s default), `jti` set; discovery advertises the grant; response fields per RFC 8693 §2.2.1. Subject token accepted in this slice: Shyntr-issued JWT access token only (verifiable with the existing key) — the TAP path comes in S2. Files: new `internal/adapters/iam/tokenexchange/` (handler + factory), `internal/application/utils/provider.go` (compose), `internal/domain/model/client_oidc.go` (+`ExchangeMaxTTL`, `ExchangeAllowedAudiences`), `internal/adapters/persistence/models/client_oidc_gorm.go`, `internal/adapters/http/payload/client_oidc_dto.go`, `internal/adapters/http/handlers/management.go`, `internal/adapters/http/handlers/oauth2.go` (discovery), tests in `internal/adapters/http/handlers/`. Out of scope: TAP JWTs, mTLS, ES256, audit vocabulary. Acceptance: build/test green; E2E: exchange of a Shyntr access token yields a token with `iss`, `sub` copied, single `aud`, `act.sub == client_id`, nested `act` when the subject token already had one, `exp - iat ≤ 300`; cross-tenant exchange returns `invalid_client`; impersonation request (no actor) is refused with `invalid_request`.

**S2 — TAP policy and verifier (R4)**
Scope: `subject_token_type=urn:ietf:params:oauth:token-type:jwt` from a registered client's key/JWKS; checks `iss=client_id`, `aud=token endpoint`, `exp` window, `nbf/iat` skew, `jti` replay via `blacklisted_jtis`; restrict-only policy: allowed `sub` patterns, allowed audiences, passthrough claim allow-list or namespace prefix, max TTL; claims copied verbatim. Files: new `internal/application/security/tap_verifier.go`, domain policy struct in `internal/domain/model/`, GORM/DTO/handler for the policy fields, `tokenexchange/` handler wiring, tests. Out of scope: client auth changes. Acceptance: table-driven tests for every refusal reason; replayed `jti` refused; `sub` outside pattern refused; claim outside allow-list dropped, never widened.

**S3 — Workload client kind, `private_key_jwt` alg widening (part of R3)**
Scope: `client_kind = workload` (no secret, no redirect URI, grants limited to exchange + client_credentials, `token_endpoint_auth_method ∈ {private_key_jwt, tls_client_auth}`); `GetTokenEndpointAuthSigningAlgorithm` from the registered JWK `alg` instead of constant RS256. Files: `internal/domain/model/client_oidc.go` (`Validate`), `client_oidc_usecase.go` (`CreateClient`/`UpdateClient`), GORM/DTO/handler, `internal/adapters/iam/fosite_client.go`, tests. Acceptance: workload client cannot be created with a secret; non-workload validation unchanged (existing tests pass untouched); `private_key_jwt` with ES256 key authenticates.

**S4 — `tls_client_auth` with per-client trust anchor (rest of R3, `cnf` feasibility)**
Scope: `fosite.ClientAuthenticationStrategy` wrapper; identity from the single URI SAN; per-client PEM trust anchor; source of the certificate selectable: Shyntr TLS listener (`TLS_CERT/TLS_KEY/TLS_CLIENT_CA`) or trusted-proxy forwarded header with a required proxy allow-list. Optional `cnf.x5t#S256` on hop tokens. Files: `cmd/server/main.go` (listener), `config/config.go`, new `internal/adapters/iam/client_auth_mtls.go`, `internal/adapters/http/middleware/` (cert extraction), tests with generated certs. Acceptance: SAN mismatch, wrong anchor, missing cert each refused; `cnf` present when enabled.

**S5 — SPIFFE trust-bundle refresh (R3 last bullet)**
Scope: trust anchor may be a bundle URL (`spiffe://` or `https://`), fetched through `OutboundGuard` (`internal/application/security/outbound_guard.go`) with a bounded cache in the `KeyManager`/`jwks_cache` style; refresh interval configurable; no restart. Files: new `internal/application/utils/trust_bundle_cache.go`, trust-anchor model fields, tests. Acceptance: anchor rotation on the bundle endpoint is honoured within the refresh interval without restart.

**S6 — R1 gaps: stable `sub` and device grant**
Two PRs: (a) identity link table `(tenant_id, connection_id, upstream_subject) → subject` consulted in `oidc.go`, `saml.go`, `auth_usecase.go`; (b) RFC 8628 handler + `/oauth2/device_authorization` + verification URI in discovery. Acceptance: same human via two connections → one `sub`; device flow E2E with a public client.

**S7 — R6/R7: audit vocabulary, readiness, skew, rate limit, JWKS caching**
Scope: closed `ExchangeReason` enum; one audit row per attempt; `tenant_id` fix in `oauth2_session_usecase.go`; `GET /ready` (503 on DB/key failure); `CLOCK_SKEW` (default 60 s) used by the TAP verifier; per-client limiter on `/oauth2/token`; `Cache-Control`/`ETag` on JWKS; redact `fosite_debug`. Acceptance: audit row asserted for a refused exchange with the expected reason; readiness returns 503 with DB down in the SQLite harness.

**S8 — R9 conformance fixture**
Scope: `quickstart/conformance/docker-compose.yml`, seed CLI subcommand (EC seed key, TAP client with JWKS, workload policy), verifier stub with one fixed human, README. Acceptance: `docker compose up` + the consumer's black-box suite passes against the container.

**S-ALG (cross-cutting, must land before S1 is exposed to the consumer): EC/EdDSA signing keys (R5)**
Scope: widen `KeyManager` to algorithm-aware keys; `crypto_keys.algorithm` drives generation/parsing; JWKS emits `EC`/`OKP` entries; exchange handler picks the EC/EdDSA signer; RSA path untouched. Files: `internal/application/utils/keys.go`, `internal/domain/model/crypto_mapping.go`, `crypto_mapping_gorm.go`, every `GetActiveKeys` call site listed in 3.2(1), tests. It is listed separately because it is the one slice that touches many call sites; it can be sequenced between S1 and S2 if the consumer can verify RS256 during development.

### 3.4 Open questions for the maintainer

- **Q1 (profile assumption).** `sub` = root human, `act` = requesting workload, consumer identifiers only as passthrough claims. Options: (a) confirm as stated; (b) also allow a workload-rooted chain (`sub` = a SPIFFE ID) for non-human automation — would change the "sub pattern" policy and S2.
- **Q2 (subject token types).** Which `subject_token_type`s does the exchange accept? Options: (a) TAP-signed JWT only (task text); (b) Shyntr-issued access/ID tokens only (S1 shape); (c) both, with a per-client allow-list of `subject_token_type`. Recommendation to validate: (c), because the first hop after human login is naturally (b).
- **Q3 (algorithm).** ES256 vs EdDSA for hop tokens, and whether RSA keys remain for ID tokens. Options: (a) ES256 only, one new `sig` key kind; (b) both, selectable per client; (c) migrate all signing to EC — larger blast radius.
- **Q4 (mTLS certificate source).** Options: (a) Shyntr terminates TLS itself (new listener config); (b) trusted-proxy forwarded header with an explicit proxy allow-list; (c) both, selected by config. (b) matches the current "proxy in front" deployment; (a) is simpler to reason about.
- **Q5 (JTI namespace).** Keep `blacklisted_jtis` global (fail-closed, no schema change) or key by `(tenant_id, client_id, jti)`.
- **Q6 (tenancy of the STS).** Are TAP clients and audiences always tenant-scoped under `/t/:tenant_id/oauth2/token` with the global route refusing the exchange grant? Options: (a) tenant route only (recommended — issuer and policy are already tenant-qualified); (b) global route allowed for the default tenant.
- **Q7 (audit sink).** Reuse `audit_logs` with a new action family, or a dedicated `token_exchange_audit` table with first-class `sub/aud/jti/reason` columns (better for R8 indexes).
- **Q8 (admin API exposure in the conformance fixture).** The admin port is unauthenticated by design today (`router.go:172-183`); the fixture must either keep it off the test network or seed via CLI. Options: (a) seed CLI only; (b) allow admin API in the fixture network only.

---

## Appendix A — Verification evidence for this PR

- Repository state measured: `git log --oneline -1` → `46b3a5c Update README.md`.
- This PR adds exactly one file (`docs/design/delegated-token-exchange-study.md`). There is no docs index to update (`docs/` has no index file; `README.md` links only `docs/testing/TEST_ARCHITECTURE_PROGRESS.md`).
- No Go source, configuration, or dependency changed; the CI gates (`.github/workflows/dev.yml`, `e2e-lanes.yml`, `release.yml`) are unaffected by construction and must be shown green on the PR.
- Fosite claims verified against `ory/fosite` tag `v0.47.0` source: `handler/` directory listing (no RFC 8693/8628 handler), `client_authentication.go:105-130, 150-187, 227-245`, `token/jwt/jwt.go:43-57, 143-159`, `config.go:213-229, 249-252`, `config_default.go:448-457`, and the absence of any clock-skew option.

## Conformance

The profile is proven from the outside by a reproducible fixture and a black-box
suite (slice S8, R9):

- **Fixture**: `quickstart/conformance/`. It runs postgres and Shyntr built from
  the repository and seeds one WORKLOAD client through `shyntr seed-client`; the
  admin port is never published. All keys are generated per run into a gitignored
  directory.
- **Suite**: `test/conformance/` (build tag `conformance`). It uses HTTP only and
  imports nothing from `internal/`.
- **CI**: the `Shyntr STS Conformance` workflow (`.github/workflows/conformance.yml`).

The suite proves these assertions:

- Discovery advertises the token-exchange grant and ES256 client assertions.
- The tenant JWKS publishes one RSA and one EC P-256 signing key, each with a `kid`.
- A trusted-asserting-party exchange issues an ES256 `at+jwt` that verifies against
  the JWKS entry named by its `kid`. The token carries:
  - the asserted `sub` and exactly one `aud` from the client's allow-list;
  - `act.sub` equal to the authenticated client, with the asserted actor nested as
    `act.act`;
  - an allow-listed consumer claim passed through verbatim;
  - a lifetime within the client's `exchange_max_ttl`.
- These requests are refused:
  - a replayed subject assertion (`invalid_request`);
  - an audience outside the allow-list (`invalid_target`);
  - a subject outside the TAP policy (`invalid_request`);
  - the exchange on the global token route (`unsupported_grant_type`);
  - a client assertion whose algorithm does not match the registered key
    (`invalid_client`).
- The issued token introspects as active for the client that received it.
- The client's own `client_credentials` token has the RFC 9068 §2.2 shape: `typ`
  `at+jwt`, the tenant `iss`, `client_id` and `sub` equal to the client, `scp`,
  `jti`, `iat` and `exp` (slice S7c).
- A WORKLOAD client registered with `tls_client_auth` (RFC 8705 §2.1) gets a
  `client_credentials` token on the mutual-TLS listener advertised in
  `mtls_endpoint_aliases`, with a certificate that chains to its own trust anchor
  and carries its registered URI SAN. Without a certificate it is refused with
  `invalid_client` (slice S4).

