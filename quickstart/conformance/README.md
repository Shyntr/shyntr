# STS conformance fixture

A reproducible deployment of Shyntr for the delegated token-exchange profile
(design study slice S8): postgres and Shyntr built from this repository, one
WORKLOAD client seeded through the `seed-client` CLI, and a black-box suite that
proves the profile over HTTP only. Human login is not part of this fixture.

Requires Docker with Compose v2 and Go. From the repository root:

```sh
./quickstart/conformance/keys.sh && docker compose -f quickstart/conformance/docker-compose.yml up -d --build --wait shyntr   # up
docker compose -f quickstart/conformance/docker-compose.yml run --rm seed                                                     # seed
SHYNTR_CLIENT_JWK=quickstart/conformance/keys/client.jwk.json go test -tags conformance ./test/conformance/... -count=1 -v      # run
docker compose -f quickstart/conformance/docker-compose.yml down -v                                                           # down
```

What each step does:

- **up**: `keys.sh` writes fresh secrets into `keys/` (gitignored). They are the
  Shyntr RSA and EC signing seeds, `APP_SECRET`, the database password, and the
  test client's private EC P-256 JWK. It also renders `seed/*.json` from
  `seed/*.json.tmpl` with the client's **public** JWKS. Compose then starts
  postgres and Shyntr. Only the public port is published, on `127.0.0.1:7496`.
  The admin port is never published. `--wait` waits for `/ready`, which returns
  200 once the database answers and both signing keys (RS256, ES256) are loaded.
- **seed**: runs `shyntr seed-client --file` for every `seed/*.json` against the
  same database. It is idempotent; re-running updates the client to the same
  state.
- **run**: the suite reads `SHYNTR_URL` (default `http://localhost:7496`) and
  `SHYNTR_CLIENT_JWK`.
- **down**: removes the containers and the database volume. Run it before
  `keys.sh` again, because new keys do not match an existing database.

The seeded client (`seed/sts-client.json.tmpl`) has these properties:

| Property | Value |
|---|---|
| tenant | `conformance` |
| client_id | `sts-conformance-agent` |
| client_kind | `WORKLOAD` |
| authentication | `private_key_jwt` (ES256) |
| grants | token exchange and `client_credentials` |
| TAP policy | subjects `user:*`; passthrough claim `delegation_ref` |
| subject token type | JWT |
| exchange audience | `agent://conformance-b` |
| maximum TTL | 300s |

The suite asserts the following:

- **Discovery** lists the exchange grant and ES256 client-assertion signing.
- **JWKS** holds one RSA and one EC P-256 signing key, each with a `kid`.
- **Delegated exchange** returns an ES256 `at+jwt` whose `kid` resolves in the
  JWKS and which verifies. The token has:
  - `sub` `user:alice` and `aud` `[agent://conformance-b]`;
  - `act.sub` equal to the client and `act.act.sub` equal to the upstream actor;
  - `delegation_ref` passed through verbatim;
  - a lifetime of at most 300s;
  - `issued_token_type` access_token.
- These requests are refused:
  - a replayed subject assertion (400 `invalid_request`);
  - an audience outside the allow-list (400 `invalid_target`);
  - a subject outside the policy (400 `invalid_request`);
  - the global token route (400 `unsupported_grant_type`);
  - an RS256 client assertion against the ES256 key (401 `invalid_client`).
- **Introspection** of the issued token by the same client returns `active: true`.
- **`client_credentials`** for the same client returns an `at+jwt` (RFC 9068 §2.2)
  that verifies against its JWKS entry, with `iss` equal to the tenant issuer from
  discovery, `client_id` and `sub` equal to the client, `scp` `[openid, profile]`,
  and `jti`, `iat`, `exp`.
- **mTLS (RFC 8705 `tls_client_auth`, slice S4)**:
  - `keys.sh` also writes a test CA (`keys/mtls-ca.pem`), a client certificate with the URI SAN `spiffe://conformance/agent-mtls`, and a certificate for the mutual-TLS listener (`localhost`, `127.0.0.1`).
  - The second seed client, `sts-conformance-mtls`, is a WORKLOAD client with `tls_client_auth` and the CA as its trust anchor.
  - The shyntr service enables `MTLS_PORT=7443`, published on loopback.
  - The suite reads the token endpoint from discovery's `mtls_endpoint_aliases`. With the client certificate it gets a token (`sub` = `client_id` = the client, and a `kid` in the JWKS); without one it gets 401 `invalid_client`.
  - The suite needs `SHYNTR_MTLS_KEYS` (the keys directory; it defaults to `quickstart/conformance/keys`).
- **Not covered here: SPIFFE trust bundles (slice S5).** A bundle endpoint inside
  this compose network resolves to a private address, which the seeded global
  `spiffe_bundle_fetch` outbound policy refuses. Allowing it needs a tenant-scoped
  policy, and the fixture has no way to create one without the admin API, which it
  does not publish. The bundle path is covered by the in-process E2E test
  `TestOIDCE2E_MTLS_TrustBundleRotation` instead.

`DEFAULT_TENANT_ID` is `conformance`, so the global `/oauth2/token` route
resolves to the seeded tenant and the suite can prove the exchange is refused
there.
