package cli_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/cli"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeTenants struct {
	tenants map[string]*model.Tenant
	created int
}

func (f *fakeTenants) GetTenant(_ context.Context, id string) (*model.Tenant, error) {
	if t, ok := f.tenants[id]; ok {
		return t, nil
	}
	return nil, errors.New("tenant not found")
}

func (f *fakeTenants) CreateTenant(_ context.Context, t *model.Tenant, _, _ string) (*model.Tenant, error) {
	f.tenants[t.ID] = t
	f.created++
	return t, nil
}

// fakeClients applies Validate() like the use case does, so the seed is exercised
// against the real domain rules.
type fakeClients struct {
	clients map[string]*model.OAuth2Client
	creates int
	updates int
	secrets []string
}

func key(tenantID, id string) string { return tenantID + "/" + id }

func (f *fakeClients) GetClient(_ context.Context, tenantID, id string) (*model.OAuth2Client, error) {
	if c, ok := f.clients[key(tenantID, id)]; ok {
		return c, nil
	}
	return nil, errors.New("client not found")
}

func (f *fakeClients) store(c *model.OAuth2Client, secret string) (*model.OAuth2Client, string, error) {
	if c.IsWorkload() && secret != "" {
		return nil, "", errors.New("workload clients cannot have a client_secret")
	}
	if !c.IsWorkload() && !c.Public {
		c.Secret = "hashed:" + secret
	}
	if err := c.Validate(); err != nil {
		return nil, "", err
	}
	f.clients[key(c.TenantID, c.ID)] = c
	f.secrets = append(f.secrets, secret)
	return c, secret, nil
}

func (f *fakeClients) CreateClient(_ context.Context, c *model.OAuth2Client, secret, _, _ string) (*model.OAuth2Client, string, error) {
	f.creates++
	return f.store(c, secret)
}

func (f *fakeClients) UpdateClient(_ context.Context, c *model.OAuth2Client, secret, _, _ string) (*model.OAuth2Client, string, error) {
	f.updates++
	return f.store(c, secret)
}

func newFakes() (*fakeClients, *fakeTenants) {
	return &fakeClients{clients: map[string]*model.OAuth2Client{}}, &fakeTenants{tenants: map[string]*model.Tenant{}}
}

const workloadSeed = `{
  "tenant_id": "conformance",
  "client_id": "sts-agent",
  "name": "STS conformance agent",
  "client_kind": "WORKLOAD",
  "token_endpoint_auth_method": "private_key_jwt",
  "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange", "client_credentials"],
  "scopes": ["openid", "profile"],
  "jwks": {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
    "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]},
  "exchange_allowed_audiences": ["agent://conformance-b"],
  "allowed_subject_token_types": ["urn:ietf:params:oauth:token-type:jwt"],
  "exchange_max_ttl": "300s",
  "tap_policy": {"enabled": true, "allowed_subject_patterns": ["user:*"], "allowed_passthrough_claims": ["delegation_ref"]}
}`

func TestSeedClient_WorkloadIsCreatedThenUpdatedIdempotently(t *testing.T) {
	clients, tenants := newFakes()
	ctx := context.Background()

	res, err := cli.SeedClient(ctx, clients, tenants, []byte(workloadSeed))
	require.NoError(t, err)
	assert.True(t, res.Created)
	assert.True(t, res.TenantCreated, "a missing tenant is created")
	assert.Equal(t, model.ClientKindWorkload, res.ClientKind)
	assert.Equal(t, "sts-agent", res.ClientID)
	assert.Equal(t, "conformance", res.TenantID)

	stored := clients.clients["conformance/sts-agent"]
	require.NotNil(t, stored)
	assert.Empty(t, stored.Secret, "a WORKLOAD client holds no secret")
	assert.Empty(t, stored.RedirectURIs)
	require.NotNil(t, stored.TAPPolicy)
	assert.Equal(t, []string{"user:*"}, stored.TAPPolicy.AllowedSubjectPatterns)
	assert.Equal(t, []string{"agent://conformance-b"}, stored.ExchangeAllowedAudiences)

	res, err = cli.SeedClient(ctx, clients, tenants, []byte(workloadSeed))
	require.NoError(t, err)
	assert.False(t, res.Created, "the second run updates")
	assert.False(t, res.TenantCreated)
	assert.Equal(t, 1, clients.creates)
	assert.Equal(t, 1, clients.updates)
	assert.Equal(t, 1, tenants.created)
}

func TestSeedClient_Refusals(t *testing.T) {
	mutate := func(edit func(m map[string]interface{})) []byte {
		var m map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(workloadSeed), &m))
		edit(m)
		out, err := json.Marshal(m)
		require.NoError(t, err)
		return out
	}

	cases := map[string][]byte{
		"workload with a secret": mutate(func(m map[string]interface{}) { m["client_secret"] = "s3cret" }),
		"no tenant":              mutate(func(m map[string]interface{}) { delete(m, "tenant_id") }),
		"no client_id":           mutate(func(m map[string]interface{}) { delete(m, "client_id") }),
		"no name":                mutate(func(m map[string]interface{}) { delete(m, "name") }),
		"unknown field (typo)":   mutate(func(m map[string]interface{}) { m["tap_polcy"] = map[string]interface{}{} }),
		"confidential without its secret": mutate(func(m map[string]interface{}) {
			m["client_kind"] = "CONFIDENTIAL"
			m["token_endpoint_auth_method"] = "client_secret_basic"
		}),
		"workload with a redirect uri": mutate(func(m map[string]interface{}) { m["redirect_uris"] = []string{"https://x.example/cb"} }),
		"two documents":                append([]byte(workloadSeed), []byte(workloadSeed)...),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			clients, tenants := newFakes()
			_, err := cli.SeedClient(context.Background(), clients, tenants, raw)
			require.Error(t, err)
			assert.Empty(t, clients.clients, "nothing is stored on refusal")
			assert.NotContains(t, err.Error(), "s3cret", "errors never echo a secret")
		})
	}
}

func TestSeedClient_ConfidentialKeepsItsSecretAcrossRuns(t *testing.T) {
	clients, tenants := newFakes()
	tenants.tenants["conformance"] = &model.Tenant{ID: "conformance", Name: "conformance"}
	seed := []byte(`{"tenant_id":"conformance","client_id":"web","name":"Web","client_secret":"fixed-secret-0123456789",
	  "redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code"],"response_types":["code"],
	  "token_endpoint_auth_method":"client_secret_basic","scopes":["openid"]}`)

	_, err := cli.SeedClient(context.Background(), clients, tenants, seed)
	require.NoError(t, err)
	_, err = cli.SeedClient(context.Background(), clients, tenants, seed)
	require.NoError(t, err)
	assert.Equal(t, []string{"fixed-secret-0123456789", "fixed-secret-0123456789"}, clients.secrets,
		"the file's secret is passed on every run, so a re-seed never rotates it")
	assert.Equal(t, 0, tenants.created, "an existing tenant is reused")
}
