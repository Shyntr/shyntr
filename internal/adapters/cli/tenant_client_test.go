package cli_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/cli"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tenantRepo stands in for the OAuth2 client repository: every lookup is by
// (tenant_id, id), as in the real repository.
type tenantRepo struct {
	clients map[string]*model.OAuth2Client
	updates int
	deletes int
}

func (r *tenantRepo) GetByTenantAndID(_ context.Context, tenantID, id string) (*model.OAuth2Client, error) {
	c, ok := r.clients[key(tenantID, id)]
	if !ok {
		return nil, errors.New("oauth2 client not found")
	}
	clone := *c
	return &clone, nil
}

func (r *tenantRepo) Update(_ context.Context, c *model.OAuth2Client) error {
	if _, ok := r.clients[key(c.TenantID, c.ID)]; !ok {
		return errors.New("oauth2 client not found")
	}
	r.updates++
	r.clients[key(c.TenantID, c.ID)] = c
	return nil
}

func (r *tenantRepo) Delete(_ context.Context, tenantID, id string) error {
	if _, ok := r.clients[key(tenantID, id)]; !ok {
		return errors.New("client not found or already deleted")
	}
	r.deletes++
	delete(r.clients, key(tenantID, id))
	return nil
}

type prefixHasher struct{}

func (prefixHasher) Hash(_ context.Context, s string) (string, error) { return "hashed:" + s, nil }
func (prefixHasher) Compare(_ context.Context, h, s string) error {
	if h != "hashed:"+s {
		return errors.New("mismatch")
	}
	return nil
}

func confidential(tenantID, id string) *model.OAuth2Client {
	return &model.OAuth2Client{
		ID: id, TenantID: tenantID, Name: "Backend", ClientKind: model.ClientKindConfidential,
		Secret: "hashed:original", RedirectURIs: []string{"https://app.example.com/cb"},
		GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		Scopes: []string{"openid"}, TokenEndpointAuthMethod: "client_secret_basic", EnforcePKCE: true,
	}
}

func newTenantRepo() *tenantRepo {
	return &tenantRepo{clients: map[string]*model.OAuth2Client{
		key("tenant-a", "backend"): confidential("tenant-a", "backend"),
		key("tenant-b", "other"):   confidential("tenant-b", "other"),
	}}
}

// #72 finding 3: every client command requires --tenant; there is no id-only path.
func TestTenantClientCommands_RequireTenant(t *testing.T) {
	repo := newTenantRepo()
	ctx := context.Background()

	_, err := cli.GetTenantClient(ctx, repo, "", "backend")
	assert.ErrorIs(t, err, cli.ErrTenantRequired)
	assert.ErrorIs(t, cli.UpdateTenantClient(ctx, repo, prefixHasher{}, " ", "backend", cli.ClientChanges{Name: "x"}), cli.ErrTenantRequired)
	assert.ErrorIs(t, cli.InjectTenantClientJWKS(ctx, repo, "", "backend", []byte(publicJWKS)), cli.ErrTenantRequired)
	assert.ErrorIs(t, cli.DeleteTenantClient(ctx, repo, "", "backend"), cli.ErrTenantRequired)
	assert.Zero(t, repo.updates+repo.deletes)
}

// #72 finding 3: a client id given with another tenant is not found, and the
// client of the tenant that owns it is unchanged.
func TestTenantClientCommands_CrossTenantIDTouchesNothing(t *testing.T) {
	repo := newTenantRepo()
	ctx := context.Background()

	_, err := cli.GetTenantClient(ctx, repo, "tenant-b", "backend")
	assert.Error(t, err)
	assert.Error(t, cli.UpdateTenantClient(ctx, repo, prefixHasher{}, "tenant-b", "backend", cli.ClientChanges{Name: "Hijacked", Secret: "attacker-secret"}))
	assert.Error(t, cli.InjectTenantClientJWKS(ctx, repo, "tenant-b", "backend", []byte(publicJWKS)))
	assert.Error(t, cli.DeleteTenantClient(ctx, repo, "tenant-b", "backend"))

	owned := repo.clients[key("tenant-a", "backend")]
	require.NotNil(t, owned, "not deleted")
	assert.Equal(t, "Backend", owned.Name)
	assert.Equal(t, "hashed:original", owned.Secret)
	assert.Nil(t, owned.JSONWebKeys)
	assert.Zero(t, repo.updates+repo.deletes)

	// With its own tenant the same commands act on exactly that client.
	require.NoError(t, cli.UpdateTenantClient(ctx, repo, prefixHasher{}, "tenant-a", "backend", cli.ClientChanges{Name: "Renamed", Secret: "rotated-secret"}))
	assert.Equal(t, "Renamed", repo.clients[key("tenant-a", "backend")].Name)
	assert.Equal(t, "hashed:rotated-secret", repo.clients[key("tenant-a", "backend")].Secret)
	assert.Equal(t, "Backend", repo.clients[key("tenant-b", "other")].Name, "the other tenant's client is untouched")

	row, err := cli.GetTenantClient(ctx, repo, "tenant-a", "backend")
	require.NoError(t, err)
	assert.Equal(t, "[REDACTED]", row.Secret)

	require.NoError(t, cli.DeleteTenantClient(ctx, repo, "tenant-a", "backend"))
	assert.NotContains(t, repo.clients, key("tenant-a", "backend"))
	assert.Contains(t, repo.clients, key("tenant-b", "other"))
}

func TestUpdateTenantClient_ValidatesAndRefusesASecretOnPublic(t *testing.T) {
	repo := newTenantRepo()
	public := &model.OAuth2Client{ID: "spa", TenantID: "tenant-a", Name: "SPA", ClientKind: model.ClientKindPublic, Public: true,
		RedirectURIs: []string{"https://spa.example.com/cb"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
		TokenEndpointAuthMethod: "none", EnforcePKCE: true}
	repo.clients[key("tenant-a", "spa")] = public

	err := cli.UpdateTenantClient(context.Background(), repo, prefixHasher{}, "tenant-a", "spa", cli.ClientChanges{Secret: "nope"})
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "nope")
	assert.Zero(t, repo.updates)

	// Validate runs on the merged client: a confidential client left without redirect
	// URIs is refused (the flag cannot clear them, so this exercises a stored row
	// that is already invalid).
	broken := confidential("tenant-a", "broken")
	broken.RedirectURIs = nil
	repo.clients[key("tenant-a", "broken")] = broken
	require.Error(t, cli.UpdateTenantClient(context.Background(), repo, prefixHasher{}, "tenant-a", "broken", cli.ClientChanges{Name: "x"}))
	assert.Zero(t, repo.updates)
}

const publicJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256",
"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

const privateJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","use":"sig","alg":"ES256",
"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}]}`

func TestInjectTenantClientJWKS_StoresPublicKeysOnly(t *testing.T) {
	repo := newTenantRepo()
	ctx := context.Background()

	err := cli.InjectTenantClientJWKS(ctx, repo, "tenant-a", "backend", []byte(privateJWKS))
	require.Error(t, err, "a private key must never be stored as a client key")
	assert.NotContains(t, err.Error(), "jpsQnnGQmL")
	require.Error(t, cli.InjectTenantClientJWKS(ctx, repo, "tenant-a", "backend", []byte(`{"keys":[]}`)))
	require.Error(t, cli.InjectTenantClientJWKS(ctx, repo, "tenant-a", "backend", []byte(`not json`)))
	assert.Zero(t, repo.updates)

	require.NoError(t, cli.InjectTenantClientJWKS(ctx, repo, "tenant-a", "backend", []byte(publicJWKS)))
	stored := repo.clients[key("tenant-a", "backend")]
	require.NotNil(t, stored.JSONWebKeys)
	assert.Len(t, stored.JSONWebKeys.Keys, 1)
	assert.Equal(t, "k1", stored.JSONWebKeys.Keys[0].KeyID)
}
