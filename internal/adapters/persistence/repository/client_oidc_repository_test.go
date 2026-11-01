package repository_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/repository"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupOIDCRepoTestDB(t *testing.T) *gorm.DB {
	dbName := fmt.Sprintf("file:oidc_repo_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dbName), &gorm.Config{})
	require.NoError(t, err)

	err = db.AutoMigrate(&models.OAuth2ClientGORM{})
	require.NoError(t, err)

	return db
}

func TestOAuth2ClientRepository_CreateAndGetByTenant(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	tenantID := "tnt_oidc_01"
	clientID := "client_oidc_123"

	domainClient := &model.OAuth2Client{
		ID:       clientID,
		TenantID: tenantID,
		Public:   true,
	}

	err := repo.Create(ctx, domainClient)
	require.NoError(t, err, "Should create OIDC client successfully")

	fetchedClient, err := repo.GetByTenantAndID(ctx, tenantID, clientID)
	require.NoError(t, err)
	assert.Equal(t, clientID, fetchedClient.ID)
	assert.Equal(t, tenantID, fetchedClient.TenantID)
	assert.True(t, fetchedClient.Public)

	wrongTenantClient, err := repo.GetByTenantAndID(ctx, "tnt_hacker_99", clientID)
	assert.Error(t, err, "Must return error for cross-tenant access")
	assert.Nil(t, wrongTenantClient)
	assert.Equal(t, "oauth2 client not found", err.Error())
}

func TestOAuth2ClientRepository_ClientCounts(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	tenantA := "tnt_A"
	tenantB := "tnt_B"

	_ = repo.Create(ctx, &model.OAuth2Client{ID: "c1", TenantID: tenantA, Public: true})
	_ = repo.Create(ctx, &model.OAuth2Client{ID: "c2", TenantID: tenantA, Public: false}) // Confidential
	_ = repo.Create(ctx, &model.OAuth2Client{ID: "c3", TenantID: tenantB, Public: true})

	countA, err := repo.GetClientCount(ctx, tenantA)
	require.NoError(t, err)
	assert.Equal(t, int64(2), countA)

	publicCountA, err := repo.GetPublicClientCount(ctx, tenantA)
	require.NoError(t, err)
	assert.Equal(t, int64(1), publicCountA)

	confCountA, err := repo.GetConfidentialClientCount(ctx, tenantA)
	require.NoError(t, err)
	assert.Equal(t, int64(1), confCountA)

	countB, err := repo.GetClientCount(ctx, tenantB)
	require.NoError(t, err)
	assert.Equal(t, int64(1), countB)
}

func TestOAuth2ClientRepository_DeleteBoundary(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	tenantID := "tnt_oidc_01"
	clientID := "client_oidc_123"

	_ = repo.Create(ctx, &model.OAuth2Client{ID: clientID, TenantID: tenantID})

	err := repo.Delete(ctx, "tnt_wrong", clientID)
	assert.Error(t, err, "Cross-tenant deletion must fail")

	err = repo.Delete(ctx, tenantID, clientID)
	assert.NoError(t, err, "Correct tenant deletion must succeed")

	_, err = repo.GetByTenantAndID(ctx, tenantID, clientID)
	assert.Error(t, err)
}

func TestOAuth2ClientRepository_UpdateRespectsTenantBoundary(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	client := &model.OAuth2Client{
		ID:                      "client_oidc_123",
		TenantID:                "tenant-a",
		Name:                    "Tenant A Client",
		Public:                  true,
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		ResponseModes:           []string{"query"},
		Scopes:                  []string{"openid"},
		TokenEndpointAuthMethod: "none",
		EnforcePKCE:             true,
		SubjectType:             "public",
	}
	require.NoError(t, repo.Create(ctx, client))

	crossTenant := &model.OAuth2Client{
		ID:                      client.ID,
		TenantID:                "tenant-b",
		Name:                    "Hacked",
		Public:                  true,
		RedirectURIs:            client.RedirectURIs,
		GrantTypes:              client.GrantTypes,
		ResponseTypes:           client.ResponseTypes,
		ResponseModes:           client.ResponseModes,
		Scopes:                  client.Scopes,
		TokenEndpointAuthMethod: "none",
		EnforcePKCE:             true,
		SubjectType:             "public",
	}
	err := repo.Update(ctx, crossTenant)
	require.Error(t, err)
	assert.Equal(t, "oauth2 client not found", err.Error())

	fetched, err := repo.GetByTenantAndID(ctx, "tenant-a", client.ID)
	require.NoError(t, err)
	assert.Equal(t, "Tenant A Client", fetched.Name)
}

// TestOAuth2ClientRepository_UpdateClearsFieldsOnKindChange is the regression test for
// a confidential client converted to WORKLOAD: the secret, redirect URIs and response
// types must be cleared and "public" must be able to flip to false, even though those
// are zero values. Optional columns the update omits keep their stored value.
func TestOAuth2ClientRepository_UpdateClearsFieldsOnKindChange(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	client := &model.OAuth2Client{
		ID:                      "client_oidc_kind",
		TenantID:                "tenant-a",
		Name:                    "Was confidential",
		ClientKind:              model.ClientKindConfidential,
		Secret:                  "$2a$10$hashedsecret",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid"},
		TokenEndpointAuthMethod: "client_secret_basic",
		EnforcePKCE:             true,
		JwksURI:                 "https://app.example.com/jwks.json",
	}
	require.NoError(t, repo.Create(ctx, client))

	workload := &model.OAuth2Client{
		ID:                      client.ID,
		TenantID:                client.TenantID,
		Name:                    "Now workload",
		ClientKind:              model.ClientKindWorkload,
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"payments:write"},
		TokenEndpointAuthMethod: "private_key_jwt",
	}
	require.NoError(t, repo.Update(ctx, workload))

	fetched, err := repo.GetByTenantAndID(ctx, client.TenantID, client.ID)
	require.NoError(t, err)
	assert.Equal(t, model.ClientKindWorkload, fetched.ClientKind)
	assert.Equal(t, "Now workload", fetched.Name)
	assert.Empty(t, fetched.Secret, "secret must be cleared on conversion to WORKLOAD")
	assert.Empty(t, fetched.RedirectURIs, "redirect URIs must be cleared")
	assert.Empty(t, fetched.ResponseTypes, "response types must be cleared")
	assert.False(t, fetched.Public)
	assert.False(t, fetched.EnforcePKCE)
	assert.Equal(t, []string{"client_credentials"}, fetched.GrantTypes)
	assert.Equal(t, "https://app.example.com/jwks.json", fetched.JwksURI, "omitted optional columns keep their stored value")

	// PUBLIC -> CONFIDENTIAL must be able to write public=false as well.
	pub := &model.OAuth2Client{ID: "client_oidc_pub", TenantID: "tenant-a", Name: "Public", ClientKind: model.ClientKindPublic, Public: true,
		RedirectURIs: []string{"https://spa.example.com/cb"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}, TokenEndpointAuthMethod: "none", EnforcePKCE: true}
	require.NoError(t, repo.Create(ctx, pub))
	require.NoError(t, repo.Update(ctx, &model.OAuth2Client{ID: pub.ID, TenantID: pub.TenantID, Name: "Confidential", ClientKind: model.ClientKindConfidential, Public: false,
		Secret: "$2a$10$hashed", RedirectURIs: pub.RedirectURIs, GrantTypes: pub.GrantTypes, ResponseTypes: pub.ResponseTypes, TokenEndpointAuthMethod: "client_secret_basic", EnforcePKCE: true}))
	fetchedPub, err := repo.GetByTenantAndID(ctx, pub.TenantID, pub.ID)
	require.NoError(t, err)
	assert.False(t, fetchedPub.Public)
	assert.Equal(t, model.ClientKindConfidential, fetchedPub.ClientKind)
}

// TestOAuth2ClientRepository_UpdateClearsTLSMetadata is the regression test for the
// #77 skip-zero leftover (slice S5): the tls_client_auth columns are written
// explicitly, so a client leaving tls_client_auth loses them and a switch from a
// static anchor to a SPIFFE bundle empties the anchor.
func TestOAuth2ClientRepository_UpdateClearsTLSMetadata(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	tlsClient := func(id string) *model.OAuth2Client {
		return &model.OAuth2Client{
			ID: id, TenantID: "tenant-a", Name: "tls", ClientKind: model.ClientKindWorkload,
			GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: model.TokenEndpointAuthTLSClient,
			TLSClientAuthSANURI: "spiffe://tenant-a/agent", TLSClientTrustAnchor: "-----BEGIN CERTIFICATE-----stored",
		}
	}

	t.Run("method change clears all TLS columns", func(t *testing.T) {
		c := tlsClient("tls-to-pkjwt")
		require.NoError(t, repo.Create(ctx, c))
		require.NoError(t, repo.Update(ctx, &model.OAuth2Client{
			ID: c.ID, TenantID: c.TenantID, Name: "pkjwt", ClientKind: model.ClientKindWorkload,
			GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "private_key_jwt",
			JwksURI: "https://agent.example/jwks.json",
		}))
		fetched, err := repo.GetByTenantAndID(ctx, c.TenantID, c.ID)
		require.NoError(t, err)
		assert.Equal(t, "private_key_jwt", fetched.TokenEndpointAuthMethod)
		assert.Empty(t, fetched.TLSClientAuthSANURI)
		assert.Empty(t, fetched.TLSClientTrustAnchor)
		assert.Empty(t, fetched.TLSClientTrustBundleURI)
		assert.Empty(t, fetched.TLSClientTrustDomain)
	})

	t.Run("anchor to bundle empties the anchor", func(t *testing.T) {
		c := tlsClient("anchor-to-bundle")
		require.NoError(t, repo.Create(ctx, c))
		next := tlsClient(c.ID)
		next.TLSClientTrustAnchor = ""
		next.TLSClientTrustBundleURI = "https://bundle.example.org/tenant-a.json"
		next.TLSClientTrustDomain = "tenant-a"
		require.NoError(t, repo.Update(ctx, next))
		fetched, err := repo.GetByTenantAndID(ctx, c.TenantID, c.ID)
		require.NoError(t, err)
		assert.Empty(t, fetched.TLSClientTrustAnchor)
		assert.Equal(t, "https://bundle.example.org/tenant-a.json", fetched.TLSClientTrustBundleURI)
		assert.Equal(t, "tenant-a", fetched.TLSClientTrustDomain)
		assert.Equal(t, "spiffe://tenant-a/agent", fetched.TLSClientAuthSANURI)
	})
}

// The two statements of Update must commit or roll back together. A failure of the
// second (kind-sensitive) statement must leave none of the first statement's
// changes behind; otherwise a concurrent update could interleave between them.
func TestOAuth2ClientRepository_UpdateIsAtomic(t *testing.T) {
	t.Parallel()
	db := setupOIDCRepoTestDB(t)
	repo := repository.NewOAuth2ClientRepository(db)
	ctx := context.Background()

	client := &model.OAuth2Client{
		ID:                      "client_oidc_atomic",
		TenantID:                "tenant-a",
		Name:                    "Original",
		ClientKind:              model.ClientKindConfidential,
		Secret:                  "$2a$10$hashedsecret",
		RedirectURIs:            []string{"https://app.example.com/callback"},
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		Scopes:                  []string{"openid"},
		TokenEndpointAuthMethod: "client_secret_basic",
		EnforcePKCE:             true,
	}
	require.NoError(t, repo.Create(ctx, client))

	errSecondStatement := errors.New("second statement failed")
	require.NoError(t, db.Callback().Update().Before("gorm:update").Register("test:fail_kind_columns", func(tx *gorm.DB) {
		for _, column := range tx.Statement.Selects {
			if column == "ClientKind" {
				_ = tx.AddError(errSecondStatement)
				return
			}
		}
	}))

	err := repo.Update(ctx, &model.OAuth2Client{
		ID:                      client.ID,
		TenantID:                client.TenantID,
		Name:                    "Renamed",
		ClientKind:              model.ClientKindWorkload,
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"payments:write"},
		TokenEndpointAuthMethod: "private_key_jwt",
	})
	require.ErrorIs(t, err, errSecondStatement)

	require.NoError(t, db.Callback().Update().Remove("test:fail_kind_columns"))
	fetched, err := repo.GetByTenantAndID(ctx, client.TenantID, client.ID)
	require.NoError(t, err)
	assert.Equal(t, "Original", fetched.Name, "the first statement must be rolled back")
	assert.Equal(t, "client_secret_basic", fetched.TokenEndpointAuthMethod)
	assert.Equal(t, []string{"authorization_code"}, fetched.GrantTypes)
	assert.Equal(t, model.ClientKindConfidential, fetched.ClientKind)
	assert.Equal(t, "$2a$10$hashedsecret", fetched.Secret)
}
