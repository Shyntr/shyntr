package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/application/port"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/go-jose/go-jose/v4"
)

// TenantClients is the tenant-scoped part of the OAuth2 client repository that the
// get-client, update-client, inject-jwks and delete-client commands use. Every
// operation selects by (tenant_id, id); there is no id-only path.
type TenantClients interface {
	GetByTenantAndID(ctx context.Context, tenantID, id string) (*model.OAuth2Client, error)
	Update(ctx context.Context, client *model.OAuth2Client) error
	Delete(ctx context.Context, tenantID, id string) error
}

// ErrTenantRequired is returned when a client command is run without --tenant.
var ErrTenantRequired = errors.New("--tenant is required: client commands select by (tenant, client id)")

func requireTenant(tenantID, clientID string) (string, string, error) {
	tenantID, clientID = strings.TrimSpace(tenantID), strings.TrimSpace(clientID)
	if tenantID == "" {
		return "", "", ErrTenantRequired
	}
	if clientID == "" {
		return "", "", errors.New("a client id is required")
	}
	return tenantID, clientID, nil
}

func getTenantClient(ctx context.Context, clients TenantClients, tenantID, clientID string) (*model.OAuth2Client, error) {
	client, err := clients.GetByTenantAndID(ctx, tenantID, clientID)
	if err != nil {
		return nil, fmt.Errorf("client %q not found in tenant %q", clientID, tenantID)
	}
	return client, nil
}

// GetTenantClient returns the client as the stored row, with its secret hash
// redacted, for printing.
func GetTenantClient(ctx context.Context, clients TenantClients, tenantID, clientID string) (*models.OAuth2ClientGORM, error) {
	tenantID, clientID, err := requireTenant(tenantID, clientID)
	if err != nil {
		return nil, err
	}
	client, err := getTenantClient(ctx, clients, tenantID, clientID)
	if err != nil {
		return nil, err
	}
	row := RedactedClient(*models.FromDomainOAuth2Client(client))
	return &row, nil
}

// ClientChanges are the update-client flags; empty values leave a field unchanged.
type ClientChanges struct {
	Name           string
	RedirectURIs   []string
	PostLogoutURIs []string
	Scopes         []string
	Secret         string
}

// IsEmpty reports whether no change was requested.
func (c ClientChanges) IsEmpty() bool {
	return c.Name == "" && len(c.RedirectURIs) == 0 && len(c.PostLogoutURIs) == 0 && len(c.Scopes) == 0 && c.Secret == ""
}

// UpdateTenantClient applies changes to the client of that tenant, validates the
// result and stores it. A new secret is hashed; a public or WORKLOAD client refuses
// one.
func UpdateTenantClient(ctx context.Context, clients TenantClients, hasher port.SecretHasher, tenantID, clientID string, changes ClientChanges) error {
	tenantID, clientID, err := requireTenant(tenantID, clientID)
	if err != nil {
		return err
	}
	client, err := getTenantClient(ctx, clients, tenantID, clientID)
	if err != nil {
		return err
	}
	if changes.Name != "" {
		client.Name = changes.Name
	}
	if len(changes.RedirectURIs) > 0 {
		client.RedirectURIs = changes.RedirectURIs
	}
	if len(changes.PostLogoutURIs) > 0 {
		client.PostLogoutRedirectURIs = changes.PostLogoutURIs
	}
	if len(changes.Scopes) > 0 {
		client.Scopes = changes.Scopes
	}
	if changes.Secret != "" {
		if client.Public || client.IsWorkload() {
			return fmt.Errorf("client %q is %s and cannot have a client_secret", clientID, client.ClientKind)
		}
		hashed, err := hasher.Hash(ctx, changes.Secret)
		if err != nil {
			return errors.New("failed to hash client secret")
		}
		client.Secret = hashed
	}
	if err := client.Validate(); err != nil {
		return err
	}
	return clients.Update(ctx, client)
}

// InjectTenantClientJWKS stores a public JWKS on the client of that tenant. A key
// set that does not parse, is empty, or holds a private key is refused.
func InjectTenantClientJWKS(ctx context.Context, clients TenantClients, tenantID, clientID string, raw []byte) error {
	tenantID, clientID, err := requireTenant(tenantID, clientID)
	if err != nil {
		return err
	}
	var jwks jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &jwks); err != nil {
		return fmt.Errorf("the JWKS file is not a JSON Web Key Set: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return errors.New("the JWKS file holds no keys")
	}
	for i, key := range jwks.Keys {
		if !key.IsPublic() {
			return fmt.Errorf("key %d (kid %q) is a private key; a client JWKS holds public keys only", i, key.KeyID)
		}
	}
	client, err := getTenantClient(ctx, clients, tenantID, clientID)
	if err != nil {
		return err
	}
	client.JSONWebKeys = &jwks
	if err := client.Validate(); err != nil {
		return err
	}
	return clients.Update(ctx, client)
}

// DeleteTenantClient deletes the client of that tenant.
func DeleteTenantClient(ctx context.Context, clients TenantClients, tenantID, clientID string) error {
	tenantID, clientID, err := requireTenant(tenantID, clientID)
	if err != nil {
		return err
	}
	if err := clients.Delete(ctx, tenantID, clientID); err != nil {
		return fmt.Errorf("client %q not found in tenant %q", clientID, tenantID)
	}
	return nil
}
