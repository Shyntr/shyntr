// Package cli holds command-line operations that go through the application use
// cases, so a CLI write gets the same validation, hashing and audit as the admin API.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Shyntr/shyntr/internal/adapters/http/payload"
	"github.com/Shyntr/shyntr/internal/domain/model"
)

// The CLI is the actor of every seed write; these values appear in the audit log.
const (
	seedActorIP = "127.0.0.1"
	seedActorUA = "shyntr-cli/seed-client"
)

// ClientStore is the part of the OAuth2 client use case the seed needs.
type ClientStore interface {
	GetClient(ctx context.Context, tenantID, clientID string) (*model.OAuth2Client, error)
	CreateClient(ctx context.Context, client *model.OAuth2Client, unhashedSecret string, actorIP, userAgent string) (*model.OAuth2Client, string, error)
	UpdateClient(ctx context.Context, client *model.OAuth2Client, unhashedSecret string, actorIP, userAgent string) (*model.OAuth2Client, string, error)
}

// TenantStore is the part of the tenant use case the seed needs.
type TenantStore interface {
	GetTenant(ctx context.Context, id string) (*model.Tenant, error)
	CreateTenant(ctx context.Context, tenant *model.Tenant, actorIP, userAgent string) (*model.Tenant, error)
}

// SeedResult names what a seed did. It never carries key or secret material.
type SeedResult struct {
	TenantID      string
	ClientID      string
	ClientKind    model.ClientKind
	Created       bool
	TenantCreated bool
}

// SeedClient upserts one OAuth2 client, described in the management API's create
// shape (payload.CreateOAuth2ClientRequest), by (tenant_id, client_id).
//
// It is idempotent: a second run with the same file updates the client to the same
// state. For that reason a confidential client must carry its client_secret in the
// file. Left out, the use case would mint a new random secret on every run (and the
// seed never prints secrets). A WORKLOAD client must not carry one; the use case
// refuses it. A missing tenant is created through the tenant use case.
func SeedClient(ctx context.Context, clients ClientStore, tenants TenantStore, raw []byte) (*SeedResult, error) {
	var req payload.CreateOAuth2ClientRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nil, fmt.Errorf("seed file is not a valid client document: %w", err)
	}
	if dec.More() {
		return nil, errors.New("seed file must hold exactly one client document")
	}

	req.TenantID = strings.TrimSpace(req.TenantID)
	req.ID = strings.TrimSpace(req.ID)
	switch {
	case req.TenantID == "":
		return nil, errors.New("seed file: tenant_id is required")
	case req.ID == "":
		return nil, errors.New("seed file: client_id is required (the upsert key)")
	case strings.TrimSpace(req.Name) == "":
		return nil, errors.New("seed file: name is required")
	}

	client := toDomainClient(&req)
	kind := client.ClientKind
	if kind == "" && !client.Public {
		kind = model.ClientKindConfidential
	}
	if kind == model.ClientKindConfidential && req.Secret == "" && client.TokenEndpointAuthMethod != model.TokenEndpointAuthTLSClient {
		return nil, errors.New("seed file: a confidential client must carry client_secret, otherwise every run would rotate it")
	}

	result := &SeedResult{TenantID: req.TenantID, ClientID: req.ID}

	if _, err := tenants.GetTenant(ctx, req.TenantID); err != nil {
		if _, createErr := tenants.CreateTenant(ctx, &model.Tenant{ID: req.TenantID, Name: req.TenantID}, seedActorIP, seedActorUA); createErr != nil {
			return nil, fmt.Errorf("tenant %q does not exist and could not be created: %w", req.TenantID, createErr)
		}
		result.TenantCreated = true
	}

	var (
		stored *model.OAuth2Client
		err    error
	)
	if _, getErr := clients.GetClient(ctx, req.TenantID, req.ID); getErr == nil {
		stored, _, err = clients.UpdateClient(ctx, client, req.Secret, seedActorIP, seedActorUA)
	} else {
		stored, _, err = clients.CreateClient(ctx, client, req.Secret, seedActorIP, seedActorUA)
		result.Created = true
	}
	if err != nil {
		return nil, fmt.Errorf("client %q in tenant %q: %w", req.ID, req.TenantID, err)
	}
	result.ClientKind = stored.ClientKind
	return result, nil
}

// toDomainClient mirrors ManagementHandler.CreateClient's request mapping, including
// the response modes it fixes and jwks_uri, so a seeded client equals one created
// over the API.
func toDomainClient(req *payload.CreateOAuth2ClientRequest) *model.OAuth2Client {
	return &model.OAuth2Client{
		ID:                       req.ID,
		TenantID:                 req.TenantID,
		Name:                     req.Name,
		RedirectURIs:             req.RedirectURIs,
		GrantTypes:               req.GrantTypes,
		ResponseTypes:            req.ResponseTypes,
		ResponseModes:            []string{"query", "fragment", "form_post"},
		Scopes:                   req.Scopes,
		Audience:                 req.Audience,
		Public:                   req.Public,
		ClientKind:               req.ClientKind,
		TokenEndpointAuthMethod:  req.TokenEndpointAuthMethod,
		EnforcePKCE:              req.EnforcePKCE,
		AllowedCORSOrigins:       req.AllowedCORSOrigins,
		PostLogoutRedirectURIs:   req.PostLogoutRedirectURIs,
		BackchannelLogoutURI:     req.BackchannelLogoutURI,
		SubjectType:              req.SubjectType,
		JSONWebKeys:              req.JWKS,
		JwksURI:                  req.JwksURI,
		TLSClientAuthSANURI:      req.TLSClientAuthSANURI,
		TLSClientTrustAnchor:     req.TLSClientTrustAnchor,
		TLSClientTrustBundleURI:  req.TLSClientTrustBundleURI,
		TLSClientTrustDomain:     req.TLSClientTrustDomain,
		ExchangeMaxTTL:           req.ExchangeMaxTTL,
		ExchangeAllowedAudiences: req.ExchangeAllowedAudiences,
		AllowedSubjectTokenTypes: req.AllowedSubjectTokenTypes,
		TAPPolicy:                req.TAPPolicy,
	}
}
