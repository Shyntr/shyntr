package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Shyntr/shyntr/internal/domain/model"
)

// The CLI is the actor of every client write it makes; these values appear in the
// audit log written by the use case.
const (
	createActorIP = "127.0.0.1"
	createActorUA = "shyntr-cli/create-client"
)

// CreateClientOptions are the flags of the create-client command.
type CreateClientOptions struct {
	TenantID       string
	ClientID       string
	Name           string
	Secret         string
	AuthMethod     string
	RedirectURIs   []string
	PostLogoutURIs []string
	Scopes         []string
	Audience       []string
	GrantTypes     []string
	Public         bool
	SkipConsent    bool
}

// CreateClientResult names what create-client did. GeneratedSecret is set only
// when the use case generated the secret (no --secret was given); the command
// decides whether it may print it.
type CreateClientResult struct {
	TenantID        string
	ClientID        string
	ClientKind      model.ClientKind
	GeneratedSecret string
}

// ErrSecretWithPublic refuses a secret on a public client.
var ErrSecretWithPublic = errors.New("--secret cannot be used with --public: a public client has no secret")

// CreateCLIClient creates an OAuth2 client through the client use case, so the CLI
// gets the API's validation (Validate), hashing, tenant check and audit, and cannot
// write a row Validate refuses. client_kind is PUBLIC with --public and
// CONFIDENTIAL otherwise. A secret given on the command line is never returned, so
// the command never echoes it.
func CreateCLIClient(ctx context.Context, clients ClientStore, opts CreateClientOptions) (*CreateClientResult, error) {
	tenantID := strings.TrimSpace(opts.TenantID)
	if tenantID == "" {
		tenantID = "default"
	}

	kind := model.ClientKindConfidential
	if opts.Public {
		kind = model.ClientKindPublic
		if opts.Secret != "" {
			return nil, ErrSecretWithPublic
		}
	}

	redirectURIs := opts.RedirectURIs
	if len(redirectURIs) == 0 {
		redirectURIs = []string{"http://localhost:8080/callback"}
	}
	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "offline_access"}
	}
	authMethod := opts.AuthMethod
	if authMethod == "" {
		authMethod = "client_secret_basic"
	}
	if opts.Public {
		authMethod = "none"
	}
	grantTypes := opts.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code"}
		if !opts.Public {
			grantTypes = append(grantTypes, "client_credentials")
		}
	}

	client := &model.OAuth2Client{
		ID:                      strings.TrimSpace(opts.ClientID),
		TenantID:                tenantID,
		Name:                    opts.Name,
		RedirectURIs:            redirectURIs,
		PostLogoutRedirectURIs:  opts.PostLogoutURIs,
		Audience:                opts.Audience,
		GrantTypes:              grantTypes,
		ResponseTypes:           []string{"code"},
		ResponseModes:           []string{"query", "form_post"},
		Scopes:                  scopes,
		TokenEndpointAuthMethod: authMethod,
		Public:                  opts.Public,
		ClientKind:              kind,
		EnforcePKCE:             true, // OAuth 2.1 requirement
		SkipConsent:             opts.SkipConsent,
	}

	stored, secret, err := clients.CreateClient(ctx, client, opts.Secret, createActorIP, createActorUA)
	if err != nil {
		return nil, err
	}
	result := &CreateClientResult{TenantID: stored.TenantID, ClientID: stored.ID, ClientKind: stored.ClientKind}
	if opts.Secret == "" && !opts.Public {
		result.GeneratedSecret = secret
	}
	return result, nil
}

// ReportCreated writes create-client's outcome. stdout gets client_id=<id> and,
// only when printSecret is set, client_secret=<generated secret> once. log (the
// command's stderr logger) gets a summary and never a secret: without printSecret
// it says that a secret was generated and must be rotated to be known.
func ReportCreated(stdout, log io.Writer, result *CreateClientResult, printSecret bool) {
	fmt.Fprintf(log, "Client created: %s client in tenant %q\n", result.ClientKind, result.TenantID)
	fmt.Fprintf(stdout, "client_id=%s\n", result.ClientID)
	if result.GeneratedSecret == "" {
		return
	}
	if printSecret {
		fmt.Fprintf(stdout, "client_secret=%s\n", result.GeneratedSecret)
		return
	}
	fmt.Fprintf(log, "A client secret was generated and is not shown. To know it, rotate it: "+
		"shyntr update-client %s --tenant %s --secret <new-secret>\n", result.ClientID, result.TenantID)
}
