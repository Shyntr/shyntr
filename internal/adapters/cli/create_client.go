package cli

import (
	"context"
	"errors"
	"strings"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	shcrypto "github.com/Shyntr/shyntr/pkg/crypto"
	"github.com/Shyntr/shyntr/pkg/utils"
	"github.com/google/uuid"
	"github.com/ory/fosite"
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
	// PrintSecret allows a secret to be generated. A generated secret is returned
	// once so the command can print it to stdout; it is never logged.
	PrintSecret bool
}

// ErrSecretWithPublic refuses a secret on a public client.
var ErrSecretWithPublic = errors.New("--secret cannot be used with --public: a public client has no secret")

// ErrGeneratedSecretNotRequested refuses to generate a secret nobody will see.
var ErrGeneratedSecretNotRequested = errors.New("a confidential client needs a secret: pass --secret, or --print-secret to generate one and print it once to stdout")

// PrepareCLIClient builds the row the create-client command stores. It decides
// client_kind from --public (PUBLIC or CONFIDENTIAL), so the column default never
// contradicts the public flag. It returns the generated plaintext secret only when
// one was generated; a secret given on the command line is never returned, so the
// command never echoes it.
func PrepareCLIClient(ctx context.Context, appSecret []byte, opts CreateClientOptions) (*models.OAuth2ClientGORM, string, error) {
	opts.TenantID = strings.TrimSpace(opts.TenantID)
	if opts.TenantID == "" {
		opts.TenantID = "default"
	}
	if opts.ClientID == "" {
		opts.ClientID = uuid.New().String()
	}
	if opts.Name == "" {
		opts.Name = "New Client " + opts.ClientID
	}

	kind := model.ClientKindConfidential
	if opts.Public {
		kind = model.ClientKindPublic
		if opts.Secret != "" {
			return nil, "", ErrSecretWithPublic
		}
	}

	generated := ""
	if !opts.Public && opts.Secret == "" {
		if !opts.PrintSecret {
			return nil, "", ErrGeneratedSecretNotRequested
		}
		secret, err := utils.GenerateRandomHex(32)
		if err != nil {
			return nil, "", err
		}
		opts.Secret = secret
		generated = secret
	}

	hashedSecret := ""
	if opts.Secret != "" {
		hashed, err := shcrypto.HashSecret(ctx, &fosite.Config{GlobalSecret: appSecret}, opts.Secret)
		if err != nil {
			return nil, "", err
		}
		hashedSecret = hashed
	}

	if len(opts.RedirectURIs) == 0 {
		opts.RedirectURIs = []string{"http://localhost:8080/callback"}
	}
	if len(opts.Scopes) == 0 {
		opts.Scopes = []string{"openid", "profile", "email", "offline_access"}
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

	return &models.OAuth2ClientGORM{
		ID:                      opts.ClientID,
		TenantID:                opts.TenantID,
		Name:                    opts.Name,
		Secret:                  hashedSecret,
		RedirectURIs:            opts.RedirectURIs,
		PostLogoutRedirectURIs:  opts.PostLogoutURIs,
		Audience:                opts.Audience,
		GrantTypes:              grantTypes,
		ResponseTypes:           []string{"code"},
		ResponseModes:           []string{"query", "form_post"},
		Scopes:                  opts.Scopes,
		TokenEndpointAuthMethod: authMethod,
		Public:                  opts.Public,
		ClientKind:              string(kind),
		EnforcePKCE:             true, // OAuth 2.1 requirement
		SkipConsent:             opts.SkipConsent,
	}, generated, nil
}
