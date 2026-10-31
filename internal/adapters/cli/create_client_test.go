package cli_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/cli"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testAppSecret = []byte("12345678901234567890123456789012")

func verifySecret(t *testing.T, hash, secret string) {
	t.Helper()
	cfg := &fosite.Config{GlobalSecret: testAppSecret}
	require.NoError(t, cfg.GetSecretsHasher(context.Background()).Compare(context.Background(), []byte(hash), []byte(secret)))
}

// #72 finding 2: --public must store client_kind PUBLIC, never the CONFIDENTIAL default.
func TestPrepareCLIClient_PublicClientIsPUBLIC(t *testing.T) {
	client, generated, err := cli.PrepareCLIClient(context.Background(), testAppSecret, cli.CreateClientOptions{
		TenantID: "tenant-a", ClientID: "spa", Public: true,
	})
	require.NoError(t, err)
	assert.Empty(t, generated, "a public client has no secret to print")
	assert.Equal(t, string(model.ClientKindPublic), client.ClientKind)
	assert.True(t, client.Public)
	assert.Empty(t, client.Secret)
	assert.Equal(t, "none", client.TokenEndpointAuthMethod)
	assert.Equal(t, []string{"authorization_code"}, []string(client.GrantTypes))
	assert.True(t, client.EnforcePKCE)

	// The row it produces is valid for the domain, so the next update is not refused.
	require.NoError(t, client.ToDomain().Validate())
}

func TestPrepareCLIClient_PublicClientRefusesASecret(t *testing.T) {
	_, _, err := cli.PrepareCLIClient(context.Background(), testAppSecret, cli.CreateClientOptions{
		ClientID: "spa", Public: true, Secret: "do-not-store-me",
	})
	require.ErrorIs(t, err, cli.ErrSecretWithPublic)
	assert.NotContains(t, err.Error(), "do-not-store-me")
}

// #72 finding 1: a secret given on the command line is stored hashed and never
// returned for printing.
func TestPrepareCLIClient_GivenSecretIsHashedAndNotReturned(t *testing.T) {
	client, generated, err := cli.PrepareCLIClient(context.Background(), testAppSecret, cli.CreateClientOptions{
		TenantID: "tenant-a", ClientID: "backend", Secret: "operator-chosen-secret-0123456789",
	})
	require.NoError(t, err)
	assert.Empty(t, generated, "the command must not echo a secret the operator typed")
	assert.Equal(t, string(model.ClientKindConfidential), client.ClientKind)
	assert.NotEqual(t, "operator-chosen-secret-0123456789", client.Secret)
	verifySecret(t, client.Secret, "operator-chosen-secret-0123456789")
	require.NoError(t, client.ToDomain().Validate())
}

// #72 finding 1: a confidential client without --secret is refused unless the
// operator asks for the generated secret to be printed.
func TestPrepareCLIClient_GeneratedSecretRequiresPrintSecret(t *testing.T) {
	_, _, err := cli.PrepareCLIClient(context.Background(), testAppSecret, cli.CreateClientOptions{ClientID: "backend"})
	require.ErrorIs(t, err, cli.ErrGeneratedSecretNotRequested)

	client, generated, err := cli.PrepareCLIClient(context.Background(), testAppSecret, cli.CreateClientOptions{
		ClientID: "backend", PrintSecret: true,
	})
	require.NoError(t, err)
	require.Len(t, generated, 64, "32 random bytes, hex encoded")
	assert.Equal(t, string(model.ClientKindConfidential), client.ClientKind)
	assert.Equal(t, "default", client.TenantID)
	verifySecret(t, client.Secret, generated)
}

func TestRedaction_NoSecretMaterialInCLIOutput(t *testing.T) {
	cases := map[string]struct {
		value  any
		secret string
	}{
		"client secret hash":     {cli.RedactedClient(models.OAuth2ClientGORM{ID: "c", Secret: "$2a$10$hashvalue"}), "$2a$10$hashvalue"},
		"upstream client secret": {cli.RedactedOIDCConnection(models.OIDCConnectionGORM{ID: "o", ClientSecret: "upstream-secret"}), "upstream-secret"},
		"SP private key":         {cli.RedactedSAMLConnection(models.SAMLConnectionGORM{ID: "s", SPPrivateKey: "-----BEGIN PRIVATE KEY-----abc"}), "BEGIN PRIVATE KEY"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := json.Marshal(tc.value)
			require.NoError(t, err)
			assert.NotContains(t, string(out), tc.secret)
			assert.Contains(t, string(out), "[REDACTED]", "the output says a value is set")
		})
	}

	// An unset value stays empty rather than claiming a secret exists.
	out, err := json.Marshal(cli.RedactedClient(models.OAuth2ClientGORM{ID: "public"}))
	require.NoError(t, err)
	assert.NotContains(t, string(out), "[REDACTED]")
}
