package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/cli"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const generatedByUseCase = "generated-secret-0123456789abcdef"

// creatingStore stands in for the client use case's CreateClient: it generates a
// secret for a confidential client created without one, hashes, and applies
// Validate(), so a row the domain refuses is never stored.
type creatingStore struct {
	fakeClients
	gotSecret string
}

func (s *creatingStore) CreateClient(_ context.Context, c *model.OAuth2Client, secret, _, _ string) (*model.OAuth2Client, string, error) {
	s.creates++
	s.gotSecret = secret
	returned := ""
	if !c.Public && !c.IsWorkload() {
		if secret == "" {
			secret = generatedByUseCase
		}
		returned = secret
		c.Secret = "hashed:" + secret
	}
	if err := c.Validate(); err != nil {
		return nil, "", err
	}
	s.clients[key(c.TenantID, c.ID)] = c
	return c, returned, nil
}

func newCreatingStore() *creatingStore {
	return &creatingStore{fakeClients: fakeClients{clients: map[string]*model.OAuth2Client{}}}
}

// #72 finding 2: --public creates a PUBLIC client through the use case.
func TestCreateCLIClient_PublicIsPUBLIC(t *testing.T) {
	store := newCreatingStore()
	result, err := cli.CreateCLIClient(context.Background(), store, cli.CreateClientOptions{TenantID: "tenant-a", ClientID: "spa", Public: true})
	require.NoError(t, err)
	assert.Equal(t, model.ClientKindPublic, result.ClientKind)
	assert.Empty(t, result.GeneratedSecret)

	stored := store.clients[key("tenant-a", "spa")]
	require.NotNil(t, stored)
	assert.Equal(t, model.ClientKindPublic, stored.ClientKind)
	assert.True(t, stored.Public)
	assert.Empty(t, stored.Secret)
	assert.Equal(t, "none", stored.TokenEndpointAuthMethod)
	assert.True(t, stored.EnforcePKCE)
}

func TestCreateCLIClient_ConfidentialIsCONFIDENTIAL(t *testing.T) {
	store := newCreatingStore()
	result, err := cli.CreateCLIClient(context.Background(), store, cli.CreateClientOptions{TenantID: "tenant-a", ClientID: "backend", Secret: "operator-secret-0123456789"})
	require.NoError(t, err)
	assert.Equal(t, model.ClientKindConfidential, result.ClientKind)
	assert.Empty(t, result.GeneratedSecret, "a secret the operator typed is never returned for printing")
	assert.Equal(t, "operator-secret-0123456789", store.gotSecret, "the use case hashes it")
	assert.Equal(t, model.ClientKindConfidential, store.clients[key("tenant-a", "backend")].ClientKind)
}

func TestCreateCLIClient_PublicRefusesASecret(t *testing.T) {
	store := newCreatingStore()
	_, err := cli.CreateCLIClient(context.Background(), store, cli.CreateClientOptions{ClientID: "spa", Public: true, Secret: "do-not-store-me"})
	require.ErrorIs(t, err, cli.ErrSecretWithPublic)
	assert.NotContains(t, err.Error(), "do-not-store-me")
	assert.Zero(t, store.creates)
}

// #72 finding 2: the CLI goes through Validate and cannot store a refused row.
func TestCreateCLIClient_ValidateRefusalStoresNothing(t *testing.T) {
	store := newCreatingStore()
	_, err := cli.CreateCLIClient(context.Background(), store, cli.CreateClientOptions{
		TenantID: "tenant-a", ClientID: "bad", GrantTypes: []string{"password"},
	})
	require.Error(t, err, "the password grant is refused by Validate (OAuth 2.1)")
	assert.Empty(t, store.clients)
}

func TestCreateCLIClient_GeneratedSecretIsReturnedOnlyWhenGenerated(t *testing.T) {
	store := newCreatingStore()
	result, err := cli.CreateCLIClient(context.Background(), store, cli.CreateClientOptions{TenantID: "tenant-a", ClientID: "backend"})
	require.NoError(t, err)
	assert.Equal(t, generatedByUseCase, result.GeneratedSecret)
}

// #72 finding 1: without --print-secret no secret reaches stdout or the log.
func TestReportCreated_NoSecretWithoutPrintSecret(t *testing.T) {
	result := &cli.CreateClientResult{TenantID: "tenant-a", ClientID: "backend", ClientKind: model.ClientKindConfidential, GeneratedSecret: generatedByUseCase}

	var stdout, logOut bytes.Buffer
	cli.ReportCreated(&stdout, &logOut, result, false)
	assert.NotContains(t, stdout.String(), generatedByUseCase)
	assert.NotContains(t, logOut.String(), generatedByUseCase)
	assert.Equal(t, "client_id=backend\n", stdout.String())
	assert.Contains(t, logOut.String(), "generated and is not shown")
	assert.Contains(t, logOut.String(), "update-client backend --tenant tenant-a --secret")

	stdout.Reset()
	logOut.Reset()
	cli.ReportCreated(&stdout, &logOut, result, true)
	assert.Equal(t, "client_id=backend\nclient_secret="+generatedByUseCase+"\n", stdout.String(), "printed once, to stdout")
	assert.NotContains(t, logOut.String(), generatedByUseCase, "never through the log")

	stdout.Reset()
	logOut.Reset()
	cli.ReportCreated(&stdout, &logOut, &cli.CreateClientResult{TenantID: "tenant-a", ClientID: "spa", ClientKind: model.ClientKindPublic}, true)
	assert.Equal(t, "client_id=spa\n", stdout.String(), "nothing generated, nothing printed")
	assert.False(t, strings.Contains(logOut.String(), "secret"))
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

	out, err := json.Marshal(cli.RedactedClient(models.OAuth2ClientGORM{ID: "public"}))
	require.NoError(t, err)
	assert.NotContains(t, string(out), "[REDACTED]", "an unset value stays empty")
}
