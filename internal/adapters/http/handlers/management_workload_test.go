package handlers_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestManagementAPI_WorkloadClientCreate: a WORKLOAD create stores no secret and the
// response carries no client_secret field; a secret in the request is refused.
func TestManagementAPI_WorkloadClientCreate(t *testing.T) {
	r, db := setupManagementAPI(t)
	defer db.Exec("DELETE FROM o_auth2_clients")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}}

	payload := map[string]interface{}{
		"client_id": "svc-created", "tenant_id": "default", "name": "Created workload",
		"client_kind": "WORKLOAD", "token_endpoint_auth_method": "private_key_jwt",
		"grant_types": []string{"client_credentials"}, "scopes": []string{"openid"},
		"jwks": jwks,
	}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)

	resp := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/management/clients", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(resp, req)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	var created map[string]interface{}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &created))
	_, hasSecret := created["client_secret"]
	assert.False(t, hasSecret, "a workload create must carry no client_secret field: %s", resp.Body.String())
	assert.Equal(t, "WORKLOAD", created["client_kind"])

	var row models.OAuth2ClientGORM
	require.NoError(t, db.Where("tenant_id = ? AND id = ?", "default", "svc-created").First(&row).Error)
	assert.Empty(t, row.Secret, "no secret generated or stored for a workload")
	assert.Equal(t, "WORKLOAD", row.ClientKind)

	// A workload with a secret in the request is refused.
	payload["client_id"] = "svc-with-secret"
	payload["client_secret"] = "nope"
	raw, _ = json.Marshal(payload)
	resp = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/admin/management/clients", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(resp, req)
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
}
