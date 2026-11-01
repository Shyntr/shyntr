package handlers_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Shyntr/shyntr/internal/adapters/audit"
	"github.com/Shyntr/shyntr/internal/adapters/http/handlers"
	"github.com/Shyntr/shyntr/internal/adapters/persistence"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/repository"
	"github.com/Shyntr/shyntr/internal/application/usecase"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// outboundPolicyFlags are the boolean fields of an outbound policy, as JSON names.
var outboundPolicyFlags = []string{
	"enabled",
	"block_private_ips",
	"block_loopback_ips",
	"block_link_local_ips",
	"block_multicast_ips",
	"block_localhost_names",
	"disable_redirects",
	"require_dns_resolve",
}

func setupOutboundPolicyAPI(t *testing.T) *gin.Engine {
	t.Helper()
	logger.InitLogger("info")
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", uuid.NewString())), &gorm.Config{})
	require.NoError(t, err)
	require.NoError(t, persistence.MigrateDB(db))
	uc := usecase.NewOutboundPolicyUseCase(repository.NewOutboundPolicyRepository(db), audit.NewAuditLogger(db))
	h := handlers.NewOutboundPolicyHandler(uc)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/admin/management")
	g.POST("/outbound-policies", h.Create)
	g.GET("/outbound-policies/:id", h.Get)
	g.PUT("/outbound-policies/:id", h.Update)
	return r
}

// policyBody is a valid policy with every flag set to value.
func policyBody(tenantID string, value bool) map[string]any {
	b := map[string]any{
		"tenant_id": tenantID, "name": "policy " + tenantID, "target": "spiffe_bundle_fetch",
		"allowed_schemes": []string{"https"}, "allowed_host_patterns": []string{"*"},
		"allowed_path_patterns": []string{"/*"}, "allowed_ports": []int{443},
		"request_timeout_seconds": 5, "max_response_bytes": 65536,
	}
	for _, f := range outboundPolicyFlags {
		b[f] = value
	}
	return b
}

func sendJSON(t *testing.T, r http.Handler, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// stored reads the policy back through the API, so the values come from the
// database and not from the create response.
func stored(t *testing.T, r http.Handler, id string) map[string]any {
	t.Helper()
	code, body := sendJSON(t, r, http.MethodGet, "/admin/management/outbound-policies/"+id, nil)
	require.Equal(t, http.StatusOK, code, body)
	return body
}

// Every boolean flag sent as false on create is stored as false, one flag at a
// time and all at once.
func TestOutboundPolicyAPI_CreateStoresFalseFlags(t *testing.T) {
	r := setupOutboundPolicyAPI(t)

	for _, flag := range outboundPolicyFlags {
		t.Run(flag+" false, the others true", func(t *testing.T) {
			body := policyBody("t-"+flag, true)
			body[flag] = false
			code, created := sendJSON(t, r, http.MethodPost, "/admin/management/outbound-policies", body)
			require.Equal(t, http.StatusCreated, code, created)

			got := stored(t, r, created["id"].(string))
			for _, f := range outboundPolicyFlags {
				assert.Equal(t, f != flag, got[f], "%s as stored", f)
			}
		})
	}

	t.Run("all false", func(t *testing.T) {
		code, created := sendJSON(t, r, http.MethodPost, "/admin/management/outbound-policies", policyBody("t-all-false", false))
		require.Equal(t, http.StatusCreated, code, created)
		got := stored(t, r, created["id"].(string))
		for _, f := range outboundPolicyFlags {
			assert.Equal(t, false, got[f], "%s as stored", f)
		}
	})
}

// Create then update round-trips every flag in both directions.
func TestOutboundPolicyAPI_CreateThenUpdateRoundTrips(t *testing.T) {
	r := setupOutboundPolicyAPI(t)

	code, created := sendJSON(t, r, http.MethodPost, "/admin/management/outbound-policies", policyBody("t-round-trip", false))
	require.Equal(t, http.StatusCreated, code, created)
	id := created["id"].(string)

	for _, value := range []bool{true, false} {
		update := policyBody("t-round-trip", value)
		delete(update, "tenant_id")
		delete(update, "target")
		code, body := sendJSON(t, r, http.MethodPut, "/admin/management/outbound-policies/"+id, update)
		require.Equal(t, http.StatusOK, code, body)
		got := stored(t, r, id)
		for _, f := range outboundPolicyFlags {
			assert.Equal(t, value, got[f], "%s after an update to %v", f, value)
		}
	}
}
