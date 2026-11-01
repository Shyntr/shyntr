package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/config"
	"github.com/Shyntr/shyntr/internal/adapters/audit"
	"github.com/Shyntr/shyntr/internal/adapters/http/handlers"
	"github.com/Shyntr/shyntr/internal/adapters/http/middleware"
	"github.com/Shyntr/shyntr/internal/adapters/iam"
	"github.com/Shyntr/shyntr/internal/adapters/persistence"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/models"
	"github.com/Shyntr/shyntr/internal/adapters/persistence/repository"
	"github.com/Shyntr/shyntr/internal/application/security"
	"github.com/Shyntr/shyntr/internal/application/usecase"
	utils2 "github.com/Shyntr/shyntr/internal/application/utils"
	"github.com/Shyntr/shyntr/internal/domain/model"
	"github.com/Shyntr/shyntr/internal/testsupport/pki"
	"github.com/Shyntr/shyntr/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/google/uuid"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func setupManagementAPI(t *testing.T) (*gin.Engine, *gorm.DB) {
	t.Helper()
	logger.InitLogger("info")
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", uuid.NewString())), &gorm.Config{})
	if err != nil {
		t.Fatalf("failed to connect database: %v", err)
	}
	err = persistence.MigrateDB(db)
	if err != nil {
		t.Fatalf("failed to migrate database: %v", err)
	}
	db.Create(&models.TenantGORM{ID: "default", Name: "default"})
	db.Create(&models.TenantGORM{ID: "tenant-a", Name: "Tenant A"})
	db.Create(&models.TenantGORM{ID: "tenant-b", Name: "Tenant B"})

	db.Create(&models.OAuth2ClientGORM{ID: "client-a1", TenantID: "tenant-a", Name: "A1"})
	db.Create(&models.OAuth2ClientGORM{ID: "client-b1", TenantID: "tenant-b", Name: "B1"})
	cfg := &config.Config{
		AppSecret:     "12345678901234567890123456789012",
		BaseIssuerURL: "http://localhost:7496",
	}
	keyRepository := repository.NewCryptoKeyRepository(db)
	keyMgr := utils2.NewKeyManager(keyRepository, cfg)
	keyMgr.GetActivePrivateKey(context.Background(), "sig")

	fositeConfig := &fosite.Config{
		AccessTokenLifespan:        1 * time.Hour,
		AuthorizeCodeLifespan:      10 * time.Minute,
		IDTokenLifespan:            1 * time.Hour,
		RefreshTokenLifespan:       30 * 24 * time.Hour, // 30 Days
		GlobalSecret:               []byte(cfg.AppSecret),
		IDTokenIssuer:              cfg.BaseIssuerURL,
		SendDebugMessagesToClients: true,
	}

	policyRepository := repository.NewOutboundPolicyRepository(db)
	outboundGuard := security.NewOutboundGuard(policyRepository, cfg.SkipTLSVerify)
	requestRepository := repository.NewAuthRequestRepository(db)
	tenantRepository := repository.NewTenantRepository(db)
	clientRepository := repository.NewOAuth2ClientRepository(db)
	samlClientRepository := repository.NewSAMLClientRepository(db)
	sessionRepository := repository.NewOAuth2SessionRepository(db)
	connectionRepository := repository.NewOIDCConnectionRepository(db)
	samlConnectionRepository := repository.NewSAMLConnectionRepository(db)
	scopeRepository := repository.NewScopeRepository(db)
	auditLogger := audit.NewAuditLogger(db)
	auditLogRepository := repository.NewAuditLogRepository(db)
	auditUseCase := usecase.NewAuditUseCase(auditLogRepository)
	healthRepository := repository.NewHealthRepository(db)
	healthUseCase := usecase.NewHealthUseCase(healthRepository, keyMgr)

	fositeSecretHasher := iam.NewFositeSecretHasher(fositeConfig)

	auth2ClientUseCase := usecase.NewOAuth2ClientUseCase(clientRepository, connectionRepository, tenantRepository, auditLogger, fositeSecretHasher, keyMgr, outboundGuard, cfg)
	authUseCase := usecase.NewAuthUseCase(requestRepository, auditLogger)
	tenantUseCase := usecase.NewTenantUseCase(tenantRepository, auditLogger, scopeRepository)
	clientUseCase := usecase.NewSAMLClientUseCase(samlClientRepository, tenantRepository, auditLogger, outboundGuard)
	connectionUseCase := usecase.NewOIDCConnectionUseCase(connectionRepository, auditLogger, nil, outboundGuard)
	samlConnectionUseCase := usecase.NewSAMLConnectionUseCase(samlConnectionRepository, auditLogger, nil, outboundGuard)
	sessionUseCase := usecase.NewOAuth2SessionUseCase(sessionRepository, auditLogger, repository.NewTokenExchangeAuditRepository(db))
	// These tests only cover tenant/client routes, so LDAPConnUse and BrandingUse are intentionally nil.
	handler := handlers.NewManagementHandler(fositeConfig, auth2ClientUseCase, clientUseCase, samlConnectionUseCase, authUseCase, sessionUseCase, connectionUseCase, nil, tenantUseCase, auditUseCase, healthUseCase, outboundGuard, nil)

	gin.SetMode(gin.TestMode)
	r := gin.New()

	r.Use(middleware.ErrorHandlerMiddleware())

	mgmtGroup := r.Group("/admin/management")
	mgmtGroup.DELETE("/tenants/:id", handler.DeleteTenant)
	mgmtGroup.GET("/clients", handler.ListClients)
	mgmtGroup.GET("/tenants/:id/clients", handler.ListClientsByTenant)
	mgmtGroup.GET("/clients/:tenant_id/:id", handler.GetClient)
	mgmtGroup.POST("/clients", handler.CreateClient)
	mgmtGroup.PUT("/clients/:id", handler.UpdateClient)
	mgmtGroup.GET("/dashboard/auth-activity", handler.GetAuthActivity)
	mgmtGroup.GET("/dashboard/auth-failures", handler.GetAuthFailures)
	mgmtGroup.GET("/dashboard/routing-insights", handler.GetRoutingInsights)
	mgmtGroup.GET("/dashboard/health-summary", handler.GetHealthSummary)

	return r, db
}

func TestManagementAPI_Security(t *testing.T) {
	r, db := setupManagementAPI(t)

	defer db.Exec("DELETE FROM o_auth2_clients")
	defer db.Exec("DELETE FROM tenants")

	t.Run("Prevent Deletion of Default Tenant", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("DELETE", "/admin/management/tenants/default", nil)
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), `"code":"default_tenant_protected"`)
	})

	t.Run("Allow Global Admin Client Listing", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/admin/management/clients", nil)
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var clients []model.OAuth2Client
		err := json.Unmarshal(w.Body.Bytes(), &clients)
		assert.NoError(t, err)

		assert.Len(t, clients, 2)
	})

	t.Run("Prevent Cross-Tenant Data Leakage (Client Listing)", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/admin/management/tenants/tenant-a/clients", nil)
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var clients []model.OAuth2Client
		err := json.Unmarshal(w.Body.Bytes(), &clients)
		assert.NoError(t, err)

		assert.Len(t, clients, 1)
		assert.Equal(t, "client-a1", clients[0].ID)
		assert.Equal(t, "tenant-a", clients[0].TenantID)
	})

	t.Run("Cross-Tenant Detail Access Returns Not Found", func(t *testing.T) {
		w := httptest.NewRecorder()
		req, _ := http.NewRequest("GET", "/admin/management/clients/tenant-b/client-a1", nil)
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Contains(t, w.Body.String(), `"code":"resource_not_found"`)
	})

	t.Run("Enforce Tenant Binding on Resource Creation", func(t *testing.T) {
		payload := []byte(`{"id": "hacker-client", "tenant_id": "non-existent-tenant", "name": "Evil Client", "redirect_uris": ["http://localhost"], "grant_types": ["authorization_code"]}`)

		w := httptest.NewRecorder()
		req, _ := http.NewRequest("POST", "/admin/management/clients", bytes.NewBuffer(payload))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
		assert.Contains(t, w.Body.String(), `"code":"resource_not_found"`)
	})
}

// #72 finding 5: the create handler must map jwks_uri, as the update handler does.
// A WORKLOAD client registered with jwks_uri alone was refused, because the dropped
// field left it with neither jwks nor jwks_uri.
func TestManagementAPI_CreateClientMapsJwksURI(t *testing.T) {
	r, db := setupManagementAPI(t)
	defer db.Exec("DELETE FROM o_auth2_clients")
	defer db.Exec("DELETE FROM tenants")

	body := []byte(`{
		"client_id": "workload-jwks-uri",
		"tenant_id": "tenant-a",
		"name": "Workload with jwks_uri",
		"client_kind": "WORKLOAD",
		"grant_types": ["client_credentials"],
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks_uri": "https://workload.example.com/.well-known/jwks.json"
	}`)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodPost, "/admin/management/clients", bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	assert.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var stored models.OAuth2ClientGORM
	if assert.NoError(t, db.First(&stored, "tenant_id = ? AND id = ?", "tenant-a", "workload-jwks-uri").Error) {
		assert.Equal(t, "https://workload.example.com/.well-known/jwks.json", stored.JwksURI)
		assert.Equal(t, string(model.ClientKindWorkload), stored.ClientKind)
	}
}

// TestManagementAPI_TLSClientTrustSource covers the anchor-source mapping of slice
// S5 through the admin API: create with a static anchor, switch to a SPIFFE bundle
// (the stored anchor is replaced, not merged), keep the source on an update that
// names none, and clear all TLS metadata when the method changes.
func TestManagementAPI_TLSClientTrustSource(t *testing.T) {
	r, db := setupManagementAPI(t)
	defer db.Exec("DELETE FROM o_auth2_clients")
	defer db.Exec("DELETE FROM tenants")
	ca := pki.NewCA(t, "tenant-a agents")

	send := func(method, path string, body map[string]any) *httptest.ResponseRecorder {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		req, _ := http.NewRequest(method, path, bytes.NewBuffer(raw))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w
	}
	stored := func() models.OAuth2ClientGORM {
		var c models.OAuth2ClientGORM
		require.NoError(t, db.First(&c, "tenant_id = ? AND id = ?", "tenant-a", "tls-agent").Error)
		return c
	}
	base := func(extra map[string]any) map[string]any {
		b := map[string]any{
			"client_id": "tls-agent", "tenant_id": "tenant-a", "name": "tls agent", "client_kind": "WORKLOAD",
			"grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": "tls_client_auth",
			"tls_client_auth_san_uri": "spiffe://tenant-a/agent",
		}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}

	w := send(http.MethodPost, "/admin/management/clients", base(map[string]any{"tls_client_trust_anchor": ca.PEM}))
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, ca.PEM, stored().TLSClientTrustAnchor)

	w = send(http.MethodPut, "/admin/management/clients/tls-agent", base(map[string]any{
		"tls_client_trust_bundle_uri": "https://bundle.example.org/tenant-a.json", "tls_client_trust_domain": "tenant-a",
	}))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	c := stored()
	assert.Empty(t, c.TLSClientTrustAnchor, "the bundle replaces the anchor")
	assert.Equal(t, "https://bundle.example.org/tenant-a.json", c.TLSClientTrustBundleURI)
	assert.Equal(t, "tenant-a", c.TLSClientTrustDomain)

	w = send(http.MethodPut, "/admin/management/clients/tls-agent", base(map[string]any{"name": "renamed"}))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "https://bundle.example.org/tenant-a.json", stored().TLSClientTrustBundleURI, "an update naming no source keeps it")

	w = send(http.MethodPut, "/admin/management/clients/tls-agent", base(map[string]any{
		"tls_client_trust_anchor": ca.PEM, "tls_client_trust_bundle_uri": "https://bundle.example.org/tenant-a.json", "tls_client_trust_domain": "tenant-a",
	}))
	assert.Equal(t, http.StatusBadRequest, w.Code, "both sources at once are refused")

	w = send(http.MethodPut, "/admin/management/clients/tls-agent", base(map[string]any{
		"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://agent.example/jwks.json",
	}))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	c = stored()
	assert.Equal(t, "private_key_jwt", c.TokenEndpointAuthMethod)
	assert.Empty(t, c.TLSClientAuthSANURI)
	assert.Empty(t, c.TLSClientTrustAnchor)
	assert.Empty(t, c.TLSClientTrustBundleURI)
	assert.Empty(t, c.TLSClientTrustDomain)
}
