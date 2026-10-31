package handlers

import (
	"net/http"

	"github.com/Shyntr/shyntr/internal/application/usecase"
	"github.com/gin-gonic/gin"
)

type HealthHandler struct {
	healthUse usecase.HealthUseCase
}

func NewHealthHandler(healthUse usecase.HealthUseCase) *HealthHandler {
	return &HealthHandler{healthUse: healthUse}
}

// Check godoc
// @Summary Health Check
// @Description Evaluates the health of the Shyntr service and its underlying database connection. This is a public endpoint used for observability and orchestration readiness probes.
// @Tags Health
// @Produce json
// @Success 200 {object} map[string]string "Returns service and database connection status"
// @Router /health [get]
// Ready godoc
// @Summary Readiness Check
// @Description Returns 200 when this instance can serve token requests: the database answers and the active RS256 and ES256 signing keys load. Returns 503 otherwise, naming only which check failed. /health stays a liveness probe.
// @Tags Health
// @Produce json
// @Success 200 {object} map[string]interface{} "Ready"
// @Failure 503 {object} map[string]interface{} "Not ready"
// @Router /ready [get]
func (h *HealthHandler) Ready(c *gin.Context) {
	r := h.healthUse.CheckReadiness(c.Request.Context())
	status, code := "ready", http.StatusOK
	if !r.Ready {
		status, code = "not_ready", http.StatusServiceUnavailable
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(code, gin.H{"status": status, "checks": r})
}

func (h *HealthHandler) Check(c *gin.Context) {
	dbStatus := "connected"
	if err := h.healthUse.CheckDatabase(c.Request.Context()); err != nil {
		dbStatus = "disconnected"
	}

	c.JSON(http.StatusOK, gin.H{
		"status":   "up",
		"database": dbStatus,
		"service":  "Shyntr",
	})
}
