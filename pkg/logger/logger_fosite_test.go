package logger

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/ory/fosite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// TestLogFositeError_NeverLogsDebugText: fosite's debug field can carry internal
// details; the log records only that it was present.
func TestLogFositeError_NeverLogsDebugText(t *testing.T) {
	core, logs := observer.New(zap.DebugLevel)
	previous := Log
	Log = zap.New(core)
	t.Cleanup(func() { Log = previous })

	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/t/tenant-a/oauth2/token", nil)

	const secretDebug = "pq: password authentication failed; token=eyJhbGciOi.secret"
	LogFositeError(c, fosite.ErrServerError.WithDebug(secretDebug).WithWrap(errors.New("db down")), "token endpoint")
	LogFositeError(c, fosite.ErrInvalidRequest.WithDebug(secretDebug), "token endpoint")

	require.Equal(t, 2, logs.Len())
	for _, entry := range logs.All() {
		for k, v := range entry.ContextMap() {
			assert.NotContains(t, toString(v), "eyJhbGciOi", "field %q leaks the debug text", k)
			assert.NotContains(t, toString(v), "password authentication failed", "field %q leaks the debug text", k)
		}
	}
	server := logs.All()[0].ContextMap()
	assert.Equal(t, true, server["fosite_debug_redacted"], "the presence of debug text is still visible")
	assert.Equal(t, "server_error", server["fosite_error"])
}

func toString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	if e, ok := v.(error); ok {
		return e.Error()
	}
	return ""
}
