package router_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lb/control-plane/internal/config"
	"github.com/lb/control-plane/internal/handlers/docs"
	"github.com/lb/control-plane/internal/handlers/health"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/middleware"
	"github.com/lb/control-plane/internal/router"
	"github.com/lb/control-plane/ui"
)

func setupTestServer() http.Handler {
	cfg := &config.Config{
		Server: config.ServerConfig{
			RateLimitRPS:   1000,
			RateLimitBurst: 2000,
			AllowedOrigins: []string{"*"},
		},
		DataPlane: config.DataPlaneConfig{Token: "test-token"},
	}

	counter := middleware.NewRequestCounter()
	return router.New(router.Deps{
		Config:         cfg,
		RequestCounter: counter,
		HealthHandler:  health.NewHandler(health.Deps{Requests: counter}),
		DocsHandler:    docs.NewHandler(),
		UI:             ui.FS,
	})
}

func do(h http.Handler, method, path string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHealthEndpoints(t *testing.T) {
	h := setupTestServer()
	for _, path := range []string{"/healthz", "/readyz", "/metrics", "/ping"} {
		if rec := do(h, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from %s, got %d", path, rec.Code)
		}
	}

	rec := do(h, http.MethodGet, "/healthz", nil)
	var body struct {
		Success bool          `json:"success"`
		Data    health.Status `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !body.Success || body.Data.Status != "UP" {
		t.Fatalf("expected a success envelope with status UP, got %s", rec.Body.String())
	}

	rec = do(h, http.MethodGet, "/metrics", nil)
	if !strings.Contains(rec.Body.String(), "lb_control_plane_requests_total") {
		t.Fatalf("expected request counter in /metrics, got:\n%s", rec.Body.String())
	}
}

func TestDocumentationEndpoints(t *testing.T) {
	h := setupTestServer()
	if rec := do(h, http.MethodGet, "/docs", nil); rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/docs/index.html" {
		t.Fatalf("expected /docs to redirect to /docs/index.html, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := do(h, http.MethodGet, "/docs/index.html", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "swagger") {
		t.Fatalf("expected the Swagger UI at /docs/index.html, got %d", rec.Code)
	}
	rec := do(h, http.MethodGet, "/docs/doc.json", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"/api/v1/routes"`) || !strings.Contains(rec.Body.String(), `"BearerAuth"`) {
		t.Fatalf("expected the generated spec at /docs/doc.json, got %d", rec.Code)
	}
}

func TestDashboardServedFromEmbeddedFiles(t *testing.T) {
	h := setupTestServer()
	for _, path := range []string{"/", "/app.js", "/style.css", "/ui/index.html", "/ui"} {
		rec := do(h, http.MethodGet, path, nil)
		if rec.Code != http.StatusOK && rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected %s to be served, got %d", path, rec.Code)
		}
	}
}

func TestRequestIDEchoedAndUnknownRoutes(t *testing.T) {
	h := setupTestServer()

	rec := do(h, http.MethodGet, "/no/such/path", map[string]string{"X-Request-ID": "abc-123"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	if got := rec.Header().Get("X-Request-ID"); got != "abc-123" {
		t.Fatalf("expected request ID to be echoed, got %q", got)
	}

	if rec := do(h, http.MethodPost, "/healthz", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
}

func TestCORSPreflight(t *testing.T) {
	h := setupTestServer()
	rec := do(h, http.MethodOptions, "/healthz", map[string]string{
		"Origin":                        "http://dashboard.local",
		"Access-Control-Request-Method": "GET",
	})
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatalf("expected CORS headers on preflight, got %v", rec.Header())
	}
}

func TestRateLimitUsesErrorEnvelope(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{RateLimitRPS: 1, RateLimitBurst: 1}}
	h := router.New(router.Deps{Config: cfg, HealthHandler: health.NewHandler(health.Deps{})})

	do(h, http.MethodGet, "/healthz", nil)
	rec := do(h, http.MethodGet, "/healthz", nil)
	var body response.ErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusTooManyRequests || body.Code != "RATE_LIMITED" {
		t.Fatalf("expected 429 RATE_LIMITED envelope, got %d %s", rec.Code, rec.Body.String())
	}
}
