package router_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/controller"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/router"
	"github.com/lb/control-plane/internal/router/middleware"
	"github.com/lb/control-plane/internal/service"
	"github.com/lb/control-plane/ui"
)

const testToken = "test-dataplane-token"

// fakeDataPlane serves one fixed revision.
type fakeDataPlane struct{}

func (fakeDataPlane) Config(context.Context, string, int64, string) (*domain.ConfigRevision, error) {
	return &domain.ConfigRevision{RevisionNumber: 7, CompiledJSON: `{"apps":{}}`}, nil
}
func (fakeDataPlane) CurrentRevision(context.Context) (*domain.ConfigRevision, error) {
	return nil, nil
}
func (fakeDataPlane) Pods(context.Context) ([]service.PodStatus, error) { return nil, nil }

func setupTestServer() http.Handler {
	cfg := &config.Config{
		Server: config.ServerConfig{
			RateLimitRPS:   1000,
			RateLimitBurst: 2000,
			AllowedOrigins: []string{"*"},
		},
		DataPlane: config.DataPlaneConfig{Token: testToken},
	}

	counter := middleware.NewRequestCounter()
	return router.New(router.Dependencies{
		DataPlane:      controller.NewDataPlaneController(fakeDataPlane{}),
		Health:         controller.NewHealthController(nil, counter),
		Docs:           controller.NewDocsController([]byte("openapi: 3.0.3\ninfo:\n  title: Test")),
		RequestCounter: counter,
		Config:         cfg,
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

	rec := do(h, http.MethodGet, "/metrics", nil)
	if !strings.Contains(rec.Body.String(), "lb_control_plane_requests_total") {
		t.Fatalf("expected request counter in /metrics, got:\n%s", rec.Body.String())
	}
}

func TestDocumentationEndpoints(t *testing.T) {
	h := setupTestServer()
	for _, path := range []string{"/docs", "/openapi.yaml"} {
		if rec := do(h, http.MethodGet, path, nil); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from %s, got %d", path, rec.Code)
		}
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

func TestDataPlaneConfigRequiresToken(t *testing.T) {
	h := setupTestServer()

	if rec := do(h, http.MethodGet, "/api/v1/dataplane/config", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}
	if rec := do(h, http.MethodGet, "/api/v1/dataplane/config", map[string]string{"Authorization": "Bearer wrong"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with a wrong token, got %d", rec.Code)
	}

	rec := do(h, http.MethodGet, "/api/v1/dataplane/config", map[string]string{"Authorization": "Bearer " + testToken})
	if rec.Code != http.StatusOK || rec.Header().Get("X-Config-Revision") != "7" {
		t.Fatalf("expected config revision 7, got %d %q", rec.Code, rec.Header().Get("X-Config-Revision"))
	}

	// The pods endpoint feeds the dashboard and is not token protected.
	if rec := do(h, http.MethodGet, "/api/v1/dataplane/pods", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from pods, got %d", rec.Code)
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
	rec := do(h, http.MethodOptions, "/api/v1/dataplane/pods", map[string]string{
		"Origin":                        "http://dashboard.local",
		"Access-Control-Request-Method": "GET",
	})
	if rec.Header().Get("Access-Control-Allow-Origin") == "" {
		t.Fatalf("expected CORS headers on preflight, got %v", rec.Header())
	}
}
