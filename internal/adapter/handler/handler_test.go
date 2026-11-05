package handler_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/handler"
	"github.com/lb/control-plane/internal/controller"
	"github.com/lb/control-plane/ui"
)

func setupTestServer() http.Handler {
	cfg := &config.Config{
		Server: config.ServerConfig{
			RateLimitRPS:   1000,
			RateLimitBurst: 2000,
			AllowedOrigins: []string{"*"},
		},
	}

	return handler.NewRouter(handler.RouterDependencies{
		Health: controller.NewHealthController(nil, nil),
		Docs:   controller.NewDocsController([]byte("openapi: 3.0.3\ninfo:\n  title: Test")),
		Config: cfg,
		UI:     ui.FS,
	})
}

func TestHealthEndpoints(t *testing.T) {
	router := setupTestServer()

	// 1. /healthz
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /healthz, got %d", rec.Code)
	}

	// 2. /readyz
	req = httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /readyz, got %d", rec.Code)
	}

	// 3. /metrics
	req = httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /metrics, got %d", rec.Code)
	}
}

func TestDocumentationEndpoints(t *testing.T) {
	router := setupTestServer()

	// 1. /docs
	req := httptest.NewRequest(http.MethodGet, "/docs", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /docs, got %d", rec.Code)
	}

	// 2. /openapi.yaml
	req = httptest.NewRequest(http.MethodGet, "/openapi.yaml", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /openapi.yaml, got %d", rec.Code)
	}
}

func TestDashboardServedFromEmbeddedFiles(t *testing.T) {
	router := setupTestServer()

	for _, path := range []string{"/", "/app.js", "/style.css", "/ui/index.html"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK && rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected %s to be served, got %d", path, rec.Code)
		}
	}
}
