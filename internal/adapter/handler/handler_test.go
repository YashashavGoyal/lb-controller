package handler_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/handler"
	"github.com/lb/control-plane/internal/adapter/provider"
	"github.com/lb/control-plane/internal/adapter/provider/mock"
	"github.com/lb/control-plane/internal/adapter/repository/memory"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

func setupTestServer() (http.Handler, *usecase.Reconciler, *memory.Repository) {
	cfg := &config.Config{
		Server: config.ServerConfig{
			RateLimitRPS:   1000,
			RateLimitBurst: 2000,
			AllowedOrigins: []string{"*"},
		},
	}

	repo := memory.NewRepository()
	idemp := memory.NewIdempotencyStore()
	registry := provider.NewRegistry()

	mockKube := mock.NewMockProvider("mock-k8s", domain.ClusterKubernetes)
	mockVM := mock.NewMockProvider("mock-vm", domain.ClusterVM)
	registry.Register(mockKube)
	registry.Register(mockVM)

	svc := usecase.NewService(repo, idemp, registry)
	reconciler := usecase.NewReconciler(repo, registry, svc.NotifyChan(), 10*time.Millisecond)

	lbHandler := handler.NewLBHandler(svc)
	healthHandler := handler.NewHealthHandler()

	router := handler.NewRouter(handler.RouterDependencies{
		LBHandler:     lbHandler,
		HealthHandler: healthHandler,
		Config:        cfg,
		OpenAPISpec:   []byte("openapi: 3.0.3\ninfo:\n  title: Test"),
	})

	return router, reconciler, repo
}

func TestHealthEndpoints(t *testing.T) {
	router, _, _ := setupTestServer()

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
	router, _, _ := setupTestServer()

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

func TestLoadBalancer_HTTP_Lifecycle(t *testing.T) {
	router, reconciler, _ := setupTestServer()
	t.Cleanup(func() {
		// cleanup
	})
	_ = reconciler

	createPayload := map[string]any{
		"name":         "ingress-gateway",
		"environment":  "production",
		"type":         "L7_HTTP",
		"cluster_type": "KUBERNETES",
		"cluster_ref":  "k8s-prod-cluster",
		"listeners": []map[string]any{
			{
				"port":            80,
				"protocol":        "HTTP",
				"target_group_id": "tg-frontend",
			},
		},
		"target_groups": []map[string]any{
			{
				"id":        "tg-frontend",
				"name":      "frontend-pool",
				"algorithm": "ROUND_ROBIN",
				"health_check": map[string]any{
					"protocol": "HTTP",
					"path":     "/healthz",
					"port":     8080,
				},
				"targets": []map[string]any{
					{
						"address": "10.244.0.10",
						"port":    8080,
					},
				},
			},
		},
	}

	body, _ := json.Marshal(createPayload)

	// 1. POST /api/v1/loadbalancers
	req := httptest.NewRequest(http.MethodPost, "/api/v1/loadbalancers", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var created domain.LoadBalancer
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if created.ID == "" || created.Name != "ingress-gateway" {
		t.Fatalf("unexpected created LB: %+v", created)
	}

	// Verify X-Request-ID header exists
	if rec.Header().Get("X-Request-ID") == "" {
		t.Fatalf("expected X-Request-ID response header")
	}

	// 2. GET /api/v1/loadbalancers/{id}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/loadbalancers/"+created.ID, nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	// 3. GET /api/v1/loadbalancers (List)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/loadbalancers?environment=production", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from list, got %d", rec.Code)
	}

	var listResp struct {
		Items []domain.LoadBalancer `json:"items"`
		Total int                   `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if listResp.Total < 1 {
		t.Fatalf("expected at least 1 item in list, got %d", listResp.Total)
	}

	// 4. DELETE /api/v1/loadbalancers/{id}
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/loadbalancers/"+created.ID, nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content from delete, got %d", rec.Code)
	}
}

func TestValidationErrors_ProblemDetails(t *testing.T) {
	router, _, _ := setupTestServer()

	// Invalid payload: missing required fields
	req := httptest.NewRequest(http.MethodPost, "/api/v1/loadbalancers", bytes.NewReader([]byte(`{"name":""}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 Unprocessable Entity, got %d", rec.Code)
	}

	var problem handler.ProblemDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("failed to decode RFC 7807 problem details: %v", err)
	}

	if problem.Status != http.StatusUnprocessableEntity || problem.Title != "Validation Error" {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
}
