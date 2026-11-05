package controller_test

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
	"github.com/lb/control-plane/internal/service"
)

// stubRouteService records the ID it was called with and returns canned results.
type stubRouteService struct {
	gotID string
}

func (s *stubRouteService) CreateRoute(_ context.Context, req service.CreateRouteRequest) (*domain.CaddyRoute, error) {
	if req.Name == "" {
		return nil, domain.ErrInvalidInput
	}
	return &domain.CaddyRoute{ID: "route-1", Name: req.Name}, nil
}

func (s *stubRouteService) UpdateRoute(_ context.Context, id string, _ service.CreateRouteRequest) (*domain.CaddyRoute, error) {
	s.gotID = id
	return &domain.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) PatchRoute(_ context.Context, id string, _ service.PatchRouteRequest) (*domain.CaddyRoute, error) {
	s.gotID = id
	return &domain.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) GetRoute(_ context.Context, id string) (*domain.CaddyRoute, error) {
	s.gotID = id
	if id == "missing" {
		return nil, domain.ErrNotFound
	}
	return &domain.CaddyRoute{ID: id}, nil
}

func (s *stubRouteService) ListRoutes(context.Context) ([]domain.CaddyRoute, error) {
	return []domain.CaddyRoute{{ID: "a"}, {ID: "b"}}, nil
}

func (s *stubRouteService) DeleteRoute(_ context.Context, id string) error {
	s.gotID = id
	return nil
}

func (s *stubRouteService) PreviewCaddyConfig(context.Context) ([]byte, error) {
	return []byte(`{"preview":true}`), nil
}

func (s *stubRouteService) ListRevisions(context.Context, int) ([]domain.ConfigRevision, error) {
	return nil, nil
}

func TestRouteEndpoints(t *testing.T) {
	svc := &stubRouteService{}
	h := router.New(router.Dependencies{
		Routes: controller.NewRouteController(svc),
		Config: &config.Config{Server: config.ServerConfig{RateLimitRPS: 1000, RateLimitBurst: 1000}},
	})

	cases := []struct {
		method, path, body string
		want               int
		wantID             string
	}{
		{http.MethodGet, "/api/v1/routes", "", http.StatusOK, ""},
		{http.MethodPost, "/api/v1/routes", `{"name":"api"}`, http.StatusCreated, ""},
		{http.MethodPost, "/api/v1/routes", `{"name":""}`, http.StatusUnprocessableEntity, ""},
		{http.MethodPost, "/api/v1/routes", `{bad json`, http.StatusBadRequest, ""},
		{http.MethodGet, "/api/v1/routes/route-9", "", http.StatusOK, "route-9"},
		{http.MethodGet, "/api/v1/routes/missing", "", http.StatusNotFound, "missing"},
		{http.MethodPut, "/api/v1/routes/route-2", `{}`, http.StatusOK, "route-2"},
		{http.MethodPatch, "/api/v1/routes/route-3", `{}`, http.StatusOK, "route-3"},
		{http.MethodDelete, "/api/v1/routes/route-4", "", http.StatusNoContent, "route-4"},
		{http.MethodGet, "/api/v1/routes/preview", "", http.StatusOK, ""},
		{http.MethodGet, "/api/v1/revisions", "", http.StatusOK, ""},
		// Legacy aliases
		{http.MethodGet, "/api/v1/caddy/routes/route-5", "", http.StatusOK, "route-5"},
		{http.MethodGet, "/api/v1/caddy/preview", "", http.StatusOK, ""},
	}

	for _, tc := range cases {
		svc.gotID = ""
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != tc.want {
			t.Errorf("%s %s: expected %d, got %d (%s)", tc.method, tc.path, tc.want, rec.Code, rec.Body.String())
		}
		if svc.gotID != tc.wantID {
			t.Errorf("%s %s: expected id %q, got %q", tc.method, tc.path, tc.wantID, svc.gotID)
		}
	}
}
