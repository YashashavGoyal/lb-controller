package controller

import (
	"context"
	"net/http"
	"strconv"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/service"
)

// RouteService is the business logic the route endpoints call.
type RouteService interface {
	CreateRoute(ctx context.Context, req service.CreateRouteRequest) (*domain.CaddyRoute, error)
	UpdateRoute(ctx context.Context, id string, req service.CreateRouteRequest) (*domain.CaddyRoute, error)
	PatchRoute(ctx context.Context, id string, req service.PatchRouteRequest) (*domain.CaddyRoute, error)
	GetRoute(ctx context.Context, id string) (*domain.CaddyRoute, error)
	ListRoutes(ctx context.Context) ([]domain.CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
	PreviewCaddyConfig(ctx context.Context) ([]byte, error)
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)
}

// RouteController handles the route and revision management API.
type RouteController struct {
	service RouteService
}

func NewRouteController(service RouteService) *RouteController {
	return &RouteController{service: service}
}

// CreateRoute handles POST /api/v1/routes
func (c *RouteController) CreateRoute(w http.ResponseWriter, r *http.Request) {
	var req service.CreateRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := c.service.CreateRoute(r.Context(), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusCreated, route)
}

// UpdateRoute handles PUT /api/v1/routes/{id}
func (c *RouteController) UpdateRoute(w http.ResponseWriter, r *http.Request) {
	var req service.CreateRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := c.service.UpdateRoute(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// PatchRoute handles PATCH /api/v1/routes/{id}
func (c *RouteController) PatchRoute(w http.ResponseWriter, r *http.Request) {
	var req service.PatchRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := c.service.PatchRoute(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// ListRoutes handles GET /api/v1/routes
func (c *RouteController) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := c.service.ListRoutes(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"routes": routes,
		"count":  len(routes),
	})
}

// GetRoute handles GET /api/v1/routes/{id}
func (c *RouteController) GetRoute(w http.ResponseWriter, r *http.Request) {
	route, err := c.service.GetRoute(r.Context(), r.PathValue("id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// DeleteRoute handles DELETE /api/v1/routes/{id}
func (c *RouteController) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := c.service.DeleteRoute(r.Context(), r.PathValue("id")); err != nil {
		writeServiceError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Preview handles GET /api/v1/routes/preview: the config pods should be running.
func (c *RouteController) Preview(w http.ResponseWriter, r *http.Request) {
	jsonData, err := c.service.PreviewCaddyConfig(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jsonData)
}

// ListRevisions handles GET /api/v1/revisions?limit=N
func (c *RouteController) ListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := c.service.ListRevisions(r.Context(), limit)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"revisions": revs,
		"count":     len(revs),
	})
}
