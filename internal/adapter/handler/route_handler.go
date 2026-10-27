package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

type CaddyHandler struct {
	service *usecase.CaddyService
}

func NewCaddyHandler(service *usecase.CaddyService) *CaddyHandler {
	return &CaddyHandler{service: service}
}

// CreateRoute handles POST /api/v1/caddy/routes
func (h *CaddyHandler) CreateRoute(w http.ResponseWriter, r *http.Request) {
	var req usecase.CreateRouteRequest
	body, err := io.ReadAll(r.Body)
	if err != nil {
		ErrorJSON(w, r, http.StatusBadRequest, "Invalid Request Body", "Cannot read request stream", nil)
		return
	}
	defer r.Body.Close()

	if err := json.Unmarshal(body, &req); err != nil {
		ErrorJSON(w, r, http.StatusBadRequest, "Malformed JSON", err.Error(), nil)
		return
	}

	route, err := h.service.CreateRoute(r.Context(), req)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidInput) {
			ErrorJSON(w, r, http.StatusUnprocessableEntity, "Validation Error", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusBadRequest, "Caddy Configuration Failed", err.Error(), nil)
		return
	}

	JSON(w, http.StatusCreated, route)
}

// ListRoutes handles GET /api/v1/caddy/routes
func (h *CaddyHandler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.service.ListRoutes(r.Context())
	if err != nil {
		ErrorJSON(w, r, http.StatusInternalServerError, "Database Query Failed", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"routes": routes,
		"count":  len(routes),
	})
}

// GetRoute handles GET /api/v1/caddy/routes/{id}
func (h *CaddyHandler) GetRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		ErrorJSON(w, r, http.StatusBadRequest, "Missing ID", "Route ID is required", nil)
		return
	}

	route, err := h.service.GetRoute(r.Context(), id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Route not found", nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, route)
}

// DeleteRoute handles DELETE /api/v1/caddy/routes/{id}
func (h *CaddyHandler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		ErrorJSON(w, r, http.StatusBadRequest, "Missing ID", "Route ID is required", nil)
		return
	}

	if err := h.service.DeleteRoute(r.Context(), id); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Route not found", nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Delete Failed", err.Error(), nil)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Preview handles GET /api/v1/caddy/preview
func (h *CaddyHandler) Preview(w http.ResponseWriter, r *http.Request) {
	jsonData, err := h.service.PreviewCaddyConfig(r.Context())
	if err != nil {
		ErrorJSON(w, r, http.StatusInternalServerError, "Compilation Error", err.Error(), nil)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jsonData)
}

// Sync handles POST /api/v1/caddy/sync
func (h *CaddyHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if err := h.service.SyncAll(r.Context()); err != nil {
		ErrorJSON(w, r, http.StatusBadGateway, "Caddy Sync Failed", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, map[string]string{
		"status":  "synchronized",
		"message": "Caddy data plane successfully reloaded with active routes and WAF rules",
	})
}
