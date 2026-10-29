package handler

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

const maxBodyBytes = 1 << 20

type CaddyHandler struct {
	service *usecase.CaddyService
}

func NewCaddyHandler(service *usecase.CaddyService) *CaddyHandler {
	return &CaddyHandler{service: service}
}

// CreateRoute handles POST /api/v1/routes
func (h *CaddyHandler) CreateRoute(w http.ResponseWriter, r *http.Request) {
	var req usecase.CreateRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := h.service.CreateRoute(r.Context(), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusCreated, route)
}

// UpdateRoute handles PUT /api/v1/routes/{id}
func (h *CaddyHandler) UpdateRoute(w http.ResponseWriter, r *http.Request) {
	var req usecase.CreateRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := h.service.UpdateRoute(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// PatchRoute handles PATCH /api/v1/routes/{id}
func (h *CaddyHandler) PatchRoute(w http.ResponseWriter, r *http.Request) {
	var req usecase.PatchRouteRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	route, err := h.service.PatchRoute(r.Context(), r.PathValue("id"), req)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// ListRoutes handles GET /api/v1/routes
func (h *CaddyHandler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.service.ListRoutes(r.Context())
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
func (h *CaddyHandler) GetRoute(w http.ResponseWriter, r *http.Request) {
	route, err := h.service.GetRoute(r.Context(), r.PathValue("id"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, route)
}

// DeleteRoute handles DELETE /api/v1/routes/{id}
func (h *CaddyHandler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DeleteRoute(r.Context(), r.PathValue("id")); err != nil {
		writeServiceError(w, r, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// Preview handles GET /api/v1/routes/preview
func (h *CaddyHandler) Preview(w http.ResponseWriter, r *http.Request) {
	jsonData, err := h.service.PreviewCaddyConfig(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jsonData)
}

// Sync handles POST /api/v1/routes/sync
func (h *CaddyHandler) Sync(w http.ResponseWriter, r *http.Request) {
	if err := h.service.SyncAll(r.Context()); err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, map[string]string{
		"status":  "synchronized",
		"message": "Caddy data plane successfully reloaded with active routes and WAF rules",
	})
}

// ListRevisions handles GET /api/v1/revisions?limit=N
func (h *CaddyHandler) ListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := h.service.ListRevisions(r.Context(), limit)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"revisions": revs,
		"count":     len(revs),
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			ErrorJSON(w, r, http.StatusRequestEntityTooLarge, "Request Too Large", "Request body must be at most 1 MiB", nil)
			return false
		}
		ErrorJSON(w, r, http.StatusBadRequest, "Malformed JSON", err.Error(), nil)
		return false
	}
	return true
}

// writeServiceError maps service errors to HTTP status codes. Unknown errors are
// logged in full but only reported generically, so database details do not leak.
func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Route not found", nil)
	case errors.Is(err, domain.ErrInvalidInput):
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Validation Error", err.Error(), nil)
	case errors.Is(err, domain.ErrConflict):
		ErrorJSON(w, r, http.StatusConflict, "Conflict", err.Error(), nil)
	case errors.Is(err, domain.ErrConfigRejected):
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Caddy Rejected Configuration", err.Error(), nil)
	case errors.Is(err, domain.ErrProviderFailure):
		ErrorJSON(w, r, http.StatusBadGateway, "Caddy Unavailable", err.Error(), nil)
	default:
		slog.Error("Request failed", "path", r.URL.Path, "error", err)
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", "The request could not be completed. See server logs for details.", nil)
	}
}
