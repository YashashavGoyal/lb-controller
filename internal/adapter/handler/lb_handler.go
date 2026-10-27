package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

type LBHandler struct {
	service *usecase.Service
}

func NewLBHandler(service *usecase.Service) *LBHandler {
	return &LBHandler{service: service}
}

// Create handles POST /api/v1/loadbalancers
func (h *LBHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req usecase.CreateLBRequest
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

	lb, err := h.service.Create(r.Context(), req)
	if err != nil {
		if errors.Is(err, domain.ErrAlreadyExists) {
			ErrorJSON(w, r, http.StatusConflict, "LoadBalancer Already Exists", "A load balancer with this name already exists", nil)
			return
		}
		if errors.Is(err, domain.ErrInvalidInput) {
			ErrorJSON(w, r, http.StatusUnprocessableEntity, "Validation Error", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", err.Error(), nil)
		return
	}

	JSON(w, http.StatusAccepted, lb)
}

// List handles GET /api/v1/loadbalancers
func (h *LBHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := domain.Filter{
		Limit:  10,
		Offset: 0,
	}

	if env := q.Get("environment"); env != "" {
		filter.Environment = &env
	}
	if ct := q.Get("cluster_type"); ct != "" {
		c := domain.ClusterType(strings.ToUpper(ct))
		filter.ClusterType = &c
	}
	if st := q.Get("state"); st != "" {
		s := domain.State(strings.ToUpper(st))
		filter.State = &s
	}
	if l := q.Get("limit"); l != "" {
		if val, err := strconv.Atoi(l); err == nil && val > 0 {
			filter.Limit = val
		}
	}
	if o := q.Get("offset"); o != "" {
		if val, err := strconv.Atoi(o); err == nil && val >= 0 {
			filter.Offset = val
		}
	}

	items, total, err := h.service.List(r.Context(), filter)
	if err != nil {
		ErrorJSON(w, r, http.StatusInternalServerError, "Query Failed", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  filter.Limit,
		"offset": filter.Offset,
	})
}

// Get handles GET /api/v1/loadbalancers/{id}
func (h *LBHandler) Get(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		ErrorJSON(w, r, http.StatusBadRequest, "Missing ID", "LoadBalancer ID is required", nil)
		return
	}

	lb, err := h.service.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Load balancer not found", nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, lb)
}

// Update handles PUT /api/v1/loadbalancers/{id}
func (h *LBHandler) Update(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		ErrorJSON(w, r, http.StatusBadRequest, "Missing ID", "LoadBalancer ID is required", nil)
		return
	}

	var req usecase.UpdateLBRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		ErrorJSON(w, r, http.StatusBadRequest, "Malformed JSON", err.Error(), nil)
		return
	}

	lb, err := h.service.Update(r.Context(), id, req)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Load balancer not found", nil)
			return
		}
		if errors.Is(err, domain.ErrInvalidStateTransition) || errors.Is(err, domain.ErrInvalidInput) {
			ErrorJSON(w, r, http.StatusUnprocessableEntity, "Update Rejected", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, lb)
}

// Delete handles DELETE /api/v1/loadbalancers/{id}
func (h *LBHandler) Delete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		ErrorJSON(w, r, http.StatusBadRequest, "Missing ID", "LoadBalancer ID is required", nil)
		return
	}

	if err := h.service.Delete(r.Context(), id); err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Load balancer not found", nil)
			return
		}
		if errors.Is(err, domain.ErrInvalidStateTransition) {
			ErrorJSON(w, r, http.StatusConflict, "Cannot Delete", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Internal Server Error", err.Error(), nil)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// LiveStatus handles GET /api/v1/loadbalancers/{id}/status
func (h *LBHandler) LiveStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	lb, healthMap, err := h.service.GetLiveStatus(r.Context(), id)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", "Load balancer not found", nil)
			return
		}
		ErrorJSON(w, r, http.StatusInternalServerError, "Provider Query Failed", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, map[string]any{
		"load_balancer":  lb,
		"targets_health": healthMap,
	})
}

// AddTarget handles POST /api/v1/loadbalancers/{id}/target-groups/{tgId}/targets
func (h *LBHandler) AddTarget(w http.ResponseWriter, r *http.Request) {
	lbID := r.PathValue("id")
	tgID := r.PathValue("tgId")

	var target domain.Target
	if err := json.NewDecoder(r.Body).Decode(&target); err != nil {
		ErrorJSON(w, r, http.StatusBadRequest, "Malformed JSON", err.Error(), nil)
		return
	}

	lb, err := h.service.AddTarget(r.Context(), lbID, tgID, target)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Failed to Add Target", err.Error(), nil)
		return
	}

	JSON(w, http.StatusAccepted, lb)
}

// RemoveTarget handles DELETE /api/v1/loadbalancers/{id}/target-groups/{tgId}/targets/{targetId}
func (h *LBHandler) RemoveTarget(w http.ResponseWriter, r *http.Request) {
	lbID := r.PathValue("id")
	tgID := r.PathValue("tgId")
	targetID := r.PathValue("targetId")

	lb, err := h.service.RemoveTarget(r.Context(), lbID, tgID, targetID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			ErrorJSON(w, r, http.StatusNotFound, "Not Found", err.Error(), nil)
			return
		}
		ErrorJSON(w, r, http.StatusUnprocessableEntity, "Failed to Remove Target", err.Error(), nil)
		return
	}

	JSON(w, http.StatusOK, lb)
}
