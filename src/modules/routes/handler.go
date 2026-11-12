package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "routes"

// RouteService is the business logic the route endpoints call. *Service implements it.
type RouteService interface {
	CreateRoute(ctx context.Context, lbID string, req CreateRouteRequest) (*CaddyRoute, error)
	UpdateRoute(ctx context.Context, lbID, id string, req CreateRouteRequest) (*CaddyRoute, error)
	PatchRoute(ctx context.Context, lbID, id string, req PatchRouteRequest) (*CaddyRoute, error)
	GetRoute(ctx context.Context, lbID, id string) (*CaddyRoute, error)
	ListRoutes(ctx context.Context, lbID string) ([]CaddyRoute, error)
	DeleteRoute(ctx context.Context, lbID, id string) error
	PreviewCaddyConfig(ctx context.Context, lbID string) ([]byte, error)
	ListRevisions(ctx context.Context, lbID string, limit int) ([]ConfigRevision, error)
}

// Handler serves the route and revision API of one load balancer. It is mounted under
// /lbs/{lb_id}, behind middleware that has already checked the load balancer belongs to the
// caller's project (tenant.LBFrom). It only decodes requests, calls the service and writes
// responses.
type Handler struct {
	svc RouteService
}

func NewHandler(svc RouteService) *Handler {
	return &Handler{svc: svc}
}

// ListMeta is the meta block of list responses.
type ListMeta struct {
	Count int `json:"count"`
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	response.WriteAppMappedError(w, r, moduleName, err)
}

// lbID returns the checked load balancer of the request.
func lbID(r *http.Request) string {
	return tenant.LBFrom(r.Context())
}

// CreateRoute godoc
//
//	@Summary		Create a route and publish a new config revision
//	@Description	Saves the route, compiles the full Caddy config, validates it with the same Caddy +
//	@Description	Coraza code the pods run, and publishes it as a new revision, all in one transaction.
//	@Description	A config that would not load in Caddy is rejected (CONFIG_REJECTED) and nothing is saved.
//	@Tags			routes
//	@Accept			json
//	@Produce		json
//	@Param			body		body		CreateRouteRequest						true	"Route"
//	@Success		201			{object}	response.SuccessBody{data=CaddyRoute}	"Route created"
//	@Failure		400			{object}	response.ErrorBody						"Malformed JSON (MALFORMED_JSON)"
//	@Failure		409			{object}	response.ErrorBody						"A route already serves one of these domains on the same port (CONFLICT)"
//	@Failure		413			{object}	response.ErrorBody						"Body larger than 1 MiB (PAYLOAD_TOO_LARGE)"
//	@Failure		422			{object}	response.ErrorBody						"Invalid input (VALIDATION_ERROR) or config would not load in Caddy (CONFIG_REJECTED)"
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			lb_id		path		string									true	"Load balancer ID"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/routes [post]
func (h *Handler) CreateRoute(w http.ResponseWriter, r *http.Request) {
	var req CreateRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.CreateRoute(r.Context(), lbID(r), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "Route created", route)
}

// UpdateRoute godoc
//
//	@Summary		Replace a route and publish a new config revision
//	@Description	Replaces every field. Omitted optional fields fall back to their defaults.
//	@Tags			routes
//	@Accept			json
//	@Produce		json
//	@Param			id			path		string									true	"Route ID"
//	@Param			body		body		CreateRouteRequest						true	"Route"
//	@Success		200			{object}	response.SuccessBody{data=CaddyRoute}	"Route updated"
//	@Failure		400			{object}	response.ErrorBody						"Malformed JSON (MALFORMED_JSON)"
//	@Failure		404			{object}	response.ErrorBody						"Route or load balancer not found (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody						"A route already serves one of these domains on the same port (CONFLICT)"
//	@Failure		413			{object}	response.ErrorBody						"Body larger than 1 MiB (PAYLOAD_TOO_LARGE)"
//	@Failure		422			{object}	response.ErrorBody						"Invalid input (VALIDATION_ERROR) or config would not load in Caddy (CONFIG_REJECTED)"
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			lb_id		path		string									true	"Load balancer ID"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/routes/{id} [put]
func (h *Handler) UpdateRoute(w http.ResponseWriter, r *http.Request) {
	var req CreateRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.UpdateRoute(r.Context(), lbID(r), chi.URLParam(r, "id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route updated", route, nil)
}

// PatchRoute godoc
//
//	@Summary		Change some fields of a route and publish a new config revision
//	@Description	Only fields present in the body change, including inside waf. For example
//	@Description	{"waf":{"engine_mode":"DetectionOnly"}} keeps enable_crs and custom_directives.
//	@Description	Sending "domains": [] turns the route into a catch-all.
//	@Tags			routes
//	@Accept			json
//	@Produce		json
//	@Param			id			path		string									true	"Route ID"
//	@Param			body		body		PatchRouteRequest						true	"Fields to change"
//	@Success		200			{object}	response.SuccessBody{data=CaddyRoute}	"Route updated"
//	@Failure		400			{object}	response.ErrorBody						"Malformed JSON (MALFORMED_JSON)"
//	@Failure		404			{object}	response.ErrorBody						"Route or load balancer not found (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody						"A route already serves one of these domains on the same port (CONFLICT)"
//	@Failure		413			{object}	response.ErrorBody						"Body larger than 1 MiB (PAYLOAD_TOO_LARGE)"
//	@Failure		422			{object}	response.ErrorBody						"Invalid input (VALIDATION_ERROR) or config would not load in Caddy (CONFIG_REJECTED)"
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			lb_id		path		string									true	"Load balancer ID"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/routes/{id} [patch]
func (h *Handler) PatchRoute(w http.ResponseWriter, r *http.Request) {
	var req PatchRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.PatchRoute(r.Context(), lbID(r), chi.URLParam(r, "id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route updated", route, nil)
}

// ListRoutes godoc
//
//	@Summary	List active routes
//	@Tags		routes
//	@Produce	json
//	@Success	200			{object}	RouteListResponse
//	@Param		project_id	query		string	true	"OpenStack project ID"
//	@Param		region_id	query		string	true	"Region ID"
//	@Param		lb_id		path		string	true	"Load balancer ID"
//	@Security	BearerAuth
//	@Router		/api/v1/lbs/{lb_id}/routes [get]
func (h *Handler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.svc.ListRoutes(r.Context(), lbID(r))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Routes fetched", routes, ListMeta{Count: len(routes)})
}

// GetRoute godoc
//
//	@Summary	Get a route
//	@Tags		routes
//	@Produce	json
//	@Param		id			path		string									true	"Route ID"
//	@Success	200			{object}	response.SuccessBody{data=CaddyRoute}	"Route fetched"
//	@Failure	404			{object}	response.ErrorBody						"Route not found (NOT_FOUND)"
//	@Param		project_id	query		string									true	"OpenStack project ID"
//	@Param		region_id	query		string									true	"Region ID"
//	@Param		lb_id		path		string									true	"Load balancer ID"
//	@Security	BearerAuth
//	@Router		/api/v1/lbs/{lb_id}/routes/{id} [get]
func (h *Handler) GetRoute(w http.ResponseWriter, r *http.Request) {
	route, err := h.svc.GetRoute(r.Context(), lbID(r), chi.URLParam(r, "id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route fetched", route, nil)
}

// DeleteRoute godoc
//
//	@Summary	Delete a route and publish a new config revision
//	@Tags		routes
//	@Produce	json
//	@Param		id			path		string					true	"Route ID"
//	@Success	200			{object}	response.SuccessBody	"Route deleted"
//	@Failure	404			{object}	response.ErrorBody		"Route not found (NOT_FOUND)"
//	@Failure	422			{object}	response.ErrorBody		"The config without this route would not load in Caddy (CONFIG_REJECTED)"
//	@Param		project_id	query		string					true	"OpenStack project ID"
//	@Param		region_id	query		string					true	"Region ID"
//	@Param		lb_id		path		string					true	"Load balancer ID"
//	@Security	BearerAuth
//	@Router		/api/v1/lbs/{lb_id}/routes/{id} [delete]
func (h *Handler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteRoute(r.Context(), lbID(r), chi.URLParam(r, "id")); err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route deleted", nil, nil)
}

// Preview godoc
//
//	@Summary		Show the compiled Caddy config pods should be running
//	@Description	Returns the newest published revision, which is what pods fetch, as data.
//	@Tags			routes
//	@Produce		json
//	@Success		200			{object}	PreviewResponse
//	@Failure		503			{object}	response.ErrorBody	"Nothing has been published yet (NO_CONFIG_PUBLISHED)"
//	@Param			project_id	query		string				true	"OpenStack project ID"
//	@Param			region_id	query		string				true	"Region ID"
//	@Param			lb_id		path		string				true	"Load balancer ID"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/preview [get]
func (h *Handler) Preview(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.PreviewCaddyConfig(r.Context(), lbID(r))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Config preview fetched", json.RawMessage(cfg), nil)
}

// ListRevisions godoc
//
//	@Summary		List recent config revisions, newest first
//	@Description	One revision per successful create, update, patch or delete, plus startup republishes.
//	@Tags			revisions
//	@Produce		json
//	@Param			limit		query		int	false	"Max revisions"	minimum(1)	maximum(200)	default(50)
//	@Success		200			{object}	RevisionListResponse
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Param			lb_id		path		string	true	"Load balancer ID"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/revisions [get]
func (h *Handler) ListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := h.svc.ListRevisions(r.Context(), lbID(r), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Revisions fetched", revs, ListMeta{Count: len(revs)})
}
