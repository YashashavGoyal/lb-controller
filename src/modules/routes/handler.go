package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/http/response"
)

const moduleName = "routes"

// RouteService is the business logic the route endpoints call. *Service implements it.
type RouteService interface {
	CreateRoute(ctx context.Context, req CreateRouteRequest) (*CaddyRoute, error)
	UpdateRoute(ctx context.Context, id string, req CreateRouteRequest) (*CaddyRoute, error)
	PatchRoute(ctx context.Context, id string, req PatchRouteRequest) (*CaddyRoute, error)
	GetRoute(ctx context.Context, id string) (*CaddyRoute, error)
	ListRoutes(ctx context.Context) ([]CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
	PreviewCaddyConfig(ctx context.Context) ([]byte, error)
	ListRevisions(ctx context.Context, limit int) ([]ConfigRevision, error)
}

// Handler serves the route and revision API. It only decodes requests, calls the service
// and writes responses.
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

// CreateRoute godoc
//
//	@Summary	Create a route and publish a new config revision
//	@Tags		routes
//	@Accept		json
//	@Produce	json
//	@Param		body	body		CreateRouteRequest	true	"Route"
//	@Success	201		{object}	response.SuccessBody{data=CaddyRoute}
//	@Failure	400		{object}	response.ErrorBody
//	@Failure	409		{object}	response.ErrorBody
//	@Failure	422		{object}	response.ErrorBody
//	@Router		/api/v1/routes [post]
func (h *Handler) CreateRoute(w http.ResponseWriter, r *http.Request) {
	var req CreateRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.CreateRoute(r.Context(), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "Route created", route)
}

// UpdateRoute godoc
//
//	@Summary	Replace a route and publish a new config revision
//	@Tags		routes
//	@Accept		json
//	@Produce	json
//	@Param		id		path		string				true	"Route ID"
//	@Param		body	body		CreateRouteRequest	true	"Route"
//	@Success	200		{object}	response.SuccessBody{data=CaddyRoute}
//	@Failure	404		{object}	response.ErrorBody
//	@Failure	409		{object}	response.ErrorBody
//	@Failure	422		{object}	response.ErrorBody
//	@Router		/api/v1/routes/{id} [put]
func (h *Handler) UpdateRoute(w http.ResponseWriter, r *http.Request) {
	var req CreateRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.UpdateRoute(r.Context(), chi.URLParam(r, "id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route updated", route, nil)
}

// PatchRoute godoc
//
//	@Summary	Change some fields of a route and publish a new config revision
//	@Tags		routes
//	@Accept		json
//	@Produce	json
//	@Param		id		path		string				true	"Route ID"
//	@Param		body	body		PatchRouteRequest	true	"Fields to change"
//	@Success	200		{object}	response.SuccessBody{data=CaddyRoute}
//	@Failure	404		{object}	response.ErrorBody
//	@Failure	409		{object}	response.ErrorBody
//	@Failure	422		{object}	response.ErrorBody
//	@Router		/api/v1/routes/{id} [patch]
func (h *Handler) PatchRoute(w http.ResponseWriter, r *http.Request) {
	var req PatchRouteRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	route, err := h.svc.PatchRoute(r.Context(), chi.URLParam(r, "id"), req)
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
//	@Success	200	{object}	response.SuccessBody{data=[]CaddyRoute,meta=ListMeta}
//	@Router		/api/v1/routes [get]
func (h *Handler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.svc.ListRoutes(r.Context())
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
//	@Param		id	path		string	true	"Route ID"
//	@Success	200	{object}	response.SuccessBody{data=CaddyRoute}
//	@Failure	404	{object}	response.ErrorBody
//	@Router		/api/v1/routes/{id} [get]
func (h *Handler) GetRoute(w http.ResponseWriter, r *http.Request) {
	route, err := h.svc.GetRoute(r.Context(), chi.URLParam(r, "id"))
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
//	@Param		id	path		string	true	"Route ID"
//	@Success	200	{object}	response.SuccessBody
//	@Failure	404	{object}	response.ErrorBody
//	@Failure	422	{object}	response.ErrorBody
//	@Router		/api/v1/routes/{id} [delete]
func (h *Handler) DeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.DeleteRoute(r.Context(), chi.URLParam(r, "id")); err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Route deleted", nil, nil)
}

// Preview godoc
//
//	@Summary	Show the compiled Caddy config pods should be running
//	@Tags		routes
//	@Produce	json
//	@Success	200	{object}	response.SuccessBody{data=object}
//	@Failure	404	{object}	response.ErrorBody
//	@Router		/api/v1/routes/preview [get]
func (h *Handler) Preview(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.PreviewCaddyConfig(r.Context())
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Config preview fetched", json.RawMessage(cfg), nil)
}

// ListRevisions godoc
//
//	@Summary	List recent config revisions, newest first
//	@Tags		revisions
//	@Produce	json
//	@Param		limit	query		int	false	"Max revisions (1-200, default 50)"
//	@Success	200		{object}	response.SuccessBody{data=[]ConfigRevision,meta=ListMeta}
//	@Router		/api/v1/revisions [get]
func (h *Handler) ListRevisions(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	revs, err := h.svc.ListRevisions(r.Context(), limit)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Revisions fetched", revs, ListMeta{Count: len(revs)})
}
