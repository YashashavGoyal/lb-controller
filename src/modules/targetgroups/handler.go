package targetgroups

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "targetgroups"

// TGService is what the handler calls. *Service implements it.
type TGService interface {
	List(ctx context.Context, scope tenant.Scope) ([]TargetGroup, error)
	Get(ctx context.Context, scope tenant.Scope, id string) (*TargetGroup, error)
	Create(ctx context.Context, scope tenant.Scope, req Request) (*TargetGroup, error)
	Update(ctx context.Context, scope tenant.Scope, id string, req Request) (*TargetGroup, error)
	Delete(ctx context.Context, scope tenant.Scope, id string) error
	Servers(ctx context.Context, scope tenant.Scope, networkID string) ([]cloud.Server, error)
}

// Handler serves /api/v1/target-groups and /api/v1/servers.
type Handler struct {
	svc TGService
}

func NewHandler(svc TGService) *Handler {
	return &Handler{svc: svc}
}

// MountRoutes registers the target group endpoints (under /api/v1). A nil handler mounts nothing.
func MountRoutes(r chi.Router, h *Handler) {
	if h == nil {
		return
	}
	r.Route("/target-groups", func(r chi.Router) {
		r.Use(tenant.Middleware)
		r.Get("/", h.List)
		r.Post("/", h.Create)
		r.Get("/{tg_id}", h.Get)
		r.Put("/{tg_id}", h.Update)
		r.Delete("/{tg_id}", h.Delete)
	})
	r.With(tenant.Middleware).Get("/servers", h.Servers)
}

// ListMeta is the meta block of list responses.
type ListMeta struct {
	Count int `json:"count"`
}

// ListResponse is the body of GET /api/v1/target-groups, for the Swagger docs.
type ListResponse struct {
	Success bool          `json:"success" example:"true"`
	Message string        `json:"message" example:"Target groups fetched"`
	Data    []TargetGroup `json:"data"`
	Meta    ListMeta      `json:"meta"`
}

// ServerListResponse is the body of GET /api/v1/servers, for the Swagger docs.
type ServerListResponse struct {
	Success bool           `json:"success" example:"true"`
	Message string         `json:"message" example:"Servers fetched"`
	Data    []cloud.Server `json:"data"`
	Meta    ListMeta       `json:"meta"`
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	response.WriteAppMappedError(w, r, moduleName, err)
}

func scopeOf(w http.ResponseWriter, r *http.Request) (tenant.Scope, bool) {
	scope, ok := tenant.FromContext(r.Context())
	if !ok {
		writeErr(w, r, apperror.New(http.StatusInternalServerError, "Request has no project scope", apperror.CodeInternal))
	}
	return scope, ok
}

// List godoc
//
//	@Summary		List the project's target groups
//	@Description	Each with its targets and the routes (of any load balancer in the project) that forward to it.
//	@Tags			target-groups
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Success		200			{object}	ListResponse
//	@Failure		400			{object}	response.ErrorBody	"Missing project_id or region_id"
//	@Security		BearerAuth
//	@Router			/api/v1/target-groups [get]
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := h.svc.List(r.Context(), scope)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Target groups fetched", list, ListMeta{Count: len(list)})
}

// Create godoc
//
//	@Summary		Create a target group
//	@Description	Protocol, port, network, algorithm and health check are set once for all targets.
//	@Description	A target is a VM of the project (server_id, resolved to its IP on the network) or a raw ip.
//	@Description	Loopback, link-local (metadata), multicast and the LB VM's K3s networks are refused.
//	@Tags			target-groups
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string										true	"OpenStack project ID"
//	@Param			region_id	query		string										true	"Region ID"
//	@Param			body		body		Request										true	"Target group"
//	@Success		201			{object}	response.SuccessBody{data=TargetGroup}		"Target group created"
//	@Failure		400			{object}	response.ErrorBody							"Missing project_id or region_id, or malformed JSON"
//	@Failure		409			{object}	response.ErrorBody							"Name already used in the project (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody							"Invalid input (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody							"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/target-groups [post]
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req Request
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	g, err := h.svc.Create(r.Context(), scope, req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "Target group created", g)
}

// Get godoc
//
//	@Summary	Get a target group
//	@Tags		target-groups
//	@Produce	json
//	@Param		project_id	query		string									true	"OpenStack project ID"
//	@Param		region_id	query		string									true	"Region ID"
//	@Param		tg_id		path		string									true	"Target group ID"
//	@Success	200			{object}	response.SuccessBody{data=TargetGroup}	"Target group fetched"
//	@Failure	404			{object}	response.ErrorBody						"Not found in the project (NOT_FOUND)"
//	@Security	BearerAuth
//	@Router		/api/v1/target-groups/{tg_id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	g, err := h.svc.Get(r.Context(), scope, chi.URLParam(r, "tg_id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Target group fetched", g, nil)
}

// Update godoc
//
//	@Summary		Replace a target group's settings and targets
//	@Description	Publishes a new config to every load balancer that uses the group, in one
//	@Description	transaction: if any config is rejected, nothing changes. network_id cannot change.
//	@Tags			target-groups
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			tg_id		path		string									true	"Target group ID"
//	@Param			body		body		Request									true	"Target group"
//	@Success		200			{object}	response.SuccessBody{data=TargetGroup}	"Target group updated"
//	@Failure		404			{object}	response.ErrorBody						"Not found in the project (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody						"Name already used in the project (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody						"Invalid input (VALIDATION_ERROR) or a config would not load (CONFIG_REJECTED)"
//	@Security		BearerAuth
//	@Router			/api/v1/target-groups/{tg_id} [put]
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req Request
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	g, err := h.svc.Update(r.Context(), scope, chi.URLParam(r, "tg_id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Target group updated", g, nil)
}

// Delete godoc
//
//	@Summary		Delete a target group
//	@Description	Refused (409, with used_by in details) while a route forwards to it.
//	@Tags			target-groups
//	@Produce		json
//	@Param			project_id	query		string				true	"OpenStack project ID"
//	@Param			region_id	query		string				true	"Region ID"
//	@Param			tg_id		path		string				true	"Target group ID"
//	@Success		200			{object}	response.SuccessBody	"Target group deleted"
//	@Failure		404			{object}	response.ErrorBody		"Not found in the project (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody		"A route still uses it (CONFLICT)"
//	@Security		BearerAuth
//	@Router			/api/v1/target-groups/{tg_id} [delete]
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), scope, chi.URLParam(r, "tg_id")); err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Target group deleted", nil, nil)
}

// Servers godoc
//
//	@Summary		List the project's VMs on a network
//	@Description	For picking targets: each VM with its IP on network_id. Load balancer VMs are left out.
//	@Tags			target-groups
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Param			network_id	query		string	true	"Network ID"
//	@Success		200			{object}	ServerListResponse
//	@Failure		422			{object}	response.ErrorBody	"Missing or unusable network (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody	"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/servers [get]
func (h *Handler) Servers(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	list, err := h.svc.Servers(r.Context(), scope, r.URL.Query().Get("network_id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Servers fetched", list, ListMeta{Count: len(list)})
}
