package lbs

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "lbs"

// LBService is the business logic the load balancer endpoints call. *Service implements it.
type LBService interface {
	Create(ctx context.Context, scope tenant.Scope, req CreateRequest) (*LoadBalancer, error)
	Get(ctx context.Context, scope tenant.Scope, id string) (*LoadBalancer, error)
	List(ctx context.Context, scope tenant.Scope) ([]LoadBalancer, error)
	Delete(ctx context.Context, scope tenant.Scope, id string, deleteGroups []string) error
	SecurityGroups(ctx context.Context, scope tenant.Scope, id string) (*SecurityGroupsView, error)
	SetSecurityGroups(ctx context.Context, scope tenant.Scope, id string, req SecurityGroupsRequest) (*SecurityGroupsView, error)
	AttachSecurityGroup(ctx context.Context, scope tenant.Scope, id, sgID string) (*SecurityGroupsView, error)
	DetachSecurityGroup(ctx context.Context, scope tenant.Scope, id, sgID string) (*SecurityGroupsView, error)
}

// Handler serves the load balancer API. It runs behind tenant.Middleware, which supplies the
// project and region every call is limited to.
type Handler struct {
	svc LBService
}

func NewHandler(svc LBService) *Handler {
	return &Handler{svc: svc}
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	response.WriteAppMappedError(w, r, moduleName, err)
}

// scopeOf returns the request's project and region. tenant.Middleware always sets them; the
// check keeps a handler mounted without it from acting on an empty project.
func scopeOf(w http.ResponseWriter, r *http.Request) (tenant.Scope, bool) {
	scope, ok := tenant.FromContext(r.Context())
	if !ok {
		writeErr(w, r, apperror.New(http.StatusInternalServerError, "Request has no project scope", apperror.CodeInternal))
	}
	return scope, ok
}

// RequireLB loads the {lb_id} of the path within the request's project and region and stores
// it for the handlers below (tenant.LBFrom). A load balancer of another project is 404.
func (h *Handler) RequireLB(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope, ok := scopeOf(w, r)
		if !ok {
			return
		}
		lb, err := h.svc.Get(r.Context(), scope, chi.URLParam(r, "lb_id"))
		if err != nil {
			writeErr(w, r, err)
			return
		}
		// A load balancer being deleted is read-only: its routes are about to cascade away and
		// a new config would go to a VM that is being torn down.
		if lb.State == StatePendingDelete && r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeErr(w, r, apperror.Conflict("load balancer is being deleted"))
			return
		}
		next.ServeHTTP(w, r.WithContext(tenant.WithLB(r.Context(), lb.ID)))
	})
}

// Create godoc
//
//	@Summary		Create a load balancer
//	@Description	Saves the load balancer as PENDING_CREATE, publishes its first config (no routes: every
//	@Description	host gets 404 until routes are added) and starts building its VM in the project. Poll
//	@Description	GET /api/v1/lbs/{lb_id} until the state is ACTIVE (floating_ip set) or ERROR (error set).
//	@Description	The VM gets the security_group_ids given or, with none, a default group made for it,
//	@Description	lb-<name> (HTTP, HTTPS and HTTP/3 in from anywhere). warnings in the response say if
//	@Description	the chosen groups leave TCP 80 or 443 closed.
//	@Tags			loadbalancers
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			body		body		CreateRequest							true	"Load balancer"
//	@Success		201			{object}	response.SuccessBody{data=LoadBalancer}	"Load balancer saved; VM being created"
//	@Failure		400			{object}	response.ErrorBody						"Missing project_id or region_id, or malformed JSON"
//	@Failure		409			{object}	response.ErrorBody						"Name already used in this project and region (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody						"Invalid input (VALIDATION_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs [post]
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req CreateRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	lb, err := h.svc.Create(r.Context(), scope, req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "Load balancer created", lb)
}

// List godoc
//
//	@Summary	List the load balancers of a project in a region
//	@Tags		loadbalancers
//	@Produce	json
//	@Param		project_id	query		string	true	"OpenStack project ID"
//	@Param		region_id	query		string	true	"Region ID"
//	@Success	200			{object}	LBListResponse
//	@Failure	400			{object}	response.ErrorBody	"Missing project_id or region_id"
//	@Security	BearerAuth
//	@Router		/api/v1/lbs [get]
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
	response.WriteOK(w, "Load balancers fetched", list, ListMeta{Count: len(list)})
}

// Get godoc
//
//	@Summary	Get a load balancer
//	@Tags		loadbalancers
//	@Produce	json
//	@Param		project_id	query		string									true	"OpenStack project ID"
//	@Param		region_id	query		string									true	"Region ID"
//	@Param		lb_id		path		string									true	"Load balancer ID"
//	@Success	200			{object}	response.SuccessBody{data=LoadBalancer}	"Load balancer fetched"
//	@Failure	404			{object}	response.ErrorBody						"Not found in this project and region (NOT_FOUND)"
//	@Security	BearerAuth
//	@Router		/api/v1/lbs/{lb_id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	lb, err := h.svc.Get(r.Context(), scope, chi.URLParam(r, "lb_id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Load balancer fetched", lb, nil)
}

// Delete godoc
//
//	@Summary		Delete a load balancer
//	@Description	Marks the load balancer PENDING_DELETE. Its VM, port and floating IP are deleted in the
//	@Description	background, then the security groups listed in delete_security_group_ids (none by default),
//	@Description	then the load balancer with its routes, revisions and pod status. Each listed group must be
//	@Description	on the load balancer and used by nothing else; otherwise nothing is deleted (422 / 409).
//	@Tags			loadbalancers
//	@Produce		json
//	@Param			project_id				query		string					true	"OpenStack project ID"
//	@Param			region_id				query		string					true	"Region ID"
//	@Param			lb_id					path		string					true	"Load balancer ID"
//	@Param			delete_security_group_ids	query		string					false	"Comma-separated IDs of the load balancer's security groups to delete with it"
//	@Success		202			{object}	response.SuccessBody	"Load balancer being deleted"
//	@Failure		404			{object}	response.ErrorBody		"Not found in this project and region (NOT_FOUND)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id} [delete]
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var deleteGroups []string
	for _, id := range strings.Split(r.URL.Query().Get("delete_security_group_ids"), ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if !tenant.ValidID(id) {
			writeErr(w, r, apperror.Validation("invalid input data: delete_security_group_ids must be security group IDs separated by commas"))
			return
		}
		deleteGroups = append(deleteGroups, id)
	}
	if err := h.svc.Delete(r.Context(), scope, chi.URLParam(r, "lb_id"), deleteGroups); err != nil {
		writeErr(w, r, err)
		return
	}
	response.Write(w, http.StatusAccepted, "Load balancer is being deleted", nil, nil)
}
