package networks

import (
	"context"
	"net/http"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "networks"

// Lister is what the handler calls. *Service implements it.
type Lister interface {
	List(ctx context.Context, scope tenant.Scope) ([]cloud.Network, error)
}

// Handler serves GET /api/v1/networks.
type Handler struct {
	svc Lister
}

func NewHandler(svc Lister) *Handler {
	return &Handler{svc: svc}
}

// ListMeta is the meta block of the list response.
type ListMeta struct {
	Count int `json:"count"`
}

// List godoc
//
//	@Summary		List networks a new load balancer can use
//	@Description	The project's own and shared networks with a subnet (never external ones or another
//	@Description	project's). The console offers these when creating a load balancer; POST /api/v1/lbs
//	@Description	checks the chosen network_id again, so this list is a convenience, not the guard.
//	@Tags			networks
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Success		200			{object}	ListResponse
//	@Failure		400			{object}	response.ErrorBody	"Missing project_id or region_id"
//	@Failure		422			{object}	response.ErrorBody	"Region not served (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody	"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/networks [get]
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	scope, ok := tenant.FromContext(r.Context())
	if !ok {
		response.WriteAppMappedError(w, r, moduleName, apperror.New(http.StatusInternalServerError, "Request has no project scope", apperror.CodeInternal))
		return
	}
	nets, err := h.svc.List(r.Context(), scope)
	if err != nil {
		response.WriteAppMappedError(w, r, moduleName, err)
		return
	}
	response.WriteOK(w, "Networks fetched", nets, ListMeta{Count: len(nets)})
}

// ListResponse is the body of GET /api/v1/networks, for the Swagger docs.
type ListResponse struct {
	Success bool            `json:"success" example:"true"`
	Message string          `json:"message" example:"Networks fetched"`
	Data    []cloud.Network `json:"data"`
	Meta    ListMeta        `json:"meta"`
}
