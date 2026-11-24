package securitygroups

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "securitygroups"

// SGService is what the handler calls. *Service implements it.
type SGService interface {
	List(ctx context.Context, scope tenant.Scope) ([]cloud.SecurityGroup, error)
	Create(ctx context.Context, scope tenant.Scope, req CreateRequest) (*cloud.SecurityGroup, error)
	Get(ctx context.Context, scope tenant.Scope, groupID string) (*GroupDetail, error)
	AddRule(ctx context.Context, scope tenant.Scope, groupID string, req RuleRequest) (*AddRulesResult, error)
	DeleteRule(ctx context.Context, scope tenant.Scope, groupID, ruleID string) error
}

// Handler serves /api/v1/security-groups.
type Handler struct {
	svc SGService
}

func NewHandler(svc SGService) *Handler {
	return &Handler{svc: svc}
}

// MountRoutes registers the security group endpoints (under /api/v1). A nil handler mounts nothing.
func MountRoutes(r chi.Router, h *Handler) {
	if h == nil {
		return
	}
	r.Route("/security-groups", func(r chi.Router) {
		r.Use(tenant.Middleware)
		r.Get("/", h.List)
		r.Post("/", h.Create)
		r.Get("/{sg_id}", h.Get)
		r.Post("/{sg_id}/rules", h.AddRule)
		r.Delete("/{sg_id}/rules/{rule_id}", h.DeleteRule)
	})
}

// ListMeta is the meta block of the list response.
type ListMeta struct {
	Count int `json:"count"`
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
//	@Summary		List the project's security groups
//	@Description	The project's own security groups with all their rules, in and out.
//	@Tags			security-groups
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Success		200			{object}	ListResponse
//	@Failure		400			{object}	response.ErrorBody	"Missing project_id or region_id"
//	@Failure		422			{object}	response.ErrorBody	"Region not served (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody	"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/security-groups [get]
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
	response.WriteOK(w, "Security groups fetched", list, ListMeta{Count: len(list)})
}

// Create godoc
//
//	@Summary		Create a security group
//	@Description	Creates a security group with the given rules in the project, to pass in
//	@Description	security_group_ids of POST /api/v1/lbs or PUT /api/v1/lbs/{lb_id}/security-groups.
//	@Description	Outbound traffic is allowed too (Neutron adds that to every new group). A rule
//	@Description	without remote_ip_prefix applies to anywhere (IPv4 and IPv6).
//	@Tags			security-groups
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Param			body		body		CreateRequest									true	"Security group"
//	@Success		201			{object}	response.SuccessBody{data=cloud.SecurityGroup}	"Security group created"
//	@Failure		400			{object}	response.ErrorBody								"Missing project_id or region_id, or malformed JSON"
//	@Failure		422			{object}	response.ErrorBody								"Invalid input, or refused by OpenStack (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody								"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/security-groups [post]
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
	g, err := h.svc.Create(r.Context(), scope, req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "Security group created", g)
}

// Get godoc
//
//	@Summary		Get a security group
//	@Description	One of the project's security groups with its rules and the ports (servers) that use it.
//	@Tags			security-groups
//	@Produce		json
//	@Param			project_id	query		string									true	"OpenStack project ID"
//	@Param			region_id	query		string									true	"Region ID"
//	@Param			sg_id		path		string									true	"Security group ID"
//	@Success		200			{object}	response.SuccessBody{data=GroupDetail}	"Security group fetched"
//	@Failure		404			{object}	response.ErrorBody						"Not one of the project's groups (NOT_FOUND)"
//	@Failure		502			{object}	response.ErrorBody						"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/security-groups/{sg_id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	g, err := h.svc.Get(r.Context(), scope, chi.URLParam(r, "sg_id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Security group fetched", g, nil)
}

// AddRule godoc
//
//	@Summary		Add a rule to a security group
//	@Description	Makes sure the rule is in one of the project's security groups; it applies at once to
//	@Description	every load balancer (and other VM) using the group. A rule without remote_ip_prefix is
//	@Description	two, for IPv4 and IPv6 anywhere. Idempotent and all or nothing: rules the group already
//	@Description	has are listed in existing (not an error); if one rule fails, none is added.
//	@Tags			security-groups
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string												true	"OpenStack project ID"
//	@Param			region_id	query		string												true	"Region ID"
//	@Param			sg_id		path		string												true	"Security group ID"
//	@Param			body		body		RuleRequest											true	"Rule"
//	@Success		201			{object}	response.SuccessBody{data=AddRulesResult}	"Rule added, or already there"
//	@Failure		404			{object}	response.ErrorBody							"Group not in the project (NOT_FOUND)"
//	@Failure		422			{object}	response.ErrorBody							"Invalid rule, or refused by OpenStack (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody									"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/security-groups/{sg_id}/rules [post]
func (h *Handler) AddRule(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	var req RuleRequest
	if err := response.DecodeJSON(w, r, &req); err != nil {
		writeErr(w, r, err)
		return
	}
	res, err := h.svc.AddRule(r.Context(), scope, chi.URLParam(r, "sg_id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	msg := "Rule added"
	if len(res.Added) == 0 {
		msg = "Rule already in the group; nothing changed"
	}
	response.WriteCreated(w, msg, res)
}

// DeleteRule godoc
//
//	@Summary		Delete a rule of a security group
//	@Description	Removes a rule from one of the project's security groups; it applies at once.
//	@Description	Idempotent: a rule that is already gone is a success.
//	@Tags			security-groups
//	@Produce		json
//	@Param			project_id	query		string					true	"OpenStack project ID"
//	@Param			region_id	query		string					true	"Region ID"
//	@Param			sg_id		path		string					true	"Security group ID"
//	@Param			rule_id		path		string					true	"Rule ID"
//	@Success		200			{object}	response.SuccessBody	"Rule deleted"
//	@Failure		404			{object}	response.ErrorBody		"Group not in the project (NOT_FOUND)"
//	@Failure		422			{object}	response.ErrorBody		"The rule belongs to another group (VALIDATION_ERROR)"
//	@Failure		502			{object}	response.ErrorBody		"OpenStack call failed (CLOUD_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/security-groups/{sg_id}/rules/{rule_id} [delete]
func (h *Handler) DeleteRule(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteRule(r.Context(), scope, chi.URLParam(r, "sg_id"), chi.URLParam(r, "rule_id")); err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Rule deleted", nil, nil)
}

// ListResponse is the body of GET /api/v1/security-groups, for the Swagger docs.
type ListResponse struct {
	Success bool                  `json:"success" example:"true"`
	Message string                `json:"message" example:"Security groups fetched"`
	Data    []cloud.SecurityGroup `json:"data"`
	Meta    ListMeta              `json:"meta"`
}
