package wafpolicies

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
)

const moduleName = "wafpolicies"

// PolicyService is what the handler calls. *Service implements it.
type PolicyService interface {
	List(ctx context.Context, scope tenant.Scope) ([]Policy, error)
	Get(ctx context.Context, scope tenant.Scope, id string) (*Policy, error)
	Create(ctx context.Context, scope tenant.Scope, req Request) (*Policy, error)
	Update(ctx context.Context, scope tenant.Scope, id string, req Request) (*Policy, error)
	Delete(ctx context.Context, scope tenant.Scope, id string) error
}

// Handler serves /api/v1/waf-policies.
type Handler struct {
	svc PolicyService
}

func NewHandler(svc PolicyService) *Handler {
	return &Handler{svc: svc}
}

// MountRoutes registers the WAF policy endpoints (under /api/v1). A nil handler mounts nothing.
func MountRoutes(r chi.Router, h *Handler) {
	if h == nil {
		return
	}
	r.Route("/waf-policies", func(r chi.Router) {
		r.Use(tenant.Middleware)
		r.Get("/", h.List)
		r.Post("/", h.Create)
		r.Get("/client-ip", h.ClientIP)
		r.Get("/crs-rules", h.CRSRules)
		r.Get("/{waf_id}", h.Get)
		r.Put("/{waf_id}", h.Update)
		r.Delete("/{waf_id}", h.Delete)
	})
}

// ListMeta is the meta block of list responses.
type ListMeta struct {
	Count int `json:"count"`
}

// ListResponse is the body of GET /api/v1/waf-policies, for the Swagger docs.
type ListResponse struct {
	Success bool     `json:"success" example:"true"`
	Message string   `json:"message" example:"WAF policies fetched"`
	Data    []Policy `json:"data"`
	Meta    ListMeta `json:"meta"`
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
//	@Summary		List the project's WAF policies
//	@Description	Each with the routes (of any load balancer in the project) that use it.
//	@Tags			waf-policies
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Success		200			{object}	ListResponse
//	@Failure		400			{object}	response.ErrorBody	"Missing project_id or region_id"
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies [get]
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
	response.WriteOK(w, "WAF policies fetched", list, ListMeta{Count: len(list)})
}

// Create godoc
//
//	@Summary		Create a WAF policy
//	@Description	Routes of any load balancer in the project can use it (a route without one has no WAF).
//	@Description	The rules are loaded the way a data-plane pod would load them before the policy is saved.
//	@Tags			waf-policies
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string								true	"OpenStack project ID"
//	@Param			region_id	query		string								true	"Region ID"
//	@Param			body		body		Request								true	"WAF policy"
//	@Success		201			{object}	response.SuccessBody{data=Policy}	"WAF policy created"
//	@Failure		400			{object}	response.ErrorBody					"Missing project_id or region_id, or malformed JSON"
//	@Failure		409			{object}	response.ErrorBody					"Name already used in the project (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody					"Invalid input, mode off (create in block or detect, pause later), or rules that do not load (VALIDATION_ERROR)"
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies [post]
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
	p, err := h.svc.Create(r.Context(), scope, req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteCreated(w, "WAF policy created", p)
}

// Get godoc
//
//	@Summary	Get a WAF policy
//	@Tags		waf-policies
//	@Produce	json
//	@Param		project_id	query		string								true	"OpenStack project ID"
//	@Param		region_id	query		string								true	"Region ID"
//	@Param		waf_id		path		string								true	"WAF policy ID"
//	@Success	200			{object}	response.SuccessBody{data=Policy}	"WAF policy fetched"
//	@Failure	404			{object}	response.ErrorBody					"Not found in the project (NOT_FOUND)"
//	@Security	BearerAuth
//	@Router		/api/v1/waf-policies/{waf_id} [get]
func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	p, err := h.svc.Get(r.Context(), scope, chi.URLParam(r, "waf_id"))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "WAF policy fetched", p, nil)
}

// Update godoc
//
//	@Summary		Replace a WAF policy's settings
//	@Description	Publishes a new config to every load balancer that uses the policy, in one
//	@Description	transaction: if any config is rejected, nothing changes.
//	@Tags			waf-policies
//	@Accept			json
//	@Produce		json
//	@Param			project_id	query		string								true	"OpenStack project ID"
//	@Param			region_id	query		string								true	"Region ID"
//	@Param			waf_id		path		string								true	"WAF policy ID"
//	@Param			body		body		Request								true	"WAF policy"
//	@Success		200			{object}	response.SuccessBody{data=Policy}	"WAF policy updated"
//	@Failure		404			{object}	response.ErrorBody					"Not found in the project (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody					"Name already used in the project (CONFLICT)"
//	@Failure		422			{object}	response.ErrorBody					"Invalid input (VALIDATION_ERROR) or a config would not load (CONFIG_REJECTED)"
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies/{waf_id} [put]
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
	p, err := h.svc.Update(r.Context(), scope, chi.URLParam(r, "waf_id"), req)
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "WAF policy updated", p, nil)
}

// ClientIPResponse is the data of GET /api/v1/waf-policies/client-ip.
type ClientIPResponse struct {
	IP string `json:"ip" example:"198.51.100.20"`
}

// ClientIP godoc
//
//	@Summary		The caller's IP address, as the controller sees it
//	@Description	For the console's "Add my IP" button and its warning when an allow list would
//	@Description	shut the user out. The first X-Forwarded-For hop when a proxy sets one, otherwise
//	@Description	the connection's address. A hint only: it never grants access.
//	@Tags			waf-policies
//	@Produce		json
//	@Param			project_id	query		string											true	"OpenStack project ID"
//	@Param			region_id	query		string											true	"Region ID"
//	@Success		200			{object}	response.SuccessBody{data=ClientIPResponse}	"Client IP"
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies/client-ip [get]
func (h *Handler) ClientIP(w http.ResponseWriter, r *http.Request) {
	response.WriteOK(w, "Client IP", ClientIPResponse{IP: clientIP(r)}, nil)
}

// clientIP is the first X-Forwarded-For hop, else X-Real-IP, else the connection's address;
// "" when none is an IP.
func clientIP(r *http.Request) string {
	candidates := []string{}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		candidates = append(candidates, strings.TrimSpace(strings.Split(xff, ",")[0]))
	}
	candidates = append(candidates, strings.TrimSpace(r.Header.Get("X-Real-IP")))
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		candidates = append(candidates, host)
	}
	for _, c := range candidates {
		if a, err := netip.ParseAddr(c); err == nil {
			return a.Unmap().WithZone("").String()
		}
	}
	return ""
}

// CRSRulesResponse is the body of GET /api/v1/waf-policies/crs-rules, for the Swagger docs.
type CRSRulesResponse struct {
	Success bool          `json:"success" example:"true"`
	Message string        `json:"message" example:"Core Rule Set rules"`
	Data    []CRSRuleInfo `json:"data"`
	Meta    ListMeta      `json:"meta"`
}

// CRSRules godoc
//
//	@Summary		The Core Rule Set's detection rules
//	@Description	Every rule an exclusion can name, with its message, category and paranoia level,
//	@Description	for the console's rule picker.
//	@Tags			waf-policies
//	@Produce		json
//	@Param			project_id	query		string	true	"OpenStack project ID"
//	@Param			region_id	query		string	true	"Region ID"
//	@Success		200			{object}	CRSRulesResponse
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies/crs-rules [get]
func (h *Handler) CRSRules(w http.ResponseWriter, r *http.Request) {
	list := CRSRules()
	response.WriteOK(w, "Core Rule Set rules", list, ListMeta{Count: len(list)})
}

// Delete godoc
//
//	@Summary		Delete a WAF policy
//	@Description	Refused (409, with used_by in details) while a route uses it.
//	@Tags			waf-policies
//	@Produce		json
//	@Param			project_id	query		string					true	"OpenStack project ID"
//	@Param			region_id	query		string					true	"Region ID"
//	@Param			waf_id		path		string					true	"WAF policy ID"
//	@Success		200			{object}	response.SuccessBody	"WAF policy deleted"
//	@Failure		404			{object}	response.ErrorBody		"Not found in the project (NOT_FOUND)"
//	@Failure		409			{object}	response.ErrorBody		"A route still uses it (CONFLICT)"
//	@Security		BearerAuth
//	@Router			/api/v1/waf-policies/{waf_id} [delete]
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	scope, ok := scopeOf(w, r)
	if !ok {
		return
	}
	if err := h.svc.Delete(r.Context(), scope, chi.URLParam(r, "waf_id")); err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "WAF policy deleted", nil, nil)
}
