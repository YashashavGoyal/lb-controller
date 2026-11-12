package dataplane

import (
	"compress/gzip"
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/routes"
)

const moduleName = "dataplane"

// DataPlaneService is the business logic the data-plane endpoints call. *Service implements it.
type DataPlaneService interface {
	Config(ctx context.Context, lbID, podName string, runningRevision int64, remoteAddr string) (*routes.ConfigRevision, error)
	Rollout(ctx context.Context, lbID string) (*Rollout, error)
}

// Handler serves config to the Caddy pods and rollout status to the dashboard.
type Handler struct {
	svc DataPlaneService
}

func NewHandler(svc DataPlaneService) *Handler {
	return &Handler{svc: svc}
}

func writeErr(w http.ResponseWriter, r *http.Request, err error) {
	response.WriteAppMappedError(w, r, moduleName, err)
}

// Config godoc
//
//	@Summary		Config for a Caddy pod
//	@Description	Caddy's http config loader calls this every poll interval. Returns the newest published
//	@Description	revision of the pod's load balancer (X-LB-ID; "default" when absent) as raw Caddy JSON
//	@Description	(no envelope), gzipped if the pod accepts it; Caddy skips
//	@Description	the reload when the body has not changed. Errors use the standard error envelope.
//	@Description	Authenticated with DATAPLANE_TOKEN as the bearer token.
//	@Tags			dataplane
//	@Produce		json
//	@Param			X-Config-Revision	header		int					false	"Revision the pod is running now (0 for the bootstrap config)"
//	@Param			X-Pod-Name			header		string				false	"Pod name"
//	@Param			X-LB-ID				header		string				false	"Load balancer the pod serves (default: \"default\")"
//	@Success		200					{object}	object				"Caddy JSON config of the newest revision"
//	@Failure		401					{object}	response.ErrorBody	"Missing or wrong data-plane token (UNAUTHORIZED)"
//	@Failure		503					{object}	response.ErrorBody	"No revision published yet, or unknown load balancer (NO_CONFIG_PUBLISHED); the pod keeps its current config"
//	@Security		BearerAuth
//	@Router			/api/v1/dataplane/config [get]
func (h *Handler) Config(w http.ResponseWriter, r *http.Request) {
	running, _ := strconv.ParseInt(r.Header.Get(caddy.RevisionHeader), 10, 64)
	rev, err := h.svc.Config(r.Context(), r.Header.Get(caddy.LBIDHeader), r.Header.Get(caddy.PodNameHeader), running, r.RemoteAddr)
	if err != nil {
		writeErr(w, r, err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(caddy.RevisionHeader, strconv.FormatInt(rev.RevisionNumber, 10))
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		_, _ = w.Write([]byte(rev.CompiledJSON))
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	gz := gzip.NewWriter(w)
	_, _ = gz.Write([]byte(rev.CompiledJSON))
	_ = gz.Close()
}

// Pods godoc
//
//	@Summary		Rollout state of a load balancer's data-plane pods
//	@Description	Pods seen in the last hour. A pod is stale when it has not fetched for 3 poll intervals.
//	@Tags			dataplane
//	@Produce		json
//	@Param			project_id	query		string								true	"OpenStack project ID"
//	@Param			region_id	query		string								true	"Region ID"
//	@Param			lb_id		path		string								true	"Load balancer ID"
//	@Success		200			{object}	response.SuccessBody{data=Rollout}	"Pod status fetched"
//	@Failure		503			{object}	response.ErrorBody					"Current revision cannot be read (SERVICE_UNAVAILABLE)"
//	@Security		BearerAuth
//	@Router			/api/v1/lbs/{lb_id}/pods [get]
func (h *Handler) Pods(w http.ResponseWriter, r *http.Request) {
	rollout, err := h.svc.Rollout(r.Context(), tenant.LBFrom(r.Context()))
	if err != nil {
		writeErr(w, r, err)
		return
	}
	response.WriteOK(w, "Pod status fetched", rollout, nil)
}
