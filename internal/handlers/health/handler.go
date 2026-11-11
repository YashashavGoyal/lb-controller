// Package health serves liveness, readiness, Prometheus metrics and ping.
package health

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/src/modules/dataplane"
)

const readinessTimeout = 3 * time.Second

var startTime = time.Now().UTC()

// Pinger reports whether the database is reachable.
type Pinger interface {
	Ping(ctx context.Context) error
}

// PodLister returns the data-plane pods with their rollout state.
type PodLister interface {
	Pods(ctx context.Context) ([]dataplane.PodStatus, error)
}

// RequestCounter reports how many HTTP requests the server has handled.
type RequestCounter interface {
	Total() uint64
}

// Deps are the handler's optional dependencies; a nil field skips what depends on it.
type Deps struct {
	DB              Pinger
	CurrentRevision func() int64 // newest revision this instance holds in memory; 0 before the first
	Pods            PodLister
	Requests        RequestCounter
}

type Handler struct {
	d Deps
}

func NewHandler(d Deps) *Handler {
	return &Handler{d: d}
}

// MountRoutes registers the probe endpoints at the root of r.
func MountRoutes(r chi.Router, h *Handler) {
	if h == nil {
		return
	}
	r.Get("/healthz", h.Liveness)
	r.Get("/readyz", h.Readiness)
	r.Get("/metrics", h.Metrics)
	r.Get("/ping", h.Ping)
}

// Status is the data of the liveness and readiness responses.
type Status struct {
	Status          string `json:"status" enums:"UP,READY,NOT_READY"`
	Uptime          string `json:"uptime,omitempty"`
	CurrentRevision int64  `json:"current_revision,omitempty"`
	Error           string `json:"error,omitempty"`
	Timestamp       string `json:"timestamp"`
}

// Liveness godoc
//
//	@Summary	Liveness probe
//	@Tags		health
//	@Produce	json
//	@Success	200	{object}	response.SuccessBody{data=Status}
//	@Router		/healthz [get]
func (h *Handler) Liveness(w http.ResponseWriter, r *http.Request) {
	response.WriteOK(w, "Service is alive", Status{
		Status:    "UP",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}, nil)
}

// Readiness godoc
//
//	@Summary	Readiness probe: 503 unless the database is reachable
//	@Tags		health
//	@Produce	json
//	@Success	200	{object}	response.SuccessBody{data=Status}
//	@Failure	503	{object}	NotReadyResponse	"Database unreachable (SERVICE_UNAVAILABLE)"
//	@Router		/readyz [get]
func (h *Handler) Readiness(w http.ResponseWriter, r *http.Request) {
	st := Status{
		Status:    "READY",
		Uptime:    time.Since(startTime).String(),
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	if h.d.CurrentRevision != nil {
		st.CurrentRevision = h.d.CurrentRevision()
	}
	if h.d.DB != nil {
		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()
		if err := h.d.DB.Ping(ctx); err != nil {
			// The probe is unauthenticated: the raw error can name the database host and
			// user, so it goes to the logs only.
			logrus.WithError(err).Warn("Readiness check failed: database unreachable")
			st.Status = "NOT_READY"
			st.Error = "database unreachable"
			response.WriteError(w, http.StatusServiceUnavailable, "Service is not ready", apperror.CodeUnavailable, st)
			return
		}
	}
	response.WriteOK(w, "Service is ready", st, nil)
}

// Metrics godoc
//
//	@Summary	Prometheus metrics (text exposition format, no envelope)
//	@Tags		health
//	@Produce	plain
//	@Success	200	{string}	string
//	@Router		/metrics [get]
func (h *Handler) Metrics(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	if h.d.Requests != nil {
		fmt.Fprintf(w, "# HELP lb_control_plane_requests_total Total HTTP requests handled\n")
		fmt.Fprintf(w, "# TYPE lb_control_plane_requests_total counter\n")
		fmt.Fprintf(w, "lb_control_plane_requests_total %d\n\n", h.d.Requests.Total())
	}

	if h.d.Pods != nil {
		h.writePodGauges(r.Context(), w)
	}

	fmt.Fprintf(w, "# HELP lb_control_plane_goroutines Number of active goroutines\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_goroutines gauge\n")
	fmt.Fprintf(w, "lb_control_plane_goroutines %d\n\n", runtime.NumGoroutine())

	fmt.Fprintf(w, "# HELP lb_control_plane_memory_alloc_bytes Bytes allocated and still in use\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_memory_alloc_bytes gauge\n")
	fmt.Fprintf(w, "lb_control_plane_memory_alloc_bytes %d\n", mem.Alloc)
}

// writePodGauges writes pod counts by rollout state; they are left out if the pod list cannot be read.
func (h *Handler) writePodGauges(ctx context.Context, w io.Writer) {
	pods, err := h.d.Pods.Pods(ctx)
	if err != nil {
		return
	}
	states := map[string]int{dataplane.PodCurrent: 0, dataplane.PodUpdating: 0, dataplane.PodStale: 0}
	for _, p := range pods {
		states[p.State]++
	}
	fmt.Fprintf(w, "# HELP lb_control_plane_dataplane_pods Data-plane pods by rollout state\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_dataplane_pods gauge\n")
	for _, state := range []string{dataplane.PodCurrent, dataplane.PodUpdating, dataplane.PodStale} {
		fmt.Fprintf(w, "lb_control_plane_dataplane_pods{state=%q} %d\n", state, states[state])
	}
	fmt.Fprintf(w, "\n")
}

// Ping godoc
//
//	@Summary	Ping
//	@Tags		health
//	@Produce	json
//	@Success	200	{object}	response.SuccessBody
//	@Router		/ping [get]
func (h *Handler) Ping(w http.ResponseWriter, r *http.Request) {
	response.WriteOK(w, "pong", nil, nil)
}
