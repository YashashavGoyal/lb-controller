package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"time"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/service"
)

const readinessTimeout = 3 * time.Second

var startTime = time.Now().UTC()

// HealthService is the business logic the probe and metrics endpoints call.
type HealthService interface {
	Ready(ctx context.Context) error
	CurrentRevision() *domain.ConfigRevision
	Pods(ctx context.Context) ([]service.PodStatus, error)
}

// RequestCounter reports how many HTTP requests the server has handled.
type RequestCounter interface {
	Total() uint64
}

// HealthController serves liveness, readiness, metrics and ping.
type HealthController struct {
	checker  HealthService  // nil skips dependency checks
	requests RequestCounter // nil omits the request counter metric
}

func NewHealthController(checker HealthService, requests RequestCounter) *HealthController {
	return &HealthController{checker: checker, requests: requests}
}

func (h *HealthController) Liveness(w http.ResponseWriter, r *http.Request) {
	JSON(w, http.StatusOK, map[string]any{
		"status":    "UP",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Readiness returns 503 unless the database is reachable.
func (h *HealthController) Readiness(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{
		"status":    "READY",
		"uptime":    time.Since(startTime).String(),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	}
	if h.checker == nil {
		JSON(w, http.StatusOK, body)
		return
	}

	if rev := h.checker.CurrentRevision(); rev != nil {
		body["current_revision"] = rev.RevisionNumber
	}

	ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
	defer cancel()
	if err := h.checker.Ready(ctx); err != nil {
		body["status"] = "NOT_READY"
		body["error"] = err.Error()
		JSON(w, http.StatusServiceUnavailable, body)
		return
	}
	JSON(w, http.StatusOK, body)
}

// Metrics exports Prometheus-compatible plain-text metrics.
func (h *HealthController) Metrics(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	if h.requests != nil {
		fmt.Fprintf(w, "# HELP lb_control_plane_requests_total Total HTTP requests handled\n")
		fmt.Fprintf(w, "# TYPE lb_control_plane_requests_total counter\n")
		fmt.Fprintf(w, "lb_control_plane_requests_total %d\n\n", h.requests.Total())
	}

	if h.checker != nil {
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
func (h *HealthController) writePodGauges(ctx context.Context, w io.Writer) {
	pods, err := h.checker.Pods(ctx)
	if err != nil {
		return
	}
	states := map[string]int{service.PodCurrent: 0, service.PodUpdating: 0, service.PodStale: 0}
	for _, p := range pods {
		states[p.State]++
	}
	fmt.Fprintf(w, "# HELP lb_control_plane_dataplane_pods Data-plane pods by rollout state\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_dataplane_pods gauge\n")
	for _, state := range []string{service.PodCurrent, service.PodUpdating, service.PodStale} {
		fmt.Fprintf(w, "lb_control_plane_dataplane_pods{state=%q} %d\n", state, states[state])
	}
	fmt.Fprintf(w, "\n")
}

func (h *HealthController) Ping(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "pong"})
}
