package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/service"
)

const readinessTimeout = 3 * time.Second

var (
	startTime    = time.Now().UTC()
	requestCount uint64
)

// ReadinessChecker is implemented by the route service.
type ReadinessChecker interface {
	Ready(ctx context.Context) error
	CurrentRevision() *domain.ConfigRevision
	Pods() []service.PodStatus
}

type HealthHandler struct {
	checker ReadinessChecker // nil skips dependency checks
}

func NewHealthHandler(checker ReadinessChecker) *HealthHandler {
	return &HealthHandler{checker: checker}
}

// CountRequests counts every request for the lb_control_plane_requests_total metric.
func CountRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddUint64(&requestCount, 1)
		next.ServeHTTP(w, r)
	})
}

func (h *HealthHandler) Liveness(w http.ResponseWriter, r *http.Request) {
	JSON(w, http.StatusOK, map[string]any{
		"status":    "UP",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

// Readiness returns 503 unless the database is reachable.
func (h *HealthHandler) Readiness(w http.ResponseWriter, r *http.Request) {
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

// Metrics exports Prometheus-compatible plain-text metrics
func (h *HealthHandler) Metrics(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)

	fmt.Fprintf(w, "# HELP lb_control_plane_requests_total Total HTTP requests handled\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_requests_total counter\n")
	fmt.Fprintf(w, "lb_control_plane_requests_total %d\n\n", atomic.LoadUint64(&requestCount))

	if h.checker != nil {
		states := map[string]int{service.PodCurrent: 0, service.PodUpdating: 0, service.PodStale: 0}
		for _, p := range h.checker.Pods() {
			states[p.State]++
		}
		fmt.Fprintf(w, "# HELP lb_control_plane_dataplane_pods Data-plane pods by rollout state\n")
		fmt.Fprintf(w, "# TYPE lb_control_plane_dataplane_pods gauge\n")
		for _, state := range []string{service.PodCurrent, service.PodUpdating, service.PodStale} {
			fmt.Fprintf(w, "lb_control_plane_dataplane_pods{state=%q} %d\n", state, states[state])
		}
		fmt.Fprintf(w, "\n")
	}

	fmt.Fprintf(w, "# HELP lb_control_plane_goroutines Number of active goroutines\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_goroutines gauge\n")
	fmt.Fprintf(w, "lb_control_plane_goroutines %d\n\n", runtime.NumGoroutine())

	fmt.Fprintf(w, "# HELP lb_control_plane_memory_alloc_bytes Bytes allocated and still in use\n")
	fmt.Fprintf(w, "# TYPE lb_control_plane_memory_alloc_bytes gauge\n")
	fmt.Fprintf(w, "lb_control_plane_memory_alloc_bytes %d\n", mem.Alloc)
}

func (h *HealthHandler) Ping(w http.ResponseWriter, r *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "pong"})
}
