package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"
)

var (
	startTime    = time.Now().UTC()
	requestCount uint64
)

type HealthHandler struct{}

func NewHealthHandler() *HealthHandler {
	return &HealthHandler{}
}

func (h *HealthHandler) Liveness(w http.ResponseWriter, r *http.Request) {
	atomic.AddUint64(&requestCount, 1)
	JSON(w, http.StatusOK, map[string]any{
		"status":    "UP",
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *HealthHandler) Readiness(w http.ResponseWriter, r *http.Request) {
	atomic.AddUint64(&requestCount, 1)
	JSON(w, http.StatusOK, map[string]any{
		"status":    "READY",
		"uptime":    time.Since(startTime).String(),
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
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
