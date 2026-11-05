package controller

import (
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/service"
)

// DataPlaneService is the business logic the data-plane endpoints call.
type DataPlaneService interface {
	Config(ctx context.Context, podName string, runningRevision int64, remoteAddr string) (*domain.ConfigRevision, error)
	CurrentRevision(ctx context.Context) (*domain.ConfigRevision, error)
	Pods(ctx context.Context) ([]service.PodStatus, error)
}

// DataPlaneController serves config to the Caddy pods. It is separate from the user-facing
// API; the router guards its config endpoint with the data-plane token, because the config
// will carry TLS private keys.
type DataPlaneController struct {
	service DataPlaneService
}

func NewDataPlaneController(service DataPlaneService) *DataPlaneController {
	return &DataPlaneController{service: service}
}

// Config handles GET /api/v1/dataplane/config. Caddy calls it every poll interval and
// skips the reload itself when the body has not changed.
func (c *DataPlaneController) Config(w http.ResponseWriter, r *http.Request) {
	running, _ := strconv.ParseInt(r.Header.Get(caddy.RevisionHeader), 10, 64)
	rev, err := c.service.Config(r.Context(), r.Header.Get(caddy.PodNameHeader), running, r.RemoteAddr)
	if errors.Is(err, domain.ErrNotFound) {
		// Caddy treats this as a failed fetch and retries next interval, keeping its current config.
		ErrorJSON(w, r, http.StatusServiceUnavailable, "No Config Published", err.Error(), nil)
		return
	}
	if err != nil {
		writeServiceError(w, r, err)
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

// Pods handles GET /api/v1/dataplane/pods.
func (c *DataPlaneController) Pods(w http.ResponseWriter, r *http.Request) {
	pods, err := c.service.Pods(r.Context())
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	var current int64
	if rev, err := c.service.CurrentRevision(r.Context()); err == nil && rev != nil {
		current = rev.RevisionNumber
	}
	updated := 0
	for _, p := range pods {
		if p.State == service.PodCurrent {
			updated++
		}
	}

	JSON(w, http.StatusOK, map[string]any{
		"current_revision": current,
		"pods":             pods,
		"updated":          updated,
		"total":            len(pods),
	})
}
