package handler

import (
	"compress/gzip"
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

// DataPlaneHandler serves config to the Caddy pods. It is separate from the user-facing
// API and has its own token, because the config will carry TLS private keys.
type DataPlaneHandler struct {
	service *usecase.CaddyService
	token   string
}

func NewDataPlaneHandler(service *usecase.CaddyService, token string) *DataPlaneHandler {
	return &DataPlaneHandler{service: service, token: token}
}

// Config handles GET /api/v1/dataplane/config. Caddy calls it every poll interval and
// skips the reload itself when the body has not changed.
func (h *DataPlaneHandler) Config(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		ErrorJSON(w, r, http.StatusUnauthorized, "Unauthorized", "A valid data-plane token is required", nil)
		return
	}

	running, _ := strconv.ParseInt(r.Header.Get(caddy.RevisionHeader), 10, 64)
	rev, err := h.service.DataPlaneConfig(r.Header.Get(caddy.PodNameHeader), running, r.RemoteAddr)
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
func (h *DataPlaneHandler) Pods(w http.ResponseWriter, r *http.Request) {
	pods := h.service.Pods()
	var current int64
	if rev := h.service.CurrentRevision(); rev != nil {
		current = rev.RevisionNumber
	}
	updated := 0
	for _, p := range pods {
		if p.State == usecase.PodCurrent {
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

func (h *DataPlaneHandler) authorized(r *http.Request) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && h.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(h.token)) == 1
}
