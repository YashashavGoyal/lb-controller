package dataplane

import (
	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/middleware"
)

// RouteDeps are what MountRoutes needs. A nil Handler mounts nothing.
type RouteDeps struct {
	Handler *Handler
	// Token is the shared secret pods send to fetch config. The config will carry TLS
	// private keys, so the config endpoint is never open.
	Token string
}

// MountRoutes registers the data-plane endpoints on r (mounted under /api/v1).
func MountRoutes(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	r.Route("/dataplane", func(r chi.Router) {
		r.With(middleware.BearerToken(d.Token)).Get("/config", d.Handler.Config)
		r.Get("/pods", d.Handler.Pods)
	})
}
