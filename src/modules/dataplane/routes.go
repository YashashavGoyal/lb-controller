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

// MountRoutes registers the endpoint the pods fetch config from on r (mounted under /api/v1).
func MountRoutes(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	r.Route("/dataplane", func(r chi.Router) {
		r.With(middleware.BearerToken(d.Token)).Get("/config", d.Handler.Config)
	})
}

// MountPerLB registers a load balancer's rollout status on r, which must be mounted under
// /lbs/{lb_id} behind the check that the load balancer belongs to the caller's project.
func MountPerLB(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	r.Get("/pods", d.Handler.Pods)
}
