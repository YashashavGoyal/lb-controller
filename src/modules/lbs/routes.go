package lbs

import (
	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/tenant"
)

// RouteDeps are what MountRoutes needs. A nil Handler mounts nothing.
type RouteDeps struct {
	Handler *Handler
	// PerLB mounts other modules' endpoints under /lbs/{lb_id}, after the load balancer has
	// been checked to belong to the caller's project (tenant.LBFrom gives its ID).
	PerLB []func(r chi.Router)
}

// MountRoutes registers the load balancer endpoints on r (mounted under /api/v1). Every
// endpoint requires the project_id and region_id query parameters.
func MountRoutes(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	h := d.Handler

	r.Route("/lbs", func(r chi.Router) {
		r.Use(tenant.Middleware)
		r.Get("/", h.List)
		r.Post("/", h.Create)
		r.Route("/{lb_id}", func(r chi.Router) {
			r.Use(h.RequireLB)
			r.Get("/", h.Get)
			r.Delete("/", h.Delete)
			r.Get("/security-groups", h.GetSecurityGroups)
			r.Put("/security-groups", h.SetSecurityGroups)
			r.Post("/security-groups/{sg_id}", h.AttachSecurityGroup)
			r.Delete("/security-groups/{sg_id}", h.DetachSecurityGroup)
			for _, mount := range d.PerLB {
				mount(r)
			}
		})
	})
}
