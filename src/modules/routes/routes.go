package routes

import "github.com/go-chi/chi/v5"

// RouteDeps are what MountRoutes needs. A nil Handler mounts nothing.
type RouteDeps struct {
	Handler *Handler
}

// MountRoutes registers the route, revision and preview endpoints of one load balancer on r.
// r must be mounted under /lbs/{lb_id} behind the middleware that checks the load balancer
// belongs to the caller's project.
func MountRoutes(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	h := d.Handler

	r.Route("/routes", func(r chi.Router) {
		r.Get("/", h.ListRoutes)
		r.Post("/", h.CreateRoute)
		r.Route("/{id}", func(r chi.Router) {
			r.Get("/", h.GetRoute)
			r.Put("/", h.UpdateRoute)
			r.Patch("/", h.PatchRoute)
			r.Delete("/", h.DeleteRoute)
		})
	})
	r.Get("/revisions", h.ListRevisions)
	r.Get("/preview", h.Preview)
}
