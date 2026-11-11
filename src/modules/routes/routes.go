package routes

import "github.com/go-chi/chi/v5"

// RouteDeps are what MountRoutes needs. A nil Handler mounts nothing.
type RouteDeps struct {
	Handler *Handler
}

// MountRoutes registers the route and revision endpoints on r (mounted under /api/v1).
func MountRoutes(r chi.Router, d RouteDeps) {
	if d.Handler == nil {
		return
	}
	h := d.Handler

	r.Route("/routes", crud(h))
	r.Get("/revisions", h.ListRevisions)

	// Legacy aliases kept for backward compatibility.
	r.Route("/caddy", func(r chi.Router) {
		r.Route("/routes", crud(h))
		r.Get("/preview", h.Preview)
	})
}

func crud(h *Handler) func(chi.Router) {
	return func(r chi.Router) {
		r.Get("/", h.ListRoutes)
		r.Post("/", h.CreateRoute)
		r.Get("/preview", h.Preview)
		r.Route("/{id}", func(r chi.Router) {
			r.Get("/", h.GetRoute)
			r.Put("/", h.UpdateRoute)
			r.Patch("/", h.PatchRoute)
			r.Delete("/", h.DeleteRoute)
		})
	}
}
