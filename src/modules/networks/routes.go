package networks

import (
	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/tenant"
)

// MountRoutes registers GET /networks (under /api/v1). A nil handler mounts nothing.
func MountRoutes(r chi.Router, h *Handler) {
	if h == nil {
		return
	}
	r.With(tenant.Middleware).Get("/networks", h.List)
}
