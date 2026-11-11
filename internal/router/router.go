// Package router composes each module's MountRoutes under /api/v1 behind the Core middleware
// chain, plus the probes, API docs and dashboard. Modules own their routes; nothing
// module-specific is registered here.
package router

import (
	"io/fs"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/config"
	"github.com/lb/control-plane/internal/handlers/docs"
	"github.com/lb/control-plane/internal/handlers/health"
	"github.com/lb/control-plane/internal/middleware"
	"github.com/lb/control-plane/src/modules/dataplane"
	"github.com/lb/control-plane/src/modules/routes"
)

// Deps are the handlers and settings the router wires together.
// A nil handler leaves its endpoints unregistered.
type Deps struct {
	Config         *config.Config
	RequestCounter *middleware.RequestCounter // nil disables request counting

	HealthHandler    *health.Handler
	DocsHandler      *docs.Handler
	RoutesHandler    *routes.Handler
	DataPlaneHandler *dataplane.Handler

	UI fs.FS // dashboard files; nil disables the dashboard
}

func New(d Deps) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.Core(middleware.CoreOptions{
		AllowedOrigins: d.Config.Server.AllowedOrigins,
		RateLimitRPS:   d.Config.Server.RateLimitRPS,
		RateLimitBurst: d.Config.Server.RateLimitBurst,
		RequestCounter: d.RequestCounter,
		TrustedProxies: d.Config.Server.TrustedProxies,
	})...)

	health.MountRoutes(r, d.HealthHandler)
	docs.MountRoutes(r, d.DocsHandler)

	r.Route("/api/v1", func(r chi.Router) {
		routes.MountRoutes(r, routes.RouteDeps{Handler: d.RoutesHandler})
		dataplane.MountRoutes(r, dataplane.RouteDeps{Handler: d.DataPlaneHandler, Token: d.Config.DataPlane.Token})
	})

	mountUI(r, d.UI)
	return r
}

// mountUI serves the dashboard from the embedded UI files at http://<host>/.
func mountUI(r chi.Router, ui fs.FS) {
	if ui == nil {
		return
	}
	fileServer := http.FileServerFS(ui)
	r.Get("/", fileServer.ServeHTTP)
	r.Get("/app.js", fileServer.ServeHTTP)
	r.Get("/style.css", fileServer.ServeHTTP)
	r.Get("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently).ServeHTTP)
	r.Handle("/ui/*", http.StripPrefix("/ui", fileServer))
}
