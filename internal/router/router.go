// Package router is the routing layer: it maps URLs to controllers and assembles the
// chi middleware pipeline.
package router

import (
	"io/fs"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/controller"
	"github.com/lb/control-plane/internal/router/middleware"
)

// Dependencies are the controllers and settings the router wires together.
// A nil controller leaves its endpoints unregistered.
type Dependencies struct {
	Routes         *controller.RouteController
	DataPlane      *controller.DataPlaneController
	Health         *controller.HealthController
	Docs           *controller.DocsController
	RequestCounter *middleware.RequestCounter // nil disables request counting
	Config         *config.Config
	UI             fs.FS // dashboard files; nil disables the dashboard
}

func New(deps Dependencies) http.Handler {
	r := chi.NewRouter()

	// Global middleware pipeline, outermost first.
	r.Use(middleware.Recovery)
	r.Use(chimw.RequestID)
	r.Use(middleware.EchoRequestID)
	r.Use(middleware.Logger)
	if deps.RequestCounter != nil {
		r.Use(deps.RequestCounter.Middleware)
	}
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: deps.Config.Server.AllowedOrigins,
		AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
		AllowedHeaders: []string{"Content-Type", "Authorization", "X-Request-ID", "Idempotency-Key"},
		ExposedHeaders: []string{"X-Request-ID", "Content-Length"},
	}))
	r.Use(middleware.NewRateLimiter(deps.Config.Server.RateLimitRPS, deps.Config.Server.RateLimitBurst).Middleware)

	// Probes & observability
	if h := deps.Health; h != nil {
		r.Get("/healthz", h.Liveness)
		r.Get("/readyz", h.Readiness)
		r.Get("/metrics", h.Metrics)
		r.Get("/ping", h.Ping)
	}

	// OpenAPI spec & Swagger UI
	if d := deps.Docs; d != nil {
		r.Get("/openapi.yaml", d.OpenAPISpec)
		r.Get("/docs", d.SwaggerUI)
	}

	r.Route("/api/v1", func(r chi.Router) {
		if rc := deps.Routes; rc != nil {
			r.Route("/routes", routeRoutes(rc))
			r.Get("/revisions", rc.ListRevisions)

			// Legacy aliases kept for backward compatibility.
			r.Route("/caddy", func(r chi.Router) {
				r.Route("/routes", routeRoutes(rc))
				r.Get("/preview", rc.Preview)
			})
		}

		// Data plane: Caddy pods fetch their config here with the data-plane token.
		if dp := deps.DataPlane; dp != nil {
			r.Route("/dataplane", func(r chi.Router) {
				r.With(middleware.BearerToken(deps.Config.DataPlane.Token)).Get("/config", dp.Config)
				r.Get("/pods", dp.Pods)
			})
		}
	})

	// Dashboard, served from the embedded UI files at http://<host>/
	if deps.UI != nil {
		fileServer := http.FileServerFS(deps.UI)
		r.Get("/", fileServer.ServeHTTP)
		r.Get("/app.js", fileServer.ServeHTTP)
		r.Get("/style.css", fileServer.ServeHTTP)
		r.Get("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently).ServeHTTP)
		r.Handle("/ui/*", http.StripPrefix("/ui", fileServer))
	}

	return r
}

// routeRoutes registers the route CRUD endpoints on a sub-router.
func routeRoutes(rc *controller.RouteController) func(chi.Router) {
	return func(r chi.Router) {
		r.Get("/", rc.ListRoutes)
		r.Post("/", rc.CreateRoute)
		r.Get("/preview", rc.Preview)
		r.Route("/{id}", func(r chi.Router) {
			r.Get("/", rc.GetRoute)
			r.Put("/", rc.UpdateRoute)
			r.Patch("/", rc.PatchRoute)
			r.Delete("/", rc.DeleteRoute)
		})
	}
}
