package handler

import (
	"io/fs"
	"net/http"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/handler/middleware"
	"github.com/lb/control-plane/internal/controller"
)

type RouterDependencies struct {
	Routes         *controller.RouteController
	DataPlane      *controller.DataPlaneController
	Health         *controller.HealthController
	Docs           *controller.DocsController
	RequestCounter *middleware.RequestCounter // nil disables request counting
	Config         *config.Config
	UI             fs.FS // dashboard files; nil disables the dashboard
}

func NewRouter(deps RouterDependencies) http.Handler {
	mux := http.NewServeMux()

	// Probes & Observability
	if h := deps.Health; h != nil {
		mux.HandleFunc("GET /healthz", h.Liveness)
		mux.HandleFunc("GET /readyz", h.Readiness)
		mux.HandleFunc("GET /metrics", h.Metrics)
		mux.HandleFunc("GET /ping", h.Ping)
	}

	// Primary Ingress Route & Coraza WAF Management
	if rc := deps.Routes; rc != nil {
		mux.HandleFunc("POST /api/v1/routes", rc.CreateRoute)
		mux.HandleFunc("PUT /api/v1/routes/{id}", rc.UpdateRoute)
		mux.HandleFunc("PATCH /api/v1/routes/{id}", rc.PatchRoute)
		mux.HandleFunc("GET /api/v1/routes", rc.ListRoutes)
		mux.HandleFunc("GET /api/v1/routes/{id}", rc.GetRoute)
		mux.HandleFunc("DELETE /api/v1/routes/{id}", rc.DeleteRoute)
		mux.HandleFunc("GET /api/v1/routes/preview", rc.Preview)
		mux.HandleFunc("GET /api/v1/revisions", rc.ListRevisions)

		// Legacy aliases for backward compatibility
		mux.HandleFunc("POST /api/v1/caddy/routes", rc.CreateRoute)
		mux.HandleFunc("PUT /api/v1/caddy/routes/{id}", rc.UpdateRoute)
		mux.HandleFunc("PATCH /api/v1/caddy/routes/{id}", rc.PatchRoute)
		mux.HandleFunc("GET /api/v1/caddy/routes", rc.ListRoutes)
		mux.HandleFunc("GET /api/v1/caddy/routes/{id}", rc.GetRoute)
		mux.HandleFunc("DELETE /api/v1/caddy/routes/{id}", rc.DeleteRoute)
		mux.HandleFunc("GET /api/v1/caddy/preview", rc.Preview)
	}

	// Data plane: Caddy pods fetch their config here with the data-plane token.
	if dp := deps.DataPlane; dp != nil {
		mux.Handle("GET /api/v1/dataplane/config", middleware.BearerToken(deps.Config.DataPlane.Token)(http.HandlerFunc(dp.Config)))
		mux.HandleFunc("GET /api/v1/dataplane/pods", dp.Pods)
	}

	// OpenAPI Spec & Documentation
	if d := deps.Docs; d != nil {
		mux.HandleFunc("GET /openapi.yaml", d.OpenAPISpec)
		mux.HandleFunc("GET /docs", d.SwaggerUI)
	}

	// UI Dashboard Serving (Serves Dashboard directly at http://localhost:8080/)
	if deps.UI != nil {
		fileServer := http.FileServerFS(deps.UI)
		mux.Handle("GET /ui/", http.StripPrefix("/ui", fileServer))
		mux.Handle("GET /{$}", fileServer)
		mux.Handle("GET /app.js", fileServer)
		mux.Handle("GET /style.css", fileServer)
	}

	// Global Middleware Pipeline
	rl := middleware.NewRateLimiter(deps.Config.Server.RateLimitRPS, deps.Config.Server.RateLimitBurst)
	corsMiddleware := middleware.CORS(middleware.CORSConfig{
		AllowedOrigins: deps.Config.Server.AllowedOrigins,
	})

	var handler http.Handler = mux
	handler = rl.Middleware(handler)
	handler = corsMiddleware(handler)
	if deps.RequestCounter != nil {
		handler = deps.RequestCounter.Middleware(handler)
	}
	handler = middleware.Logger(handler)
	handler = middleware.RequestID(handler)
	handler = middleware.Recovery(handler)

	return handler
}
