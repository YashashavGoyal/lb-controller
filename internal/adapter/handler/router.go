package handler

import (
	"fmt"
	"io/fs"
	"net/http"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/handler/middleware"
)

type RouterDependencies struct {
	RouteHandler     *CaddyHandler
	DataPlaneHandler *DataPlaneHandler
	HealthHandler    *HealthHandler
	Config           *config.Config
	OpenAPISpec      []byte
	UI               fs.FS // dashboard files; nil disables the dashboard
}

func NewRouter(deps RouterDependencies) http.Handler {
	mux := http.NewServeMux()

	// Probes & Observability
	mux.HandleFunc("GET /healthz", deps.HealthHandler.Liveness)
	mux.HandleFunc("GET /readyz", deps.HealthHandler.Readiness)
	mux.HandleFunc("GET /metrics", deps.HealthHandler.Metrics)
	mux.HandleFunc("GET /ping", deps.HealthHandler.Ping)

	// Primary Ingress Route & Coraza WAF Management
	if deps.RouteHandler != nil {
		mux.HandleFunc("POST /api/v1/routes", deps.RouteHandler.CreateRoute)
		mux.HandleFunc("PUT /api/v1/routes/{id}", deps.RouteHandler.UpdateRoute)
		mux.HandleFunc("PATCH /api/v1/routes/{id}", deps.RouteHandler.PatchRoute)
		mux.HandleFunc("GET /api/v1/routes", deps.RouteHandler.ListRoutes)
		mux.HandleFunc("GET /api/v1/routes/{id}", deps.RouteHandler.GetRoute)
		mux.HandleFunc("DELETE /api/v1/routes/{id}", deps.RouteHandler.DeleteRoute)
		mux.HandleFunc("GET /api/v1/routes/preview", deps.RouteHandler.Preview)
		mux.HandleFunc("GET /api/v1/revisions", deps.RouteHandler.ListRevisions)

		// Legacy aliases for backward compatibility
		mux.HandleFunc("POST /api/v1/caddy/routes", deps.RouteHandler.CreateRoute)
		mux.HandleFunc("PUT /api/v1/caddy/routes/{id}", deps.RouteHandler.UpdateRoute)
		mux.HandleFunc("PATCH /api/v1/caddy/routes/{id}", deps.RouteHandler.PatchRoute)
		mux.HandleFunc("GET /api/v1/caddy/routes", deps.RouteHandler.ListRoutes)
		mux.HandleFunc("GET /api/v1/caddy/routes/{id}", deps.RouteHandler.GetRoute)
		mux.HandleFunc("DELETE /api/v1/caddy/routes/{id}", deps.RouteHandler.DeleteRoute)
		mux.HandleFunc("GET /api/v1/caddy/preview", deps.RouteHandler.Preview)
	}

	// Data plane: Caddy pods fetch their config here.
	if deps.DataPlaneHandler != nil {
		mux.HandleFunc("GET /api/v1/dataplane/config", deps.DataPlaneHandler.Config)
		mux.HandleFunc("GET /api/v1/dataplane/pods", deps.DataPlaneHandler.Pods)
	}

	// OpenAPI Spec & Documentation
	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(deps.OpenAPISpec)
	})

	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, swaggerUIHTML)
	})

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
	handler = CountRequests(handler)
	handler = middleware.Logger(handler)
	handler = middleware.RequestID(handler)
	handler = middleware.Recovery(handler)

	return handler
}

const swaggerUIHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>L7 Load Balancer & Coraza WAF Control Plane API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui.css" />
</head>
<body>
<div id="swagger-ui"></div>
<script src="https://unpkg.com/swagger-ui-dist@5.11.0/swagger-ui-bundle.js"></script>
<script>
  window.onload = () => {
    window.ui = SwaggerUIBundle({
      url: '/openapi.yaml',
      dom_id: '#swagger-ui',
      deepLinking: true,
      presets: [SwaggerUIBundle.presets.apis],
      layout: "BaseLayout"
    });
  };
</script>
</body>
</html>`
