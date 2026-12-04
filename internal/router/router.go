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
	"github.com/lb/control-plane/src/modules/lbs"
	"github.com/lb/control-plane/src/modules/networks"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/securitygroups"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// Deps are the handlers and settings the router wires together.
// A nil handler leaves its endpoints unregistered.
type Deps struct {
	Config         *config.Config
	RequestCounter *middleware.RequestCounter // nil disables request counting

	HealthHandler         *health.Handler
	DocsHandler           *docs.Handler
	LBsHandler            *lbs.Handler // nil also leaves the per-LB route and pod endpoints unregistered
	NetworksHandler       *networks.Handler
	SecurityGroupsHandler *securitygroups.Handler
	TargetGroupsHandler   *targetgroups.Handler
	WAFPoliciesHandler    *wafpolicies.Handler
	RoutesHandler         *routes.Handler
	DataPlaneHandler      *dataplane.Handler

	UI fs.FS // dashboard files; nil disables the dashboard
}

func New(d Deps) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.Core(middleware.CoreOptions{
		AllowedOrigins: d.Config.Server.AllowedOrigins,
		RequestCounter: d.RequestCounter,
	})...)

	health.MountRoutes(r, d.HealthHandler)
	docs.MountRoutes(r, d.DocsHandler)

	r.Route("/api/v1", func(r chi.Router) {
		// Tenant API: /lbs?project_id=..&region_id=.., with routes, revisions, preview and
		// pods of each load balancer under /lbs/{lb_id}.
		dataPlane := dataplane.RouteDeps{Handler: d.DataPlaneHandler, Token: d.Config.DataPlane.Token}
		lbs.MountRoutes(r, lbs.RouteDeps{
			Handler: d.LBsHandler,
			PerLB: []func(chi.Router){
				func(r chi.Router) { routes.MountRoutes(r, routes.RouteDeps{Handler: d.RoutesHandler}) },
				func(r chi.Router) { dataplane.MountPerLB(r, dataPlane) },
			},
		})
		// Networks a new load balancer can use: a lookup for the console, not part of the LB API.
		networks.MountRoutes(r, d.NetworksHandler)
		// The project's security groups, to choose from (or create one) for a new load balancer.
		securitygroups.MountRoutes(r, d.SecurityGroupsHandler)
		// The project's target groups (backends that routes forward to) and the VMs to pick them from.
		targetgroups.MountRoutes(r, d.TargetGroupsHandler)
		wafpolicies.MountRoutes(r, d.WAFPoliciesHandler)
		// Pods fetch their config here with the data-plane token.
		dataplane.MountRoutes(r, dataPlane)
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
	r.Get("/networks.js", fileServer.ServeHTTP)
	r.Get("/securitygroups.js", fileServer.ServeHTTP)
	r.Get("/targetgroups.js", fileServer.ServeHTTP)
	r.Get("/wafpolicies.js", fileServer.ServeHTTP)
	r.Get("/sectionform.js", fileServer.ServeHTTP)
	r.Get("/iplists.js", fileServer.ServeHTTP)
	r.Get("/exclusions.js", fileServer.ServeHTTP)
	r.Get("/customrules.js", fileServer.ServeHTTP)
	r.Get("/style.css", fileServer.ServeHTTP)
	r.Get("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently).ServeHTTP)
	r.Handle("/ui/*", http.StripPrefix("/ui", fileServer))
}
