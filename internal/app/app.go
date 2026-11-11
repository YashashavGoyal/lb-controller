// Package app is the composition root: it builds every repository, service and handler once
// and wires them into the HTTP router. Binaries in cmd/ call Build and only run the result.
package app

import (
	"context"
	"errors"
	"github.com/sirupsen/logrus"
	"net/http"

	"github.com/lb/control-plane/api"
	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/config"
	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/handlers/docs"
	"github.com/lb/control-plane/internal/handlers/health"
	"github.com/lb/control-plane/internal/middleware"
	"github.com/lb/control-plane/internal/router"
	"github.com/lb/control-plane/src/modules/dataplane"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/ui"
)

// App is a fully wired control plane.
type App struct {
	Handler http.Handler
	db      *database.DB
}

// Close releases the database pool.
func (a *App) Close() {
	if a.db != nil {
		a.db.Close()
	}
}

// Build connects to the database, wires every module and loads the newest published
// config revision.
func Build(ctx context.Context, cfg *config.Config) (*App, error) {
	if cfg.Storage.DatabaseURL == "" {
		return nil, errors.New("DATABASE_URL is required. Please set DATABASE_URL in .env or environment")
	}

	logrus.Info("Connecting to PostgreSQL...")
	db, err := database.Open(ctx, cfg.Storage.DatabaseURL)
	if err != nil {
		return nil, err
	}
	logrus.Info("Connected to PostgreSQL; schema version is current.")

	// Gateways to the data plane.
	compiler := caddy.NewCompiler(caddy.DataPlaneSettings{
		ConfigURL:    cfg.DataPlane.ConfigURL,
		PollInterval: cfg.DataPlane.PollInterval,
	})
	validator := caddy.NewValidator()

	// Modules: repository -> service -> handler.
	routeSvc := routes.NewService(routes.NewRepository(db), compiler, validator)
	dataPlaneSvc := dataplane.NewService(routeSvc, dataplane.NewRepository(db), cfg.DataPlane.PollInterval)

	// Serve the newest published revision; publish a fresh one if the routes now compile
	// differently. On failure keep running, so the bad route can be fixed through the API.
	if err := routeSvc.Init(ctx); err != nil {
		logrus.WithError(err).Error("Could not publish config at startup; pods keep their current config until a valid one is published")
	}

	requests := middleware.NewRequestCounter()
	handler := router.New(router.Deps{
		Config:         cfg,
		RequestCounter: requests,
		HealthHandler: health.NewHandler(health.Deps{
			DB:              db,
			CurrentRevision: currentRevision(routeSvc),
			Pods:            dataPlaneSvc,
			Requests:        requests,
		}),
		DocsHandler:      docs.NewHandler(api.OpenAPISpec),
		RoutesHandler:    routes.NewHandler(routeSvc),
		DataPlaneHandler: dataplane.NewHandler(dataPlaneSvc),
		UI:               ui.FS,
	})

	return &App{Handler: handler, db: db}, nil
}

func currentRevision(svc *routes.Service) func() int64 {
	return func() int64 {
		if rev := svc.CurrentRevision(); rev != nil {
			return rev.RevisionNumber
		}
		return 0
	}
}
