// Command api runs the control-plane HTTP API: route management, the data-plane config
// endpoint, probes, docs and the dashboard. Wiring lives in internal/app.
//
// Swagger docs are generated from the godoc annotations below and on each handler:
//
//	make docs   (swag init -g cmd/api/main.go -o docs --parseInternal)
//
//	@title						L7 Load Balancer & Coraza WAF Control Plane API
//	@version					2.0.0
//	@description				Manages routes, upstream pools and Coraza WAF policies for the Caddy data plane.
//	@description				Every change runs in one database transaction: the controller saves it, compiles the
//	@description				full Caddy config, validates it with the same Caddy + Coraza code the pods run, and
//	@description				publishes it as a numbered revision. Pods fetch the newest revision every few seconds
//	@description				from /api/v1/dataplane/config. A config that would not load is rejected and nothing is saved.
//	@description				Each OpenStack project has its own load balancers: every /api/v1/lbs call takes the
//	@description				project_id and region_id query parameters and only sees that project's load balancers,
//	@description				with their routes, revisions and pods under /api/v1/lbs/{lb_id}.
//	@BasePath					/
//	@securityDefinitions.apikey	BearerAuth
//	@in							header
//	@name						Authorization
//	@description				"Bearer <token>": the platform JWT for the API, or DATAPLANE_TOKEN for /api/v1/dataplane/config.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/app"
	"github.com/lb/control-plane/internal/config"
	"github.com/lb/control-plane/pkg/logger"
)

func main() {
	if err := run(); err != nil {
		logrus.WithError(err).Error("Control plane stopped with an error")
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	logger.Init(os.Getenv("LOG_LEVEL"))
	if err != nil {
		return err
	}
	logrus.Info("Starting L7 Load Balancer & Coraza WAF Control Plane...")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a, err := app.Build(ctx, cfg)
	if err != nil {
		return err
	}
	defer a.Close()
	a.Start(ctx) // provisioning worker; stops with ctx, Close waits for it

	srv := &http.Server{
		Addr:         cfg.Server.Address(),
		Handler:      a.Handler,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	serverErr := make(chan error, 1)
	go func() {
		logrus.WithFields(logrus.Fields{"addr": cfg.Server.Address(), "docs": "http://" + cfg.Server.Address() + "/docs"}).Info("HTTP Control Plane Server listening")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	select {
	case err := <-serverErr:
		return err
	case <-ctx.Done():
		logrus.Info("Shutdown signal received")
	}

	logrus.Info("Shutting down Control Plane HTTP server...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logrus.WithError(err).Error("HTTP Server graceful shutdown timed out")
	}
	logrus.Info("Control Plane stopped cleanly.")
	return nil
}
