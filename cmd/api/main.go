// Command api runs the control-plane HTTP API: route management, the data-plane config
// endpoint, probes, docs and the dashboard. Wiring lives in internal/app.
package main

import (
	"context"
	"errors"
	"github.com/sirupsen/logrus"
	"net/http"
	"os"
	"os/signal"
	"syscall"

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
