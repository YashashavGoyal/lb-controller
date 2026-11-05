package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/lb/control-plane/api"
	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/handler"
	"github.com/lb/control-plane/internal/adapter/handler/middleware"
	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/controller"
	"github.com/lb/control-plane/internal/repository/postgres"
	"github.com/lb/control-plane/internal/service"
	"github.com/lb/control-plane/ui"
)

func main() {
	// 1. Initialize Structured JSON Logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	slog.Info("Starting L7 Load Balancer & Coraza WAF Control Plane...")

	// 2. Load Configuration (from .env and Environment Variables)
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 3. Connect to Neon PostgreSQL Database
	if cfg.Storage.DatabaseURL == "" {
		slog.Error("DATABASE_URL is required. Please set DATABASE_URL in .env or environment")
		os.Exit(1)
	}

	slog.Info("Connecting to Neon PostgreSQL...")
	pgRepo, err := postgres.NewRepository(ctx, cfg.Storage.DatabaseURL)
	if err != nil {
		slog.Error("Could not connect to Neon PostgreSQL", "error", err)
		os.Exit(1)
	}
	defer pgRepo.Close()
	slog.Info("Connected to Neon PostgreSQL and verified tables.")

	// 4. Service layer (business logic) on top of the repository layer
	caddyCompiler := caddy.NewCompiler(caddy.DataPlaneSettings{
		ConfigURL:    cfg.DataPlane.ConfigURL,
		PollInterval: cfg.DataPlane.PollInterval,
	})
	routeService := service.NewRouteService(pgRepo, caddyCompiler, caddy.NewValidator())
	dataPlaneService := service.NewDataPlaneService(routeService, cfg.DataPlane.PollInterval)
	healthService := service.NewHealthService(pgRepo, dataPlaneService)

	// Serve the newest published revision; publish a fresh one if the routes now compile differently.
	// On failure, keep running so the bad route can be fixed through the API.
	if err := routeService.Init(ctx); err != nil {
		slog.Error("Could not publish config at startup; pods keep their current config until a valid one is published", "error", err)
	}

	// 5. Controller layer and chi routing layer
	requestCounter := middleware.NewRequestCounter()
	srvHandler := handler.NewRouter(handler.RouterDependencies{
		Routes:         controller.NewRouteController(routeService),
		DataPlane:      controller.NewDataPlaneController(dataPlaneService),
		Health:         controller.NewHealthController(healthService, requestCounter),
		Docs:           controller.NewDocsController(api.OpenAPISpec),
		RequestCounter: requestCounter,
		Config:         cfg,
		UI:             ui.FS,
	})

	srv := &http.Server{
		Addr:         cfg.Server.Address(),
		Handler:      srvHandler,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	// 6. Start Server in Goroutine
	serverErr := make(chan error, 1)
	go func() {
		slog.Info(fmt.Sprintf("HTTP Control Plane Server listening on %s", cfg.Server.Address()))
		slog.Info(fmt.Sprintf("Interactive Swagger API Docs available at http://%s/docs", cfg.Server.Address()))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	// 7. Graceful Shutdown on SIGINT / SIGTERM
	shutdownSig := make(chan os.Signal, 1)
	signal.Notify(shutdownSig, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		slog.Error("HTTP Server failed to listen", "error", err)
		cancel()
		os.Exit(1)
	case sig := <-shutdownSig:
		slog.Info("Shutdown signal received", "signal", sig.String())
	}

	// 8. Graceful shutdown sequence
	slog.Info("Shutting down Control Plane HTTP server...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("HTTP Server graceful shutdown timed out", "error", err)
	}

	cancel()
	slog.Info("Control Plane stopped cleanly.")
}
