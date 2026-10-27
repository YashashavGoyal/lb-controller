package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/lb/control-plane/config"
	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/adapter/handler"
	"github.com/lb/control-plane/internal/adapter/provider"
	"github.com/lb/control-plane/internal/adapter/provider/kubernetes"
	"github.com/lb/control-plane/internal/adapter/provider/mock"
	"github.com/lb/control-plane/internal/adapter/provider/vm"
	"github.com/lb/control-plane/internal/adapter/repository/memory"
	"github.com/lb/control-plane/internal/adapter/repository/postgres"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

//go:embed openapi.yaml
var embeddedOpenAPISpec []byte

func main() {
	// 1. Initialize Structured JSON Logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	slog.Info("Starting Load Balancer & Coraza WAF Control Plane Server...")

	// 2. Load Configuration (from .env and Environment Variables)
	cfg, err := config.Load()
	if err != nil {
		slog.Error("Failed to load configuration", "error", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 3. Initialize Storage (Neon PostgreSQL with fallback to memory)
	repo := memory.NewRepository()
	idempStore := memory.NewIdempotencyStore()

	var caddyHandler *handler.CaddyHandler

	if cfg.Storage.DatabaseURL != "" {
		slog.Info("Connecting to Neon PostgreSQL...")
		pgRepo, err := postgres.NewRepository(ctx, cfg.Storage.DatabaseURL)
		if err != nil {
			slog.Warn("Could not connect to Neon PostgreSQL (will run with memory repo)", "error", err)
		} else {
			slog.Info("Connected to Neon PostgreSQL and verified tables.")
			defer pgRepo.Close()

			caddyClient := caddy.NewClient(cfg.Caddy.AdminURL, cfg.Caddy.Timeout)
			caddyCompiler := caddy.NewCompiler("0.0.0.0:2019")
			caddyService := usecase.NewCaddyService(pgRepo, caddyClient, caddyCompiler)
			caddyHandler = handler.NewCaddyHandler(caddyService)
		}
	}

	// 4. Initialize Infrastructure Provider Registry
	registry := provider.NewRegistry()

	// Register Kubernetes driver
	k8sProv := kubernetes.NewProvider(kubernetes.Config{
		APIServerURL: cfg.Provider.KubeConfigPath,
		Namespace:    cfg.Provider.KubeNamespace,
	})
	registry.Register(k8sProv)

	// Register VM / HAProxy driver
	vmProv := vm.NewProvider(vm.Config{
		DataplaneAPIURL: cfg.Provider.VMClusterURL,
	})
	registry.Register(vmProv)

	// Fallback mock provider
	if cfg.Provider.DefaultProvider == "mock" {
		registry.Register(mock.NewMockProvider("mock-provider", domain.ClusterKubernetes))
	}

	// 5. Wire Application Use Cases & Background Reconciler
	svc := usecase.NewService(repo, idempStore, registry)
	reconciler := usecase.NewReconciler(repo, registry, svc.NotifyChan(), cfg.Worker.PollInterval)

	// Start background reconciler engine
	reconciler.Start(ctx)

	// 6. Build HTTP Handlers & Router
	lbHandler := handler.NewLBHandler(svc)
	healthHandler := handler.NewHealthHandler()

	router := handler.NewRouter(handler.RouterDependencies{
		LBHandler:     lbHandler,
		CaddyHandler:  caddyHandler,
		HealthHandler: healthHandler,
		Config:        cfg,
		OpenAPISpec:   embeddedOpenAPISpec,
	})

	srv := &http.Server{
		Addr:         cfg.Server.Address(),
		Handler:      router,
		ReadTimeout:  cfg.Server.ReadTimeout,
		WriteTimeout: cfg.Server.WriteTimeout,
		IdleTimeout:  cfg.Server.IdleTimeout,
	}

	// 7. Start Server in Goroutine
	serverErr := make(chan error, 1)
	go func() {
		slog.Info(fmt.Sprintf("HTTP Server listening on %s", cfg.Server.Address()))
		slog.Info(fmt.Sprintf("Interactive API Docs available at http://%s/docs", cfg.Server.Address()))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			serverErr <- err
		}
	}()

	// 8. Graceful Shutdown on SIGINT / SIGTERM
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

	// 9. Graceful shutdown sequence
	slog.Info("Shutting down HTTP server and reconciler...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("HTTP Server graceful shutdown timed out", "error", err)
	}

	reconciler.Stop()
	cancel()
	slog.Info("Control Plane stopped cleanly.")
}
