// Package app is the composition root: it builds every repository, service and handler once
// and wires them into the HTTP router. Binaries in cmd/ call Build and only run the result.
package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/cloud/openstack"
	"github.com/lb/control-plane/internal/config"
	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/handlers/docs"
	"github.com/lb/control-plane/internal/handlers/health"
	"github.com/lb/control-plane/internal/middleware"
	"github.com/lb/control-plane/internal/router"
	"github.com/lb/control-plane/src/modules/dataplane"
	"github.com/lb/control-plane/src/modules/lbs"
	"github.com/lb/control-plane/src/modules/networks"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/securitygroups"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
	"github.com/lb/control-plane/ui"
)

// App is a fully wired control plane.
type App struct {
	Handler http.Handler
	db      *database.DB
	worker  *lbs.Worker
	stop    context.CancelFunc
	done    chan struct{}
}

// Start runs the background provisioning worker until ctx is cancelled or Close is called.
func (a *App) Start(ctx context.Context) {
	ctx, a.stop = context.WithCancel(ctx)
	a.done = make(chan struct{})
	go func() {
		defer close(a.done)
		a.worker.Run(ctx)
	}()
}

// Close stops the worker, waits for its jobs to release their leases, and releases the
// database pool.
func (a *App) Close() {
	if a.done != nil {
		a.stop()
		<-a.done
	}
	if a.db != nil {
		a.db.Close()
	}
}

// newProvider builds the cloud provider CLOUD_PROVIDER names.
func newProvider(cfg config.CloudConfig) (cloud.Provider, error) {
	if cfg.Provider == "openstack" {
		return openstack.New(openstack.Config{
			Regions:           cfg.Regions,
			ImageID:           cfg.ImageID,
			VolumeSnapshotID:  cfg.VolumeSnapshotID,
			VolumeSizeGB:      cfg.VolumeSizeGB,
			Flavor:            cfg.Flavor,
			AvailabilityZone:  cfg.AvailabilityZone,
			ExternalNetworkID: cfg.ExternalNetworkID,
			KeyName:           cfg.KeyName,
		})
	}
	return fake.New(cfg.FakeBootDelay), nil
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
		ConfigURL:    cfg.DataPlane.ControllerURL + caddy.ConfigPath,
		PollInterval: cfg.DataPlane.PollInterval,
	})
	validator := caddy.NewValidator()

	// Modules: repository -> service -> handler.
	routeSvc := routes.NewService(routes.NewRepository(db), compiler, validator)
	provider, err := newProvider(cfg.Cloud)
	if err != nil {
		db.Close()
		return nil, err
	}
	userData, err := lbs.UserDataFunc(lbs.NodeParams{
		ControllerURL: cfg.DataPlane.ControllerURL,
		Token:         cfg.DataPlane.Token,
		PollInterval:  cfg.DataPlane.PollInterval,
	})
	if err != nil {
		if provider.Name() == "openstack" {
			db.Close()
			return nil, err
		}
		// The fake cloud never boots a VM, so lb-node's rules on these values do not apply.
		logrus.WithError(err).Warn("VM user data settings would be rejected by lb-node; fine for the fake cloud, fix before CLOUD_PROVIDER=openstack")
		userData = nil
	}
	lbRepo := lbs.NewRepository(db)
	worker := lbs.NewWorker(lbRepo, provider, routeSvc, lbs.WorkerConfig{UserData: userData})
	sgSvc := securitygroups.NewService(provider)
	// Changing a target group republishes every load balancer that uses it, through routeSvc.
	tgSvc := targetgroups.NewService(targetgroups.NewRepository(db), provider, routeSvc)
	wafSvc := wafpolicies.NewService(wafpolicies.NewRepository(db), validator, routeSvc)
	lbSvc := lbs.NewService(lbRepo, routeSvc, provider, sgSvc, worker)
	logrus.WithFields(logrus.Fields{"provider": provider.Name(), "controller_url": cfg.DataPlane.ControllerURL}).Info("Load balancer VMs are created by the cloud provider")
	dataPlaneSvc := dataplane.NewService(routeSvc, dataplane.NewRepository(db), cfg.DataPlane.PollInterval)

	// Serve each load balancer's newest published revision; publish a fresh one where the routes
	// now compile differently. On failure keep running, so the bad route can be fixed through the API.
	if err := routeSvc.Init(ctx); err != nil {
		logrus.WithError(err).Error("Could not publish config at startup; affected pods keep their current config until a valid one is published")
	}

	requests := middleware.NewRequestCounter()
	handler := router.New(router.Deps{
		Config:         cfg,
		RequestCounter: requests,
		HealthHandler: health.NewHandler(health.Deps{
			DB:              db,
			CurrentRevision: routeSvc.NewestRevisionNumber,
			Pods:            dataPlaneSvc,
			Requests:        requests,
		}),
		DocsHandler:           docs.NewHandler(),
		LBsHandler:            lbs.NewHandler(lbSvc),
		NetworksHandler:       networks.NewHandler(networks.NewService(provider)),
		SecurityGroupsHandler: securitygroups.NewHandler(sgSvc),
		TargetGroupsHandler:   targetgroups.NewHandler(tgSvc),
		WAFPoliciesHandler:    wafpolicies.NewHandler(wafSvc),
		RoutesHandler:         routes.NewHandler(routeSvc),
		DataPlaneHandler:      dataplane.NewHandler(dataPlaneSvc),
		UI:                    ui.FS,
	})

	return &App{Handler: handler, db: db, worker: worker}, nil
}
