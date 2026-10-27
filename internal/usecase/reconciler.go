package usecase

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type Reconciler struct {
	repo         domain.Repository
	registry     ProviderRegistry
	notifyChan   <-chan struct{}
	pollInterval time.Duration
	stopChan     chan struct{}
	wg           sync.WaitGroup
}

func NewReconciler(repo domain.Repository, registry ProviderRegistry, notifyChan <-chan struct{}, pollInterval time.Duration) *Reconciler {
	if pollInterval == 0 {
		pollInterval = 2 * time.Second
	}
	return &Reconciler{
		repo:         repo,
		registry:     registry,
		notifyChan:   notifyChan,
		pollInterval: pollInterval,
		stopChan:     make(chan struct{}),
	}
}

// Start spawns the background reconciliation loop.
func (r *Reconciler) Start(ctx context.Context) {
	r.wg.Add(1)
	go r.run(ctx)
	slog.Info("Background LB Reconciler engine started", "poll_interval", r.pollInterval)
}

// Stop initiates graceful shutdown of the reconciler.
func (r *Reconciler) Stop() {
	close(r.stopChan)
	r.wg.Wait()
	slog.Info("Background LB Reconciler engine stopped gracefully")
}

func (r *Reconciler) run(ctx context.Context) {
	defer r.wg.Done()
	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopChan:
			return
		case <-r.notifyChan:
			r.reconcileBatch(ctx)
		case <-ticker.C:
			r.reconcileBatch(ctx)
		}
	}
}

func (r *Reconciler) reconcileBatch(ctx context.Context) {
	pending, err := r.repo.GetPendingReconciliations(ctx, 20)
	if err != nil {
		slog.Error("Failed to fetch pending reconciliations", "error", err)
		return
	}

	for i := range pending {
		r.reconcileOne(ctx, &pending[i])
	}
}

func (r *Reconciler) reconcileOne(ctx context.Context, lb *domain.LoadBalancer) {
	prov, err := r.registry.Get(lb.ClusterType)
	if err != nil {
		slog.Error("Reconciler failed to resolve provider", "lb_id", lb.ID, "cluster", lb.ClusterType, "error", err)
		lb.State = domain.StateFailed
		lb.ErrorMessage = err.Error()
		_ = r.repo.Update(ctx, lb)
		return
	}

	switch lb.State {
	case domain.StatePending:
		r.handleProvision(ctx, lb, prov)
	case domain.StateUpdating:
		r.handleUpdate(ctx, lb, prov)
	case domain.StateDeleting:
		r.handleDelete(ctx, lb, prov)
	}
}

func (r *Reconciler) handleProvision(ctx context.Context, lb *domain.LoadBalancer, prov domain.Provider) {
	slog.Info("Reconciler: provisioning load balancer on target infrastructure", "lb_id", lb.ID, "provider", prov.Name())

	lb.State = domain.StateProvisioning
	_ = r.repo.Update(ctx, lb)

	res, err := prov.Provision(ctx, lb)
	if err != nil {
		slog.Error("Provider provisioning failed", "lb_id", lb.ID, "error", err)
		lb.State = domain.StateFailed
		lb.ErrorMessage = fmt.Sprintf("provision error: %v", err)
		_ = r.repo.Update(ctx, lb)
		return
	}

	lb.VirtualIP = res.VirtualIP
	lb.DNSName = res.DNSName
	lb.State = domain.StateActive
	lb.ErrorMessage = ""
	if err := r.repo.Update(ctx, lb); err != nil {
		slog.Error("Failed to save ACTIVE state", "lb_id", lb.ID, "error", err)
		return
	}

	slog.Info("LoadBalancer successfully provisioned and ACTIVE", "lb_id", lb.ID, "vip", lb.VirtualIP, "dns", lb.DNSName)
}

func (r *Reconciler) handleUpdate(ctx context.Context, lb *domain.LoadBalancer, prov domain.Provider) {
	slog.Info("Reconciler: updating load balancer on target infrastructure", "lb_id", lb.ID, "provider", prov.Name())

	if err := prov.Update(ctx, lb); err != nil {
		slog.Error("Provider update failed", "lb_id", lb.ID, "error", err)
		lb.State = domain.StateFailed
		lb.ErrorMessage = fmt.Sprintf("update error: %v", err)
		_ = r.repo.Update(ctx, lb)
		return
	}

	lb.State = domain.StateActive
	lb.ErrorMessage = ""
	_ = r.repo.Update(ctx, lb)
	slog.Info("LoadBalancer update applied successfully", "lb_id", lb.ID)
}

func (r *Reconciler) handleDelete(ctx context.Context, lb *domain.LoadBalancer, prov domain.Provider) {
	slog.Info("Reconciler: tearing down load balancer on target infrastructure", "lb_id", lb.ID, "provider", prov.Name())

	if err := prov.Deprovision(ctx, lb); err != nil {
		slog.Error("Provider deprovisioning failed", "lb_id", lb.ID, "error", err)
		lb.State = domain.StateFailed
		lb.ErrorMessage = fmt.Sprintf("teardown error: %v", err)
		_ = r.repo.Update(ctx, lb)
		return
	}

	if err := r.repo.Delete(ctx, lb.ID); err != nil {
		slog.Error("Failed to mark LB as deleted", "lb_id", lb.ID, "error", err)
		return
	}
	slog.Info("LoadBalancer de-provisioned and deleted", "lb_id", lb.ID)
}
