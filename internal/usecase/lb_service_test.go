package usecase_test

import (
	"context"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/adapter/provider"
	"github.com/lb/control-plane/internal/adapter/provider/mock"
	"github.com/lb/control-plane/internal/adapter/repository/memory"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

func setupTestEnvironment() (*usecase.Service, *usecase.Reconciler, *memory.Repository, *mock.Provider) {
	repo := memory.NewRepository()
	idemp := memory.NewIdempotencyStore()
	registry := provider.NewRegistry()

	mockKube := mock.NewMockProvider("mock-kube", domain.ClusterKubernetes)
	mockVM := mock.NewMockProvider("mock-vm", domain.ClusterVM)
	registry.Register(mockKube)
	registry.Register(mockVM)

	svc := usecase.NewService(repo, idemp, registry)
	rec := usecase.NewReconciler(repo, registry, svc.NotifyChan(), 10*time.Millisecond)

	return svc, rec, repo, mockKube
}

func TestService_EndToEndLifecycle(t *testing.T) {
	svc, rec, repo, _ := setupTestEnvironment()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rec.Start(ctx)
	defer rec.Stop()

	// 1. Create Load Balancer
	req := usecase.CreateLBRequest{
		Name:        "web-production-lb",
		Environment: "production",
		Type:        domain.TypeL7HTTP,
		ClusterType: domain.ClusterKubernetes,
		ClusterRef:  "prod-cluster-01",
		Listeners: []domain.Listener{
			{
				Port:          80,
				Protocol:      "HTTP",
				TargetGroupID: "tg-web",
			},
		},
		TargetGroups: []domain.TargetGroup{
			{
				ID:        "tg-web",
				Name:      "web-backends",
				Algorithm: domain.AlgoRoundRobin,
				HealthCheck: domain.HealthCheck{
					Protocol: "HTTP",
					Path:     "/ready",
					Port:     8080,
				},
				Targets: []domain.Target{
					{
						Address: "10.244.2.11",
						Port:    8080,
					},
				},
			},
		},
	}

	created, err := svc.Create(ctx, req)
	if err != nil {
		t.Fatalf("failed to create load balancer: %v", err)
	}

	if created.State != domain.StatePending {
		t.Fatalf("expected state PENDING on create, got %s", created.State)
	}

	// 2. Wait for background reconciler to transition to ACTIVE
	var activeLB *domain.LoadBalancer
	for i := 0; i < 20; i++ {
		time.Sleep(20 * time.Millisecond)
		activeLB, _ = repo.GetByID(ctx, created.ID)
		if activeLB != nil && activeLB.State == domain.StateActive {
			break
		}
	}

	if activeLB == nil || activeLB.State != domain.StateActive {
		t.Fatalf("reconciler failed to transition LB to ACTIVE, current: %v", activeLB)
	}

	if activeLB.VirtualIP == "" || activeLB.DNSName == "" {
		t.Fatalf("expected allocated VIP and DNS name, got VIP: %s, DNS: %s", activeLB.VirtualIP, activeLB.DNSName)
	}

	// 3. Add dynamic target
	updated, err := svc.AddTarget(ctx, activeLB.ID, "tg-web", domain.Target{
		Address: "10.244.2.12",
		Port:    8080,
	})
	if err != nil {
		t.Fatalf("failed to add target: %v", err)
	}

	if len(updated.TargetGroups[0].Targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(updated.TargetGroups[0].Targets))
	}

	// 4. Delete Load Balancer
	if err := svc.Delete(ctx, activeLB.ID); err != nil {
		t.Fatalf("failed to initiate delete: %v", err)
	}

	// Wait for reconciler to complete teardown
	for i := 0; i < 20; i++ {
		time.Sleep(20 * time.Millisecond)
		_, err = repo.GetByID(ctx, created.ID)
		if err == domain.ErrNotFound {
			break
		}
	}

	_, err = repo.GetByID(ctx, created.ID)
	if err != domain.ErrNotFound {
		t.Fatalf("expected LB to be completely deleted and return ErrNotFound")
	}
}
