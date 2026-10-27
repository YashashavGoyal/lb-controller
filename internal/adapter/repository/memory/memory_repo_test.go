package memory_test

import (
	"context"
	"testing"

	"github.com/lb/control-plane/internal/adapter/repository/memory"
	"github.com/lb/control-plane/internal/domain"
)

func TestMemoryRepository_CRUD(t *testing.T) {
	ctx := context.Background()
	repo := memory.NewRepository()

	lb := &domain.LoadBalancer{
		ID:          "lb-123",
		Name:        "test-lb",
		Environment: "staging",
		Type:        domain.TypeL7HTTP,
		ClusterType: domain.ClusterKubernetes,
		State:       domain.StatePending,
	}

	// 1. Create
	if err := repo.Create(ctx, lb); err != nil {
		t.Fatalf("failed to create: %v", err)
	}

	// 2. Duplicate create must fail
	if err := repo.Create(ctx, lb); err != domain.ErrAlreadyExists {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// 3. GetByID
	fetched, err := repo.GetByID(ctx, "lb-123")
	if err != nil {
		t.Fatalf("failed to get: %v", err)
	}
	if fetched.Name != "test-lb" {
		t.Fatalf("expected name 'test-lb', got %s", fetched.Name)
	}

	// 4. Update
	fetched.State = domain.StateProvisioning
	if err := repo.Update(ctx, fetched); err != nil {
		t.Fatalf("failed to update: %v", err)
	}

	// 5. Delete
	if err := repo.Delete(ctx, "lb-123"); err != nil {
		t.Fatalf("failed to delete: %v", err)
	}

	// 6. GetByID after delete returns ErrNotFound
	_, err = repo.GetByID(ctx, "lb-123")
	if err != domain.ErrNotFound {
		t.Fatalf("expected ErrNotFound after deletion, got %v", err)
	}
}
