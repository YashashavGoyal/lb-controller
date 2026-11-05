package postgres_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/adapter/repository/postgres"
	"github.com/lb/control-plane/internal/domain"
)

func TestPostgresRepository_NeonIntegration(t *testing.T) {
	// Deliberately not DATABASE_URL: this test writes rows and must never touch the real database.
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	repo, err := postgres.NewRepository(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping Neon live test (offline / sandbox without external network): %v", err)
	}
	defer repo.Close()

	// Create test route with WAF policy
	testRoute := &domain.CaddyRoute{
		ID:          "test-route-neon-1",
		Name:        "neon-test-api",
		Domains:     []string{"test.corp.internal"},
		ListenPorts: []string{":80", ":443"},
		IsActive:    true,
		Pool: domain.UpstreamPool{
			ID:              "test-pool-1",
			RouteID:         "test-route-neon-1",
			Name:            "neon-pool",
			SelectionPolicy: "round_robin",
			Targets: []domain.UpstreamTarget{
				{ID: "tgt-1", PoolID: "test-pool-1", Dial: "10.0.0.15:8080", Weight: 100},
			},
		},
		WAF: domain.WAFPolicy{
			ID:               "test-waf-1",
			RouteID:          "test-route-neon-1",
			EngineMode:       domain.WAFModeOn,
			EnableCRS:        true,
			CustomDirectives: "SecRule ARGS:test \"@streq neon\" \"id:9901,deny,status:403\"",
			CreatedAt:        time.Now().UTC(),
			UpdatedAt:        time.Now().UTC(),
		},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	// 1. Transactional Save
	if err := repo.SaveRouteWithTx(ctx, testRoute); err != nil {
		t.Fatalf("failed to save route to Neon DB: %v", err)
	}

	// 2. Fetch by ID
	fetched, err := repo.GetRouteByID(ctx, "test-route-neon-1")
	if err != nil {
		t.Fatalf("failed to fetch route: %v", err)
	}
	if fetched.Name != "neon-test-api" {
		t.Fatalf("expected route name 'neon-test-api', got %s", fetched.Name)
	}
	if len(fetched.Pool.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(fetched.Pool.Targets))
	}
	if fetched.WAF.EngineMode != domain.WAFModeOn {
		t.Fatalf("expected WAF mode On, got %s", fetched.WAF.EngineMode)
	}

	// 3. Clean up
	if err := repo.DeleteRoute(ctx, "test-route-neon-1"); err != nil {
		t.Fatalf("failed to delete test route: %v", err)
	}
}
