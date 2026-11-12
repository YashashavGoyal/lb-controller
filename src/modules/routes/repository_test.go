package routes_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/src/modules/routes"
)

func TestRepository_Integration(t *testing.T) {
	// Deliberately not DATABASE_URL: this test writes rows and must never touch the real database.
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	db, err := database.Open(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test (offline / sandbox without external network): %v", err)
	}
	defer db.Close()
	repo := routes.NewRepository(db)

	// Routes of the "default" load balancer, which migration 000004 always creates.
	const lb = "default"
	testRoute := &routes.CaddyRoute{
		ID:          "test-route-neon-1",
		LBID:        lb,
		Name:        "neon-test-api",
		Domains:     []string{"test.corp.internal"},
		ListenPorts: []string{":80", ":443"},
		IsActive:    true,
		Pool: routes.UpstreamPool{
			ID:              "test-pool-1",
			RouteID:         "test-route-neon-1",
			Name:            "neon-pool",
			SelectionPolicy: "round_robin",
			Targets: []routes.UpstreamTarget{
				{ID: "tgt-1", PoolID: "test-pool-1", Dial: "10.0.0.15:8080", Weight: 100},
			},
		},
		WAF: routes.WAFPolicy{
			ID:               "test-waf-1",
			RouteID:          "test-route-neon-1",
			EngineMode:       routes.WAFModeOn,
			EnableCRS:        true,
			CustomDirectives: "SecRule ARGS:test \"@streq neon\" \"id:9901,deny,status:403\"",
			CreatedAt:        time.Now().UTC(),
			UpdatedAt:        time.Now().UTC(),
		},
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}

	if err := repo.SaveRoute(ctx, testRoute); err != nil {
		t.Fatalf("failed to save route: %v", err)
	}

	if _, err := repo.GetRouteByID(ctx, "lb-other", "test-route-neon-1"); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("a route must not be visible through another load balancer, got %v", err)
	}
	fetched, err := repo.GetRouteByID(ctx, lb, "test-route-neon-1")
	if err != nil {
		t.Fatalf("failed to fetch route: %v", err)
	}
	if fetched.Name != "neon-test-api" || len(fetched.Pool.Targets) != 1 || fetched.WAF.EngineMode != routes.WAFModeOn {
		t.Fatalf("route did not round-trip: %+v", fetched)
	}

	if err := repo.DeleteRoute(ctx, lb, "test-route-neon-1"); err != nil {
		t.Fatalf("failed to delete test route: %v", err)
	}
	if _, err := repo.GetRouteByID(ctx, lb, "test-route-neon-1"); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("expected ErrRouteNotFound after delete, got %v", err)
	}
	if _, err := repo.LatestRevisionNumber(ctx, lb); err != nil {
		t.Fatalf("LatestRevisionNumber failed: %v", err)
	}
}
