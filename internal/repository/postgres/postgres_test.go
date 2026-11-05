package postgres_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/repository/postgres"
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
	if err := repo.SaveRoute(ctx, testRoute); err != nil {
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

func TestPostgresRepository_ChangeLockAndPods(t *testing.T) {
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repo, err := postgres.NewRepository(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test: %v", err)
	}
	defer repo.Close()

	if err := repo.LockChanges(ctx); err == nil {
		t.Fatalf("LockChanges outside a transaction must fail")
	}

	// A second transaction waits for the first one's lock until it commits.
	const hold = 500 * time.Millisecond
	locked := make(chan struct{})
	firstDone := make(chan time.Time, 1)
	go func() {
		_ = repo.WithTx(ctx, func(txCtx context.Context) error {
			if err := repo.LockChanges(txCtx); err != nil {
				t.Errorf("first lock failed: %v", err)
			}
			close(locked)
			time.Sleep(hold)
			return nil
		})
		firstDone <- time.Now()
	}()
	<-locked
	var acquired time.Time
	if err := repo.WithTx(ctx, func(txCtx context.Context) error {
		err := repo.LockChanges(txCtx)
		acquired = time.Now()
		return err
	}); err != nil {
		t.Fatalf("second lock failed: %v", err)
	}
	if released := <-firstDone; acquired.Before(released.Add(-50 * time.Millisecond)) {
		t.Fatalf("second transaction got the lock before the first one finished")
	}

	if _, err := repo.LatestRevisionNumber(ctx); err != nil {
		t.Fatalf("LatestRevisionNumber failed: %v", err)
	}

	// Pods: save, update, list, forget.
	now := time.Now().UTC().Truncate(time.Microsecond)
	name := "test-pod-" + now.Format("150405.000000")
	for rev := int64(1); rev <= 2; rev++ {
		if err := repo.SavePod(ctx, domain.DataPlanePod{Name: name, Revision: rev, RemoteAddr: "10.0.0.1:1", LastSeen: now}); err != nil {
			t.Fatalf("SavePod failed: %v", err)
		}
	}
	pods, err := repo.ListPods(ctx, now.Add(-time.Second))
	if err != nil {
		t.Fatalf("ListPods failed: %v", err)
	}
	found := false
	for _, p := range pods {
		if p.Name == name {
			found = p.Revision == 2
		}
	}
	if !found {
		t.Fatalf("expected %s at revision 2 in %+v", name, pods)
	}
	if err := repo.DeletePodsSeenBefore(ctx, now.Add(time.Second)); err != nil {
		t.Fatalf("DeletePodsSeenBefore failed: %v", err)
	}
	if pods, _ := repo.ListPods(ctx, now.Add(-time.Second)); len(pods) != 0 {
		t.Fatalf("expected old pods to be forgotten, got %+v", pods)
	}
}
