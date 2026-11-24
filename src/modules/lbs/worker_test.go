package lbs_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/lbs"
	"github.com/lb/control-plane/src/modules/securitygroups"
)

// TestWorker_CreateAndDelete runs the worker against a real database and the fake cloud:
// create -> ACTIVE with a floating IP, failed create -> ERROR with nothing left behind,
// delete -> row and cloud objects gone.
func TestWorker_CreateAndDelete(t *testing.T) {
	// Deliberately not DATABASE_URL: this test writes rows and must never touch the real database.
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, err := database.Open(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test: %v", err)
	}
	defer db.Close()

	repo := lbs.NewRepository(db)
	cloud := fake.New(50 * time.Millisecond)
	pub := &fakePublisher{}
	worker := lbs.NewWorker(repo, cloud, pub, lbs.WorkerConfig{Interval: 20 * time.Millisecond})
	svc := lbs.NewService(repo, pub, cloud, securitygroups.NewService(cloud), worker)

	runCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); worker.Run(runCtx) }()
	defer func() { stop(); wg.Wait() }()

	scope := tenant.Scope{ProjectID: "worker-test-" + time.Now().Format("150405.000"), RegionID: "1"}
	wait := func(id, want string) *lbs.LoadBalancer {
		t.Helper()
		for ctx.Err() == nil {
			lb, err := repo.Get(ctx, scope, id)
			if want == "" && err == lbs.ErrNotFound {
				return nil
			}
			if err == nil && lb.State == want {
				return lb
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("load balancer %s never reached %q", id, want)
		return nil
	}

	ok, err := svc.Create(ctx, scope, lbs.CreateRequest{Name: "ok", NetworkID: "net-1"})
	if err != nil {
		t.Fatal(err)
	}
	bad, err := svc.Create(ctx, scope, lbs.CreateRequest{Name: "bad", NetworkID: fake.FailNetwork})
	if err != nil {
		t.Fatal(err)
	}

	lb := wait(ok.ID, lbs.StateActive)
	if lb.FloatingIP == "" || lb.ServerID == "" || lb.PrivateIP == "" {
		t.Fatalf("expected server, private and floating IP, got %+v", lb)
	}
	failed := wait(bad.ID, lbs.StateError)
	if failed.Error == "" || failed.ServerID != "" {
		t.Fatalf("expected an error and no server, got %+v", failed)
	}
	if n := cloud.Objects(); n != 4 {
		t.Fatalf("expected the 4 objects of the good load balancer only (own group, port, server, IP), got %d", n)
	}

	// The good one is deleted with its default group ticked; the failed one has no group left.
	for id, groups := range map[string][]string{ok.ID: lb.SecurityGroupIDs, bad.ID: nil} {
		if err := svc.Delete(ctx, scope, id, groups); err != nil {
			t.Fatal(err)
		}
		wait(id, "")
	}
	if n := cloud.Objects(); n != 0 {
		t.Fatalf("expected every cloud object deleted, got %d", n)
	}
	pub.mu.Lock()
	forgotten := append([]string(nil), pub.forgotten...)
	pub.mu.Unlock()
	if len(forgotten) != 2 {
		t.Fatalf("expected both configs forgotten, got %v", forgotten)
	}
}
