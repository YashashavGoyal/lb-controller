package dataplane_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/src/modules/dataplane"
)

func TestRepository_Pods(t *testing.T) {
	// Deliberately not DATABASE_URL: this test writes rows and must never touch the real database.
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := database.Open(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test: %v", err)
	}
	defer db.Close()
	repo := dataplane.NewRepository(db)

	// Save, update, list, forget.
	now := time.Now().UTC().Truncate(time.Microsecond)
	name := "test-pod-" + now.Format("150405.000000")
	for rev := int64(1); rev <= 2; rev++ {
		if err := repo.SavePod(ctx, dataplane.Pod{LBID: dataplane.DefaultLB, Name: name, Revision: rev, RemoteAddr: "10.0.0.1:1", LastSeen: now}); err != nil {
			t.Fatalf("SavePod failed: %v", err)
		}
	}
	pods, err := repo.ListPods(ctx, dataplane.DefaultLB, now.Add(-time.Second))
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
	if pods, _ := repo.ListPods(ctx, "", now.Add(-time.Second)); len(pods) != 0 {
		t.Fatalf("expected old pods to be forgotten, got %+v", pods)
	}
}
