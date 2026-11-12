package database_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/database"
)

// OpenTestDB connects to TEST_DATABASE_URL or skips the test. Deliberately not DATABASE_URL:
// integration tests write rows and must never touch the real database.
func openTestDB(t *testing.T, ctx context.Context) *database.DB {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}
	db, err := database.Open(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func TestChangeLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db := openTestDB(t, ctx)

	if err := db.LockChanges(ctx, "lb-test"); err == nil {
		t.Fatalf("LockChanges outside a transaction must fail")
	}

	// A second transaction waits for the first one's lock until it commits.
	const hold = 500 * time.Millisecond
	locked := make(chan struct{})
	firstDone := make(chan time.Time, 1)
	go func() {
		_ = db.WithTx(ctx, func(txCtx context.Context) error {
			if err := db.LockChanges(txCtx, "lb-test"); err != nil {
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
	if err := db.WithTx(ctx, func(txCtx context.Context) error {
		err := db.LockChanges(txCtx, "lb-test")
		acquired = time.Now()
		return err
	}); err != nil {
		t.Fatalf("second lock failed: %v", err)
	}
	if released := <-firstDone; acquired.Before(released.Add(-50 * time.Millisecond)) {
		t.Fatalf("second transaction got the lock before the first one finished")
	}
}
