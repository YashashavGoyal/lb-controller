package lbs

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/cloud/fake"
)

// memJobs is an in-memory JobStore holding one load balancer, with knobs for the races the
// worker must survive.
type memJobs struct {
	mu        sync.Mutex
	lb        LoadBalancer
	owner     string
	saves     int
	finished  []string // "from->to" of every Finish
	removed   bool
	loseAfter int    // SaveResources returns errLeaseLost from this save on (0: never)
	stateAt   int    // from this save on, the state reads stateTo (0: never)
	stateTo   string // e.g. PENDING_DELETE: the tenant deleted the LB meanwhile
}

func (m *memJobs) Claim(context.Context, string, time.Duration) (*LoadBalancer, error) {
	return nil, nil
}
func (m *memJobs) Renew(context.Context, string, string, time.Duration) error { return nil }

func (m *memJobs) SaveResources(_ context.Context, _, owner string, res cloud.Resources) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.saves++
	if m.loseAfter > 0 && m.saves >= m.loseAfter {
		return "", errLeaseLost
	}
	if m.stateAt > 0 && m.saves >= m.stateAt {
		m.lb.State = m.stateTo
	}
	m.lb.SecurityGroupID, m.lb.PortID, m.lb.PrivateIP = res.SecurityGroupID, res.PortID, res.PrivateIP
	m.lb.ServerID, m.lb.FloatingIPID, m.lb.FloatingIP = res.ServerID, res.FloatingIPID, res.FloatingIP
	return m.lb.State, nil
}

func (m *memJobs) Finish(_ context.Context, _, _, from, to, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.finished = append(m.finished, from+"->"+to)
	if m.lb.State == from {
		m.lb.State = to
	}
	return nil
}

func (m *memJobs) RetryLater(context.Context, string, string, string, time.Duration) error {
	return nil
}

func (m *memJobs) Remove(context.Context, string, string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removed = true
	return nil
}

// countingCloud is the fake cloud that also counts Delete calls.
type countingCloud struct {
	*fake.Provider
	mu      sync.Mutex
	deletes int
}

func (c *countingCloud) Delete(ctx context.Context, spec cloud.LBSpec, res cloud.Resources) error {
	c.mu.Lock()
	c.deletes++
	c.mu.Unlock()
	return c.Provider.Delete(ctx, spec, res)
}

type nopPublisher struct{}

func (nopPublisher) PublishInitial(context.Context, string) error { return nil }
func (nopPublisher) Forget(string)                                {}

func newTestWorker(store *memJobs) (*Worker, *countingCloud) {
	c := &countingCloud{Provider: fake.New(0)}
	return NewWorker(store, c, nopPublisher{}, WorkerConfig{}), c
}

func pendingLB() LoadBalancer {
	return LoadBalancer{ID: "lb-test", ProjectID: "p1", RegionID: "1", State: StatePendingCreate, NetworkID: "net-1"}
}

// A replica that loses its lease mid-create must leave the objects to the new owner: no
// cleanup, no state change.
func TestWorker_LostLeaseDuringCreateTouchesNothing(t *testing.T) {
	store := &memJobs{lb: pendingLB(), loseAfter: 2} // security group saved, then the lease is gone
	w, c := newTestWorker(store)
	lb := store.lb
	w.process(context.Background(), &lb)

	if c.deletes != 0 {
		t.Fatalf("expected no cleanup after losing the lease, got %d Delete calls", c.deletes)
	}
	if len(store.finished) != 0 {
		t.Fatalf("expected no state change after losing the lease, got %v", store.finished)
	}
	if c.Objects() == 0 {
		t.Fatal("expected the objects made so far to be left for the new owner")
	}
}

// Work a crashed replica left is resumed: objects already recorded are not made again.
func TestWorker_ResumesHalfMadeCreate(t *testing.T) {
	lb := pendingLB()
	lb.SecurityGroupID, lb.PortID, lb.PrivateIP = "sg-existing", "port-existing", "10.0.0.9"
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	if store.lb.State != StateActive {
		t.Fatalf("expected ACTIVE, got %s (%v)", store.lb.State, store.finished)
	}
	if store.lb.SecurityGroupID != "sg-existing" || store.lb.PortID != "port-existing" {
		t.Fatalf("expected the recorded objects to be reused, got %+v", store.lb)
	}
	if n := c.Objects(); n != 2 {
		t.Fatalf("expected only the server and floating IP to be made, got %d objects", n)
	}
}

// A delete that comes in during a create stops the create; the delete job cleans up later.
func TestWorker_DeleteDuringCreateStopsIt(t *testing.T) {
	store := &memJobs{lb: pendingLB(), stateAt: 2, stateTo: StatePendingDelete}
	w, c := newTestWorker(store)
	lb := store.lb
	w.process(context.Background(), &lb)

	if store.lb.State != StatePendingDelete {
		t.Fatalf("expected PENDING_DELETE to stay, got %s", store.lb.State)
	}
	if c.deletes != 0 {
		t.Fatalf("expected the create not to clean up itself, got %d Delete calls", c.deletes)
	}
	if store.lb.SecurityGroupID == "" || store.lb.PortID == "" {
		t.Fatalf("expected the objects made to be recorded for the delete job, got %+v", store.lb)
	}
}

// A failed create cleans up and records the reason.
func TestWorker_FailedCreateCleansUp(t *testing.T) {
	lb := pendingLB()
	lb.NetworkID = fake.FailNetwork
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	if store.lb.State != StateError || c.deletes != 1 || c.Objects() != 0 || store.lb.SecurityGroupID != "" {
		t.Fatalf("expected ERROR with everything cleaned up, got state %s, %d deletes, %d objects, %+v",
			store.lb.State, c.deletes, c.Objects(), store.lb)
	}
}
