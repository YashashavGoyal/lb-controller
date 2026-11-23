package lbs

import (
	"context"
	"slices"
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
	// Like the SQL: the own group joins the attached groups, and leaves them when cleared.
	switch {
	case res.SecurityGroupID != "" && !slices.Contains(m.lb.SecurityGroupIDs, res.SecurityGroupID):
		m.lb.SecurityGroupIDs = append(m.lb.SecurityGroupIDs, res.SecurityGroupID)
	case res.SecurityGroupID == "" && m.lb.SecurityGroupID != "":
		m.lb.SecurityGroupIDs = slices.DeleteFunc(m.lb.SecurityGroupIDs, func(id string) bool { return id == m.lb.SecurityGroupID })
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
	return LoadBalancer{ID: "lb-test", ProjectID: "p1", RegionID: "1", State: StatePendingCreate, NetworkID: "net-1",
		SecurityGroupIDs: []string{"sg-web"}}
}

// A replica that loses its lease mid-create must leave the objects to the new owner: no
// cleanup, no state change.
func TestWorker_LostLeaseDuringCreateTouchesNothing(t *testing.T) {
	store := &memJobs{lb: pendingLB(), loseAfter: 2} // port saved, then the lease is gone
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
	lb.PortID, lb.PrivateIP = "port-existing", "10.0.0.9"
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	if store.lb.State != StateActive {
		t.Fatalf("expected ACTIVE, got %s (%v)", store.lb.State, store.finished)
	}
	if store.lb.PortID != "port-existing" {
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
	if store.lb.PortID == "" || store.lb.ServerID == "" {
		t.Fatalf("expected the objects made to be recorded for the delete job, got %+v", store.lb)
	}
}

// No group chosen: the load balancer gets its own, recorded so a delete can remove it.
func TestWorker_NoGroupChosenMakesOwnGroup(t *testing.T) {
	lb := pendingLB()
	lb.SecurityGroupIDs = nil
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	own := store.lb.SecurityGroupID
	if store.lb.State != StateActive || own == "" || c.Objects() != 4 {
		t.Fatalf("expected ACTIVE with its own group (4 objects), got %s, %q, %d objects", store.lb.State, own, c.Objects())
	}
	if got := c.PortGroups(store.lb.PortID); len(got) != 1 || got[0] != own {
		t.Fatalf("expected the port to get the own group, got %v", got)
	}
	g, _ := c.SecurityGroup(context.Background(), "p1", "1", own)
	if g == nil || g.Name != "lb-" || !g.AllowsIngressTCP(80) || !g.AllowsIngressTCP(443) {
		t.Fatalf("expected the own group to open 80 and 443, got %+v", g)
	}

	// Deleting removes it with the VM.
	lb = store.lb
	lb.State = StatePendingDelete
	store.lb = lb
	w.process(context.Background(), &lb)
	if g, _ := c.SecurityGroup(context.Background(), "p1", "1", own); g != nil || c.Objects() != 0 {
		t.Fatalf("expected the own group deleted with the VM, got %+v, %d objects", g, c.Objects())
	}
}

// A failed create removes the own group it made, so the load balancer must not list it any more.
func TestWorker_FailedCreateForgetsOwnGroup(t *testing.T) {
	lb := pendingLB()
	lb.SecurityGroupIDs, lb.NetworkID = nil, fake.FailNetwork
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	if store.lb.State != StateError || store.lb.SecurityGroupID != "" || len(store.lb.SecurityGroupIDs) != 0 || c.Objects() != 0 {
		t.Fatalf("expected ERROR with no groups left, got %s, own %q, groups %v, %d objects",
			store.lb.State, store.lb.SecurityGroupID, store.lb.SecurityGroupIDs, c.Objects())
	}
}

// A delete that comes in before the own group's ID is recorded still removes the group: it is
// found by its description, which names the load balancer.
func TestWorker_DeleteBeforeOwnGroupRecordedRemovesIt(t *testing.T) {
	lb := pendingLB()
	lb.SecurityGroupIDs = nil
	store := &memJobs{lb: lb, loseAfter: 1} // the group is made, then saving its ID fails
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)
	groups, _ := c.SecurityGroups(context.Background(), "p1", "1")
	if len(groups) != 1 || store.lb.SecurityGroupID != "" {
		t.Fatalf("expected the group made but not recorded, got %+v, %q", groups, store.lb.SecurityGroupID)
	}

	lb = store.lb
	lb.State = StatePendingDelete
	store.lb, store.loseAfter = lb, 0
	w.process(context.Background(), &lb)
	if groups, _ := c.SecurityGroups(context.Background(), "p1", "1"); len(groups) != 0 {
		t.Fatalf("expected the unrecorded own group found and deleted, got %+v", groups)
	}
}

// Resuming a create whose own group was made keeps using it (it is not "chosen" again).
func TestWorker_ResumeKeepsOwnGroup(t *testing.T) {
	lb := pendingLB()
	lb.SecurityGroupIDs, lb.SecurityGroupID = []string{"sg-own"}, "sg-own"
	if spec := (&Worker{}).spec(&lb); len(spec.SecurityGroupIDs) != 0 || !spec.OwnGroup {
		t.Fatalf("the own group must not be passed as chosen, and the spec must have it: got %+v", spec)
	}
	lb.SecurityGroupIDs = []string{"sg-own", "sg-web"}
	if spec := (&Worker{}).spec(&lb); len(spec.SecurityGroupIDs) != 1 || spec.OwnGroup {
		t.Fatalf("with a chosen group, no own group is made: got %+v", spec)
	}
}

// A failed create cleans up and records the reason.
func TestWorker_FailedCreateCleansUp(t *testing.T) {
	lb := pendingLB()
	lb.NetworkID = fake.FailNetwork
	store := &memJobs{lb: lb}
	w, c := newTestWorker(store)
	w.process(context.Background(), &lb)

	if store.lb.State != StateError || c.deletes != 1 || c.Objects() != 0 || store.lb.PortID != "" {
		t.Fatalf("expected ERROR with everything cleaned up, got state %s, %d deletes, %d objects, %+v",
			store.lb.State, c.deletes, c.Objects(), store.lb)
	}
}
