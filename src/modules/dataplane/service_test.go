package dataplane_test

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/src/modules/dataplane"
	"github.com/lb/control-plane/src/modules/routes"
)

const pollInterval = 5 * time.Second

// fakePods is an in-memory PodStore. Several services can share one, like controller
// instances sharing a database.
type fakePods struct {
	mu      sync.Mutex
	pods    map[string]dataplane.Pod
	deletes int
}

func newFakePods() *fakePods { return &fakePods{pods: map[string]dataplane.Pod{}} }

func (f *fakePods) SavePod(_ context.Context, p dataplane.Pod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pods[p.LBID+"/"+p.Name] = p
	return nil
}

func (f *fakePods) ListPods(_ context.Context, lbID string, since time.Time) ([]dataplane.Pod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []dataplane.Pod{}
	for _, p := range f.pods {
		if !p.LastSeen.Before(since) && (lbID == "" || p.LBID == lbID) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LBID != out[j].LBID {
			return out[i].LBID < out[j].LBID
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (f *fakePods) DeletePodsSeenBefore(_ context.Context, before time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	for name, p := range f.pods {
		if p.LastSeen.Before(before) {
			delete(f.pods, name)
		}
	}
	return nil
}

// The load balancer the tests' pods serve.
const lb = "lb-a"

// fakeRevisions serves one revision for every load balancer, or none while rev is nil.
type fakeRevisions struct{ rev *routes.ConfigRevision }

func (f *fakeRevisions) LatestRevision(context.Context, string, int64) (*routes.ConfigRevision, error) {
	return f.rev, nil
}

// perLBRevisions serves a different revision per load balancer; unknown ones have none.
type perLBRevisions map[string]*routes.ConfigRevision

func (f perLBRevisions) LatestRevision(_ context.Context, lbID string, _ int64) (*routes.ConfigRevision, error) {
	return f[lbID], nil
}

// risingRevisions returns a newer revision on every call, as if another change is published
// between any two reads.
type risingRevisions struct {
	mu sync.Mutex
	n  int64
}

func (f *risingRevisions) LatestRevision(context.Context, string, int64) (*routes.ConfigRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return &routes.ConfigRevision{RevisionNumber: f.n, CompiledJSON: `{}`}, nil
}

func TestRollout_StatesMatchCurrentRevision(t *testing.T) {
	ctx := context.Background()
	pods := newFakePods()
	_ = pods.SavePod(ctx, dataplane.Pod{LBID: lb, Name: "caddy-0", Revision: 1, LastSeen: time.Now()})
	svc := dataplane.NewService(&risingRevisions{}, pods, pollInterval)

	r, err := svc.Rollout(ctx, lb) // first read returns revision 1
	if err != nil {
		t.Fatal(err)
	}
	if r.CurrentRevision != 1 || r.Updated != 1 || r.Pods[0].State != dataplane.PodCurrent {
		t.Fatalf("pod states must be judged against the reported current revision, got %+v", r)
	}
}

// failingRevisions cannot read the current revision, as when the database is down and the
// instance has none in memory.
type failingRevisions struct{}

func (failingRevisions) LatestRevision(context.Context, string, int64) (*routes.ConfigRevision, error) {
	return nil, errors.New("database unreachable")
}

func TestRollout_RevisionUnreadableIs503(t *testing.T) {
	ctx := context.Background()
	pods := newFakePods()
	_ = pods.SavePod(ctx, dataplane.Pod{LBID: lb, Name: "caddy-0", Revision: 1, LastSeen: time.Now()})
	svc := dataplane.NewService(failingRevisions{}, pods, pollInterval)

	r, err := svc.Rollout(ctx, lb)
	ae, ok := apperror.As(err)
	if !ok || ae.Status != http.StatusServiceUnavailable || ae.Code != apperror.CodeUnavailable {
		t.Fatalf("expected 503 instead of judging pods against revision 0, got %+v, %v", r, err)
	}
}

func TestPods_ForgetsOldPodsAtMostOncePerMinute(t *testing.T) {
	ctx := context.Background()
	pods := newFakePods()
	svc := dataplane.NewService(&fakeRevisions{}, pods, pollInterval)
	for range 5 {
		if _, err := svc.Pods(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if pods.deletes != 1 {
		t.Fatalf("expected one cleanup for 5 reads within a minute, got %d", pods.deletes)
	}
}

func TestConfig_NoRevisionYetIs503(t *testing.T) {
	svc := dataplane.NewService(&fakeRevisions{}, newFakePods(), pollInterval)
	_, err := svc.Config(context.Background(), lb, "caddy-0", 0, "10.42.0.5:4000")
	ae, ok := apperror.As(err)
	if !ok || ae.Status != http.StatusServiceUnavailable || ae.Code != routes.CodeNoConfigPublished {
		t.Fatalf("expected 503 NO_CONFIG_PUBLISHED before the first publish, got %v", err)
	}
}

func TestRollout_TracksPodStates(t *testing.T) {
	ctx := context.Background()
	revs := &fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 4, CompiledJSON: `{}`}}
	svc := dataplane.NewService(revs, newFakePods(), pollInterval)

	if _, err := svc.Config(ctx, lb, "caddy-0", 4, "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if _, err := svc.Config(ctx, lb, "caddy-1", 3, "10.42.0.6:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}

	r, err := svc.Rollout(ctx, lb)
	if err != nil {
		t.Fatal(err)
	}
	if r.CurrentRevision != 4 || r.Total != 2 || r.Updated != 1 ||
		r.Pods[0].State != dataplane.PodCurrent || r.Pods[1].State != dataplane.PodUpdating {
		t.Fatalf("expected caddy-0 current and caddy-1 updating, got %+v", r)
	}
}

func TestPods_VisibleOnEveryInstance(t *testing.T) {
	ctx := context.Background()
	revs := &fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 1}}
	shared := newFakePods()
	a := dataplane.NewService(revs, shared, pollInterval)
	b := dataplane.NewService(revs, shared, pollInterval)

	if _, err := a.Config(ctx, lb, "caddy-0", 1, "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	// A pod without a name is keyed by IP, so new connections do not add rows.
	for _, addr := range []string{"10.42.0.9:5001", "10.42.0.9:5002"} {
		if _, err := a.Config(ctx, lb, "", 1, addr); err != nil {
			t.Fatalf("fetch failed: %v", err)
		}
	}

	pods, err := b.Pods(ctx)
	if err != nil || len(pods) != 2 || pods[0].Name != "10.42.0.9" || pods[1].Name != "caddy-0" {
		t.Fatalf("expected b to list both pods that fetched from a, got %+v (%v)", pods, err)
	}
}

func TestConfig_ServesThePodsOwnLoadBalancer(t *testing.T) {
	ctx := context.Background()
	revs := perLBRevisions{
		"lb-a":              {LBID: "lb-a", RevisionNumber: 3},
		"lb-b":              {LBID: "lb-b", RevisionNumber: 5},
		dataplane.DefaultLB: {LBID: dataplane.DefaultLB, RevisionNumber: 1},
	}
	pods := newFakePods()
	svc := dataplane.NewService(revs, pods, pollInterval)

	for lbID, want := range map[string]int64{"lb-a": 3, "lb-b": 5, "": 1} {
		rev, err := svc.Config(ctx, lbID, "caddy-0", 0, "10.42.0.5:4000")
		if err != nil || rev.RevisionNumber != want {
			t.Fatalf("pod of %q: expected revision %d, got %+v (%v)", lbID, want, rev, err)
		}
	}

	// An unknown load balancer gets 503 and leaves no pod row behind.
	if _, err := svc.Config(ctx, "lb-gone", "caddy-0", 0, "10.42.0.5:4000"); !errors.Is(err, routes.ErrNoConfigPublished) {
		t.Fatalf("expected NO_CONFIG_PUBLISHED for an unknown load balancer, got %v", err)
	}
	if all, _ := pods.ListPods(ctx, "", time.Time{}); len(all) != 3 {
		t.Fatalf("expected one pod row per known load balancer, got %+v", all)
	}

	// Each load balancer's rollout only shows its own pods, judged against its own revision.
	r, err := svc.Rollout(ctx, "lb-b")
	if err != nil || r.CurrentRevision != 5 || r.Total != 1 || r.Pods[0].LBID != "lb-b" {
		t.Fatalf("expected lb-b's rollout to show only its pod, got %+v (%v)", r, err)
	}
	all, err := svc.Pods(ctx)
	if err != nil || len(all) != 3 {
		t.Fatalf("expected every load balancer's pods for metrics, got %+v (%v)", all, err)
	}
}
