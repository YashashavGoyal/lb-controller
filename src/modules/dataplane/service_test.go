package dataplane_test

import (
	"context"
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
	mu   sync.Mutex
	pods map[string]dataplane.Pod
}

func newFakePods() *fakePods { return &fakePods{pods: map[string]dataplane.Pod{}} }

func (f *fakePods) SavePod(_ context.Context, p dataplane.Pod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pods[p.Name] = p
	return nil
}

func (f *fakePods) ListPods(_ context.Context, since time.Time) ([]dataplane.Pod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []dataplane.Pod{}
	for _, p := range f.pods {
		if !p.LastSeen.Before(since) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *fakePods) DeletePodsSeenBefore(_ context.Context, before time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, p := range f.pods {
		if p.LastSeen.Before(before) {
			delete(f.pods, name)
		}
	}
	return nil
}

// fakeRevisions serves one revision, or none while rev is nil.
type fakeRevisions struct{ rev *routes.ConfigRevision }

func (f *fakeRevisions) LatestRevision(context.Context, int64) (*routes.ConfigRevision, error) {
	return f.rev, nil
}

func TestConfig_NoRevisionYetIs503(t *testing.T) {
	svc := dataplane.NewService(&fakeRevisions{}, newFakePods(), pollInterval)
	_, err := svc.Config(context.Background(), "caddy-0", 0, "10.42.0.5:4000")
	ae, ok := apperror.As(err)
	if !ok || ae.Status != http.StatusServiceUnavailable || ae.Code != routes.CodeNoConfigPublished {
		t.Fatalf("expected 503 NO_CONFIG_PUBLISHED before the first publish, got %v", err)
	}
}

func TestRollout_TracksPodStates(t *testing.T) {
	ctx := context.Background()
	revs := &fakeRevisions{rev: &routes.ConfigRevision{RevisionNumber: 4, CompiledJSON: `{}`}}
	svc := dataplane.NewService(revs, newFakePods(), pollInterval)

	if _, err := svc.Config(ctx, "caddy-0", 4, "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if _, err := svc.Config(ctx, "caddy-1", 3, "10.42.0.6:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}

	r, err := svc.Rollout(ctx)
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

	if _, err := a.Config(ctx, "caddy-0", 1, "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	// A pod without a name is keyed by IP, so new connections do not add rows.
	for _, addr := range []string{"10.42.0.9:5001", "10.42.0.9:5002"} {
		if _, err := a.Config(ctx, "", 1, addr); err != nil {
			t.Fatalf("fetch failed: %v", err)
		}
	}

	pods, err := b.Pods(ctx)
	if err != nil || len(pods) != 2 || pods[0].Name != "10.42.0.9" || pods[1].Name != "caddy-0" {
		t.Fatalf("expected b to list both pods that fetched from a, got %+v (%v)", pods, err)
	}
}
