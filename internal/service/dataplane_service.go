package service

import (
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

// A pod that has not fetched for staleAfterPolls poll intervals is stale: it is down, cut off,
// or Caddy stopped polling after failing to load a config. Pods gone for forgetAfter are dropped.
const (
	staleAfterPolls = 3
	forgetAfter     = time.Hour
)

// Pod states shown in the API and UI.
const (
	PodCurrent  = "current"  // running the newest revision
	PodUpdating = "updating" // fetched recently but still on an older revision
	PodStale    = "stale"    // has not fetched for a while
)

// PodStatus is what the controller knows about one data-plane pod.
type PodStatus struct {
	Name       string    `json:"name"`
	Revision   int64     `json:"revision"`
	LastSeen   time.Time `json:"last_seen"`
	RemoteAddr string    `json:"remote_addr"`
	State      string    `json:"state"`
}

type podTracker struct {
	mu         sync.Mutex
	staleAfter time.Duration
	pods       map[string]PodStatus
	now        func() time.Time
}

func newPodTracker(pollInterval time.Duration) *podTracker {
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	return &podTracker{
		staleAfter: staleAfterPolls * pollInterval,
		pods:       make(map[string]PodStatus),
		now:        time.Now,
	}
}

func (t *podTracker) seen(name string, revision int64, remoteAddr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pods[name] = PodStatus{Name: name, Revision: revision, LastSeen: t.now().UTC(), RemoteAddr: remoteAddr}
}

func (t *podTracker) list(currentRevision int64) []PodStatus {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	out := make([]PodStatus, 0, len(t.pods))
	for name, p := range t.pods {
		age := now.Sub(p.LastSeen)
		if age > forgetAfter {
			delete(t.pods, name)
			continue
		}
		switch {
		case age > t.staleAfter:
			p.State = PodStale
		case p.Revision < currentRevision:
			p.State = PodUpdating
		default:
			p.State = PodCurrent
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// DataPlaneService serves the published config to Caddy pods and tracks their rollout state.
type DataPlaneService struct {
	revisions RevisionSource
	pods      *podTracker
}

// NewDataPlaneService builds the service. pollInterval is how often pods fetch config;
// it decides when a pod counts as stale.
func NewDataPlaneService(revisions RevisionSource, pollInterval time.Duration) *DataPlaneService {
	return &DataPlaneService{revisions: revisions, pods: newPodTracker(pollInterval)}
}

// Config records that a pod asked for config and returns the newest revision.
// runningRevision is the revision the pod reports it is running (0 for the bootstrap config).
func (s *DataPlaneService) Config(podName string, runningRevision int64, remoteAddr string) (*domain.ConfigRevision, error) {
	if podName == "" {
		podName = remoteAddr
	}
	s.pods.seen(podName, runningRevision, remoteAddr)

	rev := s.revisions.CurrentRevision()
	if rev == nil {
		return nil, fmt.Errorf("%w: no config has been published yet", domain.ErrNotFound)
	}
	return rev, nil
}

// CurrentRevision returns the newest published revision, or nil before the first one.
func (s *DataPlaneService) CurrentRevision() *domain.ConfigRevision {
	return s.revisions.CurrentRevision()
}

// Pods returns every pod seen in the last hour with its rollout state.
func (s *DataPlaneService) Pods() []PodStatus {
	var current int64
	if rev := s.revisions.CurrentRevision(); rev != nil {
		current = rev.RevisionNumber
	}
	return s.pods.list(current)
}
