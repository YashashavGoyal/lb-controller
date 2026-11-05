package service

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/repository"
)

// A pod that has not fetched for staleAfterPolls poll intervals is stale: it is down, cut off,
// or Caddy stopped polling after failing to load a config. Pods gone for forgetAfter are dropped.
const (
	staleAfterPolls = 3
	forgetAfter     = time.Hour

	// podSaveTimeout bounds recording a pod's fetch, so a slow database never delays its config.
	podSaveTimeout = time.Second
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

// DataPlaneService serves the published config to Caddy pods and tracks their rollout state.
// Pod status lives in the database, so every controller instance reports the same pods.
type DataPlaneService struct {
	revisions  RevisionSource
	pods       repository.PodRepository
	staleAfter time.Duration
	now        func() time.Time
}

// NewDataPlaneService builds the service. pollInterval is how often pods fetch config;
// it decides when a pod counts as stale.
func NewDataPlaneService(revisions RevisionSource, pods repository.PodRepository, pollInterval time.Duration) *DataPlaneService {
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	return &DataPlaneService{
		revisions:  revisions,
		pods:       pods,
		staleAfter: staleAfterPolls * pollInterval,
		now:        time.Now,
	}
}

// Config records that a pod asked for config and returns the newest revision, never one older
// than runningRevision, the revision the pod reports it is running (0 for the bootstrap config).
func (s *DataPlaneService) Config(ctx context.Context, podName string, runningRevision int64, remoteAddr string) (*domain.ConfigRevision, error) {
	if podName == "" {
		podName = hostOnly(remoteAddr)
	}
	saveCtx, cancel := context.WithTimeout(ctx, podSaveTimeout)
	defer cancel()
	pod := domain.DataPlanePod{Name: podName, Revision: runningRevision, RemoteAddr: remoteAddr, LastSeen: s.now().UTC()}
	if err := s.pods.SavePod(saveCtx, pod); err != nil {
		slog.Warn("Could not record pod status", "pod", podName, "error", err)
	}

	rev, err := s.revisions.LatestRevision(ctx, runningRevision)
	if err != nil {
		return nil, err
	}
	if rev == nil {
		return nil, fmt.Errorf("%w: no config has been published yet", domain.ErrNotFound)
	}
	return rev, nil
}

// CurrentRevision returns the newest published revision, or nil before the first one.
func (s *DataPlaneService) CurrentRevision(ctx context.Context) (*domain.ConfigRevision, error) {
	return s.revisions.LatestRevision(ctx, 0)
}

// Pods returns every pod seen in the last hour with its rollout state.
func (s *DataPlaneService) Pods(ctx context.Context) ([]PodStatus, error) {
	now := s.now()
	if err := s.pods.DeletePodsSeenBefore(ctx, now.Add(-forgetAfter)); err != nil {
		slog.Warn("Could not forget old pods", "error", err)
	}
	stored, err := s.pods.ListPods(ctx, now.Add(-forgetAfter))
	if err != nil {
		return nil, err
	}

	var current int64
	if rev, err := s.revisions.LatestRevision(ctx, 0); err == nil && rev != nil {
		current = rev.RevisionNumber
	}

	out := make([]PodStatus, 0, len(stored))
	for _, p := range stored {
		st := PodStatus{Name: p.Name, Revision: p.Revision, LastSeen: p.LastSeen.UTC(), RemoteAddr: p.RemoteAddr}
		switch {
		case now.Sub(p.LastSeen) > s.staleAfter:
			st.State = PodStale
		case p.Revision < current:
			st.State = PodUpdating
		default:
			st.State = PodCurrent
		}
		out = append(out, st)
	}
	return out, nil
}

// hostOnly drops the port, so a pod without a name keeps one row however many connections it opens.
func hostOnly(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
