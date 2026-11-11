package dataplane

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/src/modules/routes"
)

// A pod that has not fetched for staleAfterPolls poll intervals is stale: it is down, cut off,
// or Caddy stopped polling after failing to load a config. Pods gone for forgetAfter are dropped.
const (
	staleAfterPolls = 3
	forgetAfter     = time.Hour

	// podSaveTimeout bounds recording a pod's fetch, so a slow database never delays its config.
	podSaveTimeout = time.Second
)

// RevisionSource exposes the newest published config revision. *routes.Service implements it.
type RevisionSource interface {
	// LatestRevision also picks up revisions other controller instances published, and never
	// returns one older than atLeast if the database has it. It returns nil before the first.
	LatestRevision(ctx context.Context, atLeast int64) (*routes.ConfigRevision, error)
}

// PodStore stores the last config fetch of each data-plane pod.
type PodStore interface {
	SavePod(ctx context.Context, pod Pod) error
	ListPods(ctx context.Context, seenSince time.Time) ([]Pod, error)
	DeletePodsSeenBefore(ctx context.Context, before time.Time) error
}

// Service serves the published config to Caddy pods and tracks their rollout state.
// Pod status lives in the database, so every controller instance reports the same pods.
type Service struct {
	revisions  RevisionSource
	pods       PodStore
	staleAfter time.Duration
	now        func() time.Time
}

// NewService builds the service. pollInterval is how often pods fetch config; it decides
// when a pod counts as stale.
func NewService(revisions RevisionSource, pods PodStore, pollInterval time.Duration) *Service {
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}
	return &Service{
		revisions:  revisions,
		pods:       pods,
		staleAfter: staleAfterPolls * pollInterval,
		now:        time.Now,
	}
}

// errNoConfigPublished makes Caddy treat the fetch as failed and retry next interval,
// keeping its current config.
func errNoConfigPublished() *apperror.AppError {
	return apperror.New(http.StatusServiceUnavailable, "No config has been published yet", routes.CodeNoConfigPublished)
}

// Config records that a pod asked for config and returns the newest revision, never one older
// than runningRevision, the revision the pod reports it is running (0 for the bootstrap config).
func (s *Service) Config(ctx context.Context, podName string, runningRevision int64, remoteAddr string) (*routes.ConfigRevision, error) {
	if podName == "" {
		podName = hostOnly(remoteAddr)
	}
	saveCtx, cancel := context.WithTimeout(ctx, podSaveTimeout)
	defer cancel()
	pod := Pod{Name: podName, Revision: runningRevision, RemoteAddr: remoteAddr, LastSeen: s.now().UTC()}
	if err := s.pods.SavePod(saveCtx, pod); err != nil {
		logrus.WithFields(logrus.Fields{"pod": podName}).WithError(err).Warn("Could not record pod status")
	}

	rev, err := s.revisions.LatestRevision(ctx, runningRevision)
	if err != nil {
		return nil, err
	}
	if rev == nil {
		return nil, errNoConfigPublished()
	}
	return rev, nil
}

// CurrentRevisionNumber returns the newest published revision number, or 0 before the first.
func (s *Service) CurrentRevisionNumber(ctx context.Context) int64 {
	if rev, err := s.revisions.LatestRevision(ctx, 0); err == nil && rev != nil {
		return rev.RevisionNumber
	}
	return 0
}

// Pods returns every pod seen in the last hour with its rollout state.
func (s *Service) Pods(ctx context.Context) ([]PodStatus, error) {
	now := s.now()
	if err := s.pods.DeletePodsSeenBefore(ctx, now.Add(-forgetAfter)); err != nil {
		logrus.WithError(err).Warn("Could not forget old pods")
	}
	stored, err := s.pods.ListPods(ctx, now.Add(-forgetAfter))
	if err != nil {
		return nil, err
	}

	current := s.CurrentRevisionNumber(ctx)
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

// Rollout summarizes how many pods run the newest revision.
func (s *Service) Rollout(ctx context.Context) (*Rollout, error) {
	pods, err := s.Pods(ctx)
	if err != nil {
		return nil, err
	}
	out := &Rollout{CurrentRevision: s.CurrentRevisionNumber(ctx), Pods: pods, Total: len(pods)}
	for _, p := range pods {
		if p.State == PodCurrent {
			out.Updated++
		}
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
