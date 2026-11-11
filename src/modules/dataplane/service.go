package dataplane

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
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

	// cleanupEvery limits deleting forgotten pods to once a minute per instance, instead of
	// on every status read (each /pods request and /metrics scrape).
	cleanupEvery = time.Minute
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

	lastCleanup atomic.Int64 // unix nanos of the last forgotten-pod delete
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
		return nil, routes.ErrNoConfigPublished
	}
	return rev, nil
}

// CurrentRevisionNumber returns the newest published revision number, or 0 before the first.
// If it cannot be read, it returns a 503 error rather than 0: judging pods against revision 0
// would report every pod as up to date and a rollout as finished when it may not be.
func (s *Service) CurrentRevisionNumber(ctx context.Context) (int64, error) {
	rev, err := s.revisions.LatestRevision(ctx, 0)
	if err != nil {
		return 0, &apperror.AppError{
			Status:  http.StatusServiceUnavailable,
			Message: "Rollout status is unavailable: the current config revision cannot be read",
			Code:    apperror.CodeUnavailable,
			Err:     err,
		}
	}
	if rev == nil {
		return 0, nil
	}
	return rev.RevisionNumber, nil
}

// Pods returns every pod seen in the last hour with its rollout state.
func (s *Service) Pods(ctx context.Context) ([]PodStatus, error) {
	current, err := s.CurrentRevisionNumber(ctx)
	if err != nil {
		return nil, err
	}
	return s.podsAt(ctx, current)
}

// podsAt returns the pods with their state judged against revision current.
func (s *Service) podsAt(ctx context.Context, current int64) ([]PodStatus, error) {
	now := s.now()
	s.forgetOldPods(ctx, now)
	stored, err := s.pods.ListPods(ctx, now.Add(-forgetAfter))
	if err != nil {
		return nil, err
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

// Rollout summarizes how many pods run the newest revision. The revision is read once, so
// the pod states and current_revision always agree.
func (s *Service) Rollout(ctx context.Context) (*Rollout, error) {
	current, err := s.CurrentRevisionNumber(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := s.podsAt(ctx, current)
	if err != nil {
		return nil, err
	}
	out := &Rollout{CurrentRevision: current, Pods: pods, Total: len(pods)}
	for _, p := range pods {
		if p.State == PodCurrent {
			out.Updated++
		}
	}
	return out, nil
}

// forgetOldPods deletes pods gone for forgetAfter, at most once per cleanupEvery. ListPods
// already hides them, so skipping a cleanup only delays housekeeping.
func (s *Service) forgetOldPods(ctx context.Context, now time.Time) {
	last := s.lastCleanup.Load()
	if now.UnixNano()-last < int64(cleanupEvery) || !s.lastCleanup.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	if err := s.pods.DeletePodsSeenBefore(ctx, now.Add(-forgetAfter)); err != nil {
		logrus.WithError(err).Warn("Could not forget old pods")
	}
}

// hostOnly drops the port, so a pod without a name keeps one row however many connections it opens.
func hostOnly(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}
