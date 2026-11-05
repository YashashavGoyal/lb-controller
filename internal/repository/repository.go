// Package repository defines the persistence contracts the service layer depends on.
// Implementations live in sub-packages (for example repository/postgres).
package repository

import (
	"context"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

// Transactor runs fn in one transaction. Repository calls made with the ctx passed to fn
// join that transaction; it commits only if fn returns nil.
type Transactor interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error

	// LockChanges waits until no other controller instance is changing routes or revisions,
	// then holds that lock until the surrounding WithTx transaction ends. It must be called
	// inside WithTx, before reading anything the change depends on.
	LockChanges(ctx context.Context) error
}

// RouteRepository stores routes together with their upstream pool, targets and WAF policy.
type RouteRepository interface {
	SaveRoute(ctx context.Context, route *domain.CaddyRoute) error
	GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error)
	ListActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error
}

// RevisionRepository stores published config revisions.
type RevisionRepository interface {
	NextRevisionNumber(ctx context.Context) (int64, error)
	SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error
	LatestRevision(ctx context.Context) (*domain.ConfigRevision, error)
	// LatestRevisionNumber is a cheap check for the newest published revision; 0 if there is none.
	LatestRevisionNumber(ctx context.Context) (int64, error)
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)
}

// PodRepository stores the last config fetch of each data-plane pod.
type PodRepository interface {
	SavePod(ctx context.Context, pod domain.DataPlanePod) error
	ListPods(ctx context.Context, seenSince time.Time) ([]domain.DataPlanePod, error)
	DeletePodsSeenBefore(ctx context.Context, before time.Time) error
}

// Pinger reports whether the backing store is reachable.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Repository is everything the control plane persists.
type Repository interface {
	Transactor
	RouteRepository
	RevisionRepository
	PodRepository
	Pinger
}
