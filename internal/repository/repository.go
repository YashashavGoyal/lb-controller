// Package repository defines the persistence contracts the service layer depends on.
// Implementations live in sub-packages (for example repository/postgres).
package repository

import (
	"context"

	"github.com/lb/control-plane/internal/domain"
)

// Transactor runs fn in one transaction. Repository calls made with the ctx passed to fn
// join that transaction; it commits only if fn returns nil.
type Transactor interface {
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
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
	ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error)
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
	Pinger
}
