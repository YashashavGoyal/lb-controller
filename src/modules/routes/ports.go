package routes

import "context"

// Store is the persistence the route service depends on. Repository implements it on
// PostgreSQL; tests use an in-memory fake.
type Store interface {
	// WithTx runs fn in one transaction. Store calls made with the ctx passed to fn join
	// that transaction; it commits only if fn returns nil.
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	// LockChanges waits until no other controller instance is changing routes or revisions,
	// then holds that lock until the surrounding WithTx transaction ends.
	LockChanges(ctx context.Context) error

	SaveRoute(ctx context.Context, route *CaddyRoute) error
	GetRouteByID(ctx context.Context, id string) (*CaddyRoute, error)
	ListActiveRoutes(ctx context.Context) ([]CaddyRoute, error)
	DeleteRoute(ctx context.Context, id string) error

	NextRevisionNumber(ctx context.Context) (int64, error)
	SaveRevision(ctx context.Context, rev *ConfigRevision) error
	LatestRevision(ctx context.Context) (*ConfigRevision, error)
	// LatestRevisionNumber is a cheap check for the newest published revision; 0 if there is none.
	LatestRevisionNumber(ctx context.Context) (int64, error)
	ListRevisions(ctx context.Context, limit int) ([]ConfigRevision, error)
}

// ConfigCompiler turns the active routes into a data-plane config document.
// internal/caddy.Compiler implements it.
type ConfigCompiler interface {
	CompileJSON(routes []CaddyRoute, revision int64) ([]byte, error)
}

// ConfigValidator checks a compiled config the way a data-plane pod would load it.
// internal/caddy.Validator implements it.
type ConfigValidator interface {
	Validate(cfgJSON []byte) error
}
