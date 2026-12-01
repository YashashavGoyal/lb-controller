package routes

import "context"

// Store is the persistence the route service depends on. Repository implements it on
// PostgreSQL; tests use an in-memory fake. Every read and write is limited to one load
// balancer (lbID): routes and revisions of other load balancers are never visible.
type Store interface {
	// WithTx runs fn in one transaction. Store calls made with the ctx passed to fn join
	// that transaction; it commits only if fn returns nil.
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
	// LockChanges waits until no other controller instance is changing this load balancer's
	// routes or revisions, then holds that lock until the surrounding WithTx transaction ends.
	LockChanges(ctx context.Context, lbID string) error

	// LockShared takes key's lock in shared mode until the transaction ends. Route changes hold
	// the locks of the target groups and WAF policies they compile with; a change to one of
	// those takes its lock exclusively.
	LockShared(ctx context.Context, key string) error
	// TargetGroupIDsOfLB returns the target groups lbID's routes forward to.
	TargetGroupIDsOfLB(ctx context.Context, lbID string) ([]string, error)
	// LBsUsingTargetGroup returns the load balancers with a route that forwards to group id.
	LBsUsingTargetGroup(ctx context.Context, id string) ([]string, error)
	// WAFPolicyIDsOfLB returns the WAF policies lbID's routes use.
	WAFPolicyIDsOfLB(ctx context.Context, lbID string) ([]string, error)
	// LBsUsingWAFPolicy returns the load balancers with a route that uses policy id.
	LBsUsingWAFPolicy(ctx context.Context, id string) ([]string, error)

	// ListLBIDs returns every load balancer, so startup can publish a config for each.
	ListLBIDs(ctx context.Context) ([]string, error)

	// SaveRoute saves route under route.LBID.
	SaveRoute(ctx context.Context, route *CaddyRoute) error
	GetRouteByID(ctx context.Context, lbID, id string) (*CaddyRoute, error)
	// ListActiveRoutes returns lbID's active routes with their rules, and the target groups of
	// their forward actions and their WAF policies loaded (Action.TargetGroup, WAFPolicy; nil
	// for one outside the load balancer's project and region).
	ListActiveRoutes(ctx context.Context, lbID string) ([]CaddyRoute, error)
	DeleteRoute(ctx context.Context, lbID, id string) error

	// NextRevisionNumber reserves the next number of lbID's own counter (1, 2, ...).
	// Called inside the publish transaction, after LockChanges.
	NextRevisionNumber(ctx context.Context, lbID string) (int64, error)
	// SaveRevision saves rev under rev.LBID.
	SaveRevision(ctx context.Context, rev *ConfigRevision) error
	LatestRevision(ctx context.Context, lbID string) (*ConfigRevision, error)
	// LatestRevisionNumber is a cheap check for the newest published revision; 0 if there is none.
	LatestRevisionNumber(ctx context.Context, lbID string) (int64, error)
	ListRevisions(ctx context.Context, lbID string, limit int) ([]ConfigRevision, error)
}

// ConfigCompiler turns one load balancer's active routes into its data-plane config document.
// internal/caddy.Compiler implements it.
type ConfigCompiler interface {
	CompileJSON(lbID string, routes []CaddyRoute, revision int64) ([]byte, error)
}

// ConfigValidator checks a compiled config the way a data-plane pod would load it.
// internal/caddy.Validator implements it.
type ConfigValidator interface {
	Validate(cfgJSON []byte) error
}
