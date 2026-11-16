package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/lb/control-plane/internal/database"
)

var _ Store = (*Repository)(nil)

// Repository is the PostgreSQL implementation of Store. It holds SQL only; business rules
// live in Service.
type Repository struct {
	db *database.DB
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return r.db.WithTx(ctx, fn)
}

func (r *Repository) LockChanges(ctx context.Context, lbID string) error {
	return r.db.LockChanges(ctx, lbID)
}

// ListLBIDs returns the ID of every load balancer.
func (r *Repository) ListLBIDs(ctx context.Context) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT id FROM lbs ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SaveRoute saves a route, pool, targets, and WAF policy atomically.
func (r *Repository) SaveRoute(ctx context.Context, route *CaddyRoute) error {
	tx, err := r.db.Conn(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	domainsJSON, err := json.Marshal(route.Domains)
	if err != nil {
		return err
	}
	portsJSON, err := json.Marshal(route.ListenPorts)
	if err != nil {
		return err
	}

	routeQuery := `
		INSERT INTO caddy_routes (id, lb_id, name, domains, listen_ports, is_active, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			domains = EXCLUDED.domains,
			listen_ports = EXCLUDED.listen_ports,
			is_active = EXCLUDED.is_active,
			updated_at = EXCLUDED.updated_at
		WHERE caddy_routes.lb_id = EXCLUDED.lb_id;
	`
	if _, err := tx.Exec(ctx, routeQuery, route.ID, route.LBID, route.Name, domainsJSON, portsJSON, route.IsActive, route.CreatedAt, route.UpdatedAt); err != nil {
		return fmt.Errorf("failed to save route: %w", err)
	}

	poolQuery := `
		INSERT INTO upstream_pools (id, route_id, name, selection_policy, health_check_path, health_check_interval)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			selection_policy = EXCLUDED.selection_policy,
			health_check_path = EXCLUDED.health_check_path,
			health_check_interval = EXCLUDED.health_check_interval;
	`
	if _, err := tx.Exec(ctx, poolQuery, route.Pool.ID, route.ID, route.Pool.Name, route.Pool.SelectionPolicy, route.Pool.HealthCheckPath, route.Pool.HealthCheckInterval); err != nil {
		return fmt.Errorf("failed to save upstream pool: %w", err)
	}

	// Replace targets, keeping the caller's order (it matters for the "first" policy).
	if _, err := tx.Exec(ctx, `DELETE FROM upstream_targets WHERE pool_id = $1`, route.Pool.ID); err != nil {
		return err
	}
	for i, t := range route.Pool.Targets {
		if _, err := tx.Exec(ctx, `INSERT INTO upstream_targets (id, pool_id, dial, weight, position) VALUES ($1, $2, $3, $4, $5)`, t.ID, route.Pool.ID, t.Dial, t.Weight, i); err != nil {
			return fmt.Errorf("failed to insert target %s: %w", t.Dial, err)
		}
	}

	wafQuery := `
		INSERT INTO waf_policies (id, route_id, engine_mode, enable_crs, custom_directives, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			engine_mode = EXCLUDED.engine_mode,
			enable_crs = EXCLUDED.enable_crs,
			custom_directives = EXCLUDED.custom_directives,
			updated_at = EXCLUDED.updated_at;
	`
	if _, err := tx.Exec(ctx, wafQuery, route.WAF.ID, route.ID, string(route.WAF.EngineMode), route.WAF.EnableCRS, route.WAF.CustomDirectives, route.WAF.CreatedAt, route.WAF.UpdatedAt); err != nil {
		return fmt.Errorf("failed to save waf policy: %w", err)
	}

	return tx.Commit(ctx)
}

const selectRoutes = `
	SELECT r.id, r.lb_id, r.name, r.domains, r.listen_ports, r.is_active, r.created_at, r.updated_at,
	       COALESCE(p.id, ''), COALESCE(p.name, ''), COALESCE(p.selection_policy, 'round_robin'), COALESCE(p.health_check_path, ''), COALESCE(p.health_check_interval, ''),
	       COALESCE(w.id, ''), COALESCE(w.engine_mode, 'On'), COALESCE(w.enable_crs, true), COALESCE(w.custom_directives, ''), COALESCE(w.created_at, r.created_at), COALESCE(w.updated_at, r.updated_at)
	FROM caddy_routes r
	LEFT JOIN upstream_pools p ON r.id = p.route_id
	LEFT JOIN waf_policies w ON r.id = w.route_id
`

func scanRoute(row pgx.Row) (CaddyRoute, error) {
	var rt CaddyRoute
	var domainsJSON, portsJSON []byte
	var engineMode string

	err := row.Scan(
		&rt.ID, &rt.LBID, &rt.Name, &domainsJSON, &portsJSON, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
		&rt.Pool.ID, &rt.Pool.Name, &rt.Pool.SelectionPolicy, &rt.Pool.HealthCheckPath, &rt.Pool.HealthCheckInterval,
		&rt.WAF.ID, &engineMode, &rt.WAF.EnableCRS, &rt.WAF.CustomDirectives, &rt.WAF.CreatedAt, &rt.WAF.UpdatedAt,
	)
	if err != nil {
		return rt, err
	}
	if err := json.Unmarshal(domainsJSON, &rt.Domains); err != nil {
		return rt, fmt.Errorf("route %s has corrupt domains: %w", rt.ID, err)
	}
	if err := json.Unmarshal(portsJSON, &rt.ListenPorts); err != nil {
		return rt, fmt.Errorf("route %s has corrupt listen ports: %w", rt.ID, err)
	}
	rt.Pool.RouteID = rt.ID
	rt.WAF.RouteID = rt.ID
	rt.WAF.EngineMode = WAFEngineMode(engineMode)
	return rt, nil
}

// loadTargets fills in targets for all given routes with one query.
func (r *Repository) loadTargets(ctx context.Context, routes []CaddyRoute) error {
	byPool := make(map[string]*CaddyRoute, len(routes))
	poolIDs := make([]string, 0, len(routes))
	for i := range routes {
		routes[i].Pool.Targets = []UpstreamTarget{}
		if routes[i].Pool.ID != "" {
			byPool[routes[i].Pool.ID] = &routes[i]
			poolIDs = append(poolIDs, routes[i].Pool.ID)
		}
	}
	if len(poolIDs) == 0 {
		return nil
	}

	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT id, pool_id, dial, weight FROM upstream_targets WHERE pool_id = ANY($1) ORDER BY pool_id, position, id`, poolIDs)
	if err != nil {
		return fmt.Errorf("failed to load upstream targets: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var tgt UpstreamTarget
		if err := rows.Scan(&tgt.ID, &tgt.PoolID, &tgt.Dial, &tgt.Weight); err != nil {
			return fmt.Errorf("failed to scan upstream target: %w", err)
		}
		if rt := byPool[tgt.PoolID]; rt != nil {
			rt.Pool.Targets = append(rt.Pool.Targets, tgt)
		}
	}
	return rows.Err()
}

// ListActiveRoutes returns all routes currently configured to compile into Caddy JSON.
func (r *Repository) ListActiveRoutes(ctx context.Context, lbID string) ([]CaddyRoute, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, selectRoutes+` WHERE r.lb_id = $1 AND r.is_active = TRUE ORDER BY r.created_at ASC, r.id ASC`, lbID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	routes := []CaddyRoute{}
	for rows.Next() {
		rt, err := scanRoute(rows)
		if err != nil {
			return nil, err
		}
		routes = append(routes, rt)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	if err := r.loadTargets(ctx, routes); err != nil {
		return nil, err
	}
	return routes, nil
}

// GetRouteByID fetches a single route with its pool and WAF policy.
func (r *Repository) GetRouteByID(ctx context.Context, lbID, id string) (*CaddyRoute, error) {
	rt, err := scanRoute(r.db.Conn(ctx).QueryRow(ctx, selectRoutes+` WHERE r.lb_id = $1 AND r.id = $2`, lbID, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRouteNotFound
		}
		return nil, err
	}

	routes := []CaddyRoute{rt}
	if err := r.loadTargets(ctx, routes); err != nil {
		return nil, err
	}
	return &routes[0], nil
}

// DeleteRoute removes a route; its pool, targets and WAF policy cascade.
func (r *Repository) DeleteRoute(ctx context.Context, lbID, id string) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM caddy_routes WHERE lb_id = $1 AND id = $2`, lbID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrRouteNotFound
	}
	return nil
}

// NextRevisionNumber reserves the next revision number of lbID, so a config can carry its own
// number before it is saved. Numbers count per load balancer. It must run in the publish
// transaction after LockChanges: a rollback gives the number back, which is safe because no
// pod ever saw an uncommitted revision.
func (r *Repository) NextRevisionNumber(ctx context.Context, lbID string) (int64, error) {
	var n int64
	err := r.db.Conn(ctx).QueryRow(ctx, `UPDATE lbs SET revision_counter = revision_counter + 1 WHERE id = $1 RETURNING revision_counter`, lbID).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("load balancer %q not found", lbID)
	}
	return n, err
}

// SaveRevision stores a published config revision.
func (r *Repository) SaveRevision(ctx context.Context, rev *ConfigRevision) error {
	query := `
		INSERT INTO config_revisions (id, lb_id, revision_number, trigger, compiled_json, caddy_status, caddy_error, applied_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8);
	`
	_, err := r.db.Conn(ctx).Exec(ctx, query, rev.ID, rev.LBID, rev.RevisionNumber, rev.Trigger, rev.CompiledJSON, rev.CaddyStatus, rev.CaddyError, rev.AppliedAt)
	return err
}

// LatestRevisionNumber returns the newest published revision number, or 0 if there is none.
func (r *Repository) LatestRevisionNumber(ctx context.Context, lbID string) (int64, error) {
	var n int64
	err := r.db.Conn(ctx).QueryRow(ctx, `SELECT COALESCE(MAX(revision_number), 0) FROM config_revisions WHERE lb_id = $1 AND caddy_status = $2`,
		lbID, RevisionPublished).Scan(&n)
	return n, err
}

// LatestRevision returns the newest published revision, including its config.
// Rows from the old push model (APPLIED/REJECTED) are ignored: their configs cannot poll.
func (r *Repository) LatestRevision(ctx context.Context, lbID string) (*ConfigRevision, error) {
	var rev ConfigRevision
	err := r.db.Conn(ctx).QueryRow(ctx, `
		SELECT id, lb_id, revision_number, trigger, compiled_json, caddy_status, COALESCE(caddy_error, ''), applied_at
		FROM config_revisions
		WHERE lb_id = $1 AND caddy_status = $2
		ORDER BY revision_number DESC
		LIMIT 1
	`, lbID, RevisionPublished).Scan(&rev.ID, &rev.LBID, &rev.RevisionNumber, &rev.Trigger, &rev.CompiledJSON, &rev.CaddyStatus, &rev.CaddyError, &rev.AppliedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoRevision
	}
	if err != nil {
		return nil, err
	}
	return &rev, nil
}

// ListRevisions returns the most recent revisions, newest first, without their compiled JSON.
func (r *Repository) ListRevisions(ctx context.Context, lbID string, limit int) ([]ConfigRevision, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT id, lb_id, revision_number, trigger, caddy_status, COALESCE(caddy_error, ''), applied_at
		FROM config_revisions
		WHERE lb_id = $1
		ORDER BY revision_number DESC
		LIMIT $2
	`, lbID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	revs := []ConfigRevision{}
	for rows.Next() {
		var rev ConfigRevision
		if err := rows.Scan(&rev.ID, &rev.LBID, &rev.RevisionNumber, &rev.Trigger, &rev.CaddyStatus, &rev.CaddyError, &rev.AppliedAt); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	return revs, rows.Err()
}
