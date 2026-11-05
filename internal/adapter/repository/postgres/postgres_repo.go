package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/migrations"
)

// querier is satisfied by both *pgxpool.Pool and pgx.Tx, so every method works inside or outside WithTx.
type querier interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txKey struct{}

type Repository struct {
	pool *pgxpool.Pool
}

func NewRepository(ctx context.Context, databaseURL string) (*Repository, error) {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid database url: %w", err)
	}

	config.MaxConns = 10
	config.MinConns = 2
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create postgres connection pool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("failed to ping neon postgres: %w", err)
	}

	repo := &Repository{pool: pool}
	if err := repo.migrate(ctx); err != nil {
		return nil, fmt.Errorf("failed to auto-migrate database tables: %w", err)
	}

	return repo, nil
}

func (r *Repository) Close() {
	if r.pool != nil {
		r.pool.Close()
	}
}

func (r *Repository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

// migrate applies every embedded up migration; they are all idempotent.
func (r *Repository) migrate(ctx context.Context) error {
	scripts, err := migrations.Up()
	if err != nil {
		return err
	}
	for _, sql := range scripts {
		if _, err := r.pool.Exec(ctx, sql); err != nil {
			return err
		}
	}
	return nil
}

// WithTx runs fn in one database transaction. Repository calls made with the ctx passed
// to fn join that transaction. It commits only if fn returns nil.
func (r *Repository) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tx, err := r.db(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	if err := fn(context.WithValue(ctx, txKey{}, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) db(ctx context.Context) querier {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return tx
	}
	return r.pool
}

// SaveRouteWithTx saves a route, pool, targets, and WAF policy atomically.
func (r *Repository) SaveRouteWithTx(ctx context.Context, route *domain.CaddyRoute) error {
	tx, err := r.db(ctx).Begin(ctx)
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
		INSERT INTO caddy_routes (id, name, domains, listen_ports, is_active, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			domains = EXCLUDED.domains,
			listen_ports = EXCLUDED.listen_ports,
			is_active = EXCLUDED.is_active,
			updated_at = EXCLUDED.updated_at;
	`
	if _, err := tx.Exec(ctx, routeQuery, route.ID, route.Name, domainsJSON, portsJSON, route.IsActive, route.CreatedAt, route.UpdatedAt); err != nil {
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
	SELECT r.id, r.name, r.domains, r.listen_ports, r.is_active, r.created_at, r.updated_at,
	       COALESCE(p.id, ''), COALESCE(p.name, ''), COALESCE(p.selection_policy, 'round_robin'), COALESCE(p.health_check_path, ''), COALESCE(p.health_check_interval, ''),
	       COALESCE(w.id, ''), COALESCE(w.engine_mode, 'On'), COALESCE(w.enable_crs, true), COALESCE(w.custom_directives, ''), COALESCE(w.created_at, r.created_at), COALESCE(w.updated_at, r.updated_at)
	FROM caddy_routes r
	LEFT JOIN upstream_pools p ON r.id = p.route_id
	LEFT JOIN waf_policies w ON r.id = w.route_id
`

func scanRoute(row pgx.Row) (domain.CaddyRoute, error) {
	var rt domain.CaddyRoute
	var domainsJSON, portsJSON []byte
	var engineMode string

	err := row.Scan(
		&rt.ID, &rt.Name, &domainsJSON, &portsJSON, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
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
	rt.WAF.EngineMode = domain.WAFEngineMode(engineMode)
	return rt, nil
}

// loadTargets fills in targets for all given routes with one query.
func (r *Repository) loadTargets(ctx context.Context, routes []domain.CaddyRoute) error {
	byPool := make(map[string]*domain.CaddyRoute, len(routes))
	poolIDs := make([]string, 0, len(routes))
	for i := range routes {
		routes[i].Pool.Targets = []domain.UpstreamTarget{}
		if routes[i].Pool.ID != "" {
			byPool[routes[i].Pool.ID] = &routes[i]
			poolIDs = append(poolIDs, routes[i].Pool.ID)
		}
	}
	if len(poolIDs) == 0 {
		return nil
	}

	rows, err := r.db(ctx).Query(ctx, `SELECT id, pool_id, dial, weight FROM upstream_targets WHERE pool_id = ANY($1) ORDER BY pool_id, position, id`, poolIDs)
	if err != nil {
		return fmt.Errorf("failed to load upstream targets: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var tgt domain.UpstreamTarget
		if err := rows.Scan(&tgt.ID, &tgt.PoolID, &tgt.Dial, &tgt.Weight); err != nil {
			return fmt.Errorf("failed to scan upstream target: %w", err)
		}
		if rt := byPool[tgt.PoolID]; rt != nil {
			rt.Pool.Targets = append(rt.Pool.Targets, tgt)
		}
	}
	return rows.Err()
}

// ListAllActiveRoutes returns all routes currently configured to compile into Caddy JSON.
func (r *Repository) ListAllActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error) {
	rows, err := r.db(ctx).Query(ctx, selectRoutes+` WHERE r.is_active = TRUE ORDER BY r.created_at ASC, r.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	routes := []domain.CaddyRoute{}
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
func (r *Repository) GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error) {
	rt, err := scanRoute(r.db(ctx).QueryRow(ctx, selectRoutes+` WHERE r.id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	routes := []domain.CaddyRoute{rt}
	if err := r.loadTargets(ctx, routes); err != nil {
		return nil, err
	}
	return &routes[0], nil
}

// DeleteRoute removes a route; its pool, targets and WAF policy cascade.
func (r *Repository) DeleteRoute(ctx context.Context, id string) error {
	tag, err := r.db(ctx).Exec(ctx, `DELETE FROM caddy_routes WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// NextRevisionNumber reserves the next revision number, so a config can carry its own
// number before it is saved. Numbers from rolled-back transactions are skipped.
func (r *Repository) NextRevisionNumber(ctx context.Context) (int64, error) {
	var n int64
	err := r.db(ctx).QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('config_revisions', 'revision_number'))`).Scan(&n)
	return n, err
}

// SaveRevision stores a published config revision.
func (r *Repository) SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error {
	query := `
		INSERT INTO config_revisions (id, revision_number, trigger, compiled_json, caddy_status, caddy_error, applied_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7);
	`
	_, err := r.db(ctx).Exec(ctx, query, rev.ID, rev.RevisionNumber, rev.Trigger, rev.CompiledJSON, rev.CaddyStatus, rev.CaddyError, rev.AppliedAt)
	return err
}

// LatestRevision returns the newest published revision, including its config.
// Rows from the old push model (APPLIED/REJECTED) are ignored: their configs cannot poll.
func (r *Repository) LatestRevision(ctx context.Context) (*domain.ConfigRevision, error) {
	var rev domain.ConfigRevision
	err := r.db(ctx).QueryRow(ctx, `
		SELECT id, revision_number, trigger, compiled_json, caddy_status, COALESCE(caddy_error, ''), applied_at
		FROM config_revisions
		WHERE caddy_status = $1
		ORDER BY revision_number DESC
		LIMIT 1
	`, domain.RevisionPublished).Scan(&rev.ID, &rev.RevisionNumber, &rev.Trigger, &rev.CompiledJSON, &rev.CaddyStatus, &rev.CaddyError, &rev.AppliedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &rev, nil
}

// ListRevisions returns the most recent revisions, newest first, without their compiled JSON.
func (r *Repository) ListRevisions(ctx context.Context, limit int) ([]domain.ConfigRevision, error) {
	rows, err := r.db(ctx).Query(ctx, `
		SELECT id, revision_number, trigger, caddy_status, COALESCE(caddy_error, ''), applied_at
		FROM config_revisions
		ORDER BY revision_number DESC
		LIMIT $1
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	revs := []domain.ConfigRevision{}
	for rows.Next() {
		var rev domain.ConfigRevision
		if err := rows.Scan(&rev.ID, &rev.RevisionNumber, &rev.Trigger, &rev.CaddyStatus, &rev.CaddyError, &rev.AppliedAt); err != nil {
			return nil, err
		}
		revs = append(revs, rev)
	}
	return revs, rows.Err()
}
