package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/migrations"
)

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

// migrate creates required tables if not already present.
func (r *Repository) migrate(ctx context.Context) error {
	_, err := r.pool.Exec(ctx, migrations.UpSQL)
	return err
}

// SaveRouteWithTx saves a route, pool, targets, and WAF policy in a single ACID transaction.
func (r *Repository) SaveRouteWithTx(ctx context.Context, route *domain.CaddyRoute) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	domainsJSON, _ := json.Marshal(route.Domains)
	portsJSON, _ := json.Marshal(route.ListenPorts)

	// Upsert route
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

	// Upsert pool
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

	// Delete old targets and re-insert
	if _, err := tx.Exec(ctx, `DELETE FROM upstream_targets WHERE pool_id = $1`, route.Pool.ID); err != nil {
		return err
	}
	for _, t := range route.Pool.Targets {
		if _, err := tx.Exec(ctx, `INSERT INTO upstream_targets (id, pool_id, dial, weight) VALUES ($1, $2, $3, $4)`, t.ID, route.Pool.ID, t.Dial, t.Weight); err != nil {
			return fmt.Errorf("failed to insert target %s: %w", t.Dial, err)
		}
	}

	// Upsert WAF Policy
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

// ListAllActiveRoutes returns all routes currently configured to compile into Caddy JSON.
func (r *Repository) ListAllActiveRoutes(ctx context.Context) ([]domain.CaddyRoute, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT r.id, r.name, r.domains, r.listen_ports, r.is_active, r.created_at, r.updated_at,
		       p.id, p.name, p.selection_policy, COALESCE(p.health_check_path, ''), COALESCE(p.health_check_interval, ''),
		       w.id, w.engine_mode, w.enable_crs, w.custom_directives, w.created_at, w.updated_at
		FROM caddy_routes r
		LEFT JOIN upstream_pools p ON r.id = p.route_id
		LEFT JOIN waf_policies w ON r.id = w.route_id
		WHERE r.is_active = TRUE
		ORDER BY r.created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var routes []domain.CaddyRoute
	for rows.Next() {
		var rt domain.CaddyRoute
		var domainsJSON, portsJSON []byte
		var poolID, poolName, policy, hcPath, hcInterval string
		var wafID, engineMode, customDir string
		var enableCRS bool
		var wafCreated, wafUpdated time.Time

		if err := rows.Scan(
			&rt.ID, &rt.Name, &domainsJSON, &portsJSON, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
			&poolID, &poolName, &policy, &hcPath, &hcInterval,
			&wafID, &engineMode, &enableCRS, &customDir, &wafCreated, &wafUpdated,
		); err != nil {
			return nil, err
		}

		_ = json.Unmarshal(domainsJSON, &rt.Domains)
		_ = json.Unmarshal(portsJSON, &rt.ListenPorts)

		rt.Pool = domain.UpstreamPool{
			ID:                  poolID,
			RouteID:             rt.ID,
			Name:                poolName,
			SelectionPolicy:     policy,
			HealthCheckPath:     hcPath,
			HealthCheckInterval: hcInterval,
		}

		rt.WAF = domain.WAFPolicy{
			ID:               wafID,
			RouteID:          rt.ID,
			EngineMode:       domain.WAFEngineMode(engineMode),
			EnableCRS:        enableCRS,
			CustomDirectives: customDir,
			CreatedAt:        wafCreated,
			UpdatedAt:        wafUpdated,
		}

		routes = append(routes, rt)
	}

	// Fetch targets for all pools
	for i := range routes {
		tRows, err := r.pool.Query(ctx, `SELECT id, dial, weight FROM upstream_targets WHERE pool_id = $1`, routes[i].Pool.ID)
		if err != nil {
			continue
		}
		for tRows.Next() {
			var tgt domain.UpstreamTarget
			tgt.PoolID = routes[i].Pool.ID
			if err := tRows.Scan(&tgt.ID, &tgt.Dial, &tgt.Weight); err == nil {
				routes[i].Pool.Targets = append(routes[i].Pool.Targets, tgt)
			}
		}
		tRows.Close()
	}

	return routes, nil
}

// GetRouteByID fetches a single route with its pool and WAF policy.
func (r *Repository) GetRouteByID(ctx context.Context, id string) (*domain.CaddyRoute, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT r.id, r.name, r.domains, r.listen_ports, r.is_active, r.created_at, r.updated_at,
		       COALESCE(p.id, ''), COALESCE(p.name, ''), COALESCE(p.selection_policy, 'round_robin'), COALESCE(p.health_check_path, ''), COALESCE(p.health_check_interval, ''),
		       COALESCE(w.id, ''), COALESCE(w.engine_mode, 'On'), COALESCE(w.enable_crs, true), COALESCE(w.custom_directives, ''), COALESCE(w.created_at, now()), COALESCE(w.updated_at, now())
		FROM caddy_routes r
		LEFT JOIN upstream_pools p ON r.id = p.route_id
		LEFT JOIN waf_policies w ON r.id = w.route_id
		WHERE r.id = $1
	`, id)

	var rt domain.CaddyRoute
	var domainsJSON, portsJSON []byte
	var poolID, poolName, policy, hcPath, hcInterval string
	var wafID, engineMode, customDir string
	var enableCRS bool
	var wafCreated, wafUpdated time.Time

	if err := row.Scan(
		&rt.ID, &rt.Name, &domainsJSON, &portsJSON, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
		&poolID, &poolName, &policy, &hcPath, &hcInterval,
		&wafID, &engineMode, &enableCRS, &customDir, &wafCreated, &wafUpdated,
	); err != nil {
		if err == pgx.ErrNoRows {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	_ = json.Unmarshal(domainsJSON, &rt.Domains)
	_ = json.Unmarshal(portsJSON, &rt.ListenPorts)

	rt.Pool = domain.UpstreamPool{
		ID:                  poolID,
		RouteID:             rt.ID,
		Name:                poolName,
		SelectionPolicy:     policy,
		HealthCheckPath:     hcPath,
		HealthCheckInterval: hcInterval,
	}

	rt.WAF = domain.WAFPolicy{
		ID:               wafID,
		RouteID:          rt.ID,
		EngineMode:       domain.WAFEngineMode(engineMode),
		EnableCRS:        enableCRS,
		CustomDirectives: customDir,
		CreatedAt:        wafCreated,
		UpdatedAt:        wafUpdated,
	}

	tRows, err := r.pool.Query(ctx, `SELECT id, dial, weight FROM upstream_targets WHERE pool_id = $1`, rt.Pool.ID)
	if err == nil {
		defer tRows.Close()
		for tRows.Next() {
			var tgt domain.UpstreamTarget
			tgt.PoolID = rt.Pool.ID
			if err := tRows.Scan(&tgt.ID, &tgt.Dial, &tgt.Weight); err == nil {
				rt.Pool.Targets = append(rt.Pool.Targets, tgt)
			}
		}
	}

	return &rt, nil
}

// DeleteRoute marks a route as inactive or deletes it.
func (r *Repository) DeleteRoute(ctx context.Context, id string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM caddy_routes WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// SaveRevision logs a compiled Caddy deployment and its outcome.
func (r *Repository) SaveRevision(ctx context.Context, rev *domain.ConfigRevision) error {
	query := `
		INSERT INTO config_revisions (id, compiled_json, caddy_status, caddy_error, applied_at)
		VALUES ($1, $2, $3, $4, $5);
	`
	_, err := r.pool.Exec(ctx, query, rev.ID, rev.CompiledJSON, rev.CaddyStatus, rev.CaddyError, rev.AppliedAt)
	return err
}
