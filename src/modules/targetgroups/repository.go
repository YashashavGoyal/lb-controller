package targetgroups

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
)

// Errors the repository returns; the service turns them into API errors.
var (
	errNotFound  = errors.New("target group not found")
	errNameTaken = errors.New("name taken")
	errInUse     = errors.New("target group in use")
)

var _ Store = (*Repository)(nil)

// Repository is the PostgreSQL store of target groups. Routes reference groups by ID with
// ON DELETE RESTRICT, so the database itself refuses to delete a group a route uses.
type Repository struct {
	db *database.DB
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db}
}

func (r *Repository) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return r.db.WithTx(ctx, fn)
}

func (r *Repository) LockChanges(ctx context.Context, key string) error {
	return r.db.LockChanges(ctx, key)
}

const selectGroups = `
	SELECT id, project_id, region_id, name, protocol, port, network_id, algorithm,
	       hc_path, hc_interval_s, hc_timeout_s, healthy_threshold, unhealthy_threshold, created_at, updated_at
	FROM target_groups`

func scanGroup(row pgx.Row) (TargetGroup, error) {
	var g TargetGroup
	err := row.Scan(&g.ID, &g.ProjectID, &g.RegionID, &g.Name, &g.Protocol, &g.Port, &g.NetworkID, &g.Algorithm,
		&g.HealthCheck.Path, &g.HealthCheck.IntervalSeconds, &g.HealthCheck.TimeoutSeconds,
		&g.HealthCheck.HealthyThreshold, &g.HealthCheck.UnhealthyThreshold, &g.CreatedAt, &g.UpdatedAt)
	g.Targets, g.UsedBy = []Target{}, []Usage{}
	return g, err
}

// query runs a select of groups and fills in their targets (and usage, if withUsage).
func (r *Repository) query(ctx context.Context, withUsage bool, where string, args ...any) ([]TargetGroup, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, selectGroups+" "+where, args...)
	if err != nil {
		return nil, err
	}
	groups, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (TargetGroup, error) { return scanGroup(row) })
	if err != nil || len(groups) == 0 {
		return groups, err
	}
	byID := make(map[string]*TargetGroup, len(groups))
	ids := make([]string, len(groups))
	for i := range groups {
		byID[groups[i].ID], ids[i] = &groups[i], groups[i].ID
	}

	rows, err = r.db.Conn(ctx).Query(ctx, `SELECT id, target_group_id, server_id, ip, weight FROM targets
		WHERE target_group_id = ANY($1) ORDER BY target_group_id, position, id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t Target
		var gid string
		if err := rows.Scan(&t.ID, &gid, &t.ServerID, &t.IP, &t.Weight); err != nil {
			return nil, err
		}
		byID[gid].Targets = append(byID[gid].Targets, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()

	if withUsage {
		usage, err := r.usage(ctx, ids)
		if err != nil {
			return nil, err
		}
		for gid, us := range usage {
			byID[gid].UsedBy = us
		}
	}
	return groups, nil
}

// usage returns the routes that forward to each of ids.
func (r *Repository) usage(ctx context.Context, ids []string) (map[string][]Usage, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT u.tg, l.id, l.name, c.id, c.name, u.where_
		FROM (
			SELECT default_target_group_id AS tg, id AS route_id, 'default' AS where_, 0 AS prio
			FROM caddy_routes WHERE default_action = 'forward' AND default_target_group_id = ANY($1)
			UNION ALL
			SELECT target_group_id, route_id, 'rule ' || priority, priority
			FROM route_rules WHERE action = 'forward' AND target_group_id = ANY($1)
		) u
		JOIN caddy_routes c ON c.id = u.route_id
		JOIN lbs l ON l.id = c.lb_id
		ORDER BY l.name, c.name, u.prio`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Usage{}
	for rows.Next() {
		var gid string
		var u Usage
		if err := rows.Scan(&gid, &u.LBID, &u.LBName, &u.RouteID, &u.RouteName, &u.Where); err != nil {
			return nil, err
		}
		out[gid] = append(out[gid], u)
	}
	return out, rows.Err()
}

// List returns the scope's target groups by name, with targets and usage.
func (r *Repository) List(ctx context.Context, scope tenant.Scope) ([]TargetGroup, error) {
	groups, err := r.query(ctx, true, `WHERE project_id = $1 AND region_id = $2 ORDER BY name, id`, scope.ProjectID, scope.RegionID)
	if groups == nil && err == nil {
		groups = []TargetGroup{}
	}
	return groups, err
}

// Get returns the scope's group id, or errNotFound.
func (r *Repository) Get(ctx context.Context, scope tenant.Scope, id string) (*TargetGroup, error) {
	groups, err := r.query(ctx, true, `WHERE project_id = $1 AND region_id = $2 AND id = $3`, scope.ProjectID, scope.RegionID, id)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, errNotFound
	}
	return &groups[0], nil
}

// ForLB returns the groups among ids that are in the same project and region as load balancer
// lbID, by ID. Groups of other projects are left out, so a route cannot use them.
func (r *Repository) ForLB(ctx context.Context, lbID string, ids []string) (map[string]*TargetGroup, error) {
	out := map[string]*TargetGroup{}
	if len(ids) == 0 {
		return out, nil
	}
	groups, err := r.query(ctx, false, `WHERE id = ANY($2) AND (project_id, region_id) = (SELECT project_id, region_id FROM lbs WHERE id = $1)`, lbID, ids)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		out[groups[i].ID] = &groups[i]
	}
	return out, nil
}

// LBsUsing returns the load balancers with a route that forwards to group id.
func (r *Repository) LBsUsing(ctx context.Context, id string) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT DISTINCT c.lb_id FROM caddy_routes c
		WHERE c.default_target_group_id = $1
		   OR EXISTS (SELECT 1 FROM route_rules rr WHERE rr.route_id = c.id AND rr.target_group_id = $1)
		ORDER BY 1`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Insert stores a new group with its targets.
func (r *Repository) Insert(ctx context.Context, g *TargetGroup) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		INSERT INTO target_groups (id, project_id, region_id, name, protocol, port, network_id, algorithm,
			hc_path, hc_interval_s, hc_timeout_s, healthy_threshold, unhealthy_threshold, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		g.ID, g.ProjectID, g.RegionID, g.Name, g.Protocol, g.Port, g.NetworkID, g.Algorithm,
		g.HealthCheck.Path, g.HealthCheck.IntervalSeconds, g.HealthCheck.TimeoutSeconds,
		g.HealthCheck.HealthyThreshold, g.HealthCheck.UnhealthyThreshold, g.CreatedAt, g.UpdatedAt)
	if err != nil {
		return mapErr(err)
	}
	return r.saveTargets(ctx, g)
}

// Update replaces the group's settings and targets. Project, region and network never change.
func (r *Repository) Update(ctx context.Context, g *TargetGroup) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `
		UPDATE target_groups SET name = $4, protocol = $5, port = $6, algorithm = $7, hc_path = $8,
			hc_interval_s = $9, hc_timeout_s = $10, healthy_threshold = $11, unhealthy_threshold = $12, updated_at = $13
		WHERE id = $1 AND project_id = $2 AND region_id = $3`,
		g.ID, g.ProjectID, g.RegionID, g.Name, g.Protocol, g.Port, g.Algorithm, g.HealthCheck.Path,
		g.HealthCheck.IntervalSeconds, g.HealthCheck.TimeoutSeconds, g.HealthCheck.HealthyThreshold,
		g.HealthCheck.UnhealthyThreshold, g.UpdatedAt)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	return r.saveTargets(ctx, g)
}

// saveTargets replaces the group's targets, keeping their order.
func (r *Repository) saveTargets(ctx context.Context, g *TargetGroup) error {
	if _, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM targets WHERE target_group_id = $1`, g.ID); err != nil {
		return err
	}
	for i, t := range g.Targets {
		if _, err := r.db.Conn(ctx).Exec(ctx, `INSERT INTO targets (id, target_group_id, server_id, ip, weight, position) VALUES ($1, $2, $3, $4, $5, $6)`,
			t.ID, g.ID, t.ServerID, t.IP, t.Weight, i); err != nil {
			return fmt.Errorf("target %s: %w", t.IP, mapErr(err))
		}
	}
	return nil
}

// Delete removes the scope's group id. It returns errInUse while a route forwards to it.
func (r *Repository) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM target_groups WHERE project_id = $1 AND region_id = $2 AND id = $3`,
		scope.ProjectID, scope.RegionID, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	return nil
}

func mapErr(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			return errNameTaken
		case "23503": // foreign_key_violation
			return errInUse
		}
	}
	return err
}
