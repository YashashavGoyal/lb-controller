package wafpolicies

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
)

// Errors the repository returns; the service turns them into API errors.
var (
	errNotFound  = errors.New("waf policy not found")
	errNameTaken = errors.New("name taken")
	errInUse     = errors.New("waf policy in use")
)

var _ Store = (*Repository)(nil)

// Repository is the PostgreSQL store of WAF policies. Routes reference policies by ID with
// ON DELETE RESTRICT, so the database itself refuses to delete a policy a route uses.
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

const selectPolicies = `
	SELECT id, project_id, region_id, name, description, mode, crs_enabled, allowed_methods,
	       crs_protection, crs_protection_preview, ip_block, ip_allow, ip_trusted, ip_log_trusted, exclusions, custom_rules, custom_directives, created_at, updated_at
	FROM waf_policies`

// query runs a select of policies, with the routes using them if withUsage.
func (r *Repository) query(ctx context.Context, withUsage bool, where string, args ...any) ([]Policy, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, selectPolicies+" "+where, args...)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Policy, error) {
		var p Policy
		err := row.Scan(&p.ID, &p.ProjectID, &p.RegionID, &p.Name, &p.Description, &p.Mode,
			&p.ManagedRules.Enabled, &p.ManagedRules.AllowedMethods,
			&p.ManagedRules.Protection, &p.ManagedRules.ProtectionPreview, &p.IPLists.Block, &p.IPLists.Allow,
			&p.IPLists.Trusted, &p.IPLists.LogTrusted, &p.Exclusions, &p.CustomRules, &p.CustomDirectives, &p.CreatedAt, &p.UpdatedAt)
		p.UsedBy = []Usage{}
		return p, err
	})
	if err != nil || len(list) == 0 || !withUsage {
		return list, err
	}

	byID := make(map[string]*Policy, len(list))
	ids := make([]string, len(list))
	for i := range list {
		byID[list[i].ID], ids[i] = &list[i], list[i].ID
	}
	rows, err = r.db.Conn(ctx).Query(ctx, `
		SELECT c.waf_policy_id, l.id, l.name, c.id, c.name
		FROM caddy_routes c JOIN lbs l ON l.id = c.lb_id
		WHERE c.waf_policy_id = ANY($1)
		ORDER BY l.name, c.name`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid string
		var u Usage
		if err := rows.Scan(&pid, &u.LBID, &u.LBName, &u.RouteID, &u.RouteName); err != nil {
			return nil, err
		}
		byID[pid].UsedBy = append(byID[pid].UsedBy, u)
	}
	return list, rows.Err()
}

// List returns the scope's policies by name, with usage.
func (r *Repository) List(ctx context.Context, scope tenant.Scope) ([]Policy, error) {
	list, err := r.query(ctx, true, `WHERE project_id = $1 AND region_id = $2 ORDER BY name, id`, scope.ProjectID, scope.RegionID)
	if list == nil && err == nil {
		list = []Policy{}
	}
	return list, err
}

// Get returns the scope's policy id, or errNotFound.
func (r *Repository) Get(ctx context.Context, scope tenant.Scope, id string) (*Policy, error) {
	list, err := r.query(ctx, true, `WHERE project_id = $1 AND region_id = $2 AND id = $3`, scope.ProjectID, scope.RegionID, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errNotFound
	}
	return &list[0], nil
}

// ForLB returns the policies among ids that are in the same project and region as load
// balancer lbID, by ID. Policies of other projects are left out, so a route cannot use them.
func (r *Repository) ForLB(ctx context.Context, lbID string, ids []string) (map[string]*Policy, error) {
	out := map[string]*Policy{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := r.query(ctx, false, `WHERE id = ANY($2) AND (project_id, region_id) = (SELECT project_id, region_id FROM lbs WHERE id = $1)`, lbID, ids)
	if err != nil {
		return nil, err
	}
	for i := range list {
		out[list[i].ID] = &list[i]
	}
	return out, nil
}

// LBsUsing returns the load balancers with a route that uses policy id.
func (r *Repository) LBsUsing(ctx context.Context, id string) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT DISTINCT lb_id FROM caddy_routes WHERE waf_policy_id = $1 ORDER BY 1`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Insert stores a new policy.
func (r *Repository) Insert(ctx context.Context, p *Policy) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		INSERT INTO waf_policies (id, project_id, region_id, name, description, mode, crs_enabled,
			allowed_methods, ip_block, ip_allow, ip_trusted, ip_log_trusted, exclusions, custom_rules, custom_directives, created_at, updated_at,
			crs_protection, crs_protection_preview)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
		p.ID, p.ProjectID, p.RegionID, p.Name, p.Description, string(p.Mode), p.ManagedRules.Enabled,
		p.ManagedRules.AllowedMethods, nonNil(p.IPLists.Block), nonNil(p.IPLists.Allow), nonNil(p.IPLists.Trusted),
		p.IPLists.LogsTrusted(), nonNil(p.Exclusions), nonNil(p.CustomRules), p.CustomDirectives, p.CreatedAt, p.UpdatedAt,
		string(p.ManagedRules.Protection), p.ManagedRules.ProtectionPreview)
	return mapErr(err)
}

// Update replaces the policy's settings. Project and region never change.
func (r *Repository) Update(ctx context.Context, p *Policy) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `
		UPDATE waf_policies SET name = $4, description = $5, mode = $6, crs_enabled = $7,
			allowed_methods = $8, ip_block = $9, ip_allow = $10, ip_trusted = $11, ip_log_trusted = $12,
			exclusions = $13, custom_rules = $14, custom_directives = $15, updated_at = $16,
			crs_protection = $17, crs_protection_preview = $18
		WHERE id = $1 AND project_id = $2 AND region_id = $3`,
		p.ID, p.ProjectID, p.RegionID, p.Name, p.Description, string(p.Mode), p.ManagedRules.Enabled,
		p.ManagedRules.AllowedMethods, nonNil(p.IPLists.Block), nonNil(p.IPLists.Allow), nonNil(p.IPLists.Trusted),
		p.IPLists.LogsTrusted(), nonNil(p.Exclusions), nonNil(p.CustomRules), p.CustomDirectives, p.UpdatedAt,
		string(p.ManagedRules.Protection), p.ManagedRules.ProtectionPreview)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	return nil
}

// Delete removes the scope's policy id. It returns errInUse while a route uses it.
func (r *Repository) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM waf_policies WHERE project_id = $1 AND region_id = $2 AND id = $3`,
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

// nonNil keeps a nil list from being stored as JSON null (the columns hold arrays).
func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}
