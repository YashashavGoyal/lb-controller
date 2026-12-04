package routes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

var _ Store = (*Repository)(nil)

// Repository is the PostgreSQL implementation of Store. It holds SQL only; business rules
// live in Service.
type Repository struct {
	db   *database.DB
	tgs  *targetgroups.Repository
	wafs *wafpolicies.Repository
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db, tgs: targetgroups.NewRepository(db), wafs: wafpolicies.NewRepository(db)}
}

func (r *Repository) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return r.db.WithTx(ctx, fn)
}

func (r *Repository) LockChanges(ctx context.Context, lbID string) error {
	return r.db.LockChanges(ctx, lbID)
}

// LockShared takes key's change lock in shared mode until the transaction ends: many route
// changes may hold a target group's lock at once, while a change to the group waits for them.
func (r *Repository) LockShared(ctx context.Context, key string) error {
	return r.db.LockShared(ctx, key)
}

// ListLBIDs returns the ID of every load balancer.
func (r *Repository) ListLBIDs(ctx context.Context) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT id FROM lbs ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// TargetGroupIDsOfLB returns the target groups lbID's routes forward to.
func (r *Repository) TargetGroupIDsOfLB(ctx context.Context, lbID string) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT default_target_group_id FROM caddy_routes WHERE lb_id = $1 AND default_target_group_id IS NOT NULL
		UNION
		SELECT rr.target_group_id FROM route_rules rr JOIN caddy_routes c ON c.id = rr.route_id
		WHERE c.lb_id = $1 AND rr.target_group_id IS NOT NULL
		ORDER BY 1`, lbID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// LBsUsingTargetGroup returns the load balancers with a route that forwards to group id.
func (r *Repository) LBsUsingTargetGroup(ctx context.Context, id string) ([]string, error) {
	return r.tgs.LBsUsing(ctx, id)
}

// WAFPolicyIDsOfLB returns the WAF policies lbID's routes use.
func (r *Repository) WAFPolicyIDsOfLB(ctx context.Context, lbID string) ([]string, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT DISTINCT waf_policy_id FROM caddy_routes
		WHERE lb_id = $1 AND waf_policy_id IS NOT NULL ORDER BY 1`, lbID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// LBsUsingWAFPolicy returns the load balancers with a route that uses policy id.
func (r *Repository) LBsUsingWAFPolicy(ctx context.Context, id string) ([]string, error) {
	return r.wafs.LBsUsing(ctx, id)
}

// actionColumns returns how an action is stored: its type, target group (NULL unless forward)
// and the redirect or fixed-response settings as JSON.
func actionColumns(a Action) (string, *string, []byte, error) {
	var tg *string
	var cfg any = map[string]any{}
	switch a.Type {
	case ActionForward:
		id := a.TargetGroupID
		tg = &id
	case ActionRedirect:
		cfg = a.Redirect
	case ActionFixedResponse:
		cfg = a.FixedResponse
	}
	b, err := json.Marshal(cfg)
	return a.Type, tg, b, err
}

// parseAction rebuilds a stored action.
func parseAction(typ string, tg *string, cfg []byte) (Action, error) {
	a := Action{Type: typ}
	var err error
	switch typ {
	case ActionForward:
		if tg != nil {
			a.TargetGroupID = *tg
		}
	case ActionRedirect:
		a.Redirect = &RedirectConfig{}
		err = json.Unmarshal(cfg, a.Redirect)
	case ActionFixedResponse:
		a.FixedResponse = &FixedResponseConfig{}
		err = json.Unmarshal(cfg, a.FixedResponse)
	}
	return a, err
}

// SaveRoute saves a route and its rules atomically.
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
	actType, actTG, actCfg, err := actionColumns(route.DefaultAction)
	if err != nil {
		return err
	}

	var wafID *string
	if route.WAFPolicyID != "" {
		wafID = &route.WAFPolicyID
	}

	routeQuery := `
		INSERT INTO caddy_routes (id, lb_id, name, domains, listen_ports, is_active, created_at, updated_at,
			default_action, default_target_group_id, default_action_config, waf_policy_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			domains = EXCLUDED.domains,
			listen_ports = EXCLUDED.listen_ports,
			is_active = EXCLUDED.is_active,
			updated_at = EXCLUDED.updated_at,
			default_action = EXCLUDED.default_action,
			default_target_group_id = EXCLUDED.default_target_group_id,
			default_action_config = EXCLUDED.default_action_config,
			waf_policy_id = EXCLUDED.waf_policy_id
		WHERE caddy_routes.lb_id = EXCLUDED.lb_id;
	`
	if _, err := tx.Exec(ctx, routeQuery, route.ID, route.LBID, route.Name, domainsJSON, portsJSON, route.IsActive, route.CreatedAt, route.UpdatedAt,
		actType, actTG, actCfg, wafID); err != nil {
		return mapFKErr(err, "failed to save route")
	}

	// Replace the rules.
	if _, err := tx.Exec(ctx, `DELETE FROM route_rules WHERE route_id = $1`, route.ID); err != nil {
		return err
	}
	for _, rule := range route.Rules {
		matchJSON, err := json.Marshal(rule.Conditions)
		if err != nil {
			return err
		}
		typ, tg, cfg, err := actionColumns(rule.Action)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO route_rules (id, route_id, priority, match, action, target_group_id, action_config) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			rule.ID, route.ID, rule.Priority, matchJSON, typ, tg, cfg); err != nil {
			return mapFKErr(err, fmt.Sprintf("failed to save rule %d", rule.Priority))
		}
	}

	return tx.Commit(ctx)
}

// mapFKErr reports a missing target group or WAF policy (foreign key violation) as invalid input.
func mapFKErr(err error, what string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23503" {
		if strings.Contains(pg.ConstraintName, "waf_policy") {
			return errInvalidRoute(errors.New("WAF policy not found in this project"))
		}
		return errInvalidRoute(errors.New("target group not found in this project"))
	}
	return fmt.Errorf("%s: %w", what, err)
}

const selectRoutes = `
	SELECT r.id, r.lb_id, r.name, r.domains, r.listen_ports, r.is_active, r.created_at, r.updated_at,
	       r.default_action, r.default_target_group_id, r.default_action_config, COALESCE(r.waf_policy_id, '')
	FROM caddy_routes r
`

func scanRoute(row pgx.Row) (CaddyRoute, error) {
	var rt CaddyRoute
	var domainsJSON, portsJSON, actCfg []byte
	var actType string
	var actTG *string

	err := row.Scan(
		&rt.ID, &rt.LBID, &rt.Name, &domainsJSON, &portsJSON, &rt.IsActive, &rt.CreatedAt, &rt.UpdatedAt,
		&actType, &actTG, &actCfg, &rt.WAFPolicyID,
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
	if rt.DefaultAction, err = parseAction(actType, actTG, actCfg); err != nil {
		return rt, fmt.Errorf("route %s has a corrupt default action: %w", rt.ID, err)
	}
	return rt, nil
}

// loadDetails fills in the rules of the given routes, the target groups their forward actions
// use and their WAF policies. A group or policy outside the load balancer's project stays nil
// (the service rejects it).
func (r *Repository) loadDetails(ctx context.Context, lbID string, routes []CaddyRoute) error {
	byID := make(map[string]*CaddyRoute, len(routes))
	ids := make([]string, 0, len(routes))
	for i := range routes {
		routes[i].Rules = []Rule{}
		byID[routes[i].ID] = &routes[i]
		ids = append(ids, routes[i].ID)
	}
	if len(ids) == 0 {
		return nil
	}

	rows, err := r.db.Conn(ctx).Query(ctx, `SELECT id, route_id, priority, match, action, target_group_id, action_config
		FROM route_rules WHERE route_id = ANY($1) ORDER BY route_id, priority`, ids)
	if err != nil {
		return fmt.Errorf("failed to load route rules: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rule Rule
		var routeID, typ string
		var matchJSON, cfg []byte
		var tg *string
		if err := rows.Scan(&rule.ID, &routeID, &rule.Priority, &matchJSON, &typ, &tg, &cfg); err != nil {
			return fmt.Errorf("failed to scan route rule: %w", err)
		}
		if rule.Conditions, err = parseConditions(matchJSON); err != nil {
			return fmt.Errorf("rule %s has a corrupt match: %w", rule.ID, err)
		}
		if rule.Action, err = parseAction(typ, tg, cfg); err != nil {
			return fmt.Errorf("rule %s has a corrupt action: %w", rule.ID, err)
		}
		byID[routeID].Rules = append(byID[routeID].Rules, rule)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	var tgIDs, wafIDs []string
	for i := range routes {
		tgIDs = append(tgIDs, routes[i].TargetGroupIDs()...)
		if id := routes[i].WAFPolicyID; id != "" && !slices.Contains(wafIDs, id) {
			wafIDs = append(wafIDs, id)
		}
	}
	groups, err := r.tgs.ForLB(ctx, lbID, tgIDs)
	if err != nil {
		return fmt.Errorf("failed to load target groups: %w", err)
	}
	policies, err := r.wafs.ForLB(ctx, lbID, wafIDs)
	if err != nil {
		return fmt.Errorf("failed to load WAF policies: %w", err)
	}
	for i := range routes {
		rt := &routes[i]
		rt.WAFPolicy = policies[rt.WAFPolicyID]
		rt.DefaultAction.TargetGroup = groups[rt.DefaultAction.TargetGroupID]
		for j := range rt.Rules {
			rt.Rules[j].Action.TargetGroup = groups[rt.Rules[j].Action.TargetGroupID]
		}
	}
	return nil
}

// ListActiveRoutes returns all routes currently configured to compile into Caddy JSON, with
// their rules and target groups.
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

	if err := r.loadDetails(ctx, lbID, routes); err != nil {
		return nil, err
	}
	return routes, nil
}

// GetRouteByID fetches a single route with its rules and WAF policy.
func (r *Repository) GetRouteByID(ctx context.Context, lbID, id string) (*CaddyRoute, error) {
	rt, err := scanRoute(r.db.Conn(ctx).QueryRow(ctx, selectRoutes+` WHERE r.lb_id = $1 AND r.id = $2`, lbID, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrRouteNotFound
		}
		return nil, err
	}

	routes := []CaddyRoute{rt}
	if err := r.loadDetails(ctx, lbID, routes); err != nil {
		return nil, err
	}
	return &routes[0], nil
}

// DeleteRoute removes a route; its rules and WAF policy cascade.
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

// parseConditions reads a rule's stored match column: a list of conditions.
func parseConditions(raw []byte) ([]Condition, error) {
	var conds []Condition
	return conds, json.Unmarshal(raw, &conds)
}
