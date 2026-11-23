package lbs

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
)

var (
	_ Store    = (*Repository)(nil)
	_ JobStore = (*Repository)(nil)
)

// Repository is the PostgreSQL implementation of Store and JobStore. Every Store query is
// limited to one project and region, so a load balancer of another project is never found.
type Repository struct {
	db *database.DB
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db}
}

const selectLB = `
	SELECT id, project_id, region_id, name, state, network_id, server_id, private_ip, floating_ip, error,
	       security_group_id, port_id, floating_ip_id, security_group_ids, created_at, updated_at
	FROM lbs
`

func scanLB(row pgx.Row) (*LoadBalancer, error) {
	var lb LoadBalancer
	err := row.Scan(&lb.ID, &lb.ProjectID, &lb.RegionID, &lb.Name, &lb.State, &lb.NetworkID, &lb.ServerID, &lb.PrivateIP,
		&lb.FloatingIP, &lb.Error, &lb.SecurityGroupID, &lb.PortID, &lb.FloatingIPID, &lb.SecurityGroupIDs,
		&lb.CreatedAt, &lb.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &lb, nil
}

// WithTx runs fn in one transaction. Repository calls (here and in other modules on the same
// database) made with fn's ctx join it.
func (r *Repository) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return r.db.WithTx(ctx, fn)
}

// Create saves a new load balancer. A name already used in the same project and region is ErrNameTaken.
func (r *Repository) Create(ctx context.Context, lb *LoadBalancer) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		INSERT INTO lbs (id, project_id, region_id, name, state, network_id, security_group_ids, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, lb.ID, lb.ProjectID, lb.RegionID, lb.Name, lb.State, lb.NetworkID, nonNil(lb.SecurityGroupIDs), lb.CreatedAt, lb.UpdatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return ErrNameTaken
	}
	if err != nil {
		return fmt.Errorf("failed to save load balancer: %w", err)
	}
	return nil
}

// nonNil keeps a nil slice from being stored as NULL in a NOT NULL array column.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Get returns load balancer id if it belongs to scope, else ErrNotFound.
func (r *Repository) Get(ctx context.Context, scope tenant.Scope, id string) (*LoadBalancer, error) {
	lb, err := scanLB(r.db.Conn(ctx).QueryRow(ctx, selectLB+` WHERE project_id = $1 AND region_id = $2 AND id = $3`,
		scope.ProjectID, scope.RegionID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return lb, err
}

// List returns the load balancers of scope, oldest first.
func (r *Repository) List(ctx context.Context, scope tenant.Scope) ([]LoadBalancer, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, selectLB+` WHERE project_id = $1 AND region_id = $2 ORDER BY created_at, id`,
		scope.ProjectID, scope.RegionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []LoadBalancer{}
	for rows.Next() {
		lb, err := scanLB(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *lb)
	}
	return out, rows.Err()
}

// MarkDeleting moves load balancer id of scope to PENDING_DELETE, whatever its state. With
// keepGroup (the own group was released in OpenStack first), it also forgets the own group's
// ID, so the delete cannot remove it.
func (r *Repository) MarkDeleting(ctx context.Context, scope tenant.Scope, id string, keepGroup bool) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET state = $4, error = '', updated_at = NOW(),
		               security_group_id = CASE WHEN $5 THEN '' ELSE security_group_id END
		WHERE project_id = $1 AND region_id = $2 AND id = $3
	`, scope.ProjectID, scope.RegionID, id, StatePendingDelete, keepGroup)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSecurityGroups records the groups on the port of ACTIVE load balancer id of scope.
func (r *Repository) SetSecurityGroups(ctx context.Context, scope tenant.Scope, id string, ids []string) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET security_group_ids = $4, updated_at = NOW()
		WHERE project_id = $1 AND region_id = $2 AND id = $3 AND state = $5
	`, scope.ProjectID, scope.RegionID, id, nonNil(ids), StateActive)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return apperror.Conflict("security groups can only be changed while the load balancer is ACTIVE")
	}
	return nil
}

// RefreshSecurityGroups replaces the saved copy of the port's groups of load balancer id.
func (r *Repository) RefreshSecurityGroups(ctx context.Context, scope tenant.Scope, id string, ids []string) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET security_group_ids = $4 WHERE project_id = $1 AND region_id = $2 AND id = $3
	`, scope.ProjectID, scope.RegionID, id, nonNil(ids))
	return err
}

// LockChanges holds key until the transaction ends; see database.DB.LockChanges.
func (r *Repository) LockChanges(ctx context.Context, key string) error {
	return r.db.LockChanges(ctx, key)
}

// --- Worker jobs. These are not limited to one project: the worker serves every tenant. ---

// Claim takes the oldest PENDING_CREATE or PENDING_DELETE load balancer that no live lease
// holds, and leases it to owner for lease. It returns nil when there is no work.
// SKIP LOCKED lets several replicas claim at once without waiting on each other.
func (r *Repository) Claim(ctx context.Context, owner string, lease time.Duration) (*LoadBalancer, error) {
	var lb *LoadBalancer
	err := r.db.WithTx(ctx, func(ctx context.Context) error {
		var err error
		lb, err = scanLB(r.db.Conn(ctx).QueryRow(ctx, selectLB+`
			WHERE state IN ($1, $2) AND (claimed_until IS NULL OR claimed_until < NOW())
			ORDER BY updated_at, id
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		`, StatePendingCreate, StatePendingDelete))
		if err != nil {
			return err
		}
		_, err = r.db.Conn(ctx).Exec(ctx, `
			UPDATE lbs SET claimed_by = $2, claimed_until = NOW() + make_interval(secs => $3) WHERE id = $1
		`, lb.ID, owner, lease.Seconds())
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return lb, err
}

// errLeaseLost means another replica now holds the load balancer, or it is gone.
var errLeaseLost = errors.New("lease on load balancer lost")

func leaseKept(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errLeaseLost
	}
	return nil
}

// Renew extends owner's lease on id.
func (r *Repository) Renew(ctx context.Context, id, owner string, lease time.Duration) error {
	return leaseKept(r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET claimed_until = NOW() + make_interval(secs => $3) WHERE id = $1 AND claimed_by = $2
	`, id, owner, lease.Seconds()))
}

// SaveResources stores the OpenStack objects of id and returns its current state, so a
// create learns that a delete was asked for meanwhile. The own security group is recorded, and
// joins the attached groups, only while creating; once cleared (a failed create removed it) it
// leaves them. After a delete was asked for, the ID is left as the delete request set it: a
// kept group must not be recorded again. Not recording is safe: the delete finds an own group
// by its description. (On the right-hand side, security_group_id is the old value.)
func (r *Repository) SaveResources(ctx context.Context, id, owner string, res cloud.Resources) (string, error) {
	var state string
	err := r.db.Conn(ctx).QueryRow(ctx, `
		UPDATE lbs SET security_group_id = CASE WHEN state = $9 THEN $3::text ELSE security_group_id END,
		               security_group_ids = CASE
		                   WHEN state <> $9 THEN security_group_ids
		                   WHEN $3::text <> '' AND NOT ($3::text = ANY(security_group_ids))
		                       THEN array_append(security_group_ids, $3::text)
		                   WHEN $3::text = '' AND security_group_id <> ''
		                       THEN array_remove(security_group_ids, security_group_id::text)
		                   ELSE security_group_ids END,
		               port_id = $4, private_ip = $5, server_id = $6,
		               floating_ip_id = $7, floating_ip = $8, updated_at = NOW()
		WHERE id = $1 AND claimed_by = $2
		RETURNING state
	`, id, owner, res.SecurityGroupID, res.PortID, res.PrivateIP, res.ServerID, res.FloatingIPID, res.FloatingIP, StatePendingCreate).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errLeaseLost
	}
	return state, err
}

// Finish moves id from state from to state to with message msg (empty clears the error) and
// releases the lease. If the state is no longer from (a delete came in), it only releases.
func (r *Repository) Finish(ctx context.Context, id, owner, from, to, msg string) error {
	return leaseKept(r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET state = CASE WHEN state = $3 THEN $4 ELSE state END,
		               error = CASE WHEN state = $3 THEN $5 ELSE error END,
		               claimed_by = '', claimed_until = NULL, updated_at = NOW()
		WHERE id = $1 AND claimed_by = $2
	`, id, owner, from, to, msg))
}

// RetryLater keeps the lease for after (so no replica picks id up before then), records msg
// and gives up ownership.
func (r *Repository) RetryLater(ctx context.Context, id, owner, msg string, after time.Duration) error {
	return leaseKept(r.db.Conn(ctx).Exec(ctx, `
		UPDATE lbs SET error = $3, claimed_by = '', claimed_until = NOW() + make_interval(secs => $4)
		WHERE id = $1 AND claimed_by = $2
	`, id, owner, msg, after.Seconds()))
}

// Remove deletes the row of id once its VM is gone. Routes, revisions and pods cascade.
func (r *Repository) Remove(ctx context.Context, id, owner string) error {
	return leaseKept(r.db.Conn(ctx).Exec(ctx, `DELETE FROM lbs WHERE id = $1 AND claimed_by = $2`, id, owner))
}
