package lbs

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
)

var _ Store = (*Repository)(nil)

// Repository is the PostgreSQL implementation of Store. Every query is limited to one
// project and region, so a load balancer of another project is never found.
type Repository struct {
	db *database.DB
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db}
}

const selectLB = `
	SELECT id, project_id, region_id, name, state, network_id, floating_ip, error, created_at, updated_at
	FROM lbs
`

func scanLB(row pgx.Row) (*LoadBalancer, error) {
	var lb LoadBalancer
	err := row.Scan(&lb.ID, &lb.ProjectID, &lb.RegionID, &lb.Name, &lb.State, &lb.NetworkID, &lb.FloatingIP, &lb.Error, &lb.CreatedAt, &lb.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &lb, nil
}

// Create saves a new load balancer. A name already used in the same project and region is ErrNameTaken.
func (r *Repository) Create(ctx context.Context, lb *LoadBalancer) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		INSERT INTO lbs (id, project_id, region_id, name, state, network_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, lb.ID, lb.ProjectID, lb.RegionID, lb.Name, lb.State, lb.NetworkID, lb.CreatedAt, lb.UpdatedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return ErrNameTaken
	}
	if err != nil {
		return fmt.Errorf("failed to save load balancer: %w", err)
	}
	return nil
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

// Delete removes load balancer id of scope. Its routes, revisions and pod status cascade.
func (r *Repository) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	tag, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM lbs WHERE project_id = $1 AND region_id = $2 AND id = $3`,
		scope.ProjectID, scope.RegionID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
