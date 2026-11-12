package dataplane

import (
	"context"
	"time"

	"github.com/lb/control-plane/internal/database"
)

var _ PodStore = (*Repository)(nil)

// Repository is the PostgreSQL implementation of PodStore.
type Repository struct {
	db *database.DB
}

func NewRepository(db *database.DB) *Repository {
	return &Repository{db: db}
}

// SavePod records a pod's latest config fetch.
func (r *Repository) SavePod(ctx context.Context, pod Pod) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `
		INSERT INTO dataplane_pods (lb_id, name, revision, remote_addr, last_seen)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (lb_id, name) DO UPDATE SET
			revision = EXCLUDED.revision,
			remote_addr = EXCLUDED.remote_addr,
			last_seen = EXCLUDED.last_seen
	`, pod.LBID, pod.Name, pod.Revision, pod.RemoteAddr, pod.LastSeen)
	return err
}

// ListPods returns the pods of load balancer lbID ("" for every load balancer) seen since
// seenSince, by load balancer and name.
func (r *Repository) ListPods(ctx context.Context, lbID string, seenSince time.Time) ([]Pod, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT lb_id, name, revision, remote_addr, last_seen FROM dataplane_pods
		WHERE last_seen >= $1 AND ($2 = '' OR lb_id = $2) ORDER BY lb_id, name
	`, seenSince, lbID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pods := []Pod{}
	for rows.Next() {
		var p Pod
		if err := rows.Scan(&p.LBID, &p.Name, &p.Revision, &p.RemoteAddr, &p.LastSeen); err != nil {
			return nil, err
		}
		pods = append(pods, p)
	}
	return pods, rows.Err()
}

// DeletePodsSeenBefore forgets pods that have not fetched config since before.
func (r *Repository) DeletePodsSeenBefore(ctx context.Context, before time.Time) error {
	_, err := r.db.Conn(ctx).Exec(ctx, `DELETE FROM dataplane_pods WHERE last_seen < $1`, before)
	return err
}
