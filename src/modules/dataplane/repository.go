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
		INSERT INTO dataplane_pods (name, revision, remote_addr, last_seen)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (name) DO UPDATE SET
			revision = EXCLUDED.revision,
			remote_addr = EXCLUDED.remote_addr,
			last_seen = EXCLUDED.last_seen
	`, pod.Name, pod.Revision, pod.RemoteAddr, pod.LastSeen)
	return err
}

// ListPods returns the pods seen since seenSince, by name.
func (r *Repository) ListPods(ctx context.Context, seenSince time.Time) ([]Pod, error) {
	rows, err := r.db.Conn(ctx).Query(ctx, `
		SELECT name, revision, remote_addr, last_seen FROM dataplane_pods
		WHERE last_seen >= $1 ORDER BY name
	`, seenSince)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pods := []Pod{}
	for rows.Next() {
		var p Pod
		if err := rows.Scan(&p.Name, &p.Revision, &p.RemoteAddr, &p.LastSeen); err != nil {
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
