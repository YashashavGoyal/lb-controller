package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/lb/control-plane/internal/domain"
)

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

// LatestRevisionNumber returns the newest published revision number, or 0 if there is none.
func (r *Repository) LatestRevisionNumber(ctx context.Context) (int64, error) {
	var n int64
	err := r.db(ctx).QueryRow(ctx, `SELECT COALESCE(MAX(revision_number), 0) FROM config_revisions WHERE caddy_status = $1`,
		domain.RevisionPublished).Scan(&n)
	return n, err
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
