package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lb/control-plane/internal/repository"
	"github.com/lb/control-plane/migrations"
)

// querier is satisfied by both *pgxpool.Pool and pgx.Tx, so every method works inside or outside WithTx.
type querier interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

var _ repository.Repository = (*Repository)(nil)

type txKey struct{}

// Repository is the PostgreSQL implementation of repository.Repository.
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
	if err := repo.checkSchema(ctx); err != nil {
		pool.Close()
		return nil, err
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

// checkSchema fails unless cmd/migrate has brought the database to the version this build needs.
// The server never migrates by itself.
func (r *Repository) checkSchema(ctx context.Context) error {
	want, err := migrations.Latest()
	if err != nil {
		return err
	}

	var version int64
	var dirty bool
	err = r.pool.QueryRow(ctx, `SELECT version, dirty FROM schema_migrations LIMIT 1`).Scan(&version, &dirty)
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == "42P01", errors.Is(err, pgx.ErrNoRows): // 42P01: undefined_table
		return fmt.Errorf("database has no schema version: run `migrate up` first")
	case err != nil:
		return fmt.Errorf("failed to read schema version: %w", err)
	case dirty:
		return fmt.Errorf("schema version %d is dirty (a migration failed part-way): fix it by hand, then run `migrate force %d`", version, version)
	case version < int64(want):
		return fmt.Errorf("database schema is at version %d but this build needs %d: run `migrate up`", version, want)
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

// changeLockKey identifies the cluster-wide "one change at a time" advisory lock.
const changeLockKey int64 = 0x6c62_6374_726c // "lbctrl"

// LockChanges takes a transaction-level advisory lock, so every controller instance sharing
// the database applies changes one at a time. Postgres releases it when the transaction ends,
// even if the instance dies, and it works through a transaction-mode pooler.
func (r *Repository) LockChanges(ctx context.Context) error {
	tx, ok := ctx.Value(txKey{}).(pgx.Tx)
	if !ok {
		return errors.New("LockChanges must be called inside WithTx")
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, changeLockKey)
	return err
}

func (r *Repository) db(ctx context.Context) querier {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return tx
	}
	return r.pool
}
