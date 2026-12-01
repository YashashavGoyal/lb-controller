// Package database owns the PostgreSQL connection pool and transactions shared by every
// module repository.
package database

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/lb/control-plane/migrations"
)

// Querier is satisfied by both *pgxpool.Pool and pgx.Tx, so every repository method works
// inside or outside WithTx.
type Querier interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txKey struct{}

// DB is the shared connection pool.
type DB struct {
	pool *pgxpool.Pool
}

// Open connects to databaseURL and fails unless cmd/migrate has brought the schema to the
// version this build needs. The server never migrates by itself.
func Open(ctx context.Context, databaseURL string) (*DB, error) {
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
		pool.Close()
		return nil, fmt.Errorf("failed to ping postgres: %w", err)
	}

	db := &DB{pool: pool}
	if err := db.checkSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() {
	if db.pool != nil {
		db.pool.Close()
	}
}

func (db *DB) Ping(ctx context.Context) error {
	return db.pool.Ping(ctx)
}

// Conn returns the transaction carried by ctx, or the pool outside WithTx.
func (db *DB) Conn(ctx context.Context) Querier {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return tx
	}
	return db.pool
}

func (db *DB) checkSchema(ctx context.Context) error {
	want, err := migrations.Latest()
	if err != nil {
		return err
	}

	var version int64
	var dirty bool
	err = db.pool.QueryRow(ctx, `SELECT version, dirty FROM schema_migrations LIMIT 1`).Scan(&version, &dirty)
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
func (db *DB) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tx, err := db.Conn(ctx).Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	if err := fn(context.WithValue(ctx, txKey{}, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// changeLockClass is the first key of every "one change at a time" advisory lock; the
// second is a hash of what is being changed (a load balancer ID).
const changeLockClass int32 = 0x6c62 // "lb"

// LockChanges takes a transaction-level advisory lock on key, so every controller instance
// sharing the database applies changes to the same key (one load balancer) one at a time,
// while changes to different keys run in parallel. Postgres releases it when the transaction
// ends, even if the instance dies, and it works through a transaction-mode pooler.
func (db *DB) LockChanges(ctx context.Context, key string) error {
	tx, ok := ctx.Value(txKey{}).(pgx.Tx)
	if !ok {
		return errors.New("LockChanges must be called inside WithTx")
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, changeLockClass, key)
	return err
}

// LockShared takes key's lock in shared mode: any number of transactions may hold it together,
// while LockChanges on the same key waits for all of them (and they wait for it).
func (db *DB) LockShared(ctx context.Context, key string) error {
	tx, ok := ctx.Value(txKey{}).(pgx.Tx)
	if !ok {
		return errors.New("LockShared must be called inside WithTx")
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1, hashtext($2))`, changeLockClass, key)
	return err
}
