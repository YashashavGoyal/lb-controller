// Command migrate applies the database schema migrations embedded from migrations/.
//
//	migrate up          apply every pending migration
//	migrate down [N]    roll back the last N migrations (default 1)
//	migrate version     print the current schema version
//	migrate force V     mark version V as applied and clean, after fixing a failed migration by hand
//
// It reads DATABASE_URL from .env or the environment. On Neon use the direct connection
// string, not the -pooler one: migrate holds a session-level advisory lock so two runs
// cannot overlap, and a transaction-mode pooler cannot keep a session lock.
package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5" // registers the pgx5:// driver
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/joho/godotenv"

	"github.com/lb/control-plane/migrations"
)

const usage = `usage: migrate <command>

  up          apply every pending migration
  down [N]    roll back the last N migrations (default 1)
  version     print the current schema version
  force V     mark version V as applied and clean (after fixing a failed migration by hand)`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}

	_ = godotenv.Load()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return errors.New("DATABASE_URL is required")
	}

	src, err := iofs.New(migrations.FS, ".")
	if err != nil {
		return err
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, pgx5URL(dbURL))
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer m.Close()

	switch args[0] {
	case "up":
		err = m.Up()
	case "down":
		n := 1
		if len(args) > 1 {
			if n, err = strconv.Atoi(args[1]); err != nil || n < 1 {
				return errors.New("down takes a positive number of migrations to roll back")
			}
		}
		err = m.Steps(-n)
	case "force":
		if len(args) < 2 {
			return errors.New("force needs the version to mark as applied")
		}
		v, convErr := strconv.Atoi(args[1])
		if convErr != nil {
			return errors.New("force needs a numeric version")
		}
		err = m.Force(v)
	case "version":
		// Printed below.
	default:
		return errors.New(usage)
	}
	if errors.Is(err, migrate.ErrNoChange) {
		fmt.Println("no change")
		err = nil
	}
	if err != nil {
		return err
	}

	v, dirty, err := m.Version()
	switch {
	case errors.Is(err, migrate.ErrNilVersion):
		fmt.Println("schema version: none (no migrations applied)")
	case err != nil:
		return err
	default:
		fmt.Printf("schema version: %d (dirty: %v)\n", v, dirty)
	}
	return nil
}

// pgx5URL points a postgres:// or postgresql:// URL at golang-migrate's pgx v5 driver.
func pgx5URL(u string) string {
	for _, scheme := range []string{"postgresql://", "postgres://"} {
		if rest, ok := strings.CutPrefix(u, scheme); ok {
			return "pgx5://" + rest
		}
	}
	return u
}
