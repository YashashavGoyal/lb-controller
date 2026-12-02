package migrations

import (
	"io/fs"
	"testing"
)

func TestLatestMatchesNewestFile(t *testing.T) {
	latest, err := Latest()
	if err != nil {
		t.Fatal(err)
	}
	if latest != 12 {
		t.Fatalf("expected latest version 12, got %d", latest)
	}
}

func TestEveryUpHasADown(t *testing.T) {
	ups, _ := fs.Glob(FS, "*.up.sql")
	downs, _ := fs.Glob(FS, "*.down.sql")
	if len(ups) == 0 || len(ups) != len(downs) {
		t.Fatalf("expected one down migration per up migration, got %d up and %d down", len(ups), len(downs))
	}
}
