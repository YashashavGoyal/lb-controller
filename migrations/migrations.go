// Package migrations holds the versioned SQL schema migrations. They are embedded in the
// binaries and applied by cmd/migrate; the server only checks the schema version.
package migrations

import (
	"embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// FS holds every NNNNNN_name.up.sql and NNNNNN_name.down.sql file.
//
//go:embed *.sql
var FS embed.FS

// Latest returns the highest migration version: the schema version this build needs.
func Latest() (uint, error) {
	names, err := fs.Glob(FS, "*.up.sql")
	if err != nil {
		return 0, err
	}
	var latest uint
	for _, name := range names {
		prefix, _, _ := strings.Cut(name, "_")
		v, err := strconv.ParseUint(prefix, 10, 32)
		if err != nil {
			return 0, fmt.Errorf("migration %s: version prefix is not a number", name)
		}
		latest = max(latest, uint(v))
	}
	return latest, nil
}
