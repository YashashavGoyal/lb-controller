package migrations

import (
	"embed"
	"io/fs"
	"sort"
)

//go:embed *.up.sql
var upFS embed.FS

// Up returns every up migration in version order. Each one is idempotent,
// so the full list is safe to run on every startup.
func Up() ([]string, error) {
	names, err := fs.Glob(upFS, "*.up.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)

	scripts := make([]string, 0, len(names))
	for _, name := range names {
		b, err := upFS.ReadFile(name)
		if err != nil {
			return nil, err
		}
		scripts = append(scripts, string(b))
	}
	return scripts, nil
}
