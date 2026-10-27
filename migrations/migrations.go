package migrations

import (
	_ "embed"
)

//go:embed 000001_create_caddy_tables.up.sql
var UpSQL string

//go:embed 000001_create_caddy_tables.down.sql
var DownSQL string
