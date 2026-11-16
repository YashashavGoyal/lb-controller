// Package ui holds the dashboard served at /.
package ui

import "embed"

//go:embed index.html app.js networks.js style.css
var FS embed.FS
