// Package ui holds the dashboard served at /.
package ui

import "embed"

//go:embed index.html app.js networks.js securitygroups.js targetgroups.js wafpolicies.js iplists.js exclusions.js customrules.js sectionform.js style.css
var FS embed.FS
