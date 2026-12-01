package caddy

import (
	"strings"
	"testing"

	"github.com/lb/control-plane/src/modules/routes"
)

// The allowed-methods setting must come before the CRS rules, or method check 911100 runs first.
func TestCompileWAF_AllowAPIMethods(t *testing.T) {
	w := routes.WAFPolicy{EngineMode: routes.WAFModeOn, EnableCRS: true, AllowAPIMethods: true}
	d := compileWAF(w).Directives
	set, rules := strings.Index(d, "tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE"), strings.Index(d, "Include @owasp_crs/*.conf")
	if set < 0 || rules < 0 || set > rules {
		t.Fatalf("allowed methods must be set before the CRS rules:\n%s", d)
	}
	w.AllowAPIMethods = false
	if strings.Contains(compileWAF(w).Directives, "allowed_methods") {
		t.Fatal("off by default: CRS keeps its own method list")
	}
}
