package caddy

import (
	"strings"
	"testing"

	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// The allowed-methods setting must come before the CRS rules, or method check 911100 runs first.
func TestCompileWAF_AllowedMethods(t *testing.T) {
	p := &wafpolicies.Policy{Mode: wafpolicies.ModeBlock,
		ManagedRules: wafpolicies.ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "POST", "PUT", "DELETE"}}}
	d := compileWAF(p).Directives
	set, rules := strings.Index(d, "tx.allowed_methods=GET POST PUT DELETE'"), strings.Index(d, "Include @owasp_crs/*.conf")
	if set < 0 || rules < 0 || set > rules {
		t.Fatalf("allowed methods must be set before the CRS rules:\n%s", d)
	}
	p.ManagedRules = wafpolicies.DefaultManagedRules()
	if strings.Contains(compileWAF(p).Directives, "allowed_methods") {
		t.Fatal("the default list is CRS's own: no override needed")
	}
}

// No policy and a policy in mode off both mean no WAF handler; detect maps to DetectionOnly.
func TestCompileWAF_Modes(t *testing.T) {
	if compileWAF(nil) != nil || compileWAF(&wafpolicies.Policy{Mode: wafpolicies.ModeOff}) != nil {
		t.Fatal("expected no WAF handler without a policy or with mode off")
	}
	d := compileWAF(&wafpolicies.Policy{Mode: wafpolicies.ModeDetect}).Directives
	if !strings.Contains(d, "SecRuleEngine DetectionOnly") || strings.Contains(d, "owasp_crs") {
		t.Fatalf("expected detection only without the Core Rule Set:\n%s", d)
	}
}
