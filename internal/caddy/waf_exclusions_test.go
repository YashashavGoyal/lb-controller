package caddy

import (
	"strings"
	"testing"

	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// detectionIDs are the Core Rule Set detection rules the attack payload in q triggers, found by
// sending it to a policy without exclusions (the blocking evaluation 949110 is left out).
func detectionIDs(t *testing.T, uri string) []int {
	t.Helper()
	waf := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules()})
	status, _ := waf.send("192.0.2.1", uri)
	if status != 403 {
		t.Fatalf("%s: status %d without exclusions, want 403", uri, status)
	}
	var ids []int
	for _, id := range waf.ids {
		if _, ok := wafpolicies.CRSRule(id); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		t.Fatalf("%s: no detection rule logged (got %v)", uri, waf.ids)
	}
	return ids
}

func exclusionWAF(t *testing.T, ex ...wafpolicies.Exclusion) *testWAF {
	t.Helper()
	return newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules(),
		IPLists: wafpolicies.IPLists{Block: entries("203.0.113.7")}, Exclusions: ex})
}

type trafficCase struct {
	ip, uri string
	want    int
}

func expect(t *testing.T, waf *testWAF, cases []trafficCase) {
	t.Helper()
	for _, c := range cases {
		ip := c.ip
		if ip == "" {
			ip = "192.0.2.1"
		}
		if got, logs := waf.send(ip, c.uri); got != c.want {
			t.Errorf("%s from %s: status %d, want %d (logged %v)", c.uri, ip, got, c.want, logs)
		}
	}
}

const sqli = "1%27%20OR%201%3D1--" // ' OR 1=1--

func TestWAFTraffic_ExcludeRuleField(t *testing.T) {
	ids := detectionIDs(t, "/search?q="+sqli)
	var ex []wafpolicies.Exclusion
	for _, id := range ids {
		ex = append(ex, wafpolicies.Exclusion{Kind: wafpolicies.ExcludeRuleField, Path: "/search", RuleID: id, FieldType: wafpolicies.FieldArg, Field: "q"})
	}
	expect(t, exclusionWAF(t, ex...), []trafficCase{
		{uri: "/search?q=" + sqli, want: 0},                   // the excluded rules skip q on /search
		{uri: "/Search?Q=" + sqli, want: 0},                   // path and field match whatever the case
		{uri: "/search?term=" + sqli, want: 403},              // another field is still checked
		{uri: "/find?q=" + sqli, want: 403},                   // another path is still checked
		{uri: "/search/more?q=" + sqli, want: 403},            // /search is exact, not a prefix
		{uri: "/search?q=" + sqli + "&x=<script>", want: 403}, // another field of the same request is still checked
	})
}

func TestWAFTraffic_ExcludeRule(t *testing.T) {
	ids := detectionIDs(t, "/api/search?q="+sqli)
	var ex []wafpolicies.Exclusion
	for _, id := range ids {
		ex = append(ex, wafpolicies.Exclusion{Kind: wafpolicies.ExcludeRule, Path: "/api/*", RuleID: id})
	}
	expect(t, exclusionWAF(t, ex...), []trafficCase{
		{uri: "/api/search?q=" + sqli, want: 0},
		{uri: "/api?q=" + sqli, want: 0},                            // /api/* also covers /api
		{uri: "/api/search?q=<script>alert(1)</script>", want: 403}, // only those rules are skipped
		{uri: "/apiv2?q=" + sqli, want: 403},
		{uri: "/web/search?q=" + sqli, want: 403},
	})
}

func TestWAFTraffic_ExcludeField(t *testing.T) {
	everywhere := exclusionWAF(t, wafpolicies.Exclusion{Kind: wafpolicies.ExcludeField, FieldType: wafpolicies.FieldArg, Field: "password"})
	expect(t, everywhere, []trafficCase{
		{uri: "/login?password=" + sqli, want: 0},
		{uri: "/other?password=<script>alert(1)</script>", want: 0},
		{uri: "/login?user=" + sqli, want: 403},
	})

	onPath := exclusionWAF(t, wafpolicies.Exclusion{Kind: wafpolicies.ExcludeField, Path: "/login", Field: "password", FieldType: wafpolicies.FieldArg})
	expect(t, onPath, []trafficCase{
		{uri: "/login?password=" + sqli, want: 0},
		{uri: "/signup?password=" + sqli, want: 403},
	})
}

func TestWAFTraffic_ExcludeWAFOnPath(t *testing.T) {
	waf := exclusionWAF(t, wafpolicies.Exclusion{Kind: wafpolicies.ExcludeWAF, Path: "/health"},
		wafpolicies.Exclusion{Kind: wafpolicies.ExcludeWAF, Path: "/hooks/*"})
	expect(t, waf, []trafficCase{
		{uri: "/health?q=" + sqli, want: 0},
		{uri: "/HEALTH?q=" + sqli, want: 0},
		{uri: "/hooks/github?q=" + sqli, want: 0},
		{uri: "/hooks?q=" + sqli, want: 0},
		{uri: "/healthz?q=" + sqli, want: 403},
		{uri: "/search?q=" + sqli, want: 403},
		{uri: "/hooks/../search?q=" + sqli, want: 403},     // not under /hooks/* once cleaned
		{uri: "/hooks/%2e%2e/search?q=" + sqli, want: 403}, // also when encoded
		{uri: "/hooks//x?q=" + sqli, want: 403},            // a path a proxy may clean: checked as usual
		{uri: "/hooks/a%5cb?q=" + sqli, want: 403},         // a backslash too
		{ip: "203.0.113.7", uri: "/health", want: 403},     // the block list still applies
	})
}

// Rule and field exclusions name Core Rule Set rules: with the Core Rule Set off they are left
// out (the config still loads); skipping the WAF on a path still applies to custom rules.
func TestCompileWAF_ExclusionsWithoutCRS(t *testing.T) {
	p := &wafpolicies.Policy{Mode: wafpolicies.ModeBlock,
		ManagedRules: wafpolicies.ManagedRules{Enabled: false, AllowedMethods: wafpolicies.DefaultMethods},
		Exclusions: []wafpolicies.Exclusion{
			{Kind: wafpolicies.ExcludeRule, RuleID: 942100},
			{Kind: wafpolicies.ExcludeWAF, Path: "/health"},
		},
		CustomDirectives: `SecRule ARGS:q "@streq evil" "id:1001,phase:1,deny,status:403"`}
	d := compileWAF(p).Directives
	if strings.Contains(d, "942100") || !strings.Contains(d, "ruleEngine=Off") {
		t.Fatalf("directives:\n%s", d)
	}
	expect(t, newTestWAF(t, p), []trafficCase{
		{uri: "/health?q=evil", want: 0},
		{uri: "/other?q=evil", want: 403},
	})
}
