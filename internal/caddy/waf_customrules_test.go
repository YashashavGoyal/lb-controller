package caddy

import (
	"strings"
	"testing"

	"github.com/lb/control-plane/src/modules/wafpolicies"
)

func cond(field wafpolicies.RuleField, name string, op wafpolicies.RuleOperator, values ...string) wafpolicies.RuleCondition {
	return wafpolicies.RuleCondition{Field: field, Name: name, Operator: op, Values: values}
}

func blockRule(name string, conds ...wafpolicies.RuleCondition) wafpolicies.CustomRule {
	return wafpolicies.CustomRule{Name: name, Action: wafpolicies.ActionBlock, Status: 403, Conditions: conds}
}

// customWAF loads a block-mode policy with the Core Rule Set, a block list and rules.
func customWAF(t *testing.T, rules ...wafpolicies.CustomRule) *testWAF {
	t.Helper()
	return newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules(),
		IPLists: wafpolicies.IPLists{Block: entries("203.0.113.7")}, CustomRules: rules})
}

type ruleCase struct {
	name string
	req  testRequest
	want int
}

func expectRequests(t *testing.T, waf *testWAF, cases []ruleCase) {
	t.Helper()
	for _, c := range cases {
		if got, logs := waf.request(c.req); got != c.want {
			t.Errorf("%s: status %d, want %d (logged %v)", c.name, got, c.want, logs)
		}
	}
}

func hdr(name, value string) [][2]string { return [][2]string{{name, value}} }

// Every field and operator, one rule at a time.
func TestWAFTraffic_CustomRuleConditions(t *testing.T) {
	cases := []struct {
		cond  wafpolicies.RuleCondition
		match []testRequest
		pass  []testRequest
	}{
		{cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/admin", "/root"),
			[]testRequest{{uri: "/admin"}, {uri: "/ADMIN?x=1"}, {uri: "/root"}, {uri: "/%61dmin"}},
			[]testRequest{{uri: "/admin/x"}, {uri: "/administrator"}, {uri: "/"}}},
		{cond(wafpolicies.FieldPath, "", wafpolicies.OpStartsWith, "/admin"),
			[]testRequest{{uri: "/admin"}, {uri: "/admin/users"}, {uri: "/administrator"}},
			[]testRequest{{uri: "/x/admin"}}},
		{cond(wafpolicies.FieldPath, "", wafpolicies.OpEndsWith, ".php", ".asp"),
			[]testRequest{{uri: "/index.php"}, {uri: "/a/B.ASP"}},
			[]testRequest{{uri: "/index.php5"}, {uri: "/php"}}},
		{cond(wafpolicies.FieldPath, "", wafpolicies.OpContains, "wp-"),
			[]testRequest{{uri: "/wp-login"}, {uri: "/blog/wp-admin/x"}},
			[]testRequest{{uri: "/wordpress"}}},
		{cond(wafpolicies.FieldPath, "", wafpolicies.OpNotStartsWith, "/api"),
			[]testRequest{{uri: "/web"}, {uri: "/"}},
			[]testRequest{{uri: "/api/x"}, {uri: "/API"}}},
		{cond(wafpolicies.FieldHost, "", wafpolicies.OpEquals, "Admin.Example.com"),
			[]testRequest{{uri: "/", headers: hdr("Host", "admin.example.com")}, {uri: "/", headers: hdr("Host", "ADMIN.example.com:8443")}},
			[]testRequest{{uri: "/"}, {uri: "/", headers: hdr("Host", "admin.example.com.evil.net")}}},
		{cond(wafpolicies.FieldHost, "", wafpolicies.OpEndsWith, ".internal.example.com"),
			[]testRequest{{uri: "/", headers: hdr("Host", "db.internal.example.com:443")}},
			[]testRequest{{uri: "/"}}},
		{cond(wafpolicies.FieldMethod, "", wafpolicies.OpEquals, "DELETE", "put"),
			[]testRequest{{method: "DELETE", uri: "/x"}, {method: "PUT", uri: "/x"}},
			[]testRequest{{uri: "/x"}, {method: "POST", uri: "/x", body: "a=1"}}},
		{cond(wafpolicies.FieldMethod, "", wafpolicies.OpNotEquals, "GET", "HEAD"),
			[]testRequest{{method: "POST", uri: "/x", body: "a=1"}},
			[]testRequest{{uri: "/x"}, {method: "HEAD", uri: "/x"}}},
		{cond(wafpolicies.FieldQueryString, "", wafpolicies.OpContains, "debug=true"),
			[]testRequest{{uri: "/?a=1&debug=true"}, {uri: "/?DEBUG%3DTRUE"}},
			[]testRequest{{uri: "/?debug=false"}, {uri: "/debug=true"}}},
		{cond(wafpolicies.FieldUserAgent, "", wafpolicies.OpContains, "curl", "python-requests"),
			[]testRequest{{uri: "/", headers: hdr("User-Agent", "curl/8.4.0")}, {uri: "/", headers: hdr("User-Agent", "Python-Requests/2.31")}},
			[]testRequest{{uri: "/"}}},
		{cond(wafpolicies.FieldHeaderNamed, "X-Env", wafpolicies.OpEquals, "staging"),
			[]testRequest{{uri: "/", headers: hdr("x-env", "Staging")}},
			[]testRequest{{uri: "/"}, {uri: "/", headers: hdr("X-Env", "prod")}}},
		{cond(wafpolicies.FieldHeaderNamed, "X-Api-Key", wafpolicies.OpNotExists),
			[]testRequest{{uri: "/"}},
			[]testRequest{{uri: "/", headers: hdr("X-API-Key", "k1")}}},
		{cond(wafpolicies.FieldHeaderNamed, "X-Api-Key", wafpolicies.OpExists),
			[]testRequest{{uri: "/", headers: hdr("X-API-Key", "k1")}},
			[]testRequest{{uri: "/"}}},
		// A missing header does not equal the value, so a "not" condition matches it.
		{cond(wafpolicies.FieldHeaderNamed, "X-Api-Key", wafpolicies.OpNotEquals, "secret-1", "secret-2"),
			[]testRequest{{uri: "/"}, {uri: "/", headers: hdr("X-Api-Key", "guess")}},
			[]testRequest{{uri: "/", headers: hdr("X-Api-Key", "SECRET-2")}}},
		{cond(wafpolicies.FieldCookieNamed, "role", wafpolicies.OpEquals, "admin"),
			[]testRequest{{uri: "/", headers: hdr("Cookie", "a=1; role=admin")}},
			[]testRequest{{uri: "/", headers: hdr("Cookie", "role=user")}, {uri: "/"}}},
		{cond(wafpolicies.FieldArgNamed, "role", wafpolicies.OpEquals, "admin"),
			[]testRequest{{uri: "/signup?role=admin"}, {method: "POST", uri: "/signup", body: "name=a&role=Admin"}},
			[]testRequest{{uri: "/signup?role=user"}, {method: "POST", uri: "/signup", body: "name=admin"}}},
		{cond(wafpolicies.FieldArgNamed, "token", wafpolicies.OpNotStartsWith, "tok_"),
			[]testRequest{{uri: "/hook"}, {uri: "/hook?token=abc"}, {method: "POST", uri: "/hook", body: "token=x"}},
			[]testRequest{{uri: "/hook?token=tok_123"}, {method: "POST", uri: "/hook", body: "token=tok_1"}}},
		{cond(wafpolicies.FieldClientIP, "", wafpolicies.OpIn, "198.51.100.0/24", "2001:db8::/32"),
			[]testRequest{{ip: "198.51.100.9", uri: "/"}, {ip: "2001:db8::1", uri: "/"}},
			[]testRequest{{uri: "/"}}},
		{cond(wafpolicies.FieldClientIP, "", wafpolicies.OpNotIn, "198.51.100.0/24"),
			[]testRequest{{uri: "/"}},
			[]testRequest{{ip: "198.51.100.9", uri: "/"}}},
	}
	for _, c := range cases {
		name := string(c.cond.Field) + " " + c.cond.Name + " " + string(c.cond.Operator)
		t.Run(name, func(t *testing.T) {
			waf := customWAF(t, blockRule("r1", c.cond))
			for _, r := range c.match {
				if got, _ := waf.request(r); got != 403 {
					t.Errorf("%+v: status %d, want 403", r, got)
				}
			}
			for _, r := range c.pass {
				if got, logs := waf.request(r); got != 0 {
					t.Errorf("%+v: status %d, want it through (logged %v)", r, got, logs)
				}
			}
		})
	}
}

// Conditions are ANDed; rules run in order; the actions and block statuses.
func TestWAFTraffic_CustomRuleActions(t *testing.T) {
	no := false
	waf := customWAF(t,
		// The office may reach /admin, and skips the WAF there.
		wafpolicies.CustomRule{Name: "office admin", Action: wafpolicies.ActionAllow, Conditions: []wafpolicies.RuleCondition{
			cond(wafpolicies.FieldPath, "", wafpolicies.OpStartsWith, "/admin"),
			cond(wafpolicies.FieldClientIP, "", wafpolicies.OpIn, "198.51.100.0/24")}},
		// Everyone else gets a 404 there.
		wafpolicies.CustomRule{Name: "hide admin", Action: wafpolicies.ActionBlock, Status: 404, Conditions: []wafpolicies.RuleCondition{
			cond(wafpolicies.FieldPath, "", wafpolicies.OpStartsWith, "/admin")}},
		wafpolicies.CustomRule{Name: "no scripts", Action: wafpolicies.ActionBlock, Status: 429, Conditions: []wafpolicies.RuleCondition{
			cond(wafpolicies.FieldUserAgent, "", wafpolicies.OpContains, "curl"),
			cond(wafpolicies.FieldPath, "", wafpolicies.OpStartsWith, "/api")}},
		wafpolicies.CustomRule{Name: "watch exports", Action: wafpolicies.ActionLog, Conditions: []wafpolicies.RuleCondition{
			cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/export")}},
		wafpolicies.CustomRule{Name: "disabled", Enabled: &no, Action: wafpolicies.ActionBlock, Status: 403, Conditions: []wafpolicies.RuleCondition{
			cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/open")}},
	)
	curl := hdr("User-Agent", "curl/8")
	expectRequests(t, waf, []ruleCase{
		{"office reaches admin", testRequest{ip: "198.51.100.5", uri: "/admin"}, 0},
		{"allow skips the Core Rule Set", testRequest{ip: "198.51.100.5", uri: "/admin?q=" + sqli}, 0},
		{"others get 404", testRequest{uri: "/admin/users"}, 404},
		{"block list wins over allow", testRequest{ip: "203.0.113.7", uri: "/admin"}, 403},
		{"both conditions: 429", testRequest{uri: "/api/x", headers: curl}, 429},
		{"only one condition", testRequest{uri: "/web", headers: curl}, 0},
		{"only the other", testRequest{uri: "/api/x"}, 0},
		{"log only lets it through", testRequest{uri: "/export"}, 0},
		{"disabled rule", testRequest{uri: "/open"}, 0},
		{"the Core Rule Set still runs", testRequest{uri: "/search?q=" + sqli}, 403},
	})
	if _, logs := waf.request(testRequest{uri: "/export"}); !logged(logs, "Custom rule: watch exports (log only)") {
		t.Errorf("log rule not logged: %v", logs)
	}
	if _, logs := waf.request(testRequest{ip: "198.51.100.5", uri: "/admin"}); !logged(logs, "Custom rule: office admin (allowed, WAF rules skipped)") {
		t.Errorf("allow rule not logged: %v", logs)
	}
	if _, logs := waf.request(testRequest{uri: "/admin"}); !logged(logs, "Custom rule: hide admin") {
		t.Errorf("block rule not logged: %v", logs)
	}
	if d := wafpolicies.CustomRuleDirectives([]wafpolicies.CustomRule{{Name: "disabled", Enabled: &no, Action: wafpolicies.ActionLog,
		Conditions: []wafpolicies.RuleCondition{cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/x")}}}); d != "" {
		t.Errorf("a disabled rule compiles to nothing, got:\n%s", d)
	}
}

// In detect mode a block rule only logs; without the Core Rule Set the rules still run.
func TestWAFTraffic_CustomRulesDetectAndNoCRS(t *testing.T) {
	r := blockRule("no php", cond(wafpolicies.FieldPath, "", wafpolicies.OpEndsWith, ".php"))
	detect := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeDetect, ManagedRules: wafpolicies.DefaultManagedRules(), CustomRules: []wafpolicies.CustomRule{r}})
	if got, logs := detect.send("192.0.2.1", "/x.php"); got != 0 || !logged(logs, "Custom rule: no php") {
		t.Errorf("detect: status %d, logged %v", got, logs)
	}
	noCRS := newTestWAF(t, &wafpolicies.Policy{Mode: wafpolicies.ModeBlock,
		ManagedRules: wafpolicies.ManagedRules{AllowedMethods: wafpolicies.DefaultMethods}, CustomRules: []wafpolicies.CustomRule{r}})
	if got, _ := noCRS.send("192.0.2.1", "/x.php"); got != 403 {
		t.Errorf("without the Core Rule Set: status %d, want 403", got)
	}
}

// Values are literals: regex characters in them match themselves.
func TestWAFTraffic_CustomRuleLiteralValues(t *testing.T) {
	waf := customWAF(t, blockRule("literal", cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/a.b(c)|d*")))
	expectRequests(t, waf, []ruleCase{
		{"the literal path", testRequest{uri: "/a.b(c)|d*"}, 403},
		{"a dot is not any character", testRequest{uri: "/aXb(c)|d*"}, 0},
		{"| is not or", testRequest{uri: "/d*"}, 0},
	})
	if d := compileWAF(&wafpolicies.Policy{Mode: wafpolicies.ModeBlock, CustomRules: []wafpolicies.CustomRule{
		blockRule("x", cond(wafpolicies.FieldPath, "", wafpolicies.OpEquals, "/a"))}}).Directives; !strings.Contains(d, "id:1001000,") {
		t.Errorf("expected the first rule at id 1001000:\n%s", d)
	}
}
