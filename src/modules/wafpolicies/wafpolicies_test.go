package wafpolicies

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/tenant"
)

// memStore is an in-memory Store.
type memStore struct {
	mu       sync.Mutex
	policies map[string]Policy
	usedBy   map[string][]Usage
}

func newMemStore() *memStore {
	return &memStore{policies: map[string]Policy{}, usedBy: map[string][]Usage{}}
}

func (m *memStore) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return fn(ctx)
}
func (m *memStore) LockChanges(context.Context, string) error { return nil }

func (m *memStore) get(id string) Policy {
	p := m.policies[id]
	p.UsedBy = append([]Usage{}, m.usedBy[id]...)
	return p
}

func (m *memStore) List(_ context.Context, s tenant.Scope) ([]Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Policy{}
	for id, p := range m.policies {
		if p.ProjectID == s.ProjectID && p.RegionID == s.RegionID {
			out = append(out, m.get(id))
		}
	}
	return out, nil
}

func (m *memStore) Get(_ context.Context, s tenant.Scope, id string) (*Policy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[id]
	if !ok || p.ProjectID != s.ProjectID || p.RegionID != s.RegionID {
		return nil, errNotFound
	}
	c := m.get(id)
	return &c, nil
}

func (m *memStore) nameTaken(p *Policy) bool {
	for _, o := range m.policies {
		if o.ID != p.ID && o.Name == p.Name && o.ProjectID == p.ProjectID && o.RegionID == p.RegionID {
			return true
		}
	}
	return false
}

func (m *memStore) Insert(_ context.Context, p *Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nameTaken(p) {
		return errNameTaken
	}
	m.policies[p.ID] = *p
	return nil
}

func (m *memStore) Update(_ context.Context, p *Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nameTaken(p) {
		return errNameTaken
	}
	m.policies[p.ID] = *p
	return nil
}

func (m *memStore) Delete(_ context.Context, _ tenant.Scope, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.usedBy[id]) > 0 {
		return errInUse
	}
	delete(m.policies, id)
	return nil
}

type fakeChecker struct{ err error }

func (f *fakeChecker) CheckWAFPolicy(*Policy) error { return f.err }

type fakePublisher struct {
	calls  []string
	reject error
}

func (f *fakePublisher) ApplyWAFPolicy(ctx context.Context, id string, change func(ctx context.Context) error) error {
	f.calls = append(f.calls, id)
	if f.reject != nil {
		return f.reject
	}
	return change(ctx)
}

var scope = tenant.Scope{ProjectID: "p1", RegionID: "1"}

func newTestService() (*Service, *memStore, *fakeChecker, *fakePublisher) {
	store, checker, pub := newMemStore(), &fakeChecker{}, &fakePublisher{}
	return NewService(store, checker, pub), store, checker, pub
}

func TestCreate_DefaultsAndOrder(t *testing.T) {
	svc, _, _, _ := newTestService()
	p, err := svc.Create(context.Background(), scope, Request{Name: " api "})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "api" || p.Mode != ModeBlock || !p.ManagedRules.Enabled || !slices.Equal(p.ManagedRules.AllowedMethods, DefaultMethods) {
		t.Fatalf("expected block mode with the Core Rule Set and its default methods, got %+v", p)
	}
	if !strings.HasPrefix(p.ID, "waf-") || p.ProjectID != "p1" || p.UsedBy == nil {
		t.Fatalf("unexpected identity: %+v", p)
	}

	p, err = svc.Create(context.Background(), scope, Request{Name: "rest", Mode: "Detect",
		ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"delete", "GET", " put "}}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeDetect || !slices.Equal(p.ManagedRules.AllowedMethods, []string{"GET", "PUT", "DELETE"}) {
		t.Fatalf("expected methods upper-cased and in display order, got %+v", p)
	}

	// managed_rules sent without allowed_methods: the default methods, like protection.
	p, err = svc.Create(context.Background(), scope, Request{Name: "partial", ManagedRules: &ManagedRules{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.ManagedRules.AllowedMethods, DefaultMethods) || p.ManagedRules.Protection != ProtectionStandard {
		t.Fatalf("expected default methods and protection, got %+v", p.ManagedRules)
	}
}

func TestCreate_Invalid(t *testing.T) {
	cases := map[string]Request{
		"no name":           {},
		"long name":         {Name: strings.Repeat("a", 129)},
		"long description":  {Name: "a", Description: strings.Repeat("d", 513)},
		"bad mode":          {Name: "a", Mode: "On"},
		"created off":       {Name: "a", Mode: " Off "},
		"no methods":        {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{}}},
		"trace":             {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "TRACE"}}},
		"method twice":      {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "get"}}},
		"bad protection":    {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET"}, Protection: "paranoid"}},
		"include":           {Name: "a", CustomDirectives: "Include /etc/passwd"},
		"include lowercase": {Name: "a", CustomDirectives: "# ok\n  include @owasp_crs/*.conf"},
		"audit log":         {Name: "a", CustomDirectives: "SecAuditLog /tmp/x"},
		"debug log":         {Name: "a", CustomDirectives: "SecDebugLogLevel 9"},
		"rule engine":       {Name: "a", CustomDirectives: "SecRuleEngine Off"},
		"remote rules":      {Name: "a", CustomDirectives: "SecRemoteRules key https://x"},
		"file operator":     {Name: "a", CustomDirectives: `SecRule REMOTE_ADDR "@ipMatchFromFile /etc/hosts" "id:1,deny"`},
		"pmf operator":      {Name: "a", CustomDirectives: `SecRule ARGS "@pmf words.txt" "id:1,deny"`},
		"too big":           {Name: "a", CustomDirectives: "# " + strings.Repeat("x", maxDirectivesBytes)},
		"invalid utf8":      {Name: "a", CustomDirectives: "# \xff"},
		"rules do not load": {Name: "bad-rules"},
		"reserved rule id":  {Name: "a", CustomDirectives: `SecRule ARGS "@rx a" "id:1000001,deny"`},
		"bad ip":            {Name: "a", IPLists: &IPLists{Block: ips("10.0.0.300")}},
		"ip with host bits": {Name: "a", IPLists: &IPLists{Block: ips("10.0.0.5/8")}},
		"ip hostname":       {Name: "a", IPLists: &IPLists{Allow: ips("example.com")}},
		"ip zone":           {Name: "a", IPLists: &IPLists{Allow: ips("fe80::1%eth0")}},
		"every ipv4":        {Name: "a", IPLists: &IPLists{Trusted: ips("0.0.0.0/0")}},
		"every ipv6":        {Name: "a", IPLists: &IPLists{Block: ips("::/0")}},
		"allow and block":   {Name: "a", IPLists: &IPLists{Allow: ips("1.2.3.4"), Block: ips(" 1.2.3.4")}},
		"allow and trusted": {Name: "a", IPLists: &IPLists{Allow: ips("2001:db8::1"), Trusted: ips("2001:DB8::1")}},
		"long note":         {Name: "a", IPLists: &IPLists{Block: []IPEntry{{IP: "1.2.3.4", Note: strings.Repeat("n", 129)}}}},
		"note line break":   {Name: "a", IPLists: &IPLists{Block: []IPEntry{{IP: "1.2.3.4", Note: "a\nb"}}}},
		"too many ips":      {Name: "a", IPLists: &IPLists{Block: manyIPs(maxIPEntries + 1)}},
		"exclusion kind":    exclude(Exclusion{Kind: "all"}),
		"rule no name":      rules(CustomRule{Action: ActionLog, Conditions: pathIs("/a")}),
		"rule name quote":   rules(CustomRule{Name: "it's", Action: ActionLog, Conditions: pathIs("/a")}),
		"rule names twice":  rules(CustomRule{Name: "a", Action: ActionLog, Conditions: pathIs("/a")}, CustomRule{Name: "A", Action: ActionLog, Conditions: pathIs("/b")}),
		"rule no condition": rules(CustomRule{Name: "a", Action: ActionLog}),
		"rule bad action":   rules(CustomRule{Name: "a", Action: "deny", Conditions: pathIs("/a")}),
		"rule bad status":   rules(CustomRule{Name: "a", Action: ActionBlock, Status: 500, Conditions: pathIs("/a")}),
		"status on allow":   rules(CustomRule{Name: "a", Action: ActionAllow, Status: 403, Conditions: pathIs("/a")}),
		"bad rule field":    rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: "body", Operator: OpContains, Values: []string{"x"}}}}),
		"op for field":      rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldPath, Operator: OpExists}}}),
		"ip op for path":    rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldPath, Operator: OpIn, Values: []string{"/a"}}}}),
		"header no name":    rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldHeaderNamed, Operator: OpExists}}}),
		"name on path":      rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldPath, Name: "x", Operator: OpEquals, Values: []string{"/a"}}}}),
		"no values":         rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldPath, Operator: OpEquals}}}),
		"values on exists":  rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldCookieNamed, Name: "s", Operator: OpExists, Values: []string{"x"}}}}),
		"value quote":       rules(CustomRule{Name: "a", Action: ActionLog, Conditions: pathIs(`/a"b`)}),
		"value backslash":   rules(CustomRule{Name: "a", Action: ActionLog, Conditions: pathIs(`/a\b`)}),
		"value macro":       rules(CustomRule{Name: "a", Action: ActionLog, Conditions: pathIs("/%{tx.x}")}),
		"value line break":  rules(CustomRule{Name: "a", Action: ActionLog, Conditions: pathIs("/a\nb")}),
		"bad method":        rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldMethod, Operator: OpEquals, Values: []string{"FETCH"}}}}),
		"bad rule ip":       rules(CustomRule{Name: "a", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldClientIP, Operator: OpIn, Values: []string{"10.0.0.1/8"}}}}),
		"too many rules":    rules(manyRules(maxCustomRules + 1)...),
		"unknown rule":      exclude(Exclusion{Kind: ExcludeRule, RuleID: 123}),
		"blocking rule":     exclude(Exclusion{Kind: ExcludeRule, RuleID: 949110}),
		"own ip rule":       exclude(Exclusion{Kind: ExcludeRule, RuleID: 1000001}),
		"rule missing":      exclude(Exclusion{Kind: ExcludeRuleField, Field: "q"}),
		"field missing":     exclude(Exclusion{Kind: ExcludeRuleField, RuleID: 942100}),
		"rule with field":   exclude(Exclusion{Kind: ExcludeRule, RuleID: 942100, Field: "q"}),
		"field with rule":   exclude(Exclusion{Kind: ExcludeField, RuleID: 942100, Field: "q"}),
		"bad field":         exclude(Exclusion{Kind: ExcludeField, Field: "a b"}),
		"bad field type":    exclude(Exclusion{Kind: ExcludeField, Field: "q", FieldType: "body"}),
		"waf no path":       exclude(Exclusion{Kind: ExcludeWAF}),
		"waf every path":    exclude(Exclusion{Kind: ExcludeWAF, Path: "/*"}),
		"waf with rule":     exclude(Exclusion{Kind: ExcludeWAF, Path: "/health", RuleID: 942100}),
		"regex path":        exclude(Exclusion{Kind: ExcludeWAF, Path: "/api/.*"}),
		"path no slash":     exclude(Exclusion{Kind: ExcludeWAF, Path: "health"}),
		"path quote":        exclude(Exclusion{Kind: ExcludeWAF, Path: `/a"b`}),
		"path query":        exclude(Exclusion{Kind: ExcludeWAF, Path: "/a?b=1"}),
		"exclusion note":    exclude(Exclusion{Kind: ExcludeWAF, Path: "/a", Note: "a\nb"}),
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			svc, store, checker, _ := newTestService()
			if name == "rules do not load" {
				checker.err = errors.New("unknown directive")
			}
			if _, err := svc.Create(context.Background(), scope, req); !apperror.HasCode(err, apperror.CodeValidation) {
				t.Fatalf("expected VALIDATION_ERROR, got %v", err)
			}
			if len(store.policies) != 0 {
				t.Fatal("a refused policy must not be saved")
			}
		})
	}
}

func rules(r ...CustomRule) Request { return Request{Name: "a", CustomRules: r} }

func pathIs(v string) []RuleCondition {
	return []RuleCondition{{Field: FieldPath, Operator: OpEquals, Values: []string{v}}}
}

func manyRules(n int) []CustomRule {
	out := make([]CustomRule, n)
	for i := range out {
		out[i] = CustomRule{Name: fmt.Sprintf("r%d", i), Action: ActionLog, Conditions: pathIs("/a")}
	}
	return out
}

func TestCreate_CustomRules(t *testing.T) {
	svc, _, _, _ := newTestService()
	p, err := svc.Create(context.Background(), scope, Request{Name: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if p.CustomRules == nil || len(p.CustomRules) != 0 {
		t.Fatalf("expected no custom rules, got %+v", p.CustomRules)
	}

	p, err = svc.Create(context.Background(), scope, rules(
		CustomRule{Name: "  admin   only ", Action: " Block ", Note: " office ", Conditions: []RuleCondition{
			{Field: " Path ", Operator: " Starts_With ", Values: []string{" /admin ", "", "/ADMIN"}},
			{Field: FieldClientIP, Operator: OpNotIn, Values: []string{"2001:DB8::/32", "::ffff:192.0.2.1"}},
			{Field: FieldMethod, Operator: OpEquals, Values: []string{"get", "Post"}},
		}},
		CustomRule{Name: "api key", Action: ActionLog, Conditions: []RuleCondition{{Field: FieldHeaderNamed, Name: " X-Api-Key ", Operator: OpNotExists}}},
	))
	if err != nil {
		t.Fatal(err)
	}
	r := p.CustomRules[0]
	if r.Name != "admin only" || r.Status != 403 || !r.IsEnabled() || r.Action != ActionBlock || r.Note != "office" {
		t.Fatalf("expected the name tidied, status 403 and enabled, got %+v", r)
	}
	if c := r.Conditions[0]; c.Field != FieldPath || c.Operator != OpStartsWith || !slices.Equal(c.Values, []string{"/admin"}) {
		t.Fatalf("expected trimmed values without the case-insensitive repeat, got %+v", c)
	}
	if c := r.Conditions[1]; !slices.Equal(c.Values, []string{"2001:db8::/32", "192.0.2.1"}) {
		t.Fatalf("expected canonical IPs, got %+v", c.Values)
	}
	if c := r.Conditions[2]; !slices.Equal(c.Values, []string{"GET", "POST"}) {
		t.Fatalf("expected upper-case methods, got %+v", c.Values)
	}
	if c := p.CustomRules[1].Conditions[0]; c.Name != "X-Api-Key" || p.CustomRules[1].Status != 0 {
		t.Fatalf("unexpected second rule: %+v", p.CustomRules[1])
	}

	d := CustomRuleDirectives(p.CustomRules)
	for _, s := range []string{
		`SecRule REQUEST_FILENAME "@rx ^(?:/admin)" "id:1001000,phase:1,t:none,t:urlDecodeUni,t:lowercase,deny,status:403,log,msg:'Custom rule: admin only',chain"`,
		`    SecRule REMOTE_ADDR "!@ipMatch 2001:db8::/32,192.0.2.1" "t:none,chain"`,
		`    SecRule REQUEST_METHOD "@rx ^(?:GET|POST)$" "t:none"`,
		`SecRule &REQUEST_HEADERS:X-Api-Key "@eq 0" "id:1001020,phase:1,t:none,pass,log,msg:'Custom rule: api key (log only)'"`,
	} {
		if !strings.Contains(d, s) {
			t.Fatalf("expected %s in:\n%s", s, d)
		}
	}
}

func exclude(e ...Exclusion) Request { return Request{Name: "a", Exclusions: e} }

func TestCreate_Exclusions(t *testing.T) {
	svc, _, _, _ := newTestService()
	p, err := svc.Create(context.Background(), scope, Request{Name: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Exclusions == nil || len(p.Exclusions) != 0 {
		t.Fatalf("expected no exclusions, got %+v", p.Exclusions)
	}

	p, err = svc.Create(context.Background(), scope, exclude(
		Exclusion{Kind: " Rule_Field ", Path: " /blog/post ", RuleID: 942100, Field: " content ", Note: " code snippets "},
		Exclusion{Kind: ExcludeRuleField, Path: "/blog/post", RuleID: 942100, Field: "CONTENT"}, // repeat
		Exclusion{Kind: ExcludeField, FieldType: "Header", Field: "X-Token"},
		Exclusion{Kind: ExcludeWAF, Path: "/health"},
	))
	if err != nil {
		t.Fatal(err)
	}
	want := []Exclusion{
		{Kind: ExcludeRuleField, Path: "/blog/post", RuleID: 942100, FieldType: FieldArg, Field: "content", Note: "code snippets"},
		{Kind: ExcludeField, FieldType: FieldHeader, Field: "X-Token"},
		{Kind: ExcludeWAF, Path: "/health"},
	}
	if !slices.Equal(p.Exclusions, want) {
		t.Fatalf("expected trimmed exclusions without the repeat, got %+v", p.Exclusions)
	}

	d := ExclusionDirectives(p.Exclusions, true)
	for _, s := range []string{
		`SecRule REQUEST_FILENAME "@rx ^/blog/post$" "id:1000100,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:lowercase,chain"`,
		`"t:none,t:urlDecodeUni,ctl:ruleRemoveTargetById=942100;ARGS:content"`,
		`SecAction "id:1000101,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=OWASP_CRS;REQUEST_HEADERS:X-Token"`,
		`"@rx ^/health$" "id:1000102,`,
	} {
		if !strings.Contains(d, s) {
			t.Fatalf("expected %s in:\n%s", s, d)
		}
	}
	if d := ExclusionDirectives(p.Exclusions, false); strings.Contains(d, "942100") || strings.Contains(d, "X-Token") || !strings.Contains(d, "ruleEngine=Off") {
		t.Fatalf("expected only the waf exclusion without the Core Rule Set:\n%s", d)
	}
}

func TestPathRegex(t *testing.T) {
	cases := map[string]string{
		"/health":      `^/health$`,
		"/API/*":       `^/api(/.*)?$`,
		"*.png":        `^.*\.png$`,
		"/a/*/b":       `^/a/.*/b$`,
		"/v1/(beta)|x": `^/v1/\(beta\)\|x$`,
	}
	for in, want := range cases {
		if got := pathRegex(in); got != want {
			t.Errorf("pathRegex(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCRSRules(t *testing.T) {
	rules := CRSRules()
	if len(rules) < 200 {
		t.Fatalf("expected the Core Rule Set's detection rules, got %d", len(rules))
	}
	r, ok := CRSRule(942100)
	if !ok || r.Category != "SQL injection" || r.Level != 1 || r.Message == "" {
		t.Fatalf("unexpected 942100: %+v", r)
	}
	for _, id := range []int{949110, 959100, 980170, 901001, 900200} {
		if _, ok := CRSRule(id); ok {
			t.Errorf("%d is not a detection rule", id)
		}
	}
}

// ips makes IP list entries without notes.
func ips(list ...string) []IPEntry {
	out := make([]IPEntry, len(list))
	for i, ip := range list {
		out[i] = IPEntry{IP: ip}
	}
	return out
}

func manyIPs(n int) []IPEntry {
	out := make([]IPEntry, n)
	for i := range out {
		out[i] = IPEntry{IP: fmt.Sprintf("10.%d.%d.1", i/256, i%256)}
	}
	return out
}

// IP lists are trimmed, written canonically and de-duplicated, keeping notes; left out they are
// empty, with trusted IPs logged.
func TestCreate_IPLists(t *testing.T) {
	svc, _, _, _ := newTestService()
	p, err := svc.Create(context.Background(), scope, Request{Name: "none"})
	if err != nil {
		t.Fatal(err)
	}
	l := p.IPLists
	if l.Block == nil || l.Allow == nil || l.Trusted == nil || len(l.Block)+len(l.Allow)+len(l.Trusted) != 0 || !l.LogsTrusted() {
		t.Fatalf("expected empty lists with trusted IPs logged, got %+v", l)
	}
	if l.Directives() != "" {
		t.Fatal("empty lists need no rules")
	}

	p, err = svc.Create(context.Background(), scope, Request{Name: "lists", IPLists: &IPLists{
		Block:   []IPEntry{{IP: "203.0.113.7", Note: " scraper "}, {IP: "203.0.113.7", Note: "again"}, {IP: " "}},
		Allow:   []IPEntry{{IP: " 198.51.100.0/24", Note: "office"}, {IP: "2001:DB8::/32"}, {IP: "2001:db8::/32"}, {IP: "::ffff:192.0.2.1"}},
		Trusted: []IPEntry{{IP: "198.51.100.200", Note: "security scanner"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	l = p.IPLists
	wantAllow := []IPEntry{{IP: "198.51.100.0/24", Note: "office"}, {IP: "2001:db8::/32"}, {IP: "192.0.2.1"}}
	if !slices.Equal(l.Allow, wantAllow) || !slices.Equal(l.Block, []IPEntry{{IP: "203.0.113.7", Note: "scraper"}}) || len(l.Trusted) != 1 {
		t.Fatalf("unexpected lists: %+v", l)
	}
	d := l.Directives()
	block := strings.Index(d, `"@ipMatch 203.0.113.7"`)
	trusted := strings.Index(d, `"@ipMatch 198.51.100.200" "id:1000002,phase:1,pass,log,msg:'Trusted IP, WAF rules skipped',ctl:ruleEngine=Off"`)
	allow := strings.Index(d, `"!@ipMatch 198.51.100.0/24,2001:db8::/32,192.0.2.1"`)
	if block < 0 || trusted < 0 || allow < 0 || block > trusted || trusted > allow {
		t.Fatalf("expected block, then trusted (logged), then everyone not allowed refused:\n%s", d)
	}
	no := false
	l.LogTrusted = &no
	if d := l.Directives(); !strings.Contains(d, "pass,nolog,ctl:ruleEngine=Off") {
		t.Fatalf("expected trusted IPs not logged:\n%s", d)
	}
}

// The client IP is the first X-Forwarded-For hop, else X-Real-IP, else the connection.
func TestClientIP(t *testing.T) {
	cases := []struct {
		xff, real, remote, want string
	}{
		{"203.0.113.9, 10.0.0.1", "", "10.0.0.1:5000", "203.0.113.9"},
		{"", "2001:DB8::9", "10.0.0.1:5000", "2001:db8::9"},
		{"not-an-ip", "", "[::ffff:198.51.100.4]:5000", "198.51.100.4"},
		{"", "", "garbage", ""},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if c.real != "" {
			r.Header.Set("X-Real-IP", c.real)
		}
		if got := clientIP(r); got != c.want {
			t.Errorf("%+v: got %q, want %q", c, got, c.want)
		}
	}
}

// A policy is created in block or detect mode; off pauses it later, keeping its settings.
func TestUpdate_PauseWithOff(t *testing.T) {
	svc, _, _, _ := newTestService()
	ctx := context.Background()
	p, err := svc.Create(ctx, scope, Request{Name: "paused", IPLists: &IPLists{Block: ips("203.0.113.7")}})
	if err != nil {
		t.Fatal(err)
	}
	p, err = svc.Update(ctx, scope, p.ID, Request{Name: "paused", Mode: ModeOff, IPLists: &p.IPLists})
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeOff || len(p.IPLists.Block) != 1 {
		t.Fatalf("expected the paused policy to keep its settings, got %+v", p)
	}
}

func TestCreate_Protection(t *testing.T) {
	svc, _, _, _ := newTestService()
	p, err := svc.Create(context.Background(), scope, Request{Name: "default"})
	if err != nil {
		t.Fatal(err)
	}
	if p.ManagedRules.Protection != ProtectionStandard || p.ManagedRules.ProtectionPreview {
		t.Fatalf("expected standard without preview, got %+v", p.ManagedRules)
	}
	// Left out inside managed_rules: standard. Case and spaces tidied.
	for in, want := range map[Protection]Protection{"": ProtectionStandard, " Very_Strict ": ProtectionVeryStrict, "relaxed": ProtectionRelaxed} {
		p, err := svc.Create(context.Background(), scope, Request{Name: "p" + strings.TrimSpace(string(in)),
			ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET"}, Protection: in, ProtectionPreview: true}})
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if p.ManagedRules.Protection != want || !p.ManagedRules.ProtectionPreview {
			t.Fatalf("%q: got %+v, want %s with preview", in, p.ManagedRules, want)
		}
	}
}

func TestProtectionSettings(t *testing.T) {
	want := map[Protection][2]int{ProtectionRelaxed: {1, 10}, ProtectionStandard: {1, 5}, ProtectionStrict: {2, 5}, ProtectionVeryStrict: {3, 5}}
	for _, p := range Protections {
		if l, th := p.Settings(); [2]int{l, th} != want[p] {
			t.Errorf("%s: got %d/%d, want %v", p, l, th, want[p])
		}
	}
}
