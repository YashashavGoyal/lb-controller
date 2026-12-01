package wafpolicies

import (
	"context"
	"errors"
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
}

func TestCreate_Invalid(t *testing.T) {
	cases := map[string]Request{
		"no name":           {},
		"long name":         {Name: strings.Repeat("a", 129)},
		"long description":  {Name: "a", Description: strings.Repeat("d", 513)},
		"bad mode":          {Name: "a", Mode: "On"},
		"no methods":        {Name: "a", ManagedRules: &ManagedRules{Enabled: true}},
		"trace":             {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "TRACE"}}},
		"method twice":      {Name: "a", ManagedRules: &ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "get"}}},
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

// Words like "include" inside a rule, or a continued line, are not directives.
func TestCheckDirectives_OnlyFirstWord(t *testing.T) {
	ok := "SecRule ARGS \"@contains include\" \\\n    \"id:1001,phase:2,deny,msg:'Include blocked'\"\n# Include in a comment\n"
	if err := checkDirectives(ok); err != nil {
		t.Fatalf("expected the rule to pass, got %v", err)
	}
	err := checkDirectives("SecRule ARGS \"@rx a\" \"id:1,deny\"\n\nSecDataDir /tmp")
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("expected the error to name line 3, got %v", err)
	}
}

func TestUpdate_PublishesAndConflicts(t *testing.T) {
	svc, store, _, pub := newTestService()
	a, _ := svc.Create(context.Background(), scope, Request{Name: "a"})
	if _, err := svc.Create(context.Background(), scope, Request{Name: "b"}); err != nil {
		t.Fatal(err)
	}

	p, err := svc.Update(context.Background(), scope, a.ID, Request{Name: "a", Mode: ModeOff})
	if err != nil || p.Mode != ModeOff || len(pub.calls) != 1 || pub.calls[0] != a.ID {
		t.Fatalf("expected the update published, got %+v %v %v", p, err, pub.calls)
	}
	if _, err := svc.Update(context.Background(), scope, a.ID, Request{Name: "b"}); !apperror.HasCode(err, apperror.CodeConflict) {
		t.Fatalf("expected CONFLICT for a taken name, got %v", err)
	}
	pub.reject = errors.New("config rejected")
	if _, err := svc.Update(context.Background(), scope, a.ID, Request{Name: "a", Mode: ModeBlock}); err == nil {
		t.Fatal("expected a rejected publish to fail the update")
	}
	if store.policies[a.ID].Mode != ModeOff {
		t.Fatal("a rejected publish must not change the policy")
	}
	if _, err := svc.Update(context.Background(), tenant.Scope{ProjectID: "p2", RegionID: "1"}, a.ID, Request{Name: "x"}); !apperror.HasCode(err, apperror.CodeNotFound) {
		t.Fatalf("another project must not see the policy, got %v", err)
	}
}

func TestDelete_InUseRefused(t *testing.T) {
	svc, store, _, _ := newTestService()
	p, _ := svc.Create(context.Background(), scope, Request{Name: "a"})
	store.usedBy[p.ID] = []Usage{{LBName: "lb1", RouteName: "api"}}
	err := svc.Delete(context.Background(), scope, p.ID)
	if !apperror.HasCode(err, apperror.CodeConflict) || !strings.Contains(err.Error(), "lb1 / api") {
		t.Fatalf("expected CONFLICT naming the route, got %v", err)
	}
	delete(store.usedBy, p.ID)
	if err := svc.Delete(context.Background(), scope, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Delete(context.Background(), scope, p.ID); !apperror.HasCode(err, apperror.CodeNotFound) {
		t.Fatalf("expected NOT_FOUND, got %v", err)
	}
}
