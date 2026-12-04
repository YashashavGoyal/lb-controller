package routes_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// fakeRepo is an in-memory repository whose WithTx undoes the transaction's own writes when fn fails.
// Several services can share one, like controller instances sharing a database.
type fakeRepo struct {
	mu        sync.Mutex
	lbs       []string
	routes    map[string]routes.CaddyRoute
	revisions []routes.ConfigRevision
	nextRev   map[string]int64 // per-LB counter, like lbs.revision_counter
	dbDown    bool             // revision checks fail, as if the database were unreachable
	// Target groups by ID, and the project of each load balancer (default "p1"): a route can
	// only use groups of its load balancer's project.
	groups    map[string]*targetgroups.TargetGroup
	policies  map[string]*wafpolicies.Policy // WAF policies by ID, same project rule
	lbProject map[string]string
	shared    []string       // LockShared keys, in order
	order     map[string]int // route ID -> when it was first saved, like created_at

	changeLock sync.Mutex // LockChanges, held until the transaction ends
	lockCalls  int
}

// fakeTx is one transaction. Each write it makes records how to undo itself, so a rollback
// reverts exactly this transaction's writes, whenever they happened, and never ones another
// instance committed meanwhile, just like Postgres.
type fakeTx struct {
	locked bool
	undo   []func() // run in reverse on rollback, with f.mu held
}

// onRollback registers undo for the transaction in ctx, if any. Callers hold f.mu.
func onRollback(ctx context.Context, undo func()) {
	if tx, ok := ctx.Value(fakeTxKey{}).(*fakeTx); ok {
		tx.undo = append(tx.undo, undo)
	}
}

type fakeTxKey struct{}

// Load balancers the tests use. lbA exists in every fake repository; lbB only where added.
const (
	lbA = "lb-a"
	lbB = "lb-b"
)

func newFakeRepo() *fakeRepo {
	return &fakeRepo{lbs: []string{lbA}, routes: map[string]routes.CaddyRoute{}, nextRev: map[string]int64{},
		groups: map[string]*targetgroups.TargetGroup{
			"tg-web":   testGroup("tg-web", "p1", "10.0.0.15"),
			"tg-api":   testGroup("tg-api", "p1", "10.0.0.21"),
			"tg-other": testGroup("tg-other", "p2", "10.9.0.1"),
		},
		policies: map[string]*wafpolicies.Policy{
			"waf-strict": testPolicy("waf-strict", "p1"),
			"waf-other":  testPolicy("waf-other", "p2"),
		},
		lbProject: map[string]string{}, order: map[string]int{}}
}

func testGroup(id, project string, ips ...string) *targetgroups.TargetGroup {
	g := &targetgroups.TargetGroup{ID: id, Name: id, ProjectID: project, RegionID: "1", Protocol: "HTTP", Port: 8080,
		Algorithm: "round_robin", HealthCheck: targetgroups.DefaultHealthCheck}
	for _, ip := range ips {
		g.Targets = append(g.Targets, targetgroups.Target{ID: "tgt-" + ip, IP: ip, Weight: 1})
	}
	return g
}

func testPolicy(id, project string) *wafpolicies.Policy {
	return &wafpolicies.Policy{ID: id, Name: id, ProjectID: project, RegionID: "1", Mode: wafpolicies.ModeBlock,
		ManagedRules: wafpolicies.DefaultManagedRules()}
}

func (f *fakeRepo) projectOf(lbID string) string {
	if p, ok := f.lbProject[lbID]; ok {
		return p
	}
	return "p1"
}

func (f *fakeRepo) LockShared(_ context.Context, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shared = append(f.shared, key)
	return nil
}

func (f *fakeRepo) TargetGroupIDsOfLB(_ context.Context, lbID string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, r := range f.routes {
		if r.LBID != lbID {
			continue
		}
		for _, id := range r.TargetGroupIDs() {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeRepo) LBsUsingTargetGroup(_ context.Context, id string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, r := range f.routes {
		for _, g := range r.TargetGroupIDs() {
			if g == id && !seen[r.LBID] {
				seen[r.LBID] = true
				out = append(out, r.LBID)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeRepo) WAFPolicyIDsOfLB(_ context.Context, lbID string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.routes {
		if r.LBID == lbID && r.WAFPolicyID != "" && !slices.Contains(out, r.WAFPolicyID) {
			out = append(out, r.WAFPolicyID)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (f *fakeRepo) LBsUsingWAFPolicy(_ context.Context, id string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.routes {
		if r.WAFPolicyID == id && !slices.Contains(out, r.LBID) {
			out = append(out, r.LBID)
		}
	}
	sort.Strings(out)
	return out, nil
}

// withGroups loads the target groups of r's forward actions and its WAF policy, like the
// repository. Callers hold f.mu.
func (f *fakeRepo) withGroups(r routes.CaddyRoute) routes.CaddyRoute {
	r.WAFPolicy = nil
	if p, ok := f.policies[r.WAFPolicyID]; ok && p.ProjectID == f.projectOf(r.LBID) {
		c := *p
		r.WAFPolicy = &c
	}
	load := func(a *routes.Action) {
		a.TargetGroup = nil
		if g, ok := f.groups[a.TargetGroupID]; ok && a.Type == routes.ActionForward && g.ProjectID == f.projectOf(r.LBID) {
			c := *g
			c.Targets = append([]targetgroups.Target(nil), g.Targets...)
			a.TargetGroup = &c
		}
	}
	load(&r.DefaultAction)
	for i := range r.Rules {
		load(&r.Rules[i].Action)
	}
	return r
}

func (f *fakeRepo) ListLBIDs(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.lbs...), nil
}

// LockChanges takes one lock for every load balancer: stricter than Postgres, which locks per
// load balancer, but enough for these tests.
func (f *fakeRepo) LockChanges(ctx context.Context, _ string) error {
	tx, ok := ctx.Value(fakeTxKey{}).(*fakeTx)
	if !ok {
		return errors.New("LockChanges outside WithTx")
	}
	if tx.locked {
		return nil // already held by this transaction
	}
	f.changeLock.Lock()
	tx.locked = true
	f.mu.Lock()
	f.lockCalls++
	f.mu.Unlock()
	return nil
}

func (f *fakeRepo) LatestRevisionNumber(_ context.Context, lbID string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dbDown {
		return 0, errors.New("database unreachable")
	}
	if rev := f.latest(lbID); rev != nil {
		return rev.RevisionNumber, nil
	}
	return 0, nil
}

// latest returns the newest revision of lbID, or nil. Callers hold f.mu.
func (f *fakeRepo) latest(lbID string) *routes.ConfigRevision {
	for i := len(f.revisions) - 1; i >= 0; i-- {
		if f.revisions[i].LBID == lbID {
			rev := f.revisions[i]
			return &rev
		}
	}
	return nil
}

// revisionsOf returns the revisions of lbID, oldest first.
func (f *fakeRepo) revisionsOf(lbID string) []routes.ConfigRevision {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []routes.ConfigRevision{}
	for _, r := range f.revisions {
		if r.LBID == lbID {
			out = append(out, r)
		}
	}
	return out
}

func clone(r routes.CaddyRoute) routes.CaddyRoute {
	r.Domains = append([]string(nil), r.Domains...)
	r.ListenPorts = append([]string(nil), r.ListenPorts...)
	r.Rules = append([]routes.Rule(nil), r.Rules...)
	return r
}

func (f *fakeRepo) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	tx := &fakeTx{}
	defer func() {
		if tx.locked {
			f.changeLock.Unlock()
		}
	}()
	if err := fn(context.WithValue(ctx, fakeTxKey{}, tx)); err != nil {
		f.mu.Lock()
		for i := len(tx.undo) - 1; i >= 0; i-- {
			tx.undo[i]()
		}
		f.mu.Unlock()
		return err
	}
	return nil
}

// restoreRoute returns an undo that puts route id back as it is now. Callers hold f.mu.
func (f *fakeRepo) restoreRoute(id string) func() {
	old, existed := f.routes[id]
	return func() {
		if existed {
			f.routes[id] = old
		} else {
			delete(f.routes, id)
		}
	}
}

func (f *fakeRepo) SaveRoute(ctx context.Context, r *routes.CaddyRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	onRollback(ctx, f.restoreRoute(r.ID))
	if _, ok := f.order[r.ID]; !ok {
		f.order[r.ID] = len(f.order)
	}
	f.routes[r.ID] = clone(*r)
	return nil
}

func (f *fakeRepo) GetRouteByID(_ context.Context, lbID, id string) (*routes.CaddyRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[id]
	if !ok || r.LBID != lbID {
		return nil, routes.ErrRouteNotFound
	}
	c := f.withGroups(clone(r))
	return &c, nil
}

func (f *fakeRepo) ListActiveRoutes(_ context.Context, lbID string) ([]routes.CaddyRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []routes.CaddyRoute{}
	for _, r := range f.routes {
		if r.IsActive && r.LBID == lbID {
			out = append(out, f.withGroups(clone(r)))
		}
	}
	// Like the repository: oldest first.
	sort.Slice(out, func(i, j int) bool { return f.order[out[i].ID] < f.order[out[j].ID] })
	return out, nil
}

func (f *fakeRepo) DeleteRoute(ctx context.Context, lbID, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.routes[id]; !ok || r.LBID != lbID {
		return routes.ErrRouteNotFound
	}
	onRollback(ctx, f.restoreRoute(id))
	delete(f.routes, id)
	return nil
}

func (f *fakeRepo) NextRevisionNumber(ctx context.Context, lbID string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := f.nextRev[lbID]
	onRollback(ctx, func() { f.nextRev[lbID] = prev }) // a row update: rolled back with the transaction
	f.nextRev[lbID] = prev + 1
	return prev + 1, nil
}

func (f *fakeRepo) SaveRevision(ctx context.Context, rev *routes.ConfigRevision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := rev.ID
	onRollback(ctx, func() {
		for i, r := range f.revisions {
			if r.ID == id {
				f.revisions = append(f.revisions[:i:i], f.revisions[i+1:]...)
				return
			}
		}
	})
	f.revisions = append(f.revisions, *rev)
	return nil
}

func (f *fakeRepo) LatestRevision(_ context.Context, lbID string) (*routes.ConfigRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rev := f.latest(lbID); rev != nil {
		return rev, nil
	}
	return nil, routes.ErrNoRevision
}

func (f *fakeRepo) ListRevisions(_ context.Context, lbID string, _ int) ([]routes.ConfigRevision, error) {
	return f.revisionsOf(lbID), nil
}

func (f *fakeRepo) Ping(context.Context) error { return nil }

// fakeValidator rejects every config while reject is set.
type fakeValidator struct {
	mu     sync.Mutex
	reject error
	calls  int
}

func (v *fakeValidator) Validate([]byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	return v.reject
}

var settings = caddy.DataPlaneSettings{ConfigURL: "http://lb-controller:8080/api/v1/dataplane/config", PollInterval: 5 * time.Second}

func newService() (*routes.Service, *fakeRepo, *fakeValidator) {
	repo := newFakeRepo()
	v := &fakeValidator{}
	return routes.NewService(repo, caddy.NewCompiler(settings), v), repo, v
}

func validRequest(name, host string) routes.CreateRouteRequest {
	return routes.CreateRouteRequest{
		Name:          name,
		Domains:       []string{host},
		DefaultAction: routes.Action{Type: routes.ActionForward, TargetGroupID: "tg-web"},
	}
}

func currentNumber(svc *routes.Service) int64 {
	if rev := svc.CurrentRevision(lbA); rev != nil {
		return rev.RevisionNumber
	}
	return 0
}

func TestCreateRoute_PublishesRevision(t *testing.T) {
	svc, repo, _ := newService()

	route, err := svc.CreateRoute(context.Background(), lbA, validRequest("api", "API.Example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if route.WAFPolicyID != "" {
		t.Fatalf("expected no WAF by default, got %q", route.WAFPolicyID)
	}
	if route.Domains[0] != "api.example.com" {
		t.Fatalf("expected domain lowercased, got %s", route.Domains[0])
	}

	rev := svc.CurrentRevision(lbA)
	if rev == nil || rev.CaddyStatus != routes.RevisionPublished || len(repo.revisions) != 1 {
		t.Fatalf("expected one published revision, got %+v", repo.revisions)
	}
	if !strings.Contains(rev.CompiledJSON, `"X-Config-Revision": [`) || !strings.Contains(rev.CompiledJSON, fmt.Sprintf(`"%d"`, rev.RevisionNumber)) {
		t.Fatalf("expected the config to carry its own revision number")
	}
}

func TestCreateRoute_InvalidConfigPublishesNothing(t *testing.T) {
	svc, repo, v := newService()
	v.reject = fmt.Errorf("%w: bad directive", caddy.ErrConfigRejected)

	_, err := svc.CreateRoute(context.Background(), lbA, validRequest("api", "api.example.com"))
	if !apperror.HasCode(err, routes.CodeConfigRejected) || !errors.Is(err, caddy.ErrConfigRejected) {
		t.Fatalf("expected CONFIG_REJECTED wrapping caddy.ErrConfigRejected, got %v", err)
	}
	if len(repo.routes) != 0 || len(repo.revisions) != 0 {
		t.Fatalf("expected nothing saved, got %d routes and %d revisions", len(repo.routes), len(repo.revisions))
	}
	if svc.CurrentRevision(lbA) != nil {
		t.Fatalf("pods must not be offered a config that failed validation")
	}
}

func TestUpdateAndDelete_InvalidConfigKeepsOldState(t *testing.T) {
	svc, repo, v := newService()
	route, err := svc.CreateRoute(context.Background(), lbA, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	before := currentNumber(svc)

	v.reject = fmt.Errorf("%w: bad", caddy.ErrConfigRejected)

	if _, err := svc.UpdateRoute(context.Background(), lbA, route.ID, validRequest("renamed", "other.example.com")); err == nil {
		t.Fatalf("expected update to fail")
	}
	if got := repo.routes[route.ID].Name; got != "api" {
		t.Fatalf("expected name to stay 'api', got %q", got)
	}
	if err := svc.DeleteRoute(context.Background(), lbA, route.ID); err == nil {
		t.Fatalf("expected delete to fail")
	}
	if _, ok := repo.routes[route.ID]; !ok {
		t.Fatalf("expected route to survive the failed delete")
	}
	if currentNumber(svc) != before {
		t.Fatalf("expected pods to keep revision %d, now offered %d", before, currentNumber(svc))
	}
}

// A route uses a WAF policy of its project; PATCH changes only the policy, "" removes it.
func TestRoute_WAFPolicy(t *testing.T) {
	svc, repo, _ := newService()
	req := validRequest("api", "api.example.com")
	req.WAFPolicyID = "waf-strict"
	route, err := svc.CreateRoute(context.Background(), lbA, req)
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	cfg := svc.CurrentRevision(lbA).CompiledJSON
	if !strings.Contains(cfg, `"handler": "waf"`) || !strings.Contains(cfg, "SecRuleEngine On") {
		t.Fatalf("expected the policy's WAF in the config:\n%s", cfg)
	}
	if !slices.Contains(repo.shared, "waf-policy/waf-strict") {
		t.Fatalf("expected the change to hold the policy's shared lock, got %v", repo.shared)
	}

	// The dashboard's policy dropdown sends exactly this.
	var patch routes.PatchRouteRequest
	if err := json.Unmarshal([]byte(`{"waf_policy_id":""}`), &patch); err != nil {
		t.Fatal(err)
	}
	patched, err := svc.PatchRoute(context.Background(), lbA, route.ID, patch)
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if patched.WAFPolicyID != "" || patched.DefaultAction.TargetGroupID != "tg-web" {
		t.Fatalf("expected only the WAF removed, got %+v", patched)
	}
	if strings.Contains(svc.CurrentRevision(lbA).CompiledJSON, `"handler": "waf"`) {
		t.Fatal("expected no WAF handler once the policy is removed")
	}

	for _, id := range []string{"waf-other", "waf-missing"} {
		req := validRequest("x", "x.example.com")
		req.WAFPolicyID = id
		if _, err := svc.CreateRoute(context.Background(), lbA, req); !apperror.HasCode(err, apperror.CodeValidation) {
			t.Fatalf("%s: expected VALIDATION_ERROR for a policy outside the project, got %v", id, err)
		}
	}
}

// Changing a WAF policy publishes to every load balancer that uses it.
func TestApplyWAFPolicy_PublishesToUsers(t *testing.T) {
	svc, repo := newTwoLBService(t)
	for _, lb := range []string{lbA, lbB} {
		req := validRequest("web", "web.example.com")
		req.WAFPolicyID = "waf-strict"
		if _, err := svc.CreateRoute(context.Background(), lb, req); err != nil {
			t.Fatal(err)
		}
	}
	before := len(repo.revisionsOf(lbA)) + len(repo.revisionsOf(lbB))
	err := svc.ApplyWAFPolicy(context.Background(), "waf-strict", func(ctx context.Context) error {
		repo.mu.Lock()
		defer repo.mu.Unlock()
		repo.policies["waf-strict"].Mode = wafpolicies.ModeDetect
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, lb := range []string{lbA, lbB} {
		revs := repo.revisionsOf(lb)
		last := revs[len(revs)-1]
		if last.Trigger != routes.TriggerWAFPolicy || !strings.Contains(last.CompiledJSON, "SecRuleEngine DetectionOnly") {
			t.Fatalf("%s: expected a waf-policy revision in detect mode", lb)
		}
	}
	if got := len(repo.revisionsOf(lbA)) + len(repo.revisionsOf(lbB)); got != before+2 {
		t.Fatalf("expected one new revision per load balancer, got %d", got-before)
	}
}

func TestPatchRoute_EmptyDomainsMakesCatchAll(t *testing.T) {
	svc, _, _ := newService()
	route, err := svc.CreateRoute(context.Background(), lbA, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}

	var patch routes.PatchRouteRequest
	if err := json.Unmarshal([]byte(`{"domains":[]}`), &patch); err != nil {
		t.Fatal(err)
	}
	patched, err := svc.PatchRoute(context.Background(), lbA, route.ID, patch)
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}
	if len(patched.Domains) != 0 {
		t.Fatalf("expected catch-all, got domains %v", patched.Domains)
	}
	if strings.Join(patched.ListenPorts, ",") != ":80" {
		t.Fatalf("expected a catch-all to drop :443, got %v", patched.ListenPorts)
	}
}

func TestCreateRoute_DuplicateHostConflicts(t *testing.T) {
	svc, repo, _ := newService()
	if _, err := svc.CreateRoute(context.Background(), lbA, validRequest("first", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	_, err := svc.CreateRoute(context.Background(), lbA, validRequest("second", "api.example.com"))
	if !apperror.HasCode(err, apperror.CodeConflict) {
		t.Fatalf("expected CONFLICT, got %v", err)
	}
	if len(repo.routes) != 1 {
		t.Fatalf("expected the conflicting route to be rolled back")
	}

	// Same host on a different port is fine.
	if _, err := svc.CreateRoute(context.Background(), lbA, func() routes.CreateRouteRequest {
		r := validRequest("tls-only", "tls.example.com")
		r.ListenPorts = []string{":443"}
		return r
	}()); err != nil {
		t.Fatal(err)
	}
	req := validRequest("plain-only", "tls.example.com")
	req.ListenPorts = []string{":80"}
	if _, err := svc.CreateRoute(context.Background(), lbA, req); err != nil {
		t.Fatalf("expected a different port to be allowed: %v", err)
	}
}

func TestCreateRoute_Validation(t *testing.T) {
	cases := map[string]func(r *routes.CreateRouteRequest){
		"no default action": func(r *routes.CreateRouteRequest) { r.DefaultAction = routes.Action{} },
		"unknown action":    func(r *routes.CreateRouteRequest) { r.DefaultAction.Type = "teleport" },
		"forward no group":  func(r *routes.CreateRouteRequest) { r.DefaultAction.TargetGroupID = "" },
		"redirect no url":   func(r *routes.CreateRouteRequest) { r.DefaultAction = routes.Action{Type: "redirect"} },
		"redirect relative": func(r *routes.CreateRouteRequest) { r.DefaultAction = redirectTo("/elsewhere") },
		"redirect bad status": func(r *routes.CreateRouteRequest) {
			r.DefaultAction = redirectTo("https://x.example.com")
			r.DefaultAction.Redirect.StatusCode = 200
		},
		"placeholder in url": func(r *routes.CreateRouteRequest) {
			r.DefaultAction = redirectTo("https://x.example.com/{env.DATAPLANE_TOKEN}")
		},
		"placeholder in body": func(r *routes.CreateRouteRequest) { r.DefaultAction = fixed(200, "{env.DATAPLANE_TOKEN}") },
		"fixed bad status":    func(r *routes.CreateRouteRequest) { r.DefaultAction = fixed(99, "") },
		"rule without match":  func(r *routes.CreateRouteRequest) { r.Rules = []routes.Rule{{Priority: 1, Action: r.DefaultAction}} },
		"rule priority zero":  func(r *routes.CreateRouteRequest) { r.Rules = []routes.Rule{pathRule(0, "/a", "tg-api")} },
		"same priority": func(r *routes.CreateRouteRequest) {
			r.Rules = []routes.Rule{pathRule(5, "/a", "tg-api"), pathRule(5, "/b", "tg-api")}
		},
		"relative path": func(r *routes.CreateRouteRequest) { r.Rules = []routes.Rule{pathRule(1, "api/*", "tg-api")} },
		"unknown method": func(r *routes.CreateRouteRequest) {
			r.Rules = []routes.Rule{{Priority: 1, Conditions: []routes.Condition{{Type: "method", Values: []string{"FETCH"}}}, Action: r.DefaultAction}}
		},
		"placeholder header": func(r *routes.CreateRouteRequest) {
			r.Rules = []routes.Rule{{Priority: 1, Conditions: []routes.Condition{{Type: "header", Name: "X-A", Values: []string{"{env.X}"}}}, Action: r.DefaultAction}}
		},
		"port not served":     func(r *routes.CreateRouteRequest) { r.ListenPorts = []string{":8080"} },
		"domain with path":    func(r *routes.CreateRouteRequest) { r.Domains = []string{"api.example.com/v1"} },
		"bad port":            func(r *routes.CreateRouteRequest) { r.ListenPorts = []string{":99999"} },
		"reserved healthport": func(r *routes.CreateRouteRequest) { r.ListenPorts = []string{routes.HealthPort} },
		"name too long":       func(r *routes.CreateRouteRequest) { r.Name = strings.Repeat("a", 129) },
		"bad waf policy id":   func(r *routes.CreateRouteRequest) { r.WAFPolicyID = "waf x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _, v := newService()
			req := validRequest("api", "api.example.com")
			mutate(&req)
			if _, err := svc.CreateRoute(context.Background(), lbA, req); !apperror.HasCode(err, apperror.CodeValidation) {
				t.Fatalf("expected VALIDATION_ERROR, got %v", err)
			}
			if v.calls != 0 {
				t.Fatalf("invalid input must be rejected before compiling")
			}
		})
	}
}

func TestInit_ReusesOrRepublishes(t *testing.T) {
	ctx := context.Background()

	// Empty database: Init publishes a first revision so new pods have something to fetch.
	svc, repo, _ := newService()
	if err := svc.Init(ctx); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if len(repo.revisions) != 1 || svc.CurrentRevision(lbA) == nil {
		t.Fatalf("expected a startup revision, got %d", len(repo.revisions))
	}

	// Restart with the same routes and compiler: reuse the stored revision.
	again := routes.NewService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	if err := again.Init(ctx); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if len(repo.revisions) != 1 {
		t.Fatalf("expected the stored revision to be reused, got %d revisions", len(repo.revisions))
	}

	// Restart with a compiler that produces different output (e.g. a new poll interval): republish.
	changed := caddy.DataPlaneSettings{ConfigURL: settings.ConfigURL, PollInterval: 2 * time.Second}
	upgraded := routes.NewService(repo, caddy.NewCompiler(changed), &fakeValidator{})
	if err := upgraded.Init(ctx); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if len(repo.revisions) != 2 || upgraded.CurrentRevision(lbA).Trigger != "startup" {
		t.Fatalf("expected a fresh startup revision, got %d revisions", len(repo.revisions))
	}
}

// Two services sharing one repository stand in for two controller instances sharing a database.
func newInstances(t *testing.T) (a, b *routes.Service, repo *fakeRepo) {
	t.Helper()
	repo = newFakeRepo()
	a = routes.NewService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	b = routes.NewService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	for _, s := range []*routes.Service{a, b} {
		if err := s.Init(context.Background()); err != nil {
			t.Fatalf("init failed: %v", err)
		}
	}
	return a, b, repo
}

func TestMultiInstance_StartupPublishesOnce(t *testing.T) {
	_, _, repo := newInstances(t)
	if len(repo.revisions) != 1 {
		t.Fatalf("two instances starting on an empty database should publish one revision, got %d", len(repo.revisions))
	}
}

// A load balancer deleted through one instance stops being served by the others: they drop it
// once the database shows no revision.
func TestMultiInstance_DeletedLBIsForgottenEverywhere(t *testing.T) {
	ctx := context.Background()
	a, b, repo := newInstances(t)
	if rev, err := b.LatestRevision(ctx, lbA, 0); err != nil || rev == nil {
		t.Fatalf("expected instance b to serve %s first, got %v, %v", lbA, rev, err)
	}

	// Instance a deletes the load balancer: its revisions go with it (ON DELETE CASCADE).
	repo.mu.Lock()
	kept := repo.revisions[:0]
	for _, r := range repo.revisions {
		if r.LBID != lbA {
			kept = append(kept, r)
		}
	}
	repo.revisions = kept
	repo.mu.Unlock()
	a.Forget(lbA)

	time.Sleep(1100 * time.Millisecond) // past revisionCheckInterval, so b asks the database
	if rev, err := b.LatestRevision(ctx, lbA, 0); err != nil || rev != nil {
		t.Fatalf("expected no config for the deleted load balancer, got %v, %v", rev, err)
	}
	if b.CurrentRevision(lbA) != nil {
		t.Fatal("expected instance b to forget the deleted load balancer")
	}
}

func TestMultiInstance_EveryChangeTakesTheSharedLock(t *testing.T) {
	ctx := context.Background()
	a, _, repo := newInstances(t)
	before := repo.lockCalls

	route, err := a.CreateRoute(ctx, lbA, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if _, err := a.UpdateRoute(ctx, lbA, route.ID, validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if err := a.DeleteRoute(ctx, lbA, route.ID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	if got := repo.lockCalls - before; got != 3 {
		t.Fatalf("expected create, update and delete to take the change lock, got %d lock calls", got)
	}
}

func TestMultiInstance_SameHostOnTwoInstancesConflicts(t *testing.T) {
	a, b, repo := newInstances(t)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, s := range []*routes.Service{a, b} {
		wg.Add(1)
		go func(i int, s *routes.Service) {
			defer wg.Done()
			_, errs[i] = s.CreateRoute(context.Background(), lbA, validRequest(fmt.Sprintf("api-%d", i), "api.example.com"))
		}(i, s)
	}
	wg.Wait()

	conflicts := 0
	for _, err := range errs {
		if apperror.HasCode(err, apperror.CodeConflict) {
			conflicts++
		}
	}
	if conflicts != 1 || len(repo.routes) != 1 {
		t.Fatalf("expected one create to win and one to conflict, got errors %v and %d routes", errs, len(repo.routes))
	}
}

func TestMultiInstance_ServesRevisionsPublishedElsewhere(t *testing.T) {
	ctx := context.Background()
	a, b, _ := newInstances(t)

	if _, err := a.CreateRoute(ctx, lbA, validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	newest := currentNumber(a)

	// A pod already running the newest revision makes b check the database at once.
	rev, err := b.LatestRevision(ctx, lbA, newest)
	if err != nil || rev.RevisionNumber != newest {
		t.Fatalf("expected b to serve revision %d to a pod that runs it, got %+v (%v)", newest, rev, err)
	}

	// Without a hint, b checks at most once per interval: it serves from memory first,
	// then picks up the next revision once the interval has passed.
	if _, err := a.CreateRoute(ctx, lbA, validRequest("web", "web.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	next := currentNumber(a)
	if rev, _ := b.LatestRevision(ctx, lbA, 0); rev.RevisionNumber != newest {
		t.Fatalf("expected b to serve revision %d from memory within the interval, got %d", newest, rev.RevisionNumber)
	}
	time.Sleep(1100 * time.Millisecond)
	if rev, _ := b.LatestRevision(ctx, lbA, 0); rev.RevisionNumber != next {
		t.Fatalf("expected b to serve revision %d after the check interval, got %d", next, rev.RevisionNumber)
	}
}

func TestMultiInstance_DatabaseDownKeepsServingMemory(t *testing.T) {
	ctx := context.Background()
	a, _, repo := newInstances(t)
	have := currentNumber(a)

	repo.mu.Lock()
	repo.dbDown = true
	repo.mu.Unlock()
	time.Sleep(1100 * time.Millisecond)

	rev, err := a.LatestRevision(ctx, lbA, have+5)
	if err != nil || rev == nil || rev.RevisionNumber != have {
		t.Fatalf("expected revision %d from memory while the database is down, got %+v (%v)", have, rev, err)
	}
}

func TestConcurrentCreates_RevisionsIncreaseAndMatchDatabase(t *testing.T) {
	svc, repo, _ := newService()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := validRequest(fmt.Sprintf("svc-%d", i), fmt.Sprintf("svc%d.example.com", i))
			if _, err := svc.CreateRoute(context.Background(), lbA, req); err != nil {
				t.Errorf("create %d failed: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	for i := 1; i < len(repo.revisions); i++ {
		if repo.revisions[i].RevisionNumber <= repo.revisions[i-1].RevisionNumber {
			t.Fatalf("revision numbers must only increase")
		}
	}

	rev := svc.CurrentRevision(lbA)
	active, _ := repo.ListActiveRoutes(context.Background(), lbA)
	want, _ := caddy.NewCompiler(settings).CompileJSON(lbA, active, rev.RevisionNumber)
	if rev.CompiledJSON != string(want) {
		t.Fatalf("pods would be offered a config that does not match the database")
	}
}

// TestFakeRepo_RollbackUndoesOnlyOwnWrites keeps the fake faithful to Postgres: a failed
// transaction undoes its own writes, even ones made before taking the change lock, and
// keeps what other transactions committed meanwhile.
func TestFakeRepo_RollbackUndoesOnlyOwnWrites(t *testing.T) {
	ctx := context.Background()
	repo := newFakeRepo()
	_ = repo.SaveRoute(ctx, &routes.CaddyRoute{ID: "kept", LBID: lbA})

	err := repo.WithTx(ctx, func(txCtx context.Context) error {
		_ = repo.SaveRoute(txCtx, &routes.CaddyRoute{ID: "before-lock", LBID: lbA})
		_ = repo.LockChanges(txCtx, lbA)
		_ = repo.SaveRoute(ctx, &routes.CaddyRoute{ID: "other-instance", LBID: lbA}) // committed outside this tx
		_ = repo.DeleteRoute(txCtx, lbA, "kept")
		_ = repo.SaveRevision(txCtx, &routes.ConfigRevision{ID: "rev-x", LBID: lbA, RevisionNumber: 1})
		return errors.New("fail")
	})
	if err == nil {
		t.Fatal("expected the transaction to fail")
	}
	_, kept := repo.routes["kept"]
	_, before := repo.routes["before-lock"]
	_, other := repo.routes["other-instance"]
	if !kept || before || !other || len(repo.revisions) != 0 {
		t.Fatalf("rollback must undo only this tx's writes: kept=%v before-lock=%v other=%v revisions=%d",
			kept, before, other, len(repo.revisions))
	}
}

func TestPreview_BeforeFirstPublishIs503(t *testing.T) {
	svc, _, _ := newService() // no Init: nothing published
	_, err := svc.PreviewCaddyConfig(context.Background(), lbA)
	ae, ok := apperror.As(err)
	if !ok || ae.Status != http.StatusServiceUnavailable || ae.Code != routes.CodeNoConfigPublished {
		t.Fatalf("expected 503 NO_CONFIG_PUBLISHED, got %v", err)
	}
	if !errors.Is(err, routes.ErrNoConfigPublished) {
		t.Fatalf("expected errors.Is(err, routes.ErrNoConfigPublished), got %v", err)
	}
}

// newTwoLBService returns a service whose repository has load balancers lbA and lbB, both
// with a published (empty) config.
func newTwoLBService(t *testing.T) (*routes.Service, *fakeRepo) {
	t.Helper()
	svc, repo, _ := newService()
	repo.lbs = append(repo.lbs, lbB)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	return svc, repo
}

func TestLoadBalancers_RoutesAndRevisionsAreSeparate(t *testing.T) {
	ctx := context.Background()
	svc, repo := newTwoLBService(t)

	a, err := svc.CreateRoute(ctx, lbA, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create on %s failed: %v", lbA, err)
	}
	// The same host on another load balancer is not a conflict: it is another VM and IP.
	b, err := svc.CreateRoute(ctx, lbB, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create on %s failed: %v", lbB, err)
	}

	if list, _ := svc.ListRoutes(ctx, lbB); len(list) != 1 || list[0].ID != b.ID {
		t.Fatalf("expected %s to list only its own route, got %+v", lbB, list)
	}
	if _, err := svc.GetRoute(ctx, lbB, a.ID); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("a route must not be reachable through another load balancer, got %v", err)
	}
	if _, err := svc.UpdateRoute(ctx, lbB, a.ID, validRequest("x", "x.example.com")); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("a route must not be changeable through another load balancer, got %v", err)
	}
	if err := svc.DeleteRoute(ctx, lbB, a.ID); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("a route must not be deletable through another load balancer, got %v", err)
	}

	revA, revB := svc.CurrentRevision(lbA), svc.CurrentRevision(lbB)
	if revA == nil || revB == nil || revA.LBID != lbA || revB.LBID != lbB {
		t.Fatalf("expected one current revision per load balancer, got %+v and %+v", revA, revB)
	}
	// Numbers count per load balancer: both are on their second config (startup + create).
	if revA.RevisionNumber != 2 || revB.RevisionNumber != 2 {
		t.Fatalf("expected each load balancer to number its own configs, got #%d and #%d", revA.RevisionNumber, revB.RevisionNumber)
	}
	if !strings.Contains(revB.CompiledJSON, `"X-LB-ID"`) {
		t.Fatalf("expected the config to name its load balancer, got %s", revB.CompiledJSON)
	}
	if !strings.Contains(revB.CompiledJSON, `"`+lbB+`"`) {
		t.Fatalf("expected %s's config to carry its ID", lbB)
	}
	if got := repo.revisionsOf(lbA); len(got) != 2 { // startup + create
		t.Fatalf("expected 2 revisions on %s, got %d", lbA, len(got))
	}
}

func TestPublishInitial_NewLBGetsAnEmptyConfig(t *testing.T) {
	ctx := context.Background()
	svc, repo, _ := newService()
	repo.lbs = append(repo.lbs, lbB)

	if err := svc.PublishInitial(ctx, lbB); err != nil {
		t.Fatalf("publish failed: %v", err)
	}
	rev := svc.CurrentRevision(lbB)
	if rev == nil || rev.Trigger != routes.TriggerLBCreate {
		t.Fatalf("expected an %s revision, got %+v", routes.TriggerLBCreate, rev)
	}
	if svc.CurrentRevision(lbA) != nil {
		t.Fatalf("publishing %s must not touch %s", lbB, lbA)
	}

	svc.Forget(lbB)
	if svc.CurrentRevision(lbB) != nil {
		t.Fatalf("expected Forget to drop the in-memory revision")
	}
}

func TestLatestRevision_UnknownLBHasNone(t *testing.T) {
	svc, _ := newTwoLBService(t)
	rev, err := svc.LatestRevision(context.Background(), "lb-unknown", 0)
	if err != nil || rev != nil {
		t.Fatalf("expected no revision and no error for an unknown load balancer, got %+v (%v)", rev, err)
	}
	if svc.CurrentRevision("lb-unknown") != nil {
		t.Fatalf("an unknown load balancer must not be kept in memory")
	}
}

func redirectTo(url string) routes.Action {
	return routes.Action{Type: routes.ActionRedirect, Redirect: &routes.RedirectConfig{URL: url}}
}

func fixed(status int, body string) routes.Action {
	return routes.Action{Type: routes.ActionFixedResponse, FixedResponse: &routes.FixedResponseConfig{StatusCode: status, Body: body}}
}

func pathRule(priority int, path, group string) routes.Rule {
	return routes.Rule{Priority: priority, Conditions: []routes.Condition{{Type: "path", Values: []string{path}}}, Action: routes.Action{Type: routes.ActionForward, TargetGroupID: group}}
}

// Rules are stored sorted by priority, with their actions; the compiled config tries them in
// that order and ends with the default action.
func TestCreateRoute_RulesByPriority(t *testing.T) {
	svc, repo, _ := newService()
	req := validRequest("shop", "shop.example.com")
	req.Rules = []routes.Rule{
		{Priority: 20, Conditions: []routes.Condition{{Type: "path", Values: []string{"/old"}}, {Type: "method", Values: []string{"get"}}}, Action: redirectTo("https://new.example.com")},
		pathRule(10, "/api/*", "tg-api"),
	}
	route, err := svc.CreateRoute(context.Background(), lbA, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(route.Rules) != 2 || route.Rules[0].Priority != 10 || route.Rules[1].Conditions[1].Values[0] != "GET" || route.Rules[1].Action.Redirect.StatusCode != 302 {
		t.Fatalf("expected rules sorted, normalized and defaulted, got %+v", route.Rules)
	}
	cfg := svc.CurrentRevision(lbA).CompiledJSON
	api, old, def := strings.Index(cfg, "10.0.0.21:8080"), strings.Index(cfg, "https://new.example.com"), strings.Index(cfg, "10.0.0.15:8080")
	if api < 0 || old < api || def < old {
		t.Fatalf("expected rule 10, rule 20, then the default in the config:\n%s", cfg)
	}
	if !slices.Contains(repo.shared, "target-group/tg-api") || !slices.Contains(repo.shared, "target-group/tg-web") {
		t.Fatalf("expected the change to hold the shared lock of each group it compiles with, got %v", repo.shared)
	}
}

// A route can only forward to target groups of its load balancer's project.
func TestCreateRoute_TargetGroupOfAnotherProject(t *testing.T) {
	svc, repo, _ := newService()
	for _, id := range []string{"tg-other", "tg-missing"} {
		req := validRequest("x", "x.example.com")
		req.DefaultAction.TargetGroupID = id
		if _, err := svc.CreateRoute(context.Background(), lbA, req); !apperror.HasCode(err, apperror.CodeValidation) {
			t.Fatalf("%s: expected VALIDATION_ERROR, got %v", id, err)
		}
	}
	if len(repo.routes) != 0 || len(repo.revisions) != 0 {
		t.Fatal("a refused route must leave nothing behind")
	}
}

// A route saved before :80/:443 became the only served ports keeps its port on update.
func TestUpdateRoute_KeepsOldCustomPort(t *testing.T) {
	svc, repo, _ := newService()
	route, err := svc.CreateRoute(context.Background(), lbA, validRequest("old", "old.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	r := repo.routes[route.ID]
	r.ListenPorts = []string{":8080"}
	repo.routes[route.ID] = r

	if _, err := svc.PatchRoute(context.Background(), lbA, route.ID, routes.PatchRouteRequest{Name: strPtr("still-old")}); err != nil {
		t.Fatalf("expected the saved custom port to stay allowed, got %v", err)
	}
	if _, err := svc.PatchRoute(context.Background(), lbA, route.ID, routes.PatchRouteRequest{ListenPorts: &[]string{":8080", ":9090"}}); !apperror.HasCode(err, apperror.CodeValidation) {
		t.Fatalf("expected a new custom port to be refused, got %v", err)
	}
	if _, err := svc.PatchRoute(context.Background(), lbA, route.ID, routes.PatchRouteRequest{ListenPorts: &[]string{":0080"}}); err != nil {
		t.Fatalf("expected :0080 to count as :80, got %v", err)
	}
	if got := repo.routes[route.ID].ListenPorts; len(got) != 1 || got[0] != ":80" {
		t.Fatalf("expected the port stored as :80, got %v", got)
	}
}

func strPtr(s string) *string { return &s }

// A wildcard created earlier takes an exact domain's traffic: the later route is warned.
func TestCreateRoute_WarnsWhenAWildcardShadowsADomain(t *testing.T) {
	svc, _, _ := newService()
	if _, err := svc.CreateRoute(context.Background(), lbA, validRequest("all", "*.example.com")); err != nil {
		t.Fatal(err)
	}
	route, err := svc.CreateRoute(context.Background(), lbA, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if len(route.Warnings) != 2 || !strings.Contains(route.Warnings[0], `never to route "api"`) {
		t.Fatalf("expected a warning per port, got %v", route.Warnings)
	}
	other, err := svc.CreateRoute(context.Background(), lbA, validRequest("deep", "a.b.example.com"))
	if err != nil || len(other.Warnings) != 0 {
		t.Fatalf("* covers one label only: expected no warning, got %v %v", other, err)
	}
}

// Changing a target group publishes to every load balancer that uses it, in one go; a
// rejected config on any of them changes nothing anywhere.
func TestApplyTargetGroup_AllOrNothing(t *testing.T) {
	svc, repo := newTwoLBService(t)
	for _, lb := range []string{lbA, lbB} {
		if _, err := svc.CreateRoute(context.Background(), lb, validRequest("web", "web.example.com")); err != nil {
			t.Fatal(err)
		}
	}
	other := validRequest("api", "api.example.com")
	other.DefaultAction.TargetGroupID = "tg-api"
	if _, err := svc.CreateRoute(context.Background(), lbA, other); err != nil {
		t.Fatal(err)
	}
	before := map[string]int{lbA: len(repo.revisionsOf(lbA)), lbB: len(repo.revisionsOf(lbB))}

	change := func(ip string) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			repo.mu.Lock()
			defer repo.mu.Unlock()
			old := repo.groups["tg-web"].Targets
			onRollback(ctx, func() { repo.groups["tg-web"].Targets = old })
			repo.groups["tg-web"].Targets = []targetgroups.Target{{IP: ip, Weight: 1}}
			return nil
		}
	}
	if err := svc.ApplyTargetGroup(context.Background(), "tg-web", change("10.0.0.99")); err != nil {
		t.Fatal(err)
	}
	for _, lb := range []string{lbA, lbB} {
		revs := repo.revisionsOf(lb)
		last := revs[len(revs)-1]
		if len(revs) != before[lb]+1 || last.Trigger != routes.TriggerTargetGroup || !strings.Contains(last.CompiledJSON, "10.0.0.99:8080") {
			t.Fatalf("%s: expected one new target-group revision with the new target, got %d revisions", lb, len(revs)-before[lb])
		}
	}

	svc2, _, v := routes.NewService(repo, caddy.NewCompiler(settings), &fakeValidator{reject: errors.New("bad")}), 0, 0
	_ = v
	if err := svc2.ApplyTargetGroup(context.Background(), "tg-web", change("10.0.0.100")); !apperror.HasCode(err, routes.CodeConfigRejected) {
		t.Fatalf("expected CONFIG_REJECTED, got %v", err)
	}
	if ip := repo.groups["tg-web"].Targets[0].IP; ip != "10.0.0.99" {
		t.Fatalf("a rejected config must undo the group change, got %s", ip)
	}
	if got := len(repo.revisionsOf(lbA)) + len(repo.revisionsOf(lbB)); got != before[lbA]+before[lbB]+2 {
		t.Fatalf("a rejected change must publish nothing, got %d revisions", got)
	}
}
