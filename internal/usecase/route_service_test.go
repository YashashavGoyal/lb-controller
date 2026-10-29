package usecase_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/usecase"
)

// fakeRepo is an in-memory repository whose WithTx restores a snapshot when fn fails.
type fakeRepo struct {
	mu        sync.Mutex
	routes    map[string]domain.CaddyRoute
	revisions []domain.ConfigRevision
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{routes: map[string]domain.CaddyRoute{}}
}

func clone(r domain.CaddyRoute) domain.CaddyRoute {
	r.Domains = append([]string(nil), r.Domains...)
	r.ListenPorts = append([]string(nil), r.ListenPorts...)
	r.Pool.Targets = append([]domain.UpstreamTarget(nil), r.Pool.Targets...)
	return r
}

func (f *fakeRepo) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.mu.Lock()
	snapshot := make(map[string]domain.CaddyRoute, len(f.routes))
	for id, r := range f.routes {
		snapshot[id] = clone(r)
	}
	f.mu.Unlock()

	if err := fn(ctx); err != nil {
		f.mu.Lock()
		f.routes = snapshot
		f.mu.Unlock()
		return err
	}
	return nil
}

func (f *fakeRepo) SaveRouteWithTx(_ context.Context, r *domain.CaddyRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[r.ID] = clone(*r)
	return nil
}

func (f *fakeRepo) GetRouteByID(_ context.Context, id string) (*domain.CaddyRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	c := clone(r)
	return &c, nil
}

func (f *fakeRepo) ListAllActiveRoutes(context.Context) ([]domain.CaddyRoute, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []domain.CaddyRoute{}
	for _, r := range f.routes {
		if r.IsActive {
			out = append(out, clone(r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeRepo) DeleteRoute(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.routes[id]; !ok {
		return domain.ErrNotFound
	}
	delete(f.routes, id)
	return nil
}

func (f *fakeRepo) SaveRevision(_ context.Context, rev *domain.ConfigRevision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revisions = append(f.revisions, *rev)
	return nil
}

func (f *fakeRepo) ListRevisions(context.Context, int) ([]domain.ConfigRevision, error) {
	return f.revisions, nil
}

func (f *fakeRepo) Ping(context.Context) error { return nil }

// fakeCaddy records pushes and rejects them while reject is set.
type fakeCaddy struct {
	mu      sync.Mutex
	running []byte
	pushes  int
	reject  error
}

func (c *fakeCaddy) PushConfig(_ context.Context, cfg []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reject != nil {
		return c.reject
	}
	c.pushes++
	c.running = append([]byte(nil), cfg...)
	return nil
}

func (c *fakeCaddy) GetConfig(context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running, nil
}

func (c *fakeCaddy) Ping(context.Context) error { return nil }

func newService() (*usecase.CaddyService, *fakeRepo, *fakeCaddy) {
	repo := newFakeRepo()
	client := &fakeCaddy{}
	return usecase.NewCaddyService(repo, client, caddy.NewCompiler("")), repo, client
}

func validRequest(name, host string) usecase.CreateRouteRequest {
	return usecase.CreateRouteRequest{
		Name:    name,
		Domains: []string{host},
		Targets: []domain.UpstreamTarget{{Dial: "10.0.0.15:8080"}},
	}
}

func boolPtr(b bool) *bool { return &b }

func TestCreateRoute_DefaultsCRSOn(t *testing.T) {
	svc, _, _ := newService()

	route, err := svc.CreateRoute(context.Background(), validRequest("api", "API.Example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !route.WAF.EnableCRS {
		t.Fatalf("expected OWASP CRS on by default")
	}
	if route.WAF.EngineMode != domain.WAFModeOn {
		t.Fatalf("expected WAF mode On by default, got %s", route.WAF.EngineMode)
	}
	if route.Domains[0] != "api.example.com" {
		t.Fatalf("expected domain lowercased, got %s", route.Domains[0])
	}
}

func TestCreateRoute_RejectedPushRollsBack(t *testing.T) {
	svc, repo, client := newService()
	client.reject = fmt.Errorf("%w (status 400): bad directive", domain.ErrConfigRejected)

	_, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com"))
	if !errors.Is(err, domain.ErrConfigRejected) {
		t.Fatalf("expected ErrConfigRejected, got %v", err)
	}
	if len(repo.routes) != 0 {
		t.Fatalf("expected rollback to leave no routes, got %d", len(repo.routes))
	}
	if len(repo.revisions) != 1 || repo.revisions[0].CaddyStatus != "REJECTED" {
		t.Fatalf("expected one REJECTED revision, got %+v", repo.revisions)
	}
}

func TestUpdateAndDelete_RejectedPushKeepsOldState(t *testing.T) {
	svc, repo, client := newService()
	route, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}

	client.reject = fmt.Errorf("%w: down", domain.ErrProviderFailure)

	if _, err := svc.UpdateRoute(context.Background(), route.ID, validRequest("renamed", "other.example.com")); err == nil {
		t.Fatalf("expected update to fail")
	}
	if got := repo.routes[route.ID].Name; got != "api" {
		t.Fatalf("expected name to stay 'api' after rejected update, got %q", got)
	}

	if err := svc.DeleteRoute(context.Background(), route.ID); err == nil {
		t.Fatalf("expected delete to fail")
	}
	if _, ok := repo.routes[route.ID]; !ok {
		t.Fatalf("expected route to survive rejected delete")
	}
}

func TestPatchRoute_EngineModeKeepsCRSAndDirectives(t *testing.T) {
	svc, _, _ := newService()
	req := validRequest("api", "api.example.com")
	req.WAF.CustomDirectives = `SecRule ARGS:test "@streq evil" "id:1001,phase:2,deny,status:403"`
	route, err := svc.CreateRoute(context.Background(), req)
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}

	// The dashboard's WAF-mode dropdown sends exactly this.
	var patch usecase.PatchRouteRequest
	if err := json.Unmarshal([]byte(`{"waf":{"engine_mode":"DetectionOnly"}}`), &patch); err != nil {
		t.Fatal(err)
	}
	patched, err := svc.PatchRoute(context.Background(), route.ID, patch)
	if err != nil {
		t.Fatalf("patch failed: %v", err)
	}

	if patched.WAF.EngineMode != domain.WAFModeDetectionOnly {
		t.Fatalf("expected DetectionOnly, got %s", patched.WAF.EngineMode)
	}
	if !patched.WAF.EnableCRS {
		t.Fatalf("PATCH of engine_mode must not turn CRS off")
	}
	if patched.WAF.CustomDirectives != req.WAF.CustomDirectives {
		t.Fatalf("PATCH of engine_mode must not wipe custom directives, got %q", patched.WAF.CustomDirectives)
	}
}

func TestPatchRoute_EmptyDomainsMakesCatchAll(t *testing.T) {
	svc, _, _ := newService()
	route, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}

	var patch usecase.PatchRouteRequest
	if err := json.Unmarshal([]byte(`{"domains":[]}`), &patch); err != nil {
		t.Fatal(err)
	}
	patched, err := svc.PatchRoute(context.Background(), route.ID, patch)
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
	if _, err := svc.CreateRoute(context.Background(), validRequest("first", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}

	_, err := svc.CreateRoute(context.Background(), validRequest("second", "api.example.com"))
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	if len(repo.routes) != 1 {
		t.Fatalf("expected the conflicting route to be rolled back")
	}

	// Same host on a different port is fine.
	req := validRequest("third", "api.example.com")
	req.ListenPorts = []string{":8080"}
	if _, err := svc.CreateRoute(context.Background(), req); err != nil {
		t.Fatalf("expected a different port to be allowed: %v", err)
	}
}

func TestCreateRoute_Validation(t *testing.T) {
	cases := map[string]func(r *usecase.CreateRouteRequest){
		"bad policy":        func(r *usecase.CreateRouteRequest) { r.SelectionPolicy = "fastest" },
		"dial without port": func(r *usecase.CreateRouteRequest) { r.Targets[0].Dial = "10.0.0.1:" },
		"negative weight":   func(r *usecase.CreateRouteRequest) { r.Targets[0].Weight = -5 },
		"domain with path":  func(r *usecase.CreateRouteRequest) { r.Domains = []string{"api.example.com/v1"} },
		"bad port":          func(r *usecase.CreateRouteRequest) { r.ListenPorts = []string{":99999"} },
		"name too long":     func(r *usecase.CreateRouteRequest) { r.Name = strings.Repeat("a", 129) },
		"bad waf mode":      func(r *usecase.CreateRouteRequest) { r.WAF.EngineMode = "Maybe" },
		"duplicate target":  func(r *usecase.CreateRouteRequest) { r.Targets = append(r.Targets, r.Targets[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _, client := newService()
			req := validRequest("api", "api.example.com")
			mutate(&req)
			if _, err := svc.CreateRoute(context.Background(), req); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
			if client.pushes != 0 {
				t.Fatalf("invalid input must not reach Caddy")
			}
		})
	}
}

func TestReconcile_RepushesOnlyOnDrift(t *testing.T) {
	svc, repo, client := newService()
	if _, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	pushes := client.pushes

	if err := svc.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if client.pushes != pushes {
		t.Fatalf("expected no push when Caddy is in sync")
	}

	// Simulate a Caddy restart onto its bootstrap config.
	client.running = []byte(`{"admin":{"listen":"0.0.0.0:2019"},"apps":{"http":{"servers":{"bootstrap":{"listen":[":80"],"routes":[]}}}}}`)
	if err := svc.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile failed: %v", err)
	}
	if client.pushes != pushes+1 {
		t.Fatalf("expected one re-push after drift")
	}
	if !svc.SyncStatus().InSync {
		t.Fatalf("expected in-sync status after re-push")
	}
	if last := repo.revisions[len(repo.revisions)-1]; last.Trigger != "reconcile" {
		t.Fatalf("expected a reconcile revision, got %q", last.Trigger)
	}
}

func TestConcurrentCreates_LastPushMatchesDatabase(t *testing.T) {
	svc, repo, client := newService()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := validRequest(fmt.Sprintf("svc-%d", i), fmt.Sprintf("svc%d.example.com", i))
			req.WAF.EnableCRS = boolPtr(false)
			if _, err := svc.CreateRoute(context.Background(), req); err != nil {
				t.Errorf("create %d failed: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	routes, _ := repo.ListAllActiveRoutes(context.Background())
	want, _ := caddy.NewCompiler("").CompileJSON(routes)
	if string(client.running) != string(want) {
		t.Fatalf("Caddy is not running the config stored in the database")
	}
}
