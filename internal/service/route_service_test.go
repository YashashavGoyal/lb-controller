package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/service"
)

// fakeRepo is an in-memory repository whose WithTx restores a snapshot when fn fails.
// Several services can share one, like controller instances sharing a database.
type fakeRepo struct {
	mu        sync.Mutex
	routes    map[string]domain.CaddyRoute
	revisions []domain.ConfigRevision
	nextRev   int64
	pods      map[string]domain.DataPlanePod
	dbDown    bool // revision checks fail, as if the database were unreachable

	changeLock sync.Mutex // LockChanges, held until the transaction ends
	lockCalls  int
}

type fakeTx struct{ locked bool }

type fakeTxKey struct{}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{routes: map[string]domain.CaddyRoute{}, pods: map[string]domain.DataPlanePod{}}
}

func (f *fakeRepo) LockChanges(ctx context.Context) error {
	tx, ok := ctx.Value(fakeTxKey{}).(*fakeTx)
	if !ok {
		return errors.New("LockChanges outside WithTx")
	}
	f.changeLock.Lock()
	tx.locked = true
	f.mu.Lock()
	f.lockCalls++
	f.mu.Unlock()
	return nil
}

func (f *fakeRepo) LatestRevisionNumber(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dbDown {
		return 0, errors.New("database unreachable")
	}
	if len(f.revisions) == 0 {
		return 0, nil
	}
	return f.revisions[len(f.revisions)-1].RevisionNumber, nil
}

func (f *fakeRepo) SavePod(_ context.Context, p domain.DataPlanePod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pods[p.Name] = p
	return nil
}

func (f *fakeRepo) ListPods(_ context.Context, since time.Time) ([]domain.DataPlanePod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []domain.DataPlanePod{}
	for _, p := range f.pods {
		if !p.LastSeen.Before(since) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (f *fakeRepo) DeletePodsSeenBefore(_ context.Context, before time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, p := range f.pods {
		if p.LastSeen.Before(before) {
			delete(f.pods, name)
		}
	}
	return nil
}

func clone(r domain.CaddyRoute) domain.CaddyRoute {
	r.Domains = append([]string(nil), r.Domains...)
	r.ListenPorts = append([]string(nil), r.ListenPorts...)
	r.Pool.Targets = append([]domain.UpstreamTarget(nil), r.Pool.Targets...)
	return r
}

func (f *fakeRepo) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.mu.Lock()
	routes := make(map[string]domain.CaddyRoute, len(f.routes))
	for id, r := range f.routes {
		routes[id] = clone(r)
	}
	revisions := append([]domain.ConfigRevision(nil), f.revisions...)
	f.mu.Unlock()

	tx := &fakeTx{}
	defer func() {
		if tx.locked {
			f.changeLock.Unlock()
		}
	}()
	if err := fn(context.WithValue(ctx, fakeTxKey{}, tx)); err != nil {
		f.mu.Lock()
		f.routes, f.revisions = routes, revisions
		f.mu.Unlock()
		return err
	}
	return nil
}

func (f *fakeRepo) SaveRoute(_ context.Context, r *domain.CaddyRoute) error {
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

func (f *fakeRepo) ListActiveRoutes(context.Context) ([]domain.CaddyRoute, error) {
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

func (f *fakeRepo) NextRevisionNumber(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextRev++ // like a Postgres sequence: never reused, even after a rollback
	return f.nextRev, nil
}

func (f *fakeRepo) SaveRevision(_ context.Context, rev *domain.ConfigRevision) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revisions = append(f.revisions, *rev)
	return nil
}

func (f *fakeRepo) LatestRevision(context.Context) (*domain.ConfigRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.revisions) == 0 {
		return nil, domain.ErrNotFound
	}
	rev := f.revisions[len(f.revisions)-1]
	return &rev, nil
}

func (f *fakeRepo) ListRevisions(context.Context, int) ([]domain.ConfigRevision, error) {
	return f.revisions, nil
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

func newService() (*service.RouteService, *fakeRepo, *fakeValidator) {
	repo := newFakeRepo()
	v := &fakeValidator{}
	return service.NewRouteService(repo, caddy.NewCompiler(settings), v), repo, v
}

func validRequest(name, host string) service.CreateRouteRequest {
	return service.CreateRouteRequest{
		Name:    name,
		Domains: []string{host},
		Targets: []domain.UpstreamTarget{{Dial: "10.0.0.15:8080"}},
	}
}

func boolPtr(b bool) *bool { return &b }

func currentNumber(svc *service.RouteService) int64 {
	if rev := svc.CurrentRevision(); rev != nil {
		return rev.RevisionNumber
	}
	return 0
}

func TestCreateRoute_PublishesRevision(t *testing.T) {
	svc, repo, _ := newService()

	route, err := svc.CreateRoute(context.Background(), validRequest("api", "API.Example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !route.WAF.EnableCRS || route.WAF.EngineMode != domain.WAFModeOn {
		t.Fatalf("expected WAF On with CRS by default, got %+v", route.WAF)
	}
	if route.Domains[0] != "api.example.com" {
		t.Fatalf("expected domain lowercased, got %s", route.Domains[0])
	}

	rev := svc.CurrentRevision()
	if rev == nil || rev.CaddyStatus != domain.RevisionPublished || len(repo.revisions) != 1 {
		t.Fatalf("expected one published revision, got %+v", repo.revisions)
	}
	if !strings.Contains(rev.CompiledJSON, `"X-Config-Revision": [`) || !strings.Contains(rev.CompiledJSON, fmt.Sprintf(`"%d"`, rev.RevisionNumber)) {
		t.Fatalf("expected the config to carry its own revision number")
	}
}

func TestCreateRoute_InvalidConfigPublishesNothing(t *testing.T) {
	svc, repo, v := newService()
	v.reject = fmt.Errorf("%w: bad directive", domain.ErrConfigRejected)

	_, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com"))
	if !errors.Is(err, domain.ErrConfigRejected) {
		t.Fatalf("expected ErrConfigRejected, got %v", err)
	}
	if len(repo.routes) != 0 || len(repo.revisions) != 0 {
		t.Fatalf("expected nothing saved, got %d routes and %d revisions", len(repo.routes), len(repo.revisions))
	}
	if svc.CurrentRevision() != nil {
		t.Fatalf("pods must not be offered a config that failed validation")
	}
}

func TestUpdateAndDelete_InvalidConfigKeepsOldState(t *testing.T) {
	svc, repo, v := newService()
	route, err := svc.CreateRoute(context.Background(), validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	before := currentNumber(svc)

	v.reject = fmt.Errorf("%w: bad", domain.ErrConfigRejected)

	if _, err := svc.UpdateRoute(context.Background(), route.ID, validRequest("renamed", "other.example.com")); err == nil {
		t.Fatalf("expected update to fail")
	}
	if got := repo.routes[route.ID].Name; got != "api" {
		t.Fatalf("expected name to stay 'api', got %q", got)
	}
	if err := svc.DeleteRoute(context.Background(), route.ID); err == nil {
		t.Fatalf("expected delete to fail")
	}
	if _, ok := repo.routes[route.ID]; !ok {
		t.Fatalf("expected route to survive the failed delete")
	}
	if currentNumber(svc) != before {
		t.Fatalf("expected pods to keep revision %d, now offered %d", before, currentNumber(svc))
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
	var patch service.PatchRouteRequest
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

	var patch service.PatchRouteRequest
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
	cases := map[string]func(r *service.CreateRouteRequest){
		"bad policy":          func(r *service.CreateRouteRequest) { r.SelectionPolicy = "fastest" },
		"dial without port":   func(r *service.CreateRouteRequest) { r.Targets[0].Dial = "10.0.0.1:" },
		"negative weight":     func(r *service.CreateRouteRequest) { r.Targets[0].Weight = -5 },
		"domain with path":    func(r *service.CreateRouteRequest) { r.Domains = []string{"api.example.com/v1"} },
		"bad port":            func(r *service.CreateRouteRequest) { r.ListenPorts = []string{":99999"} },
		"reserved healthport": func(r *service.CreateRouteRequest) { r.ListenPorts = []string{domain.HealthPort} },
		"name too long":       func(r *service.CreateRouteRequest) { r.Name = strings.Repeat("a", 129) },
		"bad waf mode":        func(r *service.CreateRouteRequest) { r.WAF.EngineMode = "Maybe" },
		"duplicate target":    func(r *service.CreateRouteRequest) { r.Targets = append(r.Targets, r.Targets[0]) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, _, v := newService()
			req := validRequest("api", "api.example.com")
			mutate(&req)
			if _, err := svc.CreateRoute(context.Background(), req); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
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
	if len(repo.revisions) != 1 || svc.CurrentRevision() == nil {
		t.Fatalf("expected a startup revision, got %d", len(repo.revisions))
	}

	// Restart with the same routes and compiler: reuse the stored revision.
	again := service.NewRouteService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	if err := again.Init(ctx); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if len(repo.revisions) != 1 {
		t.Fatalf("expected the stored revision to be reused, got %d revisions", len(repo.revisions))
	}

	// Restart with a compiler that produces different output (e.g. a new poll interval): republish.
	changed := caddy.DataPlaneSettings{ConfigURL: settings.ConfigURL, PollInterval: 2 * time.Second}
	upgraded := service.NewRouteService(repo, caddy.NewCompiler(changed), &fakeValidator{})
	if err := upgraded.Init(ctx); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	if len(repo.revisions) != 2 || upgraded.CurrentRevision().Trigger != "startup" {
		t.Fatalf("expected a fresh startup revision, got %d revisions", len(repo.revisions))
	}
}

func TestDataPlane_TracksPodRollout(t *testing.T) {
	ctx := context.Background()
	svc, repo, _ := newService()
	dp := service.NewDataPlaneService(svc, repo, settings.PollInterval)
	if _, err := dp.Config(ctx, "caddy-0", 0, "10.42.0.5:4000"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected no config before the first publish, got %v", err)
	}

	if _, err := svc.CreateRoute(ctx, validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	current := currentNumber(svc)

	if _, err := dp.Config(ctx, "caddy-0", current, "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	if _, err := dp.Config(ctx, "caddy-1", current-1, "10.42.0.6:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}

	pods, err := dp.Pods(ctx)
	if err != nil || len(pods) != 2 || pods[0].State != service.PodCurrent || pods[1].State != service.PodUpdating {
		t.Fatalf("expected caddy-0 current and caddy-1 updating, got %+v (%v)", pods, err)
	}
}

// Two services sharing one repository stand in for two controller instances sharing a database.
func newInstances(t *testing.T) (a, b *service.RouteService, repo *fakeRepo) {
	t.Helper()
	repo = newFakeRepo()
	a = service.NewRouteService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	b = service.NewRouteService(repo, caddy.NewCompiler(settings), &fakeValidator{})
	for _, s := range []*service.RouteService{a, b} {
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

func TestMultiInstance_EveryChangeTakesTheSharedLock(t *testing.T) {
	ctx := context.Background()
	a, _, repo := newInstances(t)
	before := repo.lockCalls

	route, err := a.CreateRoute(ctx, validRequest("api", "api.example.com"))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if _, err := a.UpdateRoute(ctx, route.ID, validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if err := a.DeleteRoute(ctx, route.ID); err != nil {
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
	for i, s := range []*service.RouteService{a, b} {
		wg.Add(1)
		go func(i int, s *service.RouteService) {
			defer wg.Done()
			_, errs[i] = s.CreateRoute(context.Background(), validRequest(fmt.Sprintf("api-%d", i), "api.example.com"))
		}(i, s)
	}
	wg.Wait()

	conflicts := 0
	for _, err := range errs {
		if errors.Is(err, domain.ErrConflict) {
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

	if _, err := a.CreateRoute(ctx, validRequest("api", "api.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	newest := currentNumber(a)

	// A pod already running the newest revision makes b check the database at once.
	rev, err := b.LatestRevision(ctx, newest)
	if err != nil || rev.RevisionNumber != newest {
		t.Fatalf("expected b to serve revision %d to a pod that runs it, got %+v (%v)", newest, rev, err)
	}

	// Without a hint, b checks at most once per interval: it serves from memory first,
	// then picks up the next revision once the interval has passed.
	if _, err := a.CreateRoute(ctx, validRequest("web", "web.example.com")); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	next := currentNumber(a)
	if rev, _ := b.LatestRevision(ctx, 0); rev.RevisionNumber != newest {
		t.Fatalf("expected b to serve revision %d from memory within the interval, got %d", newest, rev.RevisionNumber)
	}
	time.Sleep(1100 * time.Millisecond)
	if rev, _ := b.LatestRevision(ctx, 0); rev.RevisionNumber != next {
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

	rev, err := a.LatestRevision(ctx, have+5)
	if err != nil || rev == nil || rev.RevisionNumber != have {
		t.Fatalf("expected revision %d from memory while the database is down, got %+v (%v)", have, rev, err)
	}
}

func TestMultiInstance_PodsVisibleOnEveryInstance(t *testing.T) {
	ctx := context.Background()
	a, b, repo := newInstances(t)
	dpA := service.NewDataPlaneService(a, repo, settings.PollInterval)
	dpB := service.NewDataPlaneService(b, repo, settings.PollInterval)

	if _, err := dpA.Config(ctx, "caddy-0", currentNumber(a), "10.42.0.5:4000"); err != nil {
		t.Fatalf("fetch failed: %v", err)
	}
	// A pod without a name is keyed by IP, so new connections do not add rows.
	for _, addr := range []string{"10.42.0.9:5001", "10.42.0.9:5002"} {
		if _, err := dpA.Config(ctx, "", currentNumber(a), addr); err != nil {
			t.Fatalf("fetch failed: %v", err)
		}
	}

	pods, err := dpB.Pods(ctx)
	if err != nil || len(pods) != 2 || pods[0].Name != "10.42.0.9" || pods[1].Name != "caddy-0" {
		t.Fatalf("expected b to list both pods that fetched from a, got %+v (%v)", pods, err)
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
			req.WAF.EnableCRS = boolPtr(false)
			if _, err := svc.CreateRoute(context.Background(), req); err != nil {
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

	rev := svc.CurrentRevision()
	routes, _ := repo.ListActiveRoutes(context.Background())
	want, _ := caddy.NewCompiler(settings).CompileJSON(routes, rev.RevisionNumber)
	if rev.CompiledJSON != string(want) {
		t.Fatalf("pods would be offered a config that does not match the database")
	}
}
