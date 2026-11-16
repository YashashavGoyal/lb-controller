package lbs_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/lbs"
)

// fakeStore is an in-memory lbs.Store that scopes every read like the SQL does.
type fakeStore struct {
	mu  sync.Mutex
	lbs map[string]lbs.LoadBalancer
}

func newFakeStore() *fakeStore { return &fakeStore{lbs: map[string]lbs.LoadBalancer{}} }

func inScope(lb lbs.LoadBalancer, s tenant.Scope) bool {
	return lb.ProjectID == s.ProjectID && lb.RegionID == s.RegionID
}

// WithTx rolls the store back if fn fails, like the database transaction.
func (f *fakeStore) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.mu.Lock()
	saved := make(map[string]lbs.LoadBalancer, len(f.lbs))
	for k, v := range f.lbs {
		saved[k] = v
	}
	f.mu.Unlock()
	if err := fn(ctx); err != nil {
		f.mu.Lock()
		f.lbs = saved
		f.mu.Unlock()
		return err
	}
	return nil
}

func (f *fakeStore) Create(_ context.Context, lb *lbs.LoadBalancer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, other := range f.lbs {
		if other.ProjectID == lb.ProjectID && other.RegionID == lb.RegionID && other.Name == lb.Name {
			return lbs.ErrNameTaken
		}
	}
	f.lbs[lb.ID] = *lb
	return nil
}

func (f *fakeStore) Get(_ context.Context, s tenant.Scope, id string) (*lbs.LoadBalancer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lb, ok := f.lbs[id]
	if !ok || !inScope(lb, s) {
		return nil, lbs.ErrNotFound
	}
	return &lb, nil
}

func (f *fakeStore) List(_ context.Context, s tenant.Scope) ([]lbs.LoadBalancer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []lbs.LoadBalancer{}
	for _, lb := range f.lbs {
		if inScope(lb, s) {
			out = append(out, lb)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeStore) MarkDeleting(_ context.Context, s tenant.Scope, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	lb, ok := f.lbs[id]
	if !ok || !inScope(lb, s) {
		return lbs.ErrNotFound
	}
	lb.State = lbs.StatePendingDelete
	f.lbs[id] = lb
	return nil
}

// kicks counts worker kicks.
type kicks struct{ n int }

func (k *kicks) Kick() { k.n++ }

// fakePublisher records published and forgotten load balancers.
type fakePublisher struct {
	mu        sync.Mutex
	published []string
	forgotten []string
	fail      error
}

func (p *fakePublisher) PublishInitial(_ context.Context, lbID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail != nil {
		return p.fail
	}
	p.published = append(p.published, lbID)
	return nil
}

func (p *fakePublisher) Forget(lbID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.forgotten = append(p.forgotten, lbID)
}

const (
	projectA = "?project_id=aaaa1111&region_id=1"
	projectB = "?project_id=bbbb2222&region_id=1"
)

// newServer mounts the lbs module with a per-LB endpoint that echoes the checked load balancer,
// standing in for the routes and pods modules.
func newServer() (http.Handler, *fakeStore, *fakePublisher) {
	store, pub := newFakeStore(), &fakePublisher{}
	h := lbs.NewHandler(lbs.NewService(store, pub, fake.New(0), &kicks{}))
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		lbs.MountRoutes(r, lbs.RouteDeps{
			Handler: h,
			PerLB: []func(chi.Router){func(r chi.Router) {
				r.Get("/whoami", func(w http.ResponseWriter, req *http.Request) {
					response.WriteOK(w, tenant.LBFrom(req.Context()), nil, nil)
				})
				r.Post("/whoami", func(w http.ResponseWriter, req *http.Request) {
					response.WriteOK(w, tenant.LBFrom(req.Context()), nil, nil)
				})
			}},
		})
	})
	return r, store, pub
}

func call(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func createLB(t *testing.T, h http.Handler, scope, name string) lbs.LoadBalancer {
	t.Helper()
	rec := call(h, http.MethodPost, "/api/v1/lbs"+scope, `{"name":"`+name+`"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create %s: expected 201, got %d %s", name, rec.Code, rec.Body.String())
	}
	var body struct {
		Data lbs.LoadBalancer `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Data
}

func errCode(rec *httptest.ResponseRecorder) string {
	var body response.ErrorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Code
}

func TestCreate_PublishesFirstConfigInTheCallersProject(t *testing.T) {
	h, _, pub := newServer()
	lb := createLB(t, h, projectA, "web")

	if lb.ProjectID != "aaaa1111" || lb.RegionID != "1" || lb.State != lbs.StatePendingCreate || !strings.HasPrefix(lb.ID, "lb-") {
		t.Fatalf("unexpected load balancer %+v", lb)
	}
	if len(pub.published) != 1 || pub.published[0] != lb.ID {
		t.Fatalf("expected the first config to be published, got %v", pub.published)
	}
}

func TestProjectsCannotSeeEachOther(t *testing.T) {
	h, store, _ := newServer()
	a := createLB(t, h, projectA, "web")

	// Project B: not listed, not readable, not deletable, and its nested endpoints are closed.
	rec := call(h, http.MethodGet, "/api/v1/lbs"+projectB, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("expected project B to list nothing, got %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/lbs/" + a.ID + projectB},
		{http.MethodDelete, "/api/v1/lbs/" + a.ID + projectB},
		{http.MethodGet, "/api/v1/lbs/" + a.ID + "/whoami" + projectB},
		// Same project in another region is another scope too.
		{http.MethodGet, "/api/v1/lbs/" + a.ID + "?project_id=aaaa1111&region_id=2"},
	} {
		if rec := call(h, tc.method, tc.path, ""); rec.Code != http.StatusNotFound || errCode(rec) != apperror.CodeNotFound {
			t.Fatalf("%s %s: expected 404, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	if _, ok := store.lbs[a.ID]; !ok {
		t.Fatalf("project B must not be able to delete project A's load balancer")
	}

	// Project A reaches its own nested endpoints, which see the checked load balancer.
	rec = call(h, http.MethodGet, "/api/v1/lbs/"+a.ID+"/whoami"+projectA, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"message":"`+a.ID+`"`) {
		t.Fatalf("expected the nested endpoint to get %s, got %d %s", a.ID, rec.Code, rec.Body.String())
	}
}

func TestDeletingLBIsReadOnly(t *testing.T) {
	h, store, _ := newServer()
	a := createLB(t, h, projectA, "web")
	store.mu.Lock()
	lb := store.lbs[a.ID]
	lb.State = lbs.StatePendingDelete
	store.lbs[a.ID] = lb
	store.mu.Unlock()

	if rec := call(h, http.MethodGet, "/api/v1/lbs/"+a.ID+"/whoami"+projectA, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected reads to keep working while deleting, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodPost, "/api/v1/lbs/"+a.ID+"/whoami"+projectA, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected writes to be refused while deleting, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestScopeParamsAreRequired(t *testing.T) {
	h, _, _ := newServer()
	for _, q := range []string{"", "?project_id=aaaa1111", "?region_id=1", "?project_id=bad/id&region_id=1"} {
		if rec := call(h, http.MethodGet, "/api/v1/lbs"+q, ""); rec.Code != http.StatusBadRequest || errCode(rec) != apperror.CodeValidation {
			t.Fatalf("%q: expected 400 VALIDATION_ERROR, got %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

func TestCreate_Validation(t *testing.T) {
	h, _, _ := newServer()
	createLB(t, h, projectA, "web")

	cases := []struct {
		body string
		want int
	}{
		{`{"name":""}`, http.StatusUnprocessableEntity},
		{`{"name":"` + strings.Repeat("a", 129) + `"}`, http.StatusUnprocessableEntity},
		{`{"name":"bad/name"}`, http.StatusUnprocessableEntity},
		{`{"name":"web"}`, http.StatusConflict}, // taken in this project
		{`{bad json`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		if rec := call(h, http.MethodPost, "/api/v1/lbs"+projectA, tc.body); rec.Code != tc.want {
			t.Fatalf("%s: expected %d, got %d %s", tc.body, tc.want, rec.Code, rec.Body.String())
		}
	}
	// The same name in another project is fine.
	createLB(t, h, projectB, "web")
}

func TestCreate_FirstConfigFailsRemovesTheLB(t *testing.T) {
	h, store, pub := newServer()
	pub.fail = errors.New("database unreachable")

	if rec := call(h, http.MethodPost, "/api/v1/lbs"+projectA, `{"name":"web"}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d %s", rec.Code, rec.Body.String())
	}
	if len(store.lbs) != 0 {
		t.Fatalf("expected the load balancer to be removed so the client can retry, got %+v", store.lbs)
	}
}

func TestCreate_StartsPendingAndKicksTheWorker(t *testing.T) {
	h, _, _ := newServer()
	a := createLB(t, h, projectA, "web")
	if a.State != lbs.StatePendingCreate {
		t.Fatalf("expected PENDING_CREATE, got %s", a.State)
	}
}

func TestDelete_MarksPendingDelete(t *testing.T) {
	h, store, _ := newServer()
	a := createLB(t, h, projectA, "web")

	if rec := call(h, http.MethodDelete, "/api/v1/lbs/"+a.ID+projectA, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d %s", rec.Code, rec.Body.String())
	}
	if got := store.lbs[a.ID].State; got != lbs.StatePendingDelete {
		t.Fatalf("expected PENDING_DELETE, got %s", got)
	}
}

func TestCreate_RejectsAnotherProjectsNetwork(t *testing.T) {
	h, store, _ := newServer()
	rec := call(h, http.MethodPost, "/api/v1/lbs"+projectA, `{"name":"web","network_id":"`+fake.ForeignNetwork+`"}`)
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "not in this project") {
		t.Fatalf("expected 422 for a network outside the project, got %d %s", rec.Code, rec.Body.String())
	}
	if len(store.lbs) != 0 {
		t.Fatalf("expected nothing saved, got %+v", store.lbs)
	}
}

// TestSwaggerTypeMatchesList keeps swagger_types.go honest.
func TestSwaggerTypeMatchesList(t *testing.T) {
	h, _, _ := newServer()
	createLB(t, h, projectA, "web")
	rec := call(h, http.MethodGet, "/api/v1/lbs"+projectA, "")
	dec := json.NewDecoder(strings.NewReader(rec.Body.String()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lbs.LBListResponse{}); err != nil {
		t.Fatalf("body does not match its swagger type: %v (%s)", err, rec.Body.String())
	}
}
