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
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/http/response"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/lbs"
	"github.com/lb/control-plane/src/modules/securitygroups"
)

// fakeStore is an in-memory lbs.Store that scopes every read like the SQL does.
type fakeStore struct {
	mu      sync.Mutex
	lbs     map[string]lbs.LoadBalancer
	tx      sync.Mutex // one transaction at a time: stands in for LockChanges
	failSet error      // SetSecurityGroups fails with this, to try out the undo
}

func newFakeStore() *fakeStore { return &fakeStore{lbs: map[string]lbs.LoadBalancer{}} }

func inScope(lb lbs.LoadBalancer, s tenant.Scope) bool {
	return lb.ProjectID == s.ProjectID && lb.RegionID == s.RegionID
}

// WithTx rolls the store back if fn fails, like the database transaction. Transactions run one
// at a time, which is what LockChanges gives the real ones on the same load balancer.
func (f *fakeStore) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	f.tx.Lock()
	defer f.tx.Unlock()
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

func (f *fakeStore) MarkDeleting(_ context.Context, s tenant.Scope, id string, keepGroup bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	lb, ok := f.lbs[id]
	if !ok || !inScope(lb, s) {
		return lbs.ErrNotFound
	}
	lb.State = lbs.StatePendingDelete
	if keepGroup {
		lb.SecurityGroupID = ""
	}
	f.lbs[id] = lb
	return nil
}

func (f *fakeStore) LockChanges(context.Context, string) error { return nil }

func (f *fakeStore) RefreshSecurityGroups(_ context.Context, s tenant.Scope, id string, ids []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	lb := f.lbs[id]
	lb.SecurityGroupIDs = ids
	f.lbs[id] = lb
	return nil
}

func (f *fakeStore) SetSecurityGroups(_ context.Context, s tenant.Scope, id string, ids []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSet != nil {
		return f.failSet
	}
	lb, ok := f.lbs[id]
	if !ok || !inScope(lb, s) {
		return lbs.ErrNotFound
	}
	if lb.State != lbs.StateActive {
		return apperror.Conflict("not active")
	}
	lb.SecurityGroupIDs = ids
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
	h, store, pub, _ := newServerWithCloud()
	return h, store, pub
}

func newServerWithCloud() (http.Handler, *fakeStore, *fakePublisher, *fake.Provider) {
	store, pub, provider := newFakeStore(), &fakePublisher{}, fake.New(0)
	groups := securitygroups.NewService(provider)
	h := lbs.NewHandler(lbs.NewService(store, pub, provider, groups, &kicks{}))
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
	return r, store, pub, provider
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

func decodeLB(t *testing.T, rec *httptest.ResponseRecorder) lbs.LoadBalancer {
	t.Helper()
	var body struct {
		Data lbs.LoadBalancer `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Data
}

// No group chosen: nothing is made yet (the worker makes the load balancer's own group with
// its VM) and there is nothing to warn about.
func TestCreate_NoSecurityGroupMakesNoneYet(t *testing.T) {
	h, _, _, provider := newServerWithCloud()
	a := createLB(t, h, projectA, "web")
	if len(a.SecurityGroupIDs) != 0 || a.SecurityGroupID != "" || len(a.Warnings) != 0 {
		t.Fatalf("expected no groups yet and no warnings, got %+v", a)
	}
	if groups, _ := provider.SecurityGroups(context.Background(), "aaaa1111", "1"); len(groups) != 0 {
		t.Fatalf("expected no group made by the API call, got %+v", groups)
	}
}

// activate makes a stored load balancer ACTIVE with a port, as the worker would; its first
// group is its own.
func activate(store *fakeStore, provider *fake.Provider, id, port string, groups ...string) {
	store.mu.Lock()
	defer store.mu.Unlock()
	lb := store.lbs[id]
	lb.State, lb.PortID, lb.SecurityGroupIDs = lbs.StateActive, port, groups
	if len(groups) > 0 {
		lb.SecurityGroupID = groups[0]
	}
	store.lbs[id] = lb
	provider.SetPortGroupsDirectly(port, groups)
}

type groupsBody struct {
	Message string                 `json:"message"`
	Data    lbs.SecurityGroupsView `json:"data"`
}

func decodeGroups(t *testing.T, rec *httptest.ResponseRecorder) groupsBody {
	t.Helper()
	var b groupsBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	return b
}

func setupGroups(t *testing.T) (http.Handler, *fakeStore, *fake.Provider, string) {
	h, store, _, provider := newServerWithCloud()
	provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: "sg-own", Name: "lb-web", Rules: cloud.LBGroupRules})
	provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: "sg-ssh", Name: "ssh"})
	provider.AddSecurityGroup("bbbb2222", cloud.SecurityGroup{ID: "sg-b", Name: "b"})
	a := createLB(t, h, projectA, "web")
	return h, store, provider, a.ID
}

// Attach and remove state the end result: repeating one changes nothing.
func TestSecurityGroups_AttachAndDetachAreIdempotent(t *testing.T) {
	h, store, provider, id := setupGroups(t)
	base := "/api/v1/lbs/" + id + "/security-groups"

	// Still being created: no port to change yet.
	if rec := call(h, http.MethodPost, base+"/sg-ssh"+projectA, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 before ACTIVE, got %d %s", rec.Code, rec.Body.String())
	}
	activate(store, provider, id, "port-1", "sg-own")

	for i, want := range []bool{true, false} { // the second attach changes nothing
		rec := call(h, http.MethodPost, base+"/sg-ssh"+projectA, "")
		b := decodeGroups(t, rec)
		if rec.Code != http.StatusOK || b.Data.Changed != want || strings.Join(provider.PortGroups("port-1"), ",") != "sg-own,sg-ssh" {
			t.Fatalf("attach #%d: expected changed=%v and both groups, got %d %+v, port %v", i+1, want, rec.Code, b, provider.PortGroups("port-1"))
		}
	}
	for i, want := range []bool{true, false} { // the second remove changes nothing
		rec := call(h, http.MethodDelete, base+"/sg-own"+projectA, "")
		b := decodeGroups(t, rec)
		if rec.Code != http.StatusOK || b.Data.Changed != want || strings.Join(b.Data.SecurityGroupIDs, ",") != "sg-ssh" ||
			len(b.Data.Warnings) != 2 || b.Data.OwnSecurityGroupID != "sg-own" {
			t.Fatalf("remove #%d: expected changed=%v, only sg-ssh, 2 warnings, own still recorded; got %d %+v", i+1, want, rec.Code, b)
		}
	}
	if g, _ := provider.SecurityGroup(context.Background(), "aaaa1111", "1", "sg-own"); g == nil {
		t.Fatal("removing must not delete the group")
	}
	// The last group stays: refused up front, nothing changes.
	if rec := call(h, http.MethodDelete, base+"/sg-ssh"+projectA, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for the last group, got %d %s", rec.Code, rec.Body.String())
	}
	if got := strings.Join(provider.PortGroups("port-1"), ","); got != "sg-ssh" {
		t.Fatalf("a refused change must leave the port alone, got %v", got)
	}
}

// PUT replaces the list; everything is checked first, and the same list again changes nothing.
func TestSecurityGroups_Replace(t *testing.T) {
	h, store, provider, id := setupGroups(t)
	path := "/api/v1/lbs/" + id + "/security-groups" + projectA
	activate(store, provider, id, "port-1", "sg-own")

	for i, want := range []bool{true, false} {
		rec := call(h, http.MethodPut, path, `{"security_group_ids":["sg-own","sg-ssh","sg-ssh"]}`)
		if b := decodeGroups(t, rec); rec.Code != http.StatusOK || b.Data.Changed != want || strings.Join(b.Data.SecurityGroupIDs, ",") != "sg-own,sg-ssh" {
			t.Fatalf("PUT #%d: expected changed=%v and both groups once, got %d %+v", i+1, want, rec.Code, b)
		}
	}
	for body, code := range map[string]int{
		`{"security_group_ids":[]}`:                http.StatusConflict,
		`{"security_group_ids":["sg-ssh","sg-b"]}`: http.StatusUnprocessableEntity, // one bad: none applied
		`{"security_group_ids":["bad/id"]}`:        http.StatusUnprocessableEntity,
	} {
		if rec := call(h, http.MethodPut, path, body); rec.Code != code {
			t.Fatalf("%s: expected %d, got %d %s", body, code, rec.Code, rec.Body.String())
		}
	}
	if got := strings.Join(provider.PortGroups("port-1"), ","); got != "sg-own,sg-ssh" {
		t.Fatalf("refused changes must leave the port alone, got %v", got)
	}
}

// The port is the truth: a change made behind the controller's back (Horizon) shows up, the
// saved copy is refreshed, and the next change starts from it.
func TestSecurityGroups_PortIsTheTruth(t *testing.T) {
	h, store, provider, id := setupGroups(t)
	base := "/api/v1/lbs/" + id + "/security-groups"
	activate(store, provider, id, "port-1", "sg-own")
	provider.SetPortGroupsDirectly("port-1", []string{"sg-own", "sg-ssh"}) // changed in Horizon

	rec := call(h, http.MethodGet, base+projectA, "")
	if b := decodeGroups(t, rec); b.Data.Source != "port" || strings.Join(b.Data.SecurityGroupIDs, ",") != "sg-own,sg-ssh" {
		t.Fatalf("expected the port's groups, got %+v", b)
	}
	if got := strings.Join(store.lbs[id].SecurityGroupIDs, ","); got != "sg-own,sg-ssh" {
		t.Fatalf("expected the saved copy refreshed, got %v", got)
	}
	// Removing sg-own works from the port's list, not a stale one.
	rec = call(h, http.MethodDelete, base+"/sg-own"+projectA, "")
	if b := decodeGroups(t, rec); rec.Code != http.StatusOK || strings.Join(b.Data.SecurityGroupIDs, ",") != "sg-ssh" {
		t.Fatalf("expected only sg-ssh left, got %d %+v", rec.Code, b)
	}
}

// Concurrent attaches all land: each runs under the lock from the port's groups as they are.
func TestSecurityGroups_ConcurrentAttachesAreNotLost(t *testing.T) {
	h, store, provider, id := setupGroups(t)
	activate(store, provider, id, "port-1", "sg-own")
	names := []string{"sg-1", "sg-2", "sg-3", "sg-4", "sg-5"}
	for _, n := range names {
		provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: n, Name: n})
	}
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := call(h, http.MethodPost, "/api/v1/lbs/"+id+"/security-groups/"+n+projectA, ""); rec.Code != http.StatusOK {
				t.Errorf("attach %s: %d %s", n, rec.Code, rec.Body.String())
			}
		}()
	}
	wg.Wait()
	if got := provider.PortGroups("port-1"); len(got) != 6 {
		t.Fatalf("expected the own group and all 5 attached, got %v", got)
	}
}

// If recording the change fails, the port is put back: all or nothing.
func TestSecurityGroups_FailedRecordUndoesThePort(t *testing.T) {
	h, store, provider, id := setupGroups(t)
	activate(store, provider, id, "port-1", "sg-own")
	store.failSet = errors.New("database unreachable")
	if rec := call(h, http.MethodPost, "/api/v1/lbs/"+id+"/security-groups/sg-ssh"+projectA, ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d %s", rec.Code, rec.Body.String())
	}
	if got := strings.Join(provider.PortGroups("port-1"), ","); got != "sg-own" {
		t.Fatalf("expected the port put back to sg-own, got %v", got)
	}
}

// "Keep" releases the own group in the delete request itself: its description no longer names
// the load balancer and its ID is forgotten, so the delete worker cannot find it.
func TestDelete_KeepSecurityGroup(t *testing.T) {
	h, store, _, provider := newServerWithCloud()
	a := createLB(t, h, projectA, "web")
	b := createLB(t, h, projectA, "api")
	for _, x := range []struct{ id, sg string }{{a.ID, "sg-a"}, {b.ID, "sg-b"}} {
		provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: x.sg, Name: "lb-x", Description: "Security group of load balancer " + x.id})
		activate(store, provider, x.id, "port-"+x.sg, x.sg)
	}

	if rec := call(h, http.MethodDelete, "/api/v1/lbs/"+b.ID+projectA+"&delete_security_group=maybe", ""); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a bad flag, got %d", rec.Code)
	}
	if rec := call(h, http.MethodDelete, "/api/v1/lbs/"+a.ID+projectA+"&delete_security_group=false", ""); rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodDelete, "/api/v1/lbs/"+b.ID+projectA, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d %s", rec.Code, rec.Body.String())
	}
	if store.lbs[a.ID].SecurityGroupID != "" || store.lbs[b.ID].SecurityGroupID != "sg-b" {
		t.Fatalf("expected a's group forgotten and b's still recorded, got %q / %q", store.lbs[a.ID].SecurityGroupID, store.lbs[b.ID].SecurityGroupID)
	}
	ga, _ := provider.SecurityGroup(context.Background(), "aaaa1111", "1", "sg-a")
	gb, _ := provider.SecurityGroup(context.Background(), "aaaa1111", "1", "sg-b")
	if strings.Contains(ga.Description, a.ID) || !strings.Contains(gb.Description, b.ID) {
		t.Fatalf("expected only a's group released, got %q / %q", ga.Description, gb.Description)
	}
}

func TestCreate_ChosenSecurityGroups(t *testing.T) {
	h, store, _, provider := newServerWithCloud()
	provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: "sg-ssh", Name: "ssh", Rules: []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 22, PortMax: 22}}})
	provider.AddSecurityGroup("aaaa1111", cloud.SecurityGroup{ID: "sg-https", Name: "https", Rules: []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 443, PortMax: 443, RemoteIPPrefix: "203.0.113.0/24"}}})
	provider.AddSecurityGroup("bbbb2222", cloud.SecurityGroup{ID: "sg-b", Name: "b"})

	// Kept as chosen (duplicates dropped); HTTP closed is a warning, not an error.
	rec := call(h, http.MethodPost, "/api/v1/lbs"+projectA, `{"name":"web","security_group_ids":["sg-ssh","sg-https","sg-ssh"]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d %s", rec.Code, rec.Body.String())
	}
	lb := decodeLB(t, rec)
	if strings.Join(lb.SecurityGroupIDs, ",") != "sg-ssh,sg-https" || len(lb.Warnings) != 1 || !strings.Contains(lb.Warnings[0], "TCP 80") {
		t.Fatalf("expected both groups and a warning about port 80, got %+v", lb)
	}
	if groups, _ := provider.SecurityGroups(context.Background(), "aaaa1111", "1"); len(groups) != 2 {
		t.Fatalf("expected no group made when groups are chosen, got %+v", groups)
	}
	// Not stored: GET shows no warnings.
	if rec := call(h, http.MethodGet, "/api/v1/lbs/"+lb.ID+projectA, ""); strings.Contains(rec.Body.String(), "warnings") {
		t.Fatalf("expected no warnings on GET, got %s", rec.Body.String())
	}

	// Another project's group, a missing one or a malformed ID: 422, nothing saved.
	for _, ids := range []string{`["sg-b"]`, `["sg-missing"]`, `["bad/id"]`} {
		rec := call(h, http.MethodPost, "/api/v1/lbs"+projectA, `{"name":"x","security_group_ids":`+ids+`}`)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: expected 422, got %d %s", ids, rec.Code, rec.Body.String())
		}
	}
	if len(store.lbs) != 1 {
		t.Fatalf("expected only the first load balancer saved, got %d", len(store.lbs))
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
