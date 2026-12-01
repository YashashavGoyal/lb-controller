package targetgroups

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/tenant"
)

var scope = tenant.Scope{ProjectID: "proj1", RegionID: "1"}

const net1 = "net-proj1-private"

// memStore is an in-memory Store. usedBy fakes routes that use a group.
type memStore struct {
	groups map[string]TargetGroup
	usedBy map[string][]Usage
	locks  []string
}

func newMem() *memStore {
	return &memStore{groups: map[string]TargetGroup{}, usedBy: map[string][]Usage{}}
}

func (m *memStore) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	snap := map[string]TargetGroup{}
	for k, v := range m.groups {
		snap[k] = v
	}
	if err := fn(ctx); err != nil {
		m.groups = snap
		return err
	}
	return nil
}

func (m *memStore) LockChanges(_ context.Context, key string) error {
	m.locks = append(m.locks, key)
	return nil
}

func (m *memStore) get(id string) TargetGroup {
	g := m.groups[id]
	g.Targets = append([]Target{}, g.Targets...)
	g.UsedBy = append([]Usage{}, m.usedBy[id]...)
	return g
}

func (m *memStore) List(_ context.Context, s tenant.Scope) ([]TargetGroup, error) {
	out := []TargetGroup{}
	for id, g := range m.groups {
		if g.ProjectID == s.ProjectID && g.RegionID == s.RegionID {
			out = append(out, m.get(id))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *memStore) Get(_ context.Context, s tenant.Scope, id string) (*TargetGroup, error) {
	g, ok := m.groups[id]
	if !ok || g.ProjectID != s.ProjectID || g.RegionID != s.RegionID {
		return nil, errNotFound
	}
	c := m.get(id)
	return &c, nil
}

func (m *memStore) nameTaken(g *TargetGroup) bool {
	for _, o := range m.groups {
		if o.ID != g.ID && o.Name == g.Name && o.ProjectID == g.ProjectID && o.RegionID == g.RegionID {
			return true
		}
	}
	return false
}

func (m *memStore) Insert(_ context.Context, g *TargetGroup) error {
	if m.nameTaken(g) {
		return errNameTaken
	}
	m.groups[g.ID] = *g
	return nil
}

func (m *memStore) Update(_ context.Context, g *TargetGroup) error {
	if m.nameTaken(g) {
		return errNameTaken
	}
	m.groups[g.ID] = *g
	return nil
}

func (m *memStore) Delete(_ context.Context, s tenant.Scope, id string) error {
	if len(m.usedBy[id]) > 0 {
		return errInUse
	}
	delete(m.groups, id)
	return nil
}

// pub records publishes and, like the routes service, runs the change in a transaction that a
// rejected config (reject) rolls back.
type pub struct {
	store  *memStore
	calls  []string
	reject error
}

func (p *pub) ApplyTargetGroup(ctx context.Context, id string, change func(ctx context.Context) error) error {
	p.calls = append(p.calls, id)
	return p.store.WithTx(ctx, func(ctx context.Context) error {
		if err := change(ctx); err != nil {
			return err
		}
		return p.reject
	})
}

func newSvc() (*Service, *memStore, *pub) {
	m := newMem()
	p := &pub{store: m}
	return NewService(m, fake.New(0), p), m, p
}

func code(err error) int {
	if ae, ok := apperror.As(err); ok {
		return ae.Status
	}
	return 0
}

func TestCreate_DefaultsAndVMs(t *testing.T) {
	svc, _, _ := newSvc()
	g, err := svc.Create(context.Background(), scope, Request{Name: " web ", Port: 8080, NetworkID: net1,
		Targets: []TargetRequest{{ServerID: "fake-vm-proj1-web-1"}, {IP: "192.168.5.9", Weight: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	if g.Name != "web" || g.Protocol != ProtocolHTTP || g.Algorithm != "round_robin" || g.HealthCheck != DefaultHealthCheck {
		t.Fatalf("expected defaults filled, got %+v", g)
	}
	if len(g.Targets) != 2 || g.Targets[0].IP != "10.0.0.11" || g.Targets[0].ServerID == "" || g.Targets[1].Weight != 5 || g.Targets[0].Weight != 1 {
		t.Fatalf("expected the VM resolved to its IP and the raw IP kept, got %+v", g.Targets)
	}
	if g.Dial(g.Targets[0]) != "10.0.0.11:8080" {
		t.Fatalf("unexpected dial %s", g.Dial(g.Targets[0]))
	}
	if _, err := svc.Create(context.Background(), scope, Request{Name: "web", Port: 80, NetworkID: net1}); code(err) != http.StatusConflict {
		t.Fatalf("expected a duplicate name to conflict, got %v", err)
	}
	if _, err := svc.Create(context.Background(), tenant.Scope{ProjectID: "proj2", RegionID: "1"}, Request{Name: "web", Port: 80, NetworkID: "net-proj2-private"}); err != nil {
		t.Fatalf("the same name in another project is fine, got %v", err)
	}
}

func TestCreate_Validation(t *testing.T) {
	ok := func() Request { return Request{Name: "web", Port: 80, NetworkID: net1} }
	cases := map[string]func(r *Request){
		"no name":          func(r *Request) { r.Name = " " },
		"tcp":              func(r *Request) { r.Protocol = "TCP" },
		"port 0":           func(r *Request) { r.Port = 0 },
		"no network":       func(r *Request) { r.NetworkID = "" },
		"foreign network":  func(r *Request) { r.NetworkID = fake.ForeignNetwork },
		"bad algorithm":    func(r *Request) { r.Algorithm = "fastest" },
		"hc no slash":      func(r *Request) { r.HealthCheck = &HealthCheck{Path: "health"} },
		"hc timeout>=int":  func(r *Request) { r.HealthCheck = &HealthCheck{Path: "/", IntervalSeconds: 5, TimeoutSeconds: 5} },
		"empty target":     func(r *Request) { r.Targets = []TargetRequest{{}} },
		"bad ip":           func(r *Request) { r.Targets = []TargetRequest{{IP: "10.0.0.1:80"}} },
		"loopback":         func(r *Request) { r.Targets = []TargetRequest{{IP: "127.0.0.1"}} },
		"metadata":         func(r *Request) { r.Targets = []TargetRequest{{IP: "169.254.169.254"}} },
		"k3s pods":         func(r *Request) { r.Targets = []TargetRequest{{IP: "10.42.0.7"}} },
		"k3s services":     func(r *Request) { r.Targets = []TargetRequest{{IP: "10.43.0.1"}} },
		"ipv6 loopback":    func(r *Request) { r.Targets = []TargetRequest{{IP: "::1"}} },
		"mapped loopback":  func(r *Request) { r.Targets = []TargetRequest{{IP: "::ffff:127.0.0.1"}} },
		"unknown VM":       func(r *Request) { r.Targets = []TargetRequest{{ServerID: "vm-nope"}} },
		"listed twice":     func(r *Request) { r.Targets = []TargetRequest{{IP: "10.0.0.11"}, {ServerID: "fake-vm-proj1-web-1"}} },
		"weight too large": func(r *Request) { r.Targets = []TargetRequest{{IP: "10.0.0.1", Weight: 5000}} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			svc, m, _ := newSvc()
			req := ok()
			mutate(&req)
			if _, err := svc.Create(context.Background(), scope, req); code(err) != http.StatusUnprocessableEntity {
				t.Fatalf("expected 422, got %v", err)
			}
			if len(m.groups) != 0 {
				t.Fatal("nothing may be saved")
			}
		})
	}
}

func TestUpdate_PublishesAndNetworkIsFixed(t *testing.T) {
	svc, m, p := newSvc()
	g, err := svc.Create(context.Background(), scope, Request{Name: "web", Port: 80, NetworkID: net1, Targets: []TargetRequest{{IP: "10.0.0.5"}}})
	if err != nil {
		t.Fatal(err)
	}
	upd, err := svc.Update(context.Background(), scope, g.ID, Request{Name: "web", Port: 8443, Protocol: "https", Algorithm: "least_conn",
		HealthCheck: &HealthCheck{Path: ""}, Targets: []TargetRequest{{IP: "10.0.0.6"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.calls) != 1 || upd.Protocol != ProtocolHTTPS || upd.Port != 8443 || upd.NetworkID != net1 || upd.HealthCheck.Path != "" || upd.Targets[0].IP != "10.0.0.6" {
		t.Fatalf("expected one publish and the new settings, got %v %+v", p.calls, upd)
	}
	if _, err := svc.Update(context.Background(), scope, g.ID, Request{Name: "web", Port: 80, NetworkID: "net-shared"}); code(err) != http.StatusUnprocessableEntity {
		t.Fatalf("expected the network to be fixed, got %v", err)
	}

	// A rejected config anywhere: nothing changes.
	p.reject = apperror.Validation("config rejected")
	if _, err := svc.Update(context.Background(), scope, g.ID, Request{Name: "web", Port: 9000, Targets: []TargetRequest{{IP: "10.0.0.7"}}}); err == nil {
		t.Fatal("expected the update to fail")
	}
	if m.groups[g.ID].Port != 8443 {
		t.Fatalf("a refused update must change nothing, got port %d", m.groups[g.ID].Port)
	}
	if _, err := svc.Update(context.Background(), tenant.Scope{ProjectID: "proj2", RegionID: "1"}, g.ID, Request{Name: "x", Port: 80}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another project must not see the group, got %v", err)
	}
}

func TestDelete_RefusedWhileUsed(t *testing.T) {
	svc, m, _ := newSvc()
	g, err := svc.Create(context.Background(), scope, Request{Name: "web", Port: 80, NetworkID: net1})
	if err != nil {
		t.Fatal(err)
	}
	m.usedBy[g.ID] = []Usage{{LBID: "lb-1", LBName: "shop", RouteID: "route-1", RouteName: "www", Where: "default"}}
	err = svc.Delete(context.Background(), scope, g.ID)
	if code(err) != http.StatusConflict || !strings.Contains(err.Error(), "shop / www (default)") {
		t.Fatalf("expected 409 naming the route, got %v", err)
	}
	delete(m.usedBy, g.ID)
	if err := svc.Delete(context.Background(), scope, g.ID); err != nil {
		t.Fatal(err)
	}
	if len(m.groups) != 0 || m.locks[len(m.locks)-1] != LockKey(g.ID) {
		t.Fatalf("expected the group deleted under its lock, got %v %v", m.groups, m.locks)
	}
	if err := svc.Delete(context.Background(), scope, g.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected 404 for a deleted group, got %v", err)
	}
}

func TestServers_LeavesNoNetworkOut(t *testing.T) {
	svc, _, _ := newSvc()
	if _, err := svc.Servers(context.Background(), scope, ""); code(err) != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 without network, got %v", err)
	}
	list, err := svc.Servers(context.Background(), scope, net1)
	if err != nil || len(list) != 4 {
		t.Fatalf("expected the fake VMs, got %v %v", list, err)
	}
}
