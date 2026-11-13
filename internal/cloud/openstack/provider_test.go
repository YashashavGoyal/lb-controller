package openstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"

	"github.com/lb/control-plane/internal/cloud"
)

// fakeOpenStack is a minimal Nova + Neutron: enough of the API for the provider's create,
// delete and network listing, with in-memory objects.
type fakeOpenStack struct {
	t  *testing.T
	mu sync.Mutex

	next      int
	secGroups map[string]string // id -> name
	rules     int
	ports     map[string]map[string]any
	servers   map[string]map[string]any
	fips      map[string]map[string]any
	networks  map[string]map[string]any
	subnets   map[string]map[string]any
	routers   map[string]map[string]any
	rtrPorts  []map[string]any // router interface ports, kept apart from the LB ports

	getFailures int // servers/{id} answers 503 this many times first
	requests    []string
}

func newFakeOpenStack(t *testing.T) *fakeOpenStack {
	f := &fakeOpenStack{
		t: t, secGroups: map[string]string{}, ports: map[string]map[string]any{},
		servers: map[string]map[string]any{}, fips: map[string]map[string]any{},
		networks: map[string]map[string]any{
			"net-own":      {"id": "net-own", "name": "private", "project_id": "p1", "shared": false, "router:external": false, "subnets": []string{"sub-own"}},
			"net-shared":   {"id": "net-shared", "name": "shared", "project_id": "admin", "shared": true, "router:external": false, "subnets": []string{"sub-shared"}},
			"net-other":    {"id": "net-other", "name": "tenant-b", "project_id": "p2", "shared": false, "router:external": false, "subnets": []string{"sub-other"}},
			"net-ext":      {"id": "net-ext", "name": "public", "project_id": "admin", "shared": true, "router:external": true, "subnets": []string{"sub-ext"}},
			"net-nosubnet": {"id": "net-nosubnet", "name": "empty", "project_id": "p1", "shared": false, "router:external": false, "subnets": []string{}},
			"net-norouter": {"id": "net-norouter", "name": "isolated", "project_id": "p1", "shared": false, "router:external": false, "subnets": []string{"sub-norouter"}},
			"net-nogw":     {"id": "net-nogw", "name": "internal", "project_id": "p1", "shared": false, "router:external": false, "subnets": []string{"sub-nogw"}},
		},
		// net-own reaches the public network through router-1; net-nogw has a router with no gateway.
		routers: map[string]map[string]any{
			"router-1": {"id": "router-1", "external_gateway_info": map[string]any{"network_id": "net-ext"}},
			"router-2": {"id": "router-2", "external_gateway_info": nil},
		},
		rtrPorts: []map[string]any{
			{"id": "rp-1", "network_id": "net-own", "device_owner": "network:router_interface", "device_id": "router-1"},
			{"id": "rp-2", "network_id": "net-nogw", "device_owner": "network:router_interface", "device_id": "router-2"},
		},
		subnets: map[string]map[string]any{
			"sub-own":      {"id": "sub-own", "network_id": "net-own", "project_id": "p1", "cidr": "10.0.0.0/24"},
			"sub-shared":   {"id": "sub-shared", "network_id": "net-shared", "project_id": "admin", "cidr": "10.10.0.0/16"},
			"sub-other":    {"id": "sub-other", "network_id": "net-other", "project_id": "p2", "cidr": "10.20.0.0/24"},
			"sub-ext":      {"id": "sub-ext", "network_id": "net-ext", "project_id": "admin", "cidr": "203.0.113.0/24"},
			"sub-norouter": {"id": "sub-norouter", "network_id": "net-norouter", "project_id": "p1", "cidr": "10.30.0.0/24"},
			"sub-nogw":     {"id": "sub-nogw", "network_id": "net-nogw", "project_id": "p1", "cidr": "10.40.0.0/24"},
		},
	}
	return f
}

func (f *fakeOpenStack) id(kind string) string {
	f.next++
	return fmt.Sprintf("%s-%d", kind, f.next)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request) map[string]map[string]any {
	var body map[string]map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	return body
}

func (f *fakeOpenStack) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	q := r.URL.Query()
	path := r.URL.Path
	notFound := func() { writeJSON(w, http.StatusNotFound, map[string]any{"NeutronError": "not found"}) }

	switch {
	// --- Neutron ---
	case path == "/network/v2.0/security-groups" && r.Method == http.MethodGet:
		out := []map[string]any{}
		for id, name := range f.secGroups {
			if q.Get("name") == "" || q.Get("name") == name {
				out = append(out, map[string]any{"id": id, "name": name})
			}
		}
		writeJSON(w, 200, map[string]any{"security_groups": out})
	case path == "/network/v2.0/security-groups" && r.Method == http.MethodPost:
		id := f.id("sg")
		f.secGroups[id] = decode(r)["security_group"]["name"].(string)
		writeJSON(w, 201, map[string]any{"security_group": map[string]any{"id": id}})
	case path == "/network/v2.0/security-group-rules":
		f.rules++
		writeJSON(w, 201, map[string]any{"security_group_rule": map[string]any{"id": f.id("rule")}})
	case strings.HasPrefix(path, "/network/v2.0/security-groups/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/network/v2.0/security-groups/")
		if _, ok := f.secGroups[id]; !ok {
			notFound()
			return
		}
		delete(f.secGroups, id)
		w.WriteHeader(204)

	case path == "/network/v2.0/ports" && r.Method == http.MethodGet:
		out := []map[string]any{}
		all := append([]map[string]any{}, f.rtrPorts...)
		for _, p := range f.ports {
			all = append(all, p)
		}
		for _, p := range all {
			if (q.Get("name") == "" || q.Get("name") == p["name"]) && (q.Get("network_id") == "" || q.Get("network_id") == p["network_id"]) {
				out = append(out, p)
			}
		}
		writeJSON(w, 200, map[string]any{"ports": out})
	case path == "/network/v2.0/ports" && r.Method == http.MethodPost:
		body := decode(r)["port"]
		id := f.id("port")
		p := map[string]any{"id": id, "name": body["name"], "network_id": body["network_id"],
			"fixed_ips": []map[string]any{{"ip_address": "10.0.0.5", "subnet_id": "sub-own"}}}
		f.ports[id] = p
		writeJSON(w, 201, map[string]any{"port": p})
	case strings.HasPrefix(path, "/network/v2.0/ports/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/network/v2.0/ports/")
		if _, ok := f.ports[id]; !ok {
			notFound()
			return
		}
		delete(f.ports, id)
		w.WriteHeader(204)

	case strings.HasPrefix(path, "/network/v2.0/routers/"):
		rt, ok := f.routers[strings.TrimPrefix(path, "/network/v2.0/routers/")]
		if !ok {
			notFound()
			return
		}
		writeJSON(w, 200, map[string]any{"router": rt})
	case strings.HasPrefix(path, "/network/v2.0/networks/"):
		n, ok := f.networks[strings.TrimPrefix(path, "/network/v2.0/networks/")]
		if !ok {
			notFound()
			return
		}
		writeJSON(w, 200, map[string]any{"network": n})
	case path == "/network/v2.0/networks":
		out := []map[string]any{}
		for _, n := range f.networks {
			switch {
			case q.Get("router:external") == "true" && n["router:external"] != true,
				q.Get("project_id") != "" && q.Get("project_id") != n["project_id"],
				q.Get("shared") == "true" && n["shared"] != true:
				continue
			}
			out = append(out, n)
		}
		writeJSON(w, 200, map[string]any{"networks": out})
	case path == "/network/v2.0/subnets":
		out := []map[string]any{}
		for _, s := range f.subnets {
			if (q.Get("project_id") == "" || q.Get("project_id") == s["project_id"]) &&
				(q.Get("network_id") == "" || q.Get("network_id") == s["network_id"]) {
				out = append(out, s)
			}
		}
		writeJSON(w, 200, map[string]any{"subnets": out})

	case path == "/network/v2.0/floatingips" && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, fip := range f.fips {
			if q.Get("port_id") == "" || q.Get("port_id") == fip["port_id"] {
				out = append(out, fip)
			}
		}
		writeJSON(w, 200, map[string]any{"floatingips": out})
	case path == "/network/v2.0/floatingips" && r.Method == http.MethodPost:
		body := decode(r)["floatingip"]
		id := f.id("fip")
		fip := map[string]any{"id": id, "port_id": body["port_id"], "floating_network_id": body["floating_network_id"], "floating_ip_address": "203.0.113.7"}
		f.fips[id] = fip
		writeJSON(w, 201, map[string]any{"floatingip": fip})
	case strings.HasPrefix(path, "/network/v2.0/floatingips/") && r.Method == http.MethodDelete:
		delete(f.fips, strings.TrimPrefix(path, "/network/v2.0/floatingips/"))
		w.WriteHeader(204)

	// --- Nova ---
	case path == "/compute/flavors/detail":
		writeJSON(w, 200, map[string]any{"flavors": []map[string]any{{"id": "flv-1", "name": "m1.small"}}})
	case path == "/compute/servers/detail":
		out := []map[string]any{}
		for _, s := range f.servers {
			if q.Get("name") == "" || q.Get("name") == "^"+s["name"].(string)+"$" {
				out = append(out, s)
			}
		}
		writeJSON(w, 200, map[string]any{"servers": out})
	case path == "/compute/servers" && r.Method == http.MethodPost:
		body := decode(r)["server"]
		id := f.id("server")
		f.servers[id] = map[string]any{"id": id, "name": body["name"], "status": "BUILD", "flavorRef": body["flavorRef"],
			"block_device_mapping_v2": body["block_device_mapping_v2"], "user_data": body["user_data"], "networks": body["networks"], "availability_zone": body["availability_zone"]}
		writeJSON(w, 202, map[string]any{"server": map[string]any{"id": id}})
	case strings.HasPrefix(path, "/compute/servers/") && r.Method == http.MethodGet:
		s, ok := f.servers[strings.TrimPrefix(path, "/compute/servers/")]
		if !ok {
			writeJSON(w, 404, map[string]any{"itemNotFound": map[string]any{"message": "not found"}})
			return
		}
		if f.getFailures > 0 {
			f.getFailures--
			writeJSON(w, 503, map[string]any{"error": "busy"})
			return
		}
		s["status"] = "ACTIVE" // boots on the first successful look
		writeJSON(w, 200, map[string]any{"server": map[string]any{"id": s["id"], "name": s["name"], "status": s["status"]}})
	case strings.HasPrefix(path, "/compute/servers/") && r.Method == http.MethodDelete:
		delete(f.servers, strings.TrimPrefix(path, "/compute/servers/"))
		w.WriteHeader(204)

	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL)
		w.WriteHeader(500)
	}
}

// testProvider returns a provider whose every project logs in to the fake.
func testProvider(t *testing.T) (*Provider, *fakeOpenStack) {
	f := newFakeOpenStack(t)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	p := newProvider(Config{ImageID: "img-1", Flavor: "m1.small", AvailabilityZone: "nova", PollInterval: time.Millisecond})
	p.newClients = func(context.Context, string, string) (*clientSet, error) {
		pc := &gophercloud.ProviderClient{TokenID: "token", HTTPClient: *srv.Client()}
		return &clientSet{
			compute: &gophercloud.ServiceClient{ProviderClient: pc, Endpoint: srv.URL + "/compute/"},
			network: &gophercloud.ServiceClient{ProviderClient: pc, Endpoint: srv.URL + "/network/", ResourceBase: srv.URL + "/network/v2.0/"},
		}, nil
	}
	return p, f
}

func noSave(context.Context, cloud.Resources) error { return nil }

func TestProvider_CreateAndDelete(t *testing.T) {
	p, f := testProvider(t)
	f.getFailures = 2 // two 503s while booting must not fail the create
	spec := cloud.LBSpec{LBID: "lb-1", ProjectID: "p1", RegionID: "1", NetworkID: "net-own", UserData: []byte("#!/bin/bash\n")}

	var saved []cloud.Resources
	res, err := p.Create(context.Background(), spec, cloud.Resources{}, func(_ context.Context, r cloud.Resources) error {
		saved = append(saved, r)
		return nil
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if res.SecurityGroupID == "" || res.PortID == "" || res.ServerID == "" || res.FloatingIPID == "" ||
		res.PrivateIP != "10.0.0.5" || res.FloatingIP != "203.0.113.7" {
		t.Fatalf("expected every object, got %+v", res)
	}
	// Saved after each object (and on each boot poll): every step shows up, in order.
	steps := []func(cloud.Resources) bool{
		func(r cloud.Resources) bool { return r.SecurityGroupID != "" && r.PortID == "" },
		func(r cloud.Resources) bool { return r.PortID != "" && r.ServerID == "" },
		func(r cloud.Resources) bool { return r.ServerID != "" && r.FloatingIPID == "" },
		func(r cloud.Resources) bool { return r.FloatingIPID != "" },
	}
	i := 0
	for _, r := range saved {
		if i < len(steps) && steps[i](r) {
			i++
		}
	}
	if i != len(steps) {
		t.Fatalf("expected progress saved after each of the 4 objects, got %+v", saved)
	}
	if f.rules != 6 {
		t.Fatalf("expected 80/tcp, 443/tcp, 443/udp for IPv4 and IPv6 (6 rules), got %d", f.rules)
	}
	server := f.servers[res.ServerID]
	if server["flavorRef"] != "flv-1" || server["availability_zone"] != "nova" || server["user_data"] == "" {
		t.Fatalf("server created with wrong settings: %+v", server)
	}
	// Boots from a new volume made from the image, deleted with the VM (flavors may have disk=0).
	bdm, _ := server["block_device_mapping_v2"].([]any)
	if len(bdm) != 1 {
		t.Fatalf("expected one boot volume, got %+v", server["block_device_mapping_v2"])
	}
	if d := bdm[0].(map[string]any); d["source_type"] != "image" || d["uuid"] != "img-1" || d["destination_type"] != "volume" ||
		d["boot_index"] != float64(0) || d["volume_size"] != float64(20) || d["delete_on_termination"] != true {
		t.Fatalf("boot volume has wrong settings: %+v", d)
	}
	if f.fips[res.FloatingIPID]["floating_network_id"] != "net-ext" {
		t.Fatalf("expected the floating IP on the only external network, got %+v", f.fips[res.FloatingIPID])
	}

	if err := p.Delete(context.Background(), spec, res); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(f.secGroups)+len(f.ports)+len(f.servers)+len(f.fips) != 0 {
		t.Fatalf("expected everything deleted, left sg=%d port=%d server=%d fip=%d", len(f.secGroups), len(f.ports), len(f.servers), len(f.fips))
	}
	// Deleting again (objects already gone) is not an error.
	if err := p.Delete(context.Background(), spec, res); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

// A delete that comes in while the VM boots stops the create before the floating IP.
func TestProvider_DeleteWhileBootingStopsBeforeFloatingIP(t *testing.T) {
	p, f := testProvider(t)
	f.getFailures = 1000 // the VM never finishes booting on its own
	stop := errors.New("load balancer is being deleted")
	spec := cloud.LBSpec{LBID: "lb-del", ProjectID: "p1", RegionID: "1", NetworkID: "net-own"}
	withServer := 0
	res, err := p.Create(context.Background(), spec, cloud.Resources{}, func(_ context.Context, r cloud.Resources) error {
		if r.ServerID != "" {
			if withServer++; withServer > 3 {
				return stop // the tenant deleted it while the VM was booting
			}
		}
		return nil
	})
	if !errors.Is(err, stop) {
		t.Fatalf("expected the create to stop with the save error, got %v", err)
	}
	if res.ServerID == "" || len(f.fips) != 0 {
		t.Fatalf("expected the server recorded and no floating IP, got %+v and %d floating IPs", res, len(f.fips))
	}
}

func TestProvider_ResumeFindsUnsavedServerByName(t *testing.T) {
	p, f := testProvider(t)
	spec := cloud.LBSpec{LBID: "lb-2", ProjectID: "p1", RegionID: "1", NetworkID: "net-own"}
	res, err := p.Create(context.Background(), spec, cloud.Resources{}, noSave)
	if err != nil {
		t.Fatal(err)
	}
	// A crash right after the server was made, before its ID was saved: resume must not make a second one.
	partial := res
	partial.ServerID, partial.FloatingIPID, partial.FloatingIP = "", "", ""
	again, err := p.Create(context.Background(), spec, partial, noSave)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.servers) != 1 || len(f.fips) != 1 || again.ServerID != res.ServerID {
		t.Fatalf("expected the existing server and floating IP reused, got %d servers, %d fips", len(f.servers), len(f.fips))
	}
}

func TestProvider_RejectsNetworksOutsideTheProject(t *testing.T) {
	p, f := testProvider(t)
	for net, why := range map[string]string{
		"net-other":    "not in this project",
		"net-ext":      "external",
		"net-nosubnet": "no subnet",
		"net-missing":  "not found",
		"net-norouter": "no router to the public network",
		"net-nogw":     "no router to the public network",
	} {
		err := p.CheckNetwork(context.Background(), "p1", "1", net)
		var ue *cloud.UserError
		if err == nil || !errorsAs(err, &ue) || !strings.Contains(ue.Msg, why) {
			t.Errorf("%s: expected a user error about %q, got %v", net, why, err)
		}
		// The worker checks again before making the port.
		_, err = p.Create(context.Background(), cloud.LBSpec{LBID: "lb-" + net, ProjectID: "p1", RegionID: "1", NetworkID: net}, cloud.Resources{}, noSave)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: expected create to fail on the network, got %v", net, err)
		}
	}
	if len(f.ports) != 0 {
		t.Fatalf("expected no port on a rejected network, got %d", len(f.ports))
	}
	if err := p.CheckNetwork(context.Background(), "p1", "1", "net-shared"); err != nil {
		t.Fatalf("shared network should be allowed: %v", err)
	}
}

func TestProvider_NetworksListsOwnAndSharedOnly(t *testing.T) {
	p, _ := testProvider(t)
	nets, err := p.Networks(context.Background(), "p1", "1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, n := range nets {
		got[n.ID] = n.Subnets
	}
	if len(got) != 2 || len(got["net-own"]) != 1 || got["net-own"][0] != "10.0.0.0/24" || got["net-shared"][0] != "10.10.0.0/16" {
		t.Fatalf("expected net-own and net-shared with their CIDRs only, got %+v", got)
	}
}

func TestProvider_LoginSharedAndIndependentOfCallerCtx(t *testing.T) {
	p, _ := testProvider(t)
	var logins atomic.Int32
	release := make(chan struct{})
	inner := p.newClients
	p.newClients = func(ctx context.Context, project, region string) (*clientSet, error) {
		logins.Add(1)
		<-release
		if err := ctx.Err(); err != nil {
			return nil, err // a login that followed the caller's ctx would fail here
		}
		return inner(ctx, project, region)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 2)
	go func() { _, err := p.clientsFor(cancelled, "p1", "1"); errs <- err }()
	time.Sleep(20 * time.Millisecond)
	go func() { _, err := p.clientsFor(context.Background(), "p1", "1"); errs <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel() // the first caller goes away (closed browser tab)
	close(release)

	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("expected the shared login to succeed, got %v", err)
		}
	}
	if n := logins.Load(); n != 1 {
		t.Fatalf("expected one login for both callers, got %d", n)
	}
}

func TestProvider_IdleClientsAreEvicted(t *testing.T) {
	p, _ := testProvider(t)
	now := time.Now()
	p.now = func() time.Time { return now }
	if _, err := p.clientsFor(context.Background(), "p1", "1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := p.clientsFor(context.Background(), "p2", "1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.clients["/p1"]; ok || len(p.clients) != 1 {
		t.Fatalf("expected p1's idle client evicted, cache has %d", len(p.clients))
	}
}

func errorsAs(err error, target any) bool { return errors.As(err, target) }
