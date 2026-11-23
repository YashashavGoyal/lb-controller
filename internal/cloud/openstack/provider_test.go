package openstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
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
	secGroups map[string]map[string]any // id -> group, with its "security_group_rules"
	rules     int
	failRules string // a rule with this remote_ip_prefix is refused (400)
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
		t: t, ports: map[string]map[string]any{},
		secGroups: map[string]map[string]any{
			"sg-web":   {"id": "sg-web", "name": "web", "project_id": "p1", "security_group_rules": []any{}},
			"sg-other": {"id": "sg-other", "name": "theirs", "project_id": "p2", "security_group_rules": []any{}},
		},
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
		for _, g := range f.secGroups {
			if (q.Get("name") == "" || q.Get("name") == g["name"]) && (q.Get("project_id") == "" || q.Get("project_id") == g["project_id"]) &&
				(q.Get("description") == "" || q.Get("description") == g["description"]) {
				out = append(out, g)
			}
		}
		writeJSON(w, 200, map[string]any{"security_groups": out})
	case path == "/network/v2.0/security-groups" && r.Method == http.MethodPost:
		body := decode(r)["security_group"]
		id := f.id("sg")
		// Neutron puts every new group in the token's project, with egress rules.
		f.secGroups[id] = map[string]any{"id": id, "name": body["name"], "description": body["description"], "project_id": "p1",
			"security_group_rules": []any{map[string]any{"id": f.id("rule"), "direction": "egress", "ethertype": "IPv4"}}}
		writeJSON(w, 201, map[string]any{"security_group": f.secGroups[id]})
	case strings.HasPrefix(path, "/network/v2.0/security-groups/") && r.Method == http.MethodPut:
		g, ok := f.secGroups[strings.TrimPrefix(path, "/network/v2.0/security-groups/")]
		if !ok {
			notFound()
			return
		}
		if d, ok := decode(r)["security_group"]["description"]; ok {
			g["description"] = d
		}
		writeJSON(w, 200, map[string]any{"security_group": g})
	case strings.HasPrefix(path, "/network/v2.0/security-groups/") && r.Method == http.MethodGet:
		g, ok := f.secGroups[strings.TrimPrefix(path, "/network/v2.0/security-groups/")]
		if !ok {
			notFound()
			return
		}
		writeJSON(w, 200, map[string]any{"security_group": g})
	case strings.HasPrefix(path, "/network/v2.0/security-group-rules/"):
		id := strings.TrimPrefix(path, "/network/v2.0/security-group-rules/")
		var found map[string]any
		for _, g := range f.secGroups {
			rules := g["security_group_rules"].([]any)
			for i, rr := range rules {
				if m := rr.(map[string]any); m["id"] == id {
					found = m
					if r.Method == http.MethodDelete {
						g["security_group_rules"] = append(rules[:i:i], rules[i+1:]...)
					}
					break
				}
			}
		}
		switch {
		case found == nil:
			notFound()
		case r.Method == http.MethodDelete:
			w.WriteHeader(204)
		default:
			writeJSON(w, 200, map[string]any{"security_group_rule": found})
		}
	case path == "/network/v2.0/security-group-rules":
		rule := decode(r)["security_group_rule"]
		if f.failRules != "" && rule["remote_ip_prefix"] == f.failRules {
			writeJSON(w, 400, map[string]any{"NeutronError": map[string]any{"message": "bad rule"}})
			return
		}
		f.rules++
		rule["id"] = f.id("rule")
		if g, ok := f.secGroups[rule["security_group_id"].(string)]; ok {
			g["security_group_rules"] = append(g["security_group_rules"].([]any), rule)
		}
		writeJSON(w, 201, map[string]any{"security_group_rule": rule})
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
			sgs, _ := p["security_groups"].([]any)
			if (q.Get("name") == "" || q.Get("name") == p["name"]) && (q.Get("network_id") == "" || q.Get("network_id") == p["network_id"]) &&
				(q.Get("security_groups") == "" || slices.Contains(sgs, any(q.Get("security_groups")))) {
				out = append(out, p)
			}
		}
		writeJSON(w, 200, map[string]any{"ports": out})
	case path == "/network/v2.0/ports" && r.Method == http.MethodPost:
		body := decode(r)["port"]
		id := f.id("port")
		p := map[string]any{"id": id, "name": body["name"], "network_id": body["network_id"], "security_groups": body["security_groups"], "project_id": "p1",
			"fixed_ips": []map[string]any{{"ip_address": "10.0.0.5", "subnet_id": "sub-own"}}}
		f.ports[id] = p
		writeJSON(w, 201, map[string]any{"port": p})
	case strings.HasPrefix(path, "/network/v2.0/ports/") && r.Method == http.MethodGet:
		p, ok := f.ports[strings.TrimPrefix(path, "/network/v2.0/ports/")]
		if !ok {
			notFound()
			return
		}
		writeJSON(w, 200, map[string]any{"port": p})
	case strings.HasPrefix(path, "/network/v2.0/ports/") && r.Method == http.MethodPut:
		p, ok := f.ports[strings.TrimPrefix(path, "/network/v2.0/ports/")]
		if !ok {
			notFound()
			return
		}
		p["security_groups"] = decode(r)["port"]["security_groups"]
		writeJSON(w, 200, map[string]any{"port": p})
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
	spec := cloud.LBSpec{LBID: "lb-1", ProjectID: "p1", RegionID: "1", NetworkID: "net-own", UserData: []byte("#!/bin/bash\n"),
		SecurityGroupIDs: []string{"sg-web"}}

	var saved []cloud.Resources
	res, err := p.Create(context.Background(), spec, cloud.Resources{}, func(_ context.Context, r cloud.Resources) error {
		saved = append(saved, r)
		return nil
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if res.SecurityGroupID != "" || res.PortID == "" || res.ServerID == "" || res.FloatingIPID == "" ||
		res.PrivateIP != "10.0.0.5" || res.FloatingIP != "203.0.113.7" {
		t.Fatalf("expected every object, got %+v", res)
	}
	// Saved after each object (and on each boot poll): every step shows up, in order.
	steps := []func(cloud.Resources) bool{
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
		t.Fatalf("expected progress saved after each of the 3 objects, got %+v", saved)
	}
	if f.rules != 0 || len(f.secGroups) != 2 {
		t.Fatalf("expected no security group made for the load balancer, got %d rules, %d groups", f.rules, len(f.secGroups))
	}
	if sgs, _ := f.ports[res.PortID]["security_groups"].([]any); len(sgs) != 1 || sgs[0] != "sg-web" {
		t.Fatalf("expected the port to get the chosen group, got %+v", f.ports[res.PortID]["security_groups"])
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
	if len(f.ports)+len(f.servers)+len(f.fips) != 0 {
		t.Fatalf("expected everything deleted, left port=%d server=%d fip=%d", len(f.ports), len(f.servers), len(f.fips))
	}
	if _, ok := f.secGroups["sg-web"]; !ok {
		t.Fatal("the tenant's security group must survive deleting the load balancer")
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
	spec := cloud.LBSpec{LBID: "lb-del", ProjectID: "p1", RegionID: "1", NetworkID: "net-own", SecurityGroupIDs: []string{"sg-web"}}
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
	spec := cloud.LBSpec{LBID: "lb-2", ProjectID: "p1", RegionID: "1", NetworkID: "net-own", SecurityGroupIDs: []string{"sg-web"}}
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
		_, err = p.Create(context.Background(), cloud.LBSpec{LBID: "lb-" + net, ProjectID: "p1", RegionID: "1", NetworkID: net,
			SecurityGroupIDs: []string{"sg-web"}}, cloud.Resources{}, noSave)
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

// The port only gets groups of the project, checked again by the worker: with an admin
// account Neutron would accept another project's group.
func TestProvider_RejectsSecurityGroupsOutsideTheProject(t *testing.T) {
	p, f := testProvider(t)
	for _, ids := range [][]string{{"sg-other"}, {"sg-web", "sg-missing"}} {
		_, err := p.Create(context.Background(), cloud.LBSpec{LBID: "lb-sg", ProjectID: "p1", RegionID: "1", NetworkID: "net-own",
			SecurityGroupIDs: ids}, cloud.Resources{}, noSave)
		var ue *cloud.UserError
		if !errorsAs(err, &ue) || !strings.Contains(ue.Msg, "security group") {
			t.Errorf("%v: expected a user error about the security group, got %v", ids, err)
		}
	}
	if len(f.ports) != 0 {
		t.Fatalf("expected no port, got %d", len(f.ports))
	}
	if g, err := p.SecurityGroup(context.Background(), "p1", "1", "sg-other"); err != nil || g != nil {
		t.Fatalf("expected another project's group to read as missing, got %+v, %v", g, err)
	}
}

// Delete removes the own group by its recorded ID, or by its description when the ID was never
// recorded (deleted in the first second, or a crash); never by name; and not once released.
func TestProvider_DeleteOwnGroup(t *testing.T) {
	p, f := testProvider(t)
	ctx := context.Background()
	group := func(id, name, desc string) {
		f.secGroups[id] = map[string]any{"id": id, "name": name, "description": desc, "project_id": "p1", "security_group_rules": []any{}}
	}
	group("sg-recorded", "lb-a", "")
	group("sg-unrecorded", "lb-b", ownGroupDescription(cloud.LBSpec{LBID: "lb-b"}))
	group("sg-same-name", "lb-c", "a tenant's group")
	group("sg-kept", "lb-d", ownGroupDescription(cloud.LBSpec{LBID: "lb-d"}))
	// Kept: released, so its tag is gone (and its ID was forgotten).
	if id, err := p.ReleaseOwnGroup(ctx, cloud.LBSpec{LBID: "lb-d", Name: "d", ProjectID: "p1", RegionID: "1"}, ""); err != nil || id != "sg-kept" {
		t.Fatalf("expected sg-kept released, got %q, %v", id, err)
	}
	if id, err := p.ReleaseOwnGroup(ctx, cloud.LBSpec{LBID: "lb-d", Name: "d", ProjectID: "p1", RegionID: "1"}, ""); err != nil || id != "" {
		t.Fatalf("releasing again finds nothing to release, got %q, %v", id, err)
	}

	for _, tc := range []struct {
		spec cloud.LBSpec
		res  cloud.Resources
	}{
		{cloud.LBSpec{LBID: "lb-a", ProjectID: "p1", RegionID: "1"}, cloud.Resources{SecurityGroupID: "sg-recorded"}},
		{cloud.LBSpec{LBID: "lb-b", ProjectID: "p1", RegionID: "1"}, cloud.Resources{}},
		{cloud.LBSpec{LBID: "lb-c", ProjectID: "p1", RegionID: "1"}, cloud.Resources{}},
		{cloud.LBSpec{LBID: "lb-d", ProjectID: "p1", RegionID: "1"}, cloud.Resources{}},
	} {
		if err := p.Delete(ctx, tc.spec, tc.res); err != nil {
			t.Fatalf("%s: %v", tc.spec.LBID, err)
		}
	}
	for id, want := range map[string]bool{"sg-recorded": false, "sg-unrecorded": false, "sg-same-name": true, "sg-kept": true} {
		if _, ok := f.secGroups[id]; ok != want {
			t.Errorf("%s: expected exists=%v", id, want)
		}
	}
}

// No group chosen: the load balancer gets its own, lb-<name>, opening HTTP, HTTPS and HTTP/3.
// A create resumed after a crash (group made, ID not saved) finds it again by its
// description instead of making a second one. Delete removes it.
func TestProvider_OwnGroup(t *testing.T) {
	p, f := testProvider(t)
	spec := cloud.LBSpec{LBID: "lb-own", Name: "web app", ProjectID: "p1", RegionID: "1", NetworkID: "net-own", OwnGroup: true}
	crash := errors.New("crash")
	_, err := p.Create(context.Background(), spec, cloud.Resources{}, func(context.Context, cloud.Resources) error { return crash })
	if !errors.Is(err, crash) || len(f.secGroups) != 3 {
		t.Fatalf("expected the group made, then the crash, got %v with %d groups", err, len(f.secGroups))
	}
	res, err := p.Create(context.Background(), spec, cloud.Resources{}, noSave)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.secGroups) != 3 || res.SecurityGroupID == "" {
		t.Fatalf("expected the resumed create to reuse the group, got %d groups, %+v", len(f.secGroups), res)
	}
	g, err := p.SecurityGroup(context.Background(), "p1", "1", res.SecurityGroupID)
	if err != nil || g == nil || g.Name != "lb-web-app" || !g.AllowsIngressTCP(80) || !g.AllowsIngressTCP(443) || g.AllowsIngressTCP(22) {
		t.Fatalf("expected lb-web-app opening 80 and 443 (no SSH), got %+v, %v", g, err)
	}
	if sgs, _ := f.ports[res.PortID]["security_groups"].([]any); len(sgs) != 1 || sgs[0] != res.SecurityGroupID {
		t.Fatalf("expected the port to get the own group, got %+v", f.ports[res.PortID]["security_groups"])
	}
	if err := p.Delete(context.Background(), spec, res); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.secGroups[res.SecurityGroupID]; ok {
		t.Fatal("expected the own group deleted with the load balancer")
	}
}

func TestProvider_EditRulesAndPortGroups(t *testing.T) {
	p, f := testProvider(t)
	ctx := context.Background()
	add := []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 22, PortMax: 22, RemoteIPPrefix: "203.0.113.0/24"},
		{Direction: "egress", EtherType: "IPv4", Protocol: "tcp", PortMin: 5432, PortMax: 5432, RemoteIPPrefix: "10.0.0.0/8"},
	}
	made, existing, err := p.AddSecurityGroupRules(ctx, "p1", "1", "sg-web", add)
	if err != nil || len(made) != 2 || len(existing) != 0 || made[0].ID == "" {
		t.Fatalf("expected 2 rules made, got %+v %+v, %v", made, existing, err)
	}
	// Idempotent: the same rules again are reported as existing, nothing is made.
	made2, existing2, err := p.AddSecurityGroupRules(ctx, "p1", "1", "sg-web", add)
	if err != nil || len(made2) != 0 || len(existing2) != 2 || f.rules != 2 {
		t.Fatalf("expected both reported as existing and no new rule, got %+v %+v, %d rules made, %v", made2, existing2, f.rules, err)
	}
	// Half there (IPv4 only): the IPv6 twin is made, the IPv4 one reported.
	twins := []cloud.SecurityGroupRule{add[0], add[0]}
	twins[1].EtherType, twins[1].RemoteIPPrefix = "IPv6", "2001:db8::/32"
	if made3, existing3, err := p.AddSecurityGroupRules(ctx, "p1", "1", "sg-web", twins); err != nil || len(made3) != 1 || len(existing3) != 1 {
		t.Fatalf("expected 1 made and 1 existing, got %+v %+v, %v", made3, existing3, err)
	}
	// All or nothing: a refused second rule removes the first.
	f.failRules = "192.0.2.0/24"
	before := len(f.secGroups["sg-web"]["security_group_rules"].([]any))
	var ue *cloud.UserError
	if _, _, err := p.AddSecurityGroupRules(ctx, "p1", "1", "sg-web", []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 25, PortMax: 25, RemoteIPPrefix: "0.0.0.0/0"},
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 26, PortMax: 26, RemoteIPPrefix: "192.0.2.0/24"}}); !errorsAs(err, &ue) {
		t.Fatalf("expected a user error, got %v", err)
	}
	if n := len(f.secGroups["sg-web"]["security_group_rules"].([]any)); n != before {
		t.Fatalf("expected no rule left from the failed call, had %d, now %d", before, n)
	}
	if _, _, err := p.AddSecurityGroupRules(ctx, "p1", "1", "sg-other", add); !errorsAs(err, &ue) {
		t.Fatalf("expected another project's group refused, got %v", err)
	}

	// Delete is idempotent; a rule of another group is refused.
	if err := p.DeleteSecurityGroupRule(ctx, "p1", "1", "sg-web", made[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteSecurityGroupRule(ctx, "p1", "1", "sg-web", made[0].ID); err != nil {
		t.Fatalf("deleting a rule that is already gone must succeed, got %v", err)
	}
	f.secGroups["sg-two"] = map[string]any{"id": "sg-two", "name": "two", "project_id": "p1", "security_group_rules": []any{}}
	if err := p.DeleteSecurityGroupRule(ctx, "p1", "1", "sg-two", made[1].ID); !errorsAs(err, &ue) {
		t.Fatalf("expected a rule of another group refused, got %v", err)
	}

	f.ports["port-x"] = map[string]any{"id": "port-x", "name": "lb-x", "project_id": "p1", "security_groups": []any{"sg-web"}}
	if err := p.SetPortSecurityGroups(ctx, "p1", "1", "port-x", []string{"sg-web", "sg-other"}); !errorsAs(err, &ue) {
		t.Fatalf("expected another project's group refused on the port, got %v", err)
	}
	f.secGroups["sg-ssh"] = map[string]any{"id": "sg-ssh", "name": "ssh", "project_id": "p1", "security_group_rules": []any{}}
	if err := p.SetPortSecurityGroups(ctx, "p1", "1", "port-x", []string{"sg-web", "sg-ssh"}); err != nil {
		t.Fatal(err)
	}
	got, err := p.PortSecurityGroups(ctx, "p1", "1", "port-x")
	if err != nil || len(got) != 2 || got[1] != "sg-ssh" {
		t.Fatalf("expected the port's groups read back, got %v, %v", got, err)
	}
	users, err := p.SecurityGroupPorts(ctx, "p1", "1", "sg-ssh")
	if err != nil || len(users) != 1 || users[0].ID != "port-x" {
		t.Fatalf("expected port-x as the only user of sg-ssh, got %+v, %v", users, err)
	}
	if sgs, _ := f.ports["port-x"]["security_groups"].([]any); len(sgs) != 2 || sgs[1] != "sg-ssh" {
		t.Fatalf("expected both groups on the port, got %+v", f.ports["port-x"]["security_groups"])
	}
}

func TestProvider_CreateSecurityGroup(t *testing.T) {
	p, f := testProvider(t)
	spec := cloud.SecurityGroupSpec{Name: "lb-default", Description: "d", Rules: []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4", Protocol: "tcp", PortMin: 443, PortMax: 443, RemoteIPPrefix: "0.0.0.0/0"},
		{Direction: "ingress", EtherType: "IPv6", Protocol: "tcp", PortMin: 443, PortMax: 443, RemoteIPPrefix: "::/0"},
	}}
	g, err := p.CreateSecurityGroup(context.Background(), "p1", "1", spec)
	if err != nil {
		t.Fatal(err)
	}
	if g.Name != "lb-default" || len(g.Rules) != 3 || !g.AllowsIngressTCP(443) || g.AllowsIngressTCP(80) {
		t.Fatalf("expected the group with its 2 rules and Neutron's egress rule, got %+v", g)
	}
	list, err := p.SecurityGroups(context.Background(), "p1", "1")
	if err != nil || len(list) != 2 { // sg-web and the new one; never p2's
		t.Fatalf("expected the project's 2 groups, got %+v, %v", list, err)
	}

	// A refused rule removes the half-made group.
	f.failRules = "::/0"
	before := len(f.secGroups)
	var ue *cloud.UserError
	if _, err := p.CreateSecurityGroup(context.Background(), "p1", "1", spec); !errorsAs(err, &ue) {
		t.Fatalf("expected a user error for the refused rule, got %v", err)
	}
	if len(f.secGroups) != before {
		t.Fatalf("expected the half-made group removed, have %d groups (was %d)", len(f.secGroups), before)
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
