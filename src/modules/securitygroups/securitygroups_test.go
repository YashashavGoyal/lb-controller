package securitygroups_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/cloud/fake"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/securitygroups"
)

var scopeA = tenant.Scope{ProjectID: "aaaa1111", RegionID: "1"}

const q = "?project_id=aaaa1111&region_id=1"

func setup() (*securitygroups.Service, *fake.Provider, http.Handler) {
	provider := fake.New(0)
	svc := securitygroups.NewService(provider)
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) { securitygroups.MountRoutes(r, securitygroups.NewHandler(svc)) })
	return svc, provider, r
}

func call(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	return rec
}

func TestResolve(t *testing.T) {
	svc, provider, _ := setup()
	ctx := context.Background()
	provider.AddSecurityGroup(scopeA.ProjectID, cloud.SecurityGroup{ID: "sg-any", Name: "any", Rules: []cloud.SecurityGroupRule{
		{Direction: "ingress", EtherType: "IPv4"}}}) // every protocol and port
	provider.AddSecurityGroup(scopeA.ProjectID, cloud.SecurityGroup{ID: "sg-egress", Name: "egress", Rules: []cloud.SecurityGroupRule{
		{Direction: "egress", EtherType: "IPv4"}}})
	provider.AddSecurityGroup("other", cloud.SecurityGroup{ID: "sg-other", Name: "other"})

	if ids, warnings, err := svc.Resolve(ctx, scopeA, nil); err != nil || ids != nil || warnings != nil {
		t.Fatalf("none chosen is fine (the load balancer gets its own group): got %v %v %v", ids, warnings, err)
	}
	ids, warnings, err := svc.Resolve(ctx, scopeA, []string{"sg-any", " sg-any "})
	if err != nil || len(ids) != 1 || len(warnings) != 0 {
		t.Fatalf("an allow-all ingress rule opens 80 and 443, duplicates dropped: got %v %v %v", ids, warnings, err)
	}
	if _, warnings, _ = svc.Resolve(ctx, scopeA, []string{"sg-egress"}); len(warnings) != 2 {
		t.Fatalf("expected warnings for 80 and 443, got %v", warnings)
	}
	if _, _, err := svc.Resolve(ctx, scopeA, []string{"sg-other"}); err == nil {
		t.Fatal("expected another project's group to be rejected")
	}
	many := make([]string, 11)
	for i := range many {
		many[i] = "sg-" + string(rune('a'+i))
	}
	if _, _, err := svc.Resolve(ctx, scopeA, many); err == nil || !strings.Contains(err.Error(), "at most 10") {
		t.Fatalf("expected a limit of 10 groups, got %v", err)
	}
}

func TestCreateAndListEndpoints(t *testing.T) {
	_, provider, h := setup()

	rec := call(h, http.MethodPost, "/api/v1/security-groups"+q, `{"name":"office","description":"HTTPS from the office",
		"rules":[{"protocol":"tcp","port_min":443,"remote_ip_prefix":"203.0.113.7/24"},{"protocol":"udp","port_min":8000,"port_max":8100},
		{"protocol":"icmp"},{"direction":"egress","protocol":"tcp","port_min":5432,"remote_ip_prefix":"10.0.0.0/8"}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Data cloud.SecurityGroup `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	var in, out []cloud.SecurityGroupRule
	for _, r := range created.Data.Rules {
		if r.Direction == "ingress" {
			in = append(in, r)
		} else if r.Protocol == "tcp" {
			out = append(out, r)
		}
	}
	// One rule for the CIDR (host bits cleared), two (IPv4 + IPv6) for each "anywhere" rule.
	if len(in) != 5 || in[0].RemoteIPPrefix != "203.0.113.0/24" || in[0].EtherType != "IPv4" || in[0].PortMax != 443 ||
		in[1].PortMin != 8000 || in[1].PortMax != 8100 || in[2].RemoteIPPrefix != "::/0" || in[3].Protocol != "icmp" {
		t.Fatalf("unexpected inbound rules %+v", in)
	}
	if len(out) != 1 || out[0].PortMin != 5432 {
		t.Fatalf("expected the outbound rule, got %+v", out)
	}

	rec = call(h, http.MethodGet, "/api/v1/security-groups"+q, "")
	var list securitygroups.ListResponse
	dec := json.NewDecoder(rec.Body)
	dec.DisallowUnknownFields() // keeps ListResponse (the Swagger type) honest
	if err := dec.Decode(&list); err != nil || list.Meta.Count != 1 {
		t.Fatalf("expected 1 group, got %+v, %v", list, err)
	}
	if groups, _ := provider.SecurityGroups(context.Background(), "bbbb2222", "1"); len(groups) != 0 {
		t.Fatal("another project must see none of these")
	}

	for _, body := range []string{
		`{"name":"","rules":[]}`,
		`{"name":"default","rules":[]}`,
		`{"name":"bad/name","rules":[]}`,
		`{"name":"x","rules":[{"protocol":"gre"}]}`,
		`{"name":"x","rules":[{"protocol":"tcp","direction":"sideways"}]}`,
		`{"name":"x","rules":[{"protocol":"tcp","port_min":70000}]}`,
		`{"name":"x","rules":[{"protocol":"tcp","port_min":100,"port_max":90}]}`,
		`{"name":"x","rules":[{"protocol":"icmp","port_min":8}]}`,
		`{"name":"x","rules":[{"protocol":"tcp","port_min":80,"remote_ip_prefix":"not-a-cidr"}]}`,
		`{"name":"x","rules":[{"protocol":"tcp","port_min":80,"remote_ip_prefix":"` + fake.FailRulePrefix + `"}]}`, // refused by the cloud
	} {
		if rec := call(h, http.MethodPost, "/api/v1/security-groups"+q, body); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: expected 422, got %d %s", body, rec.Code, rec.Body.String())
		}
	}
	if rec := call(h, http.MethodGet, "/api/v1/security-groups", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 without project_id, got %d", rec.Code)
	}
}

func TestAddAndDeleteRules(t *testing.T) {
	_, provider, h := setup()
	provider.AddSecurityGroup(scopeA.ProjectID, cloud.SecurityGroup{ID: "sg-1", Name: "web"})
	provider.AddSecurityGroup(scopeA.ProjectID, cloud.SecurityGroup{ID: "sg-2", Name: "other"})
	provider.AddSecurityGroup("bbbb2222", cloud.SecurityGroup{ID: "sg-b", Name: "theirs"})
	rules := "/api/v1/security-groups/sg-1/rules" + q
	type result struct {
		Message string                        `json:"message"`
		Data    securitygroups.AddRulesResult `json:"data"`
	}
	add := func(body string) (int, result) {
		rec := call(h, http.MethodPost, rules, body)
		var r result
		_ = json.Unmarshal(rec.Body.Bytes(), &r)
		return rec.Code, r
	}

	// "Anywhere" is an IPv4 and an IPv6 rule; both come back with IDs.
	code, made := add(`{"protocol":"tcp","port_min":8443}`)
	if code != http.StatusCreated || len(made.Data.Added) != 2 || len(made.Data.Existing) != 0 || made.Data.Added[0].ID == "" || made.Data.Added[0].Direction != "ingress" {
		t.Fatalf("expected 2 new ingress rules, got %d %+v", code, made)
	}
	// Idempotent: the same rule again succeeds and changes nothing.
	if code, again := add(`{"protocol":"tcp","port_min":8443}`); code != http.StatusCreated || len(again.Data.Added) != 0 || len(again.Data.Existing) != 2 ||
		!strings.Contains(again.Message, "nothing changed") {
		t.Fatalf("expected the rule reported as already there, got %d %+v", code, again)
	}
	// Groups outside the project are 404, whatever their ID looks like; a bad rule is 422.
	for _, path := range []string{"/api/v1/security-groups/sg-b/rules" + q, "/api/v1/security-groups/sg-missing/rules" + q, "/api/v1/security-groups/bad.id/rules" + q} {
		if rec := call(h, http.MethodPost, path, `{"protocol":"tcp","port_min":22}`); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: expected 404 for a group outside the project, got %d", path, rec.Code)
		}
	}
	if code, _ := add(`{"protocol":"tcp","port_min":0,"port_max":5}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a bad rule, got %d", code)
	}
	// All or nothing: a refused rule adds nothing.
	before, _ := provider.SecurityGroup(context.Background(), scopeA.ProjectID, "1", "sg-1")
	if code, _ := add(`{"protocol":"tcp","port_min":25,"remote_ip_prefix":"` + fake.FailRulePrefix + `"}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a refused rule, got %d", code)
	}
	if after, _ := provider.SecurityGroup(context.Background(), scopeA.ProjectID, "1", "sg-1"); len(after.Rules) != len(before.Rules) {
		t.Fatalf("a refused rule must add nothing: %d rules before, %d after", len(before.Rules), len(after.Rules))
	}

	// Delete is idempotent; a rule of another group is refused.
	del := "/api/v1/security-groups/sg-1/rules/" + made.Data.Added[0].ID + q
	for i := 0; i < 2; i++ {
		if rec := call(h, http.MethodDelete, del, ""); rec.Code != http.StatusOK {
			t.Fatalf("delete #%d: expected 200, got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if rec := call(h, http.MethodDelete, "/api/v1/security-groups/sg-2/rules/"+made.Data.Added[1].ID+q, ""); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a rule of another group, got %d", rec.Code)
	}
	g, _ := provider.SecurityGroup(context.Background(), scopeA.ProjectID, "1", "sg-1")
	if len(g.Rules) != 1 || g.Rules[0].EtherType != "IPv6" {
		t.Fatalf("expected only the IPv6 rule left, got %+v", g.Rules)
	}
}

// GET /security-groups/{id} lists the ports that use the group (for "also used by" in the console).
func TestGetGroupWithPorts(t *testing.T) {
	_, provider, h := setup()
	provider.AddSecurityGroup(scopeA.ProjectID, cloud.SecurityGroup{ID: "sg-1", Name: "web"})
	provider.SetPortGroupsDirectly("port-a", []string{"sg-1"})
	provider.SetPortGroupsDirectly("port-b", []string{"sg-2"})
	rec := call(h, http.MethodGet, "/api/v1/security-groups/sg-1"+q, "")
	var body struct {
		Data securitygroups.GroupDetail `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusOK || body.Data.Name != "web" || len(body.Data.Ports) != 1 || body.Data.Ports[0].ID != "port-a" {
		t.Fatalf("expected sg-1 used by port-a only, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodGet, "/api/v1/security-groups/sg-zz"+q, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}
