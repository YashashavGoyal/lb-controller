package routes_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/database"
	"github.com/lb/control-plane/internal/tenant"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

func TestRepository_Integration(t *testing.T) {
	// Deliberately not DATABASE_URL: this test writes rows and must never touch the real database.
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping live database test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	db, err := database.Open(ctx, dbURL)
	if err != nil {
		t.Skipf("skipping live test (offline / sandbox without external network): %v", err)
	}
	defer db.Close()
	repo := routes.NewRepository(db)
	tgs := targetgroups.NewRepository(db)
	wafs := wafpolicies.NewRepository(db)

	// Routes of the "default" load balancer (project "default", region "default"), which
	// migration 000004 always creates.
	const lb = "default"
	scope := tenant.Scope{ProjectID: "default", RegionID: "default"}
	now := time.Now().UTC()
	group := &targetgroups.TargetGroup{ID: "tg-repo-test", ProjectID: scope.ProjectID, RegionID: scope.RegionID, Name: "repo-test",
		Protocol: "HTTP", Port: 8080, NetworkID: "net-x", Algorithm: "round_robin", HealthCheck: targetgroups.DefaultHealthCheck,
		Targets: []targetgroups.Target{{ID: "tgt-repo-1", IP: "10.0.0.15", Weight: 1}}, CreatedAt: now, UpdatedAt: now}
	_ = repo.DeleteRoute(ctx, lb, "test-route-repo-1")
	_ = tgs.Delete(ctx, scope, group.ID)
	if err := tgs.Insert(ctx, group); err != nil {
		t.Fatalf("failed to save target group: %v", err)
	}
	defer tgs.Delete(context.WithoutCancel(ctx), scope, group.ID)
	policy := &wafpolicies.Policy{ID: "waf-repo-test", ProjectID: scope.ProjectID, RegionID: scope.RegionID, Name: "repo-test",
		Mode: wafpolicies.ModeDetect, ManagedRules: wafpolicies.ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "PUT"}, Protection: wafpolicies.ProtectionStrict, ProtectionPreview: true},
		IPLists: wafpolicies.IPLists{Allow: []wafpolicies.IPEntry{{IP: "198.51.100.0/24", Note: "office"}}, Block: []wafpolicies.IPEntry{{IP: "203.0.113.7"}},
			Trusted: []wafpolicies.IPEntry{{IP: "198.51.100.20", Note: "scanner"}}, LogTrusted: new(bool)},
		CustomDirectives: "SecRule ARGS:test \"@streq neon\" \"id:9901,deny,status:403\"", CreatedAt: now, UpdatedAt: now}
	_ = wafs.Delete(ctx, scope, policy.ID)
	if err := wafs.Insert(ctx, policy); err != nil {
		t.Fatalf("failed to save WAF policy: %v", err)
	}
	defer wafs.Delete(context.WithoutCancel(ctx), scope, policy.ID)

	forward := routes.Action{Type: routes.ActionForward, TargetGroupID: group.ID}
	testRoute := &routes.CaddyRoute{
		ID:            "test-route-repo-1",
		LBID:          lb,
		Name:          "repo-test-api",
		Domains:       []string{"test.corp.internal"},
		ListenPorts:   []string{":80", ":443"},
		IsActive:      true,
		DefaultAction: routes.Action{Type: routes.ActionFixedResponse, FixedResponse: &routes.FixedResponseConfig{StatusCode: 404, Body: "no"}},
		Rules: []routes.Rule{
			{ID: "rule-repo-1", Priority: 10, Conditions: []routes.Condition{{Type: "path", Values: []string{"/api/*"}}, {Type: "header", Name: "X-A", Values: []string{"1"}}}, Action: forward},
			{ID: "rule-repo-2", Priority: 20, Conditions: []routes.Condition{{Type: "method", Values: []string{"GET"}}}, Action: routes.Action{Type: routes.ActionRedirect, Redirect: &routes.RedirectConfig{URL: "https://x.example.com", StatusCode: 301}}},
		},
		WAFPolicyID: policy.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := repo.SaveRoute(ctx, testRoute); err != nil {
		t.Fatalf("failed to save route: %v", err)
	}
	defer repo.DeleteRoute(context.WithoutCancel(ctx), lb, testRoute.ID)

	if _, err := repo.GetRouteByID(ctx, "lb-other", testRoute.ID); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("a route must not be visible through another load balancer, got %v", err)
	}
	fetched, err := repo.GetRouteByID(ctx, lb, testRoute.ID)
	if err != nil {
		t.Fatalf("failed to fetch route: %v", err)
	}
	if fetched.Name != "repo-test-api" || fetched.WAFPolicyID != policy.ID || fetched.DefaultAction.FixedResponse.Body != "no" ||
		len(fetched.Rules) != 2 || fetched.Rules[0].Conditions[1].Name != "X-A" || fetched.Rules[0].Conditions[1].Values[0] != "1" || fetched.Rules[1].Action.Redirect.StatusCode != 301 {
		t.Fatalf("route did not round-trip: %+v", fetched)
	}
	if g := fetched.Rules[0].Action.TargetGroup; g == nil || len(g.Targets) != 1 || g.Targets[0].IP != "10.0.0.15" {
		t.Fatalf("expected the rule's target group loaded, got %+v", g)
	}

	active, err := repo.ListActiveRoutes(ctx, lb)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range active {
		if r.ID == testRoute.ID {
			if p := r.WAFPolicy; p == nil || p.Mode != wafpolicies.ModeDetect || len(p.ManagedRules.AllowedMethods) != 2 || p.ManagedRules.Protection != wafpolicies.ProtectionStrict || !p.ManagedRules.ProtectionPreview || p.CustomDirectives != policy.CustomDirectives ||
				len(p.IPLists.Allow) != 1 || p.IPLists.Allow[0].Note != "office" || len(p.IPLists.Block) != 1 || p.IPLists.Block[0].IP != "203.0.113.7" ||
				len(p.IPLists.Trusted) != 1 || p.IPLists.Trusted[0].Note != "scanner" || p.IPLists.LogsTrusted() {
				t.Fatalf("expected the route's WAF policy loaded, got %+v", p)
			}
		}
	}

	// The policy is in use: the database refuses to delete it, and knows who uses it.
	if err := wafs.Delete(ctx, scope, policy.ID); err == nil {
		t.Fatal("expected a WAF policy in use to stay")
	}
	if lbs, err := repo.LBsUsingWAFPolicy(ctx, policy.ID); err != nil || len(lbs) != 1 || lbs[0] != lb {
		t.Fatalf("expected the default load balancer to use the policy, got %v %v", lbs, err)
	}
	if ids, err := repo.WAFPolicyIDsOfLB(ctx, lb); err != nil || len(ids) != 1 || ids[0] != policy.ID {
		t.Fatalf("expected the load balancer to use only the test policy, got %v %v", ids, err)
	}
	if p, err := wafs.Get(ctx, scope, policy.ID); err != nil || len(p.UsedBy) != 1 || p.UsedBy[0].RouteName != "repo-test-api" {
		t.Fatalf("expected usage by the test route, got %+v %v", p, err)
	}

	// The group is in use: the database refuses to delete it, and knows who uses it.
	if err := tgs.Delete(ctx, scope, group.ID); err == nil {
		t.Fatal("expected a target group in use to stay")
	}
	if lbs, err := repo.LBsUsingTargetGroup(ctx, group.ID); err != nil || len(lbs) != 1 || lbs[0] != lb {
		t.Fatalf("expected the default load balancer to use the group, got %v %v", lbs, err)
	}
	if g, err := tgs.Get(ctx, scope, group.ID); err != nil || len(g.UsedBy) != 1 || g.UsedBy[0].Where != "rule 10" {
		t.Fatalf("expected usage by rule 10, got %+v %v", g, err)
	}

	if err := repo.DeleteRoute(ctx, lb, testRoute.ID); err != nil {
		t.Fatalf("failed to delete test route: %v", err)
	}
	if _, err := repo.GetRouteByID(ctx, lb, testRoute.ID); !errors.Is(err, routes.ErrRouteNotFound) {
		t.Fatalf("expected ErrRouteNotFound after delete, got %v", err)
	}
	if err := tgs.Delete(ctx, scope, group.ID); err != nil {
		t.Fatalf("expected an unused target group to be deleted, got %v", err)
	}
	if err := wafs.Delete(ctx, scope, policy.ID); err != nil {
		t.Fatalf("expected an unused WAF policy to be deleted, got %v", err)
	}
	if _, err := repo.LatestRevisionNumber(ctx, lb); err != nil {
		t.Fatalf("LatestRevisionNumber failed: %v", err)
	}
}
