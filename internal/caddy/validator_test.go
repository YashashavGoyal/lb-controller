package caddy_test

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

func validatorRoute(directives string) []routes.CaddyRoute {
	return []routes.CaddyRoute{{
		ID:            "route-1",
		Name:          "api",
		Domains:       []string{"api.example.com"},
		ListenPorts:   []string{":80"},
		IsActive:      true,
		DefaultAction: fwd("round_robin", 8080, "10.0.0.15"),
		WAFPolicy:     &wafpolicies.Policy{Mode: wafpolicies.ModeBlock, ManagedRules: wafpolicies.DefaultManagedRules(), CustomDirectives: directives},
	}}
}

// Everything the new routing can produce loads in real Caddy: rules with every matcher,
// redirects, fixed responses, health checks, HTTPS targets, IPv6 targets, empty groups.
func TestValidator_RulesAndTargetGroups(t *testing.T) {
	https := fwd("weighted_round_robin", 8443, "10.0.0.7", "fd00::7")
	https.TargetGroup.Protocol = "HTTPS"
	empty := fwd("round_robin", 80)
	noChecks := fwd("least_conn", 80, "10.0.0.8")
	noChecks.TargetGroup.HealthCheck.Path = ""
	route := routes.CaddyRoute{ID: "r1", Name: "shop", IsActive: true, Domains: []string{"shop.example.com"}, ListenPorts: []string{":80", ":443"},
		WAFPolicy:     &wafpolicies.Policy{Mode: wafpolicies.ModeDetect, ManagedRules: wafpolicies.DefaultManagedRules()},
		DefaultAction: noChecks,
		Rules: []routes.Rule{
			{Priority: 1, Conditions: []routes.Condition{{Type: "path", Values: []string{"/api/*", "*.json"}}, {Type: "method", Values: []string{"GET", "POST"}}}, Action: https},
			{Priority: 2, Conditions: []routes.Condition{{Type: "header", Name: "X-Beta", Values: []string{"1", "yes*"}}, {Type: "query", Name: "v", Values: []string{"2"}}}, Action: empty},
			{Priority: 3, Conditions: []routes.Condition{{Type: "path", Values: []string{"/old/*"}}}, Action: routes.Action{Type: routes.ActionRedirect, Redirect: &routes.RedirectConfig{URL: "https://new.example.com", StatusCode: 308, KeepPath: true}}},
			{Priority: 4, Conditions: []routes.Condition{{Type: "path", Values: []string{"/maintenance"}}}, Action: routes.Action{Type: routes.ActionFixedResponse, FixedResponse: &routes.FixedResponseConfig{StatusCode: 503, ContentType: "text/html", Body: "<h1>Back soon</h1>"}}},
		},
	}
	cfg, err := caddy.NewCompiler(testSettings).CompileJSON("lb-test", []routes.CaddyRoute{route}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.NewValidator().Validate(cfg); err != nil {
		t.Fatalf("expected the config to load in Caddy, got %v\n%s", err, cfg)
	}
}

// The validator runs real Caddy + Coraza provisioning, so it catches what a pod would reject.
func TestValidator_RealCaddy(t *testing.T) {
	compiler := caddy.NewCompiler(testSettings)
	v := caddy.NewValidator()

	good, err := compiler.CompileJSON("lb-test", validatorRoute(`SecRule ARGS:test "@streq evil" "id:1001,phase:2,deny,status:403"`), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(good); err != nil {
		t.Fatalf("expected a valid config to pass, got %v", err)
	}

	bad, err := compiler.CompileJSON("lb-test", validatorRoute(`SecRule ARGS "@nonsense x" "id:1,deny"`), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate(bad); !errors.Is(err, caddy.ErrConfigRejected) {
		t.Fatalf("expected bad SecLang to be rejected, got %v", err)
	}
}

// Validation must not start servers: the health port has to stay free afterwards.
func TestValidator_DoesNotBindPorts(t *testing.T) {
	cfg, err := caddy.NewCompiler(testSettings).CompileJSON("lb-test", validatorRoute(""), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.NewValidator().Validate(cfg); err != nil {
		t.Fatalf("validate failed: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1"+routes.HealthPort)
	if err != nil {
		t.Fatalf("validation left %s bound: %v", routes.HealthPort, err)
	}
	_ = l.Close()
}

// A policy's rules are loaded in real Coraza before it is saved, even with no route using it.
func TestValidator_CheckWAFPolicy(t *testing.T) {
	v := caddy.NewValidator()
	good := &wafpolicies.Policy{Mode: wafpolicies.ModeBlock,
		ManagedRules:     wafpolicies.ManagedRules{Enabled: true, AllowedMethods: []string{"GET", "POST", "PUT", "PATCH", "DELETE"}},
		CustomDirectives: `SecRule ARGS:test "@streq evil" "id:1001,phase:2,deny,status:403"`}
	if err := v.CheckWAFPolicy(good); err != nil {
		t.Fatalf("expected the policy to load, got %v", err)
	}
	if err := v.CheckWAFPolicy(&wafpolicies.Policy{Mode: wafpolicies.ModeOff, CustomDirectives: "NotADirective"}); err != nil {
		t.Fatalf("mode off loads nothing, got %v", err)
	}
	for _, bad := range []string{"NotADirective on", `SecRule ARGS "@streq a" "id:1001,deny"` + "\n" + `SecRule ARGS "@streq b" "id:1001,deny"`} {
		p := &wafpolicies.Policy{Mode: wafpolicies.ModeDetect, CustomDirectives: bad}
		err := v.CheckWAFPolicy(p)
		if err == nil || strings.HasPrefix(err.Error(), caddy.ErrConfigRejected.Error()) {
			t.Fatalf("expected %q refused with Caddy's own message, got %v", bad, err)
		}
	}
}
