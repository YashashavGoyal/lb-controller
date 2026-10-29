package caddy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/lb/control-plane/internal/adapter/caddy"
	"github.com/lb/control-plane/internal/domain"
)

func TestCompiler_CorazaWAFAndReverseProxy(t *testing.T) {
	compiler := caddy.NewCompiler("0.0.0.0:2019")

	routes := []domain.CaddyRoute{
		{
			ID:          "route-1",
			Name:        "api-service",
			Domains:     []string{"api.corp.internal", "app.corp.internal"},
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: domain.UpstreamPool{
				ID:              "pool-1",
				Name:            "api-pool",
				SelectionPolicy: "least_conn",
				Targets: []domain.UpstreamTarget{
					{Dial: "10.0.0.15:8080", Weight: 100},
					{Dial: "10.0.0.16:8080", Weight: 100},
				},
			},
			WAF: domain.WAFPolicy{
				EngineMode:       domain.WAFModeOn,
				EnableCRS:        true,
				CustomDirectives: "SecRule ARGS:test \"@streq evil\" \"id:1001,phase:2,deny,status:403\"",
			},
		},
	}

	jsonData, err := compiler.CompileJSON(routes)
	if err != nil {
		t.Fatalf("compilation failed: %v", err)
	}

	jsonStr := string(jsonData)

	// Verify JSON structure
	var parsed caddy.CaddyConfig
	if err := json.Unmarshal(jsonData, &parsed); err != nil {
		t.Fatalf("failed to parse compiled JSON: %v", err)
	}

	// 1. Check Admin listen port
	if parsed.Admin.Listen != "0.0.0.0:2019" {
		t.Fatalf("expected admin listen 0.0.0.0:2019, got %s", parsed.Admin.Listen)
	}

	// 2. Check Server routes
	srv, exists := parsed.Apps.HTTP.Servers["srv0"]
	if !exists {
		t.Fatalf("expected server 'srv0'")
	}
	if len(srv.Routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(srv.Routes))
	}

	// 3. Check WAF directives exist in JSON
	if !strings.Contains(jsonStr, `"handler": "waf"`) {
		t.Fatalf("expected waf handler in JSON, got: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"load_owasp_crs": true`) {
		t.Fatalf("expected load_owasp_crs in JSON, got: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, "Include @coraza.conf-recommended") {
		t.Fatalf("expected recommended coraza rules")
	}
	if !strings.Contains(jsonStr, "Include @crs-setup.conf.example") {
		t.Fatalf("expected crs setup rules")
	}
	if !strings.Contains(jsonStr, "Include @owasp_crs/*.conf") {
		t.Fatalf("expected owasp crs rules")
	}
	if !strings.Contains(jsonStr, "SecRuleEngine On") {
		t.Fatalf("expected SecRuleEngine On")
	}
	if !strings.Contains(jsonStr, "SecRule ARGS:test") {
		t.Fatalf("expected custom SecLang rule")
	}

	// 4. Check Reverse Proxy exist in JSON
	if !strings.Contains(jsonStr, `"handler": "reverse_proxy"`) {
		t.Fatalf("expected reverse_proxy handler in JSON")
	}
	if !strings.Contains(jsonStr, `"policy": "least_conn"`) {
		t.Fatalf("expected least_conn policy")
	}
	if !strings.Contains(jsonStr, `"dial": "10.0.0.15:8080"`) {
		t.Fatalf("expected dial 10.0.0.15:8080")
	}
}

func TestCompiler_DefaultDirectIPRoute(t *testing.T) {
	compiler := caddy.NewCompiler("0.0.0.0:2019")

	routes := []domain.CaddyRoute{
		{
			ID:          "route-default-ip",
			Name:        "default-ip-site",
			Domains:     nil, // No domain provided -> Must listen directly on IP
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: domain.UpstreamPool{
				ID:              "pool-ip",
				Name:            "ip-pool",
				SelectionPolicy: "round_robin",
				Targets: []domain.UpstreamTarget{
					{Dial: "10.0.0.20:8080", Weight: 100},
				},
			},
			WAF: domain.WAFPolicy{
				EngineMode: domain.WAFModeOn,
			},
		},
		{
			ID:          "route-specific-domain",
			Name:        "api-domain-site",
			Domains:     []string{"api.example.com"}, // Specific domain
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: domain.UpstreamPool{
				ID:              "pool-domain",
				Name:            "domain-pool",
				SelectionPolicy: "round_robin",
				Targets: []domain.UpstreamTarget{
					{Dial: "10.0.0.30:8080", Weight: 100},
				},
			},
			WAF: domain.WAFPolicy{
				EngineMode: domain.WAFModeOn,
			},
		},
	}

	cfg, err := compiler.Compile(routes)
	if err != nil {
		t.Fatalf("compilation failed: %v", err)
	}

	srv := cfg.Apps.HTTP.Servers["srv0"]
	if len(srv.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(srv.Routes))
	}

	// 1. Specific domain route MUST come first to avoid being shadowed
	if len(srv.Routes[0].Match) == 0 || srv.Routes[0].Match[0].Host[0] != "api.example.com" {
		t.Fatalf("expected first route to match host api.example.com")
	}

	// 2. Default/IP route MUST come second and have NO host match (direct IP catch-all)
	if len(srv.Routes[1].Match) != 0 {
		t.Fatalf("expected second route to have NO Match rule (catch-all for direct IP access), got: %v", srv.Routes[1].Match)
	}

	// Ensure JSON serialization omits "match" for the IP route
	jsonBytes, err := compiler.CompileJSON(routes)
	if err != nil {
		t.Fatalf("failed to compile JSON: %v", err)
	}

	var rawMap map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &rawMap); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
}
