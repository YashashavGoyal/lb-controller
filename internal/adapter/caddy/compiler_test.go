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
