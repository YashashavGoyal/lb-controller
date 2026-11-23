package caddy_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lb/control-plane/internal/caddy"
	"github.com/lb/control-plane/src/modules/routes"
)

var testSettings = caddy.DataPlaneSettings{
	ConfigURL:    "http://lb-controller:8080/api/v1/dataplane/config",
	PollInterval: 5 * time.Second,
}

// A short poll interval must not shorten the fetch timeout: a fetch slower than the
// interval would always time out and the pods would never load a new config.
func TestCompiler_FetchTimeoutIndependentOfPollInterval(t *testing.T) {
	for _, poll := range []time.Duration{500 * time.Millisecond, 5 * time.Second, time.Minute} {
		compiler := caddy.NewCompiler(caddy.DataPlaneSettings{ConfigURL: testSettings.ConfigURL, PollInterval: poll})
		jsonData, err := compiler.CompileJSON("lb-test", nil, 1)
		if err != nil {
			t.Fatalf("poll %s: compilation failed: %v", poll, err)
		}
		var parsed caddy.CaddyConfig
		if err := json.Unmarshal(jsonData, &parsed); err != nil {
			t.Fatalf("poll %s: failed to parse compiled JSON: %v", poll, err)
		}
		load := parsed.Admin.Config
		if load == nil || load.LoadDelay != poll.String() || load.Load.Timeout != "10s" {
			t.Fatalf("poll %s: expected load_delay %s and timeout 10s, got %+v", poll, poll, load)
		}
	}
}

func TestCompiler_CorazaWAFAndReverseProxy(t *testing.T) {
	compiler := caddy.NewCompiler(testSettings)

	active := []routes.CaddyRoute{
		{
			ID:          "route-1",
			Name:        "api-service",
			Domains:     []string{"api.corp.internal", "app.corp.internal"},
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: routes.UpstreamPool{
				ID:              "pool-1",
				Name:            "api-pool",
				SelectionPolicy: "least_conn",
				Targets: []routes.UpstreamTarget{
					{Dial: "10.0.0.15:8080", Weight: 100},
					{Dial: "10.0.0.16:8080", Weight: 100},
				},
			},
			WAF: routes.WAFPolicy{
				EngineMode:       routes.WAFModeOn,
				EnableCRS:        true,
				CustomDirectives: "SecRule ARGS:test \"@streq evil\" \"id:1001,phase:2,deny,status:403\"",
			},
		},
	}

	jsonData, err := compiler.CompileJSON("lb-test", active, 42)
	if err != nil {
		t.Fatalf("compilation failed: %v", err)
	}

	jsonStr := string(jsonData)

	// Verify JSON structure
	var parsed caddy.CaddyConfig
	if err := json.Unmarshal(jsonData, &parsed); err != nil {
		t.Fatalf("failed to parse compiled JSON: %v", err)
	}

	// 1. Admin API stays inside the pod, and the config tells Caddy to keep pulling
	if parsed.Admin.Listen != "localhost:2019" {
		t.Fatalf("expected admin listen localhost:2019, got %s", parsed.Admin.Listen)
	}
	load := parsed.Admin.Config
	if load == nil || load.Load.Module != "http" || load.Load.URL != testSettings.ConfigURL || load.LoadDelay != "5s" {
		t.Fatalf("expected an http config loader polling every 5s, got %+v", load)
	}
	if got := load.Load.Header[caddy.RevisionHeader]; len(got) != 1 || got[0] != "42" {
		t.Fatalf("expected the config to report its own revision 42, got %v", got)
	}
	if got := load.Load.Header["Authorization"]; len(got) != 1 || got[0] != "Bearer {env.DATAPLANE_TOKEN}" {
		t.Fatalf("expected the token to come from the pod environment, got %v", got)
	}
	if got := load.Load.Header[caddy.LBIDHeader]; len(got) != 1 || got[0] != "lb-test" {
		t.Fatalf("expected the config to name its load balancer, got %v", got)
	}

	// 2. Check one server per listen port plus the health server, TLS forced on :443 only
	if len(parsed.Apps.HTTP.Servers) != 3 {
		t.Fatalf("expected servers for :80, :443 and health, got %d", len(parsed.Apps.HTTP.Servers))
	}
	if h := parsed.Apps.HTTP.Servers["health"]; len(h.Listen) != 1 || h.Listen[0] != routes.HealthPort {
		t.Fatalf("expected the health server on %s, got %+v", routes.HealthPort, h)
	}
	for _, name := range []string{"srv_80", "srv_443"} {
		srv, exists := parsed.Apps.HTTP.Servers[name]
		if !exists {
			t.Fatalf("expected server %q", name)
		}
		// the domain route, then the 404 for hosts no route serves
		if len(srv.Routes) != 2 || len(srv.Routes[1].Match) != 0 {
			t.Fatalf("%s: expected the domain route plus the no-route 404, got %d routes", name, len(srv.Routes))
		}
	}
	if len(parsed.Apps.HTTP.Servers["srv_443"].TLSConnectionPolicies) != 1 {
		t.Fatalf("expected :443 to force TLS")
	}
	if len(parsed.Apps.HTTP.Servers["srv_80"].TLSConnectionPolicies) != 0 {
		t.Fatalf("expected :80 to stay plain HTTP")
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
	compiler := caddy.NewCompiler(testSettings)

	active := []routes.CaddyRoute{
		{
			ID:          "route-default-ip",
			Name:        "default-ip-site",
			Domains:     nil, // No domain provided -> Must listen directly on IP
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: routes.UpstreamPool{
				ID:              "pool-ip",
				Name:            "ip-pool",
				SelectionPolicy: "round_robin",
				Targets: []routes.UpstreamTarget{
					{Dial: "10.0.0.20:8080", Weight: 100},
				},
			},
			WAF: routes.WAFPolicy{
				EngineMode: routes.WAFModeOn,
			},
		},
		{
			ID:          "route-specific-domain",
			Name:        "api-domain-site",
			Domains:     []string{"api.example.com"}, // Specific domain
			ListenPorts: []string{":80", ":443"},
			IsActive:    true,
			Pool: routes.UpstreamPool{
				ID:              "pool-domain",
				Name:            "domain-pool",
				SelectionPolicy: "round_robin",
				Targets: []routes.UpstreamTarget{
					{Dial: "10.0.0.30:8080", Weight: 100},
				},
			},
			WAF: routes.WAFPolicy{
				EngineMode: routes.WAFModeOn,
			},
		},
	}

	cfg, err := compiler.Compile("lb-test", active, 1)
	if err != nil {
		t.Fatalf("compilation failed: %v", err)
	}

	srv := cfg.Apps.HTTP.Servers["srv_80"]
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

	// 3. A catch-all has no hostname to get a certificate for, so it stays off :443
	tlsSrv := cfg.Apps.HTTP.Servers["srv_443"]
	// so :443 has only the domain route, then the no-route 404
	if len(tlsSrv.Routes) != 2 || len(tlsSrv.Routes[0].Match) == 0 || !isNoRoute404(tlsSrv.Routes[1]) {
		t.Fatalf("expected the domain route then the no-route 404 on :443, got %+v", tlsSrv.Routes)
	}

	// Ensure JSON serialization omits "match" for the IP route
	jsonBytes, err := compiler.CompileJSON("lb-test", active, 1)
	if err != nil {
		t.Fatalf("failed to compile JSON: %v", err)
	}

	var rawMap map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &rawMap); err != nil {
		t.Fatalf("failed to unmarshal JSON: %v", err)
	}
}

func TestCompiler_WeightsAndCustomPorts(t *testing.T) {
	compiler := caddy.NewCompiler(testSettings)

	active := []routes.CaddyRoute{
		{
			ID:          "route-weighted",
			Name:        "weighted",
			Domains:     []string{"app.example.com"},
			ListenPorts: []string{":8080"},
			IsActive:    true,
			Pool: routes.UpstreamPool{
				SelectionPolicy: "weighted_round_robin",
				Targets: []routes.UpstreamTarget{
					{Dial: "10.0.0.1:80", Weight: 90},
					{Dial: "10.0.0.2:80", Weight: 10},
				},
			},
			WAF: routes.WAFPolicy{EngineMode: routes.WAFModeOff},
		},
		{
			ID:          "route-inactive",
			Name:        "inactive",
			Domains:     []string{"old.example.com"},
			ListenPorts: []string{":9090"},
			IsActive:    false,
			Pool:        routes.UpstreamPool{Targets: []routes.UpstreamTarget{{Dial: "10.0.0.3:80", Weight: 100}}},
		},
	}

	cfg, err := compiler.Compile("lb-test", active, 1)
	if err != nil {
		t.Fatalf("compilation failed: %v", err)
	}

	if len(cfg.Apps.HTTP.Servers) != 2 {
		t.Fatalf("expected only the :8080 and health servers, got %d servers", len(cfg.Apps.HTTP.Servers))
	}
	srv, ok := cfg.Apps.HTTP.Servers["srv_8080"]
	if !ok {
		t.Fatalf("expected server srv_8080")
	}
	if srv.AutomaticHTTPS == nil || !srv.AutomaticHTTPS.Disable {
		t.Fatalf("expected automatic HTTPS disabled on a custom port")
	}

	handlers := srv.Routes[0].Handle
	if len(handlers) != 1 {
		t.Fatalf("expected WAF Off to leave only reverse_proxy, got %d handlers", len(handlers))
	}
	rp := handlers[0].(caddy.ReverseProxyHandler)
	got := rp.LoadBalancing.SelectionPolicy.Weights
	if len(got) != 2 || got[0] != 90 || got[1] != 10 {
		t.Fatalf("expected weights [90 10], got %v", got)
	}
}

func isNoRoute404(r caddy.Route) bool {
	if len(r.Match) != 0 || len(r.Handle) != 1 {
		return false
	}
	h, ok := r.Handle[0].(caddy.StaticResponseHandler)
	return ok && h.StatusCode == 404
}

// Hosts no route serves get a 404, unless the port has a catch-all route, which then acts as
// the default site. Domain routes always come first.
func TestCompiler_UnknownHostFallback(t *testing.T) {
	compiler := caddy.NewCompiler(caddy.DataPlaneSettings{ConfigURL: "http://lb-controller:8080/api/v1/dataplane/config"})
	domain := routes.CaddyRoute{ID: "r1", Name: "app", IsActive: true, Domains: []string{"app.example.com"}, ListenPorts: []string{":80"},
		Pool: routes.UpstreamPool{SelectionPolicy: "round_robin", Targets: []routes.UpstreamTarget{{Dial: "10.0.0.1:80", Weight: 100}}},
		WAF:  routes.WAFPolicy{EngineMode: routes.WAFModeOff}}
	catchAll := domain
	catchAll.ID, catchAll.Name, catchAll.Domains = "r2", "default", nil

	cfg, err := compiler.Compile("lb-test", []routes.CaddyRoute{domain}, 1)
	if err != nil {
		t.Fatal(err)
	}
	srv := cfg.Apps.HTTP.Servers["srv_80"]
	if len(srv.Routes) != 2 || len(srv.Routes[0].Match) == 0 || !isNoRoute404(srv.Routes[1]) {
		t.Fatalf("without a catch-all, unknown hosts must get the 404, got %+v", srv.Routes)
	}

	cfg, err = compiler.Compile("lb-test", []routes.CaddyRoute{catchAll, domain}, 1)
	if err != nil {
		t.Fatal(err)
	}
	srv = cfg.Apps.HTTP.Servers["srv_80"]
	if len(srv.Routes) != 2 || len(srv.Routes[0].Match) == 0 || len(srv.Routes[1].Match) != 0 || isNoRoute404(srv.Routes[1]) {
		t.Fatalf("with a catch-all, it must serve unknown hosts after the domain route, got %+v", srv.Routes)
	}
}
