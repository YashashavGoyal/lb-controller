package caddy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lb/control-plane/src/modules/routes"
	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

const (
	httpPort = ":80"

	// The admin API only listens inside the pod; nothing outside ever calls it.
	adminListen = "localhost:2019"

	// RevisionHeader tells the controller which revision a pod is running. Each config sends
	// its own revision number, so a pod that failed to load a newer one keeps reporting the old.
	RevisionHeader = "X-Config-Revision"
	PodNameHeader  = "X-Pod-Name"

	// LBIDHeader tells the controller which load balancer a pod serves, so it gets that load
	// balancer's config. The bootstrap config on the VM does not send it yet; those pods get the
	// "default" load balancer. Signed tickets replace it (roadmap #11).
	LBIDHeader = "X-LB-ID"

	// ConfigPath is where pods fetch their config, under CONTROLLER_URL. The dataplane module
	// serves it; its tests request this constant, so the two cannot drift apart.
	ConfigPath = "/api/v1/dataplane/config"

	// ConfigFetchTimeout bounds one config fetch by a pod. It is fixed, not the poll interval:
	// with a short interval (500ms) a fetch that took a little longer would always time out,
	// and the pods would never load a new config. lb-node's bootstrap config uses the same value.
	ConfigFetchTimeout = 10 * time.Second
)

// DataPlaneSettings tells pods where and how often to fetch their config.
type DataPlaneSettings struct {
	ConfigURL    string        // CONTROLLER_URL + ConfigPath, e.g. http://203.0.113.10:8080/api/v1/dataplane/config
	PollInterval time.Duration // how often each pod asks for a new config
}

type Compiler struct {
	dataPlane DataPlaneSettings
}

func NewCompiler(dataPlane DataPlaneSettings) *Compiler {
	if dataPlane.PollInterval <= 0 {
		dataPlane.PollInterval = 5 * time.Second
	}
	return &Compiler{dataPlane: dataPlane}
}

// portRoutes collects the Caddy routes served on one listen port.
type portRoutes struct {
	specific []Route // host-matched routes, evaluated first
	catchAll []Route // no host match, evaluated last
}

// Compile translates the active routes into the strongly-typed CaddyConfig structure for one revision.
// Each listen port becomes its own Caddy server so a route only answers on the ports it asked for.
func (c *Compiler) Compile(lbID string, active []routes.CaddyRoute, revision int64) (*CaddyConfig, error) {
	byPort := make(map[string]*portRoutes)

	for _, r := range active {
		if !r.IsActive {
			continue
		}

		handlers := []interface{}{}
		if waf := compileWAF(r.WAFPolicy); waf != nil {
			handlers = append(handlers, *waf)
		}
		handlers = append(handlers, compileRouting(r))

		for _, port := range r.ListenPorts {
			// Without a hostname there is no certificate to serve, so catch-all routes stay off HTTPS.
			if port == routes.HTTPSPort && r.IsCatchAll() {
				continue
			}
			pr := byPort[port]
			if pr == nil {
				pr = &portRoutes{}
				byPort[port] = pr
			}
			if r.IsCatchAll() {
				pr.catchAll = append(pr.catchAll, Route{Handle: handlers})
			} else {
				pr.specific = append(pr.specific, Route{
					Match:  []MatchRule{{Host: r.Domains}},
					Handle: handlers,
				})
			}
		}
	}

	// Unknown hosts on :80 get the 404, not Caddy's redirect to HTTPS (and then a TLS error),
	// even when no route uses :80 (roadmap H7).
	if byPort[routes.HTTPSPort] != nil && byPort[httpPort] == nil {
		byPort[httpPort] = &portRoutes{}
	}

	servers := make(map[string]Server, len(byPort))
	for port, pr := range byPort {
		srv := Server{
			Listen: []string{port},
			Routes: portRoutesInOrder(pr),
		}
		switch port {
		case routes.HTTPSPort:
			srv.TLSConnectionPolicies = []TLSConnectionPolicy{{}}
		case httpPort:
			// Plain HTTP. Caddy appends HTTP->HTTPS redirects here for hosts that only listen on HTTPS.
		default:
			// Custom ports are plain HTTP until listeners get their own TLS settings.
			srv.AutomaticHTTPS = &AutomaticHTTPS{Disable: true}
		}
		servers["srv_"+strings.TrimPrefix(port, ":")] = srv
	}
	servers["health"] = healthServer()

	cfg := &CaddyConfig{
		Admin: AdminConfig{
			Listen:        adminListen,
			EnforceOrigin: false,
			Config:        c.loadConfig(lbID, revision),
		},
		Apps: AppsConfig{
			HTTP: HTTPApp{
				Servers: servers,
			},
		},
	}

	return cfg, nil
}

func (c *Compiler) loadConfig(lbID string, revision int64) *AdminLoadConfig {
	return &AdminLoadConfig{
		Load: HTTPLoader{
			Module: "http",
			URL:    c.dataPlane.ConfigURL,
			Header: map[string][]string{
				// Caddy fills {env.*} in when it sends the request, so the token never lands in the config.
				"Authorization": {"Bearer {env.DATAPLANE_TOKEN}"},
				PodNameHeader:   {"{env.POD_NAME}"},
				LBIDHeader:      {lbID},
				RevisionHeader:  {strconv.FormatInt(revision, 10)},
			},
			Timeout: ConfigFetchTimeout.String(),
		},
		LoadDelay: c.dataPlane.PollInterval.String(),
	}
}

// noRouteBody is what a client gets for a hostname no route on that port serves.
const noRouteBody = "No route for this host\n"

// portRoutesInOrder returns a port's routes in match order: routes for named domains, then the
// port's catch-all route (a route without domains) if it has one, else a 404. Without the 404,
// Caddy answers a request that matches nothing with an empty 200, so a domain whose DNS points
// at the LB but has no route looks like a working blank site. Caddy's automatic HTTP->HTTPS
// redirects are inserted after the domain routes, before these host-less routes.
func portRoutesInOrder(pr *portRoutes) []Route {
	out := append([]Route{}, pr.specific...)
	if len(pr.catchAll) > 0 {
		return append(out, pr.catchAll...)
	}
	return append(out, Route{Handle: []interface{}{
		StaticResponseHandler{Handler: "static_response", StatusCode: 404, Body: noRouteBody},
	}})
}

// healthServer answers on routes.HealthPort only once a real config is loaded. The bootstrap
// config has no such server, so Kubernetes keeps a fresh pod out of traffic until it has fetched one.
func healthServer() Server {
	return Server{
		Listen: []string{routes.HealthPort},
		Routes: []Route{{
			Match:  []MatchRule{{Path: []string{"/healthz"}}},
			Handle: []interface{}{StaticResponseHandler{Handler: "static_response", StatusCode: 200, Body: "ok"}},
		}},
		AutomaticHTTPS: &AutomaticHTTPS{Disable: true},
	}
}

// compileWAF returns the Coraza handler of policy p, or nil when the route has no WAF (no
// policy, or a policy in mode off).
func compileWAF(p *wafpolicies.Policy) *WAFHandler {
	if p == nil || p.Mode == wafpolicies.ModeOff {
		return nil
	}

	var sb strings.Builder
	sb.WriteString("Include @coraza.conf-recommended\n")
	// IP lists before every other rule: a blocked IP is refused, and a trusted one skips the rest.
	sb.WriteString(p.IPLists.Directives())
	// Exclusions next: they change what the rules after them do for a request (IP lists still apply).
	sb.WriteString(wafpolicies.ExclusionDirectives(p.Exclusions, p.ManagedRules.Enabled))
	// Custom rules before the Core Rule Set, so an allow rule skips it.
	sb.WriteString(wafpolicies.CustomRuleDirectives(p.CustomRules))
	if mr := p.ManagedRules; mr.Enabled {
		sb.WriteString("Include @crs-setup.conf.example\n")
		if !slices.Equal(mr.AllowedMethods, wafpolicies.DefaultMethods) {
			// CRS's own setting (900200), before its rules: method check 911100 uses it.
			sb.WriteString(fmt.Sprintf(`SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=%s'"`+"\n", strings.Join(mr.AllowedMethods, " ")))
		}
		// Protection level: CRS settings 900000 (paranoia level: which rules run), 900001
		// (detection level: higher rules that only log, the preview) and 900110 (how many
		// points block a request), written only when they differ from the CRS defaults.
		level, threshold := mr.Protection.Settings()
		if level != wafpolicies.DefaultParanoiaLevel {
			sb.WriteString(fmt.Sprintf(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"`+"\n", level))
		}
		if mr.ProtectionPreview && level < 4 {
			sb.WriteString(fmt.Sprintf(`SecAction "id:900001,phase:1,pass,t:none,nolog,setvar:tx.detection_paranoia_level=%d"`+"\n", level+1))
		}
		if threshold != wafpolicies.DefaultAnomalyThreshold {
			sb.WriteString(fmt.Sprintf(`SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d"`+"\n", threshold))
		}
		sb.WriteString("Include @owasp_crs/*.conf\n")
	}
	sb.WriteString(fmt.Sprintf("SecRuleEngine %s\n", p.Mode.SecRuleEngine()))
	if strings.TrimSpace(p.CustomDirectives) != "" {
		sb.WriteString(p.CustomDirectives)
		sb.WriteString("\n")
	}

	return &WAFHandler{
		Handler:      "waf",
		LoadOWASPCRS: true, // also provides @coraza.conf-recommended
		Directives:   sb.String(),
	}
}

// compileRouting returns the handler that answers a route's requests: its default action, or
// with rules a subroute that tries them by priority and ends with the default action.
func compileRouting(r routes.CaddyRoute) interface{} {
	if len(r.Rules) == 0 {
		return compileAction(r.DefaultAction)
	}
	sub := SubrouteHandler{Handler: "subroute"}
	for _, rule := range r.Rules {
		rm := rule.CompiledMatch()
		m := MatchRule{
			Path:   expandPaths(rm.Paths),
			Method: rm.Methods,
			Header: rm.Headers,
			Query:  rm.Query,
		}
		sub.Routes = append(sub.Routes, Route{Match: []MatchRule{m}, Handle: []interface{}{compileAction(rule.Action)}, Terminal: true})
	}
	sub.Routes = append(sub.Routes, Route{Handle: []interface{}{compileAction(r.DefaultAction)}})
	return sub
}

// expandPaths makes a "/prefix/*" pattern also match "/prefix" itself. Caddy's "/api/*" takes
// "/api/" and "/api/x" but not "/api", which surprises users who expect the prefix to be covered.
func expandPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range paths {
		add(p)
		if base, ok := routes.PrefixBase(p); ok {
			add(base)
		}
	}
	return out
}

// compileAction turns an action into the handler that carries it out.
func compileAction(a routes.Action) interface{} {
	switch a.Type {
	case routes.ActionRedirect:
		target := a.Redirect.URL
		if a.Redirect.KeepPath {
			target = strings.TrimSuffix(target, "/") + "{http.request.uri}"
		}
		return StaticResponseHandler{Handler: "static_response", StatusCode: a.Redirect.StatusCode,
			Headers: map[string][]string{"Location": {target}}}
	case routes.ActionFixedResponse:
		return StaticResponseHandler{Handler: "static_response", StatusCode: a.FixedResponse.StatusCode, Body: a.FixedResponse.Body,
			Headers: map[string][]string{"Content-Type": {a.FixedResponse.ContentType}}}
	}
	return compileReverseProxy(a.TargetGroup)
}

// noTargetsBody is what a client gets from a target group without targets.
const noTargetsBody = "No targets in this target group\n"

func compileReverseProxy(g *targetgroups.TargetGroup) interface{} {
	if g == nil || len(g.Targets) == 0 {
		return StaticResponseHandler{Handler: "static_response", StatusCode: 503, Body: noTargetsBody}
	}
	policy := g.Algorithm
	if policy == "" {
		policy = "round_robin"
	}

	upstreams := make([]Upstream, 0, len(g.Targets))
	var weights []int
	for _, t := range g.Targets {
		upstreams = append(upstreams, Upstream{Dial: g.Dial(t)})
		if policy == targetgroups.AlgorithmWeighted {
			weights = append(weights, t.Weight)
		}
	}

	hc := g.HealthCheck
	checks := &HealthChecks{
		// Passive: a target that fails this many requests within 30s is left out for 30s.
		Passive: &PassiveHealthCheck{FailDuration: "30s", MaxFails: max(hc.UnhealthyThreshold, 1)},
	}
	if hc.Path != "" {
		checks.Active = &ActiveHealthCheck{
			URI:      hc.Path,
			Interval: fmt.Sprintf("%ds", hc.IntervalSeconds),
			Timeout:  fmt.Sprintf("%ds", hc.TimeoutSeconds),
			Passes:   hc.HealthyThreshold,
			Fails:    hc.UnhealthyThreshold,
		}
	}

	rp := ReverseProxyHandler{
		Handler: "reverse_proxy",
		LoadBalancing: LoadBalancing{
			SelectionPolicy: SelectionPolicy{
				Policy:  policy,
				Weights: weights,
			},
		},
		HealthChecks: checks,
		Headers: &ProxyHeaders{Request: &HeaderOps{Set: map[string][]string{
			"X-Real-Ip": {"{http.request.remote.host}"},
		}}},
		Upstreams: upstreams,
	}
	if g.Protocol == targetgroups.ProtocolHTTPS {
		// Encrypt to the targets without checking their certificates (self-signed ones work), like AWS ALB.
		rp.Transport = &HTTPTransport{Protocol: "http", TLS: &TransportTLS{InsecureSkipVerify: true}}
	}
	return rp
}

// CompileJSON produces the JSON config of load balancer lbID for one revision.
func (c *Compiler) CompileJSON(lbID string, active []routes.CaddyRoute, revision int64) ([]byte, error) {
	cfg, err := c.Compile(lbID, active, revision)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}
