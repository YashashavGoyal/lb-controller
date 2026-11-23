package caddy

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lb/control-plane/src/modules/routes"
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
		if waf := compileWAF(r.WAF); waf != nil {
			handlers = append(handlers, *waf)
		}
		handlers = append(handlers, compileReverseProxy(r.Pool))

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

func compileWAF(w routes.WAFPolicy) *WAFHandler {
	if w.EngineMode == routes.WAFModeOff {
		return nil
	}

	var sb strings.Builder
	sb.WriteString("Include @coraza.conf-recommended\n")
	if w.EnableCRS {
		sb.WriteString("Include @crs-setup.conf.example\n")
		sb.WriteString("Include @owasp_crs/*.conf\n")
	}
	sb.WriteString(fmt.Sprintf("SecRuleEngine %s\n", w.EngineMode))
	if strings.TrimSpace(w.CustomDirectives) != "" {
		sb.WriteString(w.CustomDirectives)
		sb.WriteString("\n")
	}

	return &WAFHandler{
		Handler:      "waf",
		LoadOWASPCRS: true, // also provides @coraza.conf-recommended
		Directives:   sb.String(),
	}
}

func compileReverseProxy(pool routes.UpstreamPool) ReverseProxyHandler {
	policy := pool.SelectionPolicy
	if policy == "" {
		policy = "round_robin"
	}

	upstreams := make([]Upstream, 0, len(pool.Targets))
	var weights []int
	for _, t := range pool.Targets {
		upstreams = append(upstreams, Upstream{Dial: t.Dial})
		if policy == "weighted_round_robin" {
			weights = append(weights, t.Weight)
		}
	}

	return ReverseProxyHandler{
		Handler: "reverse_proxy",
		LoadBalancing: LoadBalancing{
			SelectionPolicy: SelectionPolicy{
				Policy:  policy,
				Weights: weights,
			},
		},
		Upstreams: upstreams,
	}
}

// CompileJSON produces the JSON config of load balancer lbID for one revision.
func (c *Compiler) CompileJSON(lbID string, active []routes.CaddyRoute, revision int64) ([]byte, error) {
	cfg, err := c.Compile(lbID, active, revision)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}
