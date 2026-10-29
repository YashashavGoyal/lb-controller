package caddy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lb/control-plane/internal/domain"
)

const httpPort = ":80"

type Compiler struct {
	adminListen string
}

func NewCompiler(adminListen string) *Compiler {
	if adminListen == "" {
		adminListen = "0.0.0.0:2019"
	}
	return &Compiler{adminListen: adminListen}
}

// portRoutes collects the Caddy routes served on one listen port.
type portRoutes struct {
	specific []Route // host-matched routes, evaluated first
	catchAll []Route // no host match, evaluated last
}

// Compile translates domain routes into the strongly-typed CaddyConfig structure.
// Each listen port becomes its own Caddy server so a route only answers on the ports it asked for.
func (c *Compiler) Compile(routes []domain.CaddyRoute) (*CaddyConfig, error) {
	byPort := make(map[string]*portRoutes)

	for _, r := range routes {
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
			if port == domain.HTTPSPort && r.IsCatchAll() {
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
			Routes: append(pr.specific, pr.catchAll...),
		}
		switch port {
		case domain.HTTPSPort:
			srv.TLSConnectionPolicies = []TLSConnectionPolicy{{}}
		case httpPort:
			// Plain HTTP. Caddy appends HTTP->HTTPS redirects here for hosts that only listen on HTTPS.
		default:
			// Custom ports are plain HTTP until listeners get their own TLS settings.
			srv.AutomaticHTTPS = &AutomaticHTTPS{Disable: true}
		}
		servers["srv_"+strings.TrimPrefix(port, ":")] = srv
	}

	cfg := &CaddyConfig{
		Admin: AdminConfig{
			Listen:        c.adminListen,
			EnforceOrigin: false,
		},
		Apps: AppsConfig{
			HTTP: HTTPApp{
				Servers: servers,
			},
		},
	}

	return cfg, nil
}

func compileWAF(w domain.WAFPolicy) *WAFHandler {
	if w.EngineMode == domain.WAFModeOff {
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

func compileReverseProxy(pool domain.UpstreamPool) ReverseProxyHandler {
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

// CompileJSON produces formatted JSON string for /load endpoint.
func (c *Compiler) CompileJSON(routes []domain.CaddyRoute) ([]byte, error) {
	cfg, err := c.Compile(routes)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}
