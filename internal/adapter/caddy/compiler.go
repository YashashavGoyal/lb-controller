package caddy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lb/control-plane/internal/domain"
)

type Compiler struct {
	adminListen string
}

func NewCompiler(adminListen string) *Compiler {
	if adminListen == "" {
		adminListen = "0.0.0.0:2019"
	}
	return &Compiler{adminListen: adminListen}
}

// Compile translates domain routes into the strongly-typed CaddyConfig structure.
func (c *Compiler) Compile(routes []domain.CaddyRoute) (*CaddyConfig, error) {
	caddyRoutes := make([]Route, 0, len(routes))

	for _, r := range routes {
		if !r.IsActive {
			continue
		}

		handlers := make([]interface{}, 0, 2)

		// 1. Coraza WAF Handler
		if r.WAF.EngineMode != domain.WAFModeOff {
			var sb strings.Builder
			sb.WriteString("Include @coraza.conf-recommended\n")
			if r.WAF.EnableCRS {
				sb.WriteString("Include @crs-setup.conf.example\n")
				sb.WriteString("Include @owasp_crs/*.conf\n")
			}
			sb.WriteString(fmt.Sprintf("SecRuleEngine %s\n", r.WAF.EngineMode))
			if strings.TrimSpace(r.WAF.CustomDirectives) != "" {
				sb.WriteString(r.WAF.CustomDirectives)
				sb.WriteString("\n")
			}

			handlers = append(handlers, WAFHandler{
				Handler:      "waf",
				LoadOWASPCRS: true,
				Directives:   sb.String(),
			})
		}

		// 2. Reverse Proxy & Upstream Handler
		upstreams := make([]Upstream, 0, len(r.Pool.Targets))
		for _, t := range r.Pool.Targets {
			upstreams = append(upstreams, Upstream{
				Dial: t.Dial,
			})
		}

		policy := r.Pool.SelectionPolicy
		if policy == "" {
			policy = "round_robin"
		}

		handlers = append(handlers, ReverseProxyHandler{
			Handler: "reverse_proxy",
			LoadBalancing: LoadBalancing{
				SelectionPolicy: SelectionPolicy{
					Policy: policy,
				},
			},
			Upstreams: upstreams,
		})

		// Route definition
		caddyRoutes = append(caddyRoutes, Route{
			Match: []MatchRule{
				{Host: r.Domains},
			},
			Handle: handlers,
		})
	}

	cfg := &CaddyConfig{
		Admin: AdminConfig{
			Listen:        c.adminListen,
			EnforceOrigin: false,
		},
		Apps: AppsConfig{
			HTTP: HTTPApp{
				Servers: map[string]Server{
					"srv0": {
						Listen: []string{":80", ":443"},
						Routes: caddyRoutes,
					},
				},
			},
		},
	}

	return cfg, nil
}

// CompileJSON produces formatted JSON string for /load endpoint.
func (c *Compiler) CompileJSON(routes []domain.CaddyRoute) ([]byte, error) {
	cfg, err := c.Compile(routes)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}
