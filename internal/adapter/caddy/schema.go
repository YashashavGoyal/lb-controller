package caddy

// Root Caddy Config
type CaddyConfig struct {
	Admin AdminConfig `json:"admin"`
	Apps  AppsConfig  `json:"apps"`
}

type AdminConfig struct {
	Listen        string `json:"listen"`
	EnforceOrigin bool   `json:"enforce_origin"`
}

type AppsConfig struct {
	HTTP HTTPApp `json:"http"`
}

type HTTPApp struct {
	Servers map[string]Server `json:"servers"`
}

type Server struct {
	Listen                []string              `json:"listen"`
	Routes                []Route               `json:"routes"`
	TLSConnectionPolicies []TLSConnectionPolicy `json:"tls_connection_policies,omitempty"`
	AutomaticHTTPS        *AutomaticHTTPS       `json:"automatic_https,omitempty"`
}

// TLSConnectionPolicy is left empty: Caddy's defaults plus automatic certificates.
// One empty policy forces TLS on the listener even when no route has a hostname.
type TLSConnectionPolicy struct{}

type AutomaticHTTPS struct {
	Disable bool `json:"disable,omitempty"`
}

type Route struct {
	Match  []MatchRule   `json:"match,omitempty"`
	Handle []interface{} `json:"handle"` // Holds WAFHandler and ReverseProxyHandler
}

type MatchRule struct {
	Host []string `json:"host"`
}

// 1. Coraza WAF Handler Struct
type WAFHandler struct {
	Handler      string `json:"handler"`        // Value: "waf"
	LoadOWASPCRS bool   `json:"load_owasp_crs"` // Enables embedded VFS for @coraza.conf-recommended and @owasp_crs
	Directives   string `json:"directives"`     // SecLang rules string
}

// 2. Reverse Proxy & Upstream Handler Struct
type ReverseProxyHandler struct {
	Handler       string        `json:"handler"` // Value: "reverse_proxy"
	LoadBalancing LoadBalancing `json:"load_balancing"`
	Upstreams     []Upstream    `json:"upstreams"`
}

type LoadBalancing struct {
	SelectionPolicy SelectionPolicy `json:"selection_policy"`
}

type SelectionPolicy struct {
	Policy  string `json:"policy"`            // see domain.SelectionPolicies
	Weights []int  `json:"weights,omitempty"` // weighted_round_robin only, one per upstream
}

type Upstream struct {
	Dial string `json:"dial"` // e.g. "10.0.0.15:80"
}
