package caddy

// Root Caddy Config
type CaddyConfig struct {
	Admin AdminConfig `json:"admin"`
	Apps  AppsConfig  `json:"apps"`
}

type AdminConfig struct {
	Listen        string           `json:"listen"`
	EnforceOrigin bool             `json:"enforce_origin"`
	Config        *AdminLoadConfig `json:"config,omitempty"`
}

// AdminLoadConfig makes Caddy pull its config from the controller every LoadDelay.
// Each pulled config carries these settings again, which keeps the polling going.
type AdminLoadConfig struct {
	Load      HTTPLoader `json:"load"`
	LoadDelay string     `json:"load_delay"`
}

type HTTPLoader struct {
	Module  string              `json:"module"` // "http"
	URL     string              `json:"url"`
	Header  map[string][]string `json:"header,omitempty"`
	Timeout string              `json:"timeout,omitempty"`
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
	Match    []MatchRule   `json:"match,omitempty"`
	Handle   []interface{} `json:"handle"` // WAFHandler, SubrouteHandler, ReverseProxyHandler, StaticResponseHandler
	Terminal bool          `json:"terminal,omitempty"`
}

// MatchRule is one Caddy matcher set: every field given must match.
type MatchRule struct {
	Host   []string            `json:"host,omitempty"`
	Path   []string            `json:"path,omitempty"`
	Method []string            `json:"method,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	Query  map[string][]string `json:"query,omitempty"`
}

// SubrouteHandler runs its routes in order; a route's rules are one subroute.
type SubrouteHandler struct {
	Handler string  `json:"handler"` // Value: "subroute"
	Routes  []Route `json:"routes"`
}

// 1. Coraza WAF Handler Struct
type WAFHandler struct {
	Handler      string `json:"handler"`        // Value: "waf"
	LoadOWASPCRS bool   `json:"load_owasp_crs"` // Enables embedded VFS for @coraza.conf-recommended and @owasp_crs
	Directives   string `json:"directives"`     // SecLang rules string
}

// 2. Reverse Proxy & Upstream Handler Struct
type ReverseProxyHandler struct {
	Handler       string         `json:"handler"` // Value: "reverse_proxy"
	Transport     *HTTPTransport `json:"transport,omitempty"`
	LoadBalancing LoadBalancing  `json:"load_balancing"`
	HealthChecks  *HealthChecks  `json:"health_checks,omitempty"`
	Headers       *ProxyHeaders  `json:"headers,omitempty"`
	Upstreams     []Upstream     `json:"upstreams"`
}

// HTTPTransport is how the proxy talks to upstreams; TLS set means HTTPS.
type HTTPTransport struct {
	Protocol string        `json:"protocol"` // Value: "http"
	TLS      *TransportTLS `json:"tls,omitempty"`
}

type TransportTLS struct {
	InsecureSkipVerify bool `json:"insecure_skip_verify,omitempty"`
}

type HealthChecks struct {
	Active  *ActiveHealthCheck  `json:"active,omitempty"`
	Passive *PassiveHealthCheck `json:"passive,omitempty"`
}

// ActiveHealthCheck probes every upstream in the background.
type ActiveHealthCheck struct {
	URI      string `json:"uri"`
	Interval string `json:"interval"`
	Timeout  string `json:"timeout"`
	Passes   int    `json:"passes,omitempty"` // successes in a row to be healthy again
	Fails    int    `json:"fails,omitempty"`  // failures in a row to be unhealthy
}

// PassiveHealthCheck leaves out an upstream that failed MaxFails requests within FailDuration.
type PassiveHealthCheck struct {
	FailDuration string `json:"fail_duration"`
	MaxFails     int    `json:"max_fails"`
}

// ProxyHeaders changes headers on the way to the upstream.
type ProxyHeaders struct {
	Request *HeaderOps `json:"request,omitempty"`
}

type HeaderOps struct {
	Set map[string][]string `json:"set,omitempty"`
}

type LoadBalancing struct {
	SelectionPolicy SelectionPolicy `json:"selection_policy"`
}

type SelectionPolicy struct {
	Policy  string `json:"policy"`            // see targetgroups.Algorithms
	Weights []int  `json:"weights,omitempty"` // weighted_round_robin only, one per upstream
}

type Upstream struct {
	Dial string `json:"dial"` // e.g. "10.0.0.15:80"
}

// StaticResponseHandler answers directly without proxying.
type StaticResponseHandler struct {
	Handler    string              `json:"handler"` // Value: "static_response"
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers,omitempty"`
	Body       string              `json:"body,omitempty"`
}
