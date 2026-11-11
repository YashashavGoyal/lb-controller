// Package routes manages load-balancer routes and the config revisions published from them.
package routes

import "time"

type WAFEngineMode string

const (
	WAFModeOn            WAFEngineMode = "On"
	WAFModeDetectionOnly WAFEngineMode = "DetectionOnly"
	WAFModeOff           WAFEngineMode = "Off"
)

// HTTPSPort is the only listener that terminates TLS until listeners get their own TLS settings.
const HTTPSPort = ":443"

// HealthPort is reserved for the data-plane readiness check and cannot be used by routes.
const HealthPort = ":9180"

const (
	maxNameLength = 128
	minWeight     = 1
	maxWeight     = 1000
	defaultWeight = 100
)

// SelectionPolicies lists the Caddy load-balancing policies the control plane accepts.
var SelectionPolicies = []string{
	"round_robin",
	"weighted_round_robin",
	"least_conn",
	"ip_hash",
	"uri_hash",
	"random",
	"first",
}

// WAFPolicy defines Coraza WAF inspection parameters.
type WAFPolicy struct {
	ID               string        `json:"id"`
	RouteID          string        `json:"route_id"`
	EngineMode       WAFEngineMode `json:"engine_mode"`       // "On", "DetectionOnly", "Off"
	EnableCRS        bool          `json:"enable_crs"`        // OWASP Core Rule Set toggle
	CustomDirectives string        `json:"custom_directives"` // Custom SecLang rules
	CreatedAt        time.Time     `json:"created_at"`
	UpdatedAt        time.Time     `json:"updated_at"`
}

// UpstreamTarget represents an individual backend IP:Port.
type UpstreamTarget struct {
	ID     string `json:"id"`
	PoolID string `json:"pool_id"`
	Dial   string `json:"dial"` // e.g. "10.0.0.15:80"
	Weight int    `json:"weight"`
}

// UpstreamPool holds backend workloads and load balancing policies.
type UpstreamPool struct {
	ID                  string           `json:"id"`
	RouteID             string           `json:"route_id"`
	Name                string           `json:"name"`
	SelectionPolicy     string           `json:"selection_policy"` // see SelectionPolicies
	HealthCheckPath     string           `json:"health_check_path,omitempty"`
	HealthCheckInterval string           `json:"health_check_interval,omitempty"`
	Targets             []UpstreamTarget `json:"targets"`
}

// CaddyRoute defines an ingress domain, ports, upstream pool, and WAF policy.
type CaddyRoute struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Domains     []string     `json:"domains"`      // e.g. ["api.corp.internal"]
	ListenPorts []string     `json:"listen_ports"` // e.g. [":80", ":443"]
	IsActive    bool         `json:"is_active"`
	Pool        UpstreamPool `json:"pool"`
	WAF         WAFPolicy    `json:"waf"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// RevisionPublished marks a validated config that data-plane pods may fetch.
const RevisionPublished = "PUBLISHED"

// ConfigRevision is one validated, numbered config. Pods fetch the newest published one.
type ConfigRevision struct {
	ID             string    `json:"id"`
	RevisionNumber int64     `json:"revision_number"`
	Trigger        string    `json:"trigger"` // "create", "update", "patch", "delete", "startup"
	CompiledJSON   string    `json:"compiled_json,omitempty"`
	CaddyStatus    string    `json:"caddy_status"` // "PUBLISHED"; older rows may be "APPLIED" or "REJECTED"
	CaddyError     string    `json:"caddy_error,omitempty"`
	AppliedAt      time.Time `json:"applied_at"` // when it was published
}

// CreateRouteRequest is the body of POST /routes and PUT /routes/{id}.
type CreateRouteRequest struct {
	Name            string           `json:"name"`
	Domains         []string         `json:"domains"`
	ListenPorts     []string         `json:"listen_ports,omitempty"`
	SelectionPolicy string           `json:"selection_policy"` // see SelectionPolicies
	Targets         []UpstreamTarget `json:"targets"`
	WAF             WAFConfigRequest `json:"waf"`
}

type WAFConfigRequest struct {
	EngineMode       WAFEngineMode `json:"engine_mode"`          // "On", "DetectionOnly", "Off"
	EnableCRS        *bool         `json:"enable_crs,omitempty"` // OWASP CRS toggle, defaults to true
	CustomDirectives string        `json:"custom_directives"`    // Raw SecLang rules
}

// PatchRouteRequest changes only the fields that are present. An empty "domains" list
// turns the route into a catch-all.
type PatchRouteRequest struct {
	Name            *string           `json:"name,omitempty"`
	Domains         *[]string         `json:"domains,omitempty"`
	ListenPorts     *[]string         `json:"listen_ports,omitempty"`
	SelectionPolicy *string           `json:"selection_policy,omitempty"`
	Targets         *[]UpstreamTarget `json:"targets,omitempty"`
	WAF             *WAFPatchRequest  `json:"waf,omitempty"`
}

type WAFPatchRequest struct {
	EngineMode       *WAFEngineMode `json:"engine_mode,omitempty"`
	EnableCRS        *bool          `json:"enable_crs,omitempty"`
	CustomDirectives *string        `json:"custom_directives,omitempty"`
}
