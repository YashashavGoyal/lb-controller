package domain

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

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

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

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

func (w *WAFPolicy) Validate() error {
	switch w.EngineMode {
	case WAFModeOn, WAFModeDetectionOnly, WAFModeOff:
	default:
		return fmt.Errorf("invalid waf engine mode: %s (must be On, DetectionOnly, or Off)", w.EngineMode)
	}
	return nil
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

// IsCatchAll reports whether the route has no host match and answers on the bare VM IP.
func (r *CaddyRoute) IsCatchAll() bool {
	return len(r.Domains) == 0
}

// Normalize trims and canonicalizes user input and fills defaults. Call it before Validate.
func (r *CaddyRoute) Normalize() {
	r.Name = strings.TrimSpace(r.Name)

	// An empty list or "*" means catch-all: the route answers on the bare VM IP.
	domains := make([]string, 0, len(r.Domains))
	for _, d := range r.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && d != "*" {
			domains = append(domains, d)
		}
	}
	r.Domains = domains

	if len(r.ListenPorts) == 0 {
		r.ListenPorts = []string{":80", HTTPSPort}
	}
	ports := make([]string, 0, len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		p = strings.TrimSpace(p)
		if p != "" && !strings.HasPrefix(p, ":") {
			p = ":" + p
		}
		// A catch-all route has no hostname to get a certificate for, so it cannot be served on HTTPS yet.
		if p == HTTPSPort && r.IsCatchAll() {
			continue
		}
		ports = append(ports, p)
	}
	r.ListenPorts = ports

	if r.Pool.SelectionPolicy == "" {
		r.Pool.SelectionPolicy = "round_robin"
	}
	for i := range r.Pool.Targets {
		r.Pool.Targets[i].Dial = strings.TrimSpace(r.Pool.Targets[i].Dial)
		if r.Pool.Targets[i].Weight == 0 {
			r.Pool.Targets[i].Weight = defaultWeight
		}
	}

	if r.WAF.EngineMode == "" {
		r.WAF.EngineMode = WAFModeOn
	}
}

func (r *CaddyRoute) Validate() error {
	if r.Name == "" {
		return fmt.Errorf("route name cannot be empty")
	}
	if len(r.Name) > maxNameLength {
		return fmt.Errorf("route name must be at most %d characters", maxNameLength)
	}

	seenDomains := make(map[string]bool, len(r.Domains))
	for _, d := range r.Domains {
		if err := validateHost(d); err != nil {
			return err
		}
		if seenDomains[d] {
			return fmt.Errorf("duplicate domain: %s", d)
		}
		seenDomains[d] = true
	}

	if len(r.ListenPorts) == 0 {
		return fmt.Errorf("route must listen on at least one port (a route without domains cannot use %s)", HTTPSPort)
	}
	seenPorts := make(map[string]bool, len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		n, err := strconv.Atoi(strings.TrimPrefix(p, ":"))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid listen port: %s (must be :1 to :65535)", p)
		}
		if p == HealthPort {
			return fmt.Errorf("listen port %s is reserved for the data-plane health check", p)
		}
		if seenPorts[p] {
			return fmt.Errorf("duplicate listen port: %s", p)
		}
		seenPorts[p] = true
	}

	if !isSelectionPolicy(r.Pool.SelectionPolicy) {
		return fmt.Errorf("invalid selection policy: %s (must be one of %s)", r.Pool.SelectionPolicy, strings.Join(SelectionPolicies, ", "))
	}
	if len(r.Pool.Targets) == 0 {
		return fmt.Errorf("upstream pool must contain at least one target dial address")
	}
	seenDials := make(map[string]bool, len(r.Pool.Targets))
	for _, t := range r.Pool.Targets {
		host, port, err := net.SplitHostPort(t.Dial)
		n, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid upstream dial address: %s (must be host:port or ip:port)", t.Dial)
		}
		if t.Weight < minWeight || t.Weight > maxWeight {
			return fmt.Errorf("invalid weight %d for %s (must be %d to %d)", t.Weight, t.Dial, minWeight, maxWeight)
		}
		if seenDials[t.Dial] {
			return fmt.Errorf("duplicate upstream target: %s", t.Dial)
		}
		seenDials[t.Dial] = true
	}

	return r.WAF.Validate()
}

// HostKeys returns the (port, host) pairs this route claims; "*" stands for the catch-all host.
// Two active routes may not claim the same pair, or one of them would never receive traffic.
func (r *CaddyRoute) HostKeys() []string {
	hosts := r.Domains
	if r.IsCatchAll() {
		hosts = []string{"*"}
	}
	keys := make([]string, 0, len(hosts)*len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		for _, h := range hosts {
			keys = append(keys, h+p)
		}
	}
	return keys
}

func validateHost(d string) error {
	if net.ParseIP(d) != nil {
		return nil
	}
	name := strings.TrimPrefix(d, "*.")
	if len(name) > 253 || strings.Contains(name, "*") {
		return fmt.Errorf("invalid domain: %s", d)
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return fmt.Errorf("invalid domain: %s (use a bare hostname like api.example.com, without scheme, port or path)", d)
		}
	}
	return nil
}

func isSelectionPolicy(p string) bool {
	for _, known := range SelectionPolicies {
		if p == known {
			return true
		}
	}
	return false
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
