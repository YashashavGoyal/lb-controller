package domain

import (
	"fmt"
	"strings"
	"time"
)

type WAFEngineMode string

const (
	WAFModeOn            WAFEngineMode = "On"
	WAFModeDetectionOnly WAFEngineMode = "DetectionOnly"
	WAFModeOff           WAFEngineMode = "Off"
)

// WAFPolicy defines Coraza WAF inspection parameters.
type WAFPolicy struct {
	ID               string        `json:"id"`
	RouteID          string        `json:"route_id"`
	EngineMode       WAFEngineMode `json:"engine_mode"`        // "On", "DetectionOnly", "Off"
	EnableCRS        bool          `json:"enable_crs"`          // OWASP Core Rule Set toggle
	CustomDirectives string        `json:"custom_directives"`   // Custom SecLang rules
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
	SelectionPolicy     string           `json:"selection_policy"` // "round_robin", "least_conn", "ip_hash"
	HealthCheckPath     string           `json:"health_check_path,omitempty"`
	HealthCheckInterval string           `json:"health_check_interval,omitempty"`
	Targets             []UpstreamTarget `json:"targets"`
}

// CaddyRoute defines an ingress domain, ports, upstream pool, and WAF policy.
type CaddyRoute struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Domains     []string      `json:"domains"`      // e.g. ["api.corp.internal"]
	ListenPorts []string      `json:"listen_ports"` // e.g. [":80", ":443"]
	IsActive    bool          `json:"is_active"`
	Pool        UpstreamPool  `json:"pool"`
	WAF         WAFPolicy     `json:"waf"`
	CreatedAt   time.Time     `json:"created_at"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

func (r *CaddyRoute) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("route name cannot be empty")
	}
	// Note: Domains is optional. If empty or ["*"], this route acts as a default/catch-all
	// listening directly on the VM/Host IP.
	if len(r.ListenPorts) == 0 {
		r.ListenPorts = []string{":80", ":443"}
	}
	if len(r.Pool.Targets) == 0 {
		return fmt.Errorf("upstream pool must contain at least one target dial address")
	}
	for _, t := range r.Pool.Targets {
		if strings.TrimSpace(t.Dial) == "" || !strings.Contains(t.Dial, ":") {
			return fmt.Errorf("invalid upstream dial address: %s (must be host:port or ip:port)", t.Dial)
		}
	}
	if err := r.WAF.Validate(); err != nil {
		return err
	}
	return nil
}

// ConfigRevision tracks deployed Caddy configuration revisions.
type ConfigRevision struct {
	ID             string    `json:"id"`
	RevisionNumber int64     `json:"revision_number"`
	CompiledJSON   string    `json:"compiled_json"`
	CaddyStatus    string    `json:"caddy_status"` // "APPLIED", "REJECTED", "ROLLED_BACK"
	CaddyError     string    `json:"caddy_error,omitempty"`
	AppliedAt      time.Time `json:"applied_at"`
}
