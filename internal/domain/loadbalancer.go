package domain

import (
	"strings"
	"time"
)

type LBType string

const (
	TypeL4TCP   LBType = "L4_TCP"
	TypeL4UDP   LBType = "L4_UDP"
	TypeL7HTTP  LBType = "L7_HTTP"
	TypeL7HTTPS LBType = "L7_HTTPS"
)

type ClusterType string

const (
	ClusterKubernetes ClusterType = "KUBERNETES"
	ClusterVM         ClusterType = "VM"
)

type Algorithm string

const (
	AlgoRoundRobin Algorithm = "ROUND_ROBIN"
	AlgoLeastConn  Algorithm = "LEAST_CONN"
	AlgoIPHash     Algorithm = "IP_HASH"
)

type TargetStatus string

const (
	TargetStatusHealthy   TargetStatus = "HEALTHY"
	TargetStatusUnhealthy TargetStatus = "UNHEALTHY"
	TargetStatusDraining  TargetStatus = "DRAINING"
)

// HealthCheck defines backend probing specifications.
type HealthCheck struct {
	Protocol           string        `json:"protocol"` // "HTTP", "HTTPS", "TCP"
	Path               string        `json:"path"`     // e.g. "/healthz"
	Port               int           `json:"port"`
	Interval           time.Duration `json:"interval"`
	Timeout            time.Duration `json:"timeout"`
	HealthyThreshold   int           `json:"healthy_threshold"`
	UnhealthyThreshold int           `json:"unhealthy_threshold"`
}

// Target represents a backend workload (Pod IP, Node IP, or VM).
type Target struct {
	ID        string       `json:"id"`
	Address   string       `json:"address"` // IPv4, IPv6, or DNS
	Port      int          `json:"port"`
	Weight    int          `json:"weight"`
	Status    TargetStatus `json:"status"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// TargetGroup bundles backends together with an algorithm and health check.
type TargetGroup struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Algorithm   Algorithm   `json:"algorithm"`
	HealthCheck HealthCheck `json:"health_check"`
	Targets     []Target    `json:"targets"`
}

// TLSConfig specifies certificate details for termination.
type TLSConfig struct {
	CertSecretRef string   `json:"cert_secret_ref,omitempty"`
	MinVersion    string   `json:"min_version,omitempty"` // "TLSv1.2", "TLSv1.3"
	SNIHosts      []string `json:"sni_hosts,omitempty"`
}

// Listener binds ports and protocols to TargetGroups.
type Listener struct {
	ID            string     `json:"id"`
	Port          int        `json:"port"`
	Protocol      string     `json:"protocol"` // "TCP", "HTTP", "HTTPS"
	TargetGroupID string     `json:"target_group_id"`
	TLS           *TLSConfig `json:"tls,omitempty"`
}

// LoadBalancer is the core aggregate entity.
type LoadBalancer struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	Environment   string            `json:"environment"` // "production", "staging", "dev"
	Type          LBType            `json:"type"`
	ClusterType   ClusterType       `json:"cluster_type"`
	ClusterRef    string            `json:"cluster_ref"` // Cluster identifier or kube context / VM pool name
	State         State             `json:"state"`
	ErrorMessage  string            `json:"error_message,omitempty"`
	VirtualIP     string            `json:"virtual_ip,omitempty"`
	DNSName       string            `json:"dns_name,omitempty"`
	Listeners     []Listener        `json:"listeners"`
	TargetGroups  []TargetGroup     `json:"target_groups"`
	Tags          map[string]string `json:"tags,omitempty"`
	Version       int64             `json:"version"` // Optimistic locking
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// Validate performs structural and business rule validations.
func (lb *LoadBalancer) Validate() []ValidationError {
	var errs []ValidationError

	if strings.TrimSpace(lb.Name) == "" {
		errs = append(errs, ValidationError{Field: "name", Message: "cannot be empty"})
	}
	if len(lb.Name) > 63 {
		errs = append(errs, ValidationError{Field: "name", Message: "cannot exceed 63 characters"})
	}

	switch lb.Type {
	case TypeL4TCP, TypeL4UDP, TypeL7HTTP, TypeL7HTTPS:
	default:
		errs = append(errs, ValidationError{Field: "type", Message: "must be L4_TCP, L4_UDP, L7_HTTP, or L7_HTTPS"})
	}

	switch lb.ClusterType {
	case ClusterKubernetes, ClusterVM:
	default:
		errs = append(errs, ValidationError{Field: "cluster_type", Message: "must be KUBERNETES or VM"})
	}

	if len(lb.Listeners) == 0 {
		errs = append(errs, ValidationError{Field: "listeners", Message: "at least one listener is required"})
	}

	tgMap := make(map[string]bool)
	for i, tg := range lb.TargetGroups {
		if tg.ID == "" {
			errs = append(errs, ValidationError{Field: "target_groups.id", Message: "target group ID cannot be empty"})
		}
		tgMap[tg.ID] = true

		if len(tg.Targets) == 0 {
			errs = append(errs, ValidationError{Field: "target_groups.targets", Message: "target group must contain at least one target"})
		}
		for _, t := range tg.Targets {
			if t.Port <= 0 || t.Port > 65535 {
				errs = append(errs, ValidationError{Field: "target.port", Message: "port must be between 1 and 65535"})
			}
			if strings.TrimSpace(t.Address) == "" {
				errs = append(errs, ValidationError{Field: "target.address", Message: "address cannot be empty"})
			}
		}
		_ = i
	}

	for _, l := range lb.Listeners {
		if l.Port <= 0 || l.Port > 65535 {
			errs = append(errs, ValidationError{Field: "listener.port", Message: "port must be between 1 and 65535"})
		}
		if !tgMap[l.TargetGroupID] {
			errs = append(errs, ValidationError{Field: "listener.target_group_id", Message: "listener references non-existent target group"})
		}
		if l.Protocol == "HTTPS" && l.TLS == nil {
			errs = append(errs, ValidationError{Field: "listener.tls", Message: "tls configuration is required for HTTPS listener"})
		}
	}

	return errs
}
