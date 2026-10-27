package domain

import (
	"context"
)

// ProvisionResult contains operational details returned by infrastructure backends.
type ProvisionResult struct {
	VirtualIP string            `json:"virtual_ip"`
	DNSName   string            `json:"dns_name"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Provider defines the contract required for any load balancer target infrastructure.
type Provider interface {
	// Name returns the provider identifier (e.g., "kubernetes", "vm-haproxy").
	Name() string

	// ClusterType indicates whether this provider serves KUBERNETES or VM.
	ClusterType() ClusterType

	// Provision sets up the data plane load balancer on the target cluster.
	Provision(ctx context.Context, lb *LoadBalancer) (*ProvisionResult, error)

	// Update applies changes to listeners, targets, or routing rules.
	Update(ctx context.Context, lb *LoadBalancer) error

	// Deprovision tears down all cloud/cluster resources associated with the LB.
	Deprovision(ctx context.Context, lb *LoadBalancer) error

	// SyncTargetHealth queries the current live health of backends from the data plane.
	SyncTargetHealth(ctx context.Context, lb *LoadBalancer) (map[string]TargetStatus, error)
}
