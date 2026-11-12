// Package lbs manages load balancers: each belongs to one OpenStack project in one region,
// and only requests for that project can see or change it.
package lbs

import "time"

// Load balancer states.
const (
	// StateActive serves traffic. Until the OpenStack integration creates VMs, a new load
	// balancer is active as soon as its first config is published.
	StateActive = "ACTIVE"
)

const maxNameLength = 128

// LoadBalancer is one tenant load balancer: its routes, config revisions and pods.
type LoadBalancer struct {
	ID         string    `json:"id" example:"lb-3f9a1c2b7d4e"`
	ProjectID  string    `json:"project_id" example:"b64d5292e97c4ad8b59b11b5943e64c7"`
	RegionID   string    `json:"region_id" example:"1"`
	Name       string    `json:"name" example:"customer-portal"`
	State      string    `json:"state" enums:"ACTIVE"`
	NetworkID  string    `json:"network_id,omitempty"`  // user network the LB reaches backends on (used once VMs are created)
	FloatingIP string    `json:"floating_ip,omitempty"` // public address, once a VM exists
	Error      string    `json:"error,omitempty"`       // why the last provisioning step failed
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CreateRequest is the body of POST /lbs.
type CreateRequest struct {
	// Unique within the project and region.
	Name string `json:"name" maxLength:"128" example:"customer-portal" validate:"required"`
	// OpenStack network the load balancer reaches backends on. Optional until VMs are created.
	NetworkID string `json:"network_id,omitempty" example:"6f1c0b0e-2b8a-4a51-9a52-1d2c3e4f5a6b"`
}

// ListMeta is the meta block of list responses.
type ListMeta struct {
	Count int `json:"count"`
}
