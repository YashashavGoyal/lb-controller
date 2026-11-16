// Package lbs manages load balancers: each belongs to one OpenStack project in one region,
// and only requests for that project can see or change it.
package lbs

import (
	"time"

	"github.com/lb/control-plane/internal/cloud"
)

// Load balancer states. A new load balancer is PENDING_CREATE until its VM is up, then ACTIVE.
// DELETE makes it PENDING_DELETE until the VM and the row are gone. A failed create is ERROR,
// with the reason in Error; the tenant can only delete it.
const (
	StatePendingCreate = "PENDING_CREATE"
	StateActive        = "ACTIVE"
	StatePendingDelete = "PENDING_DELETE"
	StateError         = "ERROR"
)

const maxNameLength = 128

// LoadBalancer is one tenant load balancer: its routes, config revisions and pods.
type LoadBalancer struct {
	ID         string    `json:"id" example:"lb-3f9a1c2b7d4e"`
	ProjectID  string    `json:"project_id" example:"b64d5292e97c4ad8b59b11b5943e64c7"`
	RegionID   string    `json:"region_id" example:"1"`
	Name       string    `json:"name" example:"customer-portal"`
	State      string    `json:"state" enums:"PENDING_CREATE,ACTIVE,PENDING_DELETE,ERROR"`
	NetworkID  string    `json:"network_id,omitempty"`  // user network the VM gets its port on
	ServerID   string    `json:"server_id,omitempty"`   // the VM, in the tenant's project
	PrivateIP  string    `json:"private_ip,omitempty"`  // VM address on NetworkID
	FloatingIP string    `json:"floating_ip,omitempty"` // public address, once the VM is up
	Error      string    `json:"error,omitempty"`       // why the last create or delete step failed
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`

	// Other OpenStack objects of the VM; internal.
	SecurityGroupID string `json:"-"`
	PortID          string `json:"-"`
	FloatingIPID    string `json:"-"`
}

// resources returns the OpenStack objects of lb.
func (lb *LoadBalancer) resources() cloud.Resources {
	return cloud.Resources{
		SecurityGroupID: lb.SecurityGroupID,
		PortID:          lb.PortID,
		PrivateIP:       lb.PrivateIP,
		ServerID:        lb.ServerID,
		FloatingIPID:    lb.FloatingIPID,
		FloatingIP:      lb.FloatingIP,
	}
}

// CreateRequest is the body of POST /lbs.
type CreateRequest struct {
	// Unique within the project and region.
	Name string `json:"name" maxLength:"128" example:"customer-portal" validate:"required"`
	// OpenStack network the VM is attached to: the project's own or a shared one (see
	// GET /api/v1/networks). Required with the openstack cloud provider.
	NetworkID string `json:"network_id,omitempty" example:"6f1c0b0e-2b8a-4a51-9a52-1d2c3e4f5a6b"`
}

// ListMeta is the meta block of list responses.
type ListMeta struct {
	Count int `json:"count"`
}
