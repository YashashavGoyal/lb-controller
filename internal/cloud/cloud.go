// Package cloud creates and deletes the VM behind each load balancer. Provider is implemented
// by internal/cloud/openstack (gophercloud) and internal/cloud/fake (local development and tests).
package cloud

import (
	"context"
	"errors"
)

// LBSpec says what to build for one load balancer. Every call acts in ProjectID's project, in
// the OpenStack region that RegionID maps to.
type LBSpec struct {
	LBID      string
	ProjectID string
	RegionID  string
	NetworkID string // user network the VM gets its port on
	// UserData is the cloud-init script the VM runs on first boot.
	UserData []byte
}

// Resources are the OpenStack objects a load balancer is made of. An empty ID means that
// object does not exist (yet).
type Resources struct {
	SecurityGroupID string
	PortID          string
	PrivateIP       string
	ServerID        string
	FloatingIPID    string
	FloatingIP      string
}

// Empty reports whether no resource exists.
func (r Resources) Empty() bool {
	return r == Resources{}
}

// SaveFunc stores progress. Create calls it after each object it makes, so work resumed after a
// crash reuses what exists, and while the VM boots, to learn early that it is no longer wanted.
// An error (for example, the load balancer is being deleted) stops Create.
type SaveFunc func(ctx context.Context, res Resources) error

// Network is a network the load balancer's VM can be attached to.
type Network struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Shared  bool     `json:"shared"`
	Subnets []string `json:"subnets"`
}

// Provider builds load balancer VMs in the tenant's project.
type Provider interface {
	// Name is "fake" or "openstack".
	Name() string
	// RequiresNetwork reports whether creating a load balancer needs a network ID.
	RequiresNetwork() bool
	// CheckRegion returns ErrInvalidRegion if regionID maps to no OpenStack region.
	CheckRegion(regionID string) error
	// Networks lists the networks the project's VMs can be attached to: its own and shared
	// ones, never external ones or another project's.
	Networks(ctx context.Context, projectID, regionID string) ([]Network, error)
	// CheckNetwork returns a *UserError unless networkID is one of Networks.
	CheckNetwork(ctx context.Context, projectID, regionID, networkID string) error
	// Create makes whatever in res is still missing: security group, port, server, floating
	// IP. It waits until the server is ACTIVE. res holds the progress so far.
	Create(ctx context.Context, spec LBSpec, res Resources, save SaveFunc) (Resources, error)
	// Delete removes every object in res. Objects already gone are not an error.
	Delete(ctx context.Context, spec LBSpec, res Resources) error
}

// ErrInvalidRegion is returned for a region ID with no configured OpenStack region.
var ErrInvalidRegion = errors.New("region is not served by this controller")

// UserError is a failure caused by the request (bad network, quota exceeded), safe to show
// to the tenant as is.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }
