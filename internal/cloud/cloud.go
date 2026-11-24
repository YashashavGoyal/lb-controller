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
	Name      string // the tenant's name for the load balancer; names its own security group
	ProjectID string
	RegionID  string
	NetworkID string // user network the VM gets its port on
	// SecurityGroupIDs are the groups for the VM's port (Create).
	SecurityGroupIDs []string
	// OwnGroup: no group was chosen, so Create makes the load balancer's default group
	// (Resources.SecurityGroupID) if it is missing.
	OwnGroup bool
	// DeleteSecurityGroupIDs are the groups Delete removes once the port is gone: the ones the
	// tenant ticked when deleting the load balancer, or the default group a failed create made.
	DeleteSecurityGroupIDs []string
	// UserData is the cloud-init script the VM runs on first boot.
	UserData []byte
}

// Resources are the OpenStack objects a load balancer is made of. An empty ID means that
// object does not exist (yet).
type Resources struct {
	// SecurityGroupID is the default group Create made (OwnGroup). Its description names the
	// load balancer ID, so a create resumed after a crash finds it instead of making another.
	// Not kept after the create: the group is then just one of the port's groups.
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

// Server is one of the project's VMs, as a target group can use it: its address on one network.
type Server struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`     // its fixed IP on the network asked for
	Status string `json:"status"` // e.g. ACTIVE, SHUTOFF
}

// SecurityGroup is a Neutron security group of the project.
type SecurityGroup struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Description string              `json:"description"`
	Rules       []SecurityGroupRule `json:"rules"`
}

// SecurityGroupRule is one rule of a security group.
type SecurityGroupRule struct {
	ID        string `json:"id,omitempty"`
	Direction string `json:"direction" enums:"ingress,egress"`
	EtherType string `json:"ethertype" enums:"IPv4,IPv6"`
	// Protocol is tcp, udp, icmp, another protocol name or number, or "" for any.
	Protocol string `json:"protocol"`
	// PortMin and PortMax bound the TCP/UDP port range; both 0 means every port.
	PortMin        int    `json:"port_min,omitempty"`
	PortMax        int    `json:"port_max,omitempty"`
	RemoteIPPrefix string `json:"remote_ip_prefix,omitempty"` // "" with no RemoteGroupID: anywhere
	RemoteGroupID  string `json:"remote_group_id,omitempty"`
}

// AllowsIngressTCP reports whether a rule of g lets TCP traffic in on port, from anywhere or
// from some sources (a rule limited to some addresses still counts: that may be intended).
func (g SecurityGroup) AllowsIngressTCP(port int) bool {
	for _, r := range g.Rules {
		if r.Direction != "ingress" || (r.Protocol != "" && r.Protocol != "tcp" && r.Protocol != "6") {
			continue
		}
		if (r.PortMin == 0 && r.PortMax == 0) || (r.PortMin <= port && port <= r.PortMax) {
			return true
		}
	}
	return false
}

// LBGroupRules are the rules of a load balancer's own group when it is made: HTTP, HTTPS and
// HTTP/3 (QUIC) in from anywhere, IPv4 and IPv6. Neutron adds "all traffic out". The tenant
// may change them freely afterwards.
var LBGroupRules = func() []SecurityGroupRule {
	var out []SecurityGroupRule
	for _, r := range []struct {
		proto string
		port  int
	}{{"tcp", 80}, {"tcp", 443}, {"udp", 443}} {
		for _, eth := range [][2]string{{"IPv4", "0.0.0.0/0"}, {"IPv6", "::/0"}} {
			out = append(out, SecurityGroupRule{Direction: "ingress", EtherType: eth[0], Protocol: r.proto,
				PortMin: r.port, PortMax: r.port, RemoteIPPrefix: eth[1]})
		}
	}
	return out
}()

// SameRule reports whether a and b are the same rule, whatever their IDs and however Neutron
// spells them: "" and "any" protocol, "icmp" and "ipv6-icmp", "anywhere" with or without a
// prefix, no ports and ports 0-0.
func SameRule(a, b SecurityGroupRule) bool {
	norm := func(r SecurityGroupRule) SecurityGroupRule {
		r.ID = ""
		switch r.Protocol {
		case "any":
			r.Protocol = ""
		case "ipv6-icmp":
			r.Protocol = "icmp"
		}
		if r.RemoteIPPrefix == "0.0.0.0/0" || r.RemoteIPPrefix == "::/0" {
			r.RemoteIPPrefix = ""
		}
		if r.PortMin != 0 && r.PortMax == 0 {
			r.PortMax = r.PortMin
		}
		return r
	}
	return norm(a) == norm(b)
}

// PortRef is a port that uses a security group.
type PortRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DeviceID    string `json:"device_id"`    // the server, router, ... the port belongs to
	DeviceOwner string `json:"device_owner"` // e.g. compute:nova
}

// SecurityGroupSpec says what security group to create. Rules are complete: EtherType set.
type SecurityGroupSpec struct {
	Name        string
	Description string
	Rules       []SecurityGroupRule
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
	// Servers lists the project's VMs with an address on networkID, for target groups. Load
	// balancer VMs made by lb-controller are left out.
	Servers(ctx context.Context, projectID, regionID, networkID string) ([]Server, error)
	// SecurityGroups lists the project's own security groups.
	SecurityGroups(ctx context.Context, projectID, regionID string) ([]SecurityGroup, error)
	// SecurityGroup returns the project's group id, or nil if there is no such group in the
	// project (another project's group is nil too).
	SecurityGroup(ctx context.Context, projectID, regionID, id string) (*SecurityGroup, error)
	// CreateSecurityGroup creates a group with spec's rules in the project. If a rule is
	// refused, the group is removed again.
	CreateSecurityGroup(ctx context.Context, projectID, regionID string, spec SecurityGroupSpec) (*SecurityGroup, error)
	// SecurityGroupPorts lists the ports that use the project's group groupID.
	SecurityGroupPorts(ctx context.Context, projectID, regionID, groupID string) ([]PortRef, error)
	// AddSecurityGroupRules makes sure every rule is in the project's group groupID: all or
	// nothing (rules it added are removed if one fails), and idempotent (rules already there
	// are returned in existing, not as an error).
	AddSecurityGroupRules(ctx context.Context, projectID, regionID, groupID string, rules []SecurityGroupRule) (added, existing []SecurityGroupRule, err error)
	// DeleteSecurityGroupRule removes rule ruleID of the project's group groupID. A rule that is
	// already gone is not an error; a rule of another group is a *UserError.
	DeleteSecurityGroupRule(ctx context.Context, projectID, regionID, groupID, ruleID string) error
	// PortSecurityGroups returns the groups on a port as OpenStack has them: the truth the
	// database copy is refreshed from.
	PortSecurityGroups(ctx context.Context, projectID, regionID, portID string) ([]string, error)
	// SetPortSecurityGroups replaces the groups on a load balancer's port. Each must be one of
	// the project's groups. Takes effect at once; the VM keeps running.
	SetPortSecurityGroups(ctx context.Context, projectID, regionID, portID string, groupIDs []string) error
	// Create makes whatever in res is still missing: the load balancer's own security group
	// (if spec.OwnGroup), port (with the chosen groups and the own one), server, floating IP.
	// It waits until the server is ACTIVE. res holds the progress so far.
	Create(ctx context.Context, spec LBSpec, res Resources, save SaveFunc) (Resources, error)
	// Delete removes every object in res, then the groups in spec.DeleteSecurityGroupIDs.
	// Objects already gone are not an error; a group still used elsewhere is kept.
	Delete(ctx context.Context, spec LBSpec, res Resources) error
}

// ErrInvalidRegion is returned for a region ID with no configured OpenStack region.
var ErrInvalidRegion = errors.New("region is not served by this controller")

// UserError is a failure caused by the request (bad network, quota exceeded), safe to show
// to the tenant as is.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }
