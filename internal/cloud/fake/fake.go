// Package fake is an in-memory cloud.Provider: VMs "boot" after a short delay and get an
// address from 203.0.113.0/24 (TEST-NET-3). For local development and tests.
package fake

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/cloud"
)

// FailNetwork is a network ID whose load balancers fail to create, to try out the error path.
const FailNetwork = "fail"

// ForeignNetwork stands for another project's network: CheckNetwork rejects it.
const ForeignNetwork = "net-other-project"

// FailRulePrefix is a remote prefix whose rule is refused, to try out a failed
// CreateSecurityGroup.
const FailRulePrefix = "192.0.2.0/24"

// Provider is the fake cloud. The zero value is not usable; call New.
type Provider struct {
	// BootDelay is how long a server takes to become ACTIVE.
	BootDelay time.Duration

	mu      sync.Mutex
	next    int
	objects map[string]string                         // VM object ID -> kind, for tests
	groups  map[string]map[string]cloud.SecurityGroup // project ID -> group ID -> group
	ports   map[string][]string                       // port ID -> its security groups
	names   map[string]string                         // port ID -> name: the load balancer ID, like OpenStack
	run     string                                    // per-process prefix, so IDs stored in the database never repeat after a restart
}

var _ cloud.Provider = (*Provider)(nil)

func New(bootDelay time.Duration) *Provider {
	return &Provider{BootDelay: bootDelay, objects: map[string]string{}, groups: map[string]map[string]cloud.SecurityGroup{}, ports: map[string][]string{}, names: map[string]string{},
		run: strconv.FormatInt(time.Now().UnixNano()%1e6, 36)}
}

func (p *Provider) Name() string             { return "fake" }
func (p *Provider) RequiresNetwork() bool    { return false }
func (p *Provider) CheckRegion(string) error { return nil }

func (p *Provider) Networks(_ context.Context, projectID, _ string) ([]cloud.Network, error) {
	return []cloud.Network{
		{ID: "net-" + short(projectID) + "-private", Name: "private", Subnets: []string{"10.0.0.0/24"}},
		{ID: "net-shared", Name: "shared", Shared: true, Subnets: []string{"10.10.0.0/16"}},
	}, nil
}

func (p *Provider) CheckNetwork(_ context.Context, _, _, networkID string) error {
	if networkID == ForeignNetwork {
		return &cloud.UserError{Msg: "network " + networkID + " is not in this project and not shared"}
	}
	return nil
}

// Servers returns made-up VMs of the project on any network: web-1, web-2, api-1 (ACTIVE) and
// old-box (SHUTOFF), with addresses from 10.0.0.0/24.
func (p *Provider) Servers(_ context.Context, projectID, _, networkID string) ([]cloud.Server, error) {
	if networkID == ForeignNetwork {
		return []cloud.Server{}, nil
	}
	pre := "fake-vm-" + short(projectID) + "-"
	return []cloud.Server{
		{ID: pre + "api-1", Name: "api-1", IP: "10.0.0.21", Status: "ACTIVE"},
		{ID: pre + "off", Name: "old-box", IP: "10.0.0.99", Status: "SHUTOFF"},
		{ID: pre + "web-1", Name: "web-1", IP: "10.0.0.11", Status: "ACTIVE"},
		{ID: pre + "web-2", Name: "web-2", IP: "10.0.0.12", Status: "ACTIVE"},
	}, nil
}

func short(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func (p *Provider) add(kind string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	id := fmt.Sprintf("fake-%s-%s-%d", kind, p.run, p.next)
	p.objects[id] = kind
	return id
}

func (p *Provider) SecurityGroups(_ context.Context, projectID, _ string) ([]cloud.SecurityGroup, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []cloud.SecurityGroup{}
	for _, g := range p.groups[projectID] {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (p *Provider) SecurityGroup(_ context.Context, projectID, _, id string) (*cloud.SecurityGroup, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.groups[projectID][id]
	if !ok {
		return nil, nil
	}
	return &g, nil
}

func (p *Provider) CreateSecurityGroup(_ context.Context, projectID, _ string, spec cloud.SecurityGroupSpec) (*cloud.SecurityGroup, error) {
	for _, r := range spec.Rules {
		if r.RemoteIPPrefix == FailRulePrefix {
			return nil, &cloud.UserError{Msg: "rule refused (fake failure)"}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	g := p.newGroupLocked(projectID, fmt.Sprintf("fake-sg-%s-%d", p.run, p.next), spec)
	return &g, nil
}

// newGroupLocked stores a group with spec's rules (given IDs) plus Neutron's "all out" rules.
func (p *Provider) newGroupLocked(projectID, id string, spec cloud.SecurityGroupSpec) cloud.SecurityGroup {
	g := cloud.SecurityGroup{ID: id, Name: spec.Name, Description: spec.Description}
	for _, eth := range []string{"IPv4", "IPv6"} {
		g.Rules = append(g.Rules, p.ruleLocked(cloud.SecurityGroupRule{Direction: "egress", EtherType: eth}))
	}
	for _, r := range spec.Rules {
		g.Rules = append(g.Rules, p.ruleLocked(r))
	}
	if p.groups[projectID] == nil {
		p.groups[projectID] = map[string]cloud.SecurityGroup{}
	}
	p.groups[projectID][g.ID] = g
	return g
}

func (p *Provider) ruleLocked(r cloud.SecurityGroupRule) cloud.SecurityGroupRule {
	p.next++
	r.ID = fmt.Sprintf("fake-rule-%s-%d", p.run, p.next)
	return r
}

func (p *Provider) AddSecurityGroupRules(_ context.Context, projectID, _, groupID string, add []cloud.SecurityGroupRule) (added, existing []cloud.SecurityGroupRule, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.groups[projectID][groupID]
	if !ok {
		return nil, nil, &cloud.UserError{Msg: "security group " + groupID + " not found in the project"}
	}
	for _, r := range add {
		if r.RemoteIPPrefix == FailRulePrefix {
			return nil, nil, &cloud.UserError{Msg: "rule refused (fake failure)"} // nothing applied yet
		}
		if i := slices.IndexFunc(g.Rules, func(have cloud.SecurityGroupRule) bool { return cloud.SameRule(have, r) }); i >= 0 {
			existing = append(existing, g.Rules[i])
			continue
		}
		added = append(added, p.ruleLocked(r))
	}
	g.Rules = append(g.Rules, added...)
	p.groups[projectID][groupID] = g
	return added, existing, nil
}

func (p *Provider) SecurityGroupPorts(_ context.Context, projectID, _, groupID string) ([]cloud.PortRef, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.groups[projectID][groupID]; !ok {
		return nil, &cloud.UserError{Msg: "security group " + groupID + " not found in the project"}
	}
	out := []cloud.PortRef{}
	for id, groups := range p.ports {
		if slices.Contains(groups, groupID) {
			name := p.names[id]
			if name == "" {
				name = id
			}
			out = append(out, cloud.PortRef{ID: id, Name: name, DeviceOwner: "compute:nova"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ownDescription tags a load balancer's own group, like the OpenStack provider does.
func ownDescription(lbID string) string { return "Security group of load balancer " + lbID }

func (p *Provider) findOwnLocked(spec cloud.LBSpec) string {
	for id, g := range p.groups[spec.ProjectID] {
		if g.Description == ownDescription(spec.LBID) {
			return id
		}
	}
	return ""
}

func (p *Provider) PortSecurityGroups(_ context.Context, _, _, portID string) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	groups, ok := p.ports[portID]
	if !ok {
		return nil, fmt.Errorf("port %s not found", portID)
	}
	return append([]string{}, groups...), nil
}

// SetPortGroupsDirectly changes a port's groups behind the controller's back (like Horizon), for tests.
func (p *Provider) SetPortGroupsDirectly(portID string, groupIDs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ports[portID] = append([]string{}, groupIDs...)
}

func (p *Provider) DeleteSecurityGroupRule(_ context.Context, projectID, _, groupID, ruleID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.groups[projectID][groupID]
	if !ok {
		return &cloud.UserError{Msg: "security group " + groupID + " not found in the project"}
	}
	for i, r := range g.Rules {
		if r.ID == ruleID {
			g.Rules = append(g.Rules[:i:i], g.Rules[i+1:]...)
			p.groups[projectID][groupID] = g
			return nil
		}
	}
	for otherID, other := range p.groups[projectID] {
		if otherID != groupID && slices.ContainsFunc(other.Rules, func(r cloud.SecurityGroupRule) bool { return r.ID == ruleID }) {
			return &cloud.UserError{Msg: "rule " + ruleID + " is not in security group " + groupID}
		}
	}
	return nil // already gone: deleted, as asked
}

func (p *Provider) SetPortSecurityGroups(_ context.Context, projectID, _, portID string, groupIDs []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range groupIDs {
		if _, ok := p.groups[projectID][id]; !ok {
			return &cloud.UserError{Msg: "security group " + id + " not found in the project"}
		}
	}
	p.ports[portID] = append([]string{}, groupIDs...)
	return nil
}

// PortGroups returns the security groups on a port, for tests.
func (p *Provider) PortGroups(portID string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.ports[portID]...)
}

// AddSecurityGroup puts a group made "by the tenant" in projectID, for tests.
func (p *Provider) AddSecurityGroup(projectID string, g cloud.SecurityGroup) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.groups[projectID] == nil {
		p.groups[projectID] = map[string]cloud.SecurityGroup{}
	}
	p.groups[projectID][g.ID] = g
}

// DeleteSecurityGroup removes a group "by the tenant", for tests.
func (p *Provider) DeleteSecurityGroup(projectID, id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.groups[projectID], id)
}

// Objects returns how many objects of load balancers exist (own security group, port,
// server, floating IP), for tests. Groups the tenant made are not counted.
func (p *Provider) Objects() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.objects)
}

func (p *Provider) Create(ctx context.Context, spec cloud.LBSpec, res cloud.Resources, save cloud.SaveFunc) (cloud.Resources, error) {
	step := func(id *string, kind string) error {
		if *id != "" {
			return nil
		}
		*id = p.add(kind)
		return save(ctx, res)
	}
	if res.SecurityGroupID == "" && spec.OwnGroup {
		// Like OpenStack: a resumed create finds the group it made by its tag.
		p.mu.Lock()
		res.SecurityGroupID = p.findOwnLocked(spec)
		p.mu.Unlock()
		if res.SecurityGroupID == "" {
			res.SecurityGroupID = p.add("secgroup")
			p.mu.Lock()
			p.newGroupLocked(spec.ProjectID, res.SecurityGroupID, cloud.SecurityGroupSpec{
				Name: "lb-" + spec.Name, Description: ownDescription(spec.LBID), Rules: cloud.LBGroupRules})
			p.mu.Unlock()
		}
		if err := save(ctx, res); err != nil {
			return res, err
		}
	}
	if spec.NetworkID == FailNetwork {
		return res, &cloud.UserError{Msg: "network " + FailNetwork + " has no free addresses (fake failure)"}
	}
	if res.PortID == "" {
		res.PrivateIP = "10.0.0." + fmt.Sprint(10+p.Objects()%200)
	}
	if res.PortID == "" {
		res.PortID = p.add("port")
		groups := append([]string{}, spec.SecurityGroupIDs...)
		if res.SecurityGroupID != "" && !slices.Contains(groups, res.SecurityGroupID) {
			groups = append(groups, res.SecurityGroupID)
		}
		p.mu.Lock()
		p.ports[res.PortID] = groups
		p.names[res.PortID] = spec.LBID
		p.mu.Unlock()
		if err := save(ctx, res); err != nil {
			return res, err
		}
	}
	if err := step(&res.ServerID, "server"); err != nil {
		return res, err
	}
	// "Boot", asking like the real provider whether the load balancer is still wanted.
	boot := time.After(p.BootDelay)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for booted := false; !booted; {
		select {
		case <-boot:
			booted = true
		case <-tick.C:
			if err := save(ctx, res); err != nil {
				return res, err
			}
		case <-ctx.Done():
			return res, ctx.Err()
		}
	}
	if res.FloatingIPID == "" {
		res.FloatingIP = "203.0.113." + fmt.Sprint(1+p.Objects()%250)
	}
	if err := step(&res.FloatingIPID, "fip"); err != nil {
		return res, err
	}
	return res, nil
}

func (p *Provider) Delete(_ context.Context, spec cloud.LBSpec, res cloud.Resources) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range spec.DeleteSecurityGroupIDs {
		inUse := false
		for port, groups := range p.ports {
			inUse = inUse || (port != res.PortID && slices.Contains(groups, id))
		}
		if !inUse { // like Neutron: a group another port uses stays
			delete(p.groups[spec.ProjectID], id)
			delete(p.objects, id)
		}
	}
	res.SecurityGroupID = "" // the default group is one of the port's groups: deleted above if ticked
	delete(p.ports, res.PortID)
	for _, id := range []string{res.FloatingIPID, res.ServerID, res.PortID, res.SecurityGroupID} {
		delete(p.objects, id)
	}
	return nil
}
