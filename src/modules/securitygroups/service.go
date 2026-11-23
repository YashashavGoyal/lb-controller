// Package securitygroups manages the Neutron security groups of the tenant's project that load
// balancers use: list them, create one, add and remove rules, and check the groups chosen for
// a load balancer. A load balancer created without a chosen group gets its own group, made by
// the cloud provider when it builds the VM (cloud.LBGroupRules). Every group lives in the
// tenant's project, so the tenant sees and edits it in OpenStack too.
package securitygroups

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/tenant"
)

const (
	maxNameLength = 255
	maxDescLength = 255
	maxRules      = 50
	// MaxGroupsPerLB is how many groups one load balancer's port may have.
	MaxGroupsPerLB = 10
)

// Service talks to the cloud provider about the project's security groups. Errors it returns
// for the client are *apperror.AppError.
type Service struct {
	provider cloud.Provider
}

func NewService(provider cloud.Provider) *Service {
	return &Service{provider: provider}
}

// CreateRequest is the body of POST /security-groups.
type CreateRequest struct {
	Name        string `json:"name" maxLength:"255" example:"web-from-office" validate:"required"`
	Description string `json:"description,omitempty" maxLength:"255" example:"HTTPS from the office only"`
	// Rules to add. Outbound traffic is always allowed too: Neutron adds that to every new group.
	Rules []RuleRequest `json:"rules"`
}

// RuleRequest is one rule to add.
type RuleRequest struct {
	// ingress (traffic in, the default) or egress (traffic out).
	Direction string `json:"direction,omitempty" enums:"ingress,egress" example:"ingress"`
	Protocol  string `json:"protocol" enums:"tcp,udp,icmp,any" example:"tcp"`
	// TCP/UDP port, or the first of a range. Leave port_min and port_max out for every port.
	PortMin int `json:"port_min,omitempty" example:"443"`
	// Last port of the range; leave out for just port_min.
	PortMax int `json:"port_max,omitempty" example:"443"`
	// The other side, as a CIDR: where traffic comes from (ingress) or goes to (egress).
	// Leave out for anywhere (IPv4 and IPv6).
	RemoteIPPrefix string `json:"remote_ip_prefix,omitempty" example:"203.0.113.0/24"`
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)

func (s *Service) checkRegion(scope tenant.Scope) error {
	return cloud.AppError(s.provider.CheckRegion(scope.RegionID), "")
}

// List returns the project's security groups.
func (s *Service) List(ctx context.Context, scope tenant.Scope) ([]cloud.SecurityGroup, error) {
	if err := s.checkRegion(scope); err != nil {
		return nil, err
	}
	list, err := s.provider.SecurityGroups(ctx, scope.ProjectID, scope.RegionID)
	if err != nil {
		return nil, cloud.AppError(err, "Could not list security groups from OpenStack")
	}
	return list, nil
}

// Create makes a security group with req's rules in scope's project.
func (s *Service) Create(ctx context.Context, scope tenant.Scope, req CreateRequest) (*cloud.SecurityGroup, error) {
	spec, err := validate(req)
	if err != nil {
		return nil, err
	}
	if err := s.checkRegion(scope); err != nil {
		return nil, err
	}
	g, err := s.provider.CreateSecurityGroup(ctx, scope.ProjectID, scope.RegionID, spec)
	if err != nil {
		return nil, cloud.AppError(err, "Could not create the security group in OpenStack")
	}
	logrus.WithFields(logrus.Fields{"security_group_id": g.ID, "project_id": scope.ProjectID, "region_id": scope.RegionID}).Info("Created security group")
	return g, nil
}

// ErrGroupNotFound is returned for a group in the URL that is not one of the project's.
var ErrGroupNotFound = apperror.NotFound("Security group not found in this project")

// AddRulesResult says what adding a rule did: a rule open to "anywhere" is two (IPv4 and
// IPv6), and each is either added now or was already in the group. Both mean success.
type AddRulesResult struct {
	Added    []cloud.SecurityGroupRule `json:"added"`
	Existing []cloud.SecurityGroupRule `json:"existing"`
}

// GroupDetail is one group with the ports that use it.
type GroupDetail struct {
	cloud.SecurityGroup
	Ports []cloud.PortRef `json:"ports"`
}

// mustExist checks first (rule 1: nothing changes if this fails) that groupID is one of the
// project's groups, and returns it.
func (s *Service) mustExist(ctx context.Context, scope tenant.Scope, groupID string) (*cloud.SecurityGroup, error) {
	if !tenant.ValidID(groupID) {
		return nil, ErrGroupNotFound
	}
	if err := s.checkRegion(scope); err != nil {
		return nil, err
	}
	g, err := s.provider.SecurityGroup(ctx, scope.ProjectID, scope.RegionID, groupID)
	if err != nil {
		return nil, cloud.AppError(err, "Could not read the security group from OpenStack")
	}
	if g == nil {
		return nil, ErrGroupNotFound
	}
	return g, nil
}

// Get returns the project's group groupID with the ports that use it.
func (s *Service) Get(ctx context.Context, scope tenant.Scope, groupID string) (*GroupDetail, error) {
	g, err := s.mustExist(ctx, scope, groupID)
	if err != nil {
		return nil, err
	}
	ports, err := s.provider.SecurityGroupPorts(ctx, scope.ProjectID, scope.RegionID, groupID)
	if err != nil {
		return nil, cloud.AppError(err, "Could not list the ports of the security group from OpenStack")
	}
	return &GroupDetail{SecurityGroup: *g, Ports: ports}, nil
}

// AddRule makes sure req is in the project's group groupID. All or nothing, and idempotent:
// adding a rule the group already has succeeds and reports it in Existing.
func (s *Service) AddRule(ctx context.Context, scope tenant.Scope, groupID string, req RuleRequest) (*AddRulesResult, error) {
	if msg := checkRule(req); msg != "" {
		return nil, apperror.Validation("invalid input data: " + msg)
	}
	if _, err := s.mustExist(ctx, scope, groupID); err != nil {
		return nil, err
	}
	added, existing, err := s.provider.AddSecurityGroupRules(ctx, scope.ProjectID, scope.RegionID, groupID, expand([]RuleRequest{req}))
	if err != nil {
		return nil, cloud.AppError(err, "Could not add the rule in OpenStack")
	}
	if added == nil {
		added = []cloud.SecurityGroupRule{}
	}
	if existing == nil {
		existing = []cloud.SecurityGroupRule{}
	}
	logrus.WithFields(logrus.Fields{"security_group_id": groupID, "project_id": scope.ProjectID, "added": len(added), "existing": len(existing)}).Info("Added security group rule")
	return &AddRulesResult{Added: added, Existing: existing}, nil
}

// DeleteRule removes rule ruleID from the project's group groupID. Idempotent: a rule that is
// already gone is deleted, as asked.
func (s *Service) DeleteRule(ctx context.Context, scope tenant.Scope, groupID, ruleID string) error {
	if !tenant.ValidID(ruleID) {
		return apperror.NotFound("Security group rule not found")
	}
	if _, err := s.mustExist(ctx, scope, groupID); err != nil {
		return err
	}
	if err := s.provider.DeleteSecurityGroupRule(ctx, scope.ProjectID, scope.RegionID, groupID, ruleID); err != nil {
		return cloud.AppError(err, "Could not delete the rule in OpenStack")
	}
	logrus.WithFields(logrus.Fields{"security_group_id": groupID, "rule_id": ruleID, "project_id": scope.ProjectID}).Info("Deleted security group rule")
	return nil
}

// Resolve checks the groups chosen for a load balancer: each must be one of the project's
// groups (at most MaxGroupsPerLB, duplicates dropped). It returns them in order, and warnings
// when none of them lets TCP 80 or 443 in, so the load balancer would get no traffic there;
// that may be intended (an internal load balancer), so it is not an error. No IDs is fine:
// the load balancer then gets its own group, which opens both.
func (s *Service) Resolve(ctx context.Context, scope tenant.Scope, ids []string) ([]string, []string, error) {
	ids, err := cleanIDs(ids)
	if err != nil || len(ids) == 0 {
		return nil, nil, err
	}
	var chosen []cloud.SecurityGroup
	for _, id := range ids {
		g, err := s.provider.SecurityGroup(ctx, scope.ProjectID, scope.RegionID, id)
		if err != nil {
			return nil, nil, cloud.AppError(err, "Could not check the security group with OpenStack")
		}
		if g == nil {
			return nil, nil, apperror.Validation("invalid input data: security group " + id + " not found in the project (see GET /api/v1/security-groups)")
		}
		chosen = append(chosen, *g)
	}
	return ids, Warnings(chosen), nil
}

// Warnings says which of TCP 80 and 443 none of groups lets in.
func Warnings(groups []cloud.SecurityGroup) []string {
	var out []string
	for _, port := range []int{80, 443} {
		open := false
		for _, g := range groups {
			open = open || g.AllowsIngressTCP(port)
		}
		if !open {
			out = append(out, fmt.Sprintf("No security group of the load balancer allows inbound TCP %d, so it gets no traffic on it.", port))
		}
	}
	return out
}

// cleanIDs trims, checks and de-duplicates the chosen group IDs, keeping their order.
func cleanIDs(ids []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !tenant.ValidID(id) {
			return nil, apperror.Validation("invalid input data: each security_group_ids entry must be at most 64 letters, digits, '-' or '_'")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > MaxGroupsPerLB {
		return nil, apperror.Validation(fmt.Sprintf("invalid input data: at most %d security groups per load balancer", MaxGroupsPerLB))
	}
	return out, nil
}

func validate(req CreateRequest) (cloud.SecurityGroupSpec, error) {
	bad := func(msg string) (cloud.SecurityGroupSpec, error) {
		return cloud.SecurityGroupSpec{}, apperror.Validation("invalid input data: " + msg)
	}
	name := strings.TrimSpace(req.Name)
	desc := strings.TrimSpace(req.Description)
	switch {
	case name == "":
		return bad("security group name cannot be empty")
	case len(name) > maxNameLength:
		return bad(fmt.Sprintf("security group name must be at most %d characters", maxNameLength))
	case !validName.MatchString(name):
		return bad("security group name may only contain letters, digits, spaces, '.', '_' and '-'")
	case strings.EqualFold(name, "default"):
		return bad(`"default" is reserved by OpenStack; choose another name`)
	case len(desc) > maxDescLength:
		return bad(fmt.Sprintf("description must be at most %d characters", maxDescLength))
	case len(req.Rules) > maxRules:
		return bad(fmt.Sprintf("at most %d rules", maxRules))
	}
	for i, r := range req.Rules {
		if msg := checkRule(r); msg != "" {
			return bad(fmt.Sprintf("rules[%d]: %s", i, msg))
		}
	}
	return cloud.SecurityGroupSpec{Name: name, Description: desc, Rules: expand(req.Rules)}, nil
}

// checkRule returns what is wrong with r, or "".
func checkRule(r RuleRequest) string {
	switch strings.ToLower(strings.TrimSpace(r.Direction)) {
	case "", "ingress", "egress":
	default:
		return "direction must be ingress or egress"
	}
	switch strings.ToLower(strings.TrimSpace(r.Protocol)) {
	case "tcp", "udp":
		switch {
		case r.PortMin == 0 && r.PortMax == 0:
		case r.PortMin < 1 || r.PortMin > 65535:
			return "port_min must be 1-65535 (leave port_min and port_max out for every port)"
		case r.PortMax != 0 && (r.PortMax < r.PortMin || r.PortMax > 65535):
			return "port_max must be between port_min and 65535"
		}
	case "icmp", "any":
		if r.PortMin != 0 || r.PortMax != 0 {
			return "ports only apply to tcp and udp"
		}
	default:
		return "protocol must be tcp, udp, icmp or any"
	}
	if p := strings.TrimSpace(r.RemoteIPPrefix); p != "" {
		if _, err := netip.ParsePrefix(p); err != nil {
			return "remote_ip_prefix must be a CIDR such as 203.0.113.0/24 or 2001:db8::/32"
		}
	}
	return ""
}

// expand turns checked rules into Neutron rules: one per IP version for "anywhere".
func expand(in []RuleRequest) []cloud.SecurityGroupRule {
	var out []cloud.SecurityGroupRule
	for _, r := range in {
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto == "any" {
			proto = ""
		}
		dir := strings.ToLower(strings.TrimSpace(r.Direction))
		if dir == "" {
			dir = "ingress"
		}
		base := cloud.SecurityGroupRule{Direction: dir, Protocol: proto, PortMin: r.PortMin, PortMax: r.PortMax}
		if base.PortMin != 0 && base.PortMax == 0 {
			base.PortMax = base.PortMin
		}
		prefix := strings.TrimSpace(r.RemoteIPPrefix)
		if prefix == "" {
			v4, v6 := base, base
			v4.EtherType, v4.RemoteIPPrefix = "IPv4", "0.0.0.0/0"
			v6.EtherType, v6.RemoteIPPrefix = "IPv6", "::/0"
			out = append(out, v4, v6)
			continue
		}
		p := netip.MustParsePrefix(prefix).Masked()
		base.EtherType, base.RemoteIPPrefix = "IPv6", p.String()
		if p.Addr().Is4() {
			base.EtherType = "IPv4"
		}
		out = append(out, base)
	}
	return out
}
