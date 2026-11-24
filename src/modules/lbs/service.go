package lbs

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/tenant"
)

// ErrNotFound is returned for a load balancer that does not exist or belongs to another
// project: both look the same, so IDs of other tenants cannot be probed.
var ErrNotFound = apperror.NotFound("Load balancer not found")

// ErrNameTaken is returned when the project already has a load balancer with that name in the region.
var ErrNameTaken = apperror.Conflict("A load balancer with this name already exists in this project and region")

// Store is the persistence the service depends on. Repository implements it on PostgreSQL.
type Store interface {
	Create(ctx context.Context, lb *LoadBalancer) error
	Get(ctx context.Context, scope tenant.Scope, id string) (*LoadBalancer, error)
	List(ctx context.Context, scope tenant.Scope) ([]LoadBalancer, error)
	// MarkDeleting moves the load balancer to PENDING_DELETE and saves the groups to delete with it.
	MarkDeleting(ctx context.Context, scope tenant.Scope, id string, deleteGroups []string) error
	// SetSecurityGroups records the groups on the port of an ACTIVE load balancer; another
	// state is a conflict.
	SetSecurityGroups(ctx context.Context, scope tenant.Scope, id string, ids []string) error
	// RefreshSecurityGroups replaces the saved copy of the port's groups with what the port has.
	RefreshSecurityGroups(ctx context.Context, scope tenant.Scope, id string, ids []string) error
	// LockChanges holds key until the transaction ends, across every controller replica. It
	// must be called inside WithTx.
	LockChanges(ctx context.Context, key string) error
	// WithTx runs fn in one transaction; the Store calls fn makes with its ctx join it.
	WithTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// ConfigPublisher publishes and forgets load balancer configs. *routes.Service implements it.
type ConfigPublisher interface {
	// PublishInitial publishes the first config of a new load balancer, so its pods have
	// something to fetch before any route exists.
	PublishInitial(ctx context.Context, lbID string) error
	// Forget drops in-memory state of a deleted load balancer.
	Forget(lbID string)
}

// SecurityGroups picks the security groups of a new load balancer. *securitygroups.Service
// implements it.
type SecurityGroups interface {
	// Resolve checks ids are the project's groups (none is fine: the load balancer gets its
	// own). warnings are for the tenant (e.g. the groups leave HTTPS closed).
	Resolve(ctx context.Context, scope tenant.Scope, ids []string) (resolved, warnings []string, err error)
}

// Kicker wakes the provisioning worker. *Worker implements it.
type Kicker interface{ Kick() }

// Service manages load balancers of one project at a time. Errors it returns for the client
// are *apperror.AppError. Creating and deleting the VM happens later, in the Worker.
type Service struct {
	repo     Store
	config   ConfigPublisher
	provider cloud.Provider
	groups   SecurityGroups
	worker   Kicker
}

func NewService(repo Store, config ConfigPublisher, provider cloud.Provider, groups SecurityGroups, worker Kicker) *Service {
	return &Service{repo: repo, config: config, provider: provider, groups: groups, worker: worker}
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)

// Create saves a load balancer in scope as PENDING_CREATE and publishes its first (empty)
// config, so the VM finds it on its first poll. The worker then builds the VM.
func (s *Service) Create(ctx context.Context, scope tenant.Scope, req CreateRequest) (*LoadBalancer, error) {
	name := strings.TrimSpace(req.Name)
	switch {
	case name == "":
		return nil, apperror.Validation("invalid input data: load balancer name cannot be empty")
	case len(name) > maxNameLength:
		return nil, apperror.Validation(fmt.Sprintf("invalid input data: load balancer name must be at most %d characters", maxNameLength))
	case !validName.MatchString(name):
		return nil, apperror.Validation("invalid input data: load balancer name may only contain letters, digits, spaces, '.', '_' and '-'")
	}
	networkID := strings.TrimSpace(req.NetworkID)
	switch {
	case networkID == "" && s.provider.RequiresNetwork():
		return nil, apperror.Validation("invalid input data: network_id is required (see GET /api/v1/networks)")
	case networkID != "" && !tenant.ValidID(networkID):
		return nil, apperror.Validation("invalid input data: network_id must be at most 64 letters, digits, '-' or '_'")
	}
	if err := cloud.AppError(s.provider.CheckRegion(scope.RegionID), ""); err != nil {
		return nil, err
	}
	// The console only offers the project's networks, but the API is not the console: check
	// that the network is the project's own or shared before saving anything.
	if networkID != "" {
		if err := s.provider.CheckNetwork(ctx, scope.ProjectID, scope.RegionID, networkID); err != nil {
			return nil, cloud.AppError(err, "Could not check the network with OpenStack")
		}
	}

	groupIDs, warnings, err := s.groups.Resolve(ctx, scope, req.SecurityGroupIDs)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	lb := &LoadBalancer{
		ID:        generateID(),
		ProjectID: scope.ProjectID,
		RegionID:  scope.RegionID,
		Name:      name,
		State:     StatePendingCreate,
		NetworkID: networkID,
		CreatedAt: now,
		UpdatedAt: now,

		SecurityGroupIDs: groupIDs,
	}
	// The row and its first config are saved together: until they commit, no worker can see the
	// row and start a VM, and if the config fails nothing is left behind.
	err = s.repo.WithTx(ctx, func(ctx context.Context) error {
		if err := s.repo.Create(ctx, lb); err != nil {
			return err
		}
		return s.config.PublishInitial(ctx, lb.ID)
	})
	if err != nil {
		s.config.Forget(lb.ID)
		return nil, err
	}

	s.worker.Kick()
	logrus.WithFields(logrus.Fields{"lb_id": lb.ID, "project_id": scope.ProjectID, "region_id": scope.RegionID,
		"security_group_ids": groupIDs}).Info("Created load balancer; provisioning its VM")
	lb.Warnings = warnings
	return lb, nil
}

// Get returns a load balancer of scope.
func (s *Service) Get(ctx context.Context, scope tenant.Scope, id string) (*LoadBalancer, error) {
	return s.repo.Get(ctx, scope, id)
}

// List returns the load balancers of scope.
func (s *Service) List(ctx context.Context, scope tenant.Scope) ([]LoadBalancer, error) {
	return s.repo.List(ctx, scope)
}

// Delete marks a load balancer of scope PENDING_DELETE. The worker deletes its VM, then the
// security groups in deleteGroups (the ones the tenant ticked; none by default), then the load
// balancer with its routes, revisions and pod status.
//
// All or nothing: before anything changes, each group to delete must be on the load
// balancer's port, and no other port may use it (OpenStack would refuse to delete it). If one
// fails, the request fails and nothing is deleted.
func (s *Service) Delete(ctx context.Context, scope tenant.Scope, id string, deleteGroups []string) error {
	lb, err := s.repo.Get(ctx, scope, id)
	if err != nil {
		return err
	}
	if len(deleteGroups) > 0 {
		if deleteGroups, err = s.checkGroupsToDelete(ctx, scope, lb, deleteGroups); err != nil {
			return err
		}
	}
	if err := s.repo.MarkDeleting(ctx, scope, id, deleteGroups); err != nil {
		return err
	}
	s.worker.Kick()
	logrus.WithFields(logrus.Fields{"lb_id": id, "project_id": scope.ProjectID, "region_id": scope.RegionID, "delete_security_group_ids": deleteGroups}).Info("Deleting load balancer")
	return nil
}

// checkGroupsToDelete returns ids without duplicates if every one is on lb's port and used by
// no other port; otherwise an error naming the first that is not.
func (s *Service) checkGroupsToDelete(ctx context.Context, scope tenant.Scope, lb *LoadBalancer, ids []string) ([]string, error) {
	attached := lb.SecurityGroupIDs
	if lb.State == StateActive && lb.PortID != "" {
		if onPort, err := s.provider.PortSecurityGroups(ctx, scope.ProjectID, scope.RegionID, lb.PortID); err == nil {
			attached = onPort
		}
	}
	var out []string
	for _, id := range ids {
		if slices.Contains(out, id) {
			continue
		}
		if !slices.Contains(attached, id) {
			return nil, apperror.Validation("invalid input data: security group " + id + " is not on this load balancer, so it is not deleted with it")
		}
		ports, err := s.provider.SecurityGroupPorts(ctx, scope.ProjectID, scope.RegionID, id)
		if err != nil {
			return nil, cloud.AppError(err, "Could not check where the security group is used")
		}
		var others []string
		for _, p := range ports {
			if p.ID != lb.PortID {
				others = append(others, cmp.Or(p.Name, p.ID))
			}
		}
		if len(others) > 0 {
			return nil, apperror.Conflict(fmt.Sprintf("security group %s is also used by %s, so it can't be deleted. Untick it, or remove it there first", id, strings.Join(others, ", ")))
		}
		out = append(out, id)
	}
	return out, nil
}

func generateID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "lb-" + hex.EncodeToString(b)
}
