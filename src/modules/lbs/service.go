package lbs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/lb/control-plane/internal/apperror"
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
	Delete(ctx context.Context, scope tenant.Scope, id string) error
}

// ConfigPublisher publishes and forgets load balancer configs. *routes.Service implements it.
type ConfigPublisher interface {
	// PublishInitial publishes the first config of a new load balancer, so its pods have
	// something to fetch before any route exists.
	PublishInitial(ctx context.Context, lbID string) error
	// Forget drops in-memory state of a deleted load balancer.
	Forget(lbID string)
}

// Service manages load balancers of one project at a time. Errors it returns for the client
// are *apperror.AppError.
type Service struct {
	repo   Store
	config ConfigPublisher
}

func NewService(repo Store, config ConfigPublisher) *Service {
	return &Service{repo: repo, config: config}
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*$`)

// Create saves a load balancer in scope and publishes its first (empty) config.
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
	if len(networkID) > 64 {
		return nil, apperror.Validation("invalid input data: network_id must be at most 64 characters")
	}

	now := time.Now().UTC()
	lb := &LoadBalancer{
		ID:        generateID(),
		ProjectID: scope.ProjectID,
		RegionID:  scope.RegionID,
		Name:      name,
		State:     StateActive,
		NetworkID: networkID,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.repo.Create(ctx, lb); err != nil {
		return nil, err
	}

	if err := s.config.PublishInitial(ctx, lb.ID); err != nil {
		// Without a config the load balancer is unusable; remove it so the client can retry.
		if delErr := s.repo.Delete(context.WithoutCancel(ctx), scope, lb.ID); delErr != nil {
			logrus.WithFields(logrus.Fields{"lb_id": lb.ID}).WithError(delErr).Error("Could not remove load balancer after its first config failed")
		}
		s.config.Forget(lb.ID)
		return nil, err
	}

	logrus.WithFields(logrus.Fields{"lb_id": lb.ID, "project_id": scope.ProjectID, "region_id": scope.RegionID}).Info("Created load balancer")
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

// Delete removes a load balancer of scope with its routes, revisions and pod status.
func (s *Service) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	if err := s.repo.Delete(ctx, scope, id); err != nil {
		return err
	}
	s.config.Forget(id)
	logrus.WithFields(logrus.Fields{"lb_id": id, "project_id": scope.ProjectID, "region_id": scope.RegionID}).Info("Deleted load balancer")
	return nil
}

func generateID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "lb-" + hex.EncodeToString(b)
}
