package lbs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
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

// CodeCloudError is the error code for a failed OpenStack call.
const CodeCloudError = "CLOUD_ERROR"

// ErrNameTaken is returned when the project already has a load balancer with that name in the region.
var ErrNameTaken = apperror.Conflict("A load balancer with this name already exists in this project and region")

// Store is the persistence the service depends on. Repository implements it on PostgreSQL.
type Store interface {
	Create(ctx context.Context, lb *LoadBalancer) error
	Get(ctx context.Context, scope tenant.Scope, id string) (*LoadBalancer, error)
	List(ctx context.Context, scope tenant.Scope) ([]LoadBalancer, error)
	Delete(ctx context.Context, scope tenant.Scope, id string) error
	MarkDeleting(ctx context.Context, scope tenant.Scope, id string) error
}

// ConfigPublisher publishes and forgets load balancer configs. *routes.Service implements it.
type ConfigPublisher interface {
	// PublishInitial publishes the first config of a new load balancer, so its pods have
	// something to fetch before any route exists.
	PublishInitial(ctx context.Context, lbID string) error
	// Forget drops in-memory state of a deleted load balancer.
	Forget(lbID string)
}

// Kicker wakes the provisioning worker. *Worker implements it.
type Kicker interface{ Kick() }

// Service manages load balancers of one project at a time. Errors it returns for the client
// are *apperror.AppError. Creating and deleting the VM happens later, in the Worker.
type Service struct {
	repo     Store
	config   ConfigPublisher
	provider cloud.Provider
	worker   Kicker
}

func NewService(repo Store, config ConfigPublisher, provider cloud.Provider, worker Kicker) *Service {
	return &Service{repo: repo, config: config, provider: provider, worker: worker}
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
	if err := s.checkRegion(scope); err != nil {
		return nil, err
	}
	// The console only offers the project's networks, but the API is not the console: check
	// that the network is the project's own or shared before saving anything.
	if networkID != "" {
		if err := s.provider.CheckNetwork(ctx, scope.ProjectID, scope.RegionID, networkID); err != nil {
			return nil, cloudError(err, "Could not check the network with OpenStack")
		}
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

	s.worker.Kick()
	logrus.WithFields(logrus.Fields{"lb_id": lb.ID, "project_id": scope.ProjectID, "region_id": scope.RegionID}).Info("Created load balancer; provisioning its VM")
	return lb, nil
}

// cloudError maps a provider error: a *cloud.UserError is the tenant's to fix (422), anything
// else is OpenStack failing (502, with the cause kept for the logs only).
func cloudError(err error, msg string) error {
	var ue *cloud.UserError
	if errors.As(err, &ue) {
		return apperror.Validation("invalid input data: " + ue.Msg)
	}
	return &apperror.AppError{Status: http.StatusBadGateway, Message: msg, Code: CodeCloudError, Err: err}
}

func (s *Service) checkRegion(scope tenant.Scope) error {
	if err := s.provider.CheckRegion(scope.RegionID); err != nil {
		if errors.Is(err, cloud.ErrInvalidRegion) {
			return apperror.Validation("invalid input data: region_id " + scope.RegionID + " is not served by this controller")
		}
		return err
	}
	return nil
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
// load balancer with its routes, revisions and pod status.
func (s *Service) Delete(ctx context.Context, scope tenant.Scope, id string) error {
	if err := s.repo.MarkDeleting(ctx, scope, id); err != nil {
		return err
	}
	s.worker.Kick()
	logrus.WithFields(logrus.Fields{"lb_id": id, "project_id": scope.ProjectID, "region_id": scope.RegionID}).Info("Deleting load balancer")
	return nil
}

func generateID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "lb-" + hex.EncodeToString(b)
}
