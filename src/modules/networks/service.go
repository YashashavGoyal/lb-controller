// Package networks answers "which networks can a new load balancer use?" for the console.
// It only reads from the cloud provider and is kept apart from the lbs module: the load
// balancer API does not depend on it, and lbs checks the chosen network again on its own.
package networks

import (
	"context"
	"errors"
	"net/http"

	"github.com/lb/control-plane/internal/apperror"
	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/tenant"
)

// CodeCloudError is the error code for a failed OpenStack call.
const CodeCloudError = "CLOUD_ERROR"

// Service lists networks through the cloud provider.
type Service struct {
	provider cloud.Provider
}

func NewService(provider cloud.Provider) *Service {
	return &Service{provider: provider}
}

// List returns the networks of scope's project a load balancer can be attached to: its own
// and shared networks, never external ones or another project's.
func (s *Service) List(ctx context.Context, scope tenant.Scope) ([]cloud.Network, error) {
	if err := s.provider.CheckRegion(scope.RegionID); err != nil {
		if errors.Is(err, cloud.ErrInvalidRegion) {
			return nil, apperror.Validation("invalid input data: region_id " + scope.RegionID + " is not served by this controller")
		}
		return nil, err
	}
	nets, err := s.provider.Networks(ctx, scope.ProjectID, scope.RegionID)
	if err != nil {
		var ue *cloud.UserError
		if errors.As(err, &ue) {
			return nil, apperror.Validation(ue.Msg)
		}
		return nil, &apperror.AppError{Status: http.StatusBadGateway, Message: "Could not list networks from OpenStack", Code: CodeCloudError, Err: err}
	}
	return nets, nil
}
