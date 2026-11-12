// Package networks answers "which networks can a new load balancer use?" for the console.
// It only reads from the cloud provider and is kept apart from the lbs module: the load
// balancer API does not depend on it, and lbs checks the chosen network again on its own.
package networks

import (
	"context"

	"github.com/lb/control-plane/internal/cloud"
	"github.com/lb/control-plane/internal/tenant"
)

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
	if err := cloud.AppError(s.provider.CheckRegion(scope.RegionID), ""); err != nil {
		return nil, err
	}
	nets, err := s.provider.Networks(ctx, scope.ProjectID, scope.RegionID)
	if err != nil {
		return nil, cloud.AppError(err, "Could not list networks from OpenStack")
	}
	return nets, nil
}
