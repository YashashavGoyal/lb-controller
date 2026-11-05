package service

import (
	"context"
	"fmt"

	"github.com/lb/control-plane/internal/domain"
	"github.com/lb/control-plane/internal/repository"
)

// HealthService answers readiness and metrics questions about the control plane.
type HealthService struct {
	db        repository.Pinger
	dataPlane *DataPlaneService
}

func NewHealthService(db repository.Pinger, dataPlane *DataPlaneService) *HealthService {
	return &HealthService{db: db, dataPlane: dataPlane}
}

// Ready reports whether the database is reachable.
func (s *HealthService) Ready(ctx context.Context) error {
	if err := s.db.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	return nil
}

// CurrentRevision returns the newest revision this instance has in memory, or nil before the first one.
func (s *HealthService) CurrentRevision() *domain.ConfigRevision {
	return s.dataPlane.revisions.CurrentRevision()
}

// Pods returns the data-plane pods with their rollout state.
func (s *HealthService) Pods(ctx context.Context) ([]PodStatus, error) {
	return s.dataPlane.Pods(ctx)
}
