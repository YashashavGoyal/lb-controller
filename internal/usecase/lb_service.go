package usecase

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type CreateLBRequest struct {
	Name         string               `json:"name"`
	Description  string               `json:"description,omitempty"`
	Environment  string               `json:"environment"`
	Type         domain.LBType        `json:"type"`
	ClusterType  domain.ClusterType   `json:"cluster_type"`
	ClusterRef   string               `json:"cluster_ref,omitempty"`
	Listeners    []domain.Listener    `json:"listeners"`
	TargetGroups []domain.TargetGroup `json:"target_groups"`
	Tags         map[string]string    `json:"tags,omitempty"`
}

type UpdateLBRequest struct {
	Description  string               `json:"description,omitempty"`
	Listeners    []domain.Listener    `json:"listeners"`
	TargetGroups []domain.TargetGroup `json:"target_groups"`
	Tags         map[string]string    `json:"tags,omitempty"`
}

type ProviderRegistry interface {
	Get(clusterType domain.ClusterType) (domain.Provider, error)
}

type Service struct {
	repo       domain.Repository
	idempStore domain.IdempotencyStore
	registry   ProviderRegistry
	notifyChan chan struct{}
}

func NewService(repo domain.Repository, idempStore domain.IdempotencyStore, registry ProviderRegistry) *Service {
	return &Service{
		repo:       repo,
		idempStore: idempStore,
		registry:   registry,
		notifyChan: make(chan struct{}, 100),
	}
}

// NotifyChan provides signals to the background reconciler worker.
func (s *Service) NotifyChan() <-chan struct{} {
	return s.notifyChan
}

func (s *Service) triggerReconcile() {
	select {
	case s.notifyChan <- struct{}{}:
	default:
	}
}

func (s *Service) Create(ctx context.Context, req CreateLBRequest) (*domain.LoadBalancer, error) {
	lbID := generateID("lb")

	// Ensure each listener and target has a unique ID if omitted
	for i := range req.Listeners {
		if req.Listeners[i].ID == "" {
			req.Listeners[i].ID = generateID("list")
		}
	}
	for i := range req.TargetGroups {
		if req.TargetGroups[i].ID == "" {
			req.TargetGroups[i].ID = generateID("tg")
		}
		for j := range req.TargetGroups[i].Targets {
			if req.TargetGroups[i].Targets[j].ID == "" {
				req.TargetGroups[i].Targets[j].ID = generateID("tgt")
			}
			if req.TargetGroups[i].Targets[j].Status == "" {
				req.TargetGroups[i].Targets[j].Status = domain.TargetStatusHealthy
			}
			if req.TargetGroups[i].Targets[j].Weight == 0 {
				req.TargetGroups[i].Targets[j].Weight = 100
			}
		}
	}

	lb := &domain.LoadBalancer{
		ID:           lbID,
		Name:         req.Name,
		Description:  req.Description,
		Environment:  req.Environment,
		Type:         req.Type,
		ClusterType:  req.ClusterType,
		ClusterRef:   req.ClusterRef,
		State:        domain.StatePending,
		Listeners:    req.Listeners,
		TargetGroups: req.TargetGroups,
		Tags:         req.Tags,
		Version:      1,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}

	if errs := lb.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, errs)
	}

	// Verify provider exists for selected cluster type
	if _, err := s.registry.Get(lb.ClusterType); err != nil {
		return nil, fmt.Errorf("%w: unsupported cluster type %s", domain.ErrInvalidInput, lb.ClusterType)
	}

	if err := s.repo.Create(ctx, lb); err != nil {
		return nil, err
	}

	slog.Info("LoadBalancer entity created in PENDING state", "lb_id", lb.ID, "name", lb.Name, "cluster", lb.ClusterType)
	s.triggerReconcile()
	return lb, nil
}

func (s *Service) Get(ctx context.Context, id string) (*domain.LoadBalancer, error) {
	return s.repo.GetByID(ctx, id)
}

func (s *Service) List(ctx context.Context, filter domain.Filter) ([]domain.LoadBalancer, int, error) {
	return s.repo.List(ctx, filter)
}

func (s *Service) Update(ctx context.Context, id string, req UpdateLBRequest) (*domain.LoadBalancer, error) {
	lb, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	nextState, err := lb.State.Transition(domain.StateUpdating)
	if err != nil {
		return nil, err
	}

	lb.State = nextState
	if req.Description != "" {
		lb.Description = req.Description
	}
	if len(req.Listeners) > 0 {
		lb.Listeners = req.Listeners
	}
	if len(req.TargetGroups) > 0 {
		lb.TargetGroups = req.TargetGroups
	}
	if req.Tags != nil {
		lb.Tags = req.Tags
	}

	if errs := lb.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, errs)
	}

	if err := s.repo.Update(ctx, lb); err != nil {
		return nil, err
	}

	s.triggerReconcile()
	return lb, nil
}

func (s *Service) Delete(ctx context.Context, id string) error {
	lb, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return err
	}

	nextState, err := lb.State.Transition(domain.StateDeleting)
	if err != nil {
		return err
	}

	lb.State = nextState
	if err := s.repo.Update(ctx, lb); err != nil {
		return err
	}

	s.triggerReconcile()
	return nil
}

func (s *Service) AddTarget(ctx context.Context, lbID, tgID string, target domain.Target) (*domain.LoadBalancer, error) {
	lb, err := s.repo.GetByID(ctx, lbID)
	if err != nil {
		return nil, err
	}

	found := false
	for i := range lb.TargetGroups {
		if lb.TargetGroups[i].ID == tgID {
			if target.ID == "" {
				target.ID = generateID("tgt")
			}
			if target.Weight == 0 {
				target.Weight = 100
			}
			if target.Status == "" {
				target.Status = domain.TargetStatusHealthy
			}
			lb.TargetGroups[i].Targets = append(lb.TargetGroups[i].Targets, target)
			found = true
			break
		}
	}

	if !found {
		return nil, fmt.Errorf("%w: target group %s not found", domain.ErrNotFound, tgID)
	}

	if errs := lb.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, errs)
	}

	lb.State = domain.StateUpdating
	if err := s.repo.Update(ctx, lb); err != nil {
		return nil, err
	}

	s.triggerReconcile()
	return lb, nil
}

func (s *Service) RemoveTarget(ctx context.Context, lbID, tgID, targetID string) (*domain.LoadBalancer, error) {
	lb, err := s.repo.GetByID(ctx, lbID)
	if err != nil {
		return nil, err
	}

	found := false
	for i := range lb.TargetGroups {
		if lb.TargetGroups[i].ID == tgID {
			var filtered []domain.Target
			for _, tgt := range lb.TargetGroups[i].Targets {
				if tgt.ID != targetID {
					filtered = append(filtered, tgt)
				}
			}
			if len(filtered) == len(lb.TargetGroups[i].Targets) {
				return nil, fmt.Errorf("%w: target %s not found in group", domain.ErrNotFound, targetID)
			}
			lb.TargetGroups[i].Targets = filtered
			found = true
			break
		}
	}

	if !found {
		return nil, fmt.Errorf("%w: target group %s not found", domain.ErrNotFound, tgID)
	}

	if errs := lb.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, errs)
	}

	lb.State = domain.StateUpdating
	if err := s.repo.Update(ctx, lb); err != nil {
		return nil, err
	}

	s.triggerReconcile()
	return lb, nil
}

func (s *Service) GetLiveStatus(ctx context.Context, lbID string) (*domain.LoadBalancer, map[string]domain.TargetStatus, error) {
	lb, err := s.repo.GetByID(ctx, lbID)
	if err != nil {
		return nil, nil, err
	}

	prov, err := s.registry.Get(lb.ClusterType)
	if err != nil {
		return lb, nil, err
	}

	healthMap, err := prov.SyncTargetHealth(ctx, lb)
	if err != nil {
		return lb, nil, err
	}

	return lb, healthMap, nil
}

func generateID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
