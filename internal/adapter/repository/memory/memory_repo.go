package memory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type Repository struct {
	mu  sync.RWMutex
	lbs map[string]*domain.LoadBalancer
}

func NewRepository() *Repository {
	return &Repository{
		lbs: make(map[string]*domain.LoadBalancer),
	}
}

func (r *Repository) Create(ctx context.Context, lb *domain.LoadBalancer) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, existing := range r.lbs {
		if existing.Name == lb.Name && existing.State != domain.StateDeleted {
			return domain.ErrAlreadyExists
		}
	}

	clone := deepCopy(lb)
	clone.Version = 1
	clone.CreatedAt = time.Now().UTC()
	clone.UpdatedAt = clone.CreatedAt
	r.lbs[lb.ID] = clone
	return nil
}

func (r *Repository) GetByID(ctx context.Context, id string) (*domain.LoadBalancer, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	lb, ok := r.lbs[id]
	if !ok || lb.State == domain.StateDeleted {
		return nil, domain.ErrNotFound
	}
	return deepCopy(lb), nil
}

func (r *Repository) GetByName(ctx context.Context, name string) (*domain.LoadBalancer, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	for _, lb := range r.lbs {
		if lb.Name == name && lb.State != domain.StateDeleted {
			return deepCopy(lb), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *Repository) List(ctx context.Context, filter domain.Filter) ([]domain.LoadBalancer, int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var matched []domain.LoadBalancer
	for _, lb := range r.lbs {
		if lb.State == domain.StateDeleted {
			continue
		}
		if filter.Environment != nil && lb.Environment != *filter.Environment {
			continue
		}
		if filter.ClusterType != nil && lb.ClusterType != *filter.ClusterType {
			continue
		}
		if filter.State != nil && lb.State != *filter.State {
			continue
		}
		matched = append(matched, *deepCopy(lb))
	}

	total := len(matched)
	if filter.Offset >= total {
		return []domain.LoadBalancer{}, total, nil
	}

	end := total
	if filter.Limit > 0 && filter.Offset+filter.Limit < total {
		end = filter.Offset + filter.Limit
	}

	return matched[filter.Offset:end], total, nil
}

func (r *Repository) Update(ctx context.Context, lb *domain.LoadBalancer) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	existing, ok := r.lbs[lb.ID]
	if !ok || existing.State == domain.StateDeleted {
		return domain.ErrNotFound
	}

	// Optimistic concurrency check
	if lb.Version > 0 && existing.Version != lb.Version {
		return domain.ErrInvalidInput
	}

	lb.Version = existing.Version + 1
	lb.UpdatedAt = time.Now().UTC()
	r.lbs[lb.ID] = deepCopy(lb)
	return nil
}

func (r *Repository) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	lb, ok := r.lbs[id]
	if !ok {
		return domain.ErrNotFound
	}
	lb.State = domain.StateDeleted
	lb.UpdatedAt = time.Now().UTC()
	return nil
}

func (r *Repository) GetPendingReconciliations(ctx context.Context, limit int) ([]domain.LoadBalancer, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var results []domain.LoadBalancer
	for _, lb := range r.lbs {
		if lb.State == domain.StatePending || lb.State == domain.StateProvisioning ||
			lb.State == domain.StateUpdating || lb.State == domain.StateDeleting {
			results = append(results, *deepCopy(lb))
			if limit > 0 && len(results) >= limit {
				break
			}
		}
	}
	return results, nil
}

// In-memory idempotency store implementation
type IdempotencyStore struct {
	mu      sync.RWMutex
	records map[string]*domain.IdempotencyRecord
}

func NewIdempotencyStore() *IdempotencyStore {
	return &IdempotencyStore{
		records: make(map[string]*domain.IdempotencyRecord),
	}
}

func (s *IdempotencyStore) Get(ctx context.Context, key string) (*domain.IdempotencyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.records[key]
	if !ok {
		return nil, nil
	}
	if time.Now().UTC().After(rec.ExpiresAt) {
		return nil, nil
	}
	return rec, nil
}

func (s *IdempotencyStore) Save(ctx context.Context, record *domain.IdempotencyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.records[record.Key] = record
	return nil
}

// HashRequest generates a deterministic SHA-256 fingerprint of a request payload.
func HashRequest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func deepCopy(src *domain.LoadBalancer) *domain.LoadBalancer {
	if src == nil {
		return nil
	}
	dst := *src
	dst.Listeners = make([]domain.Listener, len(src.Listeners))
	copy(dst.Listeners, src.Listeners)

	dst.TargetGroups = make([]domain.TargetGroup, len(src.TargetGroups))
	for i, tg := range src.TargetGroups {
		dst.TargetGroups[i] = tg
		dst.TargetGroups[i].Targets = make([]domain.Target, len(tg.Targets))
		copy(dst.TargetGroups[i].Targets, tg.Targets)
	}

	if src.Tags != nil {
		dst.Tags = make(map[string]string, len(src.Tags))
		for k, v := range src.Tags {
			dst.Tags[k] = v
		}
	}
	return &dst
}
