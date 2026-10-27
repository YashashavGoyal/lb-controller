package domain

import (
	"context"
	"time"
)

// Filter specifies query criteria for listing load balancers.
type Filter struct {
	Environment *string
	ClusterType *ClusterType
	State       *State
	Limit       int
	Offset      int
}

// Repository handles persistence operations for load balancer aggregates.
type Repository interface {
	Create(ctx context.Context, lb *LoadBalancer) error
	GetByID(ctx context.Context, id string) (*LoadBalancer, error)
	GetByName(ctx context.Context, name string) (*LoadBalancer, error)
	List(ctx context.Context, filter Filter) ([]LoadBalancer, int, error)
	Update(ctx context.Context, lb *LoadBalancer) error
	Delete(ctx context.Context, id string) error
	
	// GetPendingReconciliations returns LBs requiring background provisioning or updates.
	GetPendingReconciliations(ctx context.Context, limit int) ([]LoadBalancer, error)
}

// IdempotencyRecord stores cached request responses to guarantee exact-once execution.
type IdempotencyRecord struct {
	Key          string
	RequestHash  string
	StatusCode   int
	ResponseBody []byte
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// IdempotencyStore manages API deduplication.
type IdempotencyStore interface {
	Get(ctx context.Context, key string) (*IdempotencyRecord, error)
	Save(ctx context.Context, record *IdempotencyRecord) error
}
