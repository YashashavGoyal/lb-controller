package provider

import (
	"fmt"
	"sync"

	"github.com/lb/control-plane/internal/domain"
)

type Registry struct {
	mu        sync.RWMutex
	providers map[domain.ClusterType]domain.Provider
}

func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[domain.ClusterType]domain.Provider),
	}
}

func (r *Registry) Register(p domain.Provider) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[p.ClusterType()] = p
}

func (r *Registry) Get(clusterType domain.ClusterType) (domain.Provider, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	p, ok := r.providers[clusterType]
	if !ok {
		return nil, fmt.Errorf("no provider registered for cluster type: %s", clusterType)
	}
	return p, nil
}
