package mock

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type Provider struct {
	mu           sync.Mutex
	clusterType  domain.ClusterType
	name         string
	vipCounter   int
	provisionErr error
}

func NewMockProvider(name string, clusterType domain.ClusterType) *Provider {
	return &Provider{
		clusterType: clusterType,
		name:        name,
		vipCounter:  10,
	}
}

func (p *Provider) Name() string {
	return p.name
}

func (p *Provider) ClusterType() domain.ClusterType {
	return p.clusterType
}

func (p *Provider) SetProvisionError(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.provisionErr = err
}

func (p *Provider) Provision(ctx context.Context, lb *domain.LoadBalancer) (*domain.ProvisionResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.provisionErr != nil {
		return nil, p.provisionErr
	}

	p.vipCounter++
	vip := fmt.Sprintf("10.0.%d.%d", p.vipCounter/256, p.vipCounter%256)
	dns := fmt.Sprintf("%s.%s.lb.internal", lb.Name, string(p.clusterType))

	return &domain.ProvisionResult{
		VirtualIP: vip,
		DNSName:   dns,
		Metadata: map[string]string{
			"provisioned_by": p.name,
			"provisioned_at": time.Now().UTC().Format(time.RFC3339),
		},
	}, nil
}

func (p *Provider) Update(ctx context.Context, lb *domain.LoadBalancer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.provisionErr
}

func (p *Provider) Deprovision(ctx context.Context, lb *domain.LoadBalancer) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return nil
}

func (p *Provider) SyncTargetHealth(ctx context.Context, lb *domain.LoadBalancer) (map[string]TargetStatusMap, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	res := make(map[string]domain.TargetStatus)
	for _, tg := range lb.TargetGroups {
		for _, tgt := range tg.Targets {
			res[tgt.ID] = domain.TargetStatusHealthy
		}
	}
	return res, nil
}

type TargetStatusMap = domain.TargetStatus
