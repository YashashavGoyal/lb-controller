// Package fake is an in-memory cloud.Provider: VMs "boot" after a short delay and get an
// address from 203.0.113.0/24 (TEST-NET-3). For local development and tests.
package fake

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/lb/control-plane/internal/cloud"
)

// FailNetwork is a network ID whose load balancers fail to create, to try out the error path.
const FailNetwork = "fail"

// ForeignNetwork stands for another project's network: CheckNetwork rejects it.
const ForeignNetwork = "net-other-project"

// Provider is the fake cloud. The zero value is not usable; call New.
type Provider struct {
	// BootDelay is how long a server takes to become ACTIVE.
	BootDelay time.Duration

	mu      sync.Mutex
	next    int
	objects map[string]string // object ID -> kind, for tests
}

var _ cloud.Provider = (*Provider)(nil)

func New(bootDelay time.Duration) *Provider {
	return &Provider{BootDelay: bootDelay, objects: map[string]string{}}
}

func (p *Provider) Name() string             { return "fake" }
func (p *Provider) RequiresNetwork() bool    { return false }
func (p *Provider) CheckRegion(string) error { return nil }

func (p *Provider) Networks(_ context.Context, projectID, _ string) ([]cloud.Network, error) {
	return []cloud.Network{
		{ID: "net-" + short(projectID) + "-private", Name: "private", Subnets: []string{"10.0.0.0/24"}},
		{ID: "net-shared", Name: "shared", Shared: true, Subnets: []string{"10.10.0.0/16"}},
	}, nil
}

func (p *Provider) CheckNetwork(_ context.Context, _, _, networkID string) error {
	if networkID == ForeignNetwork {
		return &cloud.UserError{Msg: "network " + networkID + " is not in this project and not shared"}
	}
	return nil
}

func short(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}

func (p *Provider) add(kind string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	id := fmt.Sprintf("fake-%s-%d", kind, p.next)
	p.objects[id] = kind
	return id
}

// Objects returns how many objects exist, for tests.
func (p *Provider) Objects() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.objects)
}

func (p *Provider) Create(ctx context.Context, spec cloud.LBSpec, res cloud.Resources, save cloud.SaveFunc) (cloud.Resources, error) {
	step := func(id *string, kind string) error {
		if *id != "" {
			return nil
		}
		*id = p.add(kind)
		return save(ctx, res)
	}
	if err := step(&res.SecurityGroupID, "secgroup"); err != nil {
		return res, err
	}
	if spec.NetworkID == FailNetwork {
		return res, &cloud.UserError{Msg: "network " + FailNetwork + " has no free addresses (fake failure)"}
	}
	if res.PortID == "" {
		res.PrivateIP = "10.0.0." + fmt.Sprint(10+p.Objects()%200)
	}
	if err := step(&res.PortID, "port"); err != nil {
		return res, err
	}
	if err := step(&res.ServerID, "server"); err != nil {
		return res, err
	}
	// "Boot", asking like the real provider whether the load balancer is still wanted.
	boot := time.After(p.BootDelay)
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for booted := false; !booted; {
		select {
		case <-boot:
			booted = true
		case <-tick.C:
			if err := save(ctx, res); err != nil {
				return res, err
			}
		case <-ctx.Done():
			return res, ctx.Err()
		}
	}
	if res.FloatingIPID == "" {
		res.FloatingIP = "203.0.113." + fmt.Sprint(1+p.Objects()%250)
	}
	if err := step(&res.FloatingIPID, "fip"); err != nil {
		return res, err
	}
	return res, nil
}

func (p *Provider) Delete(_ context.Context, _ cloud.LBSpec, res cloud.Resources) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, id := range []string{res.FloatingIPID, res.ServerID, res.PortID, res.SecurityGroupID} {
		delete(p.objects, id)
	}
	return nil
}
