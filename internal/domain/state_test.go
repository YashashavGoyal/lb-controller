package domain_test

import (
	"testing"

	"github.com/lb/control-plane/internal/domain"
)

func TestStateTransitions(t *testing.T) {
	tests := []struct {
		name      string
		from      domain.State
		to        domain.State
		expectErr bool
	}{
		{"Pending to Provisioning", domain.StatePending, domain.StateProvisioning, false},
		{"Pending to Failed", domain.StatePending, domain.StateFailed, false},
		{"Pending to Active directly is invalid", domain.StatePending, domain.StateActive, true},
		{"Provisioning to Active", domain.StateProvisioning, domain.StateActive, false},
		{"Provisioning to Failed", domain.StateProvisioning, domain.StateFailed, false},
		{"Active to Updating", domain.StateActive, domain.StateUpdating, false},
		{"Active to Deleting", domain.StateActive, domain.StateDeleting, false},
		{"Active to Pending is invalid", domain.StateActive, domain.StatePending, true},
		{"Updating to Active", domain.StateUpdating, domain.StateActive, false},
		{"Deleting to Deleted", domain.StateDeleting, domain.StateDeleted, false},
		{"Deleted cannot transition to Active", domain.StateDeleted, domain.StateActive, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.from.Transition(tc.to)
			if tc.expectErr && err == nil {
				t.Fatalf("expected error transitioning %s -> %s, got nil", tc.from, tc.to)
			}
			if !tc.expectErr && err != nil {
				t.Fatalf("unexpected error transitioning %s -> %s: %v", tc.from, tc.to, err)
			}
		})
	}
}

func TestLoadBalancerValidation(t *testing.T) {
	validLB := domain.LoadBalancer{
		Name:        "prod-api-lb",
		Environment: "production",
		Type:        domain.TypeL7HTTP,
		ClusterType: domain.ClusterKubernetes,
		ClusterRef:  "k8s-prod-us-east-1",
		Listeners: []domain.Listener{
			{
				ID:            "list-80",
				Port:          80,
				Protocol:      "HTTP",
				TargetGroupID: "tg-api",
			},
		},
		TargetGroups: []domain.TargetGroup{
			{
				ID:        "tg-api",
				Name:      "api-backends",
				Algorithm: domain.AlgoRoundRobin,
				HealthCheck: domain.HealthCheck{
					Protocol: "HTTP",
					Path:     "/health",
					Port:     8080,
				},
				Targets: []domain.Target{
					{
						ID:      "tgt-1",
						Address: "10.244.1.15",
						Port:    8080,
						Weight:  100,
						Status:  domain.TargetStatusHealthy,
					},
				},
			},
		},
	}

	errs := validLB.Validate()
	if len(errs) != 0 {
		t.Fatalf("expected valid LB to pass, got errs: %v", errs)
	}

	// Test invalid: Missing listeners
	invalidLB := validLB
	invalidLB.Listeners = nil
	errs = invalidLB.Validate()
	if len(errs) == 0 {
		t.Fatalf("expected error on missing listeners, got none")
	}

	// Test invalid: Missing target group reference
	invalidLB = validLB
	invalidLB.Listeners = []domain.Listener{
		{
			ID:            "list-80",
			Port:          80,
			Protocol:      "HTTP",
			TargetGroupID: "non-existent-tg",
		},
	}
	errs = invalidLB.Validate()
	if len(errs) == 0 {
		t.Fatalf("expected error on invalid target group ref, got none")
	}
}
