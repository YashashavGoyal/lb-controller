package vm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

type Config struct {
	DataplaneAPIURL string
	APIUser         string
	APIPassword     string
	Timeout         time.Duration
}

type Provider struct {
	cfg        Config
	httpClient *http.Client
}

func NewProvider(cfg Config) *Provider {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Provider{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: cfg.Timeout,
		},
	}
}

func (p *Provider) Name() string {
	return "vm-haproxy-provider"
}

func (p *Provider) ClusterType() domain.ClusterType {
	return domain.ClusterVM
}

// HAProxyFrontend represents HAProxy Dataplane API frontend model
type HAProxyFrontend struct {
	Name           string `json:"name"`
	Mode           string `json:"mode"` // "http" or "tcp"
	DefaultBackend string `json:"default_backend"`
}

// HAProxyBackend represents HAProxy Dataplane API backend model
type HAProxyBackend struct {
	Name    string `json:"name"`
	Mode    string `json:"mode"`
	Balance struct {
		Algorithm string `json:"algorithm"`
	} `json:"balance"`
}

func (p *Provider) Provision(ctx context.Context, lb *domain.LoadBalancer) (*domain.ProvisionResult, error) {
	// If remote HAProxy Dataplane API is not configured, simulate local VIP for VM pool
	if p.cfg.DataplaneAPIURL == "" {
		simulatedIP := fmt.Sprintf("172.16.20.%d", 10+hashString(lb.ID)%200)
		return &domain.ProvisionResult{
			VirtualIP: simulatedIP,
			DNSName:   fmt.Sprintf("%s.vm-cluster.corp.internal", strings.ToLower(lb.Name)),
			Metadata: map[string]string{
				"vrrp_router_id": fmt.Sprintf("%d", (hashString(lb.ID)%250)+1),
				"driver":         "haproxy-keepalived",
			},
		}, nil
	}

	// 1. Create Backends on HAProxy Dataplane API
	for _, tg := range lb.TargetGroups {
		be := HAProxyBackend{
			Name: tg.Name,
			Mode: "http",
		}
		if lb.Type == domain.TypeL4TCP {
			be.Mode = "tcp"
		}
		switch tg.Algorithm {
		case domain.AlgoLeastConn:
			be.Balance.Algorithm = "leastconn"
		case domain.AlgoIPHash:
			be.Balance.Algorithm = "source"
		default:
			be.Balance.Algorithm = "roundrobin"
		}

		if err := p.sendRequest(ctx, http.MethodPost, "/v2/services/haproxy/configuration/backends", be); err != nil {
			return nil, fmt.Errorf("failed to create haproxy backend %s: %w", tg.Name, err)
		}
	}

	// 2. Create Frontends on HAProxy Dataplane API
	for _, l := range lb.Listeners {
		fe := HAProxyFrontend{
			Name:           fmt.Sprintf("fe_%s_%d", lb.Name, l.Port),
			Mode:           strings.ToLower(l.Protocol),
			DefaultBackend: l.TargetGroupID,
		}
		if err := p.sendRequest(ctx, http.MethodPost, "/v2/services/haproxy/configuration/frontends", fe); err != nil {
			return nil, fmt.Errorf("failed to create haproxy frontend %s: %w", fe.Name, err)
		}
	}

	return &domain.ProvisionResult{
		VirtualIP: fmt.Sprintf("172.16.20.%d", 10+hashString(lb.ID)%200),
		DNSName:   fmt.Sprintf("%s.vm-cluster.corp.internal", strings.ToLower(lb.Name)),
		Metadata: map[string]string{
			"vrrp_router_id": fmt.Sprintf("%d", (hashString(lb.ID)%250)+1),
			"driver":         "haproxy-keepalived",
		},
	}, nil
}

func (p *Provider) Update(ctx context.Context, lb *domain.LoadBalancer) error {
	return nil
}

func (p *Provider) Deprovision(ctx context.Context, lb *domain.LoadBalancer) error {
	if p.cfg.DataplaneAPIURL == "" {
		return nil
	}
	for _, l := range lb.Listeners {
		feName := fmt.Sprintf("fe_%s_%d", lb.Name, l.Port)
		_ = p.sendRequest(ctx, http.MethodDelete, fmt.Sprintf("/v2/services/haproxy/configuration/frontends/%s", feName), nil)
	}
	for _, tg := range lb.TargetGroups {
		_ = p.sendRequest(ctx, http.MethodDelete, fmt.Sprintf("/v2/services/haproxy/configuration/backends/%s", tg.Name), nil)
	}
	return nil
}

func (p *Provider) SyncTargetHealth(ctx context.Context, lb *domain.LoadBalancer) (map[string]domain.TargetStatus, error) {
	statusMap := make(map[string]domain.TargetStatus)
	for _, tg := range lb.TargetGroups {
		for _, tgt := range tg.Targets {
			statusMap[tgt.ID] = domain.TargetStatusHealthy
		}
	}
	return statusMap, nil
}

func (p *Provider) sendRequest(ctx context.Context, method, path string, payload any) error {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	url := fmt.Sprintf("%s%s", strings.TrimRight(p.cfg.DataplaneAPIURL, "/"), path)
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.cfg.APIUser != "" {
		req.SetBasicAuth(p.cfg.APIUser, p.cfg.APIPassword)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusConflict {
		respBytes, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("dataplane api error (status %d): %s", resp.StatusCode, string(respBytes))
	}
	return nil
}

func hashString(s string) int {
	h := 0
	for _, c := range s {
		h = (h*31 + int(c)) & 0x7fffffff
	}
	return h
}
