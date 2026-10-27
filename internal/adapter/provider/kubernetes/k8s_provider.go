package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/lb/control-plane/internal/domain"
)

// Config holds Kubernetes cluster connection parameters.
type Config struct {
	APIServerURL   string
	Token          string
	Namespace      string
	InsecureSkipTLS bool
	Timeout        time.Duration
}

type Provider struct {
	cfg        Config
	httpClient *http.Client
}

func NewProvider(cfg Config) *Provider {
	if cfg.Namespace == "" {
		cfg.Namespace = "default"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipTLS, // #nosec G402 - configurable for self-signed k8s dev clusters
		},
	}

	return &Provider{
		cfg: cfg,
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
		},
	}
}

func (p *Provider) Name() string {
	return "kubernetes-provider"
}

func (p *Provider) ClusterType() domain.ClusterType {
	return domain.ClusterKubernetes
}

// ServiceManifest represents a minimal Kubernetes Service resource.
type ServiceManifest struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   Metadata          `json:"metadata"`
	Spec       ServiceSpec       `json:"spec"`
	Status     *ServiceStatus    `json:"status,omitempty"`
}

type Metadata struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ServiceSpec struct {
	Type                  string        `json:"type"`
	SessionAffinity       string        `json:"sessionAffinity,omitempty"`
	ExternalTrafficPolicy string        `json:"externalTrafficPolicy,omitempty"`
	Ports                 []ServicePort `json:"ports"`
	Selector              map[string]string `json:"selector,omitempty"`
}

type ServicePort struct {
	Name       string `json:"name"`
	Port       int    `json:"port"`
	TargetPort int    `json:"targetPort"`
	Protocol   string `json:"protocol"`
}

type ServiceStatus struct {
	LoadBalancer struct {
		Ingress []struct {
			IP       string `json:"ip,omitempty"`
			Hostname string `json:"hostname,omitempty"`
		} `json:"ingress"`
	} `json:"loadBalancer"`
}

func (p *Provider) toServiceManifest(lb *domain.LoadBalancer) ServiceManifest {
	svcName := fmt.Sprintf("lb-%s", strings.ToLower(lb.Name))
	labels := map[string]string{
		"app.kubernetes.io/name":       svcName,
		"app.kubernetes.io/managed-by": "lb-controller",
		"lb.corp.internal/id":          lb.ID,
		"lb.corp.internal/env":         lb.Environment,
	}

	var ports []ServicePort
	for _, l := range lb.Listeners {
		proto := "TCP"
		if l.Protocol == "UDP" {
			proto = "UDP"
		}
		ports = append(ports, ServicePort{
			Name:       fmt.Sprintf("port-%d", l.Port),
			Port:       l.Port,
			TargetPort: l.Port,
			Protocol:   proto,
		})
	}

	affinity := "None"
	if len(lb.TargetGroups) > 0 && lb.TargetGroups[0].Algorithm == domain.AlgoIPHash {
		affinity = "ClientIP"
	}

	return ServiceManifest{
		APIVersion: "v1",
		Kind:       "Service",
		Metadata: Metadata{
			Name:      svcName,
			Namespace: p.cfg.Namespace,
			Labels:    labels,
			Annotations: map[string]string{
				"metallb.universe.tf/allow-shared-ip": lb.Name,
				"service.beta.kubernetes.io/external-traffic": "Local",
			},
		},
		Spec: ServiceSpec{
			Type:                  "LoadBalancer",
			SessionAffinity:       affinity,
			ExternalTrafficPolicy: "Local",
			Ports:                 ports,
			Selector: map[string]string{
				"app": lb.Name,
			},
		},
	}
}

func (p *Provider) Provision(ctx context.Context, lb *domain.LoadBalancer) (*domain.ProvisionResult, error) {
	manifest := p.toServiceManifest(lb)

	// If no remote URL configured, simulate deterministic k8s in-cluster VIP
	if p.cfg.APIServerURL == "" {
		simulatedIP := fmt.Sprintf("192.168.10.%d", 50+hashString(lb.ID)%100)
		return &domain.ProvisionResult{
			VirtualIP: simulatedIP,
			DNSName:   fmt.Sprintf("%s.%s.svc.cluster.local", manifest.Metadata.Name, p.cfg.Namespace),
			Metadata: map[string]string{
				"k8s_service":   manifest.Metadata.Name,
				"k8s_namespace": p.cfg.Namespace,
			},
		}, nil
	}

	url := fmt.Sprintf("%s/api/v1/namespaces/%s/services", p.cfg.APIServerURL, p.cfg.Namespace)
	body, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("failed to encode k8s manifest: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kubernetes api request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusConflict {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("k8s api error (status %d): %s", resp.StatusCode, string(respBody))
	}

	return &domain.ProvisionResult{
		VirtualIP: fmt.Sprintf("10.96.0.%d", hashString(lb.ID)%250+1),
		DNSName:   fmt.Sprintf("%s.%s.svc.cluster.local", manifest.Metadata.Name, p.cfg.Namespace),
		Metadata: map[string]string{
			"k8s_service":   manifest.Metadata.Name,
			"k8s_namespace": p.cfg.Namespace,
		},
	}, nil
}

func (p *Provider) Update(ctx context.Context, lb *domain.LoadBalancer) error {
	if p.cfg.APIServerURL == "" {
		return nil
	}
	manifest := p.toServiceManifest(lb)
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/services/%s", p.cfg.APIServerURL, p.cfg.Namespace, manifest.Metadata.Name)
	body, _ := json.Marshal(manifest)

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func (p *Provider) Deprovision(ctx context.Context, lb *domain.LoadBalancer) error {
	if p.cfg.APIServerURL == "" {
		return nil
	}
	svcName := fmt.Sprintf("lb-%s", strings.ToLower(lb.Name))
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/services/%s", p.cfg.APIServerURL, p.cfg.Namespace, svcName)

	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	if p.cfg.Token != "" {
		req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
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

func hashString(s string) int {
	h := 0
	for _, c := range s {
		h = (h*31 + int(c)) & 0x7fffffff
	}
	return h
}
