package service

import "github.com/lb/control-plane/internal/domain"

type CreateRouteRequest struct {
	Name            string                  `json:"name"`
	Domains         []string                `json:"domains"`
	ListenPorts     []string                `json:"listen_ports,omitempty"`
	SelectionPolicy string                  `json:"selection_policy"` // see domain.SelectionPolicies
	Targets         []domain.UpstreamTarget `json:"targets"`
	WAF             WAFConfigRequest        `json:"waf"`
}

type WAFConfigRequest struct {
	EngineMode       domain.WAFEngineMode `json:"engine_mode"`          // "On", "DetectionOnly", "Off"
	EnableCRS        *bool                `json:"enable_crs,omitempty"` // OWASP CRS toggle, defaults to true
	CustomDirectives string               `json:"custom_directives"`    // Raw SecLang rules
}

// PatchRouteRequest changes only the fields that are present. An empty "domains" list
// turns the route into a catch-all.
type PatchRouteRequest struct {
	Name            *string                  `json:"name,omitempty"`
	Domains         *[]string                `json:"domains,omitempty"`
	ListenPorts     *[]string                `json:"listen_ports,omitempty"`
	SelectionPolicy *string                  `json:"selection_policy,omitempty"`
	Targets         *[]domain.UpstreamTarget `json:"targets,omitempty"`
	WAF             *WAFPatchRequest         `json:"waf,omitempty"`
}

type WAFPatchRequest struct {
	EngineMode       *domain.WAFEngineMode `json:"engine_mode,omitempty"`
	EnableCRS        *bool                 `json:"enable_crs,omitempty"`
	CustomDirectives *string               `json:"custom_directives,omitempty"`
}
