// Package wafpolicies manages WAF policies: Coraza WAF settings shared within a project and
// region, like target groups. A route uses at most one policy; a route without one has no WAF.
// Changing a policy publishes a new config to every load balancer that uses it, all or nothing.
package wafpolicies

import "time"

// Mode is what the WAF does with a request its rules flag.
type Mode string

const (
	ModeBlock  Mode = "block"  // deny it (403)
	ModeDetect Mode = "detect" // only log it
	ModeOff    Mode = "off"    // run no rules
)

// SecRuleEngine returns Coraza's setting for m.
func (m Mode) SecRuleEngine() string {
	switch m {
	case ModeBlock:
		return "On"
	case ModeDetect:
		return "DetectionOnly"
	}
	return "Off"
}

// Methods are the HTTP methods a policy can let through the Core Rule Set, in display order.
// TRACE and CONNECT are never allowed.
var Methods = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}

// DefaultMethods are the Core Rule Set's own default (tx.allowed_methods).
var DefaultMethods = []string{"GET", "HEAD", "POST", "OPTIONS"}

// Limits.
const (
	maxNameLength        = 128
	maxDescriptionLength = 512
	maxDirectivesBytes   = 64 * 1024
)

// ManagedRules are the settings of the OWASP Core Rule Set.
type ManagedRules struct {
	// Load the OWASP Core Rule Set (SQL injection, XSS, path traversal, scanners, ...).
	Enabled bool `json:"enabled" example:"true"`
	// Methods the Core Rule Set lets through; any other gets blocked (rule 911100).
	AllowedMethods []string `json:"allowed_methods" enums:"GET,HEAD,POST,OPTIONS,PUT,PATCH,DELETE" example:"GET,HEAD,POST,OPTIONS"`
}

// DefaultManagedRules is used when a request leaves managed_rules out.
func DefaultManagedRules() ManagedRules {
	return ManagedRules{Enabled: true, AllowedMethods: append([]string(nil), DefaultMethods...)}
}

// Usage is a route that uses a WAF policy.
type Usage struct {
	LBID      string `json:"lb_id"`
	LBName    string `json:"lb_name"`
	RouteID   string `json:"route_id"`
	RouteName string `json:"route_name"`
}

// Policy is a set of WAF settings routes can use.
type Policy struct {
	ID          string `json:"id"`
	ProjectID   string `json:"project_id"`
	RegionID    string `json:"region_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// block, detect (log only) or off (run no rules, for every route using the policy).
	Mode         Mode         `json:"mode" enums:"block,detect,off"`
	ManagedRules ManagedRules `json:"managed_rules"`
	// Raw SecLang rules, added after the managed rules (Advanced).
	CustomDirectives string `json:"custom_directives"`
	// The routes that use this policy (filled on list and get).
	UsedBy    []Usage   `json:"used_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Request is the body of POST /waf-policies and PUT /waf-policies/{id}. On PUT every field is
// replaced.
type Request struct {
	Name        string `json:"name" maxLength:"128" example:"api-strict" validate:"required"`
	Description string `json:"description,omitempty" maxLength:"512"`
	Mode        Mode   `json:"mode" enums:"block,detect,off" default:"block"`
	// Leave out for the default: Core Rule Set on, GET HEAD POST OPTIONS allowed.
	ManagedRules *ManagedRules `json:"managed_rules,omitempty"`
	// Raw SecLang rules (Advanced). Include, file and log directives are refused.
	CustomDirectives string `json:"custom_directives,omitempty" example:"SecRule ARGS:test \"@streq evil\" \"id:1001,phase:2,deny,status:403\""`
}
