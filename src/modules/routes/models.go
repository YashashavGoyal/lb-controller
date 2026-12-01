// Package routes manages load-balancer routes and the config revisions published from them.
package routes

import (
	"time"

	"github.com/lb/control-plane/src/modules/targetgroups"
	"github.com/lb/control-plane/src/modules/wafpolicies"
)

// HTTPSPort is the only listener that terminates TLS until listeners get their own TLS settings.
const HTTPSPort = ":443"

// HealthPort is reserved for the data-plane readiness check and cannot be used by routes.
const HealthPort = ":9180"

const maxNameLength = 128

// Action types: what a rule or a route's default does with a request.
const (
	ActionForward       = "forward"        // proxy to a target group
	ActionRedirect      = "redirect"       // answer with a redirect to another URL
	ActionFixedResponse = "fixed_response" // answer with a fixed status and body
)

// Limits on rules.
const (
	maxRules     = 50
	minPriority  = 1
	maxPriority  = 50000
	maxBodyBytes = 4096
)

// RedirectConfig is the setting of a redirect action.
type RedirectConfig struct {
	// Where to send the client, e.g. https://www.example.com
	URL string `json:"url" example:"https://www.example.com"`
	// 301, 302, 303, 307 or 308. Default 302.
	StatusCode int `json:"status_code,omitempty" enums:"301,302,303,307,308" default:"302"`
	// Append the request's path and query to url (https://www.example.com + /a?b=1).
	KeepPath bool `json:"keep_path,omitempty"`
}

// FixedResponseConfig is the setting of a fixed_response action.
type FixedResponseConfig struct {
	StatusCode  int    `json:"status_code" minimum:"200" maximum:"599" example:"503"`
	ContentType string `json:"content_type,omitempty" example:"text/plain"`
	Body        string `json:"body,omitempty" maxLength:"4096" example:"Down for maintenance"`
}

// Action is what a rule, or a route's default, does with a request.
type Action struct {
	Type string `json:"type" enums:"forward,redirect,fixed_response" example:"forward"`
	// forward: the target group (of the load balancer's project) to proxy to.
	TargetGroupID string               `json:"target_group_id,omitempty"`
	Redirect      *RedirectConfig      `json:"redirect,omitempty"`
	FixedResponse *FixedResponseConfig `json:"fixed_response,omitempty"`

	// TargetGroup is the loaded group of a forward action, for compiling. Not stored.
	TargetGroup *targetgroups.TargetGroup `json:"-"`
}

// Condition types a rule can match on.
const (
	ConditionPath   = "path"   // values: path patterns, exact ("/login") or with * ("/api/*", "*.png")
	ConditionMethod = "method" // values: HTTP methods, e.g. GET
	ConditionHeader = "header" // name: header name; values: accepted values (* wildcards allowed)
	ConditionQuery  = "query"  // name: query parameter; values: accepted values
)

// maxConditionValues caps the values of all of a rule's conditions together.
const maxConditionValues = 10

// Condition is one thing a request must have for a rule to take it. A request meets the
// condition if any of its values matches (OR); a rule needs all its conditions met (AND).
type Condition struct {
	Type string `json:"type" enums:"path,method,header,query" example:"path"`
	// Header or query parameter name; only for header and query.
	Name   string   `json:"name,omitempty" example:"X-Env"`
	Values []string `json:"values" example:"/api/*"`
}

// Match is a rule's conditions folded into one matcher of each kind, for compiling (see
// Rule.CompiledMatch). Not part of the API. Every field given must hold (AND); within one,
// any value (OR).
type Match struct {
	Paths   []string
	Methods []string
	Headers map[string][]string
	Query   map[string][]string
}

// Rule sends the requests it matches to its action. Rules run by priority, lowest first; the
// first match wins. Requests no rule matches get the route's default action.
type Rule struct {
	ID       string `json:"id"`
	Priority int    `json:"priority" minimum:"1" maximum:"50000" example:"10"`
	// 1 or more conditions, all of which must hold; at most 10 values across all of them.
	Conditions []Condition `json:"conditions"`
	Action     Action      `json:"action"`
}

// CaddyRoute is the second layer of routing: a domain and ports, rules and a default action,
// and optionally a WAF policy. Forward actions point at target groups (the first layer).
type CaddyRoute struct {
	ID          string   `json:"id"`
	LBID        string   `json:"lb_id"`
	Name        string   `json:"name"`
	Domains     []string `json:"domains"`      // e.g. ["api.corp.internal"]
	ListenPorts []string `json:"listen_ports"` // e.g. [":80", ":443"]
	IsActive    bool     `json:"is_active"`
	// What a request no rule matches gets.
	DefaultAction Action `json:"default_action"`
	Rules         []Rule `json:"rules"`
	// The WAF policy the route uses; empty means no WAF.
	WAFPolicyID string `json:"waf_policy_id,omitempty"`
	// WAFPolicy is the loaded policy, for compiling. Not stored.
	WAFPolicy *wafpolicies.Policy `json:"-"`
	// Things that work but may not be what was meant (e.g. a domain another route's wildcard
	// takes first, or a rule an earlier rule takes). Not stored; set on create, update and get.
	Warnings  []string  `json:"warnings,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RevisionPublished marks a validated config that data-plane pods may fetch.
const RevisionPublished = "PUBLISHED"

// ConfigRevision is one validated, numbered config. Pods fetch the newest published one.
type ConfigRevision struct {
	ID             string    `json:"id"`
	LBID           string    `json:"lb_id"`
	RevisionNumber int64     `json:"revision_number"`
	Trigger        string    `json:"trigger" enums:"create,update,patch,delete,startup"`
	CompiledJSON   string    `json:"compiled_json,omitempty"`
	CaddyStatus    string    `json:"caddy_status"` // "PUBLISHED"; older rows may be "APPLIED" or "REJECTED"
	CaddyError     string    `json:"caddy_error,omitempty"`
	AppliedAt      time.Time `json:"applied_at"` // when it was published
}

// CreateRouteRequest is the body of POST /routes and PUT /routes/{id}.
type CreateRouteRequest struct {
	Name string `json:"name" maxLength:"128" example:"customer-portal-api" validate:"required"`
	// Bare hostnames (lowercased on save). Empty, omitted or ["*"] makes a catch-all that
	// answers on the VM's IP; a catch-all drops :443 because there is no hostname to get a
	// certificate for.
	Domains []string `json:"domains" example:"api.example.com"`
	// Defaults to [":80", ":443"], the only ports the VM serves for now. :443 terminates TLS
	// with automatic certificates; requests on :80 for a host that only listens on :443 are redirected.
	ListenPorts []string `json:"listen_ports,omitempty" example:":80,:443"`
	// What requests no rule matches get. Required.
	DefaultAction Action `json:"default_action" validate:"required"`
	// Optional rules, by priority (lowest first, unique within the route).
	Rules []Rule `json:"rules,omitempty"`
	// A WAF policy of the load balancer's project. Leave out (or null, or "") for no WAF.
	WAFPolicyID string `json:"waf_policy_id,omitempty" example:"waf-1a2b3c4d5e6f"`
}

// PatchRouteRequest changes only the fields that are present. An empty "domains" list
// turns the route into a catch-all; "rules": [] removes every rule; "waf_policy_id": ""
// removes the WAF.
type PatchRouteRequest struct {
	Name          *string   `json:"name,omitempty"`
	Domains       *[]string `json:"domains,omitempty"`
	ListenPorts   *[]string `json:"listen_ports,omitempty"`
	DefaultAction *Action   `json:"default_action,omitempty"`
	Rules         *[]Rule   `json:"rules,omitempty"`
	WAFPolicyID   *string   `json:"waf_policy_id,omitempty"`
}
