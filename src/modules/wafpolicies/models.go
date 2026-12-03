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
	// How strict the Core Rule Set is. Default standard.
	Protection Protection `json:"protection" enums:"relaxed,standard,strict,very_strict" example:"standard"`
	// Also run the next level's rules, logging what they would block without blocking it.
	ProtectionPreview bool `json:"protection_preview" example:"false"`
}

// DefaultManagedRules is used when a request leaves managed_rules out.
func DefaultManagedRules() ManagedRules {
	return ManagedRules{Enabled: true, AllowedMethods: append([]string(nil), DefaultMethods...), Protection: ProtectionStandard}
}

// Protection is how strict the Core Rule Set is: a name for a CRS paranoia level (which rules
// run) and inbound anomaly score threshold (how many points block a request). The map is ours,
// so a level can be tuned here for every policy; see docs/waf-protection-levels.md.
type Protection string

const (
	ProtectionRelaxed    Protection = "relaxed"     // level 1, blocks at 10: two serious matches
	ProtectionStandard   Protection = "standard"    // level 1, blocks at 5: the CRS defaults
	ProtectionStrict     Protection = "strict"      // level 2, blocks at 5
	ProtectionVeryStrict Protection = "very_strict" // level 3, blocks at 5
)

// Protections are the levels, loosest first.
var Protections = []Protection{ProtectionRelaxed, ProtectionStandard, ProtectionStrict, ProtectionVeryStrict}

// CRS defaults: what a policy gets when it sets nothing.
const (
	DefaultParanoiaLevel    = 1
	DefaultAnomalyThreshold = 5
)

// Settings returns the CRS paranoia level and inbound anomaly score threshold of p.
func (p Protection) Settings() (paranoiaLevel, threshold int) {
	switch p {
	case ProtectionRelaxed:
		return 1, 10
	case ProtectionStrict:
		return 2, 5
	case ProtectionVeryStrict:
		return 3, 5
	}
	return DefaultParanoiaLevel, DefaultAnomalyThreshold
}

// Limits of the IP lists.
const (
	maxIPEntries  = 1000 // addresses or ranges in one list
	maxNoteLength = 128
)

// IPEntry is an address (203.0.113.7, 2001:db8::1) or CIDR range (10.0.0.0/8) on an IP list,
// with an optional note saying who it is.
type IPEntry struct {
	IP   string `json:"ip" example:"198.51.100.20"`
	Note string `json:"note,omitempty" maxLength:"128" example:"security team scanner"`
}

// IPLists decide who reaches the routes that use a policy, before every other rule:
//
//	block    always refused (403); wins over the other lists
//	trusted  always let in, and skip the WAF rules
//	allow    when not empty, only these IPs (and trusted ones) get in; the WAF still checks them
//
// An IP may be on one list only. Like every WAF rule they follow the policy's mode: detect only
// logs. Refusals are always logged; trusted requests when LogTrusted is set.
type IPLists struct {
	Block   []IPEntry `json:"block"`
	Allow   []IPEntry `json:"allow"`
	Trusted []IPEntry `json:"trusted"`
	// Log every request from a trusted IP (it skips the WAF, so nothing else records it).
	// Defaults to true; turn off for a chatty monitoring IP.
	LogTrusted *bool `json:"log_trusted,omitempty" default:"true"`
}

// LogsTrusted reports whether requests from trusted IPs are logged.
func (l IPLists) LogsTrusted() bool { return l.LogTrusted == nil || *l.LogTrusted }

// DefaultIPLists is used when a request leaves ip_lists out: every list empty.
func DefaultIPLists() IPLists {
	yes := true
	return IPLists{Block: []IPEntry{}, Allow: []IPEntry{}, Trusted: []IPEntry{}, LogTrusted: &yes}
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
	IPLists      IPLists      `json:"ip_lists"`
	// Parts of the WAF turned off to fix false positives, in order.
	Exclusions []Exclusion `json:"exclusions"`
	// Rules built in the console, run in order before the managed rules.
	CustomRules []CustomRule `json:"custom_rules"`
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
	// Leave out for none (every list empty).
	IPLists *IPLists `json:"ip_lists,omitempty"`
	// Leave out for none.
	Exclusions []Exclusion `json:"exclusions,omitempty"`
	// Leave out for none.
	CustomRules []CustomRule `json:"custom_rules,omitempty"`
	// Raw SecLang rules (Advanced). Include, file and log directives are refused.
	CustomDirectives string `json:"custom_directives,omitempty" example:"SecRule ARGS:test \"@streq evil\" \"id:1001,phase:2,deny,status:403\""`
}
