package routes

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lb/control-plane/internal/tenant"
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// headerName is an HTTP header or query parameter name.
var headerName = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+.^_` + "`" + `|~-]{1,128}$`)

var knownMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}

func (w *WAFPolicy) Validate() error {
	switch w.EngineMode {
	case WAFModeOn, WAFModeDetectionOnly, WAFModeOff:
	default:
		return fmt.Errorf("invalid waf engine mode: %s (must be On, DetectionOnly, or Off)", w.EngineMode)
	}
	return nil
}

// IsCatchAll reports whether the route has no host match and answers on the bare VM IP.
func (r *CaddyRoute) IsCatchAll() bool {
	return len(r.Domains) == 0
}

// canonicalPort turns " 080", "80" and ":0080" into ":80". Anything else is returned trimmed,
// for Validate to reject.
func canonicalPort(p string) string {
	p = strings.TrimPrefix(strings.TrimSpace(p), ":")
	if n, err := strconv.Atoi(p); err == nil && n >= 0 {
		return ":" + strconv.Itoa(n)
	}
	return ":" + p
}

// Normalize trims and canonicalizes user input and fills defaults. Call it before Validate.
func (r *CaddyRoute) Normalize() {
	r.Name = strings.TrimSpace(r.Name)

	// An empty list or "*" means catch-all: the route answers on the bare VM IP.
	domains := make([]string, 0, len(r.Domains))
	for _, d := range r.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && d != "*" {
			domains = append(domains, d)
		}
	}
	r.Domains = domains

	if len(r.ListenPorts) == 0 {
		r.ListenPorts = []string{":80", HTTPSPort}
	}
	ports := make([]string, 0, len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		p = canonicalPort(p)
		// A catch-all route has no hostname to get a certificate for, so it cannot be served on HTTPS yet.
		if p == HTTPSPort && r.IsCatchAll() {
			continue
		}
		ports = append(ports, p)
	}
	r.ListenPorts = ports

	normalizeAction(&r.DefaultAction)
	for i := range r.Rules {
		normalizeRule(&r.Rules[i])
	}
	sort.SliceStable(r.Rules, func(i, j int) bool { return r.Rules[i].Priority < r.Rules[j].Priority })

	if r.WAF.EngineMode == "" {
		r.WAF.EngineMode = WAFModeOn
	}
}

func normalizeAction(a *Action) {
	a.Type = strings.ToLower(strings.TrimSpace(a.Type))
	a.TargetGroupID = strings.TrimSpace(a.TargetGroupID)
	if a.Type == "" && a.TargetGroupID != "" {
		a.Type = ActionForward
	}
	// Keep only the setting of the action's own type.
	switch a.Type {
	case ActionForward:
		a.Redirect, a.FixedResponse = nil, nil
	case ActionRedirect:
		a.TargetGroupID, a.FixedResponse = "", nil
		if a.Redirect != nil {
			a.Redirect.URL = strings.TrimSpace(a.Redirect.URL)
			if a.Redirect.StatusCode == 0 {
				a.Redirect.StatusCode = http.StatusFound
			}
		}
	case ActionFixedResponse:
		a.TargetGroupID, a.Redirect = "", nil
		if a.FixedResponse != nil {
			a.FixedResponse.ContentType = strings.TrimSpace(a.FixedResponse.ContentType)
			if a.FixedResponse.ContentType == "" {
				a.FixedResponse.ContentType = "text/plain; charset=utf-8"
			}
		}
	}
	a.TargetGroup = nil
}

func normalizeRule(rule *Rule) {
	for i := range rule.Conditions {
		normalizeCondition(&rule.Conditions[i])
	}
	normalizeAction(&rule.Action)
}

func normalizeCondition(c *Condition) {
	c.Type = strings.ToLower(strings.TrimSpace(c.Type))
	c.Name = strings.TrimSpace(c.Name)
	// Keep empty values so Validate can reject them instead of dropping them silently.
	vals := make([]string, len(c.Values))
	for i, v := range c.Values {
		vals[i] = strings.TrimSpace(v)
	}
	c.Values = vals
	// Header names keep the case they were given (so a duplicate is reported as written);
	// CompiledMatch canonicalizes them.
	if c.Type == ConditionMethod {
		for i := range c.Values {
			c.Values[i] = strings.ToUpper(c.Values[i])
		}
	}
}

// PrefixBase returns X for a path pattern X/*, which the data plane also matches against the
// exact path X (Caddy's /api/* alone takes /api/ and /api/x but not /api). ok is false when X
// is empty, holds a *, or ends in / (//* must not also take the site root /).
func PrefixBase(pattern string) (base string, ok bool) {
	base, ok = strings.CutSuffix(pattern, "/*")
	if !ok || base == "" || strings.Contains(base, "*") || strings.HasSuffix(base, "/") {
		return "", false
	}
	return base, true
}

// CompiledMatch folds a rule's conditions into one matcher of each kind for the data plane.
func (r Rule) CompiledMatch() Match {
	var m Match
	for _, c := range r.Conditions {
		switch c.Type {
		case ConditionPath:
			m.Paths = append(m.Paths, c.Values...)
		case ConditionMethod:
			m.Methods = append(m.Methods, c.Values...)
		case ConditionHeader:
			if m.Headers == nil {
				m.Headers = map[string][]string{}
			}
			name := http.CanonicalHeaderKey(c.Name)
			m.Headers[name] = append(m.Headers[name], c.Values...)
		case ConditionQuery:
			if m.Query == nil {
				m.Query = map[string][]string{}
			}
			m.Query[c.Name] = append(m.Query[c.Name], c.Values...)
		}
	}
	return m
}

func trimAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (r *CaddyRoute) Validate() error {
	if r.Name == "" {
		return fmt.Errorf("route name cannot be empty")
	}
	if len(r.Name) > maxNameLength {
		return fmt.Errorf("route name must be at most %d characters", maxNameLength)
	}

	seenDomains := make(map[string]bool, len(r.Domains))
	for _, d := range r.Domains {
		if err := validateHost(d); err != nil {
			return err
		}
		if seenDomains[d] {
			return fmt.Errorf("duplicate domain: %s", d)
		}
		seenDomains[d] = true
	}

	if len(r.ListenPorts) == 0 {
		return fmt.Errorf("route must listen on at least one port (a route without domains cannot use %s)", HTTPSPort)
	}
	seenPorts := make(map[string]bool, len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		n, err := strconv.Atoi(strings.TrimPrefix(p, ":"))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid listen port: %s (must be :1 to :65535)", p)
		}
		if p == HealthPort {
			return fmt.Errorf("listen port %s is reserved for the data-plane health check", p)
		}
		if seenPorts[p] {
			return fmt.Errorf("duplicate listen port: %s", p)
		}
		seenPorts[p] = true
	}

	if err := validateAction(r.DefaultAction); err != nil {
		return fmt.Errorf("default_action: %w", err)
	}
	if len(r.Rules) > maxRules {
		return fmt.Errorf("a route has at most %d rules", maxRules)
	}
	seenPriority := make(map[int]bool, len(r.Rules))
	for _, rule := range r.Rules {
		if rule.Priority < minPriority || rule.Priority > maxPriority {
			return fmt.Errorf("rule priority must be %d to %d, got %d", minPriority, maxPriority, rule.Priority)
		}
		if seenPriority[rule.Priority] {
			return fmt.Errorf("two rules have priority %d: priorities must be unique within a route", rule.Priority)
		}
		seenPriority[rule.Priority] = true
		if err := validateConditions(rule.Conditions); err != nil {
			return fmt.Errorf("rule %d: %w", rule.Priority, err)
		}
		if err := validateAction(rule.Action); err != nil {
			return fmt.Errorf("rule %d: %w", rule.Priority, err)
		}
	}

	return r.WAF.Validate()
}

// noPlaceholder rejects { and }: Caddy would expand them as placeholders (e.g. {env.X}),
// which could leak the pod's environment into a response.
func noPlaceholder(what, s string) error {
	if strings.ContainsAny(s, "{}") {
		return fmt.Errorf("%s may not contain { or }", what)
	}
	return nil
}

func validateAction(a Action) error {
	switch a.Type {
	case ActionForward:
		if !tenant.ValidID(a.TargetGroupID) {
			return fmt.Errorf("forward needs a target_group_id")
		}
	case ActionRedirect:
		rd := a.Redirect
		if rd == nil {
			return fmt.Errorf("redirect needs redirect.url")
		}
		u, err := url.Parse(rd.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(rd.URL) > 2048 {
			return fmt.Errorf("redirect url must be an absolute http:// or https:// URL, got %q", rd.URL)
		}
		if err := noPlaceholder("redirect url", rd.URL); err != nil {
			return err
		}
		if !slices.Contains([]int{301, 302, 303, 307, 308}, rd.StatusCode) {
			return fmt.Errorf("redirect status_code must be 301, 302, 303, 307 or 308")
		}
	case ActionFixedResponse:
		fr := a.FixedResponse
		if fr == nil {
			return fmt.Errorf("fixed_response needs fixed_response.status_code")
		}
		if fr.StatusCode < 200 || fr.StatusCode > 599 {
			return fmt.Errorf("fixed_response status_code must be 200 to 599")
		}
		if len(fr.Body) > maxBodyBytes {
			return fmt.Errorf("fixed_response body must be at most %d bytes", maxBodyBytes)
		}
		if strings.ContainsAny(fr.ContentType, "\r\n") || len(fr.ContentType) > 128 {
			return fmt.Errorf("fixed_response content_type is not valid")
		}
		for what, s := range map[string]string{"fixed_response body": fr.Body, "fixed_response content_type": fr.ContentType} {
			if err := noPlaceholder(what, s); err != nil {
				return err
			}
		}
	case "":
		return fmt.Errorf("type is required (forward, redirect or fixed_response)")
	default:
		return fmt.Errorf("unknown action type %q (must be forward, redirect or fixed_response)", a.Type)
	}
	return nil
}

func validateConditions(conds []Condition) error {
	if len(conds) == 0 {
		return fmt.Errorf("a rule needs at least one condition (path, method, header or query)")
	}
	total := 0
	seen := make(map[string]bool, len(conds))
	for _, c := range conds {
		total += len(c.Values)
		key := c.Type
		switch c.Type {
		case ConditionPath, ConditionMethod:
			if c.Name != "" {
				return fmt.Errorf("a %s condition has no name", c.Type)
			}
		case ConditionHeader, ConditionQuery:
			if !headerName.MatchString(c.Name) {
				return fmt.Errorf("%s condition needs a valid name, got %q", c.Type, c.Name)
			}
			// Header names are case-insensitive (X-Env and x-env are one header); query names are not.
			if c.Type == ConditionHeader {
				key += ":" + strings.ToLower(c.Name)
			} else {
				key += ":" + c.Name
			}
		default:
			return fmt.Errorf("unknown condition type %q (must be path, method, header or query)", c.Type)
		}
		if seen[key] {
			switch c.Type {
			case ConditionHeader:
				return fmt.Errorf("Duplicate header '%s' (case-insensitive): put all its values in one condition (they are OR)", c.Name)
			case ConditionQuery:
				return fmt.Errorf("Duplicate query parameter '%s': put all its values in one condition (they are OR)", c.Name)
			}
			return fmt.Errorf("%s is given twice: put all its values in one condition (they are OR)", c.Type)
		}
		seen[key] = true
		if len(c.Values) == 0 {
			return fmt.Errorf("%s condition needs at least one value", c.Type)
		}
		for _, v := range c.Values {
			if v == "" {
				return fmt.Errorf("%s condition has an empty value", c.Type)
			}
			if err := validateConditionValue(c.Type, v); err != nil {
				return err
			}
		}
	}
	if total > maxConditionValues {
		return fmt.Errorf("a rule has at most %d condition values in total, got %d", maxConditionValues, total)
	}
	return nil
}

func validateConditionValue(typ, v string) error {
	switch typ {
	case ConditionPath:
		// Only what can't be a real path: ( ) $ | are legal in URLs and match literally.
		if strings.ContainsAny(v, `^\?`) || strings.Contains(v, ".*") {
			return fmt.Errorf("path %q looks like a regex: paths are plain patterns where * is the only wildcard (e.g. /api/* or *.png), and the query string is matched separately", v)
		}
		if (!strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "*")) || len(v) > 256 || strings.ContainsAny(v, " \t") {
			return fmt.Errorf("path %q must start with / or * (at most 256 characters, no spaces)", v)
		}
	case ConditionMethod:
		if !slices.Contains(knownMethods, v) {
			return fmt.Errorf("unknown method %q", v)
		}
	default:
		if len(v) > 256 || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("%s value %q is too long or has a line break", typ, v)
		}
	}
	return noPlaceholder(typ, v)
}

// TargetGroupIDs returns the target groups the route forwards to, each once.
func (r *CaddyRoute) TargetGroupIDs() []string {
	var ids []string
	add := func(a Action) {
		if a.Type == ActionForward && a.TargetGroupID != "" && !slices.Contains(ids, a.TargetGroupID) {
			ids = append(ids, a.TargetGroupID)
		}
	}
	add(r.DefaultAction)
	for _, rule := range r.Rules {
		add(rule.Action)
	}
	return ids
}

// HostKeys returns the (port, host) pairs this route claims; "*" stands for the catch-all host.
// Two active routes may not claim the same pair, or one of them would never receive traffic.
func (r *CaddyRoute) HostKeys() []string {
	hosts := r.Domains
	if r.IsCatchAll() {
		hosts = []string{"*"}
	}
	keys := make([]string, 0, len(hosts)*len(r.ListenPorts))
	for _, p := range r.ListenPorts {
		for _, h := range hosts {
			keys = append(keys, h+p)
		}
	}
	return keys
}

func validateHost(d string) error {
	if net.ParseIP(d) != nil {
		return nil
	}
	name := strings.TrimPrefix(d, "*.")
	if len(name) > 253 || strings.Contains(name, "*") {
		return fmt.Errorf("invalid domain: %s", d)
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return fmt.Errorf("invalid domain: %s (use a bare hostname like api.example.com, without scheme, port or path)", d)
		}
	}
	return nil
}

// coveredBy reports whether wildcard (like *.example.com) matches host (like api.example.com).
// Caddy's * stands for exactly one label.
func coveredBy(host, wildcard string) bool {
	if !strings.HasPrefix(wildcard, "*.") || strings.HasPrefix(host, "*.") {
		return false
	}
	i := strings.IndexByte(host, '.')
	return i > 0 && host[i+1:] == wildcard[2:]
}
