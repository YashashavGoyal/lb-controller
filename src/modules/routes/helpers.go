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
	m := &rule.Match
	m.Paths = trimAll(m.Paths)
	m.Methods = trimAll(m.Methods)
	for i := range m.Methods {
		m.Methods[i] = strings.ToUpper(m.Methods[i])
	}
	if len(m.Headers) > 0 {
		h := make(map[string][]string, len(m.Headers))
		for k, v := range m.Headers {
			k = http.CanonicalHeaderKey(strings.TrimSpace(k))
			h[k] = append(h[k], trimAll(v)...)
		}
		m.Headers = h
	}
	if len(m.Query) > 0 {
		q := make(map[string][]string, len(m.Query))
		for k, v := range m.Query {
			k = strings.TrimSpace(k)
			q[k] = append(q[k], trimAll(v)...)
		}
		m.Query = q
	}
	normalizeAction(&rule.Action)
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
		if err := validateMatch(rule.Match); err != nil {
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

func validateMatch(m Match) error {
	if len(m.Paths) == 0 && len(m.Methods) == 0 && len(m.Headers) == 0 && len(m.Query) == 0 {
		return fmt.Errorf("match needs at least one condition (paths, methods, headers or query)")
	}
	if len(m.Paths) > 20 || len(m.Methods) > len(knownMethods) || len(m.Headers) > 10 || len(m.Query) > 10 {
		return fmt.Errorf("match has too many conditions (at most 20 paths, 10 headers and 10 query parameters)")
	}
	for _, p := range m.Paths {
		if (!strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "*")) || len(p) > 256 || strings.ContainsAny(p, " \t") {
			return fmt.Errorf("path %q must start with / or * (at most 256 characters, no spaces)", p)
		}
		if err := noPlaceholder("path", p); err != nil {
			return err
		}
	}
	for _, method := range m.Methods {
		if !slices.Contains(knownMethods, method) {
			return fmt.Errorf("unknown method %q", method)
		}
	}
	for kind, kv := range map[string]map[string][]string{"header": m.Headers, "query parameter": m.Query} {
		for k, vs := range kv {
			if !headerName.MatchString(k) {
				return fmt.Errorf("invalid %s name %q", kind, k)
			}
			if len(vs) == 0 || len(vs) > 10 {
				return fmt.Errorf("%s %s needs 1 to 10 values", kind, k)
			}
			for _, v := range vs {
				if len(v) > 256 || strings.ContainsAny(v, "\r\n") {
					return fmt.Errorf("%s %s has an invalid value", kind, k)
				}
				if err := noPlaceholder(kind+" value", v); err != nil {
					return err
				}
			}
		}
	}
	return nil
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
