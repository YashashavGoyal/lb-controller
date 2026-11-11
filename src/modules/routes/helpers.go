package routes

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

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
		p = strings.TrimSpace(p)
		if p != "" && !strings.HasPrefix(p, ":") {
			p = ":" + p
		}
		// A catch-all route has no hostname to get a certificate for, so it cannot be served on HTTPS yet.
		if p == HTTPSPort && r.IsCatchAll() {
			continue
		}
		ports = append(ports, p)
	}
	r.ListenPorts = ports

	if r.Pool.SelectionPolicy == "" {
		r.Pool.SelectionPolicy = "round_robin"
	}
	for i := range r.Pool.Targets {
		r.Pool.Targets[i].Dial = strings.TrimSpace(r.Pool.Targets[i].Dial)
		if r.Pool.Targets[i].Weight == 0 {
			r.Pool.Targets[i].Weight = defaultWeight
		}
	}

	if r.WAF.EngineMode == "" {
		r.WAF.EngineMode = WAFModeOn
	}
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

	if !isSelectionPolicy(r.Pool.SelectionPolicy) {
		return fmt.Errorf("invalid selection policy: %s (must be one of %s)", r.Pool.SelectionPolicy, strings.Join(SelectionPolicies, ", "))
	}
	if len(r.Pool.Targets) == 0 {
		return fmt.Errorf("upstream pool must contain at least one target dial address")
	}
	seenDials := make(map[string]bool, len(r.Pool.Targets))
	for _, t := range r.Pool.Targets {
		host, port, err := net.SplitHostPort(t.Dial)
		n, portErr := strconv.Atoi(port)
		if err != nil || host == "" || portErr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid upstream dial address: %s (must be host:port or ip:port)", t.Dial)
		}
		if t.Weight < minWeight || t.Weight > maxWeight {
			return fmt.Errorf("invalid weight %d for %s (must be %d to %d)", t.Weight, t.Dial, minWeight, maxWeight)
		}
		if seenDials[t.Dial] {
			return fmt.Errorf("duplicate upstream target: %s", t.Dial)
		}
		seenDials[t.Dial] = true
	}

	return r.WAF.Validate()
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

func isSelectionPolicy(p string) bool {
	for _, known := range SelectionPolicies {
		if p == known {
			return true
		}
	}
	return false
}
