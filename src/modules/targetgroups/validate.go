package targetgroups

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// blockedPrefixes are addresses a target may never have (roadmap H1): they reach the load
// balancer VM itself (the pods' admin API, K3s) or the cloud's metadata service, not a backend.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.42.0.0/16"), // K3s pod network on the LB VM
	netip.MustParsePrefix("10.43.0.0/16"), // K3s service network on the LB VM
}

// CheckTargetIP returns an error unless ip is an address a load balancer may send traffic to.
func CheckTargetIP(ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid target IP %q (use an IPv4 or IPv6 address, without port)", ip)
	}
	a = a.Unmap()
	switch {
	case a.IsLoopback(), a.IsUnspecified():
		return a, fmt.Errorf("target IP %s is not allowed: it is the load balancer itself", a)
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(), a.IsInterfaceLocalMulticast(), a.IsMulticast():
		return a, fmt.Errorf("target IP %s is not allowed: link-local and multicast addresses (such as the metadata service) are not backends", a)
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return a, fmt.Errorf("target IP %s is not allowed: %s is used inside the load balancer VM", a, p)
		}
	}
	return a, nil
}

// normalize fills defaults and trims input.
func normalize(req *Request) {
	req.Name = strings.TrimSpace(req.Name)
	req.Protocol = strings.ToUpper(strings.TrimSpace(req.Protocol))
	if req.Protocol == "" {
		req.Protocol = ProtocolHTTP
	}
	req.NetworkID = strings.TrimSpace(req.NetworkID)
	req.Algorithm = strings.TrimSpace(req.Algorithm)
	if req.Algorithm == "" {
		req.Algorithm = "round_robin"
	}
	if req.HealthCheck == nil {
		hc := DefaultHealthCheck
		req.HealthCheck = &hc
	} else {
		hc := *req.HealthCheck
		hc.Path = strings.TrimSpace(hc.Path)
		def := DefaultHealthCheck
		for _, f := range []struct {
			v *int
			d int
		}{
			{&hc.IntervalSeconds, def.IntervalSeconds}, {&hc.TimeoutSeconds, def.TimeoutSeconds},
			{&hc.HealthyThreshold, def.HealthyThreshold}, {&hc.UnhealthyThreshold, def.UnhealthyThreshold},
		} {
			if *f.v == 0 {
				*f.v = f.d
			}
		}
		req.HealthCheck = &hc
	}
	for i := range req.Targets {
		req.Targets[i].ServerID = strings.TrimSpace(req.Targets[i].ServerID)
		req.Targets[i].IP = strings.TrimSpace(req.Targets[i].IP)
		if req.Targets[i].Weight == 0 {
			req.Targets[i].Weight = 1
		}
	}
}

// validate checks everything that needs no cloud call.
func validate(req Request) error {
	switch {
	case req.Name == "":
		return fmt.Errorf("name is required")
	case len(req.Name) > maxNameLength:
		return fmt.Errorf("name must be at most %d characters", maxNameLength)
	case req.Protocol != ProtocolHTTP && req.Protocol != ProtocolHTTPS:
		return fmt.Errorf("protocol must be HTTP or HTTPS (TCP and UDP come with network load balancers)")
	case req.Port < 1 || req.Port > 65535:
		return fmt.Errorf("port must be 1 to 65535")
	case req.NetworkID == "":
		return fmt.Errorf("network_id is required")
	case !slices.Contains(Algorithms, req.Algorithm):
		return fmt.Errorf("algorithm must be one of %s", strings.Join(Algorithms, ", "))
	case len(req.Targets) > maxTargets:
		return fmt.Errorf("a target group has at most %d targets", maxTargets)
	}
	hc := *req.HealthCheck
	switch {
	case hc.Path != "" && (!strings.HasPrefix(hc.Path, "/") || len(hc.Path) > 256 || strings.ContainsAny(hc.Path, " \t\r\n")):
		return fmt.Errorf("health check path must start with / (at most 256 characters, no spaces), or be empty to turn checks off")
	case hc.IntervalSeconds < 5 || hc.IntervalSeconds > 300:
		return fmt.Errorf("health check interval must be 5 to 300 seconds")
	case hc.TimeoutSeconds < 2 || hc.TimeoutSeconds > 120 || hc.TimeoutSeconds >= hc.IntervalSeconds:
		return fmt.Errorf("health check timeout must be 2 to 120 seconds and shorter than the interval")
	case hc.HealthyThreshold < 1 || hc.HealthyThreshold > 10 || hc.UnhealthyThreshold < 1 || hc.UnhealthyThreshold > 10:
		return fmt.Errorf("health check thresholds must be 1 to 10")
	}
	for _, t := range req.Targets {
		if t.ServerID == "" && t.IP == "" {
			return fmt.Errorf("each target needs a server_id (a VM) or an ip")
		}
		if t.ServerID == "" {
			if _, err := CheckTargetIP(t.IP); err != nil {
				return err
			}
		}
		if t.Weight < MinWeight || t.Weight > MaxWeight {
			return fmt.Errorf("target weight must be %d to %d", MinWeight, MaxWeight)
		}
	}
	return nil
}
