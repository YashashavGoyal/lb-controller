// Package targetgroups manages target groups: the first layer of routing. A target group is a
// set of backends of one project and region, with the protocol, port, network, algorithm and
// health check set once for all of them. Routes (the second layer) forward requests to target
// groups; one group may serve routes of many load balancers in its project. Changing a group
// publishes a new config to every load balancer that uses it, all or nothing.
package targetgroups

import (
	"net"
	"strconv"
	"time"
)

// Protocols of application (ALB) target groups. TCP and UDP (NLB) come later.
const (
	ProtocolHTTP  = "HTTP"
	ProtocolHTTPS = "HTTPS"
)

// Algorithms lists the load-balancing algorithms a target group may use (Caddy's policy names).
var Algorithms = []string{
	"round_robin",
	"weighted_round_robin",
	"least_conn",
	"ip_hash",
	"uri_hash",
	"random",
	"first",
}

// AlgorithmWeighted is the only algorithm that uses each target's weight.
const AlgorithmWeighted = "weighted_round_robin"

// Limits.
const (
	maxNameLength = 128
	maxTargets    = 100
	MinWeight     = 1
	MaxWeight     = 1000
)

// HealthCheck is the active health check every load balancer using the group runs against
// each target. An empty Path turns it off.
type HealthCheck struct {
	// Path requested on each target; a 2xx answer counts as healthy. "" turns checks off.
	Path               string `json:"path" example:"/healthz"`
	IntervalSeconds    int    `json:"interval_seconds" minimum:"5" maximum:"300" example:"10"`
	TimeoutSeconds     int    `json:"timeout_seconds" minimum:"2" maximum:"120" example:"5"`
	HealthyThreshold   int    `json:"healthy_threshold" minimum:"1" maximum:"10" example:"2"`   // passes in a row to be healthy again
	UnhealthyThreshold int    `json:"unhealthy_threshold" minimum:"1" maximum:"10" example:"3"` // failures in a row to be taken out
}

// DefaultHealthCheck is used when a request leaves health_check out.
var DefaultHealthCheck = HealthCheck{Path: "/", IntervalSeconds: 10, TimeoutSeconds: 5, HealthyThreshold: 2, UnhealthyThreshold: 3}

// Target is one backend: a VM of the project (ServerID) or a raw IP.
type Target struct {
	ID string `json:"id"`
	// The VM picked from the project; "" for a raw IP.
	ServerID string `json:"server_id,omitempty"`
	// The VM's IP on the group's network, or the raw IP.
	IP string `json:"ip" example:"10.0.0.11"`
	// Used only by weighted_round_robin.
	Weight int `json:"weight" minimum:"1" maximum:"1000" example:"1"`
}

// Usage is a route that forwards to a target group.
type Usage struct {
	LBID      string `json:"lb_id"`
	LBName    string `json:"lb_name"`
	RouteID   string `json:"route_id"`
	RouteName string `json:"route_name"`
	// "default" (the route's default action) or "rule <priority>".
	Where string `json:"where"`
}

// TargetGroup is a set of backends with their shared settings.
type TargetGroup struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	RegionID  string `json:"region_id"`
	Name      string `json:"name"`
	// HTTP or HTTPS: how the load balancer talks to the targets. HTTPS encrypts without
	// checking the target's certificate (self-signed ones work), like AWS ALB.
	Protocol    string      `json:"protocol" enums:"HTTP,HTTPS"`
	Port        int         `json:"port" example:"8080"`
	NetworkID   string      `json:"network_id"`
	Algorithm   string      `json:"algorithm" enums:"round_robin,weighted_round_robin,least_conn,ip_hash,uri_hash,random,first"`
	HealthCheck HealthCheck `json:"health_check"`
	Targets     []Target    `json:"targets"`
	// The routes that forward to this group (filled on list and get).
	UsedBy    []Usage   `json:"used_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Request is the body of POST /target-groups and PUT /target-groups/{id}. On PUT every field
// is replaced, except network_id, which cannot change (send the same one or leave it out).
type Request struct {
	Name     string `json:"name" maxLength:"128" example:"web-servers" validate:"required"`
	Protocol string `json:"protocol" enums:"HTTP,HTTPS" default:"HTTP"`
	Port     int    `json:"port" minimum:"1" maximum:"65535" example:"8080" validate:"required"`
	// Network the targets are on. Required on create; VMs are picked from it.
	NetworkID string `json:"network_id"`
	Algorithm string `json:"algorithm,omitempty" enums:"round_robin,weighted_round_robin,least_conn,ip_hash,uri_hash,random,first" default:"round_robin"`
	// Leave out for the default (GET / every 10 s). Send {"path": ""} to turn checks off.
	HealthCheck *HealthCheck    `json:"health_check,omitempty"`
	Targets     []TargetRequest `json:"targets"`
}

// TargetRequest adds one target: server_id (a VM of the project on the group's network) or ip.
type TargetRequest struct {
	ServerID string `json:"server_id,omitempty"`
	// A raw IP, for a backend that is not a VM of the project. Ignored when server_id is set.
	IP string `json:"ip,omitempty" example:"10.0.0.11"`
	// Only for weighted_round_robin; default 1.
	Weight int `json:"weight,omitempty" minimum:"1" maximum:"1000"`
}

// Dial returns the address the load balancer connects to for t.
func (g *TargetGroup) Dial(t Target) string {
	return net.JoinHostPort(t.IP, strconv.Itoa(g.Port))
}
